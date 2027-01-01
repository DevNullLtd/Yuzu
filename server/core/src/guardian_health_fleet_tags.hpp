#pragma once

/// @file guardian_health_fleet_tags.hpp
/// Reader side of the Guardian M1 health-stream fleet telemetry (#2298 gate 3, item
/// 6d; #2993 added the 4th row below; #4783 commit 4 added the 5th/6th rows -
/// legacy-sink loss visibility, unrelated to M1's flood-guard/outbox signals but
/// sharing this family's exact shape: a plain sparse cumulative counter rolled up
/// as an unlabelled fleet sum; a #4783 governance follow-up added the 7th row -
/// the pre-network-arm legacy-sink drop, previously counted in-process only with
/// no accessor, no heartbeat tag, and no fleet visibility; #5403 added the 8th row, the
/// pending-Spark-Disarm deadline count, plus the separate MAX-rollup age table below;
/// #4472 added the 9th row, the compensating-teardown deadline count, and the second age row;
/// #5404 added rows 10-20, the Spark claim-lifecycle counters and the retained-tombstone count;
/// #7658 added the two routine Spark-path volume rows (`rules_skipped`, `rules_rebuilt_unhealthy`)
/// and, in a THIRD table, the labelled COUNT-OF-AGENTS family for the three Spark runtime catch
/// counters, `kGuardianSparkFaultMetrics`, bound to the agent's `GuardianSparkFaultStats`;
/// #10475 added a third volume row (`valve_forced_reapplies`); #11101 added the three resend-copy
/// rows (`evicted`, `replay_stuck`, `unacked`, the last a current count, not cumulative).
/// Single source of truth for the `yuzu.guardian_*` heartbeat tag keys this rollup consumes,
/// the `yuzu_fleet_guardian_*` gauge names they roll up into, their HELP text, and the
/// forged-value-safe parse of the agent-supplied values.
///
/// The writer is agents/core/src/guardian_health_heartbeat.hpp
/// (`emit_guardian_health_heartbeat_tags` with `GuardianHealthStats`; the #5403 and #4472 ages
/// share one struct and one emitter, `GuardianHealthAgeStats` and `emit_guardian_health_age_tags`;
/// the #7658 fault trio is `GuardianSparkFaultStats` and `emit_guardian_spark_fault_tags`). Both
/// sides are bound by tests/unit/server/test_guardian_health_fleet_tags.cpp, which emits through
/// the agent's REAL emitters and asserts every key produced is one a table here recognises. That
/// test is the drift guard: a rename on either side without the other is a red test, not a
/// silently-dead gauge.
///
/// The keys are duplicated here rather than `#include`d from the agent header ON
/// PURPOSE - same rationale as the guardian-journal sibling this file mirrors: server
/// production code including an agent private header would add an upward server ->
/// agent dependency edge that the build graph does not have and must not gain (the
/// constraint is recorded verbatim in tests/meson.build). Only the TEST target carries
/// the agent include path, which is exactly where the bind belongs. tests/meson.build's
/// hoist comment names THIS file as a third family that must move together with the
/// spark and journal pins when that hoist lands - do not let a future two-family sweep
/// leave this one behind.
///
/// SHAPE: three tables. `kGuardianHealthMetrics` is plain sparse rows (cumulative counters, the
/// #5404 retained-tombstone and stalled-fix-write current counts, and the two #7658 volume rows),
/// unlabelled, rolled up
/// as a fleet SUM; the table, not this comment, is authoritative for how many.
/// `kGuardianHealthAgeMetrics` (#5403, #4472) is re-statable AGEs rolled up as the fleet MAX, in
/// their own table for the reasons the journal sibling's age table gives (a sum of ages is
/// meaningless, and the op lives in the consumer). `kGuardianSparkFaultMetrics` (#7658) is the
/// exception to "flat and unlabelled": a COUNT OF AGENTS per `os`, with two `{os}` meta gauges.
/// Name rule, asserted by the pin test, for the counter table: `gauge` == "yuzu_fleet_" + `tag`
/// with its "yuzu." heartbeat-namespace prefix stripped; the age table appends "_max"; the fault
/// table uses "yuzu_fleet_agents_" instead of "yuzu_fleet_". The age table is pinned to the agent's
/// `GuardianHealthAgeStats` and the fault table to `GuardianSparkFaultStats` by sizeof
/// static_asserts in the pin test, so a field added on either side without the other is a build
/// break.
///
/// WHAT ABSENCE MEANS, MECHANICALLY (same posture as the journal family - stated once
/// there, not re-derived here beyond the mechanics): the writer is SPARSE, a counter
/// that is 0 ships no tag. `AgentHealthStore::recompute_metrics` clears every gauge
/// family in the SUM and AGE tables at the top of every sweep and re-publishes only those at
/// least one retained agent reported this cycle. An absent family means: no retained agent's
/// latest heartbeat carried a value for it that PASSED the forged-value parse. The fault family
/// is re-published per `os` (see its table below): its two meta gauges publish for every `os` the
/// sweep saw, including 0.

#include <charconv>
#include <cstddef>
#include <iterator> // std::size
#include <optional>
#include <string_view>

namespace yuzu::server::detail {

/// Max accepted value of any health tag. Above it the value is treated as "did not
/// report", NOT clamped-and-counted - same rejecting-not-clamping rationale as
/// kMaxPlausibleGuardianJournalCount (guardian_journal_fleet_tags.hpp): these are a
/// fleet SUM accumulated into a double, so a single agent reporting near-UINT64_MAX
/// would make every honest agent's contribution a no-op in IEEE-754.
inline constexpr unsigned long long kMaxPlausibleGuardianHealthCount = 1'000'000'000ULL;

/// #7658, #10475: the bound on the three cumulative VOLUME rows (`kNGuardianHealthVolumeRows`, the last rows
/// of kGuardianHealthMetrics). They count routine healthy events, not faults, so a long-lived
/// Spark-path agent legitimately passes the 1e9 fault plausibility ceiling above (10k rules and a
/// reconnect push every 30 s reach it in about 35 days); rejecting such a value would drop the
/// busiest agent from the sum and read as a malformed-telemetry alarm. 2^53 - 1 is the largest
/// integer a double gauge holds exactly. Above it a value is rejected, never clamped, same as every
/// other row. The fleet sum of these rows saturates at the same ceiling (it never wraps, and is
/// monotonic in the agent set). Every OTHER row keeps the 1e9 ceiling.
inline constexpr unsigned long long kMaxGuardianHealthVolumeCount = (1ULL << 53) - 1ULL;
/// Digits of kMaxGuardianHealthVolumeCount (9007199254740991): the O(1) length gate for a volume
/// value, the counterpart of kMaxHealthTokenDigits.
inline constexpr std::size_t kMaxHealthVolumeTokenDigits = 16;

/// One health telemetry signal: the agent's heartbeat tag key, the fleet gauge it sums
/// into, and the gauge's Prometheus HELP text. Same row shape as
/// guardian_journal_fleet_tags.hpp's GuardianJournalMetric.
struct GuardianHealthMetric {
    const char* tag;
    const char* gauge;
    const char* help;
};

/// The full published set. Order matches GuardianHealthStats / the emit order in
/// agents/core/src/guardian_health_heartbeat.hpp for reviewability; nothing depends on
/// it. Every row is exported as `gauge` - a per-sweep recomputed fleet sum, cleared and
/// rebuilt, never monotonic.
///
/// ALERTING: THESE ARE MONITOR-ONLY, same posture and same reasons as the guardian
/// journal family - no churn-robust new-increment alert exists over an unlabelled
/// fleet sum of per-agent cumulative counters. See the `yuzu-guardian-journal`
/// preamble in docs/prometheus/yuzu-alerts.yml for the full analysis; not restated
/// here.
///
/// ADR-1005 exception ledger, 2026-07-14 class-level entry: a `/metrics`-only fleet
/// gauge family is observability, not capability, so it carries no REST/MCP twin
/// obligation.
inline constexpr GuardianHealthMetric kGuardianHealthMetrics[] = {
    {"yuzu.guardian_unhealthy_suppressed", "yuzu_fleet_guardian_unhealthy_suppressed",
     "Fleet sum of convergence re-evals of a still-errored Guardian rule whose repeat "
     "guard.unhealthy was NOT re-emitted (M1 edge-suppression flood guard). MONITOR-ONLY: "
     "no sound alert form exists over an unlabelled fleet sum of per-agent cumulative "
     "counters - increase() fakes increments on agent churn and bare > 0 never clears at "
     "fleet scale. Graph it; do not page on it"},
    {"yuzu.guardian_unhealthy_refreshed", "yuzu_fleet_guardian_unhealthy_refreshed",
     "Fleet sum of guard.unhealthy re-emissions for a rule still stuck errored, sent at "
     "errored_refresh_ms cadence (M1 item (a)) so a lost/coalesced edge cannot leave the "
     "server's errored view stale forever. Sibling to unhealthy_suppressed - together "
     "they partition every committed repeat-errored eval into \"put on the wire\" vs "
     "\"not this tick\". MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_priority_demoted", "yuzu_fleet_guardian_priority_demoted",
     "Fleet sum of rule_ids demoted off the 5s convergence priority lane to their normal "
     "type-lane cadence after K consecutive Unknown sweeps or T elapsed (M1 item (b), the "
     "read-flood guard for a rule stuck pending-initial). MONITOR-ONLY, same posture as "
     "the rest of this family"},
    {"yuzu.guardian_outbox_backpressure_drops", "yuzu_fleet_guardian_outbox_backpressure_drops",
     "Fleet sum of compliance/health entries rejected at the agent's MAIN outbox capacity "
     "(#2993) - distinct from the lifecycle log's own backpressure counter, which rolls up "
     "separately via guardian_journal_fleet_tags.hpp. A chronic per-agent jam here means "
     "compliance/health drift is being lost, not just delayed. MONITOR-ONLY, same posture "
     "as the rest of this family"},
    {"yuzu.guardian_legacy_sink_events_lost", "yuzu_fleet_guardian_legacy_sink_events_lost",
     "Fleet sum of legacy Guardian sink events an agent could not deliver (#4783) - refused "
     "at the detached sender's queue capacity, an admission failure, a failed Write(), or a "
     "throwing send. Three OTHER legacy-sink drop modes are excluded from this counter: "
     "the pre-network-arm drop (no sink wired yet, before "
     "agent.cpp's post-Subscribe set_event_sink call) is now its OWN fleet gauge, "
     "yuzu_fleet_guardian_legacy_sink_dropped_unwired below (a governance follow-up) - it "
     "can BE loss of already-committed guard state, since a legacy guard only re-reports "
     "on its next real transition, so a drift lost in that pre-network window can go "
     "unreported until the rule's compliance state changes again or the agent restarts; "
     "the stop()-time backlog discard and the link-down drop (LinkDown / the executor's "
     "dropped_link_down counter, D4b) remain genuinely un-signaled outside the agent "
     "process - the pre-existing, un-built \"durable buffering is A3\" residual "
     "(docs/spark-legacy-delta-registry.md), out of scope for this fix. Always live "
     "regardless of the Spark flip (prefer_spark) - the legacy IGuard sink is the current "
     "production path. MONOTONIC PER AGENT AND RESTART-DURABLE (#4783 Gate 4 UP-3): each "
     "agent persists its own counter (and the open-gap ledger below) to its own KvStore "
     "and restores it at boot, so a mid-outage agent restart does not reset that agent's "
     "own value back to 0 - only the raw lost EVENT content is not durable "
     "(docs/spark-legacy-delta-registry.md D13). "
     "The EXPORTED FLEET SUM above is still cleared and rebuilt every sweep like the rest of "
     "this family (not itself monotonic) - it drops when a reporting agent leaves the "
     "retained set, same as every other gauge here; per-agent durability is what survives a "
     "RESTART, not what the fleet aggregate does across a sweep. MONITOR-ONLY, same posture "
     "as the rest of this family"},
    {"yuzu.guardian_legacy_sink_gap_rules", "yuzu_fleet_guardian_legacy_sink_gap_rules",
     "Fleet sum of rules whose SERVER-SIDE CENSUS may be stale because the agent's last "
     "drift/compliance report for that rule was lost and has not yet been confirmed repaired "
     "(#4783) - a count of AFFECTED RULES, not a count of lost events (see "
     "yuzu_fleet_guardian_legacy_sink_events_lost for that). The agent self-heals this every "
     "heartbeat (GuardianEngine::legacy_sink_kick()) by synthesizing a guard.unhealthy report "
     "for each open gap; a persistently non-zero sum means repairs are also failing to "
     "deliver, not just the original reports. RESTART-DURABLE PER AGENT (#4783 "
     "Gate 4 UP-3): each agent persists its own open-gap ledger to its own KvStore and "
     "restores it at boot, so a mid-outage agent restart no longer reads as a false "
     "\"resolved\" the way a genuine repair would (docs/spark-legacy-delta-registry.md D13) - "
     "an interior loss can still self-clear on a later successful event with no repair ever "
     "firing (D13's Gate 4 UP-4, an accepted trade-off, not a bug in this gauge). The "
     "EXPORTED FLEET SUM above is still cleared and rebuilt every sweep like the rest of this "
     "family (not itself monotonic) - per-agent durability is what survives a RESTART, not "
     "what the fleet aggregate does across a sweep. MONITOR-ONLY, same posture as "
     "the rest of this family"},
    {"yuzu.guardian_legacy_sink_dropped_unwired", "yuzu_fleet_guardian_legacy_sink_dropped_unwired",
     "Fleet sum of Guardian legacy-sink events dropped because emit_guard_event() ran "
     "before the event sink was wired (governance follow-up to #4783) - the pre-network-"
     "arm drop, a routine window on every agent boot, before agent.cpp's post-Subscribe "
     "set_event_sink call. Distinct from yuzu_fleet_guardian_legacy_sink_events_lost "
     "above: this drop has NO gap-repair mechanism (GuardianEngine::legacy_sink_kick() "
     "never re-sends it), so a nonzero sum can mean genuine loss of already-committed "
     "guard state, not just a delayed report - a lost drift here is only corrected by "
     "the rule's OWN next real transition or the agent's next restart (see "
     "docs/spark-legacy-delta-registry.md D9/D13). Always live regardless of the Spark "
     "flip (prefer_spark) - the legacy IGuard sink is the current production path. "
     "NOT RESTART-DURABLE, unlike events_lost/gap_rules above: legacy_sink_dropped_"
     "unwired_ is a plain in-process atomic, never persisted to KvStore, so it resets "
     "to 0 on every agent restart - and the pre-network-arm window it counts recurs on "
     "every boot regardless. MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_disarm_deadline_elapsed", "yuzu_fleet_guardian_disarm_deadline_elapsed",
     "Fleet sum of Spark Disarm claims an agent observed pending longer than a fixed 30 s "
     "threshold (#5403), counted once per claim. Observation only: the runtime never "
     "releases, pops or force-cancels a pending Disarm, so a nonzero value means a Disarm was "
     "pending TOO LONG, not that its backend call is proven hung. A pending Disarm holds its "
     "key; while its backend call is admitted and running it also holds an executor quota slot "
     "of its class and, if the call is blocked inside a mechanism, that mechanism type's engine "
     "lock (a Disarm retained after an admission refusal holds only its key). Recovery from a "
     "call that never returns is an agent restart, or --spark-disable (which takes effect at "
     "boot: restart the agent with the flag); a restart clears the stuck call, not "
     "necessarily its cause. NOT covered: a compensating disarm (see "
     "yuzu_fleet_guardian_compensation_deadline_elapsed), the direct disarm fallback outside a "
     "compensation, the agent's synchronous teardown fallback in its detach path, and "
     "inline-type teardown. A hang in that synchronous fallback also stalls the heartbeat "
     "thread's reads, so the agent goes stale and drops out of these gauges, which then read "
     "absent, the same as healthy. Cumulative per agent process (resets on restart); the exported "
     "fleet sum is rebuilt every sweep. See "
     "yuzu_fleet_guardian_disarm_pending_age_seconds_max for the "
     "age of what is pending now. MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_compensation_deadline_elapsed",
     "yuzu_fleet_guardian_compensation_deadline_elapsed",
     "Fleet sum of compensating teardowns an agent observed outstanding past the claim's own "
     "compensation deadline (#4472; 5 s after the compensation became owed, fixed in production "
     "and "
     "changed only by tests; the pending-Disarm threshold, by contrast, is a fixed 30 s from "
     "claim creation), counted once per claim. The count is observed at the next heartbeat "
     "maintenance pass (about 30 s, only while prefer_spark is on), so it can lag the 5 s "
     "deadline by up to a heartbeat, and the age gauge can read well above 5 s before the count "
     "first fires. A compensating teardown is the "
     "disarm of a live subscription from an arm that nobody adopted: the rule was withdrawn or "
     "superseded while its arm was in flight and the arm still succeeded, or the commit threw. "
     "A young compensation age on a healthy agent is therefore normal. Observation "
     "only: nothing is released, popped or cancelled, so a nonzero value means a teardown was "
     "pending TOO LONG, not that its backend call is proven hung. While it is outstanding the "
     "claim stays its key's head (the key stays held; an asynchronous compensating disarm also "
     "holds an executor quota slot of its class only while its backend call runs, and the "
     "direct fallback holds no quota; if the call is blocked inside a mechanism, that mechanism "
     "type's engine lock stays held) and its "
     "generation is held, not acknowledged: the server re-pushes, at first about once per "
     "~30 s heartbeat and backing off to once per 300 s, each push writes a "
     "guaranteed_state.reconcile audit row, and the former bound on that hold (roughly 75 to "
     "90 s, an estimate) no longer applies. Covers the asynchronous compensating disarm and "
     "the direct disarm fallback inside a compensation. A claim compensated a second time "
     "reports its age from its FIRST owed instant, so this count can fire immediately or never "
     "for the second compensation (accepted). Cumulative per agent process (resets "
     "on restart). See yuzu_fleet_guardian_compensation_pending_age_seconds_max for the age of "
     "what is outstanding now. MONITOR-ONLY, same posture as the rest of this family"},
    // ---- #5404: the Spark claim-lifecycle counters (gate rows P1/P2) ----
    // All steady-state 0, sparse (0 omits the tag), summed fleet-wide, MONITOR-ONLY with no
    // alert rule shipped. Cumulative per agent process (resets on restart) except
    // retained_tombstones, a current count. Each HELP says what a nonzero value means and
    // that it means "inspect", not that a fault is proven.
    {"yuzu.guardian_orphan_disarms_started", "yuzu_fleet_guardian_orphan_disarms_started",
     "Fleet sum of Spark Disarm claims an agent's expiry reaper queued for an orphan key (#5404). "
     "Steady state 0. A nonzero value means a release took the last rule off a subscription "
     "key without a teardown being queued (the key's reference count reached zero unnoticed) "
     "and the reaper recovered it by queuing one. The backend disarm itself runs afterwards and "
     "off-lock; this "
     "counter does not say it completed (see yuzu_fleet_guardian_disarm_pending_age_seconds_max "
     "and yuzu_fleet_guardian_disarm_deadline_elapsed). Cumulative per agent process (resets on "
     "restart); the exported fleet sum is rebuilt every sweep. MONITOR-ONLY, same posture as the "
     "rest of this family"},
    {"yuzu.guardian_dead_watchers_erased_on_lost",
     "yuzu_fleet_guardian_dead_watchers_erased_on_lost",
     "Fleet sum of dead Spark watcher entries erased when the engine reported a subscription "
     "lost for a key that no rule uses (#5404): the orphan was erased instead of being left for "
     "the next same-key attach to join. Steady state 0. A nonzero value means an orphaned "
     "watcher existed, which is itself the symptom to inspect (compare "
     "yuzu_fleet_guardian_orphan_disarms_started). Cumulative per agent process (resets on "
     "restart). MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_tombstones_released_by_reaper",
     "yuzu_fleet_guardian_tombstones_released_by_reaper",
     "Fleet sum of retained tombstones (a retained tombstone is a dead, never-started Arm "
     "claim that still holds its rule-to-key index entry because its release failed) that the "
     "expiry reaper released and popped (#5404). Steady state 0, and DEFENCE-IN-DEPTH "
     "CONTAINMENT: the index release cannot fail in production (its calls are noexcept; only a "
     "test seam can make it throw), so this is expected to stay 0 permanently and is not "
     "detection evidence. A nonzero value would record a release that failed earlier and was "
     "recovered later; the outstanding ones are yuzu_fleet_guardian_retained_tombstones. "
     "Cumulative per agent process (resets on restart). MONITOR-ONLY, same posture as the rest "
     "of this family"},
    {"yuzu.guardian_claim_index_release_failures",
     "yuzu_fleet_guardian_claim_index_release_failures",
     "Fleet sum of Spark claim index releases that threw and were contained (#5404). It counts "
     "release ATTEMPTS, not claims: a claim whose release keeps failing is counted once per "
     "attempt, and the claim keeps its index ownership for the next release to retry. Steady "
     "state 0, and DEFENCE-IN-DEPTH CONTAINMENT: the release calls only noexcept index "
     "operations, so its try/catch can be exercised only by a test seam and this is expected "
     "to stay 0 permanently in production (it is not detection evidence). A nonzero value "
     "would mean a release failed; see yuzu_fleet_guardian_retained_tombstones for any mapping "
     "still held. Cumulative per agent process (resets on restart). MONITOR-ONLY, same "
     "posture as the rest of this family"},
    {"yuzu.guardian_claim_drain_failures", "yuzu_fleet_guardian_claim_drain_failures",
     "Fleet sum of Spark claim bookkeeping steps that threw and were contained (#5404). It "
     "counts contained throws, not claims, and does not by itself say what became of the "
     "affected claim. Steady state 0. A nonzero value means inspect the agent log. Cumulative per "
     "agent process (resets on restart). "
     "MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_arm_retries", "yuzu_fleet_guardian_arm_retries",
     "Fleet sum of Spark re-arm attempts agents made by themselves for rules whose arm expired "
     "behind congestion (#10874). A cumulative per-agent counter; it counts attempts, not rules "
     "recovered. MONITOR-ONLY, no alert on its rate"},
    {"yuzu.guardian_arms_expired_behind_retained_disarm",
     "yuzu_fleet_guardian_arms_expired_behind_retained_disarm",
     "Fleet sum of Spark arm claims whose deadline expired while the head of their key was "
     "a retained disarm (#10874). A cumulative per-agent counter. A disarm stays retained "
     "until it completes, so an expiry during its redrive counts; one behind a disarm that "
     "was never retained does not. MONITOR-ONLY, no alert on its rate"},
    {"yuzu.guardian_disarms_retained", "yuzu_fleet_guardian_disarms_retained",
     "Fleet sum of Spark disarms currently retained (#10874): refused by the arm/disarm "
     "executor or failed on its worker, and not yet completed (one being redriven still "
     "counts). A CURRENT count (not cumulative); an agent reports it only while it is "
     "nonzero. A capacity or ceiling refusal is redriven when a slot frees, so a brief "
     "nonzero value under a burst of rule changes is expected; one that stays means "
     "inspect the agent. MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_retained_tombstones", "yuzu_fleet_guardian_retained_tombstones",
     "Fleet sum of retained tombstones (#5404): dead, never-started Arm claims that still hold "
     "their rule-to-key index entry because the release that should have freed it failed. A "
     "CURRENT count (not cumulative); an agent reports it only while it is nonzero, and it "
     "falls when the expiry reaper or the next sweep releases the claim. Steady state 0, and "
     "DEFENCE-IN-DEPTH CONTAINMENT: the release cannot fail in production (see "
     "yuzu_fleet_guardian_claim_index_release_failures), so this is expected to stay 0 "
     "permanently and is not detection evidence. Computed by an O(claims) scan once per "
     "heartbeat. MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_detach_sweep_left_residue", "yuzu_fleet_guardian_detach_sweep_left_residue",
     "Fleet sum of Spark detaches whose last-on-key sweep left the key's claim queue non-empty "
     "(#5404), so the new Disarm claim was not pushed and the real disarm ran through the "
     "synchronous last-resort fallback instead (the same detach also counts in "
     "yuzu_fleet_guardian_detach_claim_failures). That fallback is an accepted, counted "
     "outcome, not a proven fault: it runs the backend disarm while holding the runtime's "
     "registry lock, which the pending-Disarm age and deadline gauges do not see. Steady state "
     "0 outside a failing index release. Cumulative per agent process (resets on restart). "
     "MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_detach_claim_failures", "yuzu_fleet_guardian_detach_claim_failures",
     "Fleet sum of Spark detaches that could not hand the subscription to a Disarm claim and "
     "took the counted rollback or last resort (#5404): a throw inside the index release after "
     "the claim was pushed, or the cannot-happen prediction mismatch. The residue fallback "
     "(yuzu_fleet_guardian_detach_sweep_left_residue) increments both. Steady state 0. "
     "Cumulative per agent process (resets on restart). MONITOR-ONLY, same posture as the rest "
     "of this family"},
    {"yuzu.guardian_detach_post_commit_failures", "yuzu_fleet_guardian_detach_post_commit_failures",
     "Fleet sum of post-mutation steps of a Spark detach that threw and were contained (#5404): "
     "the non-durable outbox drop, or the synchronous backend disarm of an inline-type "
     "mechanism, whose swallowed throw can leave that engine subscription live and unowned. A "
     "nonzero value means INSPECT: it does not mean teardown completed. Steady state 0. "
     "Cumulative per agent process (resets on restart). MONITOR-ONLY, same posture as the rest "
     "of this family"},
    {"yuzu.guardian_claims_dropped_at_stop", "yuzu_fleet_guardian_claims_dropped_at_stop",
     "Fleet sum of Spark claims dropped at agent shutdown (#5404): queued, never-dispatched "
     "claims dropped by the runtime's stop, plus Disarm claims its executor refused with "
     "Stopped. Counts shutdown drops only: it increments only while the agent is shutting down "
     "and resets on restart, so it is rarely observable on the fleet and is not detection "
     "evidence. Not an outage signal on its own. MONITOR-ONLY, same posture as the rest of "
     "this family"},
    {"yuzu.guardian_ack_maint_exceptions", "yuzu_fleet_guardian_ack_maint_exceptions",
     "Fleet sum of throws caught by the agent's Guardian ack-bookkeeping maintenance firewall "
     "(#5404): the heartbeat thread's ack-drain and generation-advance tick (which includes the "
     "runtime's expiry and reaper pass; this source is live only while prefer_spark is on), "
     "that tick's retry of congestion-expired arms (#10874, same condition), and "
     "the content-hash, push-rule indexing (duplicate-id check) and begin-application "
     "steps of applying a push (not gated on prefer_spark). Steady state 0. A caught drain throw "
     "skips the rest of that tick's ack drain; a caught retry throw skips one rule's attempt or "
     "the rest of that tick's retries. "
     "A throw that recurs every tick repeats the skip. Cumulative per agent process "
     "(resets on restart). MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_fix_writes_stalled", "yuzu_fleet_guardian_fix_writes_stalled",
     "Fleet sum of Spark fix writes (a registry write or a service control call) not finished "
     "past the write deadline (10 s). A CURRENT count (not cumulative); an agent reports it only "
     "while it is nonzero and it falls when the call returns. While it is stuck that registry key "
     "or service is not written again; agent restart clears it. Counts a call that is slow, hung, "
     "or waiting behind a hung one. Absent while prefer_spark is off. MONITOR-ONLY, same posture "
     "as the rest of this family"},
    // ---- #11101: the agent's report copy (two cumulative loss counts and one current count) ----
    {"yuzu.guardian_evicted", "yuzu_fleet_guardian_evicted",
     "Fleet sum of Guardian reports agents lost from their resend copy before the gateway said "
     "they were settled (#11101): pushed out by the copy's size cap (384 reports, 768 KiB), "
     "larger than 128 KiB and never copied, or dropped at 7 days of age. Size losses are counted "
     "only once an ack has been received on the connection, age drops once one has been received "
     "since the agent started. A lost copy is not proof the report never reached the server. "
     "MONITOR-ONLY, "
     "same posture as the rest of this family"},
    {"yuzu.guardian_replay_stuck", "yuzu_fleet_guardian_replay_stuck",
     "Fleet sum of Guardian reports agents sent again eight times while acks kept arriving, "
     "counted once each (#11101): observations and superseded verdicts are then dropped, current "
     "verdicts and fix results kept. MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_unacked", "yuzu_fleet_guardian_unacked",
     "Fleet sum of the Guardian reports agents hold now because nothing has said they are settled "
     "(#11101). A CURRENT count, not cumulative, and nonzero on healthy agents. Behind a gateway "
     "that sends no acks it can climb to the copy's cap (384 per agent) and stay there. "
     "MONITOR-ONLY, same posture as the rest of this family"},
    // ---- #7658: the two routine Spark-path volume counters (SUM, graph-only) ----
    // Sparse (0 omits the tag) and structurally ABSENT while prefer_spark_ is false: the skip and
    // rebuild decisions exist only on the Spark path. They carry the VOLUME bound
    // (kMaxGuardianHealthVolumeCount, 2^53 - 1, a saturating sum) instead of the 1e9 fault ceiling,
    // and are NOT counted in yuzu_fleet_guardian_health_reporting (see
    // is_guardian_health_volume_row). The three should-stay-0 Spark runtime catch counters are NOT
    // here: they are a count of agents, in kGuardianSparkFaultMetrics below.
    {"yuzu.guardian_rules_skipped", "yuzu_fleet_guardian_rules_skipped",
     "Fleet sum of rules a push (full or delta) or the boot re-arm left alone because the agent "
     "confirmed their arm healthy and "
     "unchanged (#7658). A NORMAL healthy event: the value is volume, not a fault signal, and a "
     "high or rising value is not bad news by itself. A skip whose identical arm is still in "
     "flight is not counted. Cumulative per agent process (resets on restart), sparse (an agent "
     "omits it at 0), and absent while prefer_spark is false (the skip decision exists only on "
     "the Spark path), so absent here is not a measurement. The exported fleet sum is rebuilt "
     "every sweep per core replica (sum across replicas). No per-agent axis. MONITOR-ONLY, same "
     "posture as the rest of this family"},
    {"yuzu.guardian_rules_rebuilt_unhealthy", "yuzu_fleet_guardian_rules_rebuilt_unhealthy",
     "Fleet sum of rebuild attempts (tear down and re-arm; the attempt may still fail "
     "afterwards) a push or the boot re-arm made on a rule because its existing arm was "
     "unhealthy or could not "
     "be shown healthy (#7658): the faulted_key, dead_key, health_unknown and unknown_episode "
     "rebuild reasons, decided on the reason the agent finally used. Not subscription_replaced, "
     "first_attach, key_busy, content_changed, the baseline reasons or other. Rebuilding a rule "
     "on a faulted or dead watch is the designed recovery, so a nonzero value is expected on a "
     "Spark-path fleet: volume, not a fault signal. Cumulative per agent process (resets on "
     "restart), sparse, and absent while prefer_spark is false. The exported fleet sum is "
     "rebuilt every sweep per core replica (sum across replicas). No per-agent axis. "
     "MONITOR-ONLY, same posture as the rest of this family"},
    {"yuzu.guardian_valve_forced_reapplies", "yuzu_fleet_guardian_valve_forced_reapplies",
     "Fleet sum of pushes the retry-suppression valve turned into a full Reapply (#10475): a "
     "push that arrived while an application held a retained wedge, and either the application "
     "had already suppressed 10 identical pushes or it was 270 s old. Each such push is a full "
     "re-apply decision: it rebuilds every rule whose arm is not healthy and unchanged, and "
     "writes lifecycle journal records for the rules it rebuilds (none when only the wedge is "
     "held). The count is decisions, so a decision whose apply then fails before it starts is "
     "still counted. The value is the held-device Reapply volume (about one per 302 s per "
     "held device). A "
     "NORMAL event while a wedge is held: volume, not a fault signal. Cumulative per agent "
     "process (resets on restart), sparse (an agent omits it at 0), and absent while "
     "prefer_spark is false (the valve exists only on the Spark path), so absent here is not a "
     "measurement. The exported fleet sum is rebuilt every sweep per core replica (sum across "
     "replicas). No per-agent axis. MONITOR-ONLY, same posture as the rest of this family"},
};

/// Derived with std::size, never a literal - see the sibling table's comment in
/// guardian_journal_fleet_tags.hpp for why a hardcoded count is a governance finding
/// waiting to happen.
inline constexpr std::size_t kNGuardianHealthMetrics = std::size(kGuardianHealthMetrics);

/// The last `kNGuardianHealthVolumeRows` rows of kGuardianHealthMetrics are the #7658 and #10475
/// cumulative
/// VOLUME rows (kMaxGuardianHealthVolumeCount bound, saturating sum, and NOT counted in
/// kGuardianHealthReportingGauge: an agent that reports only routine volume is not an agent with a
/// problem, the same exclusion the age rows carry). The static_assert below fails the build if a
/// row is appended after them or they are reordered, so this positional rule cannot silently drift.
inline constexpr std::size_t kNGuardianHealthVolumeRows = 3;
static_assert(kNGuardianHealthMetrics >= kNGuardianHealthVolumeRows);
static_assert(std::string_view{kGuardianHealthMetrics[kNGuardianHealthMetrics - 3].tag} ==
                      "yuzu.guardian_rules_skipped" &&
                  std::string_view{kGuardianHealthMetrics[kNGuardianHealthMetrics - 2].tag} ==
                      "yuzu.guardian_rules_rebuilt_unhealthy" &&
                  std::string_view{kGuardianHealthMetrics[kNGuardianHealthMetrics - 1].tag} ==
                      "yuzu.guardian_valve_forced_reapplies",
              "the last three rows of kGuardianHealthMetrics must be the #7658/#10475 volume rows; "
              "a row added after them would silently take the volume bound and the reporting "
              "exclusion");

[[nodiscard]] constexpr bool is_guardian_health_volume_row(std::size_t row) noexcept {
    return row >= kNGuardianHealthMetrics - kNGuardianHealthVolumeRows;
}

/// #5403, #4472: the AGE family - a SEPARATE, MAX-rollup table, same reasoning as
/// kGuardianJournalAgeMetrics (guardian_journal_fleet_tags.hpp). Not rows of the table above:
/// that one is pinned 1:1 to GuardianHealthStats (all uint64 cumulative counters, SUM), and an
/// age is not a counter - a fleet SUM of ages is meaningless, the question is "how long has
/// the WORST endpoint's Disarm (or compensating teardown) been pending". The op (MAX) lives in
/// the consumer, agent_registry.cpp, because the row struct has no op field. Name rule,
/// asserted by the pin test: gauge == "yuzu_fleet_" + tag minus its "yuzu." prefix + "_max".
/// The table is pinned 1:1 to the agent's GuardianHealthAgeStats (a sizeof static_assert in the
/// pin test), mirroring the journal sibling's GuardianJournalAgeStats pin.
///
/// EMISSION (writer: emit_guardian_health_age_tags over GuardianHealthAgeStats): each tag is ABSENT while the agent has none
/// pending and present, INCLUDING 0, while one is (0 = pending for less than one second). So
/// here, absent family = no retained agent reports one pending; a published 0 = at least one is
/// pending but young. The fleet gauge is NEVER a fabricated 0 for "none".
///
/// COVERAGE: not counted in yuzu_fleet_guardian_health_reporting (that meta's documented
/// meaning is the counter family), and no separate reporting meta ships for it. A value the
/// parse rejects IS counted in yuzu_fleet_guardian_health_tag_rejected. ATTRIBUTION (same
/// #2083-class caveat as the journal age family, and worse under MAX): one agent reporting a
/// plausible but wrong value below the 1e9 ceiling owns the fleet MAX, and no per-agent axis
/// exists to say which endpoint it is - find the endpoint first (query heartbeat tags).
/// No alert rule ships with this gauge; one needs fleet data to tune.
inline constexpr GuardianHealthMetric kGuardianHealthAgeMetrics[] = {
    {"yuzu.guardian_disarm_pending_age_seconds",
     "yuzu_fleet_guardian_disarm_pending_age_seconds_max",
     "Fleet MAX (worst endpoint) of the age in seconds of the oldest Spark Disarm claim still "
     "pending on an agent (#5403), floored to whole seconds. ABSENT means no retained agent "
     "reports a pending Disarm; it is never 0 for \"none\" (a published 0 means a Disarm is "
     "pending for under a second). A large value means a Disarm has been pending TOO LONG - "
     "it is not proof the backend call is hung, and nothing is released, popped or "
     "cancelled while it ages. While pending it holds its key; while its backend call is "
     "admitted and running it also holds an executor quota slot of its class and, if the call "
     "is blocked inside a mechanism, that mechanism type's engine lock (a Disarm retained after "
     "an admission refusal holds only its key, and the age includes such a retained Disarm). "
     "Recovery from a call that never returns is an agent restart, or --spark-disable (which "
     "takes effect at boot: restart the agent with the flag); a restart clears the stuck call, "
     "not necessarily its cause. NOT "
     "covered: a compensating disarm (see "
     "yuzu_fleet_guardian_compensation_pending_age_seconds_max), the direct disarm fallback "
     "outside a compensation, the agent's synchronous teardown fallback in its detach path, "
     "and inline-type teardown. A hang in that synchronous fallback also stalls the heartbeat "
     "thread's reads, so the agent goes stale and leaves the MAX: the gauge then reads ABSENT, "
     "indistinguishable from healthy. Re-statable gauge: it "
     "falls when the Disarm completes. A stale-evicted agent leaves the MAX, and a value that "
     "disappears cannot say whether the agent recovered, was evicted, or never held one. See "
     "yuzu_fleet_guardian_disarm_deadline_elapsed for the cumulative count of Disarms seen "
     "pending past 30 s. MONITOR-ONLY: no alert rule ships with it"},
    {"yuzu.guardian_compensation_pending_age_seconds",
     "yuzu_fleet_guardian_compensation_pending_age_seconds_max",
     "Fleet MAX (worst endpoint) of the age in seconds of the oldest compensating teardown "
     "still outstanding on an agent (#4472), floored to whole seconds and measured from the "
     "instant the compensation became owed (an arm result that nobody adopted: the rule was "
     "withdrawn or superseded while its arm was in flight and the arm still succeeded, or the "
     "commit threw; a young age on a healthy agent is normal), not from the original arm. "
     "ABSENT means no retained agent reports one outstanding; "
     "it is never 0 for \"none\" (a published 0 means one is outstanding for under a "
     "second). A large value means a teardown has been pending TOO LONG - it is not proof the "
     "backend call is hung, and nothing is released, popped or cancelled while it ages. While "
     "outstanding the claim stays its key's head (the key stays held; an asynchronous "
     "compensating disarm also holds an executor quota slot of its class only while its backend "
     "call runs, and the direct fallback holds no quota; if the call is blocked inside a "
     "mechanism, that mechanism type's engine lock stays held), and its generation is held, "
     "not acknowledged, so the server keeps re-pushing "
     "until the teardown finishes (at first about once per ~30 s heartbeat, backing off to "
     "once per 300 s; each push writes a guaranteed_state.reconcile audit row; the former bound on "
     "that hold, roughly 75 to 90 s (an estimate), no longer applies). A claim compensated a second time reports its "
     "age from its FIRST owed instant (accepted). "
     "Covers the asynchronous compensating disarm and the direct "
     "disarm fallback inside a compensation; NOT covered: a plain Disarm claim (see "
     "yuzu_fleet_guardian_disarm_pending_age_seconds_max), the agent's synchronous teardown "
     "fallback in its detach path (a hang there also stalls the heartbeat thread's reads, so "
     "the agent goes stale and the gauge reads ABSENT, indistinguishable from healthy), and "
     "inline-type teardown. Re-statable gauge: it falls when "
     "the teardown finishes. A stale-evicted agent leaves the MAX, and a value that "
     "disappears cannot say whether the agent recovered, was evicted, or never held one. See "
     "yuzu_fleet_guardian_compensation_deadline_elapsed for the cumulative count. "
     "MONITOR-ONLY: no alert rule ships with it"},
};

inline constexpr std::size_t kNGuardianHealthAgeMetrics = std::size(kGuardianHealthAgeMetrics);

// Meta-signals: about the ROLLUP, not part of the row table above. Same rationale as
// the guardian-journal pair - published on EVERY sweep including at 0, because they
// are server-owned counts that always have a true value, so a 0 is a measurement, not
// a fabrication.
//
// READ 0 CAREFULLY, same caveat as the journal reporting gauge: because the writer is
// SPARSE (a 0 counter emits no tag), `reporting` counts agents with at least one
// NON-ZERO health counter, not agents whose Guardian health pipeline is working. A live
// fleet with nothing currently errored/refreshed/demoted reads 0 legitimately.

/// Agents whose latest heartbeat carried at least one parseable
/// yuzu.guardian_unhealthy_*/guardian_priority_demoted/guardian_outbox_backpressure_drops/
/// guardian_legacy_sink_events_lost/guardian_legacy_sink_gap_rules/
/// guardian_legacy_sink_dropped_unwired/guardian_disarm_deadline_elapsed/
/// guardian_compensation_deadline_elapsed tag, guardian_fix_writes_stalled, one of the #11101
/// report-copy tags guardian_evicted/guardian_replay_stuck/guardian_unacked (the last is
/// nonzero on healthy agents), or any of the #5404 Spark claim-lifecycle tags (the
/// #5403 and #4472 pending-age tags and the three volume tags guardian_rules_skipped /
/// guardian_rules_rebuilt_unhealthy / guardian_valve_forced_reapplies do not count here: see
/// kGuardianHealthAgeMetrics and
/// is_guardian_health_volume_row; the #7658 fault trio is a separate count-of-agents family with
/// its own `_reporting{os}`).
inline constexpr const char* kGuardianHealthReportingGauge = "yuzu_fleet_guardian_health_reporting";
inline constexpr const char* kGuardianHealthReportingHelp =
    "Agents whose latest heartbeat carried at least one parseable "
    "yuzu.guardian_unhealthy_suppressed/refreshed, yuzu.guardian_priority_demoted, "
    "yuzu.guardian_outbox_backpressure_drops, yuzu.guardian_legacy_sink_events_lost, "
    "yuzu.guardian_legacy_sink_gap_rules, yuzu.guardian_legacy_sink_dropped_unwired "
    "(#4783), yuzu.guardian_disarm_deadline_elapsed (#5403), "
    "yuzu.guardian_compensation_deadline_elapsed (#4472), or any #5404 Spark "
    "claim-lifecycle tag in this table (yuzu.guardian_orphan_disarms_started through "
    "yuzu.guardian_ack_maint_exceptions), yuzu.guardian_fix_writes_stalled, or the #11101 "
    "yuzu.guardian_evicted, yuzu.guardian_replay_stuck and yuzu.guardian_unacked (the "
    "last is nonzero on healthy agents); the "
    "routine #7658 yuzu.guardian_rules_skipped / "
    "yuzu.guardian_rules_rebuilt_unhealthy and #10475 "
    "yuzu.guardian_valve_forced_reapplies volume tags and the "
    "yuzu.guardian_disarm_pending_age_seconds "
    "and yuzu.guardian_compensation_pending_age_seconds age tags do not count here - the "
    "coverage denominator for this "
    "family. Published every sweep INCLUDING 0, unlike the counters above. READ 0 "
    "CAREFULLY: because the writer is SPARSE (a 0 counter emits no tag), this counts "
    "agents with at least one NON-ZERO counter, not agents whose Guardian health "
    "pipeline is working - a live fleet with nothing currently errored/refreshed/"
    "demoted/backpressured reads 0 legitimately";

/// Health tags that were PRESENT on a heartbeat but failed the forged-value parse.
inline constexpr const char* kGuardianHealthTagRejectedGauge =
    "yuzu_fleet_guardian_health_tag_rejected";
inline constexpr const char* kGuardianHealthTagRejectedHelp =
    "Guardian health tags PRESENT on a heartbeat this sweep but rejected by the "
    "forged-value parse (non-numeric, negative, over 10 digits, or above the "
    "1000000000 plausibility ceiling; the three cumulative volume rows (#7658, #10475) instead reject "
    "over 16 digits or above 9007199254740991), including the #5403 pending-Disarm and #4472 "
    "compensation age tags. "
    "An EMPTY value is skipped before the parse and is NOT counted here (the agent never writes "
    "one, so it can only come from a hand-forged heartbeat). Published every "
    "sweep INCLUDING 0. Without it a rejected "
    "value is a SILENT drop: if the rejected agent were the only reporter, its family "
    "goes absent and absent reads as clean. > 0 means some agent is shipping malformed "
    "Guardian health telemetry - investigate that agent, and re-check the ceiling "
    "before raising it";

// ---- #7658: the Spark runtime catch-counter fault trio, a COUNT OF AGENTS (its own table) ----
//
// NOT rows of kGuardianHealthMetrics: that table is pinned 1:1 to the agent's GuardianHealthStats
// (sparse uint64 counters, SUM). These three are should-stay-0 fault counters, and a fleet SUM of
// per-process counters that reset on restart has no churn-robust alert form and cannot be read
// as "how many endpoints". The shape is the dedup family's (dedup_fleet_tags.hpp) with two
// differences: a count row is OMITTED for an `os` whose `_reporting` is 0 (dedup publishes its
// counts every sweep), and the denominator is the presence row (row 0) read together with both
// siblings, not "any parseable row". They live in the agent's GuardianSparkFaultStats, pinned to
// THIS table by a sizeof static_assert in tests/unit/server/test_guardian_health_fleet_tags.cpp.
//
// EMISSION (writer: emit_guardian_spark_fault_tags): ALL THREE tags ship INCLUDING 0 while the
// agent's Spark path is live (prefer_spark_ true with a wired runtime) and NOTHING otherwise. The
// emitter builds all three values first and inserts the presence tag (row 0) LAST, so a throw can
// leave siblings without the presence tag but never the presence tag without its siblings. An agent
// that predates the export, or runs the legacy path (every released agent today), ships none and is
// simply not measured.
//
// MEASURED (the denominator): an agent is counted in `_reporting{os}` and in the count rows ONLY
// if the presence tag (row kGuardianSparkFaultPresenceIndex) parsed AND both sibling tags are
// present. Per agent, per sweep:
//   - none of the three present: skipped (not measured, not rejected);
//   - any present but the set is not measured (presence absent or refused, or a sibling absent):
//     counted once in `_tag_rejected{os}`, NOT in `_reporting`, in no count. A half-written or
//     forged set is a loud rejection, never a clean 0 for a counter nobody sent;
//   - measured, but a sibling VALUE refused: counted once in `_tag_rejected` AND in `_reporting`;
//     its valid rows still count, the refused row does not (never clamped).
// So a count never exceeds `_reporting` for the same `os`.
//
// STRICT, BY DESIGN: "measured" requires exactly kNGuardianSparkFaultMetrics (3) tags present. So
// ADDING A FOURTH fault row is a wire-breaking change for deployed agents: every agent that still
// ships three tags would read as a partial set and land in `_tag_rejected`, never `_reporting`.
// Roll the agents first (so the fleet ships four before the server counts four), or version the
// trio (a new presence tag), never widen this table in a server-first release.
//
// PUBLISH CONTRACT, per `os`: for every `os` the sweep saw, `_reporting{os}` and
// `_tag_rejected{os}` publish every sweep INCLUDING 0. A count row publishes (including 0) for an
// `os` only where
// `_reporting{os}` is above 0, and is ABSENT elsewhere: an OS with no measured agent has no count
// series, so no series means "not measured", never "clean". All five families carry the `os` label
// (the closed normalize_os set: windows, linux, darwin, other, unknown, so agent bytes never reach
// a label) and are cleared immediately before they are republished, inside the one sweep hold.
//
// SEMANTICS: each count is "agents whose value is above 0 since THAT AGENT'S last restart", not a
// current condition (the runtime counters latch for the process). Per core replica (sum across
// replicas), over the agents with a heartbeat in the last 90 s. An agent that fails over between
// replicas can be counted by two replicas for up to 90 s (the old one's heartbeat has not aged
// out yet), so a cross-replica sum can briefly double-count it. No per-agent axis; no alert
// reads these (docs/observability-conventions.md records why).
//
// Name rule, asserted by the pin test: gauge == "yuzu_fleet_agents_" + the tag with its "yuzu."
// prefix stripped. The two meta gauges are named ..._spark_fault_reporting /
// ..._spark_fault_tag_rejected (the family qualifier keeps them from being read as fleet-wide
// Guardian meta). HELP text is 7-bit ASCII (scripts/ci/check-metrics-help-ascii.sh).
inline constexpr GuardianHealthMetric kGuardianSparkFaultMetrics[] = {
    {"yuzu.guardian_health_probe_failures", "yuzu_fleet_agents_guardian_health_probe_failures",
     "Agents that had their Spark runtime's backend health query throw at least once while a "
     "push (or the boot re-arm) was deciding whether to keep a rule, since that agent's last "
     "restart, not "
     "currently "
     "(heartbeat tag yuzu.guardian_health_probe_failures > 0, #7658). The affected rule was "
     "treated as not healthy and rebuilt although it may have been fine (tallied health_unknown "
     "on the agent's rebuild line, which has other causes too); the throw itself is not logged. "
     "A latched count for the life of the agent process: an agent leaves it when it restarts, when "
     "it has no "
     "heartbeat for more than 90 s, or when a later heartbeat no longer carries a valid, complete "
     "fault tag set. Counts "
     "only agents counted in yuzu_fleet_agents_guardian_spark_fault_reporting for the same os, "
     "published "
     "every sweep including 0 where that is above 0. Per core replica (sum across replicas). An "
     "agent that fails over can be counted by "
     "two replicas for up to 90 s. No per-agent axis: the gauge names no agent. No alert reads it"},
    {"yuzu.guardian_sweep_snapshot_failures", "yuzu_fleet_agents_guardian_sweep_snapshot_failures",
     "Agents that had their Spark key-health sweep fail at least once to take its snapshot of "
     "the armed keys (any exception, in practice an allocation failure), since that agent's last "
     "restart, not currently "
     "(heartbeat tag yuzu.guardian_sweep_snapshot_failures > 0, #7658). The sweep was skipped for "
     "that one call and nothing else changed: a dead key was not reported on that poll tick, or "
     "a push's kept rules were not refreshed from the backend; a later push or poll tick repairs "
     "it, so a nonzero value is a memory-pressure hint more than an outage. A latched count for "
     "the life of the agent process: an agent leaves it when it restarts, when it has no "
     "heartbeat for more than 90 s, or when a later heartbeat no longer carries a valid, complete "
     "fault tag set. Counts only agents counted in "
     "yuzu_fleet_agents_guardian_spark_fault_reporting for the same os, published every sweep "
     "including 0 "
     "where that is above 0. Per core replica (sum across replicas). An agent that fails over can "
     "be counted by "
     "two replicas for up to 90 s. No per-agent axis: the "
     "gauge names no agent. No alert reads it"},
    {"yuzu.guardian_sweep_health_query_failures",
     "yuzu_fleet_agents_guardian_sweep_health_query_failures",
     "Agents that had the backend health query throw for at least one key during a Spark "
     "key-health sweep, since that agent's last restart, not currently (heartbeat tag "
     "yuzu.guardian_sweep_health_query_failures > 0, #7658). The key counted as unhealthy for "
     "that sweep (a push's scoped detach tore its rules down and re-armed them) or was ignored by "
     "the poll backstop (not reported dead on that tick). A latched count for the life of the "
     "agent process: an agent leaves it when it restarts, when it has no "
     "heartbeat for more than 90 s, or when a later heartbeat no longer carries a valid, complete "
     "fault tag set. Counts only agents counted in "
     "yuzu_fleet_agents_guardian_spark_fault_reporting for the same os, published every sweep "
     "including 0 "
     "where that is above 0. Per core replica (sum across replicas). An agent that fails over can "
     "be counted by "
     "two replicas for up to 90 s. No per-agent axis: the "
     "gauge names no agent. No alert reads it"},
};

inline constexpr std::size_t kNGuardianSparkFaultMetrics = std::size(kGuardianSparkFaultMetrics);

/// Row 0 is the PRESENCE tag: every Spark-path agent ships it (0 included), and the emitter writes
/// it LAST, so a valid presence tag together with both siblings is "this agent is measured". A
/// count is only taken from such an agent (see the MEASURED rule above).
inline constexpr std::size_t kGuardianSparkFaultPresenceIndex = 0;
static_assert(kGuardianSparkFaultPresenceIndex < kNGuardianSparkFaultMetrics,
              "the presence row must exist in the table");

/// The one label on all five families below. Its VALUES come from the server's normalize_os
/// allowlist (windows, linux, darwin, other, unknown), never from agent bytes.
inline constexpr const char* kGuardianSparkFaultLabelOs = "os";

inline constexpr const char* kGuardianSparkFaultReportingGauge =
    "yuzu_fleet_agents_guardian_spark_fault_reporting";
inline constexpr const char* kGuardianSparkFaultReportingHelp =
    "Agents of that os with a heartbeat in the last 90 s whose latest heartbeat carried a valid "
    "yuzu.guardian_health_probe_failures tag AND both other yuzu.guardian_*_failures fault tags, "
    "i.e. the Spark-path agents the yuzu_fleet_agents_guardian_*_failures counts are measuring "
    "(#7658). An agent that predates the tags, runs with prefer_spark off (every released agent "
    "today), or sent a partial set (the presence tag missing or invalid, or either sibling "
    "missing) is not counted here; an agent whose set is complete but has a sibling VALUE the "
    "server refused IS counted here (and in the tag_rejected gauge), with the refused row left "
    "out of its count. So a 0 in those counts is "
    "only reassuring when this is non-zero and close to the number of Spark-path agents you "
    "expect. Per core replica (sum across replicas). An agent that fails over between "
    "replicas can be counted by two replicas for up to 90 s, so a sum can briefly "
    "double-count it. Published every sweep including 0, for each os the sweep saw";
inline constexpr const char* kGuardianSparkFaultTagRejectedGauge =
    "yuzu_fleet_agents_guardian_spark_fault_tag_rejected";
inline constexpr const char* kGuardianSparkFaultTagRejectedHelp =
    "Agents of that os whose latest heartbeat carried at least one of the three "
    "yuzu.guardian_*_failures Spark fault tags but not a valid, complete set: a value the server "
    "rejected (non-numeric, empty, negative, longer than 10 digits, or above the 1000000000 "
    "plausibility ceiling), or the presence tag yuzu.guardian_health_probe_failures missing, or "
    "one "
    "of the other two missing (#7658). A rejected value is dropped, never clamped, and an agent "
    "is counted once however many of its tags are bad; an agent whose set is partial, or whose "
    "presence tag was rejected, is counted in none of the yuzu_fleet_agents_guardian_*_failures "
    "counts and not in yuzu_fleet_agents_guardian_spark_fault_reporting. >0 means an agent is "
    "sending malformed, partial or forged fault telemetry. Per core replica (sum across "
    "replicas). Published every sweep including 0, for each os the sweep saw";

/// Max digits accepted before the value is rejected unread. Checked FIRST in the parse
/// so an implausible token is refused in O(1) without being scanned - runs under
/// AgentHealthStore::mu_, the same lock heartbeat ingest and every dashboard/REST fleet
/// read take, once per table row per agent per sweep (the tables, not this comment, say
/// how many rows).
inline constexpr std::size_t kMaxHealthTokenDigits = 10;

namespace detail_pow10_health {
inline constexpr unsigned long long pow10(std::size_t n) {
    unsigned long long v = 1;
    for (std::size_t i = 0; i < n; ++i)
        v *= 10ULL;
    return v;
}
} // namespace detail_pow10_health

// Bind the digit gate to the plausibility ceiling in BOTH directions - same rationale
// as the journal family's identical assert.
static_assert(kMaxPlausibleGuardianHealthCount <
                  detail_pow10_health::pow10(kMaxHealthTokenDigits),
              "kMaxPlausibleGuardianHealthCount no longer fits in kMaxHealthTokenDigits "
              "digits - the length gate in parse_guardian_health_count would reject "
              "legitimate values before the ceiling ever applies. Adjust both together.");

/// Forged-value-safe parse of an agent-supplied Guardian health tag value. Full-token,
/// non-negative integer parse only; empty / garbage / signed / overflow / implausible
/// -> nullopt, which the caller MUST treat as "did not report", never as 0.
inline std::optional<double> parse_guardian_health_count(std::string_view s) {
    if (s.empty() || s.size() > kMaxHealthTokenDigits)
        return std::nullopt;
    unsigned long long v = 0;
    const char* begin = s.data();
    const char* end = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(begin, end, v);
    if (ec != std::errc{} || ptr != end)
        return std::nullopt;
    if (v > kMaxPlausibleGuardianHealthCount)
        return std::nullopt; // implausible -> "did not report", never poison the sum
    return static_cast<double>(v);
}

static_assert(kMaxGuardianHealthVolumeCount <
                      detail_pow10_health::pow10(kMaxHealthVolumeTokenDigits) &&
                  kMaxGuardianHealthVolumeCount >=
                      detail_pow10_health::pow10(kMaxHealthVolumeTokenDigits - 1),
              "kMaxGuardianHealthVolumeCount no longer has exactly kMaxHealthVolumeTokenDigits "
              "digits - adjust both together.");

/// The volume-row counterpart of parse_guardian_health_count: same full-token, digits-only,
/// never-clamped parse, with the volume bound (at most kMaxHealthVolumeTokenDigits digits, at most
/// kMaxGuardianHealthVolumeCount). nullopt means "did not report", never 0.
inline std::optional<double> parse_guardian_health_volume_count(std::string_view s) {
    if (s.empty() || s.size() > kMaxHealthVolumeTokenDigits)
        return std::nullopt;
    unsigned long long v = 0;
    const char* begin = s.data();
    const char* end = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(begin, end, v);
    if (ec != std::errc{} || ptr != end)
        return std::nullopt;
    if (v > kMaxGuardianHealthVolumeCount)
        return std::nullopt;
    return static_cast<double>(v);
}

/// Fleet-sum accumulate for a volume row: saturates at kMaxGuardianHealthVolumeCount, so the sum
/// is monotonic in the agent set and never exceeds what a double gauge holds exactly.
[[nodiscard]] inline double add_guardian_health_volume(double acc, double v) noexcept {
    const double cap = static_cast<double>(kMaxGuardianHealthVolumeCount);
    const double sum = acc + v;
    return sum > cap ? cap : sum;
}

/// Verdict for one agent's value against one row of kGuardianSparkFaultMetrics.
enum class GuardianSparkFaultVerdict {
    kRejected, ///< malformed / forged / empty: counted once in tag_rejected, contributes to nothing
    kNotCounted, ///< a valid 0: measured clean, not in the count
    kCounted,    ///< a valid value above 0: the agent is in the count
};

/// Classify one PRESENT tag value. Same strict parse as every other health tag
/// (parse_guardian_health_count: digits only, at most kMaxHealthTokenDigits characters, at most
/// kMaxPlausibleGuardianHealthCount, never clamped). An EMPTY value is REJECTED here (the agent
/// writes std::to_string and never an empty string, so it can only be a hand-forged heartbeat,
/// and this family has no sparse "empty means nothing to report" reading). An ABSENT tag never
/// reaches this function: the caller skips it.
[[nodiscard]] inline GuardianSparkFaultVerdict
classify_guardian_spark_fault_value(std::string_view raw) {
    const auto v = parse_guardian_health_count(raw);
    if (!v)
        return GuardianSparkFaultVerdict::kRejected;
    return *v > 0.0 ? GuardianSparkFaultVerdict::kCounted : GuardianSparkFaultVerdict::kNotCounted;
}

} // namespace yuzu::server::detail
