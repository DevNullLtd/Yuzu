#pragma once

/**
 * guardian_engine.hpp — Agent-side engine for the Yuzu Guardian (Guaranteed
 * State) policy loop. See docs/yuzu-guardian-design-v1.1.md.
 *
 * The engine accepts push_rules / get_status commands over the `__guard__`
 * dispatch hook, persists rule state into the agent's KvStore under the
 * reserved namespace "__guardian__", and arms one on-box IGuard per enabled
 * rule (File / Registry / Windows-Service / systemd). ADR-0021 rung 7 wires an
 * alternate SparkEngine-backed detection path (GuardianSparkRuntime,
 * guardian_spark_runtime.hpp) alongside the legacy IGuard path; a per-rule
 * reconcile op selects exactly one, never both.
 *
 * Two-phase startup (design §4 — pre-login activation):
 *   start_local()        — open persistent state, load cached rules;
 *                          safe to call before the Register RPC.
 *   sync_with_server()   — mark the engine network-connected; a future PR
 *                          will drain the buffered-event queue here.
 */

#include <yuzu/plugin.h>

#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <yuzu/agent/kv_store.hpp> // kKvStoreStopBusyTimeout (#5604)
#include <yuzu/agent/guard.hpp>  // IGuard, GuardDrift (guard abstraction)
#include <yuzu/agent/guardian_preserved_tally.hpp> // #4415: per-full_sync skipped-rule record
#include <yuzu/agent/guardian_rebuild_tally.hpp> // #5719: per-full_sync rebuild-reason record
#include <yuzu/agent/spark.hpp> // SparkType (for the classify() capability set)

namespace yuzu::agent {
class KvStore;
}

namespace yuzu::guardian::v1 {
class GuaranteedStatePush;
class GuaranteedStateRule;
class GuaranteedStateStatus;
class GuaranteedStateEvent;
} // namespace yuzu::guardian::v1

namespace yuzu::agent::v1 {
class CommandRequest;
} // namespace yuzu::agent::v1

// Forward-declared rather than #include-d: these live under agents/core/src/
// (agent-internal implementation headers), and no header under
// agents/core/include/yuzu/agent/ has ever crossed that boundary - this stays
// consistent. Only used here as std::function<SendResult(const OutboxEntry&)> /
// std::function<LegacySendOutcome(const GuaranteedStateEvent&)> (EventSink, #4783)
// parameter types, which do not need complete types to declare (only to call) -
// an enum class with a fixed underlying type is itself a complete type once
// forward-declared this way, so LegacySendOutcome can appear by value in EventSink.
namespace yuzu::agent {
class SparkEngine;
class GuardianSparkRuntime;
class GuardianArmAckLedger;
class ConvergenceScheduler;
class GuardianOutboxDrainWorker;
class GuardianLifecycleJournal;
class GuardianBaselinePersister;
struct GuardianJournalStats;
struct GuardianJournalAgeStats;
struct GuardianArmStats;
struct GuardianHealthStats;
struct GuardianSparkFaultStats;
struct GuardianSparkFixStats;
class GuardianStateReader;
class GuardianSparkEngineBackend;
class GuardianLegacySinkExecutor;
class GuardianFixCoordinator;
class IFixActions;
struct GuardianEmitSeqSource;
struct OutboxEntry;
enum class SendResult;
enum class LegacySendOutcome : std::uint8_t;
} // namespace yuzu::agent

namespace yuzu::agent {

// Whether GuardianEngine::WorkerHostileMutex actually ENFORCES (aborts) rather than
// compiling away. Defined here, not in the .cpp, so a test can skip instead of hanging on a
// build where the guard is absent: without it a violating worker deadlocks, which to a test
// harness is indistinguishable from a hang.
#if defined(__has_feature)
#  if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
#    define YUZU_WORKER_MUTEX_GUARD 1
#  endif
#endif
#if !defined(NDEBUG) || defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__) || \
    defined(YUZU_FORCE_WORKER_MUTEX_GUARD)
#  define YUZU_WORKER_MUTEX_GUARD 1
#endif

/// True iff taking GuardianEngine::mtx_ on a thread stop() joins, or on a detached
/// GuardianIoExecutor worker (rung 9c R5.1), aborts the process.
[[nodiscard]] constexpr bool worker_mutex_guard_enabled() noexcept {
#ifdef YUZU_WORKER_MUTEX_GUARD
    return true;
#else
    return false;
#endif
}

/// Result of dispatching a `__guard__` command. The caller (agent.cpp)
/// converts this into a CommandResponse on the bidi stream.
struct GuardianDispatchResult {
    int exit_code{0};                 ///< 0 = success, non-zero = failure
    std::string output;               ///< payload — serialized proto on success, error detail otherwise
    std::string content_type;         ///< "proto" for SerializeAsString output, "text" otherwise
};

/// Engine lifecycle and dispatch surface. PR 2 scope: persist rules,
/// answer status queries, ignore everything else. Thread-safe — the
/// internal mutex serialises apply_rules / dispatch / get_status.
class YUZU_EXPORT GuardianEngine {
public:
    /// The immutable, set-once outcome of wire_spark_engine() - never a
    /// mutable runtime toggle (rung 7: Sol's rev-1 review explicitly rejected
    /// a test-only mutable setter for the spark-vs-legacy decision; this is a
    /// constructor-time parameter instead, see `prefer_spark` below).
    ///   Unwired       - wire_spark_engine() has not yet run (the member-
    ///                   initializer default). A programming fault if
    ///                   reconcile ever observes it with prefer_spark true -
    ///                   NEVER silently falls back to legacy.
    ///   SparkDisabled - --spark-disable: a deliberate kill-switch. Legacy is
    ///                   the CORRECT, expected path here, not a fallback.
    ///   SparkFailed   - spark_engine_ failed to boot, OR this engine's own
    ///                   wiring sequence failed after that (consumer
    ///                   registration, scheduler start). NEVER falls back to
    ///                   legacy - a failure must be visible (errored via
    ///                   get_status()'s existing fail-closed behaviour), not
    ///                   silently absorbed (the mutual-exclusion invariant).
    ///   Available     - the spark path is wired and could run: spark_runtime_ is
    ///                   live and the reconcile op classifies per-rule from here.
    ///                   The convergence scheduler + drain worker are CONSTRUCTED
    ///                   but STARTED only when prefer_spark_ is set (rung 7.7b) -
    ///                   at prefer_spark_=false nothing places on spark, so their
    ///                   threads would be pure overhead; see wire_spark_engine().
    enum class SparkAvailability { Unwired, SparkDisabled, SparkFailed, Available };

    /// The KvStore pointer may be null at construction (e.g. KV open
    /// failed). All subsequent methods degrade to soft failures with
    /// error strings rather than crashing — matches the agent's
    /// existing "KV unavailable is a warning, not a fatal" posture.
    ///
    /// `prefer_spark`: whether the reconcile op ATTEMPTS the spark path at
    /// all when wire_spark_engine() later reports Available. IMMUTABLE for
    /// this object's lifetime (a constructor parameter, not a setter) - rung
    /// 7 ships with every production agent.cpp call site passing the literal
    /// `false` (legacy stays the observable default); rung 12's "default
    /// flip" changes that one literal. Tests pass `true` to exercise the
    /// spark path.
    ///
    /// `boot_epoch` (UP-14): the high half of the (boot_epoch, emit_seq) event-order pair,
    /// claimed once at agent boot by claim_guardian_boot_epoch() (guardian_boot_epoch.hpp)
    /// and passed in so this constructor stays I/O-free. 0 (the default, and what every
    /// test using the 2- or 3-argument form gets) means "unordered": events still draw an
    /// emit_seq internally but the wire carries 0/0 (a server that compares the pair
    /// ignores a 0/0 pair and keeps ordering by the census ordering key).
    GuardianEngine(KvStore* kv, std::string agent_id, bool prefer_spark = false,
                   std::uint64_t boot_epoch = 0);
    ~GuardianEngine();

    GuardianEngine(const GuardianEngine&) = delete;
    GuardianEngine& operator=(const GuardianEngine&) = delete;

    /// Phase 1 startup (pre-network). Loads cached rules from KvStore
    /// into the in-memory count cache so get_status() is cheap.
    ///
    /// #4783 Gate 4 UP-3/UP-4: also restores legacy_sink_executor_'s loss
    /// ledger (counters + open-gap snapshots) from a prior process, if one was
    /// persisted (see legacy_sink_kick()/stop()) - STRICTLY BEFORE the rule
    /// re-arm loop below, so a restored gap is already visible before the
    /// first guard thread (or the first post-boot legacy_sink_kick()) can
    /// reach the executor. An absent/malformed/schema-mismatched record
    /// self-heals (logged, skipped, boot proceeds) - same posture as a
    /// corrupt/absent #4021 baseline record.
    std::expected<void, std::string> start_local();

    /// Phase 2 startup (post-Register). No-op in PR 2 — PR 4 uses this
    /// to drain a buffered-events queue over the command stream.
    void sync_with_server();

    /// Periodic durable-journal maintenance, driven by the agent heartbeat (item 7 PR-Ag).
    /// SINGLE-PHASE since C0 (#2298 gate 1): under mtx_, retry any persist a prior write left
    /// pending - this is what makes a failed write self-heal with NO new push/reconnect (Sol
    /// BLOCKER-4). Retention prune + replay paging (the old off-mtx_ phase 2) moved to the
    /// drain worker so neither can stall the heartbeat on a contended KvStore.
    /// prefer_spark_-gated; a no-op after stop(). Safe to call every heartbeat.
    void journal_maintenance_tick();

    /// #4783 commit 4: legacy-sink loss VISIBILITY, driven by the agent heartbeat
    /// alongside journal_maintenance_tick() above but DELIBERATELY NOT sharing its
    /// gate — journal_maintenance_tick() no-ops when `!prefer_spark_` (it drives
    /// spark-only maintenance passes), whereas legacy_sink_executor_ is the LIVE
    /// production path regardless of the flip (prefer_spark_ defaults false; see
    /// the Spark row in routed-concerns.md), so its own loss-repair path MUST run
    /// unconditionally. Not gated behind mtx_ either: (1) legacy_sink_executor_->
    /// kick() relaunches a stranded worker and observes a quiet-queue stall, using
    /// only the executor's own internal lock; (2) gap repair — for up to
    /// kMaxGapRepairsPerKick sticky integrity gaps (gapped_rules_needing_repair())
    /// not already mid-repair (GapRecord::repair_seq != 0), synthesizes a
    /// guard.unhealthy report (kLegacySinkDeliveryGapDetail, a fixed short
    /// constant) via emit_guard_event(..., is_gap_repair=true, gap.last_lost) —
    /// which itself takes only sink_mtx_, then the executor's own lock, exactly
    /// like a real guard's own emission, EXCEPT this call also passes the gap's
    /// `last_lost` as the event's timestamp override (#4783 follow-up review,
    /// part (c) — never the kick's own wall-clock `now`; a real verdict delivered
    /// between two losses is legitimately older than the SECOND loss and should
    /// still be overwritten by a repair covering that second loss, which stamping
    /// with `now` instead of `last_lost` would otherwise let a stale repair overwrite
    /// a NEWER, already-delivered real verdict through the server's own
    /// census ordering key; the executor's own seq-guarded clearing and
    /// dequeue-time supersession check are the agent-side stale-repair defence, see
    /// guardian_legacy_sink_executor.hpp's class doc comment). The server's
    /// census goes fail-closed (errored) for a gapped rule until either the
    /// repair is confirmed delivered or the rule's next real verdict clears it
    /// (today the verdict with the later census ordering key, and with the later pair once
    /// the server compares it; D11's "first verdict clears" semantics,
    /// docs/spark-legacy-delta-registry.md); locally, the executor's
    /// own gap ledger can ALSO be cleared by that same next real verdict, before
    /// any repair for it is ever dispatched — see
    /// guardian_legacy_sink_executor.hpp's SEQ-GUARDED CLEARING section. noexcept:
    /// runs on the bare heartbeat thread (agent.cpp), same posture as
    /// journal_maintenance_tick()'s own firewalling.
    ///
    /// #4783 Gate 4 UP-3/UP-4: AFTER the repair-dispatch loop above (own
    /// try/catch), also persists legacy_sink_executor_'s loss ledger
    /// (counters + open-gap snapshots - GuardianLegacySinkExecutor::Snapshot)
    /// to KvStore whenever its change_gen has moved since the last successful
    /// write (legacy_sink_last_persisted_gen_) — a small, restart-durable
    /// marker, NOT a durable spool of the lost events themselves (see
    /// guardian_legacy_sink_executor.hpp's "Known limitations" doc comment).
    /// This is what keeps `yuzu_fleet_guardian_legacy_sink_gap_rules` from
    /// reading as "resolved" after a mid-outage agent restart the same way a
    /// genuine repair would (UP-3), and keeps `events_lost` monotonic across
    /// one (UP-4's restart-durability half - see start_local()/stop() below
    /// for the read/final-write sides of this same mechanism).
    ///
    /// #4783 Gate 8 re-review: the snapshot/decide/persist/record-gen
    /// sequence below runs under legacy_sink_persist_mu_ (own doc comment
    /// near that member) for its ENTIRE span, not just the KV write - stop()'s
    /// own final persist (see stop()'s doc comment) takes the same lock for
    /// its own entire span, so the two call sites can never interleave a
    /// stale snapshot from one against a fresher write from the other. See
    /// that member's doc comment for the lost-update race this closes.
    void legacy_sink_kick() noexcept;

    /// Ask for a prompt durable-journal replay into the send window (item 7 PR-Ag). Since C0
    /// (#2298 gate 1) this KICKS the drain worker rather than paging inline: it takes mtx_
    /// briefly, then notifies. The reconnect thread therefore never touches the KvStore.
    /// prefer_spark_-gated; a no-op after stop() and before the worker is wired.
    /// Called from the reconnect hook, after set_event_sink.
    void page_journal();

    /// A snapshot of the durable-journal integrity + activity counters (item 7 PR-Ag §8),
    /// assembled from the runtime (staging) + the journal component. The agent heartbeat
    /// emits these SPARSELY (only non-zero) via emit_guardian_journal_heartbeat_tags. All
    /// zero when prefer_spark is off / the journal is quiescent.
    [[nodiscard]] GuardianJournalStats journal_stats() const;

    /// The journal AGE gauges (flip item 6 + #2364 step-1), emitted via
    /// emit_guardian_journal_age_tags. Returns nullopt while the ages are meaningless:
    /// prefer_spark off (spark dormant - the counters-are-zero trick does NOT extend to
    /// ages, where 0 is a real reading, so dormancy must be an ABSENCE), no drain worker,
    /// or a worker that has not completed start() (stamps still 0). This gate is inside the
    /// engine because prefer_spark_ is deliberately not exposed; the heartbeat just forwards
    /// whatever this returns.
    [[nodiscard]] std::optional<GuardianJournalAgeStats> journal_age_stats() const;

    /// rung 9c PR-3: a re-statable snapshot of the ack ledger's CURRENT
    /// application (yuzu.guardian_arm_pending / yuzu.guardian_arm_failed - see
    /// guardian_arm_heartbeat.hpp's GuardianArmStats for the field semantics and
    /// emit_guardian_arm_heartbeat_tags for the emission posture). Returns nullopt
    /// while the signal is dormant: `prefer_spark_` false, the engine stopped, Spark
    /// itself unavailable (Unwired/SparkFailed/SparkDisabled), or the ledger has no
    /// current application yet.
    ///
    /// ALL FOUR conditions are LOAD-BEARING, not belt-and-braces (Check A,
    /// ~/.claude/plans/spark-rung9c-pr3-telemetry-KICKOFF-v2.md Decision 1;
    /// governance fix, adversarial review CODEX-1/K1 - the original shipped gate
    /// checked only `prefer_spark_`, silently emitting a false-present-healthy
    /// {0,0} pair whenever Spark was stopped or unavailable while prefer_spark_
    /// stayed true, which is the READIEST state at cutover for exactly this to
    /// matter): unlike journal_age_stats() above, whose dormancy the drain-worker's
    /// own zero-timestamp check would eventually catch even without the flag,
    /// ack_ledger_->arm_stats() alone cannot tell "spark dormant" from "spark live,
    /// currently clean" - GuardianEngine::apply_rules() calls
    /// GuardianArmAckLedger::begin_*_application() UNCONDITIONALLY on every push,
    /// regardless of prefer_spark_, so a legacy (non-spark) agent has a live,
    /// empty Application (pending={}, resolved_failed=0) exactly like a spark
    /// agent with nothing currently pending or failed - the ledger's own
    /// arm_stats() now separately returns nullopt only when there is genuinely NO
    /// current application (see guardian_arm_ack.hpp), which is a DIFFERENT
    /// absence reason than any of the three engine-level ones above and must stay
    /// additive to them, not a substitute. Reading `prefer_spark_` alone as
    /// sufficient - or `current_ != nullptr` as sufficient - would each make some
    /// reachable agent state emit arm_pending=0/arm_failed=0 - read by a fleet
    /// consumer as "spark arming, healthy" - when nothing is actually being
    /// observed. This four-way check is what prevents that in every reachable
    /// state, not just the one that happens to be live in every released agent
    /// today.
    [[nodiscard]] std::optional<GuardianArmStats> arm_stats() const;

    /// rung 9c PR-3 (Decision 3, Option B): the arm/disarm executor's cumulative
    /// physical-ceiling refusal count (R5.1's CeilingExhausted;
    /// GuardianSparkRuntime::io_ceiling_rejections()), surfaced as
    /// yuzu.guardian_io_arm_disarm_rejected_ceiling. A plain monitor-only
    /// counter, zero when dormant or simply never hit - unlike arm_stats() above
    /// this needs no prefer_spark_ dormancy gate: a zero count is equally
    /// truthful whether spark is dormant or has just never hit the ceiling, so
    /// there is no "always-present empty state" trap to gate around here. Zero
    /// when prefer_spark is off / no runtime, matching
    /// outbox_backpressure_drops()'s own shape.
    [[nodiscard]] std::uint64_t io_ceiling_rejections() const;
    /// #10874: the arm/disarm executor's capacity refusals (attempts) by I/O class,
    /// indexed File, Registry, Service; all zero when no runtime is wired. Surfaced as
    /// the yuzu.guardian_io_<class>_{arm,disarm}_rejected_capacity tags.
    [[nodiscard]] std::array<std::uint64_t, 3> io_arm_capacity_refusals() const;
    [[nodiscard]] std::array<std::uint64_t, 3> io_disarm_capacity_refusals() const;

    /// #4045: cumulative-since-boot count of the channels by which a Spark baseline capture
    /// failed to reach (or may not reach) the #4021 KV record: failed persist passes (one per
    /// pass, however many of its writes failed), throws firewalled around a pass (engine
    /// and drain worker), staging attempts that failed (an allocation failure, once per
    /// attempt) or displaced a capture (a retarget that replaced a still-unpersisted capture;
    /// GuardianSparkRuntime::staged_baseline_drops), and passes that found a capture staged
    /// with no KV store to write it to (defence in depth: production cannot reach it, because
    /// an engine without a store arms no rule, so nothing is staged). A stop-time shortfall
    /// that is not a failed write (a stop flush ran out of wall budget, which a later stop()
    /// call may make up, or was skipped because it started late AND there was evidence of a
    /// slow store) is logged, NOT counted here. A capture that could not be staged again at stop IS
    /// counted (per failed attempt, like any staging failure) and logged, but the count dies
    /// with the exiting process, so the log line is the evidence; the same holds for a flush cut
    /// short by a firewalled throw (counted in the persister's firewalled-exception count, and
    /// logged). A stop cut off by the shutdown watchdog leaves not even a log line (exit
    /// code 4). Zero while
    /// healthy, quiescent, or inert (prefer_spark off). Surfaced SPARSELY as
    /// `yuzu.guardian_baseline_persist_failures` via emit_guardian_baseline_persist_heartbeat_tags.
    /// Spark path ONLY: a legacy FileGuard persist failure is logged, not counted. Because it
    /// is cumulative, a non-zero value says a failure or loss HAPPENED in this process, not
    /// that one is still open; a failed capture stays staged and is retried (a crash, a
    /// displaced capture, and a stop-time failure or skip that no later stop() call makes up
    /// lose one), and the rule keeps enforcing on its in-memory baseline meanwhile.
    /// This accessor takes no lock (atomics only, never mtx_). The heartbeat thread's other
    /// GuardianEngine getters (policy_generation(), journal_stats(), ...) DO take mtx_, so the
    /// tick as a whole can still wait behind apply_rules; only this read cannot.
    [[nodiscard]] std::uint64_t baseline_persist_failures() const;
    /// #5605: the number of Spark baseline-on-arm captures CURRENTLY staged on this agent and not
    /// yet written to its local KV baseline record (the persister's pending_captures(), the
    /// runtime's staging-map size mirrored). A CURRENT value that falls as captures are written,
    /// not a cumulative count: unlike baseline_persist_failures() it reads the open backlog even
    /// when every pass throws before its first write. std::nullopt (tag omitted, the arm_stats()
    /// dormancy pattern) when no persister is published: prefer_spark_ is false (every released
    /// agent), wire_spark_engine has not run or ran after stop(), --spark-disable, a null engine,
    /// or a wiring that failed before the persister was published, or failed after it and was
    /// rolled back (rollback_spark_wiring_locked unpublishes it). A present 0 means "no capture
    /// waiting at this persister", NOT "Spark is healthy". After stop() the persister stays
    /// published, so a heartbeat tick before the thread joins reads what the Stop passes have
    /// not written yet (lost to this process unless a later stop() call saves it). A capture
    /// that could not even be staged is not counted here (see baseline_persist_failures()), and
    /// a legacy FileGuard persist failure is counted nowhere. Lock-free (never mtx_), like
    /// baseline_persist_failures().
    [[nodiscard]] std::optional<std::uint64_t> baseline_unpersisted() const;
    /// #5605: the number of `file-hash-equals` rules with no authored expected_hash whose boot
    /// re-arm seed lookup (start_local's walk over the cached rules) found NO persisted baseline
    /// record, counted once per rule per boot, on BOTH detection backends (the lookup precedes
    /// the backend choice). Each such rule re-arms, and where the file mechanism can arm
    /// (Windows today) re-captures the file's CURRENT content as its baseline at that boot. It
    /// is NOT proof that a capture was lost: a rule never captured, a prior failed arm, a
    /// platform whose file mechanism cannot arm (the seed read runs before placement is decided,
    /// so nothing is re-captured there) and a genuinely lost capture all read the same. A read
    /// error on the baseline key of a rule whose row was read in the same walk (counted by
    /// baseline_unreadable_at_boot() instead; a store-wide read failure is counted by no tally), a
    /// malformed record (counted by baseline_malformed_at_boot() instead), a fingerprint mismatch (a retarget), a disabled
    /// rule and any apply_rules after boot are not counted. Written only under mtx_ during the
    /// one start_local walk (a second start_local is a no-op), so it is a per-boot constant
    /// afterwards; read lock-free.
    /// Live on every agent today (not gated on prefer_spark_).
    [[nodiscard]] std::uint64_t baseline_rebaselined_at_boot() const noexcept;
    /// #8019: the same boot-time count for the other half of "boot seed found no usable
    /// baseline": rules whose boot re-arm seed lookup found a record that was PRESENT but
    /// malformed (bad JSON, a wrong schema version or an invalid hash). Such a rule is
    /// discarded and re-armed as if no baseline were on record, exactly like an Absent one, but
    /// is counted here and NOT in baseline_rebaselined_at_boot(): the two are disjoint. A
    /// read error (counted by baseline_unreadable_at_boot() only for a rule whose row was read
    /// in the same walk; a store-wide read failure is counted by no tally), a fingerprint
    /// mismatch (a retarget), a disabled rule and any apply_rules after boot are not counted. Same lifetime
    /// and locking as baseline_rebaselined_at_boot() (written only under mtx_ during the one
    /// start_local walk, read lock-free) and also live on every agent, not gated on
    /// prefer_spark_. NOT proof that a capture was lost.
    [[nodiscard]] std::uint64_t baseline_malformed_at_boot() const noexcept;
    /// #5718: the same boot-time count for the third kind of unusable boot seed: rules whose
    /// boot re-arm seed lookup could not READ that rule's baseline record (the local KV store
    /// returned a read error for it), for a rule whose row the same boot walk had already read.
    /// The record may be perfectly good; the lookup could not tell. Such a rule is re-armed as
    /// if no baseline were on record, exactly like an Absent or Malformed one, but is counted
    /// here and in neither of the other two: the three are disjoint (bad data is Malformed, a
    /// failed read is this one). NOT counted: a store-wide fault (the walk lists the cached
    /// rules through KvStore::list(), which returns an empty list on an error, so an unreadable
    /// store presents zero rules and no seed lookup runs), a read error on a later push re-arm
    /// (boot_rearm_walk_ is false then), a fingerprint mismatch (a retarget) and a disabled
    /// rule. Same lifetime and locking as baseline_malformed_at_boot() (written only under mtx_
    /// during the one start_local walk, read lock-free), live on every agent, not gated on
    /// prefer_spark_. A per-boot count, not retained: it is not persisted, and the next boot
    /// reports only what that boot's walk found. NOT proof that a capture was lost.
    [[nodiscard]] std::uint64_t baseline_unreadable_at_boot() const noexcept;
    /// #4045: cumulative count of staged captures the #4021 overwrite guard REFUSED to write
    /// because a same-target record already existed (first capture wins). Not a failure and not
    /// part of baseline_persist_failures(). DIAGNOSTIC accessor with no production consumer and
    /// no heartbeat tag. It is an UPPER BOUND on "the live baseline differs from the durable
    /// record" and has two causes: a seed read that failed at arm while a valid record existed
    /// (the rule is judged against re-captured content until its next re-arm; the record is
    /// intact), and a benign duplicate (an erase threw after a successful write, so the next
    /// pass re-wrote the same capture and the guard refused it). Lock-free.
    [[nodiscard]] std::uint64_t baseline_persist_refusals() const;
    /// How many times stop() logged that its final Spark baseline flush was incomplete (the
    /// ERROR line docs/user-manual/metrics.md names), 0 or 1. The counter is that line's
    /// once-only latch (stop() reads the member itself); tests read it here to count the line.
    /// No production caller.
    [[nodiscard]] std::uint64_t baseline_stop_incomplete_logs_for_test() const noexcept {
        return baseline_stop_incomplete_logs_.load(std::memory_order_relaxed);
    }
    /// How many times stop() logged that committed captures could not be staged again at stop
    /// (the ERROR line docs/user-manual/metrics.md names), 0 or 1. The counter is that line's
    /// once-only latch (stop() reads the member itself); tests read it here to count the line.
    /// No production caller.
    [[nodiscard]] std::uint64_t baseline_stop_unstaged_logs_for_test() const noexcept {
        return baseline_stop_unstaged_logs_.load(std::memory_order_relaxed);
    }
    /// How many times stop() logged that its Stop pass threw, or that its staging sweep threw
    /// (the firewalled catches docs/user-manual/metrics.md names), each 0 or 1. Each counter is
    /// its line's once-only latch (stop() reads the members themselves); tests read them here to
    /// count the lines. No production caller.
    [[nodiscard]] std::uint64_t baseline_stop_flush_threw_logs_for_test() const noexcept {
        return baseline_stop_flush_threw_logs_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t baseline_stop_sweep_threw_logs_for_test() const noexcept {
        return baseline_stop_sweep_threw_logs_.load(std::memory_order_relaxed);
    }
    /// How many times stop() logged that lifecycle-journal records were still unpersisted after
    /// its final journal flush (0 or 1). The counter is that line's once-only latch (stop()
    /// reads the member itself); tests read it here to count the line. No production caller.
    [[nodiscard]] std::uint64_t journal_stop_pending_logs_for_test() const noexcept {
        return journal_stop_pending_logs_.load(std::memory_order_relaxed);
    }
    /// The exact ERROR line stop() logs when `pending` lifecycle-journal records remain unpersisted
    /// after the stop-time flush `stage`. They are audit evidence held only in memory, so they
    /// are lost with the process. Count and stage only: no rule id, path or record content. Pure
    /// and static so a test can pin the text without capturing spdlog.
    [[nodiscard]] static std::string stop_journal_pending_log_line(std::size_t pending,
                                                                   const char* stage);

    /// Count of repeat-Unknown convergence re-evals whose guard.unhealthy was
    /// edge-suppressed (M1). Surfaced sparsely on the heartbeat as
    /// `yuzu.guardian_unhealthy_suppressed` so a rule stuck errored is observable
    /// without flooding the health stream. Zero when prefer_spark is off / no runtime.
    [[nodiscard]] std::uint64_t unhealthy_suppressed() const;
    /// F5 (M1 item a): repeat-Unknown convergence re-evals whose guard.unhealthy WAS
    /// re-emitted as a minutes-cadence refresh (errored_refresh_ms), sibling to
    /// unhealthy_suppressed() above. Surfaced as `yuzu.guardian_unhealthy_refreshed`.
    /// Zero when prefer_spark is off / no runtime.
    [[nodiscard]] std::uint64_t unhealthy_refreshed() const;
    /// F5 (M1 item b): rule_ids demoted off the 5s convergence priority lane to their
    /// normal type-lane cadence. Surfaced as `yuzu.guardian_priority_demoted`. Zero
    /// when prefer_spark is off / no runtime.
    [[nodiscard]] std::uint64_t priority_demoted() const;
    /// #2993: compliance/health entries rejected at the MAIN outbox's capacity (distinct
    /// from journal_stats().lifecycle_backpressure_drops, a different log's own
    /// counter). Surfaced as `yuzu.guardian_outbox_backpressure_drops`. Zero when
    /// prefer_spark is off / no runtime.
    [[nodiscard]] std::uint64_t outbox_backpressure_drops() const;

    /// #5403: Spark Disarm claims observed pending longer than
    /// GuardianSparkRuntime::kDisarmPendingObserveThreshold, counted once per claim
    /// (GuardianSparkRuntime::disarm_deadline_elapsed()). Surfaced sparsely as
    /// `yuzu.guardian_disarm_deadline_elapsed`. Observation only; zero when no runtime.
    [[nodiscard]] std::uint64_t disarm_deadline_elapsed() const;
    /// #5403: age, in whole seconds (floored), of the oldest Spark Disarm claim still pending
    /// (GuardianSparkRuntime::oldest_pending_disarm_age()), or nullopt when none is. Surfaced
    /// as `yuzu.guardian_disarm_pending_age_seconds` via emit_guardian_health_age_tags,
    /// which emits nothing for nullopt, so "no Disarm pending" is an ABSENCE, never a 0. It
    /// measures "pending too long", not proof of a hang, and does not see a compensating
    /// disarm, direct_disarm_fallback(), the synchronous residue fallback in
    /// detach_rule_locked, or inline-type teardown. `now` defaults to the steady clock; a test
    /// passes a later reading to age a claim without sleeping. Takes mtx_ then the runtime's
    /// registry_mu_, the same order attach_rule/detach_rule already use.
    [[nodiscard]] std::optional<std::uint64_t> oldest_pending_disarm_age_seconds(
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) const;

    /// #4472: age, in whole seconds (floored), of the oldest compensating teardown still
    /// outstanding (GuardianSparkRuntime::oldest_outstanding_compensation_age()), measured from
    /// the instant the compensation became owed, or nullopt when none is. Surfaced as
    /// `yuzu.guardian_compensation_pending_age_seconds` via
    /// emit_guardian_health_age_tags, which emits nothing for nullopt, so "none
    /// outstanding" is an ABSENCE, never a 0. It measures "teardown pending too long", not proof
    /// of a hang; while a teardown is outstanding its generation is held (nothing
    /// acknowledges it, #5459) and identical re-pushes are suppressed. Observation only.
    /// `now` defaults to the steady clock; a test passes a later reading to age a claim
    /// without sleeping. Takes mtx_ then the runtime's registry_mu_, the same order
    /// attach_rule/detach_rule already use.
    [[nodiscard]] std::optional<std::uint64_t> oldest_outstanding_compensation_age_seconds(
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) const;

    /// #5404 (gate rows P1/P2): the Spark claim-lifecycle values, as a GuardianHealthStats with
    /// only these fields set: the twelve runtime values (including #5403's
    /// disarm_deadline_elapsed and #4472's compensation_deadline_elapsed;
    /// guardian_health_heartbeat.hpp's guardian_spark_claim_health_stats holds the
    /// runtime-accessor -> field mapping) plus ack_maint_exceptions and #7658's rules_skipped and
    /// rules_rebuilt_unhealthy, which are filled here after mtx_ is released. All zero when no
    /// runtime is wired (the runtime fields only; those three are engine state and still count).
    /// Surfaced sparsely through the same emitter as the other health counters.
    /// `retained_tombstones` is an O(claims) scan under the runtime's registry_mu_
    /// (taken after mtx_, the order attach_rule/detach_rule already use): heartbeat cadence
    /// only, never per event.
    [[nodiscard]] GuardianHealthStats spark_claim_health_stats() const;
    /// #7658: the three runtime catch counters (GuardianSparkRuntime::health_probe_failures,
    /// sweep_snapshot_failures, sweep_health_query_failures), or nullopt while prefer_spark_ is
    /// false or no runtime is wired. nullopt, not zeros: those counters can only move on the
    /// Spark path, so a reading from a non-Spark agent would be a fabricated "measured clean".
    /// The immutable prefer_spark_ is checked BEFORE mtx_ is taken, so a non-Spark agent (every
    /// agent today) never contends on mtx_ here. Takes mtx_ for the runtime pointer (the runtime
    /// is a shared_ptr that wire_spark_engine assigns and rollback_spark_wiring_locked resets
    /// under mtx_, so it cannot be read without it, the same as every other runtime accessor in
    /// the Group D heartbeat path); the three reads themselves are relaxed atomic loads. Heartbeat
    /// cadence only. DECIDED (owner, 2026-12-06): the brief mtx_ wait is accepted over a
    /// published-pointer design (as baseline_persister_published_ uses), which would add code to a
    /// frozen file for a read made once per heartbeat; the cost is that a heartbeat can wait behind
    /// a long apply_rules.
    [[nodiscard]] std::optional<GuardianSparkFaultStats> spark_fault_stats() const;
    /// #10159: the fix path's switch and lost-report count; nullopt while Spark is not the path.
    [[nodiscard]] std::optional<GuardianSparkFixStats> spark_fix_stats() const;
    /// #7658: rules the Spark runtime SKIPPED re-arming because the arm was healthy and
    /// unchanged, counted at the CONFIRMED skip only (an Armed outcome), at every site that runs
    /// reconcile_rule_locked: a full push, a delta push (apply_rules) and the boot re-arm walk
    /// in start_local. A skip that is still Pending (Accepted) is NOT counted here: it is not a
    /// confirmed arm and it appears on the preserved line as `pending_reused`. Cumulative since
    /// process start, never reset by a push (the per-push preserved tally resets; this does not).
    /// Routine volume, not a fault. Zero while prefer_spark_ is false (the skip decision exists
    /// only on the Spark path). Lock-free.
    [[nodiscard]] std::uint64_t rules_skipped() const noexcept {
        return rules_skipped_.load(std::memory_order_relaxed);
    }
    /// #7658: rules the Spark runtime rebuilt (at the same three reconcile_rule_locked sites as
    /// rules_skipped()) because the existing arm was unhealthy or could not be shown healthy: the
    /// EFFECTIVE rebuild reason (the cause a scoped detach recorded for the rule when that applies,
    /// else the reason attach_rule reported) satisfied is_unhealthy_reason(). Cumulative since
    /// process start, never reset by a push. A healthy rule rebuilt for a content change, a first
    /// attach or a busy key is not counted. Zero while prefer_spark_ is false. Lock-free.
    [[nodiscard]] std::uint64_t rules_rebuilt_unhealthy() const noexcept {
        return rules_rebuilt_unhealthy_.load(std::memory_order_relaxed);
    }
    /// #10475: pushes the retry-suppression valve turned into a full Reapply (by count or by age),
    /// counted in apply_rules under mtx_ at the one decide_retry call. Cumulative since process
    /// start, never reset by a push. Zero while prefer_spark_ is false. Lock-free.
    [[nodiscard]] std::uint64_t valve_forced_reapplies() const noexcept {
        return valve_forced_reapplies_.load(std::memory_order_relaxed);
    }
    /// #10874: re-arm attempts the agent made itself for rules whose arm expired behind
    /// congestion (one per reconcile call made by the maintenance tick), whatever the
    /// outcome; a call that left the rule unarmed because its baseline could not be read is
    /// not counted. Cumulative since process start. Zero while prefer_spark_ is false. Lock-free.
    [[nodiscard]] std::uint64_t arm_retries() const noexcept {
        return arm_retries_.load(std::memory_order_relaxed);
    }
    /// #5404 (P2): throws caught by the ack-bookkeeping maintenance firewall - the heartbeat
    /// thread's ack drain / generation advance in journal_maintenance_tick, and in apply_rules the
    /// content-id hash, the push-rule id indexing (the duplicate-id pre-scan) and the
    /// begin_*_application preamble, plus a throw from the tick's arm retry (#10874): one
    /// rule's attempt is skipped, or, if choosing the next rule threw, the rest of that
    /// tick's retries. A drain throw that recurs every tick
    /// repeats the skip of that tick's remaining ack drain. Lock-free; zero is steady state.
    [[nodiscard]] std::uint64_t ack_maint_exceptions() const noexcept {
        return ack_maint_exceptions_.load(std::memory_order_relaxed);
    }

    /// Number of `full_sync` pushes refused because their `policy_generation` was below the held
    /// one (#5611). Nothing was torn down or re-armed for any of them. Resets with the process.
    [[nodiscard]] std::uint64_t lower_generation_refusals() const noexcept {
        return lower_generation_refusals_.load(std::memory_order_relaxed);
    }

    /// #4783 commit 4: cumulative count of legacy-sink events this engine could not
    /// deliver (RefusedCapacity/RefusedAdmission/WriteFailed/a throwing send — see
    /// guardian_legacy_sink_executor.hpp's own loss-table doc comment; LinkDown and
    /// discarded_at_stop are DELIBERATELY excluded, same doc). Never gated on
    /// prefer_spark_ — legacy_sink_executor_ is always live. Surfaced as
    /// `yuzu.guardian_legacy_sink_events_lost` (heartbeat, sparse: 0 omits the tag).
    /// Production accessor — unlike legacy_sink_executor_for_test() above, this is
    /// the one production code (agent.cpp's heartbeat) actually calls.
    [[nodiscard]] std::uint64_t legacy_sink_events_lost() const;

    /// #4783 commit 4: CURRENT count of rules with an open sticky integrity gap -
    /// a rule's gap shrinks back to 0 as soon as EITHER its repair report is
    /// confirmed Sent (and not itself since superseded), OR the rule's own next
    /// real verdict is delivered with a strictly-newer admission-time seq than
    /// the loss it covers, whichever happens first (#4783 follow-up: SEQ-GUARDED
    /// CLEARING — see guardian_legacy_sink_executor.hpp's class doc comment and
    /// legacy_sink_kick() above). Surfaced as `yuzu.guardian_legacy_sink_gap_rules`
    /// (sparse). Production accessor, same rationale as legacy_sink_events_lost()
    /// above.
    [[nodiscard]] std::uint64_t legacy_sink_gap_rules() const;

    /// #4783 governance follow-up: cumulative count of emit_guard_event() calls that
    /// bailed because no sink was wired yet (see legacy_sink_dropped_unwired_'s own
    /// doc comment near its declaration below - the pre-network-arm A3 drop, a
    /// routine window on every agent boot before agent.cpp's post-Subscribe
    /// set_event_sink call). Surfaced as `yuzu.guardian_legacy_sink_dropped_unwired`
    /// (sparse). Production accessor, same rationale as legacy_sink_events_lost()
    /// above.
    [[nodiscard]] std::uint64_t legacy_sink_dropped_unwired() const;

    /// Idempotent shutdown. After stop() returns, dispatch() will
    /// return a transient-failure result rather than touching KV.
    ///
    /// #4783 Gate 4 UP-3/UP-4: also takes one final, UNCONDITIONAL (not
    /// change_gen-gated, unlike legacy_sink_kick()'s own persist) snapshot of
    /// legacy_sink_executor_'s loss ledger and writes it to KvStore - a
    /// bounded, synchronous write, same reasoning as the pre-existing
    /// lifecycle-journal final flush right after it in the .cpp. Covers the
    /// case where the agent shuts down before its next heartbeat ever runs
    /// (an open gap with zero prior legacy_sink_kick() calls still needs to
    /// survive the restart it is about to undergo).
    void stop();

    /// Sink for outbound Guardian events (drift, etc.). Wired by agent.cpp once
    /// the Subscribe stream is open and BEFORE any push arrives, so a guard started
    /// by apply_rules captures a live sink. The sink writes a
    /// CommandResponse{plugin:"__guard__", action:"event", payload:<event>} on the
    /// stream and reports the delivery outcome (#4783: Sent / LinkDown / WriteFailed)
    /// so a failed Write() is countable instead of silently swallowed. Guards capture
    /// a copy at start, so this is set-once-then-read. Called ONLY from
    /// legacy_sink_executor_'s own detached worker, never from a guard's own thread
    /// or from emit_guard_event() directly - see guardian_legacy_sink_executor.hpp.
    using EventSink =
        std::function<LegacySendOutcome(const yuzu::guardian::v1::GuaranteedStateEvent&)>;
    void set_event_sink(EventSink sink);

    /// Replace (full_sync=true) or merge (full_sync=false) the active
    /// rule set with the contents of `push`. Persists each rule as a
    /// JSON blob under key "rule:<rule_id>". Returns the number of
    /// rules applied on success, or an error detail string.
    std::expected<std::size_t, std::string>
    apply_rules(const yuzu::guardian::v1::GuaranteedStatePush& push);

    /// Build a GuaranteedStateStatus reflecting currently cached rules.
    /// All rules report status="errored" in PR 2 because no guards are
    /// running yet — we cannot prove compliance without an evaluator, so
    /// be honest about it. The real status machine (compliant/drifted/
    /// errored per-rule) arrives with PR 3; dashboard presentation of the
    /// PR 2 state is also a PR 3 concern.
    yuzu::guardian::v1::GuaranteedStateStatus get_status() const;

    /// Entry point for `cmd.plugin() == "__guard__"`. Parses the
    /// action + params and returns a DispatchResult ready to be
    /// serialised into a CommandResponse by the caller.
    GuardianDispatchResult dispatch(const yuzu::agent::v1::CommandRequest& cmd);

    /// Number of rules currently persisted. Informational only.
    std::size_t rule_count() const;

    /// Number of guards CURRENTLY ARMED via the LEGACY IGuard path (may be <
    /// rule_count(): a disabled rule, an unsupported/off-platform spark type,
    /// or a failed start all persist the rule without arming a guard).
    /// Informational + the test seam for the enabled()/disable/re-enable/
    /// same-id-replace contract (rung 6) and the rung-7 mutual-exclusion
    /// invariant (a rule_id is never counted here AND in
    /// spark_armed_rule_count() at once).
    std::size_t armed_guard_count() const;

    /// Number of rules CURRENTLY ARMED via the SPARK path (0 if spark was
    /// never wired). The rung-7 counterpart to armed_guard_count() - the
    /// mutual-exclusion test seam.
    std::size_t spark_armed_rule_count() const;

    /// Per-SparkType count of rules CURRENTLY classified RulePlacement::Unsupported -
    /// enforced by neither armed_guard_count() nor spark_armed_rule_count() (F7,
    /// #2298 rung 2). A CURRENT gauge, not a cumulative counter: aggregates the live
    /// unsupported_rules_ map fresh on every call, so it can legally decrease (e.g. a
    /// mechanism becoming available, or the rule being disabled/removed). Backs the
    /// mech_unsupported_total heartbeat tag.
    [[nodiscard]] std::map<SparkType, std::uint64_t> unsupported_counts_by_type() const;

    /// The policy generation REPORTED to the server (the heartbeat's yuzu.guardian_generation
    /// tag, via generation_report() below, and the `__guard__ push_rules` reply text). Reads 0
    /// while a boot re-arm is unresolved (boot_rearm_unresolved(), #5513): a boot re-arm that
    /// failed at an already-acknowledged generation would otherwise leave the agent reporting
    /// that generation while the rule is not armed, and the server's heartbeat reconcile only
    /// pushes while the reported value is BEHIND its current. This accessor is const and pure:
    /// it reads 0 for the WHOLE unresolved window. The heartbeat's own report,
    /// generation_report(), is the one exception: after a failed catch-up it reports the real
    /// value for a bounded number of heartbeats (the #5513 back-off, see boot_report_holdoff_).
    /// Only the INTERNAL value (policy_generation_, the one persisted under kKeyGen) is
    /// monotonically increasing and bumped on a successful apply_rules call; this REPORTED
    /// value is not monotonic by design (it drops to 0 on an unresolved boot re-arm and
    /// returns to the internal value when a clean application clears it). Persisted across
    /// restarts is the internal value only.
    std::uint64_t policy_generation() const;

    /// The reported generation and the boot-re-arm flag read under ONE mtx_ acquisition, so a
    /// heartbeat that ships both tags can never pair a value from before an apply_rules clear
    /// with a flag from after it (#5513). `reported` is what policy_generation() would return at
    /// the same instant, EXCEPT during the back-off: while the boot re-arm is unresolved and
    /// boot_report_holdoff_ is positive, `reported` is the real persisted generation while
    /// `boot_rearm_unresolved` stays true. Only an agent whose persisted generation EQUALS the
    /// server's current generation is left alone by the server for that many heartbeats; one
    /// whose persisted generation is behind the server's (or is 0) is still re-pushed at the
    /// server's 25 s per-agent limit (the pre-existing held-generation retry, unchanged).
    ///
    /// NOT const, and NOT idempotent: each call is exactly ONE heartbeat's report and consumes
    /// one unit of holdoff, so it must be called once per heartbeat (agent.cpp does) and never
    /// as a read-only probe. Use policy_generation() / boot_rearm_unresolved() to observe.
    struct GenerationReport {
        std::uint64_t reported{0};
        bool boot_rearm_unresolved{false};
    };
    [[nodiscard]] GenerationReport generation_report();

    /// The most heartbeats one failed catch-up can make generation_report() report the real
    /// generation (the back-off ceiling; the 5th and later failed catch-ups all get this).
    static constexpr std::uint32_t kBootReportBackoffMaxHeartbeats = 10;

    /// True while a boot re-arm is unresolved (#5513): start_local()'s walk failed to re-arm a
    /// cached rule (a returned Failed or a throw), or a boot-application receipt later drained
    /// as a failure, and no clean application has cleared it since. In-memory only: a restart
    /// rebuilds it from the walk, so the persisted generation is never rewritten for it. Takes
    /// mtx_.
    [[nodiscard]] bool boot_rearm_unresolved() const;

    /// Cumulative count of reconcile (arm) ATTEMPTS that threw or returned Failed and were
    /// firewalled in apply_rules (and full_sync sweep/teardown failures), plus failed boot
    /// re-arms (start_local's walk, #5513) and arm receipts that resolved to a failure in the maintenance tick's drain — a rule that persisted but did
    /// not arm. This counts attempts, NOT distinct rules: one persistently-failing rule
    /// increments it once per push (so it is a rate signal / "a gap is open", not "how many
    /// rules are gapped"). A nonzero value means an enforcement gap is (or was) open on this
    /// endpoint. NOT surfaced anywhere today: it has no production caller (no heartbeat tag,
    /// no metric; tracked by #4062), so it is readable only from tests, and must not be cited
    /// as fleet-visible evidence (rung 7.7b PR-1 item 3 / Sol B1). Lock-free.
    [[nodiscard]] std::uint64_t arm_failure_count() const noexcept {
        return arm_failures_.load(std::memory_order_relaxed);
    }

    /// KV namespace used for all Guardian persistent state. Exposed for
    /// tests — do not read from this namespace in production code.
    static std::string_view kv_namespace();

    /// #4783 Gate 4 UP-3/UP-4: the single fixed KvStore key (under
    /// kv_namespace()) the legacy-sink loss ledger (counters + open-gap
    /// snapshots) persists under — see legacy_sink_kick()/start_local()/
    /// stop() in guardian_engine.cpp. Exposed for tests — same "do not read
    /// from this namespace in production code" rule as kv_namespace() above;
    /// lets a test write a deliberately malformed/absent record directly
    /// (the self-heal / boot-degrade regression) without needing a second
    /// GuardianEngine instance to have produced one first.
    static std::string_view legacy_sink_loss_ledger_key_for_test();

    /// Wire the spark detection path, once, before start_local() (agent.cpp,
    /// rung 7.7): builds the reader, the SparkEngine backend adapter, the
    /// runtime, registers the SparkEngine consumer, and constructs the
    /// convergence scheduler and the outbox drain worker - starting their
    /// threads only when prefer_spark_ is set (rung 7.7b); at prefer_spark_=false
    /// they are created but idle (nothing places on spark). An all-or-nothing
    /// transaction (ANY step failing after `engine` is confirmed non-null rolls
    /// every partial construction back and reports SparkFailed; see the .cpp for
    /// the exact rollback sequence). `engine` is a BORROWED pointer, safe
    /// only because of the agent.cpp member-declaration-order guarantee that
    /// spark_engine_ outlives this GuardianEngine's teardown (spark_engine_ is
    /// declared BEFORE guardian_ in agent.cpp; members destroy in reverse
    /// declaration order, so guardian_ - declared later - is destroyed first).
    /// `spark_disabled_by_config` disambiguates a null `engine` meaning
    /// --spark-disable from one meaning spark_engine_ failed to boot -
    /// agent.cpp already knows which case it is; this method must not guess.
    /// `send` is the wire-serializing callback the drain worker uses; a fake
    /// suffices for tests that only need wiring/reconcile behaviour, not real
    /// delivery. Idempotent-once: a second call is a no-op (logs and returns)
    /// once spark_availability() is anything other than Unwired.
    void wire_spark_engine(SparkEngine* engine, bool spark_disabled_by_config,
                           std::function<SendResult(const OutboxEntry&)> send);

    /// The current, immutable-after-set outcome of wire_spark_engine().
    [[nodiscard]] SparkAvailability spark_availability() const;

    /// Constructor-time spark preference (F7). No lock needed: prefer_spark_ is const,
    /// set once in the ctor initializer list before this object is ever shared across
    /// threads - unlike spark_availability_, which IS written later by
    /// wire_spark_engine() and needs mtx_ for the cross-thread happens-before edge.
    /// Exposed for yuzu.guardian_backend (guardian_backend_from_state()): Available
    /// alone does not mean the backend IS spark, since prefer_spark_ defaults false.
    [[nodiscard]] bool prefer_spark() const noexcept { return prefer_spark_; }

    /// TEST-ONLY: the durable-journal component, for fault injection (see
    /// GuardianLifecycleJournal::inject_write_failures_for_test). Null until
    /// wire_spark_engine runs. No production caller.
    [[nodiscard]] GuardianLifecycleJournal* lifecycle_journal_for_test() {
        return lifecycle_journal_.get();
    }

    /// TEST-ONLY: the spark runtime, for fault injection (e.g.
    /// GuardianSparkRuntime::set_detach_fault_for_test - rung 9c PR-2 Unit 6's own
    /// "full_sync teardown throws" regression net). Null until wire_spark_engine
    /// runs. No production caller.
    [[nodiscard]] GuardianSparkRuntime* spark_runtime_for_test() {
        return spark_runtime_.get();
    }

    /// TEST-ONLY: the current application's still-pending accepted-arm count (see
    /// GuardianArmAckLedger::pending_count_for_test) - lets a test settle on "every
    /// arm the last apply_rules() push accepted has resolved" without reaching into
    /// the ledger directly. Defined out-of-line (guardian_engine.cpp): GuardianArmAckLedger
    /// is only forward-declared here. Takes mtx_ (matches every other _for_test
    /// accessor that reads engine-owned state). No production caller.
    [[nodiscard]] std::size_t ack_pending_count_for_test() const;

    /// TEST-ONLY: the current application's retained failed-receipt count (see
    /// GuardianArmAckLedger::failed_receipt_count_for_test) - lets a test assert that a drained
    /// wedge was RETAINED (kept recoverable) before it releases the late outcome (#5513).
    /// Defined out-of-line like ack_pending_count_for_test(); takes mtx_. No production caller.
    [[nodiscard]] std::size_t ack_failed_receipt_count_for_test() const;

    /// TEST-ONLY (#10874): retry attempts taken for `rule_id` (nullopt when it has no retry
    /// state), and the current application's synchronous-failure count. Both take mtx_.
    [[nodiscard]] std::optional<std::size_t>
    ack_retry_attempts_for_test(const std::string& rule_id) const;
    [[nodiscard]] std::size_t ack_sync_failed_count_for_test() const;

    /// TEST-ONLY: the #5513 back-off state, read WITHOUT consuming holdoff (generation_report()
    /// consumes it, so it cannot be used to observe it). boot_catchup_failures_for_test() is
    /// the saturating count of failed catch-up applications; boot_report_holdoff_for_test() is
    /// the number of upcoming heartbeat reports that will carry the real generation. Take
    /// mtx_. No production caller.
    [[nodiscard]] std::uint32_t boot_catchup_failures_for_test() const;
    [[nodiscard]] std::uint32_t boot_report_holdoff_for_test() const;

    /// TEST-ONLY: the spark drain worker / convergence scheduler, for started-state
    /// introspection (#2238, fixes BLOCKING-2b). wire_spark_engine() constructs both
    /// unconditionally but starts them only under prefer_spark_ — journal_age_stats()
    /// short-circuits on !prefer_spark_ BEFORE its stamp check, so that accessor alone
    /// does not discriminate "constructed but never started" from "prefer_spark_
    /// false"; reverting the start gate (always-start) fails no other test. Read-only
    /// introspection — categorically outside the mutable-decision-setter class rev-1
    /// review rejected (see SparkAvailability above). Null until wire_spark_engine
    /// runs. No production caller.
    [[nodiscard]] GuardianOutboxDrainWorker* drain_worker_for_test() {
        return spark_drain_worker_.get();
    }
    /// TEST-ONLY (#4045): the engine-owned persister of Spark's staged baseline captures.
    /// Null until wire_spark_engine runs. No production caller.
    [[nodiscard]] GuardianBaselinePersister* baseline_persister_for_test() {
        return baseline_persister_.get();
    }
    [[nodiscard]] ConvergenceScheduler* convergence_scheduler_for_test() {
        return spark_scheduler_.get();
    }

    /// TEST-ONLY: override the drain worker's periodic backstop and maintenance cadences.
    /// MUST be called BEFORE wire_spark_engine(), which is what constructs the worker.
    ///
    /// Exists so a test can prove a journal page happened because of the reconnect KICK and
    /// not because the backstop fired anyway: with the production 5 s bound the worker's
    /// timer is already running during fixture setup, so any "it paged within 1 s" assertion
    /// can pass for the wrong reason (#2298 governance quality-engineer BLOCKING-1).
    /// 0 leaves the corresponding default in place. No production caller.
    void set_drain_worker_timing_for_test(std::uint64_t periodic_bound_ms,
                                          std::chrono::milliseconds page_interval = {},
                                          std::chrono::milliseconds prune_interval = {}) {
        test_periodic_bound_ms_ = periodic_bound_ms;
        test_page_interval_ = page_interval;
        test_prune_interval_ = prune_interval;
    }

    /// TEST-ONLY (#5766): the in-flight age at which both drain-worker lane send executors count a
    /// stall (production: GuardianOutboxSendExecutor's kGuardianSendStallThreshold, 5 s), so a
    /// test can reach the journal_stats() send_stalls forward in milliseconds instead of waiting
    /// out the production value. A zero or negative value keeps the production default.
    /// A SEPARATE setter, not a parameter of set_drain_worker_timing_for_test(): that function
    /// assigns every one of its members unconditionally, so a later call to it that sets only the
    /// periodic bound would have silently reset this threshold had it been a parameter. MUST be
    /// called BEFORE wire_spark_engine(), which reads it once to build the worker (the same ordering constraint
    /// as set_drain_worker_timing_for_test; a call afterward is silently inert). Not safe to call
    /// concurrently with wire_spark_engine(). No production caller.
    void set_drain_worker_send_stall_threshold_for_test(std::chrono::milliseconds threshold) {
        test_send_stall_threshold_ = threshold;
    }

    /// TEST-ONLY: shrink the bounded wait `GuardianSparkRuntime::attach_rule()`/
    /// `submit_disarm_off_lock()` place on their own backend arm/disarm claim
    /// (`GuardianSparkRuntime::Config::backend_op_deadline`, production default 5s) —
    /// a test can drive a deterministic "backend parked" scenario without a real
    /// multi-second wait. MUST be called BEFORE wire_spark_engine(), which is what
    /// constructs the runtime (the same ordering constraint as
    /// set_drain_worker_timing_for_test above); a call afterward is silently inert.
    /// `GuardianSparkRuntime::Config` is not usable here directly — this header only
    /// forward-declares GuardianSparkRuntime (ABI boundary), so only the one field
    /// tests actually need is threaded through; unset means "keep the production
    /// default". No production caller.
    void set_spark_backend_op_deadline_for_test(std::chrono::milliseconds deadline) {
        test_spark_backend_op_deadline_ = deadline;
    }

    /// --spark-fix-disable: the Spark path reports enforce drifts and writes nothing.
    /// The legacy guards are not affected. MUST be called BEFORE wire_spark_engine().
    void set_spark_fix_disabled(bool disabled) { spark_fix_disabled_ = disabled; }
    /// TEST-ONLY: fix actions to use instead of the platform's. Before wire_spark_engine().
    void set_fix_actions_for_test(std::shared_ptr<IFixActions> actions) {
        test_fix_actions_ = std::move(actions);
    }
    /// TEST-ONLY: the fix path was constructed (prefer_spark and actions exist).
    [[nodiscard]] bool fix_path_wired_for_test() const { return fix_coordinator_ != nullptr; }
    /// TEST-ONLY: null when the fix path was not constructed.
    [[nodiscard]] GuardianFixCoordinator* fix_coordinator_for_test() {
        return fix_coordinator_.get();
    }

    /// TEST-ONLY (#5718): set GuardianSparkRuntime::Config::outbox_capacity (production 4096; the
    /// runtime floors it at its own minimum of 2) so a case can fill the Spark outbox with a
    /// handful of rules instead of thousands. Same ordering constraint and same ABI-boundary reason
    /// as set_spark_backend_op_deadline_for_test above: MUST be called BEFORE wire_spark_engine(),
    /// a call afterward is silently inert. No production caller.
    void set_spark_outbox_capacity_for_test(std::size_t capacity) {
        test_spark_outbox_capacity_ = capacity;
    }

    /// Spread this agent's journal-maintenance phase and its forced pages over their
    /// intervals (C0 flip-checklist item 12). MUST be called BEFORE wire_spark_engine(),
    /// which is what constructs the worker.
    ///
    /// OFF by default and turned on EXPLICITLY by the production wiring in agent.cpp. The
    /// alternative - inferring it from whether a test-timing override was installed - is
    /// wrong: several tests drive a live worker without overriding timing at all, and the
    /// production-boot-order regression in particular depends on the worker running
    /// immediately, so an inferred jitter would turn a real race assertion into a hollow
    /// pass rather than a failure (Sol review).
    void set_maintenance_jitter(bool on) { maintenance_jitter_ = on; }

    /// TEST-ONLY: if set, invoked inside start_local()'s re-arm walk once per cached
    /// enabled rule, immediately BEFORE reconcile_rule_locked() — so a throw from the
    /// hook simulates the failure class the surrounding catch exists for (a legacy
    /// guard's std::thread ctor throwing std::system_error on thread-creation
    /// failure), aimed at exactly one rule by rule_id. Deliberately NOT fired from
    /// inside reconcile_rule_locked() itself, which would also fire on the apply_rules
    /// path this seam is not meant to touch.
    ///
    /// This is fault INJECTION into an existing degrade handler, not the mutable
    /// spark-vs-legacy DECISION setter rev-1 review rejected (see SparkAvailability
    /// above) — same class of seam as SparkEngine::set_arm_fault_hook_for_test (#2270).
    ///
    /// CONTRACT: fires with mtx_ HELD (start_local() holds it for the whole re-arm
    /// walk) — throw or observe only; re-entering the engine from the hook
    /// self-deadlocks. This is a genuine same-thread std::mutex relock (undefined
    /// behavior in practice: a silent hang, not the loud WorkerHostileMutex abort —
    /// that guard only fires for the worker threads stop() joins, and the calling
    /// thread here is never one of those). Arming a hook (non-null) MUST happen
    /// BEFORE start_local() runs (set-then-use; asserted) — clearing it (nullptr),
    /// typically during teardown after start_local() already ran, is always fine.
    /// No production caller.
    void set_rearm_fault_hook_for_test(std::function<void(const std::string& rule_id)> hook) {
        assert((!hook || !started_) &&
               "set_rearm_fault_hook_for_test: arming a hook must happen before start_local()");
        rearm_fault_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY (#4045): fires inside apply_rules, with mtx_ HELD, immediately after the
    /// staged-baseline drain and before any teardown or re-arm. It is the deterministic stand-in
    /// for "an in-flight evaluation of the OLD generation stages its capture after the drain":
    /// the body may call runtime methods (spark_runtime_for_test()->evaluate_key) but must not
    /// re-enter the engine (same-thread std::mutex relock, a silent hang). Null = no-op.
    /// No production caller.
    void set_apply_post_drain_hook_for_test(std::function<void()> hook) {
        std::lock_guard lock(mtx_);
        apply_post_drain_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY (#5547): fires inside apply_rules, with mtx_ HELD, inside the pre-publication
    /// try, after the unwind guard's callback is assigned and immediately before the ack
    /// application is begun. A hook that throws is therefore a clean pre-publication abort (the
    /// push returns std::unexpected, the open application is untouched and the guard stays
    /// disarmed). Same CONTRACT as set_apply_post_drain_hook_for_test. No production caller.
    void set_apply_pre_begin_hook_for_test(std::function<void()> hook) {
        std::lock_guard lock(mtx_);
        apply_pre_begin_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY (#5547): whether `rule_id` is tagged boot-origin in the CURRENT ack application
    /// (see GuardianArmAckLedger::boot_origin_for_test). Takes mtx_. No production caller.
    [[nodiscard]] bool ack_boot_origin_for_test(const std::string& rule_id) const;

    /// TEST-ONLY (#5547): installs a hook on the ack ledger's drain that fires, with the rule id,
    /// after a failed receipt's insertion and counters are committed and before it is erased from
    /// `pending` (GuardianArmAckLedger::DrainFaultSite::AfterAccounting) - the exact window a
    /// mid-drain throw would leave a receipt counted but still pending. Runs under mtx_ (the
    /// tick drains under it); must not re-enter the engine. Null clears it. No production caller.
    void set_ack_drain_after_accounting_hook_for_test(std::function<void(std::string_view)> hook);

    /// TEST-ONLY (#10475, shared with #10476): replaces the clock behind the ack ledger's
    /// kWedgeSuppressMaxAge, so an engine-level test can spend the safety valve by AGE. Takes
    /// mtx_. Call before the first push. No production caller.
    void set_ack_clock_for_test(std::function<std::chrono::steady_clock::time_point()> clock);

    /// TEST-ONLY (#5547): whether the CURRENT ack application holds an application-wide latched
    /// failure (this application's own, not the inherited debt). Defined out-of-line like
    /// ack_pending_count_for_test(); takes mtx_. No production caller.
    [[nodiscard]] bool ack_latched_for_test() const;

    /// TEST-ONLY (#4045): fires inside stop(), mtx_ HELD, at the START of each stop() stage
    /// ("journal_flush_1", "worker_join", "ledger", "journal_flush_2"), after the stage's start
    /// is read from the persister's clock and before its body runs: a test advances an injected
    /// clock here to make that stage look slow. The three store stages feed the late-start
    /// skip's evidence; "worker_join" is a thread join and does not. Same CONTRACT as
    /// set_apply_post_drain_hook_for_test. No production caller.
    void set_stop_stage_hook_for_test(std::function<void(const char* stage)> hook) {
        std::lock_guard lock(mtx_);
        stop_stage_hook_for_test_ = std::move(hook);
    }
    /// TEST-ONLY (#5604): the busy budget stop() lowers the KvStore to (default
    /// kKvStoreStopBusyTimeout, 1 s), so a test can inject a budget short enough to keep the
    /// case under a second. Call before stop(); atomic, so it never races it. No production
    /// caller.
    void set_stop_busy_timeout_for_test(std::chrono::milliseconds budget) noexcept {
        stop_busy_timeout_ms_.store(budget.count(), std::memory_order_relaxed);
    }
    /// TEST-ONLY (#4045): forget the published persister pointer, as if stop() had read it just
    /// before wire_spark_engine published it. baseline_unpersisted() then reads nullopt and
    /// baseline_persist_failures() reads 0. No production caller.
    void unpublish_baseline_persister_for_test() noexcept {
        baseline_persister_published_.store(nullptr, std::memory_order_release);
    }

    /// TEST-ONLY (#4045): fires inside reconcile_rule_locked, with mtx_ HELD and (under
    /// prefer_spark) the baseline-persister's seed fence held, immediately after a
    /// baseline-on-arm rule's seed read and before the attach. The deterministic stand-in for
    /// "an evaluation stages after the seed read but before the attach detaches the old
    /// generation". Same CONTRACT as set_apply_post_drain_hook_for_test. No production caller.
    void set_seed_read_hook_for_test(std::function<void(const std::string& rule_id)> hook) {
        std::lock_guard lock(mtx_);
        seed_read_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY (#4045): fires inside reconcile_rule_locked, mtx_ HELD and the seed fence still
    /// held, immediately AFTER attach_rule returns (so after attach_core's staged read) and
    /// before its result is examined. Pins that the fence spans the attach, not only the seed
    /// read. Same CONTRACT as set_apply_post_drain_hook_for_test. No production caller.
    void set_post_attach_hook_for_test(std::function<void(const std::string& rule_id)> hook) {
        std::lock_guard lock(mtx_);
        post_attach_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY (#5719): records `why` as the cause a full_sync's scoped detach forced for
    /// `rule_id`, exactly as apply_rules does from detach_rules_except's return. Takes NO lock:
    /// call it only from a hook that already runs under mtx_ inside a reconcile
    /// (set_post_attach_hook_for_test). It exists to reach the engine's decision to consult that
    /// record only when attach_rule reported a reason, which no runtime state a Rig can build
    /// pairs with a forced entry. No production caller.
    /// `key` is the spark key the forced entry was recorded against (empty matches nothing).
    void force_rebuild_reason_unlocked_for_test(const std::string& rule_id,
                                                GuardianRebuildReason why, std::string key = {}) {
        forced_rebuilds_[rule_id] = ForcedRebuildEntry{std::move(key), why};
    }

    /// TEST-ONLY (#4783 Gate 8 re-review): arms legacy_sink_persist_race_hook_for_test_ -
    /// see that member's own doc comment for the exact firing point and its
    /// same-thread-relock CONTRACT. Set-then-use: arm this on the thread that
    /// will construct/own the kicker thread, strictly before starting it, so
    /// the write establishing the std::function is visible to the thread that
    /// will read it (std::thread's own launch is itself a synchronizes-with
    /// edge - no additional synchronization needed for the ARMING itself).
    /// No production caller.
    void set_legacy_sink_persist_race_hook_for_test(std::function<void()> hook) {
        legacy_sink_persist_race_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY: the exact message logged for the most recent start_local() re-arm
    /// degrade (empty if none occurred this run). Recorded directly at the point of
    /// emission rather than observed via spdlog - a test binary's process-wide
    /// spdlog::set_default_logger() swap is not guaranteed to be visible to spdlog::
    /// calls made inside this class's own translation unit across every supported
    /// toolchain (confirmed on a macOS dylib build: the swap in the test image never
    /// reached this catch's spdlog::error call, silently emptying the capture -
    /// same cross-image-state class as the #501 abseil hash-seed split
    /// guardian_dispatch_push_bytes_for_test works around). Plain object-member
    /// state has no such hazard: it lives in the GuardianEngine instance regardless
    /// of which image the writing method's code was compiled into. Locked (like
    /// rule_count()/spark_armed_rule_count()) and returned BY VALUE, not by
    /// reference - a reference into mtx_-protected state would keep aliasing it
    /// after the lock_guard released, defeating the point of taking the lock. No
    /// production caller.
    [[nodiscard]] std::string last_rearm_degrade_message_for_test() const;

    /// TEST-ONLY (#4685): the outcome of the most recent Unsupported-branch classification
    /// log reconcile_rule_locked emitted, plus a count of how many times that log has
    /// genuinely fired (edge-triggered — that branch logs only on a change, never on a
    /// retained/re-observed classification, see unsupported_rules_'s own doc comment).
    /// Recorded directly at the point of emission, not observed via spdlog - same
    /// cross-image hazard and the same object-member fix as
    /// last_rearm_degrade_message_for_test above. `level` distinguishes the two
    /// Unsupported causes #4685 asks the log to tell apart: Warn for a mechanism that IS
    /// registered but refused to bind at start() (boot-inert - never emitted for a merely
    /// runtime-degraded episode (including a File worker stalled inside a pass, #8985), which
    /// stays armable, nor for a dead Service worker, whose
    /// rule stays in the supported set (a new arm attempt is refused by watch() and logged);
    /// neither reaches this branch at all), Info for a spark type with no mechanism
    /// registered on this host at all (the routine cross-platform gap). `level == None` (the
    /// default) means no Unsupported classification has logged yet this run. Locked,
    /// returned by value - same rationale as the sibling accessors above. No production
    /// caller.
    enum class UnsupportedLogLevel { None, Info, Warn };
    struct UnsupportedLogRecord {
        UnsupportedLogLevel level{UnsupportedLogLevel::None};
        std::string rule_id;
        SparkType type{};
        std::uint64_t edge_count{0}; ///< how many genuine (logged) Unsupported edges so far
    };
    [[nodiscard]] UnsupportedLogRecord last_unsupported_log_for_test() const;

    /// TEST-ONLY (#4415): the exact `Guardian: full_sync preserved N rule(s) ...` line the most
    /// recent full_sync apply_rules emitted (empty before the first). Recorded at the point of
    /// emission, not observed via spdlog, for the same cross-image reason as the accessors above.
    /// Locked, returned by value. No production caller.
    [[nodiscard]] std::string last_full_sync_preserved_line_for_test() const;

    /// TEST-ONLY (#5719): the exact `Guardian: full_sync rebuilt N rule(s) ...` line the most
    /// recent full_sync apply_rules emitted (empty before the first). Same contract as
    /// last_full_sync_preserved_line_for_test(). Locked, returned by value. No production caller.
    [[nodiscard]] std::string last_full_sync_rebuild_line_for_test() const;

    /// TEST-ONLY (#5718): how many rules the most recent apply_rules marked for a forced verdict
    /// (an Armed skip taken with emit_verdicts set; GuardianSparkRuntime::VerdictResync::Yes). Reset
    /// at the start of every apply_rules' rule loop, so it reads 0 after an unflagged push.
    /// Locked. No production caller.
    [[nodiscard]] std::size_t last_verdict_resync_marked_for_test() const;
    /// Unchanged rules the last applied push marked to restart their fix policy.
    [[nodiscard]] std::size_t last_fix_repush_marks_for_test() const;

    /// TEST-ONLY (#5718): the exact `Guardian: census resync requested (marked=N, full_sync=B,
    /// path=P)` line the most recent FLAGGED apply_rules emitted (empty before the first). Recorded
    /// at the point of emission, like last_full_sync_rebuild_line_for_test(). Locked, returned by
    /// value. No production caller.
    [[nodiscard]] std::string last_census_resync_line_for_test() const;

    /// TEST-ONLY (#5718): how many census resync lines have been emitted, so "no line" (an
    /// unflagged or refused push) is distinguishable from a line that reads marked=0. Locked. No
    /// production caller.
    [[nodiscard]] std::uint64_t census_resync_line_count_for_test() const;

    /// #4021: the `expected_hash` a file-hash-equals rule's most recent legacy arm
    /// attempt ended up with — empty if never armed as file-hash-equals, the
    /// authored value if `expected_hash` was set, or a SEEDED persisted baseline
    /// if one existed for this rule_id/target. This is what
    /// start_guard_for_rule_locked built INTO `FileGuard::Config` before calling
    /// `start()` — set regardless of whether `start()` itself actually arms
    /// (FileGuard is Windows-only for the MVP; off Windows this is the only
    /// observable proof the seed-lookup ran and produced the right value, since no
    /// FileGuard object survives to observe otherwise). Locked, returned by value
    /// — same rationale as last_rearm_degrade_message_for_test above. No
    /// production caller.
    [[nodiscard]] std::string last_file_expected_hash_for_test() const;

    /// Gate 3 quality-engineer follow-up (#4021): `last_file_expected_hash_for_test`
    /// only proves the SEED lookup ran — it says nothing about whether the
    /// CAPTURE callback (`FileGuard::Config::on_baseline`) was actually attached,
    /// since a seeded (non-empty `expected_hash`) rule never re-enters the
    /// capture branch at all. Set unconditionally, right after the assignment,
    /// on every file-hash-equals arm attempt — true regardless of seeding, so a
    /// test can assert the wiring itself happened (deleting the assignment
    /// would otherwise leave every Linux test green, since no real FileGuard
    /// runs off Windows to observe the callback firing). Locked, returned by
    /// value — same rationale as the sibling accessors above. No production
    /// caller.
    [[nodiscard]] bool last_file_on_baseline_wired_for_test() const;

    /// Live bounded-I/O worker count on the spark reader (0 if never wired) -
    /// the F3 orphan-exit obligation's plumbing (rung 7.6 is the enforcement).
    [[nodiscard]] std::size_t active_io_workers() const;

    /// TEST-ONLY (#4783): direct access to the legacy-sink executor itself, for its
    /// own test seams (pending_count_for_test/pending_bytes_for_test/stats()/
    /// active_worker_count()/etc - see guardian_legacy_sink_executor.hpp). No
    /// production caller; production code funnels through emit_guard_event()/stop()/
    /// active_io_workers() only, never this accessor. A test using this must
    /// `#include "guardian_legacy_sink_executor.hpp"` itself for the complete type -
    /// this header only forward-declares it.
    [[nodiscard]] GuardianLegacySinkExecutor& legacy_sink_executor_for_test() const;

    /// TEST-ONLY (#4783): true once the legacy-sink executor's queue is IDLE (empty
    /// && nothing in flight) within `timeout` - see
    /// GuardianLegacySinkExecutor::wait_idle_for_test's own doc comment for why this
    /// is NOT the same as physical worker retirement (retire_legacy_sink_workers_for_test
    /// below is that seam). Use this to make a delivery assertion deterministic
    /// instead of racing the detached worker.
    [[nodiscard]] bool flush_legacy_sink_for_test(std::chrono::milliseconds timeout) const;

    /// TEST-ONLY (#4783): true once every legacy-sink executor worker has PHYSICALLY
    /// retired (active_worker_count()==0) within `timeout`. Call this - not just
    /// flush_legacy_sink_for_test above - before any fixture/capture a sink's SendFn
    /// still references destructs (plan hygiene rule 6): a worker can remain
    /// momentarily alive even after the queue reports idle.
    [[nodiscard]] bool retire_legacy_sink_workers_for_test(std::chrono::milliseconds timeout) const;

    /// TEST-ONLY (#4783 commit 4): replaces legacy_sink_executor_ with a freshly
    /// constructed instance whose Config::max_events is `max_events` — lets a test
    /// force a deterministic RefusedCapacity (and the sticky gap it records)
    /// without pushing thousands of events. GuardianLegacySinkExecutor::Config is
    /// not usable as a parameter type here directly (this header only
    /// forward-declares GuardianLegacySinkExecutor, the same ABI-boundary reason
    /// set_spark_backend_op_deadline_for_test above threads only the one field
    /// tests need instead of the runtime's own Config type) — so, like that seam,
    /// only the single field a test needs is threaded through. MUST be called
    /// BEFORE start_local() (asserted, same pre-start_local() convention as
    /// set_rearm_fault_hook_for_test above): the fresh executor replaces one that
    /// may otherwise already have live queued/in-flight state once guards can run.
    /// No production caller.
    void set_legacy_sink_max_events_for_test(std::size_t max_events);

    /// UP-14: the boot epoch this engine was constructed with (0 = unordered; the wire pair
    /// is then 0/0). Immutable for the engine's lifetime.
    [[nodiscard]] std::uint64_t boot_epoch() const noexcept;

    /// TEST-ONLY (UP-14): the engine-owned emit-order source the legacy sink executor and
    /// the Spark runtime both draw from. Returned by shared_ptr so a test can take a
    /// weak_ptr and observe the source's lifetime; a test using the complete type must
    /// `#include "guardian_emit_seq.hpp"` itself (this header only forward-declares it).
    /// No production caller.
    [[nodiscard]] std::shared_ptr<GuardianEmitSeqSource> emit_seq_source_for_test() const;

private:
    KvStore* kv_;
    std::string agent_id_;

    /// A std::mutex that ABORTS if locked on any thread GuardianEngine::stop() joins.
    ///
    /// GuardianEngine::stop() holds mtx_ across its whole body AND joins BOTH the
    /// ConvergenceScheduler lanes and the drain worker inside it, so any mtx_ acquisition
    /// from any of them is a lock-vs-join deadlock -
    /// a hung agent shutdown, fleet-wide. Everything the worker runs (journal prune/page,
    /// and the INJECTED send, which is an arbitrary std::function supplied by agent.cpp)
    /// must therefore stay off this lock. That was previously a review-only invariant
    /// recorded in comments; here it fails loudly instead (#2298 governance A2).
    /// BasicLockable, so every `std::lock_guard lock(mtx_)` site is unchanged by CTAD.
    ///
    /// Holds NO reference to the worker: it asks a thread-local role marker
    /// (on_guardian_joined_thread()) instead. A pointer to the worker would have to
    /// be read here BEFORE mu_ is held - an unsynchronised cross-thread read - and wiring
    /// rollback can destroy the worker while another thread holds that pointer, which made
    /// the safety device itself a use-after-free (#2298 Sol review).
    ///
    /// Aborts rather than asserts: `assert` is a no-op under NDEBUG, so a release build
    /// with sanitizers would have logged the violation and then walked into the deadlock.
    ///
    /// Second role, rung 9c R5.1 (guardian_detached_worker_role.hpp): a DETACHED
    /// GuardianIoExecutor worker - either dispatch form, including the consumer-injected
    /// on_abandoned/on_complete callback it runs after the backend call - is a different
    /// hazard class (lock-vs-lifetime, not lock-vs-join: it can never be joined and may
    /// outlive stop() or the F3 orphan grace) with the same remedy. The tripwire consults
    /// both markers and names the role that fired.
    class WorkerHostileMutex {
    public:
        void lock() {
            abort_if_worker_thread();
            mu_.lock();
        }
        bool try_lock() {
            abort_if_worker_thread();
            return mu_.try_lock();
        }
        void unlock() { mu_.unlock(); }

    private:
        static void abort_if_worker_thread() noexcept;
        std::mutex mu_;
    };

    mutable WorkerHostileMutex mtx_;
    bool started_{false};
    bool stopped_{false};
    std::uint64_t policy_generation_{0};
    /// #5513: true while a boot re-arm is unresolved; policy_generation() then reports 0, and
    /// generation_report() reports 0 except during the back-off holdoff below
    /// (policy_generation_ itself is never touched, so the persisted value and the two
    /// `> policy_generation_` advance gates are unchanged). Set by
    /// note_boot_rearm_failure_locked() (start_local's walk) and by the maintenance tick when a
    /// receipt of the still-open boot application, or one tagged boot-origin that a replacing
    /// delta carried (#5547), drains as a failure; cleared by any clean
    /// application (apply_rules' tail, or the tick's can_advance() block). Under mtx_, no atomics.
    bool boot_unresolved_{false};
    /// #5513 back-off (governance finding P-1): the number of catch-up applications (apply_rules
    /// calls that reached the tail) that finished with boot_unresolved_ still set, saturating at
    /// kBootCatchupFailuresCap. Drives boot_report_holdoff_. Reset to 0 whenever the flag clears
    /// (apply_rules' tail or the tick's can_advance() block). Under mtx_, no atomics.
    std::uint32_t boot_catchup_failures_{0};
    /// Saturation point of boot_catchup_failures_: keeps the increment overflow-free and the
    /// holdoff shift (failures - 1 <= 15) well defined.
    static constexpr std::uint32_t kBootCatchupFailuresCap = 16;
    /// #5513 back-off: the number of upcoming generation_report() calls (one per heartbeat) that
    /// report the REAL persisted generation instead of 0 while boot_unresolved_ is set. Without
    /// it an unresolved boot re-arm reports 0 on every heartbeat, so the server re-pushes a full
    /// sync about every heartbeat forever if the rule keeps failing. The back-off bites only
    /// when the persisted generation equals the server's current one and the failed catch-up
    /// reaches apply_rules' tail: a push that returns before the tail earns no holdoff, a
    /// Suppress repeat under prefer_spark_ does not extend it, and an agent whose persisted
    /// generation is behind the server's keeps being re-pushed at the server's 25 s per-agent
    /// limit (the pre-existing held-generation retry; a generic server-side back-off for it is
    /// a follow-up). Set by a failed catch-up to
    /// min(2^(boot_catchup_failures_-1), kBootReportBackoffMaxHeartbeats) (1, 2, 4, 8, 10, 10,
    /// ...), consumed one per generation_report(), reset to 0 when the flag clears. Touches
    /// neither policy_generation_ (the persisted and internal value is never altered) nor
    /// boot_unresolved_ (the companion tag stays set during holdoff), nor policy_generation()
    /// (the __guard__ reply text keeps reading 0). Under mtx_, no atomics.
    std::uint32_t boot_report_holdoff_{0};
    /// #5513: true from the boot application's begin_*_application() succeeding until
    /// apply_rules' own begin_*_application() succeeds (which supersedes it) or stop(). Only the
    /// SET side (boot_unresolved_ from a drained failure) reads it, so an ordinary held push's
    /// failure never reports 0. Under mtx_, no atomics.
    bool boot_app_open_{false};
    std::size_t rule_count_{0};
    /// Cumulative arm-failure count (item 3 / Sol B1): reconcile throws and returned-Failed
    /// arms, full_sync sweep/teardown failures, boot-walk failures and drained async arm
    /// failures. Not fleet-visible (#4062).
    std::atomic<std::uint64_t> arm_failures_{0};

    /// #5513: the ONE place a boot re-arm failure is recorded, shared by start_local's
    /// returned-Failed arm and both catch arms. mtx_ held. noexcept: it runs inside the
    /// exhaustion catch. Sets boot_unresolved_, counts the failure into arm_failures_, and
    /// records the failure in the boot application AGAINST `rule_id`, tagged boot-origin
    /// (#5547; GuardianArmAckLedger::note_sync_failure), so can_advance() cannot clear the flag
    /// before the server's catch-up push has applied cleanly, a replacing delta that omits the
    /// rule carries the record, and a push that names the rule and arms it cleanly drops it.
    /// That call allocates and can throw, so this function CATCHES it and falls back to the
    /// application-wide latch_failure() (noexcept; strictly more conservative, but without the
    /// rule's identity). Both are no-ops when the boot begin_full_application() failed: there
    /// is no current application, identity is lost, and boot_unresolved_ alone remains.
    void note_boot_rearm_failure_locked(const std::string& rule_id) noexcept;
    bool put_rule_locked(const yuzu::guardian::v1::GuaranteedStateRule& rule);
    void refresh_count_locked();
    /// Persists `gen` to the policy-generation KV key. Returns kv_->set()'s own
    /// success bool (false if kv_ is null) - callers publish policy_generation_
    /// ONLY after a true return, never before, so a failed (or throwing - kv_->set()
    /// is not noexcept) write leaves policy_generation_ at its prior value and the
    /// caller's own advance condition (gen > policy_generation_) is still true next
    /// time it is checked, retrying naturally with no separate bookkeeping needed
    /// (coordinator finding, rung 9c PR-2 Unit 6 gate: the old void-returning form
    /// let a failed or throwing persist strand policy_generation_ already advanced
    /// with nothing durable behind it - a silent, permanent stop to server re-push).
    [[nodiscard]] bool persist_generation_locked(std::uint64_t gen);
    /// Flush the runtime's staged lifecycle records to the durable journal (item 7
    /// PR-Ag). mtx_ held; snapshot → persist → erase-persisted-prefix, circuit-broken
    /// on the first write failure. prefer_spark_-gated (inert when spark is not the
    /// active backend). Fired via a terminate-safe guard on every apply_rules /
    /// start_local exit.
    ///
    /// `max_batches` / `max_records` bound ONE call; pass `kJournalPersistUnbounded`
    /// for either to disable it. NEITHER is defaulted, so every caller states its
    /// intent and a future cadence caller cannot silently inherit unbounded behaviour.
    /// Only the heartbeat's retry-persist passes real bounds - it is the sole cadence
    /// caller, and the one that must not sit under mtx_ for an unbounded number of
    /// slow-but-successful KvStore writes. Every one-shot caller (boot re-arm,
    /// apply_rules, and both shutdown flushes) passes unbounded because each has to
    /// drain what it was given.
    void persist_lifecycle_journal_locked(std::size_t max_batches, std::size_t max_records);
    /// stop() only (mtx_ held, noexcept): one unbounded journal flush, timed and reported to the
    /// baseline persister as store-trouble evidence for the late-start skip (stage name `stage`
    /// is for the test hook). `final_flush` marks the last one: if records are still pending
    /// after it, ONE ERROR line names their count (they are lost with the process).
    void stop_journal_flush_locked(const char* stage, bool final_flush) noexcept;
    /// stop() only: bracket one store stage. begin returns the persister clock's reading (a
    /// default time_point when no persister is wired). The hook runs the test hook, right after
    /// begin and BEFORE the stage body, so a test can make the body look slow by advancing an
    /// injected clock there. end records store trouble when the stage took at least
    /// kBaselineStopTroubleThreshold (750 ms, the stop busy budget less a measurement slack); a
    /// stage that failed fast is not trouble (see the persister).
    [[nodiscard]] std::chrono::steady_clock::time_point stop_stage_begin_locked() const noexcept;
    void stop_stage_hook_locked(const char* stage) noexcept;
    void stop_stage_end_locked(std::chrono::steady_clock::time_point began) noexcept;

    /// #4045: drain Spark's staged baseline-on-arm captures into the #4021 KV record via the
    /// engine-owned GuardianBaselinePersister. mtx_ held. Gated EXACTLY like the journal
    /// persist (prefer_spark_ && spark_runtime_ && persister wired), so it is inert at
    /// prefer_spark_=false. FIREWALLED (noexcept): reached from stop(), which the
    /// destructor calls; a throw is counted by the persister (note_firewalled_exception).
    /// Called ONLY from apply_rules (before any teardown/re-arm, so the new generation's seed
    /// read observes the prior capture; `at_stop` false, Trigger::Forced) and stop() (on every
    /// call, after the worker join; `at_stop` true: the staging sweep, then Trigger::Stop with
    /// its tighter budget, skipped only when it starts late AND there is evidence of a slow
    /// store; each stop-time loss line is logged at most once); the third persister caller is
    /// the drain worker (Trigger::Worker). NOT from journal_maintenance_tick: it runs only on a
    /// live connection and could not cover a pre-network boot re-arm.
    void persist_staged_baselines_locked(bool at_stop) noexcept;

    /// Step 4: arm (or re-arm) the on-box guard for a rule. Reads the rule's
    /// spark type to pick the guard: file-change to FileGuard,
    /// service-status-change to ServiceGuard (Windows) or SystemdServiceGuard
    /// (Linux), registry-change to RegistryGuard (Windows). An unknown or
    /// off-platform type is a no-op. Called under mtx_. Returns true iff a guard
    /// was actually started (false for an unsupported type, an off-platform
    /// mechanism, or a failed start) so callers count armed guards accurately.
    bool start_guard_for_rule_locked(const yuzu::guardian::v1::GuaranteedStateRule& rule);
    void stop_all_guards_locked();

    /// Retire any legacy guard armed for rule_id, if one exists. Idempotent
    /// for a rule with none. This is start_guard_for_rule_locked's own
    /// rung-6 hoisted find-stop-erase block, factored out so
    /// reconcile_rule_locked (rung 7) can call it directly on the
    /// disabled/invalid/spark-armed paths without duplicating it.
    void withdraw_legacy_guard_locked(const std::string& rule_id);

    /// reconcile_rule_locked's outcome. Armed: the rule ended up armed via either
    /// backend. Failed: the rule was ELIGIBLE to arm and a genuine arm ATTEMPT did
    /// not succeed (currently: a spark attach_rule() error - a synchronous refusal,
    /// a #2233 item 3 bounded-wait timeout, or a same-key busy rejection). Inert:
    /// every other false-shaped outcome - disabled, an authoring/validation fault,
    /// agent-wide SparkFailed/Unwired, Unsupported (a routine cross-platform gap,
    /// NOT an error - pinned by "an all-unsupported push still advances
    /// policy_generation" in test_guardian_engine_spark_reconcile.cpp), or a
    /// legacy-path arm that did not start. Failed is deliberately narrower than
    /// "returned false": apply_rules' policy_generation hold-on-failure gate must
    /// count a genuine per-push arm failure (else a timed-out rule's push is
    /// silently treated as fully applied and the server never retries it) without
    /// also holding generation on routine/expected inert outcomes (#2233 item 3).
    ///
    /// Accepted (rung 9c PR-2): the rule was eligible and a spark arm attempt was
    /// ACCEPTED — dispatched to the backend, OR queued behind an in-flight/retained
    /// claim already occupying its key (R5.2's per-key claim/queue model: a queued
    /// sibling is accepted without triggering its own backend submission) — but has
    /// not yet resolved, as opposed to Armed (resolved, successfully). Named after
    /// docs/spark-stage2-guardian-consumer-design.md §R5.3's own vocabulary
    /// ("'Accepted' means reconcile_rule_locked() returned Accepted specifically —
    /// the async-arm outcome, as opposed to Armed").
    ///
    /// Exception (rung 9c PR-5c, #4221 up-2): a same-rule_id/same-spec retry that
    /// RE-OBSERVES an already-Wedged head is also Accepted, but its receipt is
    /// ALREADY TERMINAL at registration time — no async resolution is pending for
    /// it. The generation-hold gate still treats it like any other Accepted episode
    /// (ack_ledger_->can_advance() reads the receipt's actual status), so it simply
    /// resolves on the ledger's very next drain instead of waiting on anything new.
    ///
    /// Production status as of this comment (rung 9c PR-2 Unit 6): PRODUCED -
    /// reconcile_rule_locked() calls GuardianSparkRuntime::attach_rule(NonWaiting{},
    /// ...), so a rule whose arm is genuinely still in flight resolves to Accepted
    /// here instead of waiting (bounded) for it. apply_rules' generation-hold gate
    /// (ack_ledger_->can_advance()) treats it exactly like an unresolved episode
    /// (holds the generation), never like Failed (it is not a failure) or like
    /// Armed (it is not yet resolved) - the receipt itself is registered with
    /// ack_ledger_ (guardian_arm_ack.hpp), which the heartbeat's
    /// journal_maintenance_tick() drains and, once every accepted episode this
    /// generation resolves, advances policy_generation_ from.
    /// A tick retry (#10874) also answers Inert, with retry_seed_unread_ set, when the
    /// stored baseline cannot be read.
    enum class ReconcileOutcome { Armed, Accepted, Failed, Inert };

    /// THE reconcile op (rung 7): the SOLE per-rule arm/disarm decision point,
    /// replacing the direct start_guard_for_rule_locked call apply_rules and
    /// start_local's A2 re-arm loop used to make. Decides spark vs legacy per
    /// rule (see the SparkAvailability doc above for the exact state matrix)
    /// and guarantees the mutual-exclusion invariant: a rule is armed in
    /// AT MOST ONE of guards_ / spark_runtime_, and an arm failure on
    /// whichever path was attempted is errored, NEVER a silent fallback to
    /// the other. Called under mtx_. See ReconcileOutcome for what each value
    /// means and why Failed is narrower than "not Armed".
    ///
    /// #5718: `emit_verdicts` is the push's census-resync flag. It reaches only the Spark attach (as
    /// GuardianSparkRuntime::VerdictResync); the legacy path ignores it. apply_rules passes the push's
    /// own flag; the boot re-arm walk and the tick's arm retry (#10874) always pass false (they
    /// replay cached rules, never a server request). It is the only bool parameter, so there is no argument-swap hazard.
    ReconcileOutcome reconcile_rule_locked(const yuzu::guardian::v1::GuaranteedStateRule& rule,
                                           bool emit_verdicts);

    /// #10874: the maintenance tick's own re-arm of the rules the ack ledger reports due
    /// (GuardianArmAckLedger::take_due_retries), through reconcile_rule_locked. mtx_ held.
    /// One rule at a time, at most kArmRetryMaxPerTick; the batch ends early after
    /// kArmRetryMaxTickTime, after a rule or baseline read that fails, and once stop() has
    /// been called. A rule it does not reach is not charged an attempt. It runs on the bare
    /// heartbeat thread, so nothing is thrown out of it.
    void retry_expired_arms_locked();
    /// False when the store could not be read, which ends the batch.
    bool retry_one_arm_locked(const std::string& rule_id);

    /// Unwind a partially-completed wire_spark_engine() attempt, in the
    /// reverse order construction attempted the steps (each step is
    /// independently null-safe, so this is correct regardless of exactly how
    /// far wiring got before it threw). `registered` + `consumer_id` capture
    /// whether register_consumer() itself succeeded before the failure, so
    /// this can unregister a leaked consumer registration. Always ends by
    /// setting spark_availability_ to SparkFailed. Called under mtx_, only
    /// from wire_spark_engine() itself.
    void rollback_spark_wiring_locked(SparkEngine* engine, bool registered,
                                      std::uint64_t consumer_id);

    /// Build a GuaranteedStateEvent from a guard's drift report and ENQUEUE it on
    /// legacy_sink_executor_ for delivery on a detached worker (#4783) - the
    /// hand-off itself (offer()) never blocks on network I/O and never throws;
    /// everything BEFORE that hand-off (the event_id string build, the
    /// health-detail JSON encode, the EventSink copy) keeps whatever throw surface
    /// it already had - this function is not newly noexcept overall, only the
    /// final hand-off is. Called from guard worker threads, so it takes ONLY
    /// sink_mtx_ (never mtx_): guards may fire during apply_rules / stop which
    /// hold mtx_, and taking mtx_ here would deadlock the stop-join.
    ///
    /// `is_gap_repair` (#4783 commit 4): threaded straight through to offer()'s own
    /// parameter of the same name — set ONLY by legacy_sink_kick() when building a
    /// synthesized guard.unhealthy report for a sticky integrity gap; every real
    /// guard callsite (and the guardian_emit_drift_for_test friend helper) uses the
    /// default. This flag is what lets the executor stamp GapRecord::repair_seq /
    /// clear the gap on a strictly-newer Sent without the executor having to
    /// reconstruct "is this drift report actually a repair" from the event's own
    /// content (see guardian_legacy_sink_executor.hpp's SEQ-GUARDED CLEARING).
    ///
    /// `timestamp_override` (#4783 follow-up review, part (c)): when present,
    /// stamps the built event's `timestamp` field from THIS time point instead of
    /// `std::chrono::system_clock::now()` — `event_id` still mints from `now_ms`
    /// regardless, only the wire `timestamp` field changes. ONLY
    /// legacy_sink_kick() ever passes this, with the gap's `last_lost` (never
    /// `first_lost` — a real verdict delivered between two losses is legitimately
    /// older than the SECOND loss and should still be overwritten by a repair
    /// covering that second loss); every real guard callsite leaves it at
    /// nullopt and keeps stamping `now`. The executor's own seq-guarded clearing and
    /// dequeue-time supersession check are the agent-side stale-repair defence; the
    /// backdated timestamp is an input to the server's census ordering key, which
    /// sees the repair at the time of the loss rather than the time of the repair.
    /// UP-14: the backdated stamp is an input to that key, not an ordering authority the
    /// agent can rely on (the key is capped at receipt plus 300 s, and a tie is decided by
    /// arrival). A repair goes through offer() like
    /// any event and draws a FRESH (boot_epoch, emit_seq) pair at admission; the pair and
    /// the timestamp are both inputs, a server that compares the pair orders the repair
    /// against other verdicts by it, and one that does not (or sees 0/0) falls back to
    /// the census ordering key.
    ///
    /// `expected_gap_lost_seq` (adversarial-review finding, 2026-09-24): threaded
    /// straight through to offer()'s own parameter of the same name — see
    /// guardian_legacy_sink_executor.hpp's ADMISSION-TIME EPISODE BINDING
    /// section. ONLY legacy_sink_kick() ever passes this, with the
    /// `GapRecord::lost_seq` it captured from the SAME gapped_rules_needing_repair()
    /// call that produced `drift`/`timestamp_override` — every real guard
    /// callsite leaves it at nullopt.
    void emit_guard_event(const GuardDrift& drift, bool is_gap_repair = false,
                          std::optional<std::chrono::system_clock::time_point>
                              timestamp_override = std::nullopt,
                          std::optional<std::uint64_t> expected_gap_lost_seq = std::nullopt);

    // Test seam: drift emission is otherwise reachable only through an armed
    // guard, and guards are Windows-only / no-op elsewhere — so the event_id
    // shape (the #1307 agent_id fold) has no cross-platform test path without
    // this. The helper drives emit_guard_event() with a synthetic GuardDrift;
    // a sink installed via set_event_sink() captures the resulting event.
    friend YUZU_EXPORT void guardian_emit_drift_for_test(
        GuardianEngine& engine, const GuardDrift& drift,
        std::optional<std::chrono::system_clock::time_point> timestamp_override);

    // event_sink_ is guarded by its own mutex (not mtx_) so a guard worker can
    // deliver an event without contending with — or deadlocking against — the
    // engine's rule-management path. The dedicated lock makes the A2 pre-network
    // arm (guards started by start_local before the sink is wired) race-free.
    mutable std::mutex sink_mtx_;
    EventSink event_sink_;
    std::atomic<std::uint64_t> event_seq_{0};
    /// UP-14: the ONE emit-order source (boot_epoch fixed at construction) both emit paths
    /// stamp the wire (boot_epoch, emit_seq) pair from: the legacy sink executor (built by
    /// make_legacy_sink_executor, which hands it over) and, via wire_spark_engine(), the
    /// Spark runtime. Never null. A shared_ptr, not a value member lent out by pointer: the
    /// runtime (detached SparkEngine handler) and the executor's detached worker can outlive
    /// this engine's frame, so each co-owns it. It lives HERE rather than in the runtime
    /// because the runtime can be absent (SparkDisabled / SparkFailed) while the legacy path
    /// is always live. Declared BEFORE legacy_sink_executor_ (the member-init list passes it
    /// to the executor); distinct from event_seq_ above, which only mints event ids.
    std::shared_ptr<GuardianEmitSeqSource> emit_seq_source_;
    /// Build a legacy sink executor that carries emit_seq_source_. The ONE construction
    /// path: the constructor's member-init list and set_legacy_sink_max_events_for_test()
    /// both use it, so a rebuilt executor can never silently drop the source. Reads only
    /// emit_seq_source_, which is initialized before legacy_sink_executor_. `max_events`
    /// overrides GuardianLegacySinkExecutor::Config::max_events when set (the Config type is
    /// not nameable in this header, see set_legacy_sink_max_events_for_test).
    [[nodiscard]] std::unique_ptr<GuardianLegacySinkExecutor>
    make_legacy_sink_executor(std::optional<std::size_t> max_events = std::nullopt) const;
    /// #4783: count of emit_guard_event() calls that bailed because no sink was wired
    /// yet (event_sink_ null - the pre-network-arm A3 drop, unchanged semantics).
    /// Previously a silent, uncounted return; now countable so "the sink was never
    /// wired" is distinguishable from "wired and delivered". Governance follow-up:
    /// now wired to a production consumer too - legacy_sink_dropped_unwired() above
    /// reads it (no lock needed, plain atomic), and agent.cpp's heartbeat surfaces it
    /// fleet-wide as yuzu_fleet_guardian_legacy_sink_dropped_unwired.
    std::atomic<std::uint64_t> legacy_sink_dropped_unwired_{0};
    /// #4783 Gate 8 re-review: serializes the ENTIRE snapshot/decide/persist/
    /// record-gen sequence in both legacy_sink_kick() and stop()'s final
    /// persist (see each method's own doc comment) against each other. Fixes
    /// a lost-update race: legacy_sink_kick() runs off mtx_ on the agent's
    /// heartbeat thread (by design - it must never contend with a guard
    /// thread's own reporting or an apply_rules reconcile), while stop() holds
    /// mtx_ but that guards nothing here - and agent.cpp's own shutdown
    /// ScopeExit calls guardian_->stop() BEFORE joining the heartbeat thread
    /// (quiesce_run_workers() - a late in-flight heartbeat tick can still call
    /// legacy_sink_kick() while stop() is already running). Before this lock
    /// existed, a CAS on legacy_sink_last_persisted_gen_ alone was NOT
    /// sufficient: kick() could take a snapshot at generation G1, decide to
    /// write, then be preempted while stop() runs entirely - taking its own
    /// later snapshot at G2, writing G2 to KV, and recording G2 - after which
    /// kick() resumes and unconditionally writes its STALE G1 snapshot,
    /// physically overwriting the newer KV record with older, less-complete
    /// data (the two writes are each individually mutex-serialized inside
    /// KvStore::set(), but nothing fenced kick()'s call to that function
    /// against running after stop()'s on the OS scheduler's own timing).
    /// Taking the snapshot itself under this lock (not just gating the write)
    /// is what closes it: whichever call acquires the lock second always
    /// takes a FRESH snapshot that already reflects everything the first call
    /// did, so the second write can never regress the first.
    ///
    /// Deliberately NOT mtx_ - reusing that would block a guard thread's own
    /// reporting or an apply_rules reconcile on a KvStore write, exactly the
    /// hazard legacy_sink_kick() exists to stay off of (see that method's own
    /// doc comment); this lock is taken ONLY around the orchestration
    /// (snapshot + persist + record-gen), never around anything guard-thread-
    /// reachable.
    ///
    /// Lock order: mtx_ -> legacy_sink_persist_mu_ -> {executor's own
    /// internal `mu`, KvStore's own mutex}. stop() enters at the first level
    /// (it holds mtx_ for its ENTIRE body, including this persist block - see
    /// stop()'s own doc comment); legacy_sink_kick() enters at the second
    /// level directly, never taking mtx_ at all. What keeps this acyclic:
    /// nothing acquires legacy_sink_persist_mu_ while already holding the
    /// executor's `mu` or KvStore's own mutex (both are taken NESTED inside
    /// it, by snapshot()/persist_legacy_sink_loss_ledger() respectively,
    /// never the reverse), and nothing acquires mtx_ while already holding
    /// legacy_sink_persist_mu_.
    std::mutex legacy_sink_persist_mu_;
    /// #4783 Gate 4 UP-3/UP-4: the change_gen (GuardianLegacySinkExecutor::
    /// Snapshot::change_gen) of the loss ledger this engine last successfully
    /// persisted to KvStore - see legacy_sink_kick()'s own doc comment for the
    /// gate this guards. A PLAIN uint64_t, not atomic: every read and write of
    /// this field happens under legacy_sink_persist_mu_ above (both call
    /// sites), which is what actually serializes the two threads that can
    /// touch it - the atomic this used to be only protected the field itself,
    /// never the read-modify-decide-write sequence around it (see
    /// legacy_sink_persist_mu_'s own doc comment for the race that left open).
    /// Default 0 matches a freshly-constructed (or freshly-restore()'d -
    /// restore() never touches change_gen) executor's own change_gen default,
    /// so the first post-boot kick()/stop() does not treat "nothing changed
    /// since restore()" as something worth a redundant write.
    std::uint64_t legacy_sink_last_persisted_gen_{0};
    /// TEST-ONLY (#4783 Gate 8 re-review): if set, invoked from
    /// legacy_sink_kick()'s persist block AFTER it has taken its snapshot and
    /// decided a write is needed, but BEFORE it actually calls
    /// persist_legacy_sink_loss_ledger() - reproducing the exact window the
    /// lost-update race occupied. CONTRACT: fires with legacy_sink_persist_mu_
    /// HELD on the calling thread - observe/park only; calling back into
    /// legacy_sink_kick() or stop() from the hook (directly, or via a
    /// same-thread call) self-deadlocks (a genuine same-thread std::mutex
    /// relock - same posture as set_rearm_fault_hook_for_test's CONTRACT
    /// above). The regression test below instead runs stop() on a SECOND
    /// thread, which the lock legitimately blocks until the hook releases -
    /// see test_guardian_engine_legacy_sink.cpp for the full orchestration.
    /// Set-then-use (arm before starting the kicker thread that will observe
    /// it); null = no-op, the production default. No production caller.
    std::function<void()> legacy_sink_persist_race_hook_for_test_;
    /// Journal persist / final-flush exceptions swallowed to keep the bare heartbeat thread +
    /// the (noexcept) destructor path from std::terminate (item 7 PR-Ag, review B4). Since C0
    /// (#2298) prune/page throws are counted on the drain worker instead; journal_stats() sums
    /// both into the single operator-facing guardian_journal_maint_exceptions tag.
    std::atomic<std::uint64_t> journal_maint_exceptions_{0};
    /// #4045: the persister, published for lock-free readers (baseline_persist_failures /
    /// baseline_persist_refusals / baseline_unpersisted). Stored with release by
    /// wire_spark_engine (under mtx_) right after the persister is constructed and never
    /// replaced (wire is once-only). #5605: rollback_spark_wiring_locked UNPUBLISHES it (stores
    /// nullptr here) so a wiring that failed after this point reads as "no persister" (the
    /// Spark path is SparkFailed and nothing can stage), not as a live zero; it leaves the
    /// persister OBJECT (baseline_persister_) alone, which lives until this engine's destructor,
    /// so a reader that loaded the pointer before the clear still dereferences a live object,
    /// and an acquire load that sees non-null may dereference it for as long as the engine is
    /// alive. Every other member read still needs mtx_.
    std::atomic<GuardianBaselinePersister*> baseline_persister_published_{nullptr};
    /// #5605: true only while start_local's boot re-arm walk runs. mtx_-guarded (both callers of
    /// reconcile_rule_locked hold mtx_), set before the walk and cleared by a GuardianRollback
    /// scope guard on every exit, so apply_rules never sees it set.
    bool boot_rearm_walk_{false};
    /// #5605: rules whose boot seed lookup found no persisted baseline (see
    /// baseline_rebaselined_at_boot()). Incremented only at reconcile_rule_locked's shared seed
    /// block with boot_rearm_walk_ set (mtx_ held); atomic so the heartbeat reads it lock-free.
    std::atomic<std::uint64_t> boot_rebaselined_{0};
    /// #8019: rules whose boot seed lookup found a PRESENT but malformed baseline record (see
    /// baseline_malformed_at_boot()). Same discipline as boot_rebaselined_ above, and disjoint
    /// from it: the seed block bumps at most one of the two per rule.
    std::atomic<std::uint64_t> boot_malformed_{0};
    /// #5718: rules whose boot seed lookup got a READ ERROR from the KV store (see
    /// baseline_unreadable_at_boot()). Same discipline as boot_rebaselined_, and disjoint from
    /// it and from boot_malformed_: the seed block bumps at most one of the three per rule.
    std::atomic<std::uint64_t> boot_unreadable_{0};
    /// TEST-ONLY (#4045): see set_apply_post_drain_hook_for_test / set_seed_read_hook_for_test.
    /// mtx_-guarded; null = no-op.
    std::function<void()> apply_post_drain_hook_for_test_;
    /// TEST-ONLY (#5547): see set_apply_pre_begin_hook_for_test. mtx_-guarded; null = no-op.
    std::function<void()> apply_pre_begin_hook_for_test_;
    std::function<void(const char*)> stop_stage_hook_for_test_;
    /// #5604: the budget stop() lowers kv_ to. Atomic because the seam may be set from a test
    /// thread while stop() reads it before taking mtx_. Production never writes it.
    std::atomic<std::int64_t> stop_busy_timeout_ms_{kKvStoreStopBusyTimeout.count()};
    std::function<void(const std::string&)> seed_read_hook_for_test_;
    std::function<void(const std::string&)> post_attach_hook_for_test_;
    /// TEST-ONLY drain-worker timing overrides (see set_drain_worker_timing_for_test);
    /// 0 / zero-duration means "keep the production default".
    std::uint64_t test_periodic_bound_ms_{0};
    std::chrono::milliseconds test_page_interval_{0};
    std::chrono::milliseconds test_prune_interval_{0};
    /// TEST-ONLY (see set_drain_worker_send_stall_threshold_for_test); zero or negative = production default.
    std::chrono::milliseconds test_send_stall_threshold_{0};
    /// TEST-ONLY (see set_spark_backend_op_deadline_for_test); nullopt = production default.
    std::optional<std::chrono::milliseconds> test_spark_backend_op_deadline_;
    /// TEST-ONLY (see set_spark_outbox_capacity_for_test); nullopt = production default.
    std::optional<std::size_t> test_spark_outbox_capacity_;
    /// Maintenance phase/forced-page jitter (see set_maintenance_jitter). OFF unless the
    /// production wiring turns it on, so every test's cadence stays deterministic.
    bool maintenance_jitter_{false};
    /// TEST-ONLY re-arm fault injector (see set_rearm_fault_hook_for_test); null = no-op.
    std::function<void(const std::string&)> rearm_fault_hook_for_test_;
    /// TEST-ONLY (see last_rearm_degrade_message_for_test); empty = no degrade this run.
    std::string last_rearm_degrade_message_for_test_;
    /// TEST-ONLY (see last_unsupported_log_for_test); default level None = never logged.
    UnsupportedLogRecord last_unsupported_log_for_test_;
    /// #4415: rules the current apply_rules skipped re-arming (mtx_-guarded; reset at the start
    /// of each apply_rules' rule loop, filled by reconcile_rule_locked).
    GuardianPreservedTally preserved_tally_;
    /// TEST-ONLY (see last_full_sync_preserved_line_for_test); empty = none emitted yet.
    std::string last_full_sync_preserved_line_for_test_;
    /// #5719: why each rule the current apply_rules rebuilt was rebuilt (mtx_-guarded; reset at the
    /// start of each apply_rules' rule loop).
    GuardianRebuildTally rebuild_tally_;
    /// #5719: rule_id -> the cause a full_sync's scoped detach forced, with the spark key whose
    /// fault it records (mtx_-guarded; cleared at the top of every apply_rules; installed from
    /// detach_rules_except's return on a full_sync). The cause is applied only when the rule's
    /// attach targets that same key: a rule retargeted to another key is a first attach there.
    struct ForcedRebuildEntry {
        std::string key;
        GuardianRebuildReason why{GuardianRebuildReason::None};
    };
    std::unordered_map<std::string, ForcedRebuildEntry> forced_rebuilds_;
    /// TEST-ONLY (see last_full_sync_rebuild_line_for_test); empty = none emitted yet.
    std::string last_full_sync_rebuild_line_for_test_;
    /// #5718: rules the current apply_rules marked for a forced verdict (mtx_-guarded; reset beside
    /// preserved_tally_ at the start of each apply_rules' rule loop, incremented by
    /// reconcile_rule_locked when attach_rule reports an Armed skip it marked).
    std::size_t verdict_resync_marked_{0};
    // mtx_. Spark fix path: an automatic retry of a push must not restart a retry policy.
    bool repush_is_retry_{false};
    std::string last_applied_content_id_;
    std::uint64_t last_applied_generation_{0};
    std::size_t fix_repush_marks_{0};
    /// TEST-ONLY (see last_census_resync_line_for_test); empty = none emitted yet.
    std::string last_census_resync_line_for_test_;
    /// TEST-ONLY (see census_resync_line_count_for_test).
    std::uint64_t census_resync_line_count_for_test_{0};
    /// TEST-ONLY (see last_file_expected_hash_for_test); empty = no file-hash-equals
    /// arm attempt has run yet.
    std::string last_file_expected_hash_for_test_;
    /// TEST-ONLY (see last_file_on_baseline_wired_for_test); false = no
    /// file-hash-equals arm attempt has run yet.
    bool last_file_on_baseline_wired_for_test_{false};

    /// #4783: the detached, bounded, FIFO, gap-accounting sender legacy guard
    /// producers' events are enqueued on (emit_guard_event() -> offer()). Constructed
    /// UNCONDITIONALLY in the constructor (always live, regardless of prefer_spark_ -
    /// the legacy IGuard path is the one this executor exists for). Declared BEFORE
    /// guards_ deliberately: a guard's own worker thread may still call
    /// emit_guard_event() -> offer() during its OWN stop() (stop_all_guards_locked()
    /// joins guards_ one at a time, and an in-flight report on guard N+1 can still be
    /// racing that join while guard N's teardown is offer()-ing its own final event),
    /// so this executor must outlive every guards_ entry - reverse-declaration-order
    /// destruction means a member declared here is destroyed AFTER guards_.
    std::unique_ptr<GuardianLegacySinkExecutor> legacy_sink_executor_;
    std::unordered_map<std::string, std::unique_ptr<IGuard>> guards_;

    /// rule_id -> SparkType for every rule CURRENTLY classified RulePlacement::Unsupported
    /// (F7, #2298 rung 2): a known spark type with no mechanism registered on this host,
    /// enforced by NEITHER backend. Maintained by reconcile_rule_locked (mtx_ held): every
    /// outcome that is NOT Unsupported explicitly erases its own rule_id there; only the
    /// Unsupported branch inserts/updates. Deliberately not an erase-at-function-entry +
    /// reinsert pattern - that shape loses data if reconcile_rule_locked throws between the
    /// erase and the (much later) reinsert point (apply_rules's per-rule try/catch means it
    /// really can throw), and independently makes every retained-unsupported rule look
    /// newly-unsupported on a full_sync pass, spamming the edge-triggered log. Backs
    /// unsupported_counts_by_type(). Cleared (by rule_id sweep, not blanket) at the end of a
    /// full_sync apply_rules pass, and blanket-cleared in stop().
    std::unordered_map<std::string, SparkType> unsupported_rules_;

    // --- Spark detection path (rung 7) - all guarded by mtx_ except where noted ---
    const bool prefer_spark_; ///< IMMUTABLE for object lifetime; set only at construction
    SparkAvailability spark_availability_{SparkAvailability::Unwired};
    SparkEngine* spark_engine_{nullptr}; ///< BORROWED - see wire_spark_engine's doc
    std::shared_ptr<GuardianStateReader> spark_reader_;
    std::shared_ptr<GuardianSparkEngineBackend> spark_backend_;
    std::shared_ptr<GuardianSparkRuntime> spark_runtime_;
    /// rung 9c PR-2 Unit 5/6 (§R5.3 ack bookkeeping): the current push's accepted-
    /// but-unresolved arm episodes. Constructed unconditionally in the constructor
    /// (no backend dependency, unlike spark_runtime_) - engine-owned, never null.
    /// apply_rules() begins/feeds it; journal_maintenance_tick() drains it and
    /// advances policy_generation_ once it can_advance(); stop() retires it.
    std::unique_ptr<GuardianArmAckLedger> ack_ledger_;
    /// rung 9c PR-2 Unit 6: a throw from ack_ledger_->drain_locked() or the
    /// generation-advance it gates, caught on the bare heartbeat thread exactly
    /// like journal_maint_exceptions_ below (same B4a firewall posture).
    std::atomic<std::uint64_t> ack_maint_exceptions_{0};
    /// #7658: see rules_skipped() / rules_rebuilt_unhealthy(). Incremented only in
    /// reconcile_rule_locked's Spark branch under mtx_ (confirmed skip; effective unhealthy
    /// rebuild reason), so on a full push, a delta push and the start_local boot re-arm; read
    /// lock-free. Deliberately NOT part of preserved_tally_ /
    /// rebuild_tally_, which reset at the top of every apply_rules.
    std::atomic<std::uint64_t> rules_skipped_{0};
    std::atomic<std::uint64_t> rules_rebuilt_unhealthy_{0};
    std::atomic<std::uint64_t> valve_forced_reapplies_{0}; // #10475: see valve_forced_reapplies()
    std::atomic<std::uint64_t> arm_retries_{0};               // #10874: see arm_retries()
    /// #10874: set first thing by stop(), before it waits for mtx_, so that a retry batch
    /// holding the lock ends. Never cleared (stop() is terminal).
    std::atomic<bool> stop_requested_{false};
    /// #10874, both under mtx_: a tick retry is in progress, and its baseline read failed (the
    /// rule was left unarmed).
    bool tick_retry_{false};
    bool retry_seed_unread_{false};
    std::atomic<std::uint64_t> lower_generation_refusals_{0}; // #5611: refused lower-label full_sync
    /// Durable lifecycle-audit journal (item 7 PR-Ag). Engine-owned (NOT the runtime: the runtime
    /// must borrow no KvStore); borrows kv_ (the agent owns it and destroys it AFTER the engine).
    /// Constructed in wire_spark_engine; persist calls are prefer_spark_-gated.
    ///
    /// SHARED with the drain worker, which uses it for both the send-wrap's mark_batch_sent
    /// and its prune/page maintenance pass. A shared_ptr rather than a unique_ptr + raw
    /// borrow because that borrow made correctness depend on this member being declared
    /// before spark_drain_worker_ - an ordering nothing would catch if changed
    /// (#2298 governance A4). The declaration order below is still the tidy one, but it is
    /// no longer load-bearing.
    std::shared_ptr<GuardianLifecycleJournal> lifecycle_journal_;
    std::shared_ptr<GuardianBaselinePersister> baseline_persister_; ///< #4045; borrows kv_
    /// The "final flush incomplete" ERROR line of stop(), see
    /// baseline_stop_incomplete_logs_for_test(). This counter and the three below are each the
    /// once-only latch for one line (mtx_-guarded), so each reads 0 or 1. Atomic so a test may
    /// read them without mtx_.
    std::atomic<std::uint64_t> baseline_stop_incomplete_logs_{0};
    /// The "could not be staged at stop" ERROR line, see baseline_stop_unstaged_logs_for_test().
    std::atomic<std::uint64_t> baseline_stop_unstaged_logs_{0};
    /// The two firewalled-throw ERROR lines of stop() (the Stop pass threw; the staging sweep
    /// threw from its lock), see baseline_stop_flush_threw_logs_for_test() /
    /// baseline_stop_sweep_threw_logs_for_test().
    std::atomic<std::uint64_t> baseline_stop_flush_threw_logs_{0};
    std::atomic<std::uint64_t> baseline_stop_sweep_threw_logs_{0};
    /// The "journal records pending after the stop flush" ERROR line, see
    /// journal_stop_pending_logs_for_test(). At most one per engine (mtx_-guarded); stop()
    /// checks it before logging, so a second stop() (the destructor's) stays silent.
    std::atomic<std::uint64_t> journal_stop_pending_logs_{0};
    std::unique_ptr<ConvergenceScheduler> spark_scheduler_;
    std::unique_ptr<GuardianOutboxDrainWorker> spark_drain_worker_;
    /// Fixes drifted enforce rules on the Spark path. Null unless prefer_spark_ and the
    /// platform has fix actions. Declared after the runtime: destroyed before it.
    std::unique_ptr<GuardianFixCoordinator> fix_coordinator_;
    std::shared_ptr<IFixActions> test_fix_actions_;
    bool spark_fix_disabled_{false};
};

/// Test-support helper: builds a __guard__ `CommandRequest` inside the
/// agent-core DLL, populates `parameters["push"]` with the supplied bytes,
/// and dispatches it through `engine.dispatch()`. Intended ONLY for unit
/// tests — production code paths in `agent.cpp` already own the full
/// CommandRequest lifecycle inside the DLL.
///
/// Why this helper exists (#501, load-bearing):
///
///   On Windows MSVC debug, abseil's `MixingHashState::Seed()` returns
///   `reinterpret_cast<uintptr_t>(&MixingHashState::kSeed)`. `kSeed` lives
///   in the static library `absl_hash.lib`, which is linked once into the
///   test EXE and once into `yuzu_agent_core.dll` (yuzu_proto is a static
///   lib that pulls in absl transitively, and it's linked into both
///   targets). Each image therefore has its own copy of `kSeed` at a
///   different virtual address. That address is the hash seed for every
///   protobuf `Map<K,V>` operation (see `google::protobuf::internal::Hash`
///   in `map.h` — it calls `absl::HashOf(k, salt)` which mixes in `Seed()`).
///
///   Result: if the test EXE populates a `Map<string,string>` via `insert()`,
///   the bucket index is computed using EXE-side `Seed()`. When the DLL
///   then calls `.find()` on the same map, the bucket index is computed
///   using DLL-side `Seed()` — a different value — so `find()` returns
///   `end()` even though the key is present. With two buckets (`kMinTableSize
///   = 16 / sizeof(void*) = 2` on 64-bit), this fails ~50% of the time on
///   average, deterministically for any specific key/seed combination.
///
///   Production doesn't hit this because the gRPC Subscribe stream parses
///   `CommandRequest` bytes inside `yuzu_agent_core.dll` (see `agent.cpp`
///   Subscribe loop), so population and lookup both use the DLL's seed.
///
///   Release builds happen to pass because aggressive inlining + `/OPT:ICF`
///   can fold the seed accesses; debug builds with `/INCREMENTAL` keep the
///   split. The fix is to keep the map population inside the DLL by using
///   this helper instead of hand-constructing a `CommandRequest` in test
///   code. See `.claude/agents/build-ci.md` for the broader #375 context
///   and `docs/yuzu-guardian-design-v1.1.md` §10 for the Guardian test
///   strategy.
YUZU_EXPORT GuardianDispatchResult
guardian_dispatch_push_bytes_for_test(GuardianEngine& engine,
                                      std::string_view push_param_bytes);

/// Test-support helper: emit a synthetic GuardDrift through the engine's
/// private emit_guard_event() so the resulting GuaranteedStateEvent can be
/// captured by a sink installed via set_event_sink(). Intended ONLY for unit
/// tests — production drift originates inside Windows-only guard workers. Used
/// by the #1307 regression test to assert the event_id embeds the agent_id.
/// `timestamp_override` (UP-14) is threaded to emit_guard_event() so a test can backdate
/// the wire timestamp deterministically (the same parameter legacy_sink_kick() uses for a
/// gap repair); the default leaves every existing caller unchanged.
YUZU_EXPORT void guardian_emit_drift_for_test(
    GuardianEngine& engine, const GuardDrift& drift,
    std::optional<std::chrono::system_clock::time_point> timestamp_override = std::nullopt);

/// Test-support helpers (#4021 adversarial-review K1/C2-1 regression net): reach
/// the persist-side overwrite guard and the seed-side lookup directly, since the
/// real call site (`FileGuard::Config::on_baseline`) fires only from a running
/// Windows-only guard worker thread — not exercisable end-to-end on this
/// platform's tests. Both are thin forwarders into guardian_engine.cpp's
/// anonymous-namespace `guardian_persist_baseline`/`guardian_seed_baseline`
/// (internal linkage) — not friends, no GuardianEngine state involved. No
/// production caller.
YUZU_EXPORT void guardian_persist_baseline_for_test(IJournalStore& kv, const std::string& rule_id,
                                                    const std::string& fingerprint,
                                                    const std::string& hash);
/// #9077: as above, returning the outcome name ("written", "refused" or "failed").
YUZU_EXPORT std::string
guardian_persist_baseline_outcome_for_test(IJournalStore& kv, const std::string& rule_id,
                                           const std::string& fingerprint,
                                           const std::string& hash);
YUZU_EXPORT std::optional<std::string>
guardian_seed_baseline_for_test(IJournalStore& kv, const std::string& rule_id,
                                const std::string& fingerprint);

} // namespace yuzu::agent
