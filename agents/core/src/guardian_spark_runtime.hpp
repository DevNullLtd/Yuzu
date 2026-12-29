#pragma once

/**
 * guardian_spark_runtime.hpp - the shared, lifetime-safe core of the Guardian
 * spark consumer (ADR-0021 Stage 2 rung 3). Design:
 * docs/spark-stage2-guardian-consumer-design.md.
 *
 * This is the object the SparkEngine queued handler captures - and ONLY this. A
 * queued handler that blocks past the shutdown budget is DETACHED and may run
 * after GuardianEngine and the SparkEngine are gone (spark_engine.hpp capture-
 * lifetime contract). So the handler captures a shared_ptr<GuardianSparkRuntime>
 * that owns everything it touches (registry, per-key state, readers, outbox); it
 * never captures GuardianEngine, the SparkEngine, or the server sink by raw
 * reference. Emits go to the in-memory outbox, never straight to a sink, so a
 * detached late handler is memory-safe: it mutates only runtime-owned state.
 *
 * Concurrency model (Sol's rev-2 shape; the orchestration review BLOCKED the
 * naive version):
 *   - ONE evaluate_key(key, reason) for initial / event / convergence. Events are
 *     invalidation HINTS: evaluate_key always re-reads live state via the
 *     StateReader, never trusts a queued payload (prevents a stale queued value
 *     committing backward).
 *   - Per-key eval mutex held across read+commit, so read order == commit order
 *     for a key and the freshest read commits last (no backward compliance).
 *   - registry mutex guards the index / rule generations / per-key maps + the
 *     stopping flag; held only for brief, IO-free snapshot and commit sections.
 *   - #2233 item 3 / rung 9c R5.2: File/Registry/Service arm/disarm runs OFF
 *     registry_mu_ (GuardianIoExecutor). Each spark_key has at most one claim
 *     entry (claims_): a FIFO whose head is the operation in flight (an arm
 *     dispatched via the non-waiting submit(), or a disarm driven through the
 *     bounded run()) and whose tail is the siblings waiting behind it. A same-key
 *     attach during that window QUEUES behind the head rather than failing fast
 *     or double-arming; the arm's completion callback (a detached executor
 *     worker) commits the head and every live sibling against the one new
 *     subscription, or fails them all together. A disarm claim is retained at the
 *     head until it executes (admission refusals keep it, they never drop it), so
 *     "a key's disarm completes before its own rearm dispatches" holds by
 *     construction. In PR-1 attach_rule() still WAITS (bounded) for its own claim's
 *     outcome so GuardianEngine's synchronous contract is unchanged; PR-2 removes
 *     that wait.
 *   - Monotonic per-rule generations: a rule update installs a NEW
 *     RuleGeneration (never mutates one in place), so an in-flight eval on the
 *     old generation finishes harmlessly and its commit is rejected by a
 *     generation/active recheck.
 *   - Tri-state Unknown (guardian_rule_eval.hpp) leaves decider state untouched
 *     and routes a health event; a Known read commits a compliance verdict.
 *
 * LOCK ORDER (total, never inverted): drain_mu_  ->  per-key eval_mu  ->
 * registry_mu_  ->  outbox_mu_. Registry mutations take registry_mu_ -> outbox_mu_.
 * The drain (item 4) takes drain_mu_ (single-drainer), then CYCLES outbox_mu_ per
 * entry - copy the head, RELEASE outbox_mu_, run the injected send off-lock, re-acquire,
 * pop-if-unchanged - so a slow send never holds outbox_mu_. The send fn MAY take runtime
 * locks (e.g. outbox_size()) since outbox_mu_ is released across it, but it must NOT
 * re-enter drain() (drain_mu_ is non-recursive).
 *
 * last_eval_timings_mu_ (#4606 criterion-10) is a LEAF: taken standalone, briefly, at the
 * very end of evaluate_key() (after eval_lk and registry_mu_ have both already released)
 * and in last_eval_timings_for_test(); never held while taking any lock above.
 *
 * snapshot_staged_baselines()/erase_staged_baselines_if_unchanged() (#4045) take registry_mu_
 * STANDALONE: their callers (the engine's GuardianBaselinePersister, under its own leaf
 * persist_mu_) hold no runtime lock, and they never touch outbox_mu_. evaluate_key's
 * capture-edge staging runs inside the commit section it already holds registry_mu_ for.
 * attach_core reads staged_baselines_ under the registry_mu_ hold it already has for the prior
 * generation's detach (an old evaluation either staged before that hold or is rejected by
 * evaluate_key's generation recheck after it). A staged entry leaves staging only AFTER its
 * KV write has returned, so nothing is ever "out" of staging; the engine's persister seed
 * fence (guardian_baseline_persister.hpp) additionally orders a worker pass against a
 * baseline-on-arm rule's KV seed read. A capture that could not be staged (bad_alloc) stays
 * committed in its generation's eval state, flagged RuleGeneration::baseline_unstaged; the
 * flag is read and written only under registry_mu_ (evaluate_key's commit retries staging;
 * attach_core and every withdrawal stage the generation's committed hash before it is replaced
 * or dropped, attach_core reads staging again after the withdrawal, and
 * stage_unstaged_baselines() stages what is left on each engine stop() call).
 *
 * Rung 3 builds this against FAKE seams (IStateReader, ISparkBackend). The real
 * platform readers are rung 5; the convergence scheduler that also drives
 * evaluate_key is rung 4; the unified reconcile op (merge / full-sync / kill-
 * switch / mutual-exclusion) and the agent wiring are rung 7.
 */

#include <yuzu/plugin.h>        // YUZU_EXPORT
#include <yuzu/agent/spark.hpp> // SparkSpec, SparkEvent, SparkType, ServiceRunState
#include <yuzu/agent/guardian_rebuild_tally.hpp> // GuardianRebuildReason (#5719)

#include "guardian_emit_seq.hpp"    // GuardianEmitSeqSource (UP-14)
#include "guardian_fix_types.hpp"   // FixSignal
#include "guardian_io_executor.hpp" // GuardianIoExecutor, IoClass (#2233 item 3)
#include "guardian_journal_format.hpp" // JournalRecord + caps (item 7 PR-Ag)
#include "guardian_outbox.hpp"
#include "guardian_rule_eval.hpp"
#include "guardian_spark_timing.hpp" // #4606 criterion-10: EvalTrigger, EvalTimingRecord

#include <algorithm> // (std::min) in drop_oldest_pending_for_test
#include <atomic>
#include <cassert> // UP-6 (#4221): reclassify_dispatching_race_locked()'s debug guard
#include <new> // std::bad_alloc (detach_fault_here_for_test)
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <exception>
#include <expected>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <unordered_map>
#include <utility>  // std::exchange (CompensationPermit/RetainedGuard move ops)
#include <vector>

namespace yuzu::agent {

class SparkKeyRuleIndex; // spark_key_rule_index.hpp (fwd - kept out of this header's include set)

/// What the file reader must resolve for a key. One watcher serves rules with
/// different caps, so the reader hashes ONCE at the largest admitting cap and the
/// evaluator projects oversize per-rule. hash_cap == 0 means no rule on the key
/// hashes (file-exists only) - skip hashing.
struct FileReadPlan {
    std::uint64_t hash_cap{0}; ///< max max_bytes over the key's file-hash rules; 0 = no hash needed
};

/// What the registry reader must resolve for a key. Rules under ONE (hive,key)
/// spark_key may watch DIFFERENT values, so the reader reads each requested value
/// (memoised per value_name) and returns a per-value map; the evaluator selects
/// its rule's value_name. Reading one snapshot and fanning it to all rules would
/// be wrong for a multi-value key.
struct RegistryReadPlan {
    std::vector<std::string> value_names; ///< distinct values to read under the key
};

/// The registry reader's result: a per-value_name read plus the measured latency
/// (registry is the one type that records detection_latency_us for parity). A key
/// that could not be opened fills every requested value_name with Unknown.
struct RegistryRead {
    std::unordered_map<std::string, ReadResult<RegistrySnapshot>> values;
    std::uint64_t latency_us{0};
};

/// The runtime's view of live endpoint state. Rung 5 supplies the platform
/// readers (file handle-scoped #807, registry RegOpenKeyExW, service SCM/sd-bus);
/// tests supply fakes.
///
/// CONTRACT for implementers (rung 5):
///   - A method returns Unknown (ReadResult.known == false) when it cannot
///     determine the value - never a fabricated absent/stopped.
///   - MUST be thread-safe: the convergence lanes and the consumer handler call it
///     concurrently for different keys (each call gets its own params/plan).
///   - MUST be bounded / cancellable: a read participates in shutdown (a lane join
///     and the consumer detach both wait on an in-flight read), so a platform call
///     that can block indefinitely (SCM, sd-bus, a filesystem stall) must carry a
///     timeout and degrade to Unknown rather than hang agent shutdown.
///   - MUST implement request_stop(): begin_stop() calls it (outside the runtime's
///     lock) so an in-flight / future read wakes and degrades to Unknown instead of
///     blocking a lane join or the consumer detach.
class IStateReader {
public:
    virtual ~IStateReader() = default;
    virtual ReadResult<FileSnapshot> read_file(const FileSparkParams& p, const FileReadPlan& plan) = 0;
    virtual RegistryRead read_registry(const RegistrySparkParams& p, const RegistryReadPlan& plan) = 0;
    virtual ReadResult<ServiceRunState> read_service(const ServiceSparkParams& p) = 0;
    /// Wake any waiting read and reject new ones so shutdown does not hang. Does NOT
    /// cancel a detached OS call already in a kernel syscall (that cannot be
    /// cancelled or joined); it decouples the waiter, which degrades to Unknown.
    /// MUST be idempotent and MUST NOT throw - the `noexcept` is load-bearing since
    /// begin_stop() runs from ~GuardianSparkRuntime(), where an escaping exception
    /// would std::terminate (the implementer must contain any exception itself, not
    /// merely avoid causing one). MUST NOT block on I/O or an unbounded wait; a
    /// short lock-protected critical section over in-memory state (no syscalls) is
    /// acceptable and is what GuardianStateReader does - this is not a wait-free /
    /// hard-realtime guarantee.
    virtual void request_stop() noexcept = 0;
};

/// The runtime's view of the spark backend: arm a watcher for a spec (returns the
/// per-key SubscriptionId) and disarm it. The production adapter binds the
/// runtime's ConsumerId to SparkEngine::arm/disarm (rung 7); tests fake it.
/// Uses a plain uint64 SubscriptionId so this header need not include
/// spark_engine.hpp.
class ISparkBackend {
public:
    virtual ~ISparkBackend() = default;
    virtual std::expected<std::uint64_t, std::string> arm(const SparkSpec& spec) = 0;
    virtual void disarm(std::uint64_t subscription) = 0;

    /// #2818 poll backstop: cheap, lock-only, no I/O (see SubscriptionHealth's own doc
    /// comment, spark.hpp). Non-pure so no pre-existing implementation (production or
    /// test fake) is forced to change — a double not exercising #2818 simply reports
    /// every subscription Healthy, which is the correct "not modeling this" default.
    /// ANY NEW PRODUCTION `ISparkBackend` MUST override this: an unoverridden default
    /// makes `revalidate_subscriptions()`'s poll backstop silently inert (fails open)
    /// for that backend, rather than failing loudly (governance Gate 2 finding, PR-2d)
    /// — `GuardianSparkEngineBackend` (guardian_spark_backend.hpp), the only production
    /// implementation today, does override it correctly.
    virtual SubscriptionHealth subscription_health(std::uint64_t /*subscription*/) {
        return SubscriptionHealth::Healthy;
    }
};

/// Injected monotonic clock (steady). Tests supply a deterministic source; the
/// default is steady_clock::now.
using RuntimeClock = std::function<std::chrono::steady_clock::time_point()>;

/// rung 9c PR-5b hardening (#4221, Gate 3 cpp-safety adjudication, this governance
/// run): move-only RAII permit for one slot in an atomic<int>-backed capacity pool.
/// Replaces a plain bool-guarded manual acquire/release pairing that cpp-safety's
/// RAII-floor adjudication declined to exempt - the proposer's "the resource crosses
/// a stack boundary, so RAII can't span it" reasoning was correctly rejected: the
/// permit doesn't need to live on a stack frame, only on the long-lived KeyClaim
/// object that already outlives both the acquiring call and the async release.
/// Engaging (constructing with a non-null slot pointer) is done under registry_mu_
/// by the one true acquire site (GuardianSparkRuntime::try_reserve_compensation_
/// locked()), paired atomically with the admission check that found capacity - but
/// the RELEASE side is deliberately NOT lock-dependent: the slot is std::atomic<int>
/// specifically so this guard's destructor is safe to run on ANY thread, without
/// registry_mu_ held, which is what makes it a genuine structural backstop against a
/// future call path that forgets an explicit release (the exact class of gap
/// cpp-safety's adjudication identified in the pre-refactor manual pairing). Never
/// copyable - a slot has exactly one owner; moving transfers ownership without
/// touching the counter.
///
/// Lifetime precondition (Gate 8 re-review, this governance run, security-guardian):
/// the pointer this permit holds is into GuardianSparkRuntime's own member storage
/// (compensation_reserved_count_), so an engaged permit must never outlive the
/// runtime it came from. This holds today because every async path that can hold a
/// claim with an engaged permit (on_arm_complete, finalize_arm_compensation) is
/// reached via a self = shared_from_this() capture, keeping the runtime alive until
/// the same critical section that releases the permit - a precondition the old
/// plain-bool field did not have (it read/wrote a value, not a pointer). A future
/// caller that engages a permit without going through the runtime's own
/// shared_from_this()-captured callback path would need to establish this same
/// guarantee itself.
class CompensationPermit {
public:
    CompensationPermit() = default;
    explicit CompensationPermit(std::atomic<int>* slot) noexcept : slot_(slot) {}
    CompensationPermit(const CompensationPermit&) = delete;
    CompensationPermit& operator=(const CompensationPermit&) = delete;
    CompensationPermit(CompensationPermit&& other) noexcept
        : slot_(std::exchange(other.slot_, nullptr)) {}
    CompensationPermit& operator=(CompensationPermit&& other) noexcept {
        if (this != &other) {
            reset();
            slot_ = std::exchange(other.slot_, nullptr);
        }
        return *this;
    }
    ~CompensationPermit() { reset(); }
    /// Idempotent: a no-op if already released or never engaged.
    void reset() noexcept {
        if (slot_) {
            slot_->fetch_sub(1, std::memory_order_relaxed);
            slot_ = nullptr;
        }
    }

private:
    std::atomic<int>* slot_{nullptr};
};

/// rung 9c PR-5b hardening (#4221, same cpp-safety adjudication as CompensationPermit
/// above): move-only RAII guard for the disarm_retained_ live-lifecycle count (see
/// GuardianSparkRuntime::disarm_retained()'s own doc comment). The target counter is
/// already std::atomic<std::uint64_t>, so - same reasoning as CompensationPermit -
/// the destructor is unconditionally safe to run off-lock, giving a structural
/// backstop against a future terminal-removal path that forgets to release it.
class RetainedGuard {
public:
    RetainedGuard() = default;
    explicit RetainedGuard(std::atomic<std::uint64_t>* counter) noexcept : counter_(counter) {}
    RetainedGuard(const RetainedGuard&) = delete;
    RetainedGuard& operator=(const RetainedGuard&) = delete;
    RetainedGuard(RetainedGuard&& other) noexcept
        : counter_(std::exchange(other.counter_, nullptr)) {}
    RetainedGuard& operator=(RetainedGuard&& other) noexcept {
        if (this != &other) {
            reset();
            counter_ = std::exchange(other.counter_, nullptr);
        }
        return *this;
    }
    ~RetainedGuard() { reset(); }
    /// Idempotent: a no-op if already released or never engaged.
    void reset() noexcept {
        if (counter_) {
            counter_->fetch_sub(1, std::memory_order_relaxed);
            counter_ = nullptr;
        }
    }

private:
    std::atomic<std::uint64_t>* counter_{nullptr};
};

/// #10874: which admission refusals of a retained Disarm are worth redriving the moment a
/// slot of its class frees. Capacity and Ceiling are congestion. Every other failure
/// (LaunchFailed, AlreadyRunning, WorkerThrew, a throw building the call) stays with the
/// periodic sweep, so a persistent fault cannot drive a hot loop.
[[nodiscard]] constexpr bool is_redrivable_refusal(IoFailure f) noexcept {
    return f == IoFailure::CapacityExhausted || f == IoFailure::CeilingExhausted;
}

class YUZU_EXPORT GuardianSparkRuntime : public std::enable_shared_from_this<GuardianSparkRuntime> {
public:
    /// A recovery emits a PAIR of entries (guard.healthy + the verdict) that
    /// enqueue_all lands atomically, so the outbox must always hold at least two -
    /// a smaller cap would reject every recovery forever (permanent health-recovery
    /// loss). The constructor floors the configured capacity at this.
    static constexpr std::size_t kMinOutboxCapacity = 2;

    struct Config {
        std::size_t outbox_capacity{4096};
        /// #2233 item 3: bound on the wall-clock a caller (GuardianEngine::apply_rules
        /// / start_local / stop, all still holding their own mtx_ throughout) waits
        /// for one backend arm/disarm. Matches GuardianStateReader's Registry/Service
        /// state-read deadline (guardian_state_reader.hpp) - generous for local
        /// TP_WAIT setup and SCM admission, well under what a dead UNC path or a
        /// wedged SCM/sd-bus can hold a mechanism's own lock for. A logical deadline
        /// only: it cannot cancel the OS call itself (RegOpenKeyExW,
        /// WaitForThreadpoolWaitCallbacks, an SCM query, or a File probe already
        /// inside SparkEngine's per-type lock) - it bounds how long THIS caller waits
        /// for it, not the call's own lifetime (io_executor_'s orphan-exit contract,
        /// wired through GuardianEngine::active_io_workers(), covers the rest).
        /// Configurable (unlike a compile-time constant) so a test can shrink it for
        /// fast, deterministic timeout coverage without a real multi-second sleep.
        std::chrono::milliseconds backend_op_deadline{5000};
        /// M1 item (a): minutes-cadence backstop re-emission of guard.unhealthy for a
        /// rule still stuck Unknown, so a lost/coalesced edge cannot leave the server's
        /// errored view stale forever (edge-only emission made the edge the SOLE source
        /// of truth). 0 disables refresh (edge-only, pre-F5 behaviour). Effective
        /// granularity floors at the owning convergence lane's sweep cadence (file:
        /// ~600s) since a refresh can only fire on a committed re-evaluation.
        std::uint64_t errored_refresh_ms{300'000};
        /// M1 item (b): consecutive Convergence-reason Unknown READS (committed or
        /// outbox-rejected - #2992) after which a still-pending-initial rule is
        /// demoted off the 5s priority lane to its normal type-lane cadence (the read
        /// flood, not the wire flood - errored_refresh_ms above already bounds the
        /// wire side). 0 disables the sweep-count demotion arm.
        std::uint64_t pending_demote_sweeps{12};
        /// Elapsed-time companion to pending_demote_sweeps: demote once this much time
        /// has passed since the rule first went pending, even if convergence sweeps
        /// were sparse (Event-driven eval alone never advances the sweep counter).
        /// Checked on every Unknown pass regardless of reason or enqueue outcome
        /// (#2992). 0 disables the elapsed-time demotion arm.
        std::uint64_t pending_demote_ms{120'000};
        /// How long a service may stay between two states before it reads as unreadable.
        std::uint64_t service_pending_hold_ms{30'000};
        /// UP-14: the engine-owned emit ordinal this runtime stamps OutboxEntry::seq /
        /// boot_epoch from, shared with the legacy sink executor so one sequence covers both
        /// emit paths. Null means a private epoch-0 source: seq is still drawn (the cross-lane
        /// hold needs it nonzero) but no ordering pair reaches the wire. A shared_ptr, not a
        /// pointer to an engine member: the runtime outlives the engine's stack frame via
        /// the detached SparkEngine handler.
        std::shared_ptr<GuardianEmitSeqSource> emit_seq_source;
    };

    /// The runtime OWNS the reader and backend (shared_ptr): a queued handler that
    /// is detached at shutdown may run past GuardianEngine, so keeping the captured
    /// runtime alive must transitively keep everything the handler touches alive -
    /// a borrowed reader reference would UAF the moment the agent destroyed it under
    /// a detached mid-read. The clock callable must likewise be self-contained (the
    /// default captures nothing); a clock that borrows agent state reintroduces the
    /// same hazard.
    ///
    /// PRECONDITION (cpp-safety, adversarial review): every instance MUST be owned
    /// by a `shared_ptr<GuardianSparkRuntime>` for its ENTIRE lifetime (construct
    /// via `std::make_shared` - as `GuardianEngine::wire_spark_engine()` and every
    /// test fixture already do). `attach_rule()`'s claim path calls
    /// `shared_from_this()` (in `dispatch_arm_off_lock`, building the `submit()`
    /// completion callback) to keep the runtime alive on a detached
    /// `GuardianIoExecutor` worker; calling it on an instance with no owning
    /// `shared_ptr` throws `std::bad_weak_ptr` AFTER the claim is already queued and
    /// holds its `index_` mapping. That throw is caught in `dispatch_arm_off_lock`,
    /// which fails the claim (and every arm queued behind it) with "arm worker launch
    /// failed" and erases the entry - it does not permanently block the key. Not
    /// reachable today regardless (verified: every construction site uses
    /// `make_shared`), but this is a real precondition of the class now, not just of
    /// `enable_shared_from_this` abstractly.
    GuardianSparkRuntime(std::shared_ptr<IStateReader> reader,
                         std::shared_ptr<ISparkBackend> backend);
    GuardianSparkRuntime(std::shared_ptr<IStateReader> reader,
                         std::shared_ptr<ISparkBackend> backend, Config cfg,
                         RuntimeClock clock = RuntimeClock{});
    ~GuardianSparkRuntime();
    GuardianSparkRuntime(const GuardianSparkRuntime&) = delete;
    GuardianSparkRuntime& operator=(const GuardianSparkRuntime&) = delete;

    /// Build the SparkEngine queued handler for `rt`. It captures the shared_ptr
    /// (detach-safe) and routes each event to on_event. Static so the capture is
    /// unambiguously the shared_ptr and nothing else.
    static std::function<void(const SparkEvent&)> make_handler(std::shared_ptr<GuardianSparkRuntime> rt);

    /// Attach a rule: index it under spark_key(spec), arm the watcher on the
    /// key's 0->1 edge, and mark it pending its initial eval. Replaces any prior
    /// mapping for the same rule_id (a fresh generation + fresh eval state - the
    /// reconcile op at rung 7 is what preserves state across an identical
    /// re-push). Returns the new generation on success; an error string if the
    /// backend refused to arm, or this caller's bounded wait (cfg_.backend_op_deadline)
    /// ended first (the rule is left errored, NOT silently legacy - mutual
    /// exclusion; a timeout retries on the next push like any other arm failure).
    /// #2233 item 3 / rung 9c R5.2: for File/Registry/Service the actual backend call
    /// runs OFF registry_mu_ on a detached io_executor_ worker (submit()), and the
    /// commit runs in that worker's completion callback - every OTHER rule's
    /// attach/detach and evaluate_key proceed while this one's arm is pending, and a
    /// second attach on the SAME key QUEUES behind the in-flight claim (see KeyClaim)
    /// and commits against the same subscription when it lands, never a redundant
    /// backend arm and never a fail-fast. Interval/Startup/Disk stay synchronous/
    /// inline (never blocking OS watches).
    /// Blocking overload: it waits for its own claim, so it must never be called under
    /// GuardianEngine::mtx_ or from a mechanism worker. The engine's apply_rules/start_local
    /// use the NonWaiting overload below; this one is for tests and direct callers.
    std::expected<std::uint64_t, std::string> attach_rule(std::string rule_id, SparkSpec spec,
                                                          RuleAssertion assertion,
                                                          bool emit_compliant_edge);

    /// Detach a rule: drop it from the index, disarm the watcher on the key's ->0
    /// edge, mark its generation inactive, and purge its buffered outbox entries.
    /// Idempotent for an unknown rule.
    void detach_rule(const std::string& rule_id);

    /// Detach EVERY currently-attached rule (mirrors GuardianEngine's legacy
    /// stop_all_guards_locked()). For the reconcile op's full_sync branch: a
    /// full sync replaces the active set, so any spark-attached rule the new
    /// push omits must be withdrawn too, not just the ones the per-rule loop
    /// revisits. Equivalent to calling detach_rule() for every attached rule_id,
    /// but atomic under one registry_mu_ acquisition.
    void detach_all();

    /// #4415: detach every attached rule whose id is NOT in `keep` - detach_all()'s body
    /// minus the kept ids (detach_all() is this with an empty set). For the full_sync branch:
    /// an id the push omits is withdrawn here, an id it still carries is left to the per-rule
    /// reconcile (attach_rule), which either skips it as healthy and unchanged or rebuilds
    /// it. The epoch bump and the GLOBAL wedge-candidate sweep still cover every rule, kept
    /// ones included: a kept rule that still holds a retained wedge regains its candidacy
    /// when attach_rule re-observes it. A kept rule whose key is faulted (reported, or found so
    /// by the backend health check) or dead is detached as well, so a key shared by several rules
    /// is torn down and re-armed rather than rejoined by each of them.
    /// #5719: the kept rules this call detaches because their key's faulted bit was set (reported
    /// by the mechanism, or found Faulted, Dead or unreadable by the backend health sweep it runs
    /// first), one entry per such rule (a key shared by several kept rules yields one entry per
    /// sibling), each with `why` = the cause recorded for the key (PerKey::unhealthy_why, else
    /// KeyFaulted). Rules omitted from `keep` are NOT listed (they are not "kept"), and a healthy
    /// kept rule is not listed. Built under the same registry_mu_ hold as the detach (not
    /// pre-reserved); detach_all() discards it. It exists because, after this call, the
    /// kept rule's own attach sees EITHER KeyBusy (an io-class key whose disarm claim is still
    /// queued) OR FirstAttach (an inline type, or a disarm that already completed), never the
    /// key's cause: the return value is the only place the cause survives. A caller on the engine
    /// apply thread should prefer it over the reason attach_rule reports for these rules, but
    /// only for an attach that targets the entry's `key` (see ForcedRebuild).
    /// `key` is the spark key the rule was mapped to when the teardown inspected it (the key
    /// whose fault `why` records). A caller applying `why` to the rule's NEXT attach must do so
    /// only when that attach targets the same key: a rule kept on a faulted key and retargeted
    /// to another key in the same push is a first attach of the new key, not a rebuild for the
    /// old key's cause.
    struct ForcedRebuild {
        std::string rule_id;
        GuardianRebuildReason why{GuardianRebuildReason::None};
        std::string key;
    };
    [[nodiscard]] std::vector<ForcedRebuild> detach_rules_except(const std::set<std::string, std::less<>>& keep);

    /// The queued-handler body: resolve `ev.key` to its rules and run one
    /// evaluate_key(Event) pass. Safe to call on a detached thread post-shutdown
    /// (it observes the stopping flag and commits nothing).
    void on_event(const SparkEvent& ev);

    /// Evaluate every active rule on `key` against a single live re-read. A rule that `pre`
    /// (used only during the call) says wrote is judged by its read from before that write,
    /// and if every rule has one there is no live read. The sole eval path for all reasons. Serialised per key; commits a verdict to the
    /// outbox (or a health event on Unknown). No-op if stopping or the key is gone.
    /// `trigger` (#4606 criterion-10): the T_mechanism/T_handler context this pass was
    /// invoked with, when it was invoked from on_event() for a real Fired SparkEvent;
    /// absent for a Convergence-reason (or other no-event) pass. Purely diagnostic —
    /// never consulted by any eval/dispatch/commit decision.
    void evaluate_key(const std::string& key, EvalReason reason,
                       std::optional<EvalTrigger> trigger = std::nullopt,
                      const FixPreRead* pre = nullptr);

    /// #2818 poll backstop: scan every armed key and query the backend's
    /// subscription_health() for it, cheaply (no I/O). A Dead subscription is
    /// reported "errored" exactly like a delivered Lost notification would have -
    /// this is the delivery-guarantee backstop for TWO ways a genuine Lost
    /// notification can fail to land, not an independent detection path:
    ///   (1) a full Queued consumer channel silently drops it (queued_dropped_total);
    ///   (2) a dedup-race window (governance Gate 4 unhappy-path UP-4): a sibling
    ///       queues onto a key whose first arm is still in flight off-lock (rung 9c
    ///       R5.2 made this reachable for direct concurrent callers; the window is
    ///       the same size as before: backend call returned -> the completion
    ///       callback re-acquires registry_mu_ and writes keys_[key]); if that arm
    ///       delivers Lost BEFORE the commit writes keys_[key],
    ///       on_subscription_lost's staleness guard sees no keys_ entry yet, treats
    ///       the notification as stale, and discards it - the commit that follows
    ///       then persists a subscription that is already dead, with its one Lost
    ///       already consumed, for the head and every sibling alike. This sweep is
    ///       what actually recovers that case, bounded by its own cadence rather
    ///       than instant.
    /// Intended to be driven off GuardianConvergenceScheduler's existing ~5s priority
    /// lane - no new thread. Only a Dead subscription is acted on (reported like a Lost).
    /// A Faulted answer also sets PerKey::faulted (#4415), which a missed Faulted event would
    /// otherwise leave clear: an identical re-push consults the live health itself
    /// (attach_core), so this is the backstop for the full_sync scoped detach, not the skip
    /// decision's only source. It never clears the bit (a Recovered event does).
    void revalidate_subscriptions();

    /// Drain buffered emits through `send`. `send(const OutboxEntry&) -> SendResult`.
    /// Drains the Lifecycle audit log FIRST, then (only if it fully cleared) the
    /// compliance/health outbox - distinct structures internally (see
    /// GuardianLifecycleLog) but one send callback suffices since `send` can switch on
    /// OutboxEntry::domain. Holds drain_mu_ (single-drainer) and CYCLES outbox_mu_ per
    /// entry - the send runs with outbox_mu_ RELEASED (item 4), so a slow send never
    /// blocks enqueuers/heartbeat. The drain trigger (sink publication + reconnect +
    /// live wake-on-enqueue) is wired at rung 7; this is the mechanism. Returns the
    /// number SENT (not removed - a coalesced head counts as sent but is not popped).
    ///
    /// `limits` bounds ONE pass. Bounding exists because the caller's thread may carry
    /// OTHER periodic work (C0 #2298: the drain worker also runs journal retention).
    /// Unbounded, a slow stream drains the whole window - up to 4096 lifecycle entries -
    /// head-of-line blocking that work; on a slow link that starves retention until the
    /// journal hits its write ceiling and DROPS audit records. A caller that bounds a pass
    /// should re-drain immediately while `truncated` comes back true.
    struct DrainLimits {
        /// 0 = unbounded (the historical behaviour).
        std::size_t max_entries{0};
        /// Wall-clock cap on one pass, checked between sends. 0 = unbounded. A COUNT bound
        /// alone is not a safety bound: one slow-but-succeeding send makes an N-entry pass
        /// arbitrarily long, and the caller may be holding up a join (#2298 Sol review).
        std::chrono::milliseconds max_wall{0};
        /// Checked BEFORE every send. Lets a caller stop starting new sends the moment
        /// shutdown is requested rather than at the end of a whole bounded pass. The
        /// in-flight send is not interruptible; no further one begins.
        std::function<bool()> should_stop{};
        /// Fraction reserved for the compliance/health outbox so a busy lifecycle log cannot
        /// consume the entire pass. Applies to BOTH dimensions: the entry count and (gated on
        /// `max_wall > 0`, not on `max_entries`) the wall clock. The guarantee is that
        /// compliance gets an opportunity to START - not a slice of time, since an in-flight
        /// send cannot be interrupted. Unused lifecycle allowance rolls
        /// over, so this costs nothing when lifecycle is quiet. Load-bearing: draining
        /// lifecycle first with a SHARED budget silently recreated the detection blackout
        /// that Gate 4 UP-3 removed - compliance simply never ran (#2298 Sol review).
        std::size_t compliance_reserve_num{1};
        std::size_t compliance_reserve_den{2};
    };
    struct DrainOutcome {
        std::size_t sent{0};
        /// A limit cut the pass short (count, wall-clock, or should_stop) and entries may
        /// remain. The caller should re-drain without waiting rather than sleep.
        bool truncated{false};
    };
    /// Free slots in the lifecycle send window, sampled without a lock held by the caller.
    /// Used by the replay path as a pure OPTIMISATION - to avoid building entries for a batch
    /// that plainly cannot fit. It is NOT the authority on whether a batch was blocked: that
    /// comes back from try_page_batch's PageOutcome, decided under outbox_mu_, because this
    /// value can be stale by the time the attempt happens (#2345).
    [[nodiscard]] std::size_t lifecycle_headroom() const;
    /// Snapshot of the event_ids currently in the lifecycle send window, taken ONCE per replay
    /// pass. Lets the replay path size a candidate by its NET-NEW records rather than its raw
    /// entry count without taking outbox_mu_ per candidate. Same status as lifecycle_headroom():
    /// an optimisation, stale the moment it returns, never the authority - try_page_batch's
    /// PageOutcome decides under the lock (#2345 Gate 8 QE).
    [[nodiscard]] std::unordered_set<std::string> lifecycle_event_ids() const;

    std::size_t drain(const std::function<SendResult(const OutboxEntry&)>& send);
    DrainOutcome drain_bounded(const std::function<SendResult(const OutboxEntry&)>& send,
                               const DrainLimits& limits);

    // --- Durable lifecycle journal - staging seam (item 7 PR-Ag) ------------
    // Staging lives HERE (co-located with lifecycle_log_ under outbox_mu_) because
    // DISARM must stage inside detach_rule_locked. The KvStore-backed
    // persist/page/retention live in an engine-owned GuardianLifecycleJournal that
    // drives these via the narrow API below. The runtime NEVER touches a KvStore:
    // it is the detach-survival object and must OWN everything it touches (file
    // header), so the durable seam stays in the engine.
    //
    // The same rule governs Spark's baseline-on-arm capture (#4045, further below):
    // evaluate_key STAGES the capture edge here (a bounded map insert, no I/O) and the
    // engine-owned GuardianBaselinePersister persists it to the #4021 baseline record;
    // the runtime never sees the KvStore.

    /// A FIFO copy of the currently-staged (built + validated, not-yet-persisted)
    /// records. Immutable view; the caller serialises + writes them, then calls
    /// erase_persisted_prefix() for the count it durably wrote.
    /// A staging snapshot and the overflow-drop count observed WITH it, under one lock. The
    /// pair travels together because erase_persisted_prefix needs both to identify the prefix
    /// it wrote rather than trust an index a concurrent overflow drop can shift; returning
    /// them as one value is what stops a caller taking the snapshot and forgetting the count,
    /// which is the mistake that produced the bug in the first place.
    struct PendingSnapshot {
        std::vector<std::shared_ptr<const JournalRecord>> records;
        std::uint64_t drops_at_snapshot{0};
    };
    [[nodiscard]] PendingSnapshot snapshot_pending() const;

    /// Drop the oldest `n` staged records (those a persist just durably wrote).
    /// Clamped to the current size.
    /// TEST-ONLY: perform `n` overflow drop-oldest steps exactly as stage_pending_locked does
    /// at kMaxPendingJournalRecords (erase the front, count it). Reaching the real 4096-record
    /// ceiling from a test would need 4096 arms, which is why the interleaving that this
    /// models - a front-drop landing between snapshot_pending() and erase_persisted_prefix() -
    /// had no coverage. No production caller.
    void drop_oldest_pending_for_test(std::size_t n) {
        std::lock_guard<std::mutex> ob{outbox_mu_};
        // (std::min), not std::min: MSVC's min() macro would clobber it in a windows.h TU.
        n = (std::min)(n, pending_journal_.size());
        pending_journal_.erase(pending_journal_.begin(),
                               pending_journal_.begin() + static_cast<std::ptrdiff_t>(n));
        journal_stage_dropped_.fetch_add(n, std::memory_order_relaxed);
    }

    /// `drops_at_snapshot` is journal_stage_dropped() as read WITH the snapshot. It is what
    /// makes the erase identify the prefix rather than trust an index that a concurrent
    /// overflow drop can shift underneath it.
    void erase_persisted_prefix(std::size_t n, std::uint64_t drops_at_snapshot);

    /// Outcome of a page attempt, decided UNDER outbox_mu_ so it reflects the window as it
    /// actually was. A bare count could not distinguish "the window had no room for this
    /// batch" from "every entry was already a member" - opposite situations, and the caller
    /// needs the first to know a backlog is waiting (#2345 Gate 3).
    struct PageOutcome {
        std::size_t added{0};          ///< entries newly enqueued
        bool blocked_for_headroom{false}; ///< the batch did not fit, atomically observed
        std::size_t required{0};       ///< entries the batch needed when blocked
    };
    /// Page a REPLAYED batch into the send window: iff the window has >= batch-size headroom,
    /// enqueue each entry NOT already present (window-scan membership, no allocating set).
    /// Paged entries enter lifecycle_log_ ONLY (they are already durable - never
    /// pending_journal_). Does NOT wake the drain; the caller drives sending.
    ///
    /// Reports WHY nothing was added via PageOutcome above: a bare count could not separate
    /// "no room for this batch" from "every entry already a member", and the caller needs the
    /// first to know a backlog is waiting (#2345).
    [[nodiscard]] PageOutcome try_page_batch(std::vector<OutboxEntry> entries);

    /// Back-fill provenance onto the LIVE window entries of a just-persisted batch (review M3),
    /// so a live send writes its sent-label rather than the batch later ageing out counted
    /// evicted_without_send_evidence. Called from the engine persist boundary; takes outbox_mu_.
    /// `event_ids` are the batch's records in order; `last_event_id` is its last-in-batch record.
    void backfill_batch_provenance(const std::string& batch_key,
                                   const std::vector<std::string>& event_ids,
                                   const std::string& last_event_id);

    /// Current staged-record depth (gauge). Takes outbox_mu_.
    [[nodiscard]] std::size_t pending_journal_depth() const;

    // Staging integrity counters (design §2 loss table). Lock-free.
    [[nodiscard]] std::uint64_t journal_stage_dropped() const noexcept {
        return journal_stage_dropped_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t journal_stage_failures() const noexcept {
        return journal_stage_failures_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t journal_field_rejected() const noexcept {
        return journal_field_rejected_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t journal_clock_rejected() const noexcept {
        return journal_clock_rejected_.load(std::memory_order_relaxed);
    }

    // --- #4045: staged baseline captures (Spark's side of the #4021 baseline store) ----------
    /// One file-hash-equals baseline-on-arm capture, staged for the engine-owned persister.
    /// `path` is the RAW spark path (the same string the engine's arm-time seed fingerprints,
    /// so the persisted fingerprint and the seed lookup cannot disagree).
    struct CapturedBaseline {
        std::string rule_id;
        std::string path;
        std::string hash;
    };
    /// A COPY of every staged capture (registry_mu_ standalone, strong guarantee: a throw leaves
    /// staging untouched, because nothing is moved or erased). Deliberately NOT gated on
    /// stopping_: the engine's stop() flush runs AFTER begin_stop(), and a stopping_
    /// early-return would silently empty it. The caller persists the copies and then calls
    /// erase_staged_baselines_if_unchanged() for the ones that reached the KV record.
    [[nodiscard]] std::vector<CapturedBaseline> snapshot_staged_baselines() const;
    /// Erase each entry of `done` from staging iff (rule_id, path, hash) are STILL identical
    /// (registry_mu_ standalone; the erases themselves cannot throw). A newer capture or a
    /// retarget for the same rule_id stays staged. Call ONLY for captures whose persist
    /// returned Written or Refused: a Failed one stays staged, so a failure never loses it.
    /// Fires NO waker (a failing KV must not spin the drain worker).
    void erase_staged_baselines_if_unchanged(std::span<const CapturedBaseline> done);
    /// Stage the committed hash of every generation whose capture is committed but could not be
    /// staged (RuleGeneration::baseline_unstaged: an allocation failure), under registry_mu_.
    /// GuardianEngine::stop() calls it after the drain worker has joined and before its final
    /// persist pass: a stop withdraws no rule, so the withdrawal staging would never run and the
    /// capture would die with the process. Not gated on stopping_ (like snapshot_staged_baselines);
    /// an entry that cannot be staged again is counted by stage_baseline_locked, stays flagged
    /// for the next call, and is lost to this process if no later call stages it. The engine
    /// calls this on every stop() (#5641). Idempotent: a staged generation's flag is cleared,
    /// and a failed one stays flagged, so a repeated call retries it. Returns how many captures
    /// are STILL unstaged afterwards (the engine logs a non-zero count, once: the drop counter
    /// dies with the process). May throw only from the lock itself; the engine firewalls it.
    [[nodiscard]] std::size_t stage_unstaged_baselines();
    /// TEST-ONLY: whether stopping_ was already set when the last stage_unstaged_baselines() ran
    /// (1 yes, 0 no, -1 it has not run). Pins the sweep AFTER the runtime's begin_stop(): moved
    /// earlier, a commit could still stage between the sweep and the Stop pass. No production
    /// caller.
    [[nodiscard]] int unstaged_sweep_stopping_for_test() const noexcept {
        return unstaged_sweep_stopping_for_test_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::size_t staged_baseline_count_for_test() const;
    /// TEST-ONLY: stage `rule_id`'s capture through the production staging rule (first capture
    /// wins on one path; a different path replaces and is counted). No production caller.
    void stage_baseline_for_test(const std::string& rule_id, const std::string& path,
                                 const std::string& hash);
    /// TEST-ONLY: make the next `n` stage_baseline_locked calls take the allocation-failure
    /// path (nothing is staged, each failure is counted, and the generation keeps its baseline
    /// but remembers it is unstaged). No production caller.
    void fail_next_stage_baseline_for_test(int n = 1) noexcept {
        fail_next_stage_baseline_.store(n, std::memory_order_relaxed);
    }
    /// TEST-ONLY: make the next snapshot_staged_baselines() throw bad_alloc before it touches
    /// staging (a throw must leave staging untouched). No production caller.
    void fail_next_snapshot_for_test() noexcept {
        fail_next_snapshot_.store(true, std::memory_order_relaxed);
    }
    /// TEST-ONLY: make the next stage_unstaged_baselines() throw bad_alloc before it takes its
    /// lock (as if the lock failed). Consumed once. No production caller.
    void fail_next_unstaged_sweep_for_test() noexcept {
        fail_next_unstaged_sweep_.store(true, std::memory_order_relaxed);
    }
    /// TEST-ONLY: make the next attach_core inherit-the-staged-hash copy throw bad_alloc (the
    /// copy happens BEFORE the prior generation is detached, so the prior arm must survive).
    /// No production caller.
    void fail_next_inherit_copy_for_test() noexcept {
        fail_next_inherit_copy_.store(true, std::memory_order_relaxed);
    }
    /// True iff at least one capture is staged (registry_mu_ standalone). The persister's
    /// no-store branch uses it to count a capture that has nowhere to go.
    [[nodiscard]] bool has_staged_baselines() const;
    /// Staging attempts that failed or displaced a capture: an allocation failure while staging
    /// (one per failed ATTEMPT: the baseline stays committed and staging is retried at every
    /// later evaluation of the generation, each failed retry counted again, so a capture that
    /// eventually stages still leaves its failed attempts here), or a retarget that replaced a
    /// still-unpersisted capture of another path (that capture is gone; legacy loses it on any
    /// failed write too, with no retry). It also counts the one failure that is not a staging
    /// attempt: attach_core's read-back of a capture that staged successfully, when the copy
    /// of its hash throws (the staged original stays, the live arm captures afresh; no separate
    /// counter, the effect is the same one the tag already reports). GuardianBaselinePersister
    /// reads this through staged_baseline_drops_source() so the heartbeat getter needs no
    /// runtime lock.
    /// A retarget landing in the instant between a capture's write and its erase also counts:
    /// the count is an upper bound on lost captures, never an under-count.
    [[nodiscard]] std::uint64_t staged_baseline_drops() const noexcept {
        return staged_baseline_drops_->load(std::memory_order_relaxed);
    }
    /// The drop counter itself, shared so a reader outlives this object safely (the persister
    /// keeps it for the lock-free heartbeat getter). Set once at construction, never reseated.
    [[nodiscard]] std::shared_ptr<const std::atomic<std::uint64_t>> staged_baseline_drops_source()
        const noexcept {
        return staged_baseline_drops_;
    }
    /// #5605: the live size of the staging map (staged_baselines_.size()), mirrored into an
    /// atomic so the heartbeat can read it with no lock. It is a CURRENT count of captures
    /// staged and not yet erased after their KV write, not a pass-end count. Shared so a reader
    /// (the persister) outlives this object safely. Set once at construction, never reseated.
    [[nodiscard]] std::shared_ptr<const std::atomic<std::uint64_t>> staged_baseline_count_source()
        const noexcept {
        return staged_baseline_count_;
    }
    /// TEST-ONLY: the mirror's current value, for asserting mirror == staged_baselines_.size()
    /// after every staging operation (the invariant the counted self-heal also enforces).
    [[nodiscard]] std::uint64_t staged_baseline_count_mirror_for_test() const noexcept {
        return staged_baseline_count_->load(std::memory_order_relaxed);
    }
    /// TEST-ONLY: how many times a read site found the mirror different from the map's real size
    /// and repaired it (store(size())). Always 0 unless a future write site forgets the mirror;
    /// never exposed on the wire.
    [[nodiscard]] std::uint64_t staged_baseline_mirror_resyncs_for_test() const noexcept {
        return staged_baseline_mirror_resyncs_.load(std::memory_order_relaxed);
    }
    /// TEST-ONLY: overwrite the mirror (under registry_mu_) with a value that disagrees with the
    /// map, to drive the self-heal in snapshot_staged_baselines() and
    /// erase_staged_baselines_if_unchanged().
    void skew_staged_baseline_mirror_for_test(std::uint64_t value) {
        std::lock_guard<std::mutex> lk{registry_mu_};
        staged_baseline_count_->store(value, std::memory_order_relaxed);
    }
    /// Repeat Unknown evaluations whose guard.unhealthy was edge-suppressed (M1): a rule
    /// stuck errored is re-evaluated every convergence tick to catch recovery, but only the
    /// first Unknown of an episode emits a health event. Non-zero means at least one rule is
    /// persistently errored - the count is the number of ticks NOT flooded onto the wire.
    [[nodiscard]] std::uint64_t unhealthy_suppressed() const noexcept {
        return unhealthy_suppressed_.load(std::memory_order_relaxed);
    }
    /// M1 item (a): guard.unhealthy re-emissions for a rule still stuck Unknown, sent
    /// at errored_refresh_ms cadence so a lost/coalesced edge cannot leave the
    /// server's errored view stale forever. Distinct from unhealthy_suppressed() -
    /// this counts entries actually PUT ON THE WIRE (the refresh channel), the other
    /// counts ticks that were NOT (still bounded by errored_refresh_ms in between).
    [[nodiscard]] std::uint64_t unhealthy_refreshed() const noexcept {
        return unhealthy_refreshed_.load(std::memory_order_relaxed);
    }
    /// M1 item (b): rule_ids demoted off the 5s convergence priority lane to their
    /// normal type-lane cadence after pending_demote_sweeps consecutive Convergence-
    /// reason Unknown reads (committed or outbox-rejected - #2992) or pending_demote_ms
    /// elapsed, whichever first. A counted metric, not a silent behavior change
    /// (Option-A: every loss/suppression/resource-shedding channel is observable).
    [[nodiscard]] std::uint64_t priority_demoted() const noexcept {
        return priority_demoted_.load(std::memory_order_relaxed);
    }
    /// #2233 item 3 / rung 9c R5.2: attach_rule callers whose bounded wait
    /// (cfg_.backend_op_deadline) on their own claim ended before it resolved -
    /// whether the claim was still queued behind a sibling (queue-wait expiry) or
    /// already dispatched (the caller abandons it; the completion callback finishes
    /// it and disarms a late success) - PLUS submit_disarm_off_lock calls that hit
    /// the same deadline waiting on a backend disarm (detach_rule/detach_all/the
    /// prior-generation paths and the drain's own compensating disarm) - one shared
    /// counter for both directions, not just arm. Lock-free. Does NOT distinguish
    /// this from executor admission rejections (AlreadyRunning, CapacityExhausted,
    /// CeilingExhausted) at this surface - tracked separately, see #3813.
    [[nodiscard]] std::uint64_t backend_op_timeouts() const noexcept {
        return backend_op_timeouts_.load(std::memory_order_relaxed);
    }
    /// rung 9c R5.2: attach_rule calls that QUEUED behind an in-flight or retained
    /// same-key claim instead of dispatching a redundant backend arm (the shape that
    /// replaced #2233 item 3's fail-fast "busy" rejection). Unreachable via
    /// GuardianEngine's mtx_-serialised production callers until PR-2's cutover;
    /// exercised by direct concurrent callers of this class (tests). Lock-free.
    [[nodiscard]] std::uint64_t backend_op_queued() const noexcept {
        return backend_op_queued_.load(std::memory_order_relaxed);
    }
    /// rung 9c R5.2: disarm claims the executor refused at admission (capacity, key,
    /// ceiling, launch) and that were RETAINED at the head of their key entry rather
    /// than dropped (the #3415 gap, now counted); each is re-driven by a freed slot
    /// of its class (capacity and ceiling refusals, #10874), the next same-key event,
    /// or redrive_retained_disarms().
    ///
    /// up-5 (#4221, rung 9c PR-5b): the number CURRENTLY retained - i.e. awaiting a
    /// redrive and not yet finally resolved. Was a monotonic, cumulative-since-boot
    /// event counter before this PR (correction recorded on issue #4221's own
    /// comment thread: a monotonic counter cannot answer "is anything stuck right
    /// now"); now a real lifecycle count, decremented on this same claim's own
    /// successful completion or any other terminal removal (Stopped-drop,
    /// DeadSubscription shortcut) - see mark_retained_locked()/clear_retained_
    /// locked(). A repeated refusal on the SAME already-retained claim
    /// (KeyClaim::retained_guard's own engaged check in mark_retained_locked())
    /// never inflates this past 1 for that claim. Lock-free read.
    [[nodiscard]] std::uint64_t disarm_retained() const noexcept {
        return disarm_retained_.load(std::memory_order_relaxed);
    }
    /// rung 9c R5.2: queued (never dispatched) claims dropped by begin_stop(), plus
    /// disarm claims the executor refused with Stopped. Increments only during shutdown
    /// and resets on restart, so it is rarely observable on the fleet. Lock-free.
    [[nodiscard]] std::uint64_t claims_dropped_at_stop() const noexcept {
        return claims_dropped_at_stop_.load(std::memory_order_relaxed);
    }
    /// up-3 (#4221): an arm was refused admission because its compensating-disarm
    /// reservation pool was exhausted (compensation_reserved_count_ at capacity for
    /// its IoClass) - the arm never dispatched, no backend call ran. Since #5168 a
    /// clean claim is PARKED and redriven rather than failed, and this counts those
    /// deferrals as well as the terminal refusals of dirty claims; arms_parked_total()
    /// counts first parkings from every cause. Lock-free.
    [[nodiscard]] std::uint64_t compensation_reservation_refused() const noexcept {
        return compensation_reservation_refused_.load(std::memory_order_relaxed);
    }
    /// up-3 (#4221): a claim's compensation-observation deadline (KeyClaim::
    /// compensation_deadline, from cfg_.backend_op_deadline) was observed elapsed by
    /// expire_overdue_claims()'s maintenance pass, counted once per claim
    /// (compensation_deadline_observed latches). Observation-only in 5b - see the
    /// KeyClaim field's own doc comment; does not release anything. Lock-free.
    [[nodiscard]] std::uint64_t compensation_deadline_elapsed() const noexcept {
        return compensation_deadline_elapsed_.load(std::memory_order_relaxed);
    }
    /// up-2 (#4221, rung 9c PR-5c): a genuinely new claimant (different rule_id)
    /// was refused immediately against a Wedged key's head. Lock-free.
    [[nodiscard]] std::uint64_t wedged_refusals() const noexcept {
        return wedged_refusals_.load(std::memory_order_relaxed);
    }
    /// up-2 (#4221, rung 9c PR-5c): an identical (rule_id, spec) retry re-observed
    /// a Wedged key's existing head receipt instead of queuing a new claim.
    /// Lock-free.
    [[nodiscard]] std::uint64_t wedged_reobservations() const noexcept {
        return wedged_reobservations_.load(std::memory_order_relaxed);
    }
    /// Governance Gate 8 fix (rung 9c PR-5d /governance run): a wedged claim's
    /// late arm success was refused adoption because `rules_` already held an
    /// entry for its rule_id - NOT necessarily a bug. Reachable via entirely
    /// ordinary desired-state churn, no fault injection needed: rule R wedges on
    /// key A; R is redeployed to key B (commits normally, `rules_[R]` now live on
    /// B); R is redeployed BACK to key A while the ORIGINAL key-A arm is still
    /// in flight - `is_retained_wedge()` never consults `rg->active`, so the
    /// still-outstanding claim is genuinely re-observed and its adoption
    /// candidacy restored; when that original arm eventually completes, this
    /// counter increments and the stale success is safely disarmed instead of
    /// being adopted over the live key-B generation. A sustained, climbing rate
    /// is worth investigating (a rule redeploying faster than its own arm calls
    /// resolve), but a nonzero count alone is NOT itself evidence of a bug -
    /// unlike wedged_refusals_/wedged_reobservations_ above, whose triggers are
    /// narrower. Lock-free.
    [[nodiscard]] std::uint64_t wedge_adopt_stale_refused() const noexcept {
        return wedge_adopt_stale_refused_.load(std::memory_order_relaxed);
    }
    /// rung 9c R5.2: completion-callback drains whose OWN bookkeeping threw (not a
    /// commit throw, which is delivered to the waiter) - the firewall published a
    /// terminal outcome on every claim and dropped the entry. Since #5168 it is also
    /// bumped where a parked-arm step failed and the claim stayed a NON-terminal Queued
    /// head (a waiter-deque push that threw, a dispatch of a taken claim that threw).
    /// Lock-free.
    [[nodiscard]] std::uint64_t claim_drain_failures() const noexcept {
        return claim_drain_failures_.load(std::memory_order_relaxed);
    }
    /// #5719 item 4: times probe_key_health's backend-health query threw. Effect: that attach
    /// found the key's health unknown, so it did NOT skip: the rule was rebuilt (torn down and
    /// re-armed) although it may have been healthy and unchanged, and it is tallied as
    /// health_unknown on the full_sync rebuild line. Exported as heartbeat tag
    /// `yuzu.guardian_health_probe_failures` (#7658) while prefer_spark_ is true; the throw itself
    /// is not logged.
    /// probe_key_health is called only from attach_core, which the engine reaches only on the
    /// Spark path (prefer_spark_ true), so this stays zero while prefer_spark_ is false.
    /// Lock-free relaxed read.
    [[nodiscard]] std::uint64_t health_probe_failures() const noexcept {
        return health_probe_failures_.load(std::memory_order_relaxed);
    }
    /// #5719 item 4: times sweep_key_health could not take its snapshot of the armed keys (any
    /// exception, in practice an allocation failure). Effect: the sweep was skipped for that ONE
    /// call and nothing else changed. From the convergence scheduler's poll backstop
    /// (revalidate_subscriptions, which the engine starts only while prefer_spark_ is true) it
    /// means a Dead key was not reported on that tick; from a full_sync's scoped detach
    /// (detach_rules_except runs the sweep whenever the push carries a rule) it means the kept
    /// rules' faulted bits were not refreshed from the backend for that push, so a key that was
    /// already deaf was not torn down by it. A later full_sync or poll tick repairs it. Unlike
    /// health_probe_failures, the scoped-detach call site IS reached with prefer_spark_ false (the
    /// runtime is wired regardless of it), but no key is armed on the Spark path then, so the
    /// snapshot is of an empty registry and allocates nothing: the counter is zero in practice.
    /// Exported as heartbeat tag `yuzu.guardian_sweep_snapshot_failures` (#7658) while
    /// prefer_spark_ is true; the throw itself is not logged. Lock-free relaxed read.
    [[nodiscard]] std::uint64_t sweep_snapshot_failures() const noexcept {
        return sweep_snapshot_failures_.load(std::memory_order_relaxed);
    }
    /// #5719 item 4: times sweep_key_health's backend-health query threw for one key, counted once
    /// per throwing key per sweep (the sweep still visits the other keys). Effect: that key was
    /// treated as unhealthy by the scoped detach (so its rules were torn down and re-armed for
    /// that push) or ignored by the poll backstop (it was not reported dead on that tick), for
    /// that one sweep. The sweep runs in production full_syncs that carry rules, but over an
    /// empty key registry while prefer_spark_ is false, so there is no query to throw and the
    /// counter is zero for that reason. Exported as heartbeat tag
    /// `yuzu.guardian_sweep_health_query_failures` (#7658) while prefer_spark_ is true; the throw
    /// itself is not logged. Lock-free relaxed read.
    [[nodiscard]] std::uint64_t sweep_health_query_failures() const noexcept {
        return sweep_health_query_failures_.load(std::memory_order_relaxed);
    }
    /// TEST-ONLY (#5719): make the next sweep_key_health snapshot throw bad_alloc inside its try
    /// (consumed once, after the registry_mu_ lock_guard and before the reserve). Distinct from fail_next_snapshot_for_test (baseline
    /// staging). No production caller.
    void fail_next_sweep_snapshot_for_test() noexcept {
        fail_next_sweep_snapshot_.store(true, std::memory_order_relaxed);
    }
    /// Test seam: claims currently queued on `key` (0 when the key has no entry).
    [[nodiscard]] std::size_t claim_queue_depth_for_test(const std::string& key) const;
    /// Test seam (R5.7): {detach_epoch_, gen_counter_} snapshot, registry_mu_
    /// held internally. Lets a test assert the fence invariant directly -
    /// detach_all() bumps the epoch by exactly one, and every attach after it
    /// returns an incarnation strictly greater than the floor it reported -
    /// without needing log capture.
    [[nodiscard]] std::pair<std::uint64_t, std::uint64_t> application_fence_for_test() const;
    struct ArmReceipt;
    /// #4508: read-only claims_ walk; W1 requires at most one candidate per rule.
    [[nodiscard]] std::size_t wedge_candidate_count_for_test(const std::string& rule_id) const;
    /// Requires both FIFO-front identity membership and is_wedge_candidate_locked.
    /// Reuses only wedge_episode_locked's membership shape, not its Dispatched
    /// gate: is_retained_wedge (defined in the .cpp) also accepts Dispatching.
    /// A refused, popped claim can retain every candidate field under a different
    /// committed generation (CH-4); receipt history alone cannot prove membership.
    /// False after adoption or pop even though receipt_status stays Wedged.
    [[nodiscard]] bool receipt_wedge_candidate_for_test(const ArmReceipt& receipt) const;
    /// Committed generation's active bit, or nullopt if absent (CH-3 W0 pin).
    [[nodiscard]] std::optional<bool> rule_active_for_test(const std::string& rule_id) const;
    /// #3816 / rung 9c R5.2: an arm's completion callback found a live subscription
    /// nobody was left to adopt - the head's caller had already timed out and no
    /// queued sibling was still waiting - so it disarmed it (a bounded run() on the
    /// same worker; a direct call on any non-timeout executor failure). The runtime's own
    /// late-SUCCESS-specific view (#3813's distinction kept at the source). Lock-free.
    [[nodiscard]] std::uint64_t backend_op_late_arms() const noexcept {
        return backend_op_late_arms_.load(std::memory_order_relaxed);
    }
    /// Live backend I/O workers for #2233 item 3's bounded arm/disarm executor - a
    /// second source GuardianEngine::active_io_workers() must sum alongside the
    /// state reader's own count for the process orphan-exit contract to stay
    /// accurate (hard_exit.hpp / guardian_io_executor.hpp).
    [[nodiscard]] std::size_t active_backend_op_workers() const {
        return io_executor_.active_worker_count();
    }

    /// Test seam (#3848): the bounded arm/disarm executor's own per-class counters,
    /// which this class otherwise never surfaces anywhere.
    ///
    /// WHY A TEST NEEDS THEM. backend_op_timeouts() counts ONLY IoFailure::Timeout. An
    /// arm or disarm the executor refuses outright - AlreadyRunning (the (class, key)
    /// single-flight ticket is still held) or CapacityExhausted (the per-class quota is
    /// full) - is counted NOWHERE at this surface (rung 9c R5.2: a refused DISARM is
    /// now retained + counted by disarm_retained(), but the executor-side breakdown
    /// still is not). A concurrency test that reconciles
    /// "every id armed" against "every id disarmed" therefore cannot distinguish a
    /// genuinely leaked subscription from a disarm the executor simply declined to run:
    /// both present as a surplus. Reading rejected_key/rejected_capacity and requiring
    /// them ZERO is what turns that reconciliation from "the lane partition made a
    /// collision unlikely" into an actual proof.
    ///
    /// TEST-ONLY ON PURPOSE, and the production gap is real and SEPARATE: the runtime
    /// still has no egress for these counters; a refused disarm is retained rather than
    /// dropped since rung 9c PR-1 (disarm_retained()), but the per-cause breakdown is
    /// still invisible to an operator. Tracked as #3415
    /// (docs/spark-legacy-delta-registry.md) - do NOT read this accessor as having
    /// closed it.
    [[nodiscard]] GuardianIoExecutor::Stats io_executor_stats_for_test() const {
        return io_executor_.stats();
    }
    /// Test seam (rung 9c R5.2): make the executor refuse the next launch(es) with
    /// LaunchFailed, so a disarm claim's retained-after-admission-refusal path can be
    /// exercised deterministically (the runtime's own executor is not injectable).
    /// Sticky until reset, like GuardianIoExecutor::set_fail_launch_for_test.
    void set_io_executor_fail_launch_for_test(bool v) { io_executor_.set_fail_launch_for_test(v); }
    /// R5.2 drain seam (adversarial-review fix round, C1/K1'): invoked on the
    /// on_arm_complete worker in the ONE gap where a key's outcome is decided but its
    /// claims are still unpublished - between step (1)'s unlock and the compensating
    /// disarm - which exists ONLY when a compensating disarm is owed. An ADOPTED commit
    /// publishes and pops inside step (1) itself and never reaches the hook; a test
    /// asserting "the hook did not fire" on a plain successful attach pins that. Set
    /// before triggering the drain; copied under registry_mu_ at the drain's start.
    void set_drain_gap_hook_for_test(std::function<void()> hook);
    /// rung 9c PR-5c (#4221) test seam: fires exactly once, at the very top of
    /// dispatch_arm_off_lock(), before that function takes registry_mu_ at all - a
    /// hook body is free to call expire_overdue_claims() or anything else needing
    /// that lock without deadlocking. This is the window a caller-side timeout
    /// needs to land in, racing either the reservation check or the executor
    /// submission further down in that function, to reproduce the
    /// Dispatching-window race deterministically. Set before triggering the
    /// dispatch; consumed (moved out, resetting to empty) under registry_mu_.
    void set_dispatch_entry_hook_for_test(std::function<void()> hook);
    /// #10874 test seam: fires at most once, off-lock, between a Disarm's submit() return
    /// and the re-lock that settles the admission result. The hook may set it again.
    void set_disarm_post_submit_hook_for_test(std::function<void()> hook);
    /// #5719 test seam: fires at most once, in attach_rule(NonWaiting), after attach_core()
    /// returned Pending and before that function re-inspects its claim (an attach that returns
    /// Armed, Failed or Reobserved earlier leaves it set). The hook runs with
    /// registry_mu_ RELEASED (the one acquisition the re-inspection needs is dropped and retaken
    /// around it, so an empty hook costs production nothing). A hook that waits for the claim to
    /// settle makes the re-inspection deterministically take its Armed return, the "completion
    /// preceded resumption" case that no timing-free test could otherwise force. Set before the
    /// attach; consumed (moved out) under registry_mu_.
    void set_attach_resume_hook_for_test(std::function<void()> hook);
    /// R5.2 drain fault seam (C2/K5): a point is consumed once, the next time execution
    /// reaches its call site; it is not tied to one entry point. Points 1, 2, 4, 5, 8 and
    /// 12 are in on_arm_complete. Points 3, 6 and 7 are in publish_arm_verdicts_locked,
    /// which on_arm_complete calls and finalize_arm_compensation (the compensation worker)
    /// also calls; on the compensating path on_arm_complete returns before publishing.
    /// Point 9 is in synthesize_fallback_outcome_locked (the reaper), 10 in
    /// dispatch_parked_arm_guarded (reached from several callers, among them
    /// redrive_parked_arms and finalize_arm_compensation's class_refill dispatch), 11 in
    /// park_congested_arm_locked (a congested-arm parking push), 16 in
    /// reap_stranded_claims_locked's refill push, and 13-15 in the orphan pass (see each
    /// below).
    /// 1 = std::bad_alloc before the fifo snapshot (after `compensating` took ownership
    /// of a successful arm); 2 = a throw right after the first commit adopted the
    /// subscription (before its verdict is staged); 3 = a throw inside the publish
    /// after the verdicts were written into the claims but before the pop (governance
    /// pass-3 ch-1 seam: exercises step (3)'s catch and the terminal-head pop); 4 = a
    /// throw before the compensating-disarm continuation's allocation, i.e. while `sub`
    /// is captured in a local but before `built`/`cont` exist (adversarial review C1,
    /// PR #4318 fjarvis: proves the direct-disarm-and-fall-through recovery, not a
    /// std::terminate, is what happens here); 5 = a throw AFTER that allocation
    /// succeeded but while copying `key` into it, i.e. `built` is alive but `cont`
    /// is STILL null (Gate 8 re-review, cpp-safety + security-guardian, PR #4318: an
    /// earlier fix shape assigned `cont` before the key copy was known to succeed,
    /// so a throw here left `cont` non-null with an empty `key`, which made the
    /// continuation branch below run on top of an already-issued direct disarm AND
    /// made finalize_arm_compensation()'s claims_.find("") miss the real key,
    /// permanently wedging it - `cont` is now assigned only as the LAST statement
    /// of the try, so points 4 and 5 both leave it null identically). 12 = a throw in a
    /// wedge adoption AFTER index_->add moved the rule's mapping to the adopted key and
    /// before the PerKey is built (the adoption's catch then erases that mapping); 16 = a
    /// throw in the reaper's refill push (reap_stranded_claims_locked), before the
    /// exposed head is flipped to Dispatching; 13 = a throw while the orphan pass builds
    /// one orphan's Disarm claim (inside the per-orphan containment); 14 = a throw in the
    /// orphan pass's off-lock collection push, after the Disarm is already durable in
    /// claims_ and keys_ has been erased; 15 = a throw at the top of the orphan pass,
    /// outside the per-orphan containment (the walk itself). 10 (between a release take and its
    /// dispatch) and 11 (a waiter-queue push) each sit on both the parked-arm and the
    /// retained-disarm path. 0 = off.
    void set_drain_fault_point_for_test(int point) noexcept;
    /// R5.2 detach fault seam (adversarial re-review r2 C1): consumed once by the next
    /// detach_rule_locked that builds a DISARM claim - throws std::bad_alloc at the
    /// claim allocation, i.e. before the durable index_/rules_/keys_ mutation.
    void set_detach_fault_for_test(bool on) noexcept;
    /// R5.2 index-release fault seam (adversarial re-review r2 C2): consumed once by
    /// the next release_claim_index_locked - throws std::bad_alloc where
    /// index_->remove_rule's own key-copy allocation would have (the release now calls
    /// erase_rule/owns, both noexcept, so this seam is the ONLY throw source inside
    /// release_claim_index_locked's try in production code), BEFORE the mapping or the
    /// claim's index_held flag is touched.
    void set_index_remove_fault_for_test(bool on) noexcept;
    /// #5322: counted/sticky form of the index-release fault seam. n > 0 = the next n
    /// releases throw (decremented as each fires), n < 0 = every release throws until
    /// reset (never decremented), 0 = off. The bool setter above is `n = on ? 1 : 0`.
    void set_index_remove_fault_count_for_test(int n) noexcept;
    /// R5.2 detach post-mutation fault seam (adversarial re-review r3 C4): consumed
    /// once by the next detach_rule_locked. 1 = std::bad_alloc where the lifecycle-kind
    /// string copy allocates (now BEFORE the durable mutation: the detach fails cleanly
    /// with the rule intact); 2 = std::bad_alloc where outbox_.drop_rule's Key
    /// allocation would (AFTER the mutation: contained and counted, the queued disarm
    /// is still handed to the caller). 0 = off.
    void set_detach_post_fault_point_for_test(int point) noexcept;
    /// R5.2 (r3 C4): a post-mutation step of detach_rule_locked threw and was contained:
    /// outbox_.drop_rule (non-durable), or the inline-type synchronous backend disarm
    /// (keys_ is still erased, #5322). The queued disarm, if any, was still handed to the
    /// caller. A nonzero count means "inspect", not "teardown completed": a throw from the
    /// inline backend disarm can leave the engine subscription live and unowned (the
    /// std::system_error may come from a lock acquisition before or after SparkEngine's
    /// bookkeeping). Expected 0. Lock-free.
    [[nodiscard]] std::uint64_t detach_post_commit_failures() const noexcept {
        return detach_post_commit_failures_.load(std::memory_order_relaxed);
    }
    /// R5.2: detach_rule_locked found itself unable to hand the subscription to a
    /// disarm claim (a throw inside index_->remove_rule after the claim was pushed,
    /// or the cannot-happen prediction mismatch) and took the counted rollback / last
    /// resort. Expected 0. Lock-free.
    /// Disarm claims completed WITHOUT a backend call because on_subscription_lost had
    /// already proven their subscription id dead (governance pass-3 cs-1): the claim a
    /// dead key's last detach queues is popped in the same critical section, so no
    /// undriven claim for a dead id lingers at the key's head and the next same-key
    /// attach arms without first redriving a no-op disarm.
    [[nodiscard]] std::uint64_t dead_subscription_disarms_skipped() const noexcept {
        return dead_subscription_disarms_skipped_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t detach_claim_failures() const noexcept {
        return detach_claim_failures_.load(std::memory_order_relaxed);
    }
    /// R5.2 (adversarial re-review r3 C2/C3): a claim's index release threw and was
    /// CONTAINED instead of crossing a noexcept boundary (the drain, a refill's
    /// admission-failure cleanup, begin_stop from the destructor); the claim keeps its
    /// index ownership for the next release to retry. DEFENCE-IN-DEPTH CONTAINMENT,
    /// expected permanently 0 in production: the release calls SparkKeyRuleIndex::
    /// erase_rule and owns(), both noexcept, so the only throw source inside the try is
    /// the test seam (set_index_remove_fault_for_test). Lock-free.
    [[nodiscard]] std::uint64_t claim_index_release_failures() const noexcept {
        return claim_index_release_failures_.load(std::memory_order_relaxed);
    }
    /// #5322: tombstones (dead Queued Arm claims that still hold a genuine index
    /// mapping, index_held && owns()) whose mapping the expiry reaper released and
    /// popped. A non-owner claim or a committed suffix popped by the same pass is not
    /// counted. Exported on the heartbeat as `yuzu.guardian_tombstones_released_by_reaper`
    /// (#5404). A tombstone only exists after a release failed, and the release cannot fail
    /// in production (see claim_index_release_failures()), so this is expected permanently
    /// 0 outside tests. Lock-free.
    [[nodiscard]] std::uint64_t tombstones_released_by_reaper() const noexcept {
        return tombstones_released_by_reaper_.load(std::memory_order_relaxed);
    }
    /// #5322: orphan-key Disarm claims queued by the reaper's orphan pass (a Disarm claim
    /// was queued and keys_ erased; the backend disarm itself runs later, off-lock).
    /// Exported on the heartbeat as `yuzu.guardian_orphan_disarms_started` (#5404). Lock-free.
    [[nodiscard]] std::uint64_t orphan_disarms_started() const noexcept {
        return orphan_disarms_started_.load(std::memory_order_relaxed);
    }
    /// #5322: dead watchers erased by on_subscription_lost for a key with no rules.
    /// Exported on the heartbeat as `yuzu.guardian_dead_watchers_erased_on_lost` (#5404).
    /// Lock-free.
    [[nodiscard]] std::uint64_t dead_watchers_erased_on_lost() const noexcept {
        return dead_watchers_erased_on_lost_.load(std::memory_order_relaxed);
    }
    /// rung 9c PR-5a (#4221 cs-103): detach_rule_locked's last-on-key branch sweeps
    /// claims_[key] before constructing a new Disarm claim. This counts every time
    /// the sweep left the fifo non-empty (the new Disarm claim is then not pushed and
    /// the real disarm runs through the synchronous last-resort fallback). The branch
    /// is reachable - a retained owner tombstone holding an orphan key's last mapping
    /// - and the counted, logged fallback is its accepted outcome; the debug-only
    /// assert that used to sit next to the increment site is gone (see the reachability
    /// note at that call site). Expected 0 outside a failing index release.
    [[nodiscard]] std::uint64_t detach_sweep_left_residue() const noexcept {
        return detach_sweep_left_residue_.load(std::memory_order_relaxed);
    }

    /// Phase 1 of shutdown: set the stopping flag and mark every generation
    /// inactive under the registry lock, so no in-flight or late eval commits.
    /// Does NOT join threads (the SparkEngine consumer join is phase 2, owned by
    /// the caller at rung 7). Idempotent. #2233 item 3: also stops io_executor_,
    /// waking any attach_rule/detach_rule currently parked in a bounded backend
    /// wait immediately rather than making it ride out the full deadline. rung 9c
    /// R5.2: drops every QUEUED (never dispatched) claim with "stopping" (counted,
    /// claims_dropped_at_stop()) and wakes their waiters; a dispatched claim is left
    /// for its completion callback, which disarms a late success (R5.5).
    void begin_stop();

    // --- Telemetry / introspection (rung 3: enough to test; rung 8 adds the
    // spark_unsupported heartbeat gauge). All take the registry lock. ---
    [[nodiscard]] std::size_t armed_key_count() const;
    [[nodiscard]] std::size_t rule_count() const;
    [[nodiscard]] std::size_t outbox_size() const;
    /// #3972 cross-lane ordering read side (OutboxEntry::seq). Each takes outbox_mu_ ONLY
    /// (a leaf) and releases it before returning, so a caller may read one lane and then the
    /// other, or an executor's state, without ever nesting locks. The *_front_seq values are the
    /// head's seq (nullopt: lane empty; 0: unstamped head). The *_empty_epoch values count
    /// removals that left that lane EMPTY and never move on enqueue/coalesce. The sole
    /// production consumer of all four is GuardianOutboxDrainWorker::wrapped_send()
    /// (guardian_outbox_drain_worker.cpp). The "outbox" lane is compliance + health (outbox_size()'s
    /// lane); "lifecycle" is the audit log.
    [[nodiscard]] std::optional<std::uint64_t> lifecycle_front_seq() const;
    [[nodiscard]] std::optional<std::uint64_t> outbox_front_seq() const;
    [[nodiscard]] std::uint64_t lifecycle_empty_epoch() const;
    [[nodiscard]] std::uint64_t outbox_empty_epoch() const;
    [[nodiscard]] std::uint64_t outbox_backpressure_drops() const;
    /// rung 9c PR-3 (Decision 3, Option B): THIS instance's io_executor_ - summed
    /// across IO classes - CeilingExhausted (R5.1's physical alive-worker ceiling)
    /// refusal count. Deliberately narrow: NOT a general Counters/Stats egress -
    /// #3415 (docs/spark-legacy-delta-registry.md row D10) is the broader, still-
    /// open gap this accessor does not close (see io_executor_stats_for_test()'s
    /// own doc comment on that gap); this is one signal Dave ruled to ship now
    /// (~/.claude/plans/spark-rung9c-pr3-telemetry-KICKOFF-v2.md Decision 3), not
    /// the start of #3415's general counter wiring. Only THIS runtime's arm/disarm
    /// executor instance is reachable here - the state reader owns a separate
    /// GuardianIoExecutor instance with no egress of its own yet, and per D10 its
    /// run()-only usage means it structurally cannot hit CeilingExhausted anyway.
    [[nodiscard]] std::uint64_t io_ceiling_rejections() const;
    /// rule_ids still awaiting a first Known eval on `key` (the pending-initial
    /// dirty-set the convergence priority lane services). Includes DEMOTED rule_ids -
    /// this reflects "never Known", not priority-lane membership; use
    /// keys_with_pending_initial() to see which keys the priority lane still sweeps.
    [[nodiscard]] std::vector<std::string> pending_initial(const std::string& key) const;
    /// Test seam: rule_ids on `key` that have been demoted off the priority lane
    /// (M1 item (b)). A subset of pending_initial(key).
    [[nodiscard]] std::vector<std::string> pending_demoted_for_test(const std::string& key) const;
    /// #4606 criterion-10: the EvalTimingRecord batch staged by the most recent
    /// evaluate_key() call that REACHED the emission step, for direct unit-test inspection
    /// (field order / two-entry / accepted=false cases) without depending on log capture.
    /// A call that returns early (stopping runtime, withdrawn key, nothing planned, a
    /// non-event type) leaves the previous batch in place, and concurrent calls are
    /// last-writer-wins (the batch is assigned after the log I/O, so a slow older pass can
    /// overwrite a newer one), so only assert on it after a call you know reached emission
    /// and that nothing else is evaluating. Test-only.
    [[nodiscard]] std::vector<EvalTimingRecord> last_eval_timings_for_test() const;
    /// Test seam (#4606): make the timing staging in evaluate_key() throw as if an allocation
    /// failed when it is about to stage the record at index `k` OF THE PASS (0 = the first
    /// record, 1 = the second, ...; -1 = off, the default). ONE-SHOT: it disarms itself when
    /// it fires, so a later rule in the same pass stages normally. Proves the bookkeeping is
    /// best-effort: the real enqueue still happens, and only the failing rule's timing is
    /// dropped (records staged for earlier rules in the same pass survive).
    void fail_timing_stage_at_for_test(int k) noexcept {
        fail_timing_stage_at_for_test_.store(k, std::memory_order_relaxed);
    }
    /// Test seam (#4606): make the NEXT evaluate_key() timing `reserve()` throw as if it could
    /// not allocate. One-shot. Proves the reserve guard: the pass still enqueues and wakes.
    void fail_next_timing_reserve_for_test() noexcept {
        fail_timing_reserve_for_test_.store(true, std::memory_order_relaxed);
    }
    [[nodiscard]] bool stopping() const;

    /// A live status snapshot for one currently-attached rule, reflecting the
    /// LAST COMMITTED eval outcome (not a fresh re-read - matching every other
    /// introspection method here). `in_unknown` true means the last committed
    /// read was Unknown (the rule is errored, not compliant/drifted).
    /// `last_compliant` is nullopt until the first Known verdict ever commits.
    struct RuleStatusSnapshot {
        bool in_unknown{false};
        std::optional<bool> last_compliant;
    };
    /// nullopt if rule_id is not attached here (unknown to the runtime - e.g.
    /// legacy-armed, invalid, or never pushed; the reconcile op / GuardianEngine
    /// owns the wider status picture across both backends, rung 7.5).
    [[nodiscard]] std::optional<RuleStatusSnapshot> status_for_rule(const std::string& rule_id) const;

    // --- Convergence-scheduler seam (rung 4) ---
    /// Armed spark_keys whose spec is `type` - the lane a convergence thread
    /// sweeps on its own cadence (so a slow file hash never blocks a service
    /// reconcile).
    [[nodiscard]] std::vector<std::string> keys_for_type(SparkType type) const;
    /// Armed keys that still carry at least one NON-DEMOTED pending-initial rule (the
    /// priority lane's work-list). M1 item (b): a key whose every pending rule has been
    /// demoted (pending_demote_sweeps / pending_demote_ms) is excluded here - it still
    /// converges at its normal type-lane cadence via keys_for_type(), just no longer at
    /// the 5s priority cadence. A key with a MIX of demoted and non-demoted pending
    /// rules is still returned (the read cost is per-key, so the non-demoted sibling
    /// already pays it).
    [[nodiscard]] std::vector<std::string> keys_with_pending_initial() const;
    /// #5718: Armed keys that carry at least one rule owed a forced verdict
    /// (RuleGeneration::force_verdict set and not yet deferred), in key-map order, at most
    /// `max_keys` of them. Under registry_mu_ only; it counts only a rule's current active
    /// generation and never takes outbox_mu_. A rule whose forced pass was rejected at the
    /// outbox (force_verdict_deferred) is not counted, so a full outbox costs one priority-lane
    /// read per request, never one per sweep; such a rule is served by passes that run for other
    /// reasons (its type lane, an Event pass, a pass for a sibling). A key holding one deferred
    /// and one non-deferred forced rule is still returned. Production passes no argument.
    [[nodiscard]] std::vector<std::string> keys_with_forced_verdict(
        std::size_t max_keys = std::numeric_limits<std::size_t>::max()) const;
    /// #5718 test seam: the two forced-verdict bits of a committed rule, or nullopt when the
    /// rule has no committed generation.
    struct ForceVerdictState {
        bool forced{false};
        bool deferred{false};
    };
    [[nodiscard]] std::optional<ForceVerdictState> force_verdict_state_for_test(
        const std::string& rule_id) const;
    /// Install a waker the runtime invokes (OUTSIDE its lock) whenever a rule is
    /// newly attached with a pending initial eval, so the scheduler can service
    /// it immediately rather than waiting a full cadence. #5718: it is also invoked, outside
    /// the lock, when an Armed skip sets a forced-verdict bit (VerdictResync::Yes), so the
    /// scheduler's priority sweep reads keys_with_forced_verdict() promptly. Pass {} to clear
    /// (the scheduler clears it before it tears down).
    void set_pending_initial_waker(std::function<void()> waker);
    /// Test seam: a copy of the currently-installed waker, to exercise the
    /// copied-waker-outlives-scheduler lifetime path.
    [[nodiscard]] std::function<void()> pending_initial_waker_for_test() const;

    // --- Live-drain seam (rung 7, F6) ---
    /// Install a waker the runtime invokes (OUTSIDE its lock, same lifetime-
    /// safety shape as set_pending_initial_waker) whenever ANY outbox mutation
    /// happens - a compliance/health commit in evaluate_key's commit section, OR
    /// a Lifecycle armed/disarmed enqueue in attach_rule/detach_rule. Called
    /// unconditionally after any such mutation (not gated on "was this truly a
    /// new key vs a coalesce" - a coalesced-in-place update is still fresh data
    /// waiting to be sent, and an extra CV wake is harmless, whereas under-
    /// waking risks steady-state staleness with no bounded recovery). Lets
    /// GuardianEngine's drain worker (rung 7.5) wake immediately instead of
    /// waiting for the next reconnect or periodic tick. Pass {} to clear.
    void set_outbox_enqueue_waker(std::function<void()> waker);
    /// The consumer of fix signals: one batch per evaluate_key pass that evaluated an
    /// enforce Registry or Service rule. It is called on the evaluating thread with this
    /// key's eval_mu held and registry_mu_ released. It must not throw, must not block,
    /// and must not call evaluate_key (self-deadlock on eval_mu). still_current() is safe.
    /// With no observer set, no signal is built. With one set, a drift whose signal was
    /// built is NOT enqueued by the evaluation: the observer reports it via report_fix(),
    /// and if the observer throws, the runtime sends the drift itself.
    using FixObserver = std::function<void(const std::vector<FixSignal>&)>;
    void set_fix_observer(FixObserver observer);
    /// Given a Registry or Service event, the dispatcher may take it (true): another
    /// thread fixes first, then calls the report function with what it read, which
    /// evaluates the event. False = the event thread evaluates it. Pass {} to clear.
    using FixReport = std::function<void(const FixPreRead&)>;
    using FixDispatch = std::function<bool(const std::string&, FixReport)>;
    void set_fix_dispatcher(FixDispatch dispatcher);
    /// A fix of `rule_id` just succeeded: a compliant read is not a new edge, and the next
    /// drift is reported whatever the debounce window says (#10543, see mark_told_compliant).
    /// The result record says so when it is stored; this covers the time until then.
    void mark_fixed(const std::string& rule_id, std::uint64_t generation);

    /// The next pass over `rule_id` that reaches a verdict sends it, changed or not.
    void forget_sent_verdict(const std::string& rule_id, std::uint64_t generation);
    /// guard.unhealthy for a rule whose fix write is not finished past its deadline, or
    /// that was refused a write behind such a write or the unfinished pass of one.
    /// False = the outbox refused it. A stale generation returns true: nothing is sent.
    [[nodiscard]] bool report_fix_stalled(const std::string& rule_id, std::uint64_t generation);
    /// A push re-delivered this unchanged rule on purpose: its next fix signal says so, and
    /// the fix path restarts its retry policy.
    void mark_repushed(const std::string& rule_id);
    [[nodiscard]] bool repush_marked_for_test(const std::string& rule_id) const;

    /// True while `generation` is the active generation of `rule_id`.
    [[nodiscard]] bool still_current(const std::string& rule_id, std::uint64_t generation) const;

    /// Buffer the fix observer's record for an armed generation: a fix result, or the
    /// plain drift. For a signalled drift this is the only drift report, because the
    /// evaluation does not enqueue its own. False = the outbox is full, try again.
    /// True otherwise. A record of a write already made is buffered even for a stale
    /// generation; any other stale record, and anything while stopping, is dropped.
    [[nodiscard]] bool report_fix(const std::string& rule_id, std::uint64_t generation,
                                  const GuardDrift& record, std::int64_t detected_wall_ns);
    /// Test seam: the next signal build fails as an allocation failure would.
    void fail_next_fix_signal_for_test() {
        fail_next_fix_signal_for_test_.store(true, std::memory_order_relaxed);
    }
    /// Test seam: a copy of the currently-installed waker.
    [[nodiscard]] std::function<void()> outbox_enqueue_waker_for_test() const;
    /// Count of Lifecycle audit entries rejected for capacity (arm/disarm still
    /// succeeds regardless - the audit trail never blocks a real detection-
    /// capability change - but a drop here must be loudly observable, never
    /// silent). Takes only the outbox lock.
    [[nodiscard]] std::uint64_t lifecycle_backpressure_drops() const;
    /// #2233 item 7 test seam: how many times enqueue_lifecycle_locked's log-once
    /// branch actually fired an spdlog::warn (the FIRST capacity drop, arm or disarm
    /// side combined) - distinct from lifecycle_backpressure_drops() above, which
    /// counts every drop, logged or not. LogCapture (tests/unit/test_log_capture.hpp)
    /// is documented unreliable for code compiled into this shared library, so this
    /// object-state seam is the direct way to prove the log-once logic engaged,
    /// mirroring GuardianEngine::last_rearm_degrade_message_for_test's own precedent
    /// for the same class of gap. Lock-free.
    [[nodiscard]] std::uint64_t lifecycle_backpressure_log_fires_for_test() const noexcept {
        return lifecycle_backpressure_log_fires_.load(std::memory_order_relaxed);
    }

    /// Cumulative count of drain sends that THREW (caught in drain(); the head is
    /// retained and that log's drain stops). A nonzero value means an entry could not be
    /// serialized/sent (e.g. a permanently-failing entry jamming the head, not just a
    /// stream-down Retain) - surfaced via the heartbeat by item 9. Lock-free.
    [[nodiscard]] std::uint64_t send_exception_count() const noexcept {
        return send_exceptions_.load(std::memory_order_relaxed);
    }

    /// Install the source of THIS agent's id, folded into every event_id so the
    /// server's global `event_id` PRIMARY KEY (drops on UNIQUE conflict, #1307)
    /// does not treat two agents drifting on the same rule - or the same agent
    /// after a restart - as duplicate events. A provider (not a fixed string) so the
    /// call site controls how current the value is; default is empty until wired.
    /// Wired by `GuardianEngine::wire_spark_engine()` (#2237) to a copy of the
    /// engine's own `agent_id_` - the same source and lifetime the legacy path
    /// already uses for its event_ids, set once at construction, not gated on a
    /// later Register completing.
    ///
    /// The provider MUST be self-contained (process-lifetime-safe captures), like
    /// the clock, and callable from ANY thread: since rung 9c R5.2 the arm commit -
    /// and so the "armed" lifecycle enqueue that calls this provider - runs on a
    /// detached io_executor_ worker, not only on the engine's mtx_-serialised
    /// callers. It must also never take GuardianEngine::mtx_ (that worker wears the
    /// GuardianDetachedWorkerRole marker and would abort). A by-value capture of an
    /// already-immutable string (the wired production provider) is safe; a provider
    /// that captures a pointer/reference back into its owner is not.
    void set_agent_id_provider(std::function<std::string()> provider);

private:
    /// Per-rule generation: an immutable assertion/spec-edge + monotonic
    /// generation + the mutable eval state. Held by shared_ptr so an in-flight
    /// eval keeps it alive across the registry-lock release; a rule update
    /// installs a NEW one rather than mutating fields, so eval() (which mutates
    /// `eval`) races nothing.
    struct RuleGeneration {
        std::uint64_t generation{0};
        bool active{true};            ///< registry_mu_-guarded; uncommitted wedge desire or committed rule state
        bool emit_compliant_edge{true};
        RuleAssertion assertion;
        /// #4415: immutable identity of this generation's pushed content (assertion_content_id()
        /// in the .cpp; expected_hash is deliberately NOT part of it, see reuse_existing_locked).
        /// Set once in attach_core() before the generation is shared.
        std::string content_id;
        /// Mutated only under the key's eval_mu (single serialisation domain); evaluate_key's
        /// COMMIT also holds registry_mu_, so a reader holding registry_mu_ alone (attach_core, a
        /// withdrawal) never sees it torn.
        RuleEvalState eval;
        /// #4045: this generation's baseline-on-arm capture is committed in `eval` but could NOT
        /// be staged (an allocation failure, counted). registry_mu_-guarded, like staging itself.
        /// Runtime-owned on purpose: RuleEvalState is shared evaluator code and must not learn
        /// about persistence. While set, evaluate_key retries staging the COMMITTED hash on
        /// every commit, attach_core stages it before a same-path replacement reads staging (and
        /// reads staging again after the withdrawal, which retries it once more), a withdrawal
        /// stages it, and the engine's stop() sweeps what is left; the baseline keeps detecting
        /// drift meanwhile instead of being re-captured.
        bool baseline_unstaged{false};
        /// #5718: a fresh verdict is owed for this generation (set by an Armed skip under
        /// VerdictResync::Yes). registry_mu_-guarded and runtime-owned, like baseline_unstaged:
        /// RuleEvalState is documented as mutated only under the key's eval_mu and is shared
        /// evaluator code, so it does not learn runtime concerns. Read and cleared only in
        /// evaluate_key's commit section; dies with its generation (a rebuild or a detach).
        bool force_verdict{false};
        /// #5718: a forced pass for this generation was rejected at the outbox, so the rule has
        /// used its one priority-lane attempt for the current request and leaves
        /// keys_with_forced_verdict(). force_verdict stays set; a pass that runs for another
        /// reason still serves it. Cleared with force_verdict, or by a new request (a new SET).
        bool force_verdict_deferred{false};
        /// A fix record or an old generation's result was sent over an unreadable rule:
        /// the next Unknown pass sends guard.unhealthy again, whatever the refresh clock.
        bool unhealthy_resend{false};
        /// A push re-delivered this unchanged rule; the next fix signal says so.
        bool fix_repushed{false};
    };

    /// M1 item (b) bookkeeping for one rule_id still awaiting its first Known eval.
    /// registry_mu_-guarded (same as the map it lives in). `demoted` does NOT remove
    /// the entry from pending_initial - membership there still means "never produced a
    /// Known verdict" (pinned by existing tests); it only excludes the key from
    /// keys_with_pending_initial()'s priority-lane worklist. A demoted rule keeps
    /// converging (and keeps re-arming errored_refresh_ms) at its normal type-lane
    /// cadence, which is what makes 6b the staleness backstop for 6c.
    /// commit_new_generation_locked() reseeds this fresh (first_seen=attach_now,
    /// unknown_sweeps=0, demoted=false) on EVERY generation commit for a rule_id, not
    /// only on first attach - a same-rule_id content-plane push mid-demotion-episode
    /// restarts the demotion clock rather than carrying prior progress forward.
    struct PendingState {
        std::chrono::steady_clock::time_point first_seen{};
        std::uint64_t unknown_sweeps{0}; ///< Convergence-reason Unknown reads since first_seen
                                         ///< (committed or outbox-rejected - #2992)
        bool demoted{false};
    };

    /// Per-spark_key shared-watcher state. One armed watcher per key (the engine
    /// dedups); SubscriptionId is PER-KEY. `eval_mu` serialises a whole
    /// evaluate_key pass (read + fan-out + commit) for this key. Heap-stable
    /// (shared_ptr) because it holds a mutex.
    struct PerKey {
        /// First of an unbroken run of mid-transition service reads. registry_mu_.
        std::optional<std::chrono::steady_clock::time_point> svc_pending_since;
        SparkSpec spec;
        std::uint64_t subscription{0};
        std::mutex eval_mu;
        /// rule_ids awaiting a first Known eval (registry_mu_-guarded). A demoted
        /// entry stays a MEMBER (see PendingState::demoted) - reads are per-KEY, so a
        /// demoted rule sharing this key with a fresh non-demoted sibling still gets
        /// priority-lane-cadence reads via that sibling; only when every entry on a
        /// key is demoted does the key itself leave the priority worklist.
        std::map<std::string, PendingState> pending_initial;
        /// #4415: the mechanism reported this key's subscription faulted and has not yet
        /// reported it recovered (registry_mu_-guarded; set and cleared in
        /// on_subscription_faulted, and SET (never cleared) from the backend's own health by
        /// sweep_key_health and the skip probe, since an event can be lost). Read by
        /// reuse_existing_locked and detach_rules_except. A key torn down and re-armed gets a
        /// fresh PerKey that starts clear: the skip decision does not rely on the bit alone.
        bool faulted{false};
        /// #5719: why `faulted` was recorded; None while the key is healthy (registry_mu_-guarded).
        /// Written at exactly the three `faulted` write sites: on_subscription_faulted (the event
        /// edge, authoritative: KeyFaulted when set, None when cleared), and sweep_key_health and
        /// the attach_core probe repair (only while None: the FIRST cause wins; the sweep maps
        /// Faulted to KeyFaulted, Dead to KeyDead and an unreadable answer to HealthUnknown, the
        /// probe repair writes KeyFaulted). Read by reuse_existing_locked and
        /// detach_rules_except. Written only under registry_mu_ (never mtx_), from those three
        /// sites. One of them, on_subscription_faulted, runs on the SparkEngine consumer thread
        /// (SparkEngine::consumer_loop, through on_event); the sweep runs on the engine apply
        /// thread (detach_rules_except) or the convergence scheduler's priority lane, and the
        /// probe repair on the thread that is attaching.
        GuardianRebuildReason unhealthy_why{GuardianRebuildReason::None};
    };

    /// An evaluation gave this rule no verdict: count it toward leaving the priority lane.
    void note_unanswered_initial_locked(PerKey& pk, const std::string& rule_id, EvalReason reason,
                                        std::chrono::steady_clock::time_point now);

    /// rung 9c R5.2: the per-key claim/queue state machine (replaces #2233 item 3's
    /// single-slot `arming_keys_` busy marker). One KeyClaim is one operation a
    /// caller wants on a spark_key: an ARM (a rule attaching, holding everything
    /// commit_new_generation_locked needs) or a DISARM (a subscription
    /// detach_rule_locked has already withdrawn from keys_/rules_/index_ and still
    /// owes the backend call for). Claims live in claims_[key].fifo; the FRONT is
    /// the operation in flight (or a retained disarm awaiting redrive), everything
    /// behind it waits. Held by shared_ptr: a waiter keeps its handle across CV
    /// waits while other claims are erased around it, and the executor callback
    /// keeps the head alive past the caller. Rollback/erase match on POINTER
    /// identity - strictly stronger than #3831's (rule_id, generation) match, since a
    /// same-rule_id retry is a different object by construction.
    ///
    /// Structural fact the invariants lean on: a disarm claim is only ever created
    /// on a key with no keys_ entry left (detach_rule_locked erases it in the same
    /// critical section), and an arm claim never writes keys_ until it commits, so a
    /// fifo is always `[optional Disarm head] + [Arm claims...]` - "arm queued behind
    /// a disarm" is the real rearm-after-teardown shape, "disarm behind an arm" is
    /// unreachable. Asserted in debug; the code handles the general push regardless.
    /// An Arm claim on a key whose keys_ entry exists is a terminal residue or an
    /// in-flight drain's own head; a new attach on such a key joins instead of queuing.
    ///
    /// Index ownership: an Arm claim holds exactly one index_ (key, rule_id) mapping
    /// while `index_held` is set, added when it is queued (index_->add is the 0->1
    /// detector and detach_rule_locked finds claimed rules through key_for_rule) and
    /// released when the claim is withdrawn, abandoned, failed, or committed (commit
    /// passes ownership to the normal rules_/keys_ state). A release that fails (test
    /// seam / defence in depth) leaves `index_held` set: the claim is then withdrawn
    /// (never re-committed) yet still holds its mapping, and stays in its fifo as a
    /// tombstone until a later release or sweep succeeds, so `withdrawn` does not by
    /// itself mean the mapping is gone. A release of a claim's held mapping goes through
    /// release_claim_index_locked, is guarded by that flag, and calls
    /// erase_rule(rule_id, generation), which erases only while the claim's generation
    /// is still the recorded owner (spark_key_rule_index.hpp) - a stale claim must never
    /// remove a replacement's mapping. `index_held` is the claim's own belief: a
    /// same-rule re-attach or a wedge adoption can move the mapping to another claim or
    /// key while the flag stays set, so ownership is asked of the index
    /// (SparkKeyRuleIndex::owns). A claim that no longer owns the mapping releases as a
    /// no-op - `index_held` is cleared, the release succeeds and is never counted as a
    /// failure - and the drain commits only a claim that owns its mapping at commit time.
    /// Two other sites call erase_rule directly, both generation-guarded and idempotent:
    /// attach_core's rollback of a mapping it just added, and on_arm_complete's
    /// adoption-catch cleanup of a mapping it re-added.
    ///
    /// `end` is a PR-5 plug point: a FACT about how the claim ended, recorded so the
    /// fault-wiring rung (wedge marking / retry suppression / arm_failed reason) has something to
    /// classify. PR-1 carries NO classification logic on it; the only reads are the
    /// bookkeeping guards (a `Committed` claim is a rules_ entry, never "pending":
    /// detach_rule_locked's Case-0 skip, and the drain's publish fill-in).
    enum class ClaimKind { Arm, Disarm };
    /// INVARIANT (#5168): a Queued, clean Arm head always has a dispatcher OR is parked
    /// (arm_parked set and a live entry on its class's parked_arm_waiters_ deque). Any site
    /// that erases or completes a Queued Arm head must leave the new head driven: call
    /// adopt_undriven_arm_head_locked(entry) under registry_mu_ (abandon_claim_locked's
    /// Queued branch, detach_rule_locked's withdraw erase and redrive_parked_arms' scan
    /// do). A site that forgets strands the follower until its deadline.
    enum class ClaimDispatch { Queued, Dispatching, Dispatched };
    enum class ClaimEnd {
        None, Committed, BackendRefused, WorkerThrew, AdmissionRejected, Withdrawn,
        WaiterTimedOutQueued, WaiterTimedOutDispatched, Stopped, CommitThrew, DisarmDone,
        DeadSubscription ///< Disarm: its subscription id was already reported dead (Lost);
                         ///< completed without a backend call (governance pass-3 cs-1)
    };
    struct KeyClaim {
        ClaimKind kind{ClaimKind::Arm};
        ClaimDispatch dispatch{ClaimDispatch::Queued};
        std::string key;
        IoClass io_class{};
        bool withdrawn{false};        ///< Arm: never re-commit (rule detached while claimed, or a retained tombstone
                                      ///< after a failed index release); may still hold its mapping until released
        bool waiter_abandoned{false}; ///< the PR-1 synchronous waiter gave up (deadline / stop)
        bool index_held{false};       ///< Arm: owns index_'s (key, rule_id) mapping (see above)
        std::uint32_t admission_rejections{0}; ///< Disarm: retained-after-refusal count
        /// Written exactly once, under registry_mu_, when the claim reaches a terminal
        /// state; what the waiter returns. A disarm's retained-after-refusal return to
        /// its caller is NOT an outcome (the claim is still live).
        std::optional<std::expected<std::uint64_t, std::string>> outcome;
        std::exception_ptr commit_exception; ///< a commit throw, rethrown on the waiter's thread
        ClaimEnd end{ClaimEnd::None};
        // Arm payload (built off-lock in attach_rule, exactly as before).
        std::string rule_id;
        std::uint64_t generation{0};
        SparkSpec spec;
        /// #4415: RuleGeneration::content_id, copied here at construction. A claim's rg is
        /// moved into rules_ when it commits, so reuse decisions read this copy, never rg.
        std::string content_id;
        /// #4415/#5512: the expected_hash this push carried (content_id leaves it out), so a
        /// claim is compared on the whole push. rg->assertion's own hash may be the inherited one.
        std::string pushed_hash;
        std::shared_ptr<RuleGeneration> rg;
        std::string rule_name;
        const char* guard_type{""};
        std::chrono::steady_clock::time_point attach_now{};
        /// rung 9c PR-2 Unit 2 (Astra opine review Blocker 2 / coordinator ruling
        /// 2026-09-12): real monotonic deadline for THIS claim's own arm attempt, set
        /// once in attach_core() at the same instant the blocking wrapper's own
        /// wait_for_claim() deadline has always approximated - std::chrono::
        /// steady_clock::now(), never the injected evaluation clock_() ("Record real
        /// monotonic deadlines in the claim. Do not reuse the injected evaluation
        /// clock."). Meaningful for Arm claims only - since Unit 3, a Disarm claim
        /// has no caller-side deadline at all: submit_disarm_off_lock's submit()
        /// call has none (guardian_io_executor.hpp: "there is no waiter to time
        /// out"), so there is nothing for this field to bound. Consulted by
        /// expire_overdue_claims() so a
        /// non-waiting caller's claim still times out with nobody blocked in
        /// wait_for_claim() to notice - the existing timeout-fails-attempt behavior,
        /// just relocated out of a waiter, not removed.
        std::chrono::steady_clock::time_point deadline{};
        // Disarm payload.
        std::uint64_t subscription{0};
        /// #5403: Disarm-claim-only. steady_clock reading taken where the claim is built
        /// (disarm_orphan_keys_locked, and withdraw_rule_after_wedge_sweep_locked, which
        /// detach_rule_locked and detach_all both reach), the origin of
        /// oldest_pending_disarm_age(). Written once, before the claim is pushed; never
        /// reset by an admission refusal, a worker throw or a redrive, so a retained
        /// Disarm keeps aging from its creation. Meaningless (default) on an Arm claim.
        std::chrono::steady_clock::time_point created_at{};
        /// #5403: once-only latch for observe_pending_disarms_locked(): set, under
        /// registry_mu_, the first pass that finds this claim pending longer than
        /// kDisarmPendingObserveThreshold, so the counter and the warn happen once per claim
        /// lifetime (the compensation_deadline_observed precedent below). Observation only:
        /// it does not release anything.
        bool disarm_deadline_observed{false};

        // up-3/up-4 (#4221, rung 9c PR-5b): Arm-claim-only compensation bookkeeping.
        // `compensation_permit`, when engaged, is this claim's held slot in the
        // compensating-disarm reservation pool (rung 9c PR-5b hardening, this
        // governance run: an RAII CompensationPermit - see that class's own doc
        // comment - replacing a plain bool the pre-hardening cpp-safety RAII-floor
        // adjudication declined to exempt). Engaged the instant
        // dispatch_arm_off_lock() reserves this claim's slot, BEFORE the arm is
        // ever submitted - see compensation_reserved_count_'s header comment.
        // `compensation_finished` defaults true (nothing to track yet);
        // dispatch_arm_off_lock() never touches it, on_arm_complete() sets it false
        // the instant a live subscription becomes compensation-owed - in its FIRST
        // registry_mu_ critical section, on every exit including an exception
        // unwinding past staging (#4472; a scope guard, so there is no later
        // acquisition in which a reader could see the owed disarm as not owed) - and
        // back to true - in the SAME critical section that pops/publishes the claim -
        // once the compensating disarm has genuinely finished (or turned out never to
        // be needed). expire_overdue_claims()'s terminal-recovery pass (up-4) reads it
        // to know a terminal/stranded head is safe to reap: never touch one whose
        // compensation is not yet finished. wedge_episode_locked() reads it too
        // (#4472, #5459): it splits an outstanding wedge into Eligible (arm still
        // hung) and CompensationPending (late result returned, teardown outstanding).
        // `compensation_deadline` is set ONCE, when compensation first becomes owed
        // (the same guard), from cfg_.backend_op_deadline - never reset on a fallback
        // retry. The instant compensation became owed is therefore
        // compensation_deadline - cfg_.backend_op_deadline, which
        // oldest_outstanding_compensation_age() measures from. `compensation_deadline_observed` is a
        // once-only latch: in 5b, an elapsed deadline only increments
        // compensation_deadline_elapsed_ (see the class-level comment there) - it
        // does not, and must not, release the reservation, the subscription, the
        // FIFO head, or worker accounting; a blocked OS call cannot be
        // force-cancelled.
        std::optional<CompensationPermit> compensation_permit;
        bool compensation_finished{true};
        std::chrono::steady_clock::time_point compensation_deadline{};
        bool compensation_deadline_observed{false};

        // up-5 (#4221, rung 9c PR-5b): Disarm-claim-only. Engaged from this claim's
        // FIRST retention (an admission refusal or worker throw) until it is either
        // finally removed (success, Stopped-drop, DeadSubscription shortcut) or
        // successfully redriven to completion - see disarm_retained()'s own doc
        // comment on GuardianSparkRuntime for the full lifecycle contract. A
        // repeated refusal on the SAME already-retained claim must never engage a
        // second RetainedGuard (mark_retained_locked()'s own idempotency check on
        // this member is what makes that safe). RAII (rung 9c PR-5b hardening, this
        // governance run) replacing a plain bool for the same cpp-safety-adjudicated
        // reason as compensation_permit above.
        std::optional<RetainedGuard> retained_guard;

        // #5168: Arm-claim-only. True while this claim is the Queued head of its key
        // BECAUSE dispatch_arm_off_lock() met a CONGESTION refusal (the compensating-
        // disarm reservation pool exhausted, or io_executor_ CapacityExhausted /
        // CeilingExhausted) rather than a terminal one - see park_congested_arm_
        // locked(). "Parked" (not "retained") on purpose: retained already names a
        // disarm held after a refusal and a wedge held after a timeout. Holds NO permit
        // and NO executor quota while set. Cleared the moment the claim is next set
        // Dispatching (try_dispatch_head_locked / take_parked_arm_locked); a stale true
        // on a claim already removed from claims_ is harmless because every reader
        // re-validates the claim is still its key's Queued head. `arm_park_count` is
        // the number of times it has been parked, so a re-refused claim goes back to
        // the FRONT of its class's waiter queue (FIFO fairness) rather than the back.
        bool arm_parked{false};
        std::uint32_t arm_park_count{0};

        // #10874: Disarm-claim-only, registry_mu_-guarded. `redrive_queued` is true while
        // the claim has an entry on its class's retained_disarm_waiters_ deque;
        // `release_epoch_at_flip` is class_release_epoch_ as read when the claim was last
        // set Dispatching, so a refusal can tell that a slot freed in between.
        bool redrive_queued{false};
        std::uint64_t redrive_seq{0}; // place in that queue: order of first queueing, 0 = none
        std::uint64_t release_epoch_at_flip{0};
    };
    struct KeyClaimQueue {
        std::deque<std::shared_ptr<KeyClaim>> fifo; ///< front() = the current claim
    };

    /// rung 9c PR-2, Unit 1 (shared attach core): attach_rule()'s outcome BEFORE any
    /// wait. Armed/Failed mean already resolved - the caller need not wait further.
    /// Pending means the claim returned alongside it is this call's own live claim,
    /// already enqueued in claims_ and (if selected) already dispatched off-lock; the
    /// public, blocking attach_rule() waits on it via wait_for_claim(). Vocabulary
    /// matches docs/spark-stage2-guardian-consumer-design.md §R5.3 (Armed / Accepted
    /// / Failed) - Pending, not a fourth outcome word, names the same "not yet
    /// resolved" concept from the runtime's own side, where a future non-waiting
    /// entry point (not yet added) would report it as Accepted.
    ///
    /// rung 9c PR-5c (#4221 up-2): Reobserved means this call created NO new claim
    /// at all - it is an identical (rule_id, spec) retry onto a key whose head is
    /// already Wedged, and the claim returned alongside it is that EXISTING,
    /// already-owned head, handed back purely for observation. Like Pending, the
    /// caller need not wait further in the sense that nothing further will ever
    /// resolve differently by waiting - the head's own eventual resolution is
    /// already in motion independently of this call.
    enum class AttachCoreState { Armed, Pending, Failed, Reobserved };
    struct AttachCoreResult {
        AttachCoreState state{AttachCoreState::Failed};
        std::uint64_t generation{0};      ///< valid iff state == Armed
        std::string error;                ///< valid iff state == Failed
        /// rung 9c PR-5c round 2 (#4221, UP-1 residual): valid iff state == Failed.
        /// True iff THIS return happened BEFORE detach_rule_locked(rule_id) ran
        /// anywhere in this call - i.e. rule_id's prior committed/claimed state (if
        /// it had any) is untouched, exactly as it was when this call started.
        /// False means detach_rule_locked(rule_id) already ran earlier in this same
        /// call (and, on the inline-type backend-failure path, this attempt's own
        /// newly-created state was also fully rolled back) - rule_id has nothing
        /// left either way, so a caller's defensive cleanup afterward is a genuine
        /// no-op. A caller MUST skip that defensive cleanup when this is true:
        /// rule_id's real, still-live arm would otherwise be torn down one call
        /// later by cleanup that assumes (the now-stale premise) "attach_rule
        /// leaves nothing on failure" - see attach_rule(NonWaiting, ...)'s ArmError
        /// and GuardianEngine::reconcile_rule_locked()'s own comment.
        bool prior_state_preserved{false};
        /// valid iff state == Pending OR Reobserved. An OBSERVATION handle only
        /// (rung 9c PR-2, Astra opine review 2026-09-12): destroying it must never
        /// withdraw the rule or abandon its operation - ownership of cancellation
        /// stays in claims_ and the callback's own capture, exactly as it does
        /// today for attach_rule's local `arm_claim`. For Reobserved specifically,
        /// this call OWNS NOTHING NEW - the claim is the pre-existing head's own
        /// object, already owned by whatever attach originally created it.
        std::shared_ptr<KeyClaim> claim;
        /// #4415: set only by the reuse_existing_locked() skip (state Armed or Reobserved);
        /// the retained-wedge re-observation paths leave it false.
        bool skipped{false};
        /// #5719: why attach_core did NOT skip (None on a skip, a Failed result and the
        /// retained-wedge re-observation that runs before reuse_existing_locked).
        GuardianRebuildReason rebuild_reason{GuardianRebuildReason::None};
        /// #5718: set only by an Armed skip taken under VerdictResync::Yes, after the
        /// forced-verdict bit was set on the committed generation.
        bool verdict_forced{false};
    };

public:
    /// rung 9c PR-2 Unit 2 (Astra opine review, Blocker 3): tag selecting the
    /// non-waiting attach_rule() overload below - a distinct type, not an easily
    /// missed boolean, so a call site cannot silently pick the wrong overload.
    struct NonWaiting {};

    /// #5718: whether an attach that reuses a healthy, unchanged committed rule (the #4415 Armed
    /// skip) also marks it owed a fresh verdict. Yes comes only from a push carrying
    /// emit_verdicts; every other caller passes No (the default), which leaves the skip exactly
    /// as it was. A bool-backed enum so it cannot be confused with emit_compliant_edge.
    /// Yes marks only a LIVE generation whose emit_compliant_edge is true: one that cannot emit
    /// a compliant verdict is left unmarked (verdict_forced=false), because a forced pass over it,
    /// when it reads compliant, yields no verdict-bearing entry and would consume the request
    /// having emitted nothing. Refusing to mark such a rule also withholds a drift re-emit,
    /// deliberately: decide_emit gates only the compliant edge, so a forced pass over a DRIFTED
    /// generation would still emit drift.detected, but production always passes true.
    enum class VerdictResync : bool { No, Yes };

    /// An OBSERVATION handle onto a claim the non-waiting attach_rule() overload
    /// returned as Accepted (Astra opine review, Blocker 1: "The receipt should be
    /// an observation handle. Destroying it must neither withdraw the rule nor
    /// abandon its operation."). Wraps the SAME shared_ptr<KeyClaim> the blocking
    /// attach_rule() would have waited on - no separate allocation, and ownership of
    /// cancellation/commit stays entirely in claims_ and the completion callback's
    /// own capture, exactly as it does today for attach_rule's local `arm_claim`.
    struct ArmReceipt {
        std::shared_ptr<KeyClaim> claim;
    };

    /// Authoritative, allocation-free status of an ArmReceipt's claim (Astra opine
    /// review: "An asynchronous receipt needs an allocation-free authoritative
    /// status, with diagnostic strings optional. An erased claim with no string
    /// must not look pending forever."). receipt_status() derives this from
    /// KeyClaim::end ALONE, not from `outcome`/`commit_exception` - `end` is a
    /// nothrow enum write on every terminal path, set even when the accompanying
    /// `outcome` string failed to allocate (see begin_stop's queued-claim drop and
    /// publish_locked's own fill-in, both of which write `end` unconditionally),
    /// which is exactly the case that must not read back as stuck Pending.
    /// rung 9c PR-5c (#4221): `Expired` split into `CongestionExpired` (timed out
    /// merely queued behind another claim - never reached dispatch, ordinary
    /// backpressure) and `Wedged` (timed out while dispatching/dispatched - the
    /// state up-2's immediate-refusal/re-observation logic keys off). "Wedged" is a
    /// SLIGHT overclaim for this name: `Dispatching` doesn't prove the backend call
    /// actually started, and compensation can remain outstanding even after an arm
    /// eventually returns - read it as "an overdue retained dispatch episode," not
    /// a guarantee the backend is literally hung.
    enum class ReceiptStatus {
        Pending, Committed, Failed, CongestionExpired, Wedged, Withdrawn, Stopped
    };

    /// R5.7 (docs/spark-stage2-guardian-consumer-design.md): which path reached
    /// commit_new_generation_locked(). A closed set - the T2 log line tags every
    /// commit with it so the #3990 diagnostic can tell a real backend arm() from
    /// a shared-watcher join or a wedge late-success adoption. Adding a sixth
    /// caller means adding a value here (enforced by review + -Wswitch, not by
    /// the build - werror=false repo-wide).
    enum class CommitPath {
        InlineArm,       ///< attach_core: inline type, synchronous backend_->arm() just returned
        InlineShared,    ///< attach_core: joins an already-committed watcher, no backend call
        CallbackArm,     ///< on_arm_complete: first SURVIVING live claim adopts the
                         ///< subscription and creates the PerKey (a withdrawn head is skipped)
        CallbackShared,  ///< on_arm_complete: a later live claim joins that watcher
        CallbackAdopt,   ///< on_arm_complete: a retained wedge's late success adopted (PR-5d)
    };

    /// registry_mu_ taken internally (short critical section, allocation-free while
    /// no test hook is set; a set receipt-read hook is moved out under that lock and
    /// run after it is released, see set_receipt_read_hook_for_test()). A
    /// default-constructed (empty) receipt reports Failed - there is nothing to
    /// observe (and consumes no hook).
    ReceiptStatus receipt_status(const ArmReceipt& receipt) const;
    /// Convenience: receipt_status(receipt) != ReceiptStatus::Pending. Reads through
    /// receipt_status(), so it consumes the receipt-read test hook the same way
    /// (ReceiptReadSite::Status).
    bool is_terminal(const ArmReceipt& receipt) const;

    /// rung 9c PR-5e (#4221 - adversarial-review-class finding,
    /// cpp-safety): `status` exactly as receipt_status() would report, and
    /// `wedge_eligible` (meaningful ONLY when `status == Wedged`, false otherwise)
    /// exactly as receipt_wedge_k_eligible() would report - both computed under
    /// ONE registry_mu_ acquisition. A caller needing BOTH facts about the same
    /// receipt must use this, never receipt_status() followed by a separate call
    /// to receipt_wedge_k_eligible() - the two-call sequence has the identical
    /// TOCTOU shape the adversarial review found and fixed in
    /// GuardianArmAckLedger::drain_locked()'s recovery-scan loop
    /// (receipt_recovery_status()'s own doc comment), just reachable from
    /// drain_locked()'s PRIMARY per-pending loop instead: a claim read as Wedged
    /// by call 1 can be genuinely adopted-and-popped by on_arm_complete() in the
    /// gap before call 2, which then (correctly, as of that later instant) reports
    /// not-eligible - but the caller has already committed to treating the
    /// receipt as a failure based on call 1's stale snapshot, permanently losing
    /// the genuine success for this specific application (self-heals only on the
    /// NEXT identical retry, via decide_retry()'s forced Reapply once
    /// resolved_failed>0 - not truly unbounded, but a real, avoidable gap).
    ///
    /// #5459 (option D): `compensation_pending` (meaningful ONLY when `status ==
    /// Wedged`, false otherwise, and never true together with `wedge_eligible`) is
    /// the sibling observation for a wedge whose late result has RETURNED and whose
    /// compensating teardown is still outstanding (`compensation_finished` false, the
    /// claim still the Dispatched FIFO front). Both flags read the same single
    /// registry_mu_ acquisition and the same private classification. The ledger
    /// treats `wedge_eligible || compensation_pending` as "an outstanding wedge" for
    /// RETRY SUPPRESSION only; neither flag ever authorises acknowledging a
    /// generation (GuardianArmAckLedger::can_advance() has no wedge escape).
    struct WedgeAwareStatus {
        ReceiptStatus status{ReceiptStatus::Failed};
        bool wedge_eligible{false};
        bool compensation_pending{false};
    };
    /// Like receipt_status(), a set receipt-read hook is moved out under the lock and
    /// run after it is released (ReceiptReadSite::StatusWedgeAware); the returned value
    /// is the one read before the hook ran.
    [[nodiscard]] WedgeAwareStatus receipt_status_wedge_aware(const ArmReceipt& receipt) const;
    /// rung 9c PR-5d (concern 2, arm-recovery): true iff `receipt`'s own claim has
    /// been ADOPTED - i.e. rules_ currently carries a live generation for that
    /// claim's rule_id AND it is EXACTLY this claim's own (rule_id, generation)
    /// incarnation, not a newer or older one that happens to share the rule_id.
    /// `end`/`receipt_status()` never change on adoption (the sticky-Wedged
    /// receipt stays Wedged - a per-episode historical fact, docs/spark-stage2-
    /// guardian-consumer-design.md R5.3), so this is a SEPARATE signal for
    /// noticing a late-success recovery on a claim still held as a retained
    /// failure. rung 9c PR-5e (#4221 - governance Gate 4/
    /// consistency-auditor finding): `GuardianArmAckLedger::drain_locked()`'s
    /// recovery-scan loop, this accessor's own original motivating caller, now
    /// calls the atomic `receipt_recovery_status()` below instead (this standalone
    /// accessor's own two-call combination with `receipt_wedge_k_eligible()` has a
    /// TOCTOU `receipt_recovery_status()`'s own doc comment explains) - this
    /// accessor stays live standalone API, currently with no production caller.
    /// False for a default-constructed / empty receipt (nothing to recover) and
    /// false for any receipt whose claim was never adopted. registry_mu_ taken
    /// internally; a set receipt-read hook is moved out under it and run after it is
    /// released (ReceiptReadSite::Recovered), the returned value being the one read
    /// before the hook ran.
    [[nodiscard]] bool receipt_recovered(const ArmReceipt& receipt) const;

    /// rung 9c PR-5e (#4221), reframed by #5459 (option D): true iff `receipt`'s own
    /// claim is a CURRENTLY, GENUINELY outstanding Wedged episode whose arm is still
    /// hung - the narrow subset of "sticky Wedged" (see receipt_status()'s own doc
    /// comment) that decide_retry() may suppress an identical retry for.
    /// `end == ClaimEnd::WaiterTimedOutDispatched` alone is NOT sufficient - `end` is
    /// sticky (never un-Wedges) but the underlying episode is NOT: (1) a caller-side
    /// timeout can stamp WaiterTimedOutDispatched while the claim is still mid-dispatch
    /// (abandon_claim_locked()'s Dispatching branch), racing dispatch_arm_off_lock()'s
    /// own re-lock, which - on a synchronous admission refusal - corrects the REAL
    /// outcome via reclassify_dispatching_race_locked() but ONLY while `dispatch` is
    /// still Dispatching; `dispatch` itself never reaches Dispatched on that corrected
    /// path (dispatch_arm_off_lock only ever writes Dispatched on a successful
    /// submission, see its own body) - so requiring `dispatch == Dispatched` here
    /// excludes exactly that unsettled/corrected window, never the genuinely-launched-
    /// and-still-outstanding case (a claim that IS submitted reaches Dispatched
    /// immediately, well before any real backend deadline, and simply stays there for
    /// as long as the backend call genuinely runs). (2) A LATER real backend outcome
    /// (a synchronous refusal on the worker, or any other on_arm_complete() resolution)
    /// leaves `end` stuck at Wedged by design (the sticky-Wedged receipt is a fact
    /// about the ORIGINAL episode, not a live status - R5.3 "Three separate
    /// transitions, never collapsed") but POPS the claim from its key's FIFO the
    /// instant that resolution is published - so requiring `claim` to still be
    /// `claims_[claim->key]`'s FIFO FRONT is the "still-claimed" test
    /// docs/spark-legacy-delta-registry.md's "still-claimed" rule: once popped, this
    /// reads false forever for that claim, regardless of what `end` still says. Both
    /// checks together, evaluated atomically under registry_mu_ (the same lock every
    /// FIFO pop and every reclassify_dispatching_race_locked() call already holds), are
    /// race-free: an external reader (GuardianArmAckLedger::drain_locked()) can only
    /// ever observe the state strictly before or strictly after either transition, never
    /// in between. False for a default-constructed / empty receipt, an unclaimed key, or
    /// a key whose front is a different claim entirely. Never mutates state (a query
    /// only, matching receipt_recovered()'s own contract) - registry_mu_ taken
    /// internally.
    ///
    /// #4472 (a third condition): AND no compensating disarm is outstanding for the
    /// claim (`compensation_finished`). A late result that has returned and is being
    /// disarmed leaves the claim FIFO-front until the teardown pops it, so the two
    /// checks above alone cannot tell it from a hung arm; that case is reported by
    /// `WedgeAwareStatus::compensation_pending` / `RecoveryStatus::CompensationPending`
    /// instead (#5459), never by this predicate. The marker is deliberately not the
    /// CompensationPermit (engaged for every in-flight arm, a genuinely hung one
    /// included).
    ///
    /// #5459 (option D): the "K" in the name is historical - the K-bound waiver that
    /// acknowledged a wedge's generation is DELETED. This predicate now answers one
    /// question only: is this a genuinely-hung, still-claimed wedge whose late result
    /// has NOT returned (so GuardianArmAckLedger::decide_retry() may Suppress an
    /// identical retry on its account). It is never a licence to acknowledge.
    [[nodiscard]] bool receipt_wedge_k_eligible(const ArmReceipt& receipt) const;

    /// rung 9c PR-5e (#4221 - adversarial review finding, Kimi K3 +
    /// Codex Sol independently converging): the ATOMIC combination of
    /// receipt_recovered() and receipt_wedge_k_eligible(), for a caller that needs
    /// BOTH questions answered about the exact same instant. Calling the two
    /// standalone accessors sequentially (each takes and releases registry_mu_
    /// independently) is NOT equivalent to this - a genuine adoption can land in the
    /// gap between them: the first call correctly observes "not yet recovered", the
    /// adoption's on_arm_complete() pops the claim in the window, and the second call
    /// then observes "not eligible either" (no longer FIFO-front) - so a caller
    /// combining the two booleans with `if (recovered) ... else if (!eligible) ...`
    /// can misclassify a genuine, just-landed recovery as "no longer eligible",
    /// dropping it without recording the recovery (GuardianArmAckLedger::
    /// drain_locked()'s own recovery-scan loop is exactly this caller - see its own
    /// comment on why it uses this accessor instead of the two standalone ones).
    /// `Recovered` takes priority over `WedgeEligible` when both could apply (they
    /// cannot in practice - an adopted claim's rule generation match and an
    /// unadopted claim's FIFO-front position are mutually exclusive states of the
    /// SAME claim - but the priority is stated for clarity, not because the case is
    /// reachable). `Blocking` covers every other case: an empty receipt, a claim
    /// neither recovered nor currently wedge-eligible (settled to a genuine
    /// refusal/rejection/withdrawal, or already popped by a resolution nobody
    /// adopted). registry_mu_ taken ONCE, internally; never mutates runtime state (it
    /// may move out the test hook, see set_receipt_read_hook_for_test(), and run it
    /// after the lock is released, the returned value being the one read before it ran).
    ///
    /// #5459 (option D): `CompensationPending` is the #4472 case that used to read as
    /// Blocking - the claim is still the key's Dispatched front with a compensating
    /// disarm outstanding. It is a SEPARATE value so the ledger can keep tracking the
    /// receipt (and keep suppressing identical retries) until the teardown pops the
    /// claim, rather than erasing the only handle it has. Priority order is
    /// Recovered, then WedgeEligible / CompensationPending (mutually exclusive), then
    /// Blocking.
    enum class RecoveryStatus { Recovered, WedgeEligible, CompensationPending, Blocking };
    [[nodiscard]] RecoveryStatus receipt_recovery_status(const ArmReceipt& receipt) const;

    /// #5550 test seam: which hooked receipt accessor reported to the receipt-read hook.
    /// receipt_wedge_k_eligible() is deliberately not hooked; is_terminal() reports
    /// through receipt_status() as Status.
    enum class ReceiptReadSite { RecoveryStatus, Recovered, Status, StatusWedgeAware };
    /// #5550 test seam (AC4): fires at most once, in the first call of a hooked receipt
    /// accessor (receipt_recovery_status, receipt_recovered, receipt_status,
    /// receipt_status_wedge_aware) made with a non-empty receipt after the set (an empty
    /// receipt reads nothing and consumes nothing). It runs on the thread that made the
    /// consuming call (not necessarily the test's), after the read was taken and
    /// registry_mu_ RELEASED, before the accessor returns; the returned value is the one
    /// read before the hook ran, never re-read. It runs with whatever locks the caller
    /// holds (the engine's mtx_ on the tick) and with registry_mu_ already released, so it
    /// must not call the ledger or the engine or wait on anything that needs the engine's
    /// mtx_; it may call non-receipt runtime accessors that take registry_mu_ briefly
    /// (rule_count(), claim_queue_depth_for_test()).
    ///
    /// A hook must not throw. If one does, the exception propagates out of the accessor
    /// to its caller, the hook is already consumed and registry_mu_ is already released
    /// (the [5550seamcontract] case pins exactly that, at the runtime level only). Under the
    /// engine's mtx_ it is unsupported: the only production callers of the hooked
    /// accessors are GuardianArmAckLedger::drain_locked() and decide_retry(), neither
    /// catches, and the engine's handling of that exception is outside this seam's
    /// contract. On the heartbeat tick the exception leaves drain_locked() and is
    /// caught by journal_maintenance_tick(), which counts it in ack_maint_exceptions_,
    /// first consumes the failures the drain had already committed (the arm-failure
    /// count and the boot-origin flag), and then ends that tick's ack work (no
    /// can_advance() check, no generation publish); receipts drained before the
    /// throwing one stay fully accounted, and the throwing one is untouched and is
    /// read again on the next tick. On a push, decide_retry() runs under mtx_ inside
    /// apply_rules() before the begin_*_application() call, so the unwind guard that
    /// latches an application is not yet armed and the ledger is unchanged; the
    /// exception leaves apply_rules() and dispatch() and the agent's __guard__ command
    /// handler answers FAILURE. Neither path is exercised by a test: this is read from
    /// the code. A call of ANY hooked accessor by the test itself between arming and
    /// the operation consumes the hook. Empty by default; no production caller of this
    /// setter. Cost when unset: two empty
    /// std::function tests (one on the member under the lock, one on the local after the
    /// unlock) and no allocation. Same consume-once, lock-released contract as
    /// set_attach_resume_hook_for_test(). Set before the operation; stored and consumed
    /// (moved out) under registry_mu_. A previously set callable is destroyed after
    /// registry_mu_ is released.
    void set_receipt_read_hook_for_test(std::function<void(ReceiptReadSite)> hook);

    enum class ArmOutcomeKind { Armed, Accepted };
    /// The non-waiting attach_rule() overload's success result. Never encodes
    /// Accepted as a special generation number or makes it implicitly convertible
    /// to a successful one (Astra opine review, Blocker 3) - callers must check
    /// `kind` explicitly before reading `generation`.
    struct ArmOutcome {
        ArmOutcomeKind kind{ArmOutcomeKind::Armed};
        std::uint64_t generation{0}; ///< valid iff kind == Armed
        ArmReceipt receipt;          ///< valid iff kind == Accepted
        /// #4415: true iff reuse_existing_locked() skipped this push (a healthy, unchanged
        /// committed rule, or an identical live arm already in flight); no teardown, no new claim.
        bool skipped{false};
        /// #5719: why this attach was not skipped (None on a skip, a failure and a wedge
        /// re-observation); see GuardianRebuildReason and reuse_existing_locked.
        GuardianRebuildReason rebuild_reason{GuardianRebuildReason::None};
        /// #5718: true iff this call was an Armed skip under VerdictResync::Yes and marked the
        /// committed generation owed a fresh verdict. False for every other outcome, including
        /// a Reobserved skip (the in-flight arm seeds pending_initial itself when it commits)
        /// and an Armed skip over a live generation with emit_compliant_edge == false (when it
        /// reads compliant a forced pass yields no verdict-bearing entry, so no bit is set and the
        /// request is never consumed silently; a drift re-emit is withheld too, deliberately: the
        /// combination is unreachable in production, which always passes true).
        bool verdict_forced{false};
    };

    /// rung 9c PR-5c round 2 (#4221, UP-1 residual): the non-waiting attach_rule()
    /// overload's failure result. `message` is the same diagnostic text the
    /// blocking overload returns as a bare std::string. `prior_state_preserved`
    /// carries attach_core()'s own AttachCoreResult::prior_state_preserved bit
    /// straight through (see its doc comment for the full contract) - true means
    /// rule_id's prior live state, if it had any, was left completely untouched by
    /// this failure. GuardianEngine::reconcile_rule_locked(), the production
    /// caller, MUST check this bit before running its own defensive
    /// spark_runtime_->detach_rule(rule_id) cleanup: skip that call when this is
    /// true, or a real, still-live arm on a DIFFERENT key gets torn down one call
    /// later - reproducing the exact defect this bit exists to prevent.
    struct ArmError {
        std::string message;
        bool prior_state_preserved{false};
    };

    /// Non-waiting counterpart to attach_rule() above: shares the identical
    /// preparation/dispatch/commit/cleanup path (attach_core(), the same
    /// claim_rollback pattern and #3831 shape - see the blocking overload's own doc
    /// comment) but never calls wait_for_claim(). On Armed/Failed this behaves
    /// exactly like the blocking overload, including the case where completion races
    /// ahead of this call and the claim is observed already-terminal before return
    /// (Astra opine review: "A claim observed committed before return can also
    /// return Armed"). On an unresolved claim it hands ownership to claims_/the
    /// completion callback - never marking it waiter_abandoned, since Accepted means
    /// the operation is still wanted, not abandoned - and returns Accepted(receipt)
    /// immediately, without waiting.
    ///
    /// Exception (rung 9c PR-5c, #4221 up-2): AttachCoreState::Reobserved also
    /// returns Accepted, but for a pre-existing, already-Wedged head this call did
    /// NOT create and does not own - see attach_core()'s own doc comment for that
    /// branch. That receipt is already terminal; nothing further resolves it.
    ///
    /// GuardianEngine::reconcile_rule_locked() is the production caller as of Unit 6.
    /// Failure is reported as ArmError (rung 9c PR-5c round 2, #4221), not a bare
    /// std::string, specifically so that caller can distinguish a refusal that
    /// preserved rule_id's prior state from one that already tore it down - see
    /// ArmError's own doc comment.
    ///
    /// #5718: `resync` is defaulted so every existing caller keeps compiling unchanged; only
    /// GuardianEngine::reconcile_rule_locked passes Yes, for a push carrying emit_verdicts.
    std::expected<ArmOutcome, ArmError> attach_rule(NonWaiting, std::string rule_id,
                                                     SparkSpec spec, RuleAssertion assertion,
                                                     bool emit_compliant_edge,
                                                     VerdictResync resync = VerdictResync::No);

    /// rung 9c PR-2 Unit 2 (Astra opine review Blocker 2 / coordinator ruling
    /// 2026-09-12): registry-locked expiry transition, callable directly - nobody is
    /// blocked in wait_for_claim() to notice a non-waiting claim's own deadline (see
    /// KeyClaim::deadline) elapse. Does exactly what wait_for_claim's own timeout
    /// branch has always done for the blocking caller - abandon_claim_locked() every
    /// live Arm claim whose deadline has passed - so today's timeout-fails-attempt
    /// behavior is preserved, just relocated out of a waiter, not removed. A Disarm
    /// claim is never a target: since Unit 3, submit_disarm_off_lock() dispatches
    /// disarms through submit() too, which has no deadline concept at all - see
    /// redrive_retained_disarms() for the disarm-side maintenance pass instead.
    /// Idempotent: a claim already terminal or already waiter_abandoned is
    /// skipped. GuardianArmAckLedger::drain_locked() (Unit 5/6) is the production
    /// caller, from GuardianEngine::journal_maintenance_tick()'s own heartbeat
    /// cadence; exposed standalone here so a test can drive it directly. Returns
    /// the number of claims this call expired.
    ///
    /// up-4 (#4221, rung 9c PR-5b): in the SAME acquisition, also runs
    /// reap_stranded_claims_locked() - a SEPARATE terminal-recovery pass over every
    /// key's FIFO front for two residue shapes this function's own overdue-live-
    /// claim scan above deliberately excludes (a Dispatched terminal head; a
    /// Queued, withdrawn/abandoned head with no outcome yet - see that function's
    /// own doc comment for why each is reachable and what reaps it) and to observe
    /// (count-only) any elapsed compensation_deadline. Any claim newly dispatchable
    /// as a result is dispatched off-lock after this function's own lock releases,
    /// exactly like every other refill site in this file. This return value's
    /// meaning is unchanged - it still counts only THIS function's own overdue-
    /// live-claim expiries, not the terminal-recovery pass's reaps.
    ///
    /// #5322: the same acquisition then runs disarm_orphan_keys_locked() (contained: a
    /// throw is counted and cannot strand the reaper's refills), and after the lock
    /// releases submits the Disarm claims it queued (submit_disarm_off_lock). The reaper's
    /// pop set is widened to every terminal Queued Arm head (see
    /// reap_stranded_claims_locked). A reaped claim, or a synthesized outcome (even one
    /// whose release then failed), wakes blocking waiters via claim_cv_. The refill
    /// dispatch loop after the lock shares the file-wide exposure to a throw from
    /// dispatch_arm_off_lock (a std::lock_guard failure, not reachable in practice, the same
    /// exposure dispatch_parked_arm_guarded's note names for every off-lock dispatch site);
    /// there is no per-refill catch because the hand-back would retake the same mutex.
    ///
    /// #4472 hardening: the synchronous spdlog warns (a pending Disarm past
    /// kDisarmPendingObserveThreshold, a compensating teardown past its deadline, and one
    /// summary line when the per-pass cap, kDisarmPendingWarnsPerPass, left some unwarned)
    /// run LAST, after claim_cv_ is notified and every refill / Disarm is dispatched, so a
    /// slow log sink delays no dispatch or waiter wake-up; the warns still run under the
    /// caller's locks (off registry_mu_, but under GuardianEngine's mtx_ on the heartbeat
    /// thread when reached from the drain tick), at most 10 per pass. The latch and counter
    /// for each are set under the lock first, so a warn that is skipped or fails never loses
    /// the once-per-claim count.
    std::size_t expire_overdue_claims();
    /// #5403: the same pass against a caller-supplied steady_clock reading. The zero-arg form
    /// is this with steady_clock::now(); a test passes a later `now` to age claims without
    /// sleeping (it also moves the Arm-deadline comparison, so an Arm queued behind the
    /// aged Disarm is judged against it too, and so is the outstanding-compensation deadline
    /// observation, #4472). The pass also runs the pending-Disarm
    /// observation (observe_pending_disarms_locked): a Disarm pending longer than
    /// kDisarmPendingObserveThreshold is counted once (disarm_deadline_elapsed()) and
    /// warned about once, rate-limited per pass, naming the key only through
    /// log_key_token. It changes no ownership, queue position, admission or receipt for a
    /// Disarm. CAUTION: `now` is not an observation-only input. It drives the same pass the
    /// zero-arg form runs, so it ALSO abandons every in-flight Arm claim whose own deadline is
    /// before `now` (a future-dated `now` abandons every arm in flight) and reaps terminal
    /// heads against it. That is why this state-mutating overload is a test seam, named
    /// `_for_test` like the file's other seams, and production calls only the zero-arg form
    /// (guardian_arm_ack.cpp's drain).
    std::size_t expire_overdue_claims_at_for_test(std::chrono::steady_clock::time_point now) {
        return expire_overdue_claims_impl(now);
    }

    /// rung 9c PR-2 Unit 3 (Astra opine review Blocker 4): bounded, on-demand
    /// maintenance pass for retained disarms - one attempted re-submission per
    /// currently-Queued Disarm head across every key, no sleeps/recursion/waiting
    /// for quota. This is the backstop, not the prompt path for a capacity or ceiling
    /// refusal: a slot of the claim's class freeing redrives those (#10874,
    /// take_after_release_locked). It is what reaches a disarm refused for any other
    /// reason, one whose worker threw, a ceiling-refused head of a class with nothing
    /// in flight, and one dropped by a caller-side throw between detach_rule_locked()
    /// and submit_disarm_off_lock(). ConvergenceScheduler's priority lane is its
    /// production caller; a same-key attach also redrives that key's head. Returns the
    /// number of claims this call attempted to redrive (a redrive can itself be refused
    /// again; that retained claim is picked up again later).
    std::size_t redrive_retained_disarms();

    /// #5168: bounded, on-demand pass for Arm claims PARKED after a CONGESTION refusal
    /// (see park_congested_arm_locked). First adopts any clean Queued arm head that is
    /// parked nowhere (a follower left behind by an erased parked head, a failed deque
    /// push, a redrive that threw), then dispatches, off-lock and one claim at a time,
    /// up to one class-capacity's worth of parked arms per class. Each goes through
    /// dispatch_arm_off_lock like any other arm, which re-parks it if still refused
    /// (ending that class's pass). This is the last-resort sweep, NOT the prompt path:
    /// the prompt path is the permit-release hook in on_arm_complete /
    /// finalize_arm_compensation / on_disarm_complete and the one-shot immediate retry
    /// in dispatch_arm_off_lock. ConvergenceScheduler calls it from its priority lane
    /// (~5 s, with jitter), which is NOT shorter than cfg_.backend_op_deadline (5 s
    /// default), so an arm that only this sweep could rescue may reach its deadline
    /// first and end CongestionExpired (counted). Safe at any cadence and from any
    /// thread that holds neither runtime lock. Returns the number of arms this call
    /// attempted to dispatch.
    std::size_t redrive_parked_arms();

    /// #5168: Arm claims currently parked after a congestion refusal (Queued head,
    /// arm_parked set, no outcome). A live gauge, computed under registry_mu_ by
    /// scanning claims_ - diagnostic/test use, not a hot-path read.
    [[nodiscard]] std::size_t arms_parked() const;
    /// #5322: retained tombstones - Queued Arm claims that are dead (outcome or
    /// commit_exception set) that still hold their rule-to-key index entry
    /// (index_held && index_->owns(key, rule_id, generation)). A live gauge under
    /// registry_mu_ by scanning claims_; exported on the heartbeat as
    /// `yuzu.guardian_retained_tombstones` (#5404) once per heartbeat. Not a per-event read.
    /// A tombstone requires a failed index release, which cannot happen in production (see
    /// claim_index_release_failures()), so this is expected permanently 0 outside tests.
    [[nodiscard]] std::size_t retained_tombstones() const;

    /// #5403: a Disarm pending longer than this is observed once (a counter and a warn).
    /// A fixed initial policy choice - NOT derived from cfg_.backend_op_deadline, and not a
    /// measured bound: nothing in the repository establishes how long a healthy Disarm may
    /// legitimately stay pending, so the value is meant to be revisited against fleet data.
    static constexpr std::chrono::seconds kDisarmPendingObserveThreshold{30};

    /// #5403: the age of the oldest Disarm claim that is still pending, measured from its
    /// creation (KeyClaim::created_at, kept across admission refusals and retries), or
    /// nullopt when no Disarm is pending. Pending means the key's fifo head is a Disarm with
    /// no outcome yet, whether it is Queued (including a retained one, refused at admission
    /// or held back by a class quota), Dispatching, or Dispatched (its backend disarm has not
    /// returned). The gauge cannot tell those apart: a large value means "pending too long",
    /// not "the backend call hung". `now` before a claim's creation reads as zero for that
    /// claim. Takes registry_mu_ and scans claims_ (O(claims)): heartbeat cadence, never a
    /// hot path, and never to be called with registry_mu_ held (the scan has a _locked twin).
    ///
    /// POLICY (observation only). The runtime never releases, pops or force-cancels a
    /// pending Disarm. What a pending Disarm holds depends on its state. In every state it
    /// holds its KEY (a same-key Arm queues behind it and, at its own deadline, ends
    /// CongestionExpired). Only while an ADMITTED backend call is running (Dispatched) does
    /// it also hold the executor QUOTA slot of its IoClass, until fn() returns (when a
    /// class's slots are all held, every later arm of that class is refused and parked,
    /// #5168), and, if that call is blocked inside a mechanism, SparkEngine's per-TYPE lock
    /// (every other arm and disarm of that type waits behind it; the mechanism contract, not
    /// this class, is what bounds that). A Queued Disarm, including a retained one (refused
    /// at admission, so the backend call never ran, or its worker threw), holds only its key:
    /// it has no admitted call and so no slot. Releasing the claim early would let the key's
    /// next Arm run while the old teardown may still be running: the teardown-before-rearm
    /// hazard that submit_disarm_off_lock's comment records as removed by construction; and,
    /// for an admitted call, it could not free anything physical anyway, since the worker,
    /// the executor's key and the quota slot stay held until the call returns. Recovery from
    /// a call that never returns is an agent restart, or --spark-disable as the rollback
    /// lever.
    ///
    /// WHAT THIS DOES NOT SEE: a compensating disarm (tracked on an ARM claim; see
    /// oldest_outstanding_compensation_age() and compensation_deadline_elapsed()),
    /// direct_disarm_fallback() when it runs outside a compensation, the synchronous teardown
    /// fallback that detach_rule_locked runs under registry_mu_ (a hang there stalls this scan
    /// and the expiry pass for every key, not just its own), and inline-type teardown.
    [[nodiscard]] std::optional<std::chrono::steady_clock::duration>
    oldest_pending_disarm_age(std::chrono::steady_clock::time_point now) const;
    /// #5403: Disarm claims observed pending longer than kDisarmPendingObserveThreshold by
    /// expire_overdue_claims(), counted once per claim (KeyClaim::disarm_deadline_observed
    /// latches). Observation only - the claim, its worker and any quota slot are untouched;
    /// the compensation_deadline_elapsed() precedent. Lock-free.
    [[nodiscard]] std::uint64_t disarm_deadline_elapsed() const noexcept {
        return disarm_deadline_elapsed_.load(std::memory_order_relaxed);
    }
    /// #4472: the age of the oldest compensating teardown still outstanding, measured from
    /// the instant the compensation became owed (the late arm result returned and nobody
    /// adopted it), NOT from the original arm's creation, or nullopt when none is. A claim is
    /// counted from that instant until finalize_arm_compensation (or the !published recovery
    /// path) marks it finished, so this covers the asynchronous compensating disarm AND the
    /// direct_disarm_fallback() runs that happen inside a compensation, which execute with the
    /// claim's flag already false. It is the Arm-claim counterpart of oldest_pending_disarm_age(),
    /// which selects ClaimKind::Disarm only and by design never sees these. Like it, it
    /// measures "teardown pending too long", not proof of a hang, and is OBSERVATION ONLY: it
    /// changes no ownership, queue position, admission, receipt or ack. While outstanding the
    /// claim stays its key's fifo head, so the key stays held. What else it holds depends on
    /// the teardown's form: an asynchronous compensating disarm holds the executor quota slot
    /// of its class only while its backend call runs (and, if that call is blocked inside a
    /// mechanism, that mechanism type's engine lock); direct_disarm_fallback() holds no quota
    /// (it counts as an alive worker against the executor's physical ceiling, not against a
    /// class quota) and, if blocked inside a mechanism, that type's engine lock; and before
    /// the teardown is submitted no slot is held at all. (#4472)
    /// The generation is held while it is outstanding (nothing acknowledges it). `now` before the owed instant reads as zero. Takes registry_mu_ and
    /// scans claims_ (O(claims)); heartbeat cadence only, and never to be called with
    /// registry_mu_ held (it has a _locked twin). The once-per-claim elapsed count is the
    /// existing compensation_deadline_elapsed().
    [[nodiscard]] std::optional<std::chrono::steady_clock::duration>
    oldest_outstanding_compensation_age(std::chrono::steady_clock::time_point now) const;
    /// #5322 TEST-ONLY diagnostic (no production caller): the registry's cross-structure
    /// invariants, one human-readable line per violation, empty when all hold. Takes
    /// registry_mu_. Checks (i) every rules_ entry has an index mapping that owns() with
    /// the rule's generation and whose key is present in keys_, and (ii) every keys_
    /// entry has an index refcount above 0 or a non-empty claim fifo. A refcount-0 keys_
    /// entry with an empty fifo is an ORPHAN WATCHER, legitimate only between the release
    /// that dropped its last mapping and the next heartbeat pass
    /// (disarm_orphan_keys_locked); pass `allow_orphans` to accept one in such a state.
    [[nodiscard]] std::vector<std::string> invariant_violations_for_test(
        bool allow_orphans = false) const;
    /// #5168 test seam: total entries across the per-class waiter deques (live and
    /// stale), to pin that they stay bounded.
    [[nodiscard]] std::size_t parked_arm_waiter_depth_for_test() const;
    /// #10874: see arm_capacity_refusals_. Indexed by io_class_index().
    [[nodiscard]] std::array<std::uint64_t, kIoClassCount> arm_capacity_refusals() const noexcept {
        return load_counts(arm_capacity_refusals_);
    }
    [[nodiscard]] std::array<std::uint64_t, kIoClassCount>
    disarm_capacity_refusals() const noexcept {
        return load_counts(disarm_capacity_refusals_);
    }
    /// #10874: arm claims whose deadline expired while the head of their key was a
    /// retained disarm. A stop or an exception rollback is not an expiry.
    [[nodiscard]] std::uint64_t arms_expired_behind_retained_disarm() const noexcept {
        return arms_expired_behind_retained_disarm_.load(std::memory_order_relaxed);
    }
    /// #10874: entries (stale ones included) on the retained-disarm waiter deques.
    [[nodiscard]] std::size_t retained_disarm_waiter_depth_for_test() const;
    /// #10874: disarms taken for redrive because a slot of their class freed.
    [[nodiscard]] std::uint64_t disarm_redrives_on_release() const noexcept {
        return disarm_redrives_on_release_.load(std::memory_order_relaxed);
    }
    /// #5168: monotonic count of first parkings (a claim re-refused after a
    /// redrive is not counted again). Lock-free.
    [[nodiscard]] std::uint64_t arms_parked_total() const noexcept {
        return arms_parked_total_.load(std::memory_order_relaxed);
    }
    /// #5168: monotonic count of parked-arm dispatch attempts made by
    /// redrive_parked_arms() and the permit-release / quota-release hooks. Lock-free.
    [[nodiscard]] std::uint64_t arm_redrives() const noexcept {
        return arm_redrives_.load(std::memory_order_relaxed);
    }

private:
    /// The shared body of attach_rule(), before any wait: derive the claim/inline/
    /// shared-watcher decision, retire any prior generation, and (claim path only)
    /// dispatch off-lock. `key` is precomputed by the caller (spark_key(spec)) since
    /// the caller's own claim_rollback guard captures it before this call, and before
    /// `spec` is moved in here. `arm_claim` is a REFERENCE to the caller's own local:
    /// this function writes it (a noexcept pointer write, exactly at the point the
    /// claim is enqueued) rather than returning the claim only inside the result, so
    /// that a throw AFTER the enqueue but before this function returns still leaves
    /// the caller's own claim_rollback (armed over that same local, per #3831) able
    /// to find and abandon it - returning the claim solely via AttachCoreResult would
    /// leave the caller's rollback guard looking at a still-null slot on exactly that
    /// throw path, recreating #3831 one level up. The caller (attach_rule()) alone
    /// owns claim_rollback's scope and commit point.
    ///
    /// #5718: with `resync == Yes`, an Armed skip (reuse_existing_locked's committed skip, and
    /// no other outcome) sets RuleGeneration::force_verdict on the COMMITTED generation, never
    /// on the freshly built pushed one, which the skip discards, and only when that generation's
    /// emit_compliant_edge is true (otherwise nothing is marked and verdict_forced is false). The
    /// pending-initial waker is copied before any mutation and, after registry_mu_ is released,
    /// invoked only when a rule was marked.
    AttachCoreResult attach_core(const std::string& key, std::string rule_id, SparkSpec spec,
                                 RuleAssertion assertion, bool emit_compliant_edge,
                                 VerdictResync resync, std::shared_ptr<KeyClaim>& arm_claim);

    /// #4415: the backend's own answer to "is this key's subscription healthy", read by
    /// probe_key_health() with registry_mu_ RELEASED and carried into the locked skip decision.
    struct KeyHealthProbe {
        std::uint64_t subscription{0}; ///< the id keys_[key] held when the probe was taken
        SubscriptionHealth health{SubscriptionHealth::Dead};
    };

    /// #4415: snapshot-then-act health read for the skip decision. Takes registry_mu_ only to
    /// copy keys_[key]'s subscription id, releases it, then asks the backend (the engine's own
    /// state, the authority a lost Faulted event cannot corrupt). nullopt when there is nothing
    /// committed to probe (stopping, no such rule or key, a claim on the key) or the backend
    /// threw; the caller then does not skip. #5719: reuse_existing_locked reads a nullopt probe on
    /// the committed path as HealthUnknown (a first attach and a claimed key never reach that term:
    /// they are decided by the claims and no-committed-entry steps first). Must not be called with
    /// registry_mu_ held.
    [[nodiscard]] std::optional<KeyHealthProbe>
    probe_key_health(const std::string& key, const std::string& rule_id);

    /// Set PerKey::faulted for every armed key the backend finds Faulted (registry_mu_ released
    /// while asking; set-only, so an event delivered meanwhile is never overwritten). With
    /// `report_dead`, a Dead subscription is reported like a Lost (the poll backstop); without
    /// it (the scoped detach) a Dead one, and one whose health could not be read, set the bit
    /// too so the key is rebuilt. A backend throw never escapes. A write is dropped if the key
    /// was re-armed meanwhile (subscription id differs).
    void sweep_key_health(bool report_dead);

    /// #4415: the skip decision, called from attach_core() under registry_mu_ and before
    /// anything is mutated. Returns Armed (a healthy committed rule whose pushed content is
    /// identical: the existing generation, no receipt) or Reobserved (a live in-flight or
    /// queued same-rule claim whose content is identical: that claim), else the reason it did
    /// not skip (#5719) and the caller rebuilds as before. A skip is a claim that the rule is
    /// healthy, so a rule that is in an Unknown episode, whose key the mechanism reported faulted
    /// (the recorded bit, or `probe` not Healthy or taken against another subscription), whose
    /// key still has any claim other than this rule's own identical live arm (the Reobserved
    /// case), whose baseline differs, or that has a retained wedge never reaches it (the wedge has
    /// its own Reobserved path in attach_core). `probe` is required for the Armed skip: a null one
    /// means health is unknown, which is not healthy. Reads only; may not throw.
    ///
    /// #5719 reason semantics. The error is the FIRST rebuild condition that holds, evaluated in
    /// the order below, which is the precedence documented in guardian_rebuild_tally.hpp. It is
    /// the code's order, not the declaration order of GuardianRebuildReason (the health terms in
    /// step 3 are tested in a different sequence from the enum):
    ///   1. the key has any claim: this rule's own live arm with identical content is the
    ///      Reobserved success; this rule's own live arm with other content, spec or ownership is
    ///      ContentChanged; any other claim (another rule's arm, a disarm, a parked or retained
    ///      head) is KeyBusy;
    ///   2. no committed rules_ entry for the rule or keys_ entry for the key, or a committed
    ///      rule whose live arm is mapped to a different key (a retarget onto a key another rule
    ///      holds; decided before the health and content terms): FirstAttach;
    ///   3. committed path, health before content: the recorded faulted bit (PerKey::unhealthy_why, KeyFaulted
    ///      when none was recorded), an absent probe (HealthUnknown), a probe of another
    ///      subscription (SubscriptionReplaced), a Dead probe (KeyDead), any other non-Healthy
    ///      probe (KeyFaulted), an Unknown evaluation episode (UnknownEpisode);
    ///   4. content: a changed content id (ContentChanged), then FileHashEquals' empty
    ///      (BaselineEmpty) or differing (BaselineDiffers) pushed hash;
    ///   5. defensive invariants (inactive generation, spec mismatch, an index that does not own
    ///      the generation although it maps the rule to this key, or has no mapping for it):
    ///      Other, unreachable through the public API.
    /// Health outranks content only on the committed path (steps 3 and 4); step 1 comes first, so
    /// a changed-content rule that still has its own arm in flight is ContentChanged even when
    /// the key is unhealthy. The reason only labels conditions that already rebuilt; it never
    /// decides skip versus rebuild. It is never None.
    [[nodiscard]] std::expected<AttachCoreResult, GuardianRebuildReason>
    reuse_existing_locked(const std::string& key, const std::string& rule_id,
                          const SparkSpec& spec, const RuleGeneration& pushed,
                          const std::optional<KeyHealthProbe>& probe) const noexcept;

    /// rung 9c PR-5c round 2 governance fold (#4221): the retained-wedge
    /// classification - a claim kind==Arm, dispatch in {Dispatching, Dispatched},
    /// waiter_abandoned, and end==WaiterTimedOutDispatched - used to be duplicated
    /// verbatim across attach_core()'s hoisted UP-1 pre-check and its original,
    /// now-largely-superseded post-detach check (kept as defense-in-depth, not
    /// removed). A future edit to one copy without the other could silently
    /// reintroduce a UP-1-class bug, so both now read this one definition. Pure
    /// read of `head`'s own fields - registry_mu_ held is the caller's
    /// responsibility (both current call sites already hold it), not this
    /// function's, since it never touches shared state itself.
    [[nodiscard]] static bool is_retained_wedge(const KeyClaim& head) noexcept;

    /// #5322: a claim that can never be selected for a fresh dispatch - withdrawn,
    /// its waiter abandoned, or already carrying a terminal outcome / commit throw.
    /// Pure read of `claim`'s own fields; registry_mu_ is the caller's concern.
    /// INV-1: try_dispatch_head_locked() never selects a dead Queued head and
    /// reap_stranded_claims_locked() never refills one. (dispatch_arm_off_lock's entry
    /// guard is deliberately narrower: withdrawn || commit_exception only, so a
    /// waiter_abandoned claim that carries an outcome still reaches the reservation.)
    [[nodiscard]] static bool is_dead_claim(const KeyClaim& claim) noexcept;

    /// rung 9c PR-5e (#4221): the pure ClaimEnd->ReceiptStatus
    /// mapping receipt_status() applies - factored out so
    /// receipt_status_wedge_aware() can compute the SAME mapping under its own
    /// single registry_mu_ acquisition without duplicating the switch (and
    /// therefore without the two ever silently drifting apart). No lock of its
    /// own - a pure function of the enum value the caller already holds under
    /// registry_mu_.
    [[nodiscard]] static ReceiptStatus classify_claim_end(ClaimEnd end) noexcept;

    /// rung 9c PR-5e (#4221, cpp-expert governance finding), reshaped by #5459 (option
    /// D): the ONE classification of a Wedged claim's outstanding-ness - `end ==
    /// WaiterTimedOutDispatched && dispatch == Dispatched && still its key's FIFO
    /// front` is the common base (the claim is a genuinely launched, still-claimed
    /// episode), split by `compensation_finished` (#4472):
    ///   - Eligible: base && compensation_finished - the arm is physically stuck, its
    ///     late result has not returned;
    ///   - CompensationPending: base && !compensation_finished - the late result has
    ///     returned and its compensating disarm is outstanding (the claim stays the
    ///     FIFO front until that teardown pops it);
    ///   - NotOutstanding: anything else (settled to a real outcome, popped, or still
    ///     mid-dispatch).
    /// receipt_wedge_k_eligible(), receipt_recovery_status() and
    /// receipt_status_wedge_aware() all read this ONE definition, never three
    /// independently-maintained copies. The two outstanding values are what
    /// GuardianArmAckLedger::decide_retry() may suppress on; NEITHER ever authorises an
    /// acknowledgment (can_advance() has no wedge escape). registry_mu_ is held by the
    /// CALLER; this reads only the claim and a read-only `claims_` lookup.
    enum class WedgeEpisode { NotOutstanding, Eligible, CompensationPending };
    [[nodiscard]] WedgeEpisode wedge_episode_locked(const std::shared_ptr<KeyClaim>& claim) const noexcept;

    /// registry_mu_ held. Exact generation ownership, including unpublished commits.
    [[nodiscard]] bool generation_committed_locked(const KeyClaim& claim) const noexcept;

    /// registry_mu_ held. The body of receipt_recovery_status() after its empty-receipt
    /// check: Recovered first, then the wedge episode, then Blocking.
    [[nodiscard]] RecoveryStatus recovery_status_locked(const std::shared_ptr<KeyClaim>& claim) const noexcept;

    /// registry_mu_ held. Moves the receipt-read test hook out (and resets it) so the
    /// caller can run it after releasing the lock; empty when none is set.
    [[nodiscard]] std::function<void(ReceiptReadSite)> take_receipt_read_hook_locked() const;
    /// registry_mu_ held. W0 excludes rg shared with a committed generation.
    [[nodiscard]] bool is_wedge_candidate_locked(const KeyClaim& claim) const noexcept;
    /// registry_mu_ held. nullopt selects all rules; except preserves one claim.
    /// Allocation-free walks over claims_, never over receipt-held history.
    void deactivate_wedge_candidates_locked(std::optional<std::string_view> rule_id,
                                            const KeyClaim* except) noexcept;
    [[nodiscard]] bool wedge_candidate_exists_locked(std::optional<std::string_view> rule_id,
                                                     const KeyClaim* except) const noexcept;
    /// registry_mu_ held; caller has already swept wedge candidates for rule_id.
    [[nodiscard]] std::shared_ptr<KeyClaim> withdraw_rule_after_wedge_sweep_locked(
        const std::string& rule_id, std::string_view lifecycle_kind);
    /// Called under registry_mu_ (from WedgeWithdrawalPostcondition's destructor,
    /// which still holds it) - touches no `this` state itself, so it needs no
    /// `_locked` suffix of its own despite running under the caller's lock.
    /// spdlog::critical, try/catch-guarded - never throws, never masks the real
    /// failure. Out-of-line so this header stays spdlog-free.
    void log_wedge_withdrawal_postcondition_violation(
        std::optional<std::string_view> rule_id) const noexcept;
    /// #4508: postcondition tripwire for instance-5's shape (a #4508 predecessor
    /// commit's own final fix: an early return or a reordered edit skipping the
    /// sweep). Only the final assert()/abort is debug-only - it, alone, compiles
    /// out under NDEBUG, though this repo leaves b_ndebug unset so it is live in
    /// every buildtype this repo actually configures today. The scan that decides
    /// whether to fire, and the breadcrumb logged immediately before it does, are
    /// NOT conditional on NDEBUG and always run. NOT a release-build structural
    /// guarantee even where the abort IS live: deleting this guard or calling
    /// withdraw_rule_after_wedge_sweep_locked directly bypasses it silently.
    /// Construct FIRST (before the sweep, before any withdrawal work) so its
    /// destructor - which runs LAST, per reverse construction order - observes
    /// every exit path (normal return, Case 0's early return, an unwind), still
    /// under registry_mu_. Copy disabled: the guard is stack-scoped RAII, never
    /// meant to be duplicated or outlive the call it guards (matches this file's
    /// own CompensationPermit/RetainedGuard convention for a scope-owned guard).
    struct WedgeWithdrawalPostcondition {
        const GuardianSparkRuntime& runtime;
        std::optional<std::string_view> rule_id;
        WedgeWithdrawalPostcondition(const GuardianSparkRuntime& rt,
                                     std::optional<std::string_view> rid) noexcept
            : runtime(rt), rule_id(rid) {}
        WedgeWithdrawalPostcondition(const WedgeWithdrawalPostcondition&) = delete;
        WedgeWithdrawalPostcondition& operator=(const WedgeWithdrawalPostcondition&) = delete;
        ~WedgeWithdrawalPostcondition() noexcept {
            // sg-1 (governance Gate 6, sre): unlike #3388's routine-input-gap ruling
            // (aa081485f) against a bare abort, this IS the right invariant to abort
            // on - a survived candidate means real state corruption, not a modeled
            // gap with a safe fallback. But a bare assert leaves no breadcrumb before
            // the process dies, so log first (this file's own detach_sweep_left_
            // residue_ precedent, :2668-2706) via an out-of-line .cpp helper (keeps
            // spdlog out of this header, matching every other log call in this file).
            const bool survived = runtime.wedge_candidate_exists_locked(rule_id, nullptr);
            if (survived)
                runtime.log_wedge_withdrawal_postcondition_violation(rule_id);
            assert(!survived);
        }
    };

    // Helpers (all assume the documented lock discipline; see the .cpp).
    /// registry_mu_ held. Returns backend work still owed (a watcher disarm on the
    /// rule's key ->0 edge) for the CALLER to submit off-lock once it unlocks - see
    /// the class comment above and attach_rule/detach_rule/detach_all's own docs.
    /// `lifecycle_kind` names the audit entry ("disarmed" | "errored" -
    /// guardian_outbox.hpp's documented vocabulary): #2818's on_subscription_lost
    /// passes "errored" - the rule wasn't withdrawn, its enforcement broke - every
    /// other call site keeps the default. std::string_view per this file's own
    /// convention for a non-owning string ref (cpp-conventions.md) - both current
    /// callers pass string literals, but the type itself doesn't privilege that.
    std::shared_ptr<KeyClaim> detach_rule_locked(const std::string& rule_id,
                                                 std::string_view lifecycle_kind = "disarmed");
    /// #2818: `key`'s watch died entirely (SparkEventKind::Lost, or revalidate_
    /// subscriptions() finding it Dead). Staleness-guarded on `subscription_id`
    /// against keys_[key]->subscription: a fresh re-arm superseding this key between
    /// the detection and this call means there is nothing to do. Detaches every rule
    /// on the key as "errored". `detail` is the mechanism's failure text (from
    /// SparkEvent::detail on the push path) or a synthetic reason (the poll backstop) -
    /// logged only (journal-only, not on the wire - enterprise-readiness Gate 6: a
    /// wire-payload extension is deliberately deferred, see spark-flip-gate.md).
    void on_subscription_lost(const std::string& key, std::uint64_t subscription_id,
                               const std::string& detail);
    /// #2818: `key`'s watch toggled health WITHOUT being torn down (B1 Faulted/
    /// Recovered) - same staleness guard, but does NOT touch keys_/rules_/index_,
    /// since the key is still armed. Surfaces a Health-domain outbox entry per active
    /// rule on the key.
    void on_subscription_faulted(const std::string& key, std::uint64_t subscription_id,
                                  bool faulted, const std::string& detail);
    /// Dispatch a DISARM claim that detach_rule_locked already queued at the head of
    /// its key entry, through io_executor_.submit() (rung 9c PR-2 Unit 3: genuinely
    /// non-blocking, replacing the earlier bounded run() - see on_disarm_complete()
    /// for the actual pop/refill, which now happens in that completion callback, not
    /// here). This function only handles SYNCHRONOUS admission: an executor
    /// ADMISSION refusal (capacity, key, ceiling, launch, or a throw building the
    /// call) does NOT drop the claim - it is RETAINED at the head, counted
    /// (disarm_retained_), and re-driven by a freed slot of its class (capacity and
    /// ceiling refusals, #10874), the next same-key event (an attach on the key,
    /// which then queues its own arm behind it) or redrive_retained_disarms(); only Stopped drops
    /// it, counted, via fail_all_claims_locked. No-op if the claim is no longer the Queued head
    /// (another caller, or a prior retry, is already driving it, or it already
    /// completed). Never called with either runtime lock held.
    void submit_disarm_off_lock(const std::shared_ptr<KeyClaim>& claim);
    /// Submit a Disarm head the caller has already flipped to Dispatching under
    /// registry_mu_, and settle the admission result. Same lock rules as above.
    void drive_dispatching_disarm_off_lock(const std::shared_ptr<KeyClaim>& claim);
    /// The submit() completion callback for a DISARM claim, on the detached worker
    /// (rung 9c PR-2 Unit 3): pop it and dispatch the next head ("refill" - an arm
    /// queued behind it) on a real completion; on a worker throw, retain it exactly
    /// like a synchronous admission refusal (Astra opine review Blocker 4: "Record
    /// actual worker failure; retain for bounded retry rather than pretend
    /// admission failed"), just logged distinctly. Only WorkerThrew is reachable
    /// here - submit() has no deadline (so no Timeout), and every other refusal is
    /// synchronous, handled in submit_disarm_off_lock above before a worker ever
    /// launches. Unlike on_arm_complete there is no commit and no compensation to
    /// run - a disarm's only "verdict" is done-or-retry.
    void on_disarm_complete(const std::string& key, const std::shared_ptr<KeyClaim>& claim,
                            IoResult<int>&& r) noexcept;
    /// registry_mu_ held. If `key`'s fifo has a Queued head, flip it to Dispatching and
    /// return it for the caller to dispatch off-lock; else nullptr. (See the ClaimDispatch
    /// invariant: a Queued clean Arm head that is neither driven nor parked is a defect
    /// adopt_undriven_arm_head_locked() repairs.)
    std::shared_ptr<KeyClaim> try_dispatch_head_locked(const std::string& key);
    /// #5168, registry_mu_ held. `claim` is the Dispatching head that
    /// dispatch_arm_off_lock() just had refused for CONGESTION (reservation pool
    /// exhausted, or executor CapacityExhausted / CeilingExhausted). If the claim is
    /// still CLEAN (no outcome, no commit exception, not withdrawn, not abandoned,
    /// runtime not stopping) hand it back to Queued, mark it arm_parked, compact its
    /// class's waiter deque (dead/stale entries and any earlier entry for this claim
    /// are erased) and queue a weak reference on it; returns true. A dirty claim (the
    /// PR-5c Dispatching-window race shapes) returns false so the caller takes its
    /// unchanged terminal-fail path. Never throws: a failed deque push is counted in
    /// claim_drain_failures_ and the claim stays a Queued head that
    /// adopt_undriven_arm_head_locked() re-parks on the next redrive pass.
    [[nodiscard]] bool park_congested_arm_locked(const std::shared_ptr<KeyClaim>& claim) noexcept;
    /// #5168, registry_mu_ held. A waiter-deque entry is valid iff its claim is alive,
    /// arm_parked, Queued, has no outcome/commit exception, is neither withdrawn nor
    /// abandoned, and is still the front of its key's fifo.
    [[nodiscard]] bool parked_arm_entry_valid_locked(const std::shared_ptr<KeyClaim>& c) const noexcept;
    /// #5168, registry_mu_ held. If `entry`'s front is a clean Queued Arm claim that is
    /// not parked, park it: such a head has no dispatcher (heads are flipped to
    /// Dispatching under the lock that queues them), so it is a follower left behind
    /// by an erased parked head, a failed deque push, or a redrive that threw. #5322:
    /// sweeps terminal Queued heads first (sweep_terminal_queued_locked), so a released
    /// tombstone exposes its follower to this call; an entry the sweep empties is left
    /// in place, never erased (callers range-for claims_).
    void adopt_undriven_arm_head_locked(KeyClaimQueue& entry) noexcept;
    /// #5168, registry_mu_ held. Pop the oldest still-valid parked arm of class `c`
    /// IF the reservation pool would still have a free permit after `reserved_extra`
    /// more permits are taken (a same-key refill about to dispatch reserves one).
    /// Stale entries at the front are dropped BEFORE the capacity check, so a full pool
    /// cannot pin dead entries. The returned claim is already flipped to Dispatching
    /// for the caller to dispatch off-lock. Never throws.
    [[nodiscard]] std::shared_ptr<KeyClaim> take_parked_arm_locked(IoClass c,
                                                                   int reserved_extra) noexcept;
    /// #5168, registry_mu_ held. take_parked_arm_locked for the class whose permit or
    /// quota just freed, then for the other classes (a CeilingExhausted refusal is
    /// global, so a worker finishing MAY admit a parked arm of another class; the
    /// executor frees its physical alive count only after on_complete returns, so a
    /// hook running inside on_complete can still see the ceiling bound, and the
    /// redrive_parked_arms() pass is what rescues that case).
    [[nodiscard]] std::shared_ptr<KeyClaim>
    take_parked_arm_after_release_locked(IoClass freed, int reserved_extra) noexcept;
    /// #5168: dispatch an arm that take_parked_arm_locked() flipped to Dispatching, off
    /// both locks. A throw between the take and the dispatch hands the claim back as an
    /// un-parked Queued head (the next redrive pass adopts it), so a taken claim is never
    /// left Dispatching with nothing to complete it. Counts arm_redrives_. Never throws.
    void dispatch_parked_arm_guarded(const std::shared_ptr<KeyClaim>& c) noexcept;
    /// #10874, registry_mu_ held: call just before abandoning an Arm claim on its deadline.
    void count_expiry_behind_retained_disarm_locked(const std::string& key,
                                                    const KeyClaim& claim) noexcept;
    /// #10874, registry_mu_ held. Settle a refused Disarm head: count and retain it, and
    /// queue it for redrive if the refusal is redrivable. Returns true when a slot of its
    /// class freed since the claim was set Dispatching and `may_recheck`: the claim is
    /// then Dispatching again and the caller must submit it once more. While stopping_,
    /// a redrivable refusal drops the key's claims with a count.
    [[nodiscard]] bool retain_disarm_locked(const std::shared_ptr<KeyClaim>& claim, IoFailure why,
                                            bool may_recheck) noexcept;
    void enqueue_retained_disarm_locked(const std::shared_ptr<KeyClaim>& claim) noexcept;
    [[nodiscard]] bool
    retained_disarm_entry_valid_locked(const std::shared_ptr<KeyClaim>& c) const noexcept;
    /// #10874, registry_mu_ held. At most one claim to dispatch after a release, already
    /// flipped to Dispatching. `slot_freed` false means only a compensation permit was
    /// released, so only a parked arm can be taken. `refill_takes_slot`: a same-class
    /// refill arm will use the freed slot. `skip` is never taken.
    [[nodiscard]] std::shared_ptr<KeyClaim>
    take_after_release_locked(IoClass freed, bool slot_freed, bool refill_takes_slot,
                              const KeyClaim* skip) noexcept;
    [[nodiscard]] static std::array<std::uint64_t, kIoClassCount>
    load_counts(const std::array<std::atomic<std::uint64_t>, kIoClassCount>& a) noexcept {
        std::array<std::uint64_t, kIoClassCount> out{};
        for (std::size_t i = 0; i < kIoClassCount; ++i)
            out[i] = a[i].load(std::memory_order_relaxed);
        return out;
    }
    static void count_capacity_refusal(
        std::array<std::atomic<std::uint64_t>, kIoClassCount>& a, IoClass c,
        const IoResult<void>& adm) noexcept {
        if (!adm && adm.error() == IoFailure::CapacityExhausted)
            a[io_class_index(c)].fetch_add(1, std::memory_order_relaxed);
    }
    /// #10874: dispatch what take_after_release_locked() returned, off-lock. Never throws.
    void dispatch_taken_guarded(const std::shared_ptr<KeyClaim>& c) noexcept;
    /// #10874: the Disarm half; a throw hands the claim back to its deque. Never throws.
    void dispatch_retained_disarm_guarded(const std::shared_ptr<KeyClaim>& c) noexcept;
    /// #5168, registry_mu_ held: release `claim`'s compensation permit and, since a
    /// permit just freed, pick a parked arm to dispatch off-lock into `class_refill`
    /// (left untouched if already set). `refill` is the same-key refill the caller is
    /// about to dispatch, if any.
    void release_compensation_and_drain_locked(KeyClaim& claim,
                                               const std::shared_ptr<KeyClaim>& refill,
                                               std::shared_ptr<KeyClaim>& class_refill,
                                               bool slot_freed) noexcept;
    /// Pop every TERMINAL, never-dispatched claim at the front of `entry` (a Queued
    /// claim that already carries an outcome or a commit exception: a withdrawn or
    /// release-failed tombstone), retrying its index release. Governance pass-3
    /// sg-3/ar-4/cs-5: such a tombstone must not be re-dispatched as an arm,
    /// re-committed by the live sweep, or sit ahead of a Disarm claim. A tombstone whose
    /// index release fails again AT this sweep is not popped - the sweep stops at it
    /// (unreachable in production, erase_rule being noexcept; constructible only through
    /// the index-remove test seam). It is NOT then dispatched: try_dispatch_head_locked
    /// returns nullptr for a dead head (INV-1, #5322), so it stays Queued, blocking its
    /// key, until a later sweep or reap_stranded_claims_locked() releases it. Called by
    /// try_dispatch_head_locked (refill), adopt_undriven_arm_head_locked
    /// (sweep-before-adopt) and detach_rule_locked (before it queues a Disarm). noexcept
    /// by construction (iterator erases + a noexcept release).
    void sweep_terminal_queued_locked(KeyClaimQueue& entry) noexcept;
    /// up-4 (#4221, rung 9c PR-5b): registry_mu_ held. Write a claim's fallback
    /// outcome exactly as publish_arm_verdicts_locked's own fill-in loop would have,
    /// had a double-fault not interrupted it before reaching this claim: an already-
    /// committed rule (rules_ carries its generation) is honestly reported Armed;
    /// anything else fails plainly ("arm drain failed"). A no-op if `c` already
    /// carries an outcome or commit_exception. Shared by that fill-in loop's own
    /// call sites are NOT yet routed through this (kept separate deliberately, to
    /// avoid touching that already-hardened, already-tested code this late) - this
    /// exists for reap_stranded_claims_locked() below, which needs the identical
    /// synthesis for a claim publish_arm_verdicts_locked never got the chance to
    /// finish deciding.
    /// NOT noexcept (fixed, this governance run - Gate 2/3 cpp-expert/cpp-safety/
    /// security-guardian independently found the same defect: this body's
    /// allocating `std::unexpected(std::string{...})` line CAN throw, and a throw
    /// escaping a noexcept function calls std::terminate() at the boundary itself,
    /// never reaching a caller's catch - the previous `noexcept` plus this
    /// function's own comment claiming the caller's try/catch "contains" it were
    /// both wrong; reap_stranded_claims_locked()'s existing try/catch around its
    /// call to this now genuinely does what it always claimed to, matching the
    /// non-noexcept sibling line in publish_arm_verdicts_locked's own fill-in loop
    /// this function mirrors).
    void synthesize_fallback_outcome_locked(KeyClaim& c);
    /// One key whose pending Disarm (or outstanding compensating teardown) this pass
    /// observed, copied under registry_mu_ so the warn can be emitted after it releases.
    struct DisarmObservation {
        std::string key;
        std::chrono::steady_clock::duration age{};
    };
    /// Per-pass cap on each kind of warn; claims past it are still latched and counted,
    /// never warned individually (the pass emits one summary line with the remainder).
    static constexpr std::size_t kDisarmPendingWarnsPerPass = 4;
    /// What one expire_overdue_claims pass collected under registry_mu_ for its off-lock warn
    /// phase. `*_more` counts claims latched and counted this pass whose own warn was NOT
    /// recorded (past the per-pass cap, or a failed copy), so the summary line is truthful.
    struct ExpireWarns {
        std::vector<DisarmObservation> disarms;       ///< pending-Disarm observations (#5403)
        std::size_t disarms_more{0};
        std::vector<DisarmObservation> compensations; ///< compensation deadline observations (#4472)
        std::size_t compensations_more{0};
    };
    /// Not a clock-guarded retention pass: it uses a monotonic in-memory claim lifecycle
    /// with no wall clock, no persisted anchor and no age-based delete, so parts 1-4, 6 and
    /// 7 of the clock-guarded-retention rule and its SINGLE-WRITER note do not apply; part 5
    /// (an unconditional per-pass cap) is declined: the work is bounded by |claims_| /
    /// |keys_| under registry_mu_, and a partial pass would only lengthen recovery.
    /// up-4 (#4221) + #5322: registry_mu_ held. The heartbeat's ONE sweep of claims_
    /// (expire_overdue_claims calls it after its overdue pass). Per key it pops from
    /// the front of the fifo every Queued Arm claim that is terminal - one carrying an
    /// outcome or a commit exception: a retained tombstone, a non-owner claim (its
    /// release is a no-op), a committed Queued suffix, a terminal hand-back - plus a
    /// Queued, withdrawn-or-waiter_abandoned head with NO outcome yet, whose fallback
    /// outcome is written first (synthesize_fallback_outcome_locked). Which
    /// classification the withdrawn variant of that shape gets depends on which pass
    /// reaches it first: expire_overdue_claims' overdue scan skips an outcome,
    /// commit_exception or waiter_abandoned claim but NOT a withdrawn one, so if the scan
    /// runs first it abandons the claim (WaiterTimedOutQueued, receipt CongestionExpired);
    /// if this pass's synthesis runs first it ends CommitThrew (receipt Failed). That
    /// shape is up-4's
    /// CONFIRMED real defect (Fable review): on_arm_complete's and
    /// finalize_arm_compensation's deep-catch recovery hands a claim back to Queued,
    /// forever, when a double-fault interrupts its own fill-in verdict; reachable via
    /// a genuine std::bad_alloc, not a test-only seam. The walk stops at a Disarm head
    /// (redrive_retained_disarms' job), a non-Queued head (a drain owns it), a clean
    /// head (awaiting its turn) and a head whose index release fails again.
    ///
    /// Retry bound: one erase_rule attempt per terminal tombstone per pass; the pass that
    /// SYNTHESIZES the outcome makes at most two (synthesize_fallback_outcome_locked
    /// attempts a release only on its not-committed branch, then the loop releases again). A stuck OWNER tombstone
    /// blocks its key (its clean followers wait for the heartbeat and, if the release never
    /// succeeds, expire CongestionExpired). Other same-key events each add their own
    /// attempt: an attach's sweep (try_dispatch_head_locked), sweep-before-adopt, a
    /// follower's own abandonment, a publish pop and a detach's sweep. A release that
    /// keeps failing logs a rate-limited warning naming the first affected key (every
    /// 64th consecutive pass). A successful synthesis wakes blocking waiters at once
    /// (claim_cv_), even if the release then fails and nothing is reaped.
    ///
    /// After a key's pops the exposed head, if a clean Queued Arm, is pushed to
    /// `refills` BEFORE it is flipped to Dispatching. If that push throws it stays a
    /// clean Queued head and is parked (adopt_undriven_arm_head_locked), so the
    /// permit-release hooks, redrive_parked_arms() and a same-key attach's head drive
    /// reach it; this pass never re-selects a clean head. try_dispatch_head_locked is
    /// never called inside the claims_ iteration, and the ONLY erase of a claims_ entry
    /// here is the loop's own erase of an empty fifo (which also removes an empty entry
    /// sweep-before-adopt left behind).
    ///
    /// Deliberately does NOT also reap a Dispatched, terminal (outcome/
    /// commit_exception already written) head - the kickoff's own literal ask, kept
    /// out after this PR's own implementation measured it as UNSAFE: a Dispatched
    /// head's outcome can be written EARLY by abandon_claim_locked (a caller-
    /// deadline timeout) while the underlying async arm() call is still genuinely
    /// running - compensation_finished defaults true and does not distinguish that
    /// case from a genuinely stuck Dispatched head, and reaping it there ripped a
    /// still-pending claim out from under its own not-yet-run completion callback
    /// (regression measured directly against "expire_overdue_claims(): abandons a
    /// non-waiting claim's own overdue arm ... the compensating disarm still runs
    /// once the late success arrives"). Neither Astra's nor Fable's review could
    /// construct a real reproduction of the Dispatched case either - see the PLAN
    /// doc's own note on this; a future PR should only add it back with a genuinely
    /// safe "the completion callback has actually run" signal, not outcome-
    /// presence alone.
    /// Never touches a head whose compensation_finished is still false (its own
    /// compensating disarm is genuinely still outstanding). Also, as its own
    /// maintenance pass, observes (once, via compensation_deadline_observed) any
    /// STILL-outstanding compensation whose compensation_deadline has elapsed,
    /// counting it (compensation_deadline_elapsed_) without touching anything else
    /// about that claim - up-3's own deadline-semantics contract. Returns the number
    /// of claims actually reaped. `refills` collects any newly-dispatchable head
    /// (an arm queued behind a reaped entry) for the caller to dispatch off-lock.
    /// #4472: `now` is the pass's own reading (expire_overdue_claims' parameter, the real
    /// steady clock in production), so the compensation-deadline observation above is judged
    /// against the same instant a test passes to oldest_outstanding_compensation_age().
    /// `warns.compensations` receives (up to the per-pass cap) the claims whose compensation
    /// deadline this pass latched (#4472: one warn per claim, key via log_key_token only).
    std::size_t reap_stranded_claims_locked(std::chrono::steady_clock::time_point now,
                                            std::vector<std::pair<std::string, std::shared_ptr<KeyClaim>>>& refills,
                                            ExpireWarns& warns);
    /// Not a clock-guarded retention pass: it uses a monotonic in-memory claim lifecycle
    /// with no wall clock, no persisted anchor and no age-based delete, so parts 1-4, 6 and
    /// 7 of the clock-guarded-retention rule and its SINGLE-WRITER note do not apply; part 5
    /// (an unconditional per-pass cap) is declined: the work is bounded by |claims_| /
    /// |keys_| under registry_mu_, and a partial pass would only lengthen recovery.
    /// registry_mu_ held. #5322: the owner of the index's ->0 edge when a release (the
    /// reaper, a sweep, a publish pop, an abandonment) dropped it without a caller to act
    /// on it. An ORPHAN is a keys_ entry whose index refcount is 0 and whose claims_
    /// entry is absent or empty. An io-class orphan gets a durable Disarm claim pushed
    /// (queued in the SAME critical section that erases keys_[key], the shape of
    /// detach_rule_locked) and appended to `disarms` for the caller to submit off-lock,
    /// with one warn line per orphan naming the key. An inline-type key (no io class) is
    /// left alone: it never carries claims or ghost mappings and its refcount reaches 0
    /// only inside detach_rule_locked, which tears it down synchronously (a throw from the
    /// backend disarm is swallowed and counted, and keys_ is still erased), so none is
    /// expected here. Does nothing once stopping_ is set. Invariant: after the pass either
    /// keys_ still owns the watcher (a failed build or push is counted and retried next
    /// pass) or a durable Disarm claim owns its teardown; and no refill selected by
    /// reap_stranded_claims_locked is left Dispatching without a worker, because the
    /// caller contains any throw from here. Complexity: O(|keys_|) hash lookups plus one
    /// O(log |by_key_|) refcount query each; no allocation when there is no orphan.
    void disarm_orphan_keys_locked(std::vector<std::shared_ptr<KeyClaim>>& disarms);
    /// registry_mu_ held. #5403: the scan behind oldest_pending_disarm_age(); that accessor
    /// locks and calls this, so nothing ever calls the locking accessor under registry_mu_.
    /// Only a key's fifo HEAD is considered: a Disarm claim is only ever pushed onto an empty
    /// fifo (disarm_orphan_keys_locked, detach_rule_locked), anything later queues behind it,
    /// and a Disarm that is not the head cannot dispatch. A head with an outcome is already
    /// terminal (DisarmDone, Stopped, DeadSubscription) and is not pending.
    [[nodiscard]] std::optional<std::chrono::steady_clock::duration>
    oldest_pending_disarm_age_locked(std::chrono::steady_clock::time_point now) const;
    /// registry_mu_ held. #4472: the scan behind oldest_outstanding_compensation_age(); that
    /// accessor locks and calls this. Every claim in every fifo is considered (a compensating
    /// claim is its key's head by construction, but nothing here depends on it): one with
    /// compensation_finished false and a compensation_deadline set. The instant compensation
    /// became owed is compensation_deadline - cfg_.backend_op_deadline (the deadline is set
    /// once, from that same reading plus that same constant), so no second timestamp is kept.
    [[nodiscard]] std::optional<std::chrono::steady_clock::duration>
    oldest_outstanding_compensation_age_locked(std::chrono::steady_clock::time_point now) const;
    /// Impl of expire_overdue_claims() / expire_overdue_claims_at_for_test().
    std::size_t expire_overdue_claims_impl(std::chrono::steady_clock::time_point now);
    /// registry_mu_ held. #5403: latch (KeyClaim::disarm_deadline_observed) and count
    /// (disarm_deadline_elapsed_) every pending Disarm head older than
    /// kDisarmPendingObserveThreshold at `now`, once per claim, and copy up to
    /// kDisarmPendingWarnsPerPass of them into `warns.disarms` (a copy that throws only drops
    /// that warn; every claim the cap or a failed copy leaves unrecorded is counted in
    /// `warns.disarms_more`). Observation only: nothing is released, popped or cancelled.
    /// Returns nothing; the latch and the counter are the record. O(|claims_|).
    void observe_pending_disarms_locked(std::chrono::steady_clock::time_point now,
                                        ExpireWarns& warns);
    /// Off-lock. Dispatch an ARM claim (already the Dispatching head) through
    /// io_executor_.submit(); on a synchronous admission refusal (or a throw building
    /// the call) fail the head and every arm queued behind it with today's strings.
    void dispatch_arm_off_lock(const std::string& key, const std::shared_ptr<KeyClaim>& claim);
    /// A staged, not-yet-published outcome for one claim - what on_arm_complete's own
    /// staging decides, before publish_arm_verdicts_locked() writes it into the claim.
    /// (Named ArmVerdict, not Verdict: was a local struct inside on_arm_complete's
    /// body; rung 9c PR-2 Unit 4 promotes it to a member type so ArmCompensation
    /// below can carry a batch of them across the async compensating-disarm gap.)
    struct ArmVerdict {
        std::optional<std::expected<std::uint64_t, std::string>> outcome;
        std::exception_ptr ex;
        ClaimEnd end{ClaimEnd::None};
    };
    /// rung 9c PR-2 Unit 4 (Astra opine review, "Compensating disarm is a separate,
    /// harder case"): everything on_arm_complete's deferred (compensation-owed) path
    /// needs to finish the job once the compensating disarm - now genuinely async
    /// (submit(), not a bounded run()) - actually completes. Built BEFORE
    /// `compensating` is relinquished ("Prepare continuation storage before
    /// relinquishing existing subscription ownership"), so the only fallible step
    /// between owning the live subscription and handing off responsibility for it is
    /// the submit() call itself - the exact same shape dispatch_arm_off_lock's own
    /// submit() call already tolerates.
    struct ArmCompensation {
        std::string key;
        std::shared_ptr<KeyClaim> claim; ///< the head; identity-checked like everywhere else
        std::uint64_t sub{0};            ///< the unadopted subscription owed a disarm
        std::vector<std::shared_ptr<KeyClaim>> finished;
        std::vector<std::pair<std::shared_ptr<KeyClaim>, ArmVerdict>> verdicts;
        std::function<void()> waker;
        std::function<void()> outbox_waker;
        bool firewalled{false};
    };
    /// registry_mu_ held. Shared publish body for on_arm_complete's own immediate
    /// path (nothing to disarm) and finalize_arm_compensation()'s deferred path
    /// (rung 9c PR-2 Unit 4 - previously a local lambda inside on_arm_complete,
    /// extracted so both paths run the identical logic instead of duplicating it).
    /// PUBLISH `verdicts` onto the matching claims in `finished`, then pop `finished`
    /// from the front of `key`'s fifo, stopping at the first claim whose index release
    /// fails (#4354): that claim stays as a retained tombstone, with everything behind
    /// it, for the same-call sweep in try_dispatch_head_locked. On `firewall` with an
    /// empty `finished` (the drain threw before its fifo snapshot) every claim in the
    /// fifo is failed instead, a never-finished head included.
    /// `refill` is an OUT param: an arm queued behind the finished prefix, for the
    /// caller to dispatch off-lock once unlocked. Returns true once this call has
    /// done everything it is going to do (including the "entry already vanished"
    /// no-op case, mirroring a lambda's own captured "published" bool) - false ONLY
    /// if this function itself throws before reaching either return.
    bool publish_arm_verdicts_locked(const std::string& key, const std::shared_ptr<KeyClaim>& claim,
                                     const std::vector<std::shared_ptr<KeyClaim>>& finished,
                                     std::vector<std::pair<std::shared_ptr<KeyClaim>, ArmVerdict>>& verdicts,
                                     bool firewall, std::shared_ptr<KeyClaim>& refill);
    /// Best-effort direct disarm call, off-lock, on whichever (already detached)
    /// worker calls it - the shared fallback for a compensating disarm that either
    /// could not be admitted via submit() (Stopped included - Astra opine review:
    /// "Stopped cannot silently discard a subscription that the late arm just
    /// produced") or whose admitted attempt itself threw on the worker. A disarm
    /// exception here is best-effort teardown failure only, not proof an OS
    /// resource is still live - contained and logged, never retried again beyond
    /// this one attempt (mirrors the pre-Unit-4 run_compensating_disarm's own single
    /// direct-fallback attempt).
    void direct_disarm_fallback(const std::string& key, std::uint64_t sub) noexcept;
    /// The submit() completion callback for an arm's compensating disarm (rung 9c
    /// PR-2 Unit 4), OR called directly and synchronously, off-lock, by
    /// on_arm_complete itself when submit() refuses admission for it (there is no
    /// worker to call back in that case, so the caller finishes the job itself,
    /// here, right away - no async gap). Finishes what on_arm_complete's own
    /// deferred path could not: publish (via publish_arm_verdicts_locked), pop,
    /// notify, fire wakers, dispatch a refill. Carries the SAME double-fault
    /// recovery on_arm_complete's own fallback path always has (a throw publishing
    /// hands the head back to Queued so the next same-key event re-drives it,
    /// rather than wedging the key until restart).
    void finalize_arm_compensation(std::shared_ptr<ArmCompensation> cont, bool slot_freed) noexcept;
    /// The submit() completion callback for an ARM claim, on the detached worker:
    /// the moved post-wait commit (rung 9c R5.2, commit-in-callback). Commits the
    /// head and every live sibling against the one subscription, or fails them all;
    /// if a compensating disarm is owed, ownership of finishing the job (publish,
    /// pop, notify, wake, refill) transfers to finalize_arm_compensation() (rung 9c
    /// PR-2 Unit 4) - genuinely async now (submit(), not a bounded run()), so this
    /// function returns as soon as that hand-off is made, rather than waiting for
    /// the compensating disarm itself. When nothing is owed a disarm, this function
    /// finishes the job itself, immediately, exactly as before. Firewalled: an
    /// exception in its own staging still eventually publishes a terminal outcome on
    /// every claim it snapshotted (claim_drain_failures_), whichever path reaches that
    /// publish; when the exception came before the snapshot, nothing was snapshotted,
    /// so the publish fails every claim in the fifo and drops the entry. A claim whose
    /// index release fails is retained as a tombstone rather than dropped, on both
    /// paths (the snapshotted head in the ordinary pop, and any fifo claim in the
    /// before-snapshot branch).
    void on_arm_complete(const std::string& key, const std::shared_ptr<KeyClaim>& claim,
                         IoResult<std::expected<std::uint64_t, std::string>>&& r) noexcept;
    /// The drain_fault_point_for_test_ seam on_arm_complete's own staging (and, since
    /// rung 9c PR-2 Unit 4, publish_arm_verdicts_locked() when reached from
    /// finalize_arm_compensation()) consult: 1 = bad_alloc before the fifo snapshot
    /// (the window C2 found), 2 = a throw right after the first commit adopted the
    /// subscription, 3 = a throw after the verdicts are staged and before the pop
    /// (governance pass-3 sg-3/ar-4/cs-5: the terminal-tombstone sweep), 4/5 = a throw
    /// while building the ArmCompensation continuation itself - 4 before the
    /// allocation, 5 after it but before the `key` copy completes (adversarial review
    /// C1, PR #4318 fjarvis: the unguarded-allocation window under a live, un-disarmed
    /// subscription; Gate 8 re-review, cpp-safety + security-guardian: split into two
    /// points because the fix must leave `cont` null on EITHER fallible step, not just
    /// the first one - see `on_arm_complete`'s own comment at the try). Consumed once
    /// (compare_exchange against 0); a no-op if `point` is not currently armed.
    void fault_here_for_test(int point);
    /// registry_mu_ held. Publish `reason` on every claim in `key`'s fifo, release their
    /// index entries, and erase the entry. Reached from on_arm_complete() (noexcept):
    /// every allocating step is contained per claim (r3 C2).
    void fail_all_claims_locked(const std::string& key, const std::string& reason, ClaimEnd end);
    /// registry_mu_ held. Release the claim's index_ mapping iff it still owns one.
    /// Never throws (r3 C2/C3): a throw inside index_->remove_rule is counted
    /// (claim_index_release_failures_) and reported as false, with index_held left
    /// true so the next release retries.
    /// The result MUST be consulted before a claim is popped or erased: retry is
    /// implicit only while the claim stays in its fifo, so a caller that pops/erases
    /// on `false` leaks the mapping (a ghost (key, rule) entry; #4354). Use
    /// release_or_retain_tombstone_locked where the claim is popped. The remaining
    /// callers that ignore the result fall into two groups. (1) They leave the claim in
    /// place, so a later release or sweep retries it: on_arm_complete's staging
    /// releases (they run before publish_arm_verdicts_locked); publish_arm_verdicts_
    /// locked's own fill-in; synthesize_fallback_outcome_locked; the dispatched branch
    /// of abandon_claim_locked. (2) They run at sticky-stop time, where the leak is
    /// moot: begin_stop; dispatch_parked_arm_guarded's stop path; dispatch_arm_off_lock's
    /// stopping entry-guard path (#5322). abandon_claim_locked's Queued branch (#5323)
    /// consults it through release_or_retain_tombstone_locked: a failed release keeps the
    /// abandoned claim in its fifo as a withdrawn tombstone.
    /// Accounting: backend_op_timeouts_ is incremented once, at the abandonment itself;
    /// the retries that later pop the tombstone are counted in
    /// claim_index_release_failures_, never in backend_op_timeouts_.
    bool release_claim_index_locked(KeyClaim& claim) noexcept;
    /// registry_mu_ held (#4354). Retry c's index release; on failure keep c as a
    /// retained tombstone. The same-call sweep (try_dispatch_head_locked ->
    /// sweep_terminal_queued_locked, which every caller reaches next) retries the
    /// release immediately; if that retry also fails the tombstone stays retained and
    /// is never dispatched (INV-1) until a later sweep or the heartbeat's
    /// reap_stranded_claims_locked() releases it. "withdrawn" here means "never
    /// re-commit" (the convention of fail_all_claims_locked's tombstones; the `live`
    /// filter in on_arm_complete excludes withdrawn claims). It is set even on a claim
    /// nobody withdrew (e.g. a non-adopted wedge). The helper also writes
    /// dispatch = Queued (the sweep requires it), and is_retained_wedge reads
    /// dispatch, so for a retained wedge head that predicate's answer changes; this is
    /// intended and harmless because the claim is terminal at every call site except
    /// one transient window: the firewall loop in publish_arm_verdicts_locked calls
    /// the helper before it fills a missing outcome, so a throw in that gap
    /// (fault_here_for_test(7) or an allocation failure) leaves a withdrawn claim with
    /// no outcome. `withdrawn` is what keeps a retained claim from being re-committed
    /// or re-selected: most readers also test the outcome, but not all of them test
    /// commit_exception (the claimed-rules list in detach_all and the Case-0 search in
    /// withdraw_rule_after_wedge_sweep_locked check outcome only), so for a claim that
    /// carries only a commit_exception, and in the firewall-loop gap, `withdrawn` is
    /// the only guard. It also matches fail_all_claims_locked's convention. Returns
    /// true iff c no longer owns a mapping and may be popped/erased.
    [[nodiscard]] bool release_or_retain_tombstone_locked(KeyClaim& c) noexcept;
    /// registry_mu_ held. The waiter gave up on `claim` (deadline or stop): a Queued
    /// claim is erased outright, a dispatched one is marked waiter_abandoned for its
    /// completion to finish. Returns the string outcome for the caller.
    std::string abandon_claim_locked(const std::string& key, const std::shared_ptr<KeyClaim>& claim,
                                     bool stopping);
    /// Block (registry_mu_ taken inside) until `claim` has an outcome, a commit
    /// exception (rethrown here), or `deadline` / stop; on the latter two the claim is
    /// abandoned per abandon_claim_locked. The PR-1 synchronous contract only.
    std::expected<std::uint64_t, std::string>
    wait_for_claim(const std::string& key, const std::shared_ptr<KeyClaim>& claim,
                   std::chrono::steady_clock::time_point deadline);
    /// registry_mu_ held. The commit body shared by all three of attach_rule's
    /// success branches (inline-type, existing-shared-watcher, bounded-arm
    /// post-wait) - installs the new generation, marks it pending-initial, copies
    /// the wakers, and enqueues the "armed" audit entry, in that order (the waker
    /// copies precede the audit enqueue so a throwing copy rolls back with no
    /// phantom "armed" entry - see attach_rule's own doc). `pk` must already be the
    /// key's live PerKey (freshly created or the existing shared one); `rg` is
    /// consumed. `waker`/`outbox_waker` are OUT params the caller fires after
    /// unlocking.
    void commit_new_generation_locked(const std::string& rule_id, std::uint64_t gen,
                                      const char* guard_type, const std::string& rule_name,
                                      const std::shared_ptr<PerKey>& pk,
                                      std::shared_ptr<RuleGeneration> rg,
                                      std::chrono::steady_clock::time_point attach_now,
                                      std::function<void()>& waker,
                                      std::function<void()>& outbox_waker,
                                      CommitPath via);
    EvalOutcome eval_rule(const SparkSpec& spec, const RuleAssertion& a, RuleEvalState& state,
                          std::chrono::steady_clock::time_point now, bool edge,
                          const ReadResult<FileSnapshot>* file,
                          const RegistryRead* reg,
                          const ReadResult<ServiceRunState>* svc);
    /// The outbox entries an outcome requires (0, 1, or 2): a recovery emits
    /// guard.healthy AND the verdict, which enqueue_all lands atomically. `refresh`
    /// (M1 item (a)) mints a health(false) for a NON-edge Unhealthy outcome - the
    /// caller has already decided errored_refresh_ms elapsed; build_entries does not
    /// re-check the clock. Mutually exclusive with out.unhealthy_edge in practice (the
    /// caller only sets refresh when the edge did not already cover this tick), but
    /// both are read independently so a future caller mistake fails loudly rather than
    /// silently double-emitting. Called under registry_mu_ (make_event_id needs it).
    std::vector<OutboxEntry> build_entries(const RuleGeneration& gen, const EvalOutcome& out,
                                           const std::string& agent_id, bool refresh);
    /// Mint a wire event_id: `<agent_id>-<nonce>-<rule_id>-<wall_ms>-<seq>`
    /// (registry_mu_ held). agent_id (snapshotted at pass start) distinguishes
    /// agents, the boot nonce distinguishes restarts, wall_ms + seq distinguish
    /// observations - closing the collision the server's event_id PK would drop on.
    std::string make_event_id(const std::string& rule_id, std::int64_t wall_ms,
                              const std::string& agent_id);
    /// Build + buffer a Lifecycle("armed"|"disarmed") entry for `rule_id` into
    /// lifecycle_log_ (registry_mu_ held - make_event_id needs it) and return
    /// whether it was accepted (false => capacity; caller counts/logs, never
    /// rolls back the arm/disarm itself). Calls agent_id_fn_ directly under the lock
    /// (no separate pass-in): its callers are attach_rule's inline paths,
    /// detach_rule_locked, and - since rung 9c R5.2 - on_arm_complete on a detached
    /// executor worker, which is why set_agent_id_provider requires a provider that
    /// is callable from any thread and never takes GuardianEngine::mtx_. None of the
    /// call sites is a blocking-I/O site.
    bool enqueue_lifecycle_locked(const std::string& rule_id, std::uint64_t generation,
                                  const std::string& kind, const std::string& guard_type,
                                  const std::string& rule_name);
    /// Build + validate a durable JournalRecord (may throw bad_alloc on the string
    /// copies - the caller decides whether that propagates). Returns nullptr if the
    /// record is not journalable, counting the reason (field vs clock rejection).
    std::shared_ptr<JournalRecord> build_journal_record(
        const std::string& rule_id, std::uint64_t generation, const std::string& event_id,
        std::int64_t enqueued_ns, const std::string& kind, const std::string& guard_type,
        const std::string& rule_name);
    /// Append a record to the bounded pending_journal_ reserve (outbox_mu_ held).
    /// NOEXCEPT: the reserve is fixed at construction so push_back never reallocates;
    /// overflow drops the oldest and counts journal_stage_dropped. A null record is a
    /// no-op (it was rejected at build).
    void stage_pending_locked(std::shared_ptr<JournalRecord> record) noexcept;

    std::shared_ptr<IStateReader> reader_;   ///< OWNED: outlives any detached handler
    std::shared_ptr<ISparkBackend> backend_; ///< OWNED
    RuntimeClock clock_;
    /// Immutable post-construction (set once in the ctor init list, never reassigned):
    /// read from evaluate_key's registry_mu_-held commit section without a separate
    /// lock. Only errored_refresh_ms / pending_demote_sweeps / pending_demote_ms are
    /// consulted post-construction; outbox_capacity was already consumed to size
    /// outbox_/lifecycle_log_ and is kept here only so the whole Config need not be
    /// re-threaded piecemeal.
    const Config cfg_;
    std::uint64_t gen_counter_{0};   ///< registry_mu_-guarded monotonic generation source
    /// registry_mu_-guarded; +1 as the FIRST statement of detach_all()'s locked
    /// block, which detach_rules_except() shares (#4415: bumped on every full_sync, even
    /// when every rule is kept) (R5.7 fence, docs/spark-stage2-guardian-consumer-design.md). Names
    /// which full_sync APPLICATION a commit belongs to - the #3990 diagnostic's
    /// T2 measurement rejects any commit whose logged epoch doesn't match the
    /// application currently being measured, closing a real gap an Astra
    /// adversarial review found in an earlier timestamp-only design (a prior
    /// application's ordinary in-flight callback could otherwise land between
    /// the new full_sync's own teardown-start and detach_all() and be
    /// miscounted as belonging to the new one).
    std::uint64_t detach_epoch_{0};
    std::uint64_t event_seq_{0};     ///< registry_mu_-guarded event_id source
    std::string boot_nonce_;         ///< random, fixed at construction; disambiguates event_ids across
                                     ///< process restarts (wall_ms + seq alone are not restart-unique)

    mutable std::mutex registry_mu_;
    bool stopping_{false};
    std::function<void()> pending_initial_waker_; ///< registry_mu_-guarded; called outside the lock
    /// registry_mu_-guarded (same pattern as pending_initial_waker_ above, NOT
    /// outbox_mu_ - every call site that needs to copy+invoke it already holds
    /// registry_mu_: evaluate_key's commit section, attach_rule, detach_rule[_locked]).
    /// Called outside BOTH locks after any outbox_/lifecycle_log_ mutation.
    std::function<void()> outbox_enqueue_waker_;
    FixObserver fix_observer_; ///< registry_mu_-guarded, like the wakers above
    FixDispatch fix_dispatch_; ///< registry_mu_-guarded
    bool dispatch_event(const std::string& key, const std::optional<EvalTrigger>& trigger);
    std::atomic<bool> fail_next_fix_signal_for_test_{false};
    std::function<std::string()> agent_id_fn_;    ///< registry_mu_-guarded; wired by GuardianEngine::wire_spark_engine (#2237)
    /// #4045: baseline-on-arm captures awaiting the engine-owned persister, keyed by rule_id
    /// (registry_mu_-guarded). Bounded by the number of distinct rule_ids with a capture not
    /// yet durable (one entry per rule_id), NOT by a cap: a cap would have to DROP a capture,
    /// and a dropped capture is re-baselined from drifted content at the next re-arm. Staged by
    /// evaluate_key's commit section, COPIED by snapshot_staged_baselines(), erased only after
    /// its KV write by erase_staged_baselines_if_unchanged(), and READ (not drained) by
    /// attach_core under the same registry_mu_ hold as the prior generation's detach, to seed a
    /// replacement baseline-on-arm generation from a capture not yet durable. See
    /// stage_baseline_locked().
    std::map<std::string, CapturedBaseline> staged_baselines_;
    /// Allocation-failure and replaced-unpersisted-capture drops. A shared_ptr set at
    /// construction (never reseated) so GuardianBaselinePersister can read it without any lock.
    std::shared_ptr<std::atomic<std::uint64_t>> staged_baseline_drops_ =
        std::make_shared<std::atomic<std::uint64_t>>(0);
    /// #5605: mirror of staged_baselines_.size(). Written ONLY under registry_mu_, by
    /// store(staged_baselines_.size()) at the two sites that change the size (the emplace in
    /// stage_baseline_locked and the erase loop in erase_staged_baselines_if_unchanged), so it
    /// cannot drift if a future site is instrumented only once. If a future write site still
    /// forgets it, the two read sites that hold the lock (snapshot_staged_baselines and
    /// erase_staged_baselines_if_unchanged) repair the mismatch with store(size()) and count it
    /// in staged_baseline_mirror_resyncs_ (one log line, never an abort; the repair is the same
    /// in every build type). Read lock-free through staged_baseline_count_source() by
    /// GuardianBaselinePersister. Set once at construction, never reseated.
    std::shared_ptr<std::atomic<std::uint64_t>> staged_baseline_count_ =
        std::make_shared<std::atomic<std::uint64_t>>(0);
    /// #5605: repaired mirror/map mismatches (see staged_baseline_count_). Written under
    /// registry_mu_; a relaxed atomic so a test accessor can read it without the lock. The log
    /// line is emitted only on the 0 -> 1 transition.
    mutable std::atomic<std::uint64_t> staged_baseline_mirror_resyncs_{0};
    /// registry_mu_ held. If the mirror disagrees with staged_baselines_.size(), repair it
    /// (store(size())), count it and log once. Never throws, never aborts.
    void resync_staged_baseline_mirror_locked() const noexcept;
    std::atomic<int> fail_next_stage_baseline_{0}; ///< TEST-ONLY allocation-failure seam (count)
    mutable std::atomic<bool> fail_next_snapshot_{false}; ///< TEST-ONLY snapshot-throw seam
    std::atomic<bool> fail_next_unstaged_sweep_{false}; ///< TEST-ONLY sweep-throw seam
    std::atomic<bool> fail_next_sweep_snapshot_{false}; ///< TEST-ONLY, see fail_next_sweep_snapshot_for_test()
    std::atomic<bool> fail_next_inherit_copy_{false};     ///< TEST-ONLY attach_core copy seam
    /// TEST-ONLY: see unstaged_sweep_stopping_for_test().
    std::atomic<int> unstaged_sweep_stopping_for_test_{-1};
    /// registry_mu_ held. First capture wins on one path; a different path (a retarget)
    /// replaces the unpersisted capture and counts a drop. Never throws, so a throw cannot split
    /// evaluate_key's enqueue from its commit. Returns false iff the capture could NOT be staged
    /// (an allocation failure, counted as a drop). The caller must then NOT forget the capture
    /// and must not discard the baseline it established (that would let the next evaluation
    /// re-baseline drifted content): it sets RuleGeneration::baseline_unstaged so the staging is
    /// retried with the same, committed hash.
    [[nodiscard]] bool stage_baseline_locked(const std::string& rule_id, const std::string& path,
                                             const std::string& hash) noexcept;
    /// registry_mu_ held. A generation about to be dropped (withdrawn by detach_rule, or by
    /// detach_all / detach_rules_except as a full_sync does before it re-arms) whose capture is committed but unstaged
    /// (RuleGeneration::baseline_unstaged) stages its committed hash first, on the path of its
    /// key's spec, so the replacement generation's staged read still inherits it. Never throws;
    /// a second staging failure is counted by stage_baseline_locked, and the capture is then
    /// lost to the replacement unless a later retry (attach_core's own, or its read-back after
    /// the withdrawal) stages it.
    /// Returns true iff the hash is now staged.
    [[nodiscard]] bool salvage_unstaged_baseline_locked(
        const std::string& rule_id, const RuleGeneration& rg,
        const std::optional<std::string>& key) noexcept;
    std::unique_ptr<SparkKeyRuleIndex> index_;                          // key <-> rule fan-out + refcount
    std::unordered_map<std::string, std::shared_ptr<RuleGeneration>> rules_; // rule_id -> generation
    std::unordered_map<std::string, std::shared_ptr<PerKey>> keys_;          // spark_key -> per-key
    /// rung 9c R5.2: per-spark_key claim entries (registry_mu_-guarded, same as
    /// keys_/index_/rules_ above). See KeyClaim's doc; empty in steady state, an entry
    /// exists only while a key has an arm or disarm in flight, queued, or retained.
    /// #4508: claims_ is ALSO the sole source of pending wedge adoption candidacy:
    /// is_retained_wedge(c) && c.rg && c.rg->active && !generation_committed_locked(c).
    /// Receipt history (end / waiter_abandoned) is independent of candidacy.
    /// Commitment is identified by rules_' generation, not a second adopted bit;
    /// non-adopted completion ends candidacy when the claim leaves claims_.
    /// W0: candidacy writers never mutate a generation owned by rules_, including
    /// adoption's shared rg during the commit-to-publication exception window.
    /// W1: at most one candidate per rule_id, the last attached or re-observed.
    /// Three writer sites preserve these invariants under registry_mu_:
    /// - withdrawal sweeps all matching candidates before ordinary teardown;
    /// - re-observation sweeps other candidates before restoring its own desire;
    /// - abandonment yields to an existing candidate (the fresher desire).
    /// Each walk is allocation-free and noexcept, with no cached locator to drift.
    /// detach_rule_locked guards then sweeps before Case 0 can return or throw.
    /// detach_all guards and sweeps once globally, then uses the pre-swept helper
    /// for both withdrawal loops. Its debug postcondition runs on unwind too.
    /// A receipt can outlive its claim's FIFO membership, so test accessors must
    /// check that membership separately from the candidate predicate.
    std::unordered_map<std::string, KeyClaimQueue> claims_;

    /// ONE runtime-wide CV (paired with registry_mu_) for every claim waiter: per-key
    /// CVs have an entry-lifetime problem (erased while a waiter references them),
    /// and production has at most one waiter at a time (GuardianEngine's mtx_); the
    /// spurious-wakeup cost lands only on direct concurrent callers (tests). Waiters
    /// always use the predicate form and act on the claim's own outcome fields, never
    /// on the wait's timeout status.
    std::condition_variable claim_cv_;
    /// #2233 item 3: bounded off-lock executor for File/Registry/Service arm/disarm
    /// (Interval/Startup/Disk stay inline/synchronous under registry_mu_ - they are
    /// not backed by a blocking OS watch, matching GuardianIoExecutor's own
    /// kIoClassCount==3 scope). A DEDICATED instance, never shared with the state
    /// reader's own executor: a hung Registry arm and a hung Registry state read are
    /// independent failures and must not share a capacity budget or a single-flight
    /// key namespace with each other.
    GuardianIoExecutor io_executor_;

    // up-3 (#4221, rung 9c PR-5b): a runtime-side reservation pool for the
    // compensating-disarm fallback (direct_disarm_fallback()'s 3 entrances),
    // deliberately NOT routed through io_executor_'s own submit()/run() admission.
    // io_executor_ has no compensation-priority IoClass and rejects EVERY submission
    // unconditionally once Stopped (guardian_io_executor.hpp: admit_locked checks
    // state_->stopping first, no per-class exemption) - routing the fallback through
    // it would silently break R5.5's "Stopped cannot discard a subscription the late
    // arm just produced" requirement. This pool lives here instead, reserved per
    // claim BEFORE its arm is ever dispatched (dispatch_arm_off_lock, while no
    // subscription exists yet), so a claim that later needs compensation always has
    // its slot - including after begin_stop(), since this pool is independent of
    // io_executor_'s Stopped gate entirely.
    //
    // Sized 1:1 with io_executor_'s own per-class quota. io_executor_ is ALWAYS
    // default-constructed here (GuardianIoExecutor() -> GuardianIoExecutor(Config{}):
    // no constructor of this class threads a custom Config into it), so reading
    // GuardianIoExecutor::Config{}'s default member initializers directly is exact,
    // not an approximation - no accessor needed on GuardianIoExecutor, no risk of
    // drift from whatever it is actually configured with. Worst case, every class
    // simultaneously saturated: sum(reservations) + sum(quotas) ==
    // kMaxAliveIoWorkers exactly (10 + 10 == 20) - the compensation population can
    // never itself become the thing that drives alive-worker count past the existing
    // ceiling.
    // #5168: exhaustion of this pool PARKS a clean arm (Queued, arm_parked,
    // redriven when a permit frees) instead of failing it - the pool is exhausted
    // routinely at a boot/full_sync walk of more same-class rules than its capacity,
    // because a permit is released at publish, after the executor has already freed
    // the quota. The pool's size and the reserve-before-submit rule are unchanged.
    static constexpr int kFileCompensationReservation = GuardianIoExecutor::Config{}.file_quota;
    static constexpr int kRegistryCompensationReservation =
        GuardianIoExecutor::Config{}.registry_quota;
    static constexpr int kServiceCompensationReservation =
        GuardianIoExecutor::Config{}.service_quota;
    static_assert(kFileCompensationReservation + kRegistryCompensationReservation +
                      kServiceCompensationReservation + GuardianIoExecutor::kMaxProcessIoWorkers ==
                  GuardianIoExecutor::kMaxAliveIoWorkers,
                  "up-3's compensation reservation must sum 1:1 with io_executor_'s own "
                  "per-class quotas - see the comment above");
    [[nodiscard]] static constexpr int compensation_capacity_for(IoClass c) noexcept {
        switch (c) {
        case IoClass::File:     return kFileCompensationReservation;
        case IoClass::Registry: return kRegistryCompensationReservation;
        case IoClass::Service:  return kServiceCompensationReservation;
        }
        return 0;
    }
    /// registry_mu_ held (both to serialize the capacity check itself and to keep it
    /// atomic with the claim-identity recheck dispatch_arm_off_lock pairs it with).
    /// Returns an engaged CompensationPermit iff capacity was available;
    /// std::nullopt on refusal (nothing reserved, nothing to release). rung 9c
    /// PR-5b hardening (this governance run, cpp-safety RAII-floor adjudication):
    /// the returned permit's destructor/reset() is lock-independent-safe (see that
    /// class's own doc comment) - release it via KeyClaim::compensation_permit's
    /// own reset(), or release_compensation_locked() below, never by touching
    /// compensation_reserved_count_ directly.
    [[nodiscard]] std::optional<CompensationPermit> try_reserve_compensation_locked(IoClass c) noexcept {
        const auto idx = io_class_index(c);
        if (compensation_reserved_count_[idx].load(std::memory_order_relaxed) >= compensation_capacity_for(c))
            return std::nullopt;
        compensation_reserved_count_[idx].fetch_add(1, std::memory_order_relaxed);
        return CompensationPermit{&compensation_reserved_count_[idx]};
    }
    /// Gate 8 re-review (this governance run, unhappy-path UP-8): registry_mu_ IS
    /// required here, and the scope of the earlier "lock not required" claim was
    /// too broad - correct it precisely. What's actually lock-independent is ONLY
    /// the atomic decrement inside CompensationPermit::reset() (see that class's
    /// own doc comment). Accessing `claim.compensation_permit` itself - the
    /// std::optional wrapper on KeyClaim - has no synchronization of its own, so a
    /// caller reading/writing it concurrently with another registry_mu_-holding
    /// caller of the SAME claim is a data race regardless of the target atomic's
    /// own thread-safety. Every real call site already takes registry_mu_ for
    /// locality with the rest of this claim's bookkeeping - that requirement is
    /// not merely a style choice. Idempotent: a no-op if `claim` does not
    /// currently hold a reservation (already released, or never took one - a
    /// Disarm claim, or an Arm claim that never reached dispatch_arm_off_lock).
    /// Always call this (or KeyClaim::compensation_permit.reset() directly, still
    /// under registry_mu_) rather than touching compensation_reserved_count_
    /// directly, so double-release and leaks are both structurally impossible.
    void release_compensation_locked(KeyClaim& claim) noexcept {
        claim.compensation_permit.reset();
    }
    /// up-5 (#4221, rung 9c PR-5b): registry_mu_ held. First retention of `claim`
    /// (an admission refusal or worker throw) - idempotent: a claim already marked
    /// retained does not engage a second RetainedGuard (and so does not increment
    /// disarm_retained_ a second time) on a repeated refusal. Callers keep their
    /// own `++claim->admission_rejections` (unconditional attempt history,
    /// unchanged shape) - this touches ONLY the lifecycle count. Disarm claims
    /// only, but harmless (a no-op guard) if ever called on anything else.
    void mark_retained_locked(KeyClaim& claim) noexcept {
        if (claim.retained_guard)
            return;
        disarm_retained_.fetch_add(1, std::memory_order_relaxed);
        claim.retained_guard.emplace(&disarm_retained_);
    }
    /// Gate 8 re-review (this governance run, unhappy-path UP-8): registry_mu_ IS
    /// required here, same correction as release_compensation_locked() above -
    /// only RetainedGuard's own atomic decrement is lock-independent; the
    /// `claim.retained_guard` optional wrapper itself is not synchronized and every
    /// real call site already takes registry_mu_ for that reason, not merely for
    /// locality. Idempotent: a no-op if `claim` is not currently counted as
    /// retained. Call at EVERY terminal removal of a Disarm claim (successful
    /// completion, Stopped-drop, DeadSubscription shortcut) - never decrement
    /// disarm_retained_ directly.
    void clear_retained_locked(KeyClaim& claim) noexcept {
        claim.retained_guard.reset();
    }
    /// rung 9c PR-5c (#4221, the Dispatching-window race): abandon_claim_locked()
    /// can tag a claim WaiterTimedOutDispatched while its admission outcome is
    /// still genuinely unresolved (a caller timeout racing dispatch_arm_off_lock's
    /// own re-lock after building the executor submission). If admission then
    /// resolves via fail_all_claims_locked(), that function's own per-claim guard
    /// (`if (c->end == ClaimEnd::None) c->end = end;`) cannot overwrite the stale
    /// value - the claim would report Wedged for what was really an ordinary
    /// AdmissionRejected/Stopped outcome. Call this immediately before
    /// fail_all_claims_locked() at both call sites the race can reach
    /// (dispatch_arm_off_lock()'s reservation-exhaustion branch and its submission-
    /// failure branch) - and only there: force-reclassifies this ONE claim's own
    /// already-set `end` to the real outcome. Every other caller/claim's guard is
    /// deliberately left untouched; this is not a relaxation of
    /// fail_all_claims_locked()'s own contract, which stays conservative for
    /// everything else in this file.
    ///
    /// UP-6 (#4221, rung 9c PR-5c follow-up governance): this correction is
    /// verified safe today only because a Disarm claim structurally can never
    /// carry WaiterTimedOutDispatched - no caller ever waits on a disarm with a
    /// deadline, so abandon_claim_locked()'s `stopping ? Stopped :
    /// WaiterTimedOutDispatched` branch is reachable only for an Arm claim's
    /// waiter. That is not centrally enforced anywhere, so assert it here rather
    /// than trust it silently: both current call sites already sit past
    /// dispatch_arm_off_lock()'s own entry guard (a non-Arm claim returns before
    /// reaching either call), so this is defense-in-depth - a future third or
    /// fourth caller, or a change that gives Disarm claims their own deadline,
    /// fails loudly here in a debug build instead of silently reintroducing the
    /// Dispatching-window race this function exists to close.
    void reclassify_dispatching_race_locked(KeyClaim& claim, ClaimEnd real_end) noexcept {
        assert(claim.kind == ClaimKind::Arm);
        if (claim.dispatch == ClaimDispatch::Dispatching &&
            claim.end == ClaimEnd::WaiterTimedOutDispatched) {
            claim.end = real_end;
        }
    }
    /// rung 9c PR-5b hardening (this governance run): std::atomic<int> elements
    /// (was a plain std::array<int, kIoClassCount>) specifically so a
    /// CompensationPermit's destructor can release a slot safely regardless of
    /// which thread or lock state is active when its owning KeyClaim is finally
    /// destroyed - see CompensationPermit's own doc comment. ENGAGING a slot
    /// (try_reserve_compensation_locked) still requires registry_mu_, to keep the
    /// capacity check atomic with the claim-identity recheck it's paired with.
    std::array<std::atomic<int>, kIoClassCount> compensation_reserved_count_{};
    /// up-3: #4221's own criterion text ("the fallback is deadline-bounded and
    /// counted, and a ceiling hit is surfaced") - reservation-exhaustion refusals (since
    /// #5168 also the deferrals of parked arms) and
    /// compensation-deadline elapses, counted separately from every pre-existing
    /// counter. Fleet-visible egress is out of scope here; rides #3415's already-open
    /// counter-egress scope like every other internal-only counter in this file.
    std::atomic<std::uint64_t> compensation_reservation_refused_{0};
    /// #5168: per-class FIFO of arms parked after a congestion refusal
    /// (registry_mu_-guarded). Weak: the claim's lifetime is owned by claims_, so a
    /// terminal removal never needs to touch this. Dead and stale entries are dropped
    /// at the front by take_parked_arm_locked and compacted away on every push by
    /// park_congested_arm_locked, so the deque is bounded by the number of live parked
    /// claims. Cleared by begin_stop().
    std::array<std::deque<std::weak_ptr<KeyClaim>>, kIoClassCount> parked_arm_waiters_;
    std::atomic<std::uint64_t> arms_parked_total_{0};
    std::atomic<std::uint64_t> arm_redrives_{0};
    /// #10874: per-class FIFO of retained disarms refused for executor capacity or
    /// ceiling, ordered by first queueing, and the count of slot releases open to a
    /// disarm per class (not one set aside for a refill arm). Both
    /// registry_mu_-guarded. Weak: claims_ owns the claims. Cleared by begin_stop().
    std::array<std::deque<std::weak_ptr<KeyClaim>>, kIoClassCount> retained_disarm_waiters_;
    std::array<std::uint64_t, kIoClassCount> class_release_epoch_{};
    std::uint64_t last_redrive_seq_{0}; ///< registry_mu_; feeds KeyClaim::redrive_seq
    std::atomic<std::uint64_t> disarm_redrives_on_release_{0};
    /// #10874: executor CapacityExhausted refusals by class (attempts, not distinct
    /// claims); a compensating disarm counts as a disarm.
    std::array<std::atomic<std::uint64_t>, kIoClassCount> arm_capacity_refusals_{};
    std::array<std::atomic<std::uint64_t>, kIoClassCount> disarm_capacity_refusals_{};
    std::atomic<std::uint64_t> arms_expired_behind_retained_disarm_{0};
    std::atomic<std::uint64_t> compensation_deadline_elapsed_{0};
    std::atomic<std::uint64_t> disarm_deadline_elapsed_{0}; ///< #5403: see disarm_deadline_elapsed()
    /// up-2 (#4221, rung 9c PR-5c): a genuinely new claimant refused immediately
    /// against a Wedged key, vs. an identical (rule_id, spec) retry that
    /// re-observed the existing wedged head's receipt instead of queuing a new
    /// claim. Same "internal-only, rides #3415" scope as the pair above.
    std::atomic<std::uint64_t> wedged_refusals_{0};
    std::atomic<std::uint64_t> wedged_reobservations_{0};
    /// Governance Gate 8 fix (rung 9c PR-5d /governance run): see
    /// wedge_adopt_stale_refused()'s own doc comment - same "internal-only,
    /// rides #3415" scope as the pair above.
    std::atomic<std::uint64_t> wedge_adopt_stale_refused_{0};

    std::atomic<std::uint64_t> backend_op_timeouts_{0};   ///< arm/disarm calls that hit cfg_.backend_op_deadline
    std::atomic<std::uint64_t> backend_op_queued_{0};     ///< R5.2: attach_rule queued behind a same-key claim
    std::atomic<std::uint64_t> backend_op_late_arms_{0};  ///< #3816/R5.2: late-succeeding arm disarmed by the drain
    std::atomic<std::uint64_t> disarm_retained_{0};       ///< R5.2: disarm claims retained after an admission refusal
    std::atomic<std::uint64_t> claims_dropped_at_stop_{0}; ///< R5.2: queued claims dropped by begin_stop / Stopped
    std::atomic<std::uint64_t> claim_drain_failures_{0};  ///< R5.2: on_arm_complete firewall fired
    std::atomic<std::uint64_t> health_probe_failures_{0};        ///< #5719: probe_key_health catch
    std::atomic<std::uint64_t> sweep_snapshot_failures_{0};      ///< #5719: sweep_key_health snapshot catch
    std::atomic<std::uint64_t> sweep_health_query_failures_{0};  ///< #5719: sweep_key_health per-key catch
    std::atomic<std::uint64_t> detach_claim_failures_{0}; ///< R5.2: detach_rule_locked rollback / last resort fired
    std::atomic<std::uint64_t> dead_subscription_disarms_skipped_{0}; ///< cs-1: Disarm claims completed for an id already reported dead
    std::atomic<std::uint64_t> claim_index_release_failures_{0}; ///< r3 C2/C3: contained remove_rule throw
    std::atomic<std::uint64_t> detach_sweep_left_residue_{0}; ///< PR-5a #4221 cs-103: last-on-key sweep left the fifo non-empty (a retained owner tombstone; see detach_sweep_left_residue())
    std::function<void()> drain_gap_hook_for_test_; ///< registry_mu_-guarded; see the setter
    std::function<void()> dispatch_entry_hook_for_test_; ///< registry_mu_-guarded; see the setter
    std::function<void()>
        disarm_post_submit_hook_for_test_;              ///< registry_mu_-guarded; see the setter
    std::function<void()> attach_resume_hook_for_test_; ///< registry_mu_-guarded; see the setter
    /// registry_mu_-guarded; see the setter. mutable: the hooked accessors are const.
    mutable std::function<void(ReceiptReadSite)> receipt_read_hook_for_test_;
    std::atomic<int> drain_fault_point_for_test_{0};  ///< see the setter
    std::atomic<bool> detach_fault_for_test_{false};  ///< see the setter
    std::atomic<std::uint64_t> tombstones_released_by_reaper_{0}; ///< #5322: runtime-only, incremented by reap_stranded_claims_locked
    std::atomic<std::uint64_t> orphan_disarms_started_{0};        ///< #5322: runtime-only, incremented by disarm_orphan_keys_locked
    std::atomic<std::uint64_t> dead_watchers_erased_on_lost_{0};  ///< #5322: runtime-only, incremented by on_subscription_lost's post-condition guard
    std::uint32_t reaper_release_failed_passes_{0}; ///< #5322: registry_mu_-guarded; consecutive reaper passes whose release failed (rate-limited warn)
    std::atomic<int> index_remove_fault_for_test_{0}; ///< see the setters (>0 counted, <0 sticky, 0 off)
    std::atomic<std::uint64_t> detach_post_commit_failures_{0}; ///< r3 C4: contained drop_rule throw
    std::atomic<int> detach_post_fault_point_for_test_{0}; ///< see the setter
    /// Seam body for set_detach_post_fault_point_for_test; consumed once at `point`.
    void detach_post_fault_here_for_test(int point) {
        int expected = point;
        if (detach_post_fault_point_for_test_.compare_exchange_strong(expected, 0))
            throw std::bad_alloc{};
    }
    /// Seam body for set_index_remove_fault_for_test / ..._count_for_test: n > 0 fires
    /// and decrements (compare-exchange, so concurrent callers never over-fire), n < 0
    /// fires without decrementing, 0 never fires.
    void index_remove_fault_here_for_test() {
        int n = index_remove_fault_for_test_.load();
        while (n != 0) {
            if (n < 0)
                throw std::bad_alloc{};
            if (index_remove_fault_for_test_.compare_exchange_weak(n, n - 1))
                throw std::bad_alloc{};
        }
    }
    /// Seam body for set_detach_fault_for_test; consumed once.
    void detach_fault_here_for_test() {
        if (detach_fault_for_test_.exchange(false))
            throw std::bad_alloc{};
    }

    mutable std::mutex outbox_mu_;
    GuardianOutbox outbox_;
    GuardianLifecycleLog lifecycle_log_; ///< capacity set in the ctor init list (see the .cpp)
    /// #3972 / UP-14: the emit-order source; ONE sequence for both logs (and, when the engine
    /// injects its own, for the legacy sink executor too) so seq orders entries across lanes
    /// and across emit paths. Never null: the ctor substitutes a private epoch-0 source when
    /// Config carries none. draw() is atomic, but every call here is made under outbox_mu_ at
    /// the same instant as the enqueue, so seq order IS queue order.
    std::shared_ptr<GuardianEmitSeqSource> src_;
    /// Stamp `e.seq = src_->draw()` and `e.boot_epoch`. Called (outbox_mu_ held) immediately
    /// before EVERY production enqueue into outbox_ / lifecycle_log_: enqueue_lifecycle_locked
    /// (armed + disarm), evaluate_key and on_subscription_faulted (enqueue_all, each element,
    /// in vector order), try_page_batch (each element actually enqueued). A new enqueue site
    /// MUST call it, or its entries are seq 0 = exempt from the ordering guarantee (the
    /// tripwire test in test_guardian_spark_runtime.cpp covers the five existing sites).
    ///
    /// `wire_ordered` is false ONLY for the journal-replay page-time stamp: a replayed record
    /// was produced in an earlier boot (or earlier in this one), and its production-time seq
    /// is not journalled, so the freshly drawn seq is a hold key and nothing more. It keeps
    /// the entry's seq nonzero (the cross-lane hold fails open on 0) but leaves boot_epoch 0
    /// so guardian_outbox_entry_to_event puts NO pair on the wire. The discriminator is this
    /// argument, never OutboxEntry::journal_batch_key: backfill_batch_provenance sets that on
    /// LIVE window entries too.
    void stamp_seq_locked(OutboxEntry& e, bool wire_ordered = true) noexcept {
        e.seq = src_->draw();
        e.boot_epoch = wire_ordered ? src_->boot_epoch : 0;
    }
    /// Durable-journal staging: built + validated records awaiting persist. Bounded
    /// (kMaxPendingJournalRecords), reserved ONCE in the ctor, drop-oldest on overflow.
    /// outbox_mu_-guarded (co-located with lifecycle_log_). Mutated by the engine's
    /// mtx_-serialised paths (reconcile stage + persist) AND, since rung 9c R5.2, by
    /// on_arm_complete's "armed" staging on a detached executor worker - never by the
    /// send drain. The lock, not the calling thread, is what serialises it.
    std::vector<std::shared_ptr<JournalRecord>> pending_journal_;
    std::atomic<std::uint64_t> journal_stage_dropped_{0};  ///< overflow drop-oldest (disk-full backpressure)
    std::atomic<std::uint64_t> journal_stage_failures_{0}; ///< disarm record un-buildable post-teardown
    std::atomic<std::uint64_t> journal_field_rejected_{0}; ///< NUL/oversized/non-UTF-8/empty rule_id
    std::atomic<std::uint64_t> journal_clock_rejected_{0}; ///< skewed clock (secs<=0) kept out (rev-4.1 #2)
    /// #2233 item 7: incremented each time enqueue_lifecycle_locked's log-once branch
    /// actually calls spdlog::warn (see lifecycle_backpressure_log_fires_for_test()).
    std::atomic<std::uint64_t> lifecycle_backpressure_log_fires_{0};
    // Serialises drain() calls WITHOUT blocking enqueuers (they take outbox_mu_, not
    // this): drain() releases outbox_mu_ across each send, so two concurrent drainers
    // could otherwise both peek+send the same head. drain_once() is public, so this is
    // load-bearing, not just belt-and-braces (item 4). NOTE: a send callback must never
    // re-enter drain() (it would self-deadlock on this mutex); none does.
    std::mutex drain_mu_;
    std::atomic<std::uint64_t> send_exceptions_{0}; ///< drain sends that threw (item 4 hardening)
    std::atomic<std::uint64_t> unhealthy_suppressed_{0}; ///< repeat Unknown evals whose guard.unhealthy
                                                         ///< was edge-suppressed (rule stuck errored;
                                                         ///< NOT re-minted every ~5s convergence tick). M1.
    std::atomic<std::uint64_t> unhealthy_refreshed_{0};  ///< M1 item (a): guard.unhealthy re-emitted at
                                                         ///< errored_refresh_ms cadence for a rule still
                                                         ///< stuck Unknown. Lock-free, mutated (like
                                                         ///< unhealthy_suppressed_) from evaluate_key's
                                                         ///< registry_mu_-held commit section.
    std::atomic<std::uint64_t> priority_demoted_{0};     ///< M1 item (b): rule_ids demoted off the 5s
                                                         ///< priority lane (pending_demote_sweeps /
                                                         ///< pending_demote_ms). Lock-free, same call site.

    /// #4606 criterion-10: the most recent evaluate_key() call's staged EvalTimingRecord
    /// batch, for last_eval_timings_for_test(). A LEAF lock, never held while taking any
    /// other lock this class defines (registry_mu_, outbox_mu_, drain_mu_, a PerKey's
    /// eval_mu) — needed because eval_mu is PER-KEY (sibling keys evaluate concurrently),
    /// so writing this cross-key member under only the calling pass's eval_mu would race.
    mutable std::mutex last_eval_timings_mu_;
    std::vector<EvalTimingRecord> last_eval_timings_;
    std::atomic<int> fail_timing_stage_at_for_test_{-1}; ///< test seam, see fail_timing_stage_at_for_test()
    std::atomic<bool> fail_timing_reserve_for_test_{false}; ///< test seam, see fail_next_timing_reserve_for_test()
};

/// R5.7 (docs/spark-stage2-guardian-consumer-design.md): human-readable rendering
/// of a GuardianSparkRuntime::CommitPath, for the T2 log line
/// commit_new_generation_locked() emits. Declared here (not in
/// guardian_arm_ack.hpp, which already includes this header) so
/// guardian_spark_runtime.cpp names its own enum without a reverse include.
/// Exported so the mapping stays directly unit-testable, mirroring
/// receipt_status_name()'s own convention (guardian_arm_ack.hpp).
YUZU_EXPORT const char* commit_path_name(GuardianSparkRuntime::CommitPath path);

} // namespace yuzu::agent
