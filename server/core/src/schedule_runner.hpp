#pragma once

#include "command_outbox_store.hpp" // WS-3 3.3: OutboxEnqueueRequest / OutboxEnqueueOutcome
#include "four_eyes_automation.hpp" // four-eyes P2: FourEyesRefusalFn
#include "schedule_retire_fence.hpp" // leader_fence_fn: the fenced person-mapping refusal retire

/// @file schedule_runner.hpp
/// Drives the recurring-instruction schedules that were previously dead.
///
/// `ScheduleEngine` persists schedules and computes due-ness
/// (`evaluate_due`) and the post-fire advance (`advance_schedule`), but
/// nothing ever called either in production (#1191) — schedules were
/// created, listed and never fired. This component closes that gap.
///
/// Model (WS-3 3.3, ADR-2002 §6): a background thread in ServerImpl `tick()`s
/// on a cadence (the policy_eval_thread_ / preflight_runner_thread_ pattern).
/// Each tick pulls the due schedules and, for each fire, creates a tracked
/// execution row (the create-before-dispatch contract from the
/// executions-history ladder, UP2-4) and COMMITS A DURABLE `pending` OUTBOX
/// OCCURRENCE — it no longer dispatches to agents inline. The leader-gated
/// `CommandOutboxDelivery` loop performs the actual wire send. This is
/// claim-before-side-effect: a crash between the enqueue and the send re-drives
/// from `pending`, and the occurrence's stable id keeps it effectively-once. A
/// fire-time crash before advance re-fires next tick, but the occurrence key
/// (`schedule_id:next_execution_at`) is idempotent (`AlreadyEnqueued`), so the
/// re-fire produces no second occurrence. Scheduled runs still appear in the
/// Executions history exactly like manual runs (the exec row is created here).
///
/// Approval posture — a scheduled fire NEVER bypasses the approval gate the
/// interactive execute path enforces. A fire requires approval when the
/// schedule's own `requires_approval` flag is set OR the definition's
/// `approval_mode` is anything but "auto" (there is no operator session on
/// this path, so "role-gated" fails closed to require-approval, matching the
/// interactive path's unknown-mode posture). An approval-gated occurrence:
///   * submits ONE approval ticket (deduped against an extant pending
///     ticket for the same definition/creator/scope) and leaves the
///     schedule due — it re-checks each tick,
///   * fires within a tick of the ticket being APPROVED. One-approval ==
///     at-most-one-run is enforced by state plus a clock-free ledger: after
///     the occurrence is durably queued the tickets this tick observed are
///     retired (a guarded `consumed_at` transition on database time,
///     ApprovalManager::retire_schedule_tickets) before the schedule
///     advances, only unretired tickets are eligible, and before firing the
///     command outbox is asked which occurrences already used the ticket
///     (Deps::outbox_occurrences_fn): a ticket with a row for a DIFFERENT
///     occurrence was spent, whatever consumed_at says. No clock comparison
///     is involved (#6096),
///   * does not fire an approved ticket that fails the redemption integrity check
///     (ApprovalManager::schedule_redemption_check, e.g. the reviewer is now mapped to the
///     submitter's person): it asks again; a check that cannot be made holds the occurrence,
///   * skips the occurrence and advances when the ticket is REJECTED —
///     the next occurrence submits a fresh ticket.
///
/// Advance discipline: every non-approval outcome advances the schedule
/// (fire-and-advance — a missed/failed occurrence is recorded and skipped,
/// never retried into a backlog). Among others (a failed or fenced-out
/// enqueue, a definition-store read failure), a pending approval, a ticket
/// that could not be settled (retire failure or exception), or an
/// unreadable outbox ledger holds a schedule at its due time (#6096).
///
/// Arming re-check (D7, PLAN-003) — a schedule can sit dormant for months
/// between occurrences, long enough for the authority it was armed under to
/// have changed (a role revoked, a definition re-pointed). `fire()` re-
/// verifies the arming principal via `Deps::arming_check` BEFORE branching
/// on approval, so the check covers the direct-dispatch arm exactly as much
/// as the approval-gated arm. It is an ADDITIONAL gate in front of the
/// approval-ticket flow (ApprovalManager / fire_with_approval, M-02/#1806),
/// not a second copy of it — a denial here means fire_with_approval never
/// runs at all for that occurrence.

#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu {
class MetricsRegistry; // yuzu/metrics.hpp — observability counters (optional)
}

namespace yuzu::server {

// Forward declarations — full types are included in the .cpp.
class ScheduleEngine;
class InstructionStore;
class ExecutionTracker;
class ApprovalManager;
class AuditStore;
struct InstructionSchedule;

class ScheduleRunner {
public:
    /// WS-3 3.3 — commit ONE durable `pending` outbox occurrence for a fire,
    /// replacing the former inline dispatch. server.cpp binds this to a lambda
    /// that mints the occurrence's stable `command_id`, reads the current leader
    /// epoch, and calls `CommandOutboxStore::claim_and_enqueue` — so this file
    /// stays free of the store/elector concrete types and its tests can inject a
    /// fake. The delivery loop (`CommandOutboxDelivery`) performs the actual send
    /// and re-authorization; this runner only DECIDES a fire and durably records
    /// it. REQUIRED: an unwired `enqueue_fn` means a fire cannot be durably
    /// queued, so `enqueue_occurrence` fails closed (the schedule stays due and
    /// retries) rather than silently dropping the occurrence.
    using EnqueueFn =
        std::function<yuzu::server::OutboxEnqueueOutcome(const yuzu::server::OutboxEnqueueRequest&)>;

    /// Re-verify the arming principal's current authority to fire ONE
    /// plugin.action (D7, peer finding PLAN-003). Checked in `fire()`
    /// BEFORE the approval/direct branch, so it covers both the
    /// `approval_mode == "auto"` direct-dispatch arm AND the approval-gated
    /// arm — a check reachable only from inside `fire_with_approval` would
    /// leave every auto schedule dispatching under stale authority. This
    /// package owns only the fail-closed seam and its tests: an UNSET
    /// callback denies every fire. p14 wires the real RBAC/arming lookup.
    using ArmingCheckFn = std::function<std::expected<bool, std::string>(const std::string& principal,
                                             const std::string& plugin,
                                             const std::string& action,
                                             const std::unordered_map<std::string, std::string>&
                                                 parameters)>;

    /// #6096: the outbox as a SPENT-TICKET LEDGER (clock-free). Every occurrence key the
    /// outbox holds for an approval ticket id; an approved scheduled ticket with a row for a
    /// DIFFERENT occurrence than the one being fired has already been used. A store error is
    /// an error, never an empty vector. REQUIRED for approval-gated schedules: an unwired
    /// seam fails closed (the occurrence is held), exactly like the arming check.
    using OutboxOccurrencesFn =
        std::function<std::expected<std::vector<std::string>, std::string>(const std::string&)>;
    /// #6096: does an outbox row exist for this occurrence key (an occurrence that already ran
    /// but whose schedule did not advance)? Same error and fail-closed contract.
    using OutboxExistsFn = std::function<std::expected<bool, std::string>(const std::string&)>;

    /// The leader term this replica holds now: the lock name and the current epoch, or nullopt
    /// when it is not the leader. Read once per approval-gated fire, BEFORE the ticket and
    /// ledger reads. Two writes are fenced on that term: the person-mapping refusal retire
    /// (ApprovalManager::retire_schedule_tickets_fenced), so a ticket another leader queued after
    /// those reads is not retired as refused, and the outbox claim of an approved ticket
    /// (OutboxEnqueueRequest::fence_epoch), so a ticket another leader refused after those reads
    /// is not queued. Both except the outbox claim's own window (an earlier leader's claim not
    /// yet committed across the change of leader, stated at the retire). Wired, nullopt or a
    /// throw holds the occurrence (fail closed) for the leader. Unwired (unit tests that do not
    /// model leadership): the refusal retire still holds (leader_fence() answers an error) and
    /// the claim carries no term, so only the claim is unfenced by the runner.
    using LeaderFenceFn = std::function<std::optional<ScheduleRetireFence>()>;

    struct Deps {
        ScheduleEngine* schedule_engine{nullptr};       // required
        InstructionStore* instruction_store{nullptr};   // required
        ExecutionTracker* execution_tracker{nullptr};   // optional (fires untracked)
        ApprovalManager* approval_manager{nullptr};     // optional (see fire())
        AuditStore* audit_store{nullptr};               // optional forensic sink
        yuzu::MetricsRegistry* metrics{nullptr};        // optional observability sink
        EnqueueFn enqueue_fn;                            // required (WS-3 3.3) — see doc comment
        ArmingCheckFn arming_check;                      // fail-closed when unset — see above
        OutboxOccurrencesFn outbox_occurrences_fn;       // #6096 ledger; fail-closed when unset
        OutboxExistsFn outbox_exists_fn;                 // #6096 ledger; fail-closed when unset
        LeaderFenceFn leader_fence_fn; // retire + approved-claim fence; unset: retire holds
        // Four-eyes P2: the refusal a fire of plugin.action meets while four-eyes is enforcing
        // (four_eyes_automation.hpp). Unset = never asked; the chokepoint still refuses at send.
        yuzu::server::FourEyesRefusalFn four_eyes_refusal;
        // #3495: lets a shutdown request stop tick() from firing further due
        // schedules once stop_requested_ flips — checked once per schedule,
        // before fire() runs, so a schedule already firing still completes
        // cleanly (this only stops the NEXT one from starting). Ports the
        // same field QuarantineContainmentReconciler::Deps already carries
        // (governance Gate 5, #3425). Unset (default) = never stop, matching
        // every existing production/test Deps that predates this field.
        std::function<bool()> should_stop;
        // Wall clock in epoch seconds for the arming hold below. Unset = the system clock;
        // a test injects one to step past the hold without sleeping.
        std::function<std::int64_t()> now_epoch_fn;
    };

    explicit ScheduleRunner(Deps deps);

    /// One scheduler cycle: fire every due schedule. Safe to call from a
    /// single background thread; individual fire failures are contained
    /// (logged + counted) so one bad schedule cannot starve the rest.
    void tick();

    /// Called by the owner's loop on a tick it is NOT the leader for: drops every arming hold and
    /// every four-eyes hold, and zeroes `yuzu_schedule_due_held` so a demoted replica does not keep
    /// reporting held work it is no longer responsible for. Same thread as tick().
    void on_demoted();

private:
    // Round-robin start for the next tick: the id of the last schedule asked UNAVAILABLE. Holds lapse
    // after kArmingHoldSeconds, so without a cursor the head of the due order is asked again before
    // the tail is ever reached.
    std::string arming_cursor_;
    // UNAVAILABLE arming answers spent by the current tick (reset at the top of tick(); the
    // runner's tick is single-threaded). See kMaxArmingUnavailablePerTick.
    int arming_unavailable_this_tick_{0};

    // Per-schedule hold: a schedule whose arming answer was UNAVAILABLE is not asked again (and not
    // counted against the per-tick cap) until this epoch second. Without it the held schedules
    // pinned the head of the due order and every schedule behind them - including a Read-pair one
    // that needs no auth-store read - was starved for the whole outage. Erased on any answer and
    // pruned of ids no longer due. Touched only by the single tick thread.
    std::unordered_map<std::string, std::int64_t> arming_held_until_;
    // Per-schedule hold on an UNKNOWN four-eyes state (four-eyes P2, F5): the schedule is not asked
    // again until this epoch second. Separate from arming_held_until_ so yuzu_schedule_due_held and
    // YuzuScheduleDueHeld keep meaning the auth store. Pruned, cleared on demotion and touched only
    // by the tick thread, as the arming hold is.
    std::unordered_map<std::string, std::int64_t> four_eyes_held_until_;
    [[nodiscard]] std::int64_t now_secs() const;

    // Fire one due schedule: approval gate, tracked dispatch, advance.
    void fire(const InstructionSchedule& s);

    // The approval-gated arm of fire(). Returns true when the occurrence is
    // settled (fired, skipped-rejected, already in the outbox, or submit
    // failed) and the caller should advance the schedule; false when it stays
    // due: waiting on a pending ticket, a failed enqueue, a ticket that could
    // not be retired (error or exception), or an unreadable outbox ledger.
    bool fire_with_approval(const InstructionSchedule& s, const std::string& plugin,
                            const std::string& action);

    // Create the tracked execution row and commit ONE durable pending outbox
    // occurrence, shared by the direct and approved arms (WS-3 3.3). Returns
    // true iff the occurrence is durably queued (Enqueued or the idempotent
    // AlreadyEnqueued) and the caller should advance the schedule; false on a
    // degraded/fenced-out enqueue (the schedule stays due and retries — the
    // stable occurrence key keeps the retry idempotent). Does NOT dispatch to
    // agents — the delivery loop does that.
    // `fence_epoch` (an approval-gated fire): the claim is fenced on that term, not on the epoch
    // the seam reads when it claims (OutboxEnqueueRequest::fence_epoch); nullopt otherwise.
    bool enqueue_occurrence(const InstructionSchedule& s, const std::string& plugin,
                            const std::string& action, const std::string& approval_id,
                            std::optional<std::int64_t> fence_epoch);

    // #6096: settle (retire) the tickets observed this tick after an occurrence is queued or
    // skipped, or one ticket the person check refused. false = hold the occurrence (store error
    // or exception). `key` is the occurrence key stored as `consumed_by` ("ledger-spent:<key>"
    // marks tickets the outbox ledger showed were used by an earlier occurrence,
    // "person-mapping-refused:<key>" a ticket retired without a run).
    // `retired_out`, when given, receives how many tickets THIS call retired (0 when another
    // caller got there first); it is written only on success. `fence`, when given, epoch-fences
    // the retire (the person-mapping refusal): its value is the term read BEFORE this tick read
    // the tickets and the ledger (leader_fence()), so any change of leader since then fences the
    // retire out; an error in it holds without a retire.
    bool settle_tickets(const InstructionSchedule& s, const std::vector<std::string>& observed,
                        const std::string& decided_by, const std::string& key,
                        int* retired_out = nullptr,
                        const std::expected<ScheduleRetireFence, std::string>* fence = nullptr);
    // The term this replica holds now, from Deps::leader_fence_fn: an error when the seam is
    // unset, answers nullopt (not the leader) or throws.
    std::expected<ScheduleRetireFence, std::string> leader_fence();
    std::expected<std::vector<std::string>, std::string>
    outbox_occurrences_for(const std::string& approval_id);
    std::expected<bool, std::string> outbox_has_occurrence(const std::string& key);

    void audit(const InstructionSchedule& s, const std::string& action,
               const std::string& result, const std::string& detail);
    void count(const char* name);

    Deps d_;
};

} // namespace yuzu::server
