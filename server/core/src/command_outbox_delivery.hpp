#pragma once

/// @file command_outbox_delivery.hpp
/// WS-3 slice 3.3 (ADR-2002 §6): the leader-gated delivery loop that drains the
/// `command_outbox_store` and performs the actual wire dispatch. This is the
/// "drive `pending → sent`" half of the transactional outbox — a producer
/// (`ScheduleRunner`) commits a `pending` occurrence; a crash before the wire
/// send leaves it `pending`; this loop re-drives it. Effectively-once holds
/// because every dispatch carries the occurrence's STABLE `command_id` and the
/// agent dedups on it (WS-0) — a re-drive of an already-delivered command is
/// suppressed at the endpoint, never re-executed.
///
/// THREE LOAD-BEARING RULES (an adversarial review of the plan made all three
/// binding):
///
///  R1 — NO ADR-1007 concurrency claim on delivery. This loop dispatches
///  through the PLAIN confined path (`DispatchFn` below), never the
///  concurrency-gated one. A concurrency claim keyed on `(command_id, agent_id)`
///  would, on a re-drive of the SAME stable command_id, fail-closed-exclude
///  every device that still holds the first attempt's open claim, so the
///  re-drive would read `sent=0` and be misread as "reached nobody" (and its
///  leak-release could free the live first-attempt claim). The agent's
///  command_id dedup already provides effectively-once; a re-delivered device
///  is a no-op at the endpoint, which is the correct "already delivered".
///
///  Re-authorization at SEND time — authority may have been revoked between
///  enqueue and delivery (a role dropped, a schedule re-pointed). Every
///  occurrence re-runs `arming_check(principal, plugin, action)` fresh; a denial
///  is a PERMANENT `mark_failed`, never a silent send. The caller is
///  re-resolved from the stored `principal` (never a serialized `DispatchCaller`
///  — that would re-create the #1398 provenance-forgery hazard); the approval
///  PROVENANCE that admitted the occurrence is carried on the row's
///  `approval_id` and stamped here (this loop is the declared #1398 stamping
///  site for outbox dispatch — see `dispatch_caller.hpp`'s closed list).
///
///  Fenced marks — `mark_sent` / `mark_sent_with_target` / `mark_failed` /
///  `reschedule` embed the leader epoch (read once per tick from the
///  elector). A stale ex-leader is fenced out of the state change; the row
///  stays `pending` for the true leader (the duplicate send it may already
///  have made is absorbed by command_id dedup).
///
///  R4 — REDELIVERY HORIZON (#3678). Effectively-once rests on the agent's dedup ring
///  (WS-0, `CommandDedupStore`), which forgets a terminal command after
///  `kAgentDedupRingRows` newer ones; a stable command_id re-sent AFTER that is a fresh claim
///  and RE-EXECUTES. So a redrive is bounded by a COUNT of dispatches, not a clock. The counters
///  (`Deps::dispatch_seq_fn`, `ExecutionTracker::current_dispatch_position`) are stamped on the
///  row BEFORE its first attempt (`CommandOutboxStore::stamp_first_send`): the SHARED sequence, the
///  stamping process's own unrecorded-dispatch count, and the leader epoch of the stamping term.
///  A redrive's elapsed estimate is
///      (shared_now - shared_stamp)  +  local
///  where `local` is `unrecorded_now - unrecorded_stamp` when the stamp's epoch equals THIS term's
///  epoch (same process, so the two local counts are comparable and the count can only have
///  grown) and the reader's WHOLE `unrecorded_now` otherwise (a different process: the reader
///  charges its whole unrecorded count, which includes failures that predate the stamp). Elapsed
///  `>= redelivery_horizon_commands` dead-letters the row
///  (`redelivery_horizon_exceeded`); a shared sequence BELOW the stamp (a restore, a lost-WAL
///  failover) dead-letters it as `redelivery_sequence_regressed`. The local count is never summed
///  into the shared one: they are on different scales.
///
///  Every unreadable-position, unwired-reader or failed-stamp case HOLDS the row (no send) -- the
///  direction that cannot re-execute; an unreadable or unwired position also ends the tick. A
///  stamp written by an attempt that provably reached no agent (`sent == 0` on a retry outcome) is
///  cleared in the same fenced reschedule, so a row blocked only by an unreadable gate is never
///  aged toward a dead-letter without having been sent. The horizon is
///  `kMaxOutboxRedeliveryHorizonCommands` (`common/include/yuzu/command_replay_horizon.hpp`,
///  static_asserted below the ring) and the constructor clamps any larger `Deps` value down to
///  it. A dead-lettered row is NOT force-cancelled (`decline_or_cancel_exec` is not called): an
///  earlier attempt may have reached agents and their responses may still be arriving.
///
///  The estimate is conservative in several ways that dead-letter a row EARLY (a fan-out push
///  records one call per target; any principal's dispatches advance the shared term; every
///  redrive that re-records its own id advances it; a reader in another term charges its whole
///  unrecorded count, which never decays inside a process) and has residuals that can let a row go
///  LATE (unrecorded dispatches made by a replica OTHER than the reader, or by an EARLIER
///  PROCESS LIFETIME of the same replica -- a restart or a leader change -- are not in the
///  reader's count; commands dispatched before the stamp but claimed by the agent after it are
///  not counted). It is an estimate, not a proof: see the header comment of
///  `command_replay_horizon.hpp`.
///
/// OUTCOME discrimination (fire-and-advance, matching `ScheduleRunner`'s
/// historical discipline): a systemic transient gate/directory failure
/// (`containment_unreadable` OR, WS-4 4.2b Task D, `route_unreadable` — a
/// degraded `GatewayRouteStore::lookup_routes` read; both mean "the read
/// itself could not answer", never "answered no") → `reschedule` with
/// back-off (retry, DON'T mark sent; #5294's `os_gate_unreadable` — presence
/// unreadable while a per-OS kill switch is OFF — is the same class); authority revoked → `mark_failed`;
/// a genuine dispatch with an execution row to bookkeep (`sent > 0`) →
/// `mark_sent_with_target` (#4982 round 3 — the sent-transition and the
/// execution's real `agents_targeted` count commit ATOMICALLY, closing a
/// race where a reaper pass could observe the two half-applied and
/// force-cancel a still-executing command); every other outcome — `sent == 0`
/// because the targeted agents are offline right now, or no execution row to
/// bookkeep at all — → plain `mark_sent`
/// (a missed occurrence is recorded and skipped, never spun into a backlog).

#include "dispatch_caller.hpp"          // DispatchCaller, ApprovalProvenance
#include "dispatch_confined_arms.hpp"   // ConfinedDispatchOutcome
#include "dispatch_position.hpp"         // DispatchPosition (#3678)
#include "four_eyes_automation.hpp"      // FourEyesRefusalFn (four-eyes P2)

#include <yuzu/command_replay_horizon.hpp> // kMaxOutboxRedeliveryHorizonCommands (#3678)

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

class CommandOutboxStore;
class LeaderElector;
class ExecutionTracker;
class AuditStore;
struct OutboxCommand;

class CommandOutboxDelivery {
public:
    /// The PLAIN confined dispatch (R1: NO concurrency gate) WITH a
    /// caller-supplied `command_id` — the occurrence's stable id, threaded so a
    /// re-drive reuses it and the agent dedups. server.cpp binds this to the
    /// shared `dispatch_confined` seam's `supplied_command_id` path with empty
    /// `definition_id`/`concurrency_mode` (so no ADR-1007 per-device claim runs).
    using DispatchFn = std::function<yuzu::server::ConfinedDispatchOutcome(
        const std::string& plugin, const std::string& action,
        const std::vector<std::string>& agent_ids, const std::string& scope_expr,
        const std::unordered_map<std::string, std::string>& parameters,
        const std::string& execution_id, const yuzu::server::DispatchCaller& caller,
        const std::string& command_id)>;

    /// Resolve the CURRENT `DispatchCaller` for a stored principal at send time
    /// (re-resolving live permissions — never a stale snapshot). server.cpp binds
    /// this to `derive_dispatch_caller_for_username`, the same resolver the
    /// operator dispatch surfaces use.
    using ResolveCallerFn = std::function<yuzu::server::DispatchCaller(const std::string& principal)>;

    /// Re-verify the principal's CURRENT authority to fire one plugin.action at
    /// send time. Fail-closed: an unset callback denies every delivery.
    using ArmingCheckFn = std::function<std::expected<bool, std::string>(const std::string& principal,
                                             const std::string& plugin,
                                             const std::string& action,
                                             const std::unordered_map<std::string, std::string>&
                                                 parameters)>;

    /// #3678 (R4): the dispatch counters (`dispatch_position.hpp`), `nullopt` when they cannot be
    /// read. server.cpp binds this to `ExecutionTracker::current_dispatch_position`.
    using DispatchSeqFn = std::function<std::optional<DispatchPosition>()>;

    struct Deps {
        CommandOutboxStore* outbox{nullptr};          // required
        LeaderElector* leader{nullptr};               // required — supplies the fenced epoch
        ExecutionTracker* execution_tracker{nullptr}; // optional — finalizes the exec row
        AuditStore* audit_store{nullptr};             // optional forensic sink
        yuzu::MetricsRegistry* metrics{nullptr};      // optional observability sink
        DispatchFn dispatch_fn;                        // required
        ResolveCallerFn resolve_caller;                // required
        ArmingCheckFn arming_check;                    // required (fail-closed when unset)
        // Four-eyes P2: the refusal a delivery of plugin.action meets while four-eyes is enforcing
        // (four_eyes_automation.hpp). Unset = never asked; the chokepoint still refuses at send.
        yuzu::server::FourEyesRefusalFn four_eyes_refusal;
        // Mirrors ScheduleRunner/QuarantineContainmentReconciler: a shutdown
        // request stops the loop starting the NEXT occurrence; one already
        // in flight completes. Unset = never stop.
        std::function<bool()> should_stop;
        int max_per_tick{100};
        std::chrono::seconds retry_backoff{std::chrono::seconds(30)};
        /// R4 (#3678): REQUIRED and fail-closed -- an unset reader holds every occurrence
        /// (never sends), exactly like an unset `arming_check` denies.
        DispatchSeqFn dispatch_seq_fn;
        /// R4: dispatch calls that may elapse between an occurrence's first send and a redrive.
        /// The constructor clamps this into [1, kMaxOutboxRedeliveryHorizonCommands]; tests lower
        /// it, nothing can raise it past the agent-ring-derived constant.
        std::int64_t redelivery_horizon_commands{yuzu::kMaxOutboxRedeliveryHorizonCommands};
    };

    explicit CommandOutboxDelivery(Deps deps);

    /// One delivery cycle: drain up to `max_per_tick` due pending occurrences and
    /// deliver each. MUST be called only while this replica holds fenced
    /// leadership (the FencedLeaderOnly loop gate in server.cpp guarantees this);
    /// a defensive `epoch().has_value()` check bails if leadership is not held.
    void tick();

    /// TEST-ONLY: the horizon in force after the constructor's clamp (#3678).
    [[nodiscard]] std::int64_t redelivery_horizon_for_test() const noexcept {
        return d_.redelivery_horizon_commands;
    }

private:
    void deliver(const OutboxCommand& c, const std::string& lock_name, std::int64_t epoch);
    /// R4 (#3678): record a HOLD (no send, no fail, no reschedule). `systemic` also ends the
    /// current tick via `hold_remaining_`.
    void hold_row(const OutboxCommand& c, const char* cause, bool systemic);
    void audit(const OutboxCommand& c, const std::string& result, const std::string& detail);

    /// governance Gate 4+ systematic fix (unhappy-path BLOCKING finding, then
    /// a security-guardian sibling sweep across every mark_cancelled call
    /// site in this file): the SOLE chokepoint for cancelling an occurrence's
    /// execution row on an automatic (never operator-initiated) terminal
    /// path. A redriven occurrence — route_unreadable/containment_unreadable
    /// rescheduling EVEN WHEN outcome.sent > 0, a mark_sent_with_target
    /// degrade rolling a genuine dispatch's bookkeeping back, or tick()'s own
    /// catch-and-reschedule after a partial-send throw — can reach ANY
    /// terminal branch in deliver() on a LATER tick for an execution_id that
    /// already has a real agent_exec_status response from an earlier
    /// attempt. Never force-cancel that row: declining toward NOT cancelling
    /// (an undeterminable check, or an existing response) is strictly safer
    /// than falsely cancelling a genuinely-dispatched execution — the
    /// stuck-reap sweep's own kNoAgentResponseExistsClause exclusion then
    /// correctly leaves such a row alone forever. Every one of this file's
    /// mark_cancelled call sites MUST route through this method, never a
    /// direct call — a fifth inline copy of this same three-way check is the
    /// fork pattern this repo treats as a finding in its own right.
    enum class ExecCancelOutcome {
        kCancelled,        ///< no prior response existed; mark_cancelled_checked cancelled it.
        kAlreadyTerminal,  ///< no prior response existed; the row was already terminal (or
                           ///< unknown) by the time of the check — a benign race with some
                           ///< other terminal writer, not a failure. Never counted/logged as one
                           ///< (governance Gate 8 re-review, Doomgoose PR #5226 round 2).
        kCancelFailed,      ///< no prior response existed; mark_cancelled_checked reported
                           ///< failure (already counted/logged by this method). Not
                           ///< confirmed: the cancel may have been stored (#3844).
        kDeclinedHasResponse, ///< a real agent_exec_status response already exists —
                              ///< the execution row is left 'running', untouched.
        kDeclinedDegraded,    ///< the agent_exec_status check itself degraded — declines
                              ///< toward safety, retried on a later pass.
    };
    /// Precondition (governance Gate 8 re-review, cpp-safety NICE): every
    /// caller MUST guard `d_.execution_tracker != nullptr` (and a non-empty
    /// execution_id) itself before calling — this method dereferences it
    /// unconditionally. Every current call site already does; this is not
    /// re-checked here so a caller's own guard stays the single source of
    /// truth for whether this occurrence has an execution row to bookkeep
    /// at all.
    ExecCancelOutcome decline_or_cancel_exec(const std::string& execution_id,
                                             const std::string& principal,
                                             const std::string& occurrence_id,
                                             std::string_view context);
    /// The `exec_not_cancelled=...` token a terminal audit row carries for `outcome` (with its
    /// leading space), or empty when the execution row reached its end state. The ONE mapping,
    /// shared by every terminal branch that cancels through `decline_or_cancel_exec`.
    static std::string exec_not_cancelled_annotation(ExecCancelOutcome outcome);
    /// Four-eyes P2: settle an occurrence four-eyes refused (`second_person_required`) as the
    /// permanent `four_eyes_schedule_refused` failure: mark it failed, cancel its execution
    /// row through `decline_or_cancel_exec`, and audit `denied`, all gated on owning the mark.
    /// Called from the pre-send check and from the send's own chokepoint answer.
    void refuse_for_four_eyes(const OutboxCommand& c, const std::string& lock_name,
                              std::int64_t epoch);
    void count(const char* name);
    // Labeled companion to count(): the bare counter above stays a single
    // series (dashboards/alerts-in-waiting keep working unchanged), while this
    // one distinguishes WHY within it, mirroring the split this fix already
    // made for the structurally identical generic-inventory rejection
    // (gateway_service_impl.cpp's outcome="rejected_depth").
    void count_cause(const char* name, const char* cause);

    Deps d_;
    /// Set by `hold_row(systemic)` and read by `tick()`; both run on the one delivery thread.
    bool hold_remaining_{false};
    // UNAVAILABLE arming answers this tick (see kMaxArmingUnavailablePerTick); reset per tick.
    int arming_unavailable_this_tick_{0};
};

} // namespace yuzu::server
