#include <yuzu/log_token.hpp>
#include "schedule_arming_check.hpp"
#include "command_outbox_delivery.hpp"

#include "audit_store.hpp"
#include "command_outbox_store.hpp"
#include "dispatch_zero_reach.hpp" // zero_reach_denial: the class of a chokepoint refusal (ADR-3011)
#include "execution_tracker.hpp"
#include "leader_elector.hpp" // kServerBackgroundLeaderLock, LeaderElector::epoch()
#include "schedule_arming_params.hpp" // decode_arming_parameters (sg10)
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: shared #2437 depth guard
#include "refusal_log_throttle.hpp" // RefusalLogThrottle: bounded log lines for repeated holds (#3678)

#include <yuzu/metrics.hpp>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <exception>
#include <limits>
#include <string>

namespace yuzu::server {

namespace {

int64_t now_epoch_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Decode the opaque producer-serialized payload the outbox round-trips: a JSON
// array of agent ids and a JSON object of scalar parameters (exactly what
// ScheduleRunner stores — `s.parameter_values` is already canonical JSON, and
// agent id lists are dumped as a JSON array). Returns false on malformed JSON so
// the caller fails the occurrence closed rather than dispatching with a
// silently-empty target/param set.
bool decode_payload(const OutboxCommand& c, std::vector<std::string>& agent_ids,
                    std::unordered_map<std::string, std::string>& params) {
    try {
        if (!c.agent_ids.empty()) {
            auto arr = nlohmann::json::parse(c.agent_ids);
            if (!arr.is_array())
                return false;
            for (const auto& e : arr) {
                if (!e.is_string())
                    return false;
                agent_ids.push_back(e.get<std::string>());
            }
        }
        if (!c.parameters.empty()) {
            auto obj = nlohmann::json::parse(c.parameters);
            if (!obj.is_object())
                return false;
            for (auto it = obj.begin(); it != obj.end(); ++it) {
                params[it.key()] = it.value().is_string() ? it.value().get<std::string>()
                                                          : it.value().dump();
            }
        }
    } catch (const nlohmann::json::exception&) {
        return false;
    }
    // sg10 / UP-1: a parameter key the agent would truncate (NUL / control byte / invalid UTF-8)
    // or a value with a NUL is a malformed payload, never a dispatch.
    return yuzu::server::parameters_well_formed(params);
}

} // namespace

CommandOutboxDelivery::CommandOutboxDelivery(Deps deps) : d_(std::move(deps)) {
    // R4 (#3678): the horizon can never exceed the constant that is static_asserted below the
    // agent dedup ring, and a non-positive value would dead-letter every redrive.
    d_.redelivery_horizon_commands =
        std::clamp<std::int64_t>(d_.redelivery_horizon_commands, 1,
                                 yuzu::kMaxOutboxRedeliveryHorizonCommands);

    // Post-merge review #4344 follow-up (MEDIUM finding 2, docs/observability-conventions.md):
    // pre-seed both `cause` values `yuzu_server_command_outbox_deliver_retry_cause_total` can
    // actually emit (see the increment call site below). Lazy-created-on-first-increment means a
    // single isolated incident never crosses `rate()>0`/`increase()>0` — the first sample IS the
    // incident, with no second sample in the window to diff against — so the alert this counter
    // backs (`YuzuGatewayRouteUnreadable`, docs/prometheus/yuzu-alerts.yml) would stay silent on
    // exactly the lone-incident case it exists to catch. Mirrors the desync/write-failed counter
    // pre-seed pattern in gateway_service_impl.cpp's constructor.
    if (d_.metrics) {
        d_.metrics->describe(
            "yuzu_server_command_outbox_deliver_retry_cause_total",
            "HA WS-4 4.2b Task D: additive breakdown, by `cause`, of the command outbox "
            "delivery loop's retry decision when a systemic per-tick gate degrades instead of "
            "answering - `containment_unreadable` (quarantine/containment read) or "
            "`route_unreadable` (GatewayRouteStore directory read) or `os_gate_unreadable` (#5294: "
            "agent presence read while a per-OS kill switch is OFF) or `target_resolution_failed` "
            "(#2673: the target list could not be read) or `secret_unavailable` (ADR-3011: the "
            "stored secret a secret-taking action names could not be read at send time) or "
            "`four_eyes_state_unknown` (the four-eyes state could not be read). Any "
            "cause reschedules the "
            "WHOLE occurrence with back-off, even when some sends already succeeded.",
            "counter");
        d_.metrics->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                            {{"cause", "containment_unreadable"}});
        d_.metrics->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                            {{"cause", "route_unreadable"}});
        d_.metrics->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                            {{"cause", "os_gate_unreadable"}});
        d_.metrics->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                            {{"cause", "target_resolution_failed"}});
        d_.metrics->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                            {{"cause", "secret_unavailable"}});
        d_.metrics->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                            {{"cause", "four_eyes_state_unknown"}});
        // #3678: pre-seed so the first dead-letter is a visible step from 0, not a series that
        // appears already at 1 (the lone-incident reason above).
        d_.metrics->describe(
            "yuzu_server_command_outbox_deliver_horizon_exceeded_total",
            "Outbox occurrences dead-lettered because a redrive would have re-sent a stable "
            "command_id after the dispatch count had advanced by the redelivery horizon "
            "(redelivery_horizon_exceeded) or the shared dispatch sequence had gone backwards "
            "(redelivery_sequence_regressed) (#3678): the agent's dedup ring may have evicted the "
            "id, so the send would re-execute. An earlier attempt may or may not have reached any "
            "agent.",
            "counter");
        d_.metrics->counter("yuzu_server_command_outbox_deliver_horizon_exceeded_total");
        d_.metrics->describe(
            "yuzu_server_command_outbox_deliver_hold_cause_total",
            "Pending outbox occurrences HELD (neither sent nor failed) because the redelivery "
            "retry-limit check (#3678) could not run, by `cause`: sequence_unwired (no reader wired; "
            "also ends the tick), sequence_unreadable (the dispatch counters could not be read; "
            "also ends the tick), or stamp_not_committed (the first-attempt stamp was fenced out, "
            "already set, or the store degraded). A held row is retried on the next tick.",
            "counter");
        for (const char* cause : {"sequence_unwired", "sequence_unreadable", "stamp_not_committed"})
            d_.metrics->counter("yuzu_server_command_outbox_deliver_hold_cause_total",
                                {{"cause", cause}});
        // json-dump-depth-guard fix: the bare
        // yuzu_server_command_outbox_deliver_decode_failed_total counter stays
        // unchanged (dashboards/alerts-in-waiting keep working), but it now
        // fires for two structurally different causes - pre-seed the labeled
        // companion the same way, for the same lone-incident reason above.
        d_.metrics->describe(
            "yuzu_server_command_outbox_deliver_decode_failed_cause_total",
            "Additive breakdown, by `cause`, of "
            "yuzu_server_command_outbox_deliver_decode_failed_total - "
            "payload_depth_exceeded (structurally valid JSON nested past kMcpMaxJsonDepth, "
            "never parsed/dumped) or payload_decode_failed (genuinely malformed payload).",
            "counter");
        d_.metrics->counter("yuzu_server_command_outbox_deliver_decode_failed_cause_total",
                            {{"cause", "payload_depth_exceeded"}});
        d_.metrics->counter("yuzu_server_command_outbox_deliver_decode_failed_cause_total",
                            {{"cause", "payload_decode_failed"}});
    }
}

void CommandOutboxDelivery::tick() {
    if (!d_.outbox || !d_.leader || !d_.dispatch_fn || !d_.resolve_caller)
        return;
    // Read the fenced epoch ONCE per tick. `nullopt` means this replica does not
    // currently hold leadership — the FencedLeaderOnly gate should have stopped
    // us, so this is a defensive bail (never dispatch, never mark) rather than a
    // reason to guess an epoch.
    const auto epoch = d_.leader->epoch();
    if (!epoch)
        return;
    const std::string lock = kServerBackgroundLeaderLock;

    auto pending = d_.outbox->list_pending(d_.max_per_tick);
    if (!pending) {
        // Typed degraded read (authoritative store) — never treated as "nothing
        // owed"; log + count and retry next tick.
        count("yuzu_server_command_outbox_deliver_degrade_total");
        spdlog::warn("command_outbox_delivery: list_pending degraded — deferring this tick");
        return;
    }
    hold_remaining_ = false;
    arming_unavailable_this_tick_ = 0;
    for (const auto& c : *pending) {
        if (hold_remaining_)
            break; // a systemic R4 hold (sequence unwired/unreadable) already logged once
        if (d_.should_stop && d_.should_stop()) {
            spdlog::info("command_outbox_delivery: tick stopping early on shutdown — "
                         "remaining occurrence(s) deferred");
            break;
        }
        try {
            deliver(c, lock, *epoch);
        } catch (const std::exception& e) {
            // A per-occurrence failure must not starve the rest. Treat an
            // unexpected throw as transient and reschedule (back-off) so the
            // occurrence is retried, not silently dropped — the stable
            // command_id keeps the eventual redelivery effectively-once.
            count("yuzu_server_command_outbox_deliver_errors_total");
            spdlog::error("command_outbox_delivery: deliver threw for occurrence '{}': {}",
                          c.occurrence_id, e.what());
            (void)d_.outbox->reschedule(c.occurrence_id, lock, *epoch, d_.retry_backoff);
        }
    }
}

void CommandOutboxDelivery::deliver(const OutboxCommand& c, const std::string& lock_name,
                                    std::int64_t epoch) {
    // 1. Re-authorize at SEND time — authority may have been revoked since
    //    enqueue. Fail-closed on an unset check. A denial is PERMANENT.
    // sg10: judged on the row's own parameters. Text that does not decode (or holds a malformed key) yields an
    // empty map here ONLY because that row is failed permanently by the depth/decode guards below
    // (`decode_payload` also refuses a malformed key) before any send; it never reaches a dispatch.
    const auto arming_params =
        decode_arming_parameters(c.parameters).value_or(std::unordered_map<std::string, std::string>{});
    std::expected<bool, std::string> arming{false};
    if (d_.arming_check)
        arming = d_.arming_check(c.principal, c.plugin, c.action, arming_params);
    if (!arming) {
        // Could not be determined (a transient auth-store fault): NOT a denial. Reschedule with
        // back-off; never mark the occurrence failed as "authority_denied".
        count("yuzu_server_command_outbox_deliver_arming_unavailable_total");
        // Stop asking once the arming read has failed repeatedly this tick (each ask can cost a
        // pooled-connection timeout on the shared tick thread); the rest stay pending.
        if (++arming_unavailable_this_tick_ >= kMaxArmingUnavailablePerTick)
            hold_remaining_ = true;
        spdlog::warn("command_outbox_delivery: occurrence '{}' arming check unavailable ({}); "
                     "rescheduling",
                     c.occurrence_id, ::yuzu::log_token(arming.error()));
        (void)d_.outbox->reschedule(c.occurrence_id, lock_name, epoch, d_.retry_backoff);
        return;
    }
    if (!*arming) {
        count("yuzu_server_command_outbox_deliver_denied_total");
        spdlog::warn("command_outbox_delivery: occurrence '{}' arming denied at delivery — "
                     "principal='{}' target={}.{}",
                     c.occurrence_id, c.principal, c.plugin, c.action);
        // CDX-P1-02: gate the exec-cancel + terminal audit on OWNING the mark
        // (same rule as the success path). A fenced-out (false) / degraded
        // (unexpected) mark_failed means the row stays pending for the true
        // leader — this replica must not cancel the exec row or audit a terminal
        // it did not own.
        //
        // governance sibling-sweep fix (security-guardian, BLOCKING): a
        // redriven occurrence (route_unreadable/containment_unreadable
        // rescheduling even when a PRIOR attempt reached agents with
        // outcome.sent>0, or a mark_sent_with_target degrade rolling a
        // genuine dispatch back) can reach THIS branch, on a later tick, for
        // an execution_id that already has real agent_exec_status
        // responses — route the cancel through decline_or_cancel_exec, and
        // say so in the audit detail (this is the ONLY audit row this
        // occurrence ever gets, unlike the sent==0 path, so it must not
        // misrepresent a genuinely-dispatched execution as "nothing ran").
        auto marked = d_.outbox->mark_failed(c.occurrence_id, lock_name, epoch, "authority_denied");
        if (marked.has_value() && *marked) {
            std::string detail = "authority_denied_at_delivery";
            if (d_.execution_tracker && !c.execution_id.empty()) {
                auto outcome = decline_or_cancel_exec(c.execution_id, c.principal,
                                                      c.occurrence_id, "authority_denied");
                // The shared mapping (kCancelFailed annotates too; #3844).
                detail += exec_not_cancelled_annotation(outcome);
            }
            audit(c, "denied", detail);
        }
        return;
    }

    // 1b. Four-eyes P2 (ADR-1009, owner ruling D2 A): while four-eyes is enforcing, an occurrence
    //     of a pair that changes a device is refused before any send, WHATEVER `approval_id` it
    //     carries (a `Ticket` is not in the chokepoint's admit set), and including a row queued
    //     before enforcement began. The refusal is PERMANENT and the row is marked failed with
    //     the typed cause; without this check the chokepoint refuses at send and the row settles
    //     as "no agents reached". `four_eyes_state_unknown` is not handled here: it falls through
    //     to the send, where the chokepoint refuses it without sending and the row is
    //     rescheduled with back-off (a failed read, retryable), like any retryable refusal. The mode
    //     is read again at the send, so a state that becomes readable and enforcing in between
    //     is refused there as `second_person_required`; step 5 settles that answer through the
    //     same `refuse_for_four_eyes`, never as "no agents reached".
    if (const auto four_eyes = ask_four_eyes(d_.four_eyes_refusal, c.plugin, c.action);
        four_eyes && *four_eyes == detail::DispatchDenialReason::SecondPersonRequired) {
        refuse_for_four_eyes(c, lock_name, epoch);
        return;
    }

    // #2437-class guard: depth-check the raw stored `parameters` text BEFORE
    // decode_payload() ever parses or, worse, dumps it. `c.parameters` is
    // sourced from ScheduleRunner's `parameter_values` (schedule CREATION is
    // already guarded, schedule_routes.cpp:94), but a row written before that
    // write-side guard shipped, or via any other write path that bypasses it,
    // still reaches this read path, and decode_payload()'s `.dump()` of a
    // non-string parameter value is unboundedly recursive. This tick processes
    // EVERY pending row on EVERY tick with no operator action in the loop at
    // all, so an unguarded poisoned row here would crash-loop this background
    // worker on every restart, not just fail once. Checked on the RAW text,
    // never on a parsed/re-dumped value (mirrors json_exceeds_depth's own
    // "never construct the deep tree" rationale, mcp_jsonrpc.hpp).
    //
    // Treated exactly like the decode-failure path immediately below (same
    // mark_failed/audit mechanism, same fencing/counting shape), so it looks
    // like a normal permanent failure to every other part of this file's state
    // machine. "payload_depth_exceeded" is a distinct reason (not lumped into
    // "payload_decode_failed") in the audit trail AND in the labeled
    // count_cause() companion counter below - both this branch and the
    // structurally identical generic-inventory fix
    // (gateway_service_impl.cpp's outcome="rejected_depth") reuse the SAME
    // bare counter (docs/user-manual/metrics.md documents it as "a malformed
    // row failed to decode", which a valid-but-too-deep payload is not) but
    // give the two causes a distinguishing label so an operator diagnosing
    // via the metric, not just the audit log, does not conflate them.
    if (!c.parameters.empty() &&
        mcp::json_exceeds_depth(c.parameters, mcp::kMcpMaxJsonDepth)) {
        count("yuzu_server_command_outbox_deliver_decode_failed_total");
        count_cause("yuzu_server_command_outbox_deliver_decode_failed_cause_total",
                    "payload_depth_exceeded");
        spdlog::error("command_outbox_delivery: occurrence '{}' (command_id={}) parameters "
                      "nested past the depth guard (max {}), marking failed: cannot be safely "
                      "parsed",
                      c.occurrence_id, c.command_id, mcp::kMcpMaxJsonDepth);
        // CDX-P1-02: own-the-mark gating, same as every other terminal path here.
        // Routed through decline_or_cancel_exec for the same reason as the
        // authority_denied branch above — see its own comment. A legacy row
        // written before this depth guard existed could, in principle,
        // reach this branch on a redrive after an old-binary dispatch; the
        // guard costs one indexed read on an already-rare path.
        auto marked =
            d_.outbox->mark_failed(c.occurrence_id, lock_name, epoch, "payload_depth_exceeded");
        if (marked.has_value() && *marked) {
            if (d_.execution_tracker && !c.execution_id.empty())
                decline_or_cancel_exec(c.execution_id, c.principal, c.occurrence_id,
                                       "payload_depth_exceeded");
            audit(c, "failure", "payload_depth_exceeded");
        }
        return;
    }

    // 2. Decode the opaque payload. A malformed row is a permanent failure —
    //    fail closed rather than dispatch with an empty target/param set.
    std::vector<std::string> agent_ids;
    std::unordered_map<std::string, std::string> params;
    if (!decode_payload(c, agent_ids, params)) {
        count("yuzu_server_command_outbox_deliver_decode_failed_total");
        count_cause("yuzu_server_command_outbox_deliver_decode_failed_cause_total",
                    "payload_decode_failed");
        spdlog::error("command_outbox_delivery: occurrence '{}' payload decode failed — "
                      "marking failed",
                      c.occurrence_id);
        // CDX-P1-02: own-the-mark gating, same as the denial + success paths.
        // Routed through decline_or_cancel_exec — see authority_denied's
        // comment above for why.
        auto marked =
            d_.outbox->mark_failed(c.occurrence_id, lock_name, epoch, "payload_decode_failed");
        if (marked.has_value() && *marked) {
            if (d_.execution_tracker && !c.execution_id.empty())
                decline_or_cancel_exec(c.execution_id, c.principal, c.occurrence_id,
                                       "payload_decode_failed");
            audit(c, "failure", "payload_decode_failed");
        }
        return;
    }

    // 2b. R4 (#3678) REDELIVERY HORIZON. Runs after authorization and decode (a denied or
    //     malformed row never reaches it) and BEFORE any send. Every branch that cannot prove
    //     the row is inside the horizon HOLDS it (return, no send, no reschedule): the next tick
    //     retries, and a held row can only be re-sent later, never sooner. An unwired or
    //     unreadable position is SYSTEMIC (every row would hold the same way), so it also ends
    //     the tick instead of repeating one pool lease and one log line per pending row.
    if (!d_.dispatch_seq_fn) {
        hold_row(c, "sequence_unwired", /*systemic=*/true);
        return;
    }
    const auto pos = d_.dispatch_seq_fn();
    if (!pos) {
        hold_row(c, "sequence_unreadable", /*systemic=*/true);
        return;
    }
    bool stamped_now = false; // this call wrote the stamp (no earlier attempt can have sent)
    if (!c.dispatch_seq_first_sent) {
        // First attempt: the stamp MUST commit before the send. Fenced out, already stamped by
        // another writer, or a store error all mean "not ours / unknown": hold, do not send.
        auto stamped = d_.outbox->stamp_first_send(c.occurrence_id, lock_name, epoch, pos->shared,
                                                   pos->unrecorded);
        if (!stamped.has_value() || !*stamped) {
            hold_row(c, "stamp_not_committed", /*systemic=*/false);
            return;
        }
        stamped_now = true;
    } else {
        const std::int64_t first_shared = *c.dispatch_seq_first_sent;
        // The shared sequence going BACKWARD (restore, lost-WAL failover) makes the elapsed count
        // unknowable, so it dead-letters like an exceeded horizon, under its own reason so an
        // operator can tell the two apart. Only the shared term is judged here: the local count
        // legitimately restarts at zero in a new process.
        const bool regressed = pos->shared < first_shared;
        // Same leadership term => same process => the two local counts are comparable, and the
        // reader's count can only have grown since the stamp. Any other case counts the reader's
        // WHOLE local count: a different term, a stamp row missing its companions, or a count that
        // went DOWN inside one epoch (impossible unless an epoch were ever reused, which the
        // elector documents as not covered; clamping that to zero would under-count).
        //
        // Charging the whole count is an OVER-count relative to the reader's own history (it
        // includes failures that predate the stamp), but it is NOT a bound on what was missed: a
        // previous process's unrecorded dispatches after the stamp are not in this process's count
        // at all, and a freshly started reader holds about zero. That is the under-count residual
        // documented in command_replay_horizon.hpp ("an earlier process lifetime").
        const bool same_term = c.dispatch_stamp_epoch && *c.dispatch_stamp_epoch == epoch &&
                               c.dispatch_unrecorded_first_sent &&
                               pos->unrecorded >= *c.dispatch_unrecorded_first_sent;
        const std::int64_t local =
            same_term ? std::max<std::int64_t>(0, pos->unrecorded - *c.dispatch_unrecorded_first_sent)
                      : pos->unrecorded;
        const std::int64_t shared_delta = regressed ? 0 : pos->shared - first_shared;
        // Saturating: an overflow must read as "far past the horizon", never wrap negative.
        const std::int64_t elapsed =
            local > std::numeric_limits<std::int64_t>::max() - shared_delta
                ? std::numeric_limits<std::int64_t>::max()
                : shared_delta + local;
        if (regressed || elapsed >= d_.redelivery_horizon_commands) {
            const char* reason =
                regressed ? "redelivery_sequence_regressed" : "redelivery_horizon_exceeded";
            auto marked = d_.outbox->mark_failed(c.occurrence_id, lock_name, epoch, reason);
            if (marked.has_value() && *marked) {
                count("yuzu_server_command_outbox_deliver_horizon_exceeded_total");
                spdlog::error("command_outbox_delivery: occurrence '{}' (command_id={}) "
                              "dead-lettered: {} (first_seq={} current_seq={} local_delta={} "
                              "same_term={} horizon={})",
                              c.occurrence_id, c.command_id, reason, first_shared, pos->shared,
                              local, same_term, d_.redelivery_horizon_commands);
                // NOT decline_or_cancel_exec: an earlier attempt may have reached agents and
                // their responses may still be arriving (see R4 in the header).
                audit(c, "failure",
                      std::string(reason) + " first_seq=" + std::to_string(first_shared) +
                          " current_seq=" + std::to_string(pos->shared) +
                          " local_delta=" + std::to_string(local) +
                          " horizon=" + std::to_string(d_.redelivery_horizon_commands) +
                          " execution_id=" + c.execution_id +
                          // An approval id is a bearer capability (approval_manager.cpp redacts it
                          // to 8 characters in its logs), so only that prefix is recorded here;
                          // the full id is on the approval's own audit rows.
                          " approval_id=" + c.approval_id.substr(0, 8) +
                          " (an earlier attempt may or may not have reached any agent; "
                          "redelivery refused to stay inside the agent dedup window)");
            }
            return;
        }
    }

    // 3. Re-resolve the caller from the stored principal (never a serialized
    //    DispatchCaller — #1398) and stamp the approval provenance the
    //    occurrence carries. THIS is the declared #1398 stamping site for
    //    outbox dispatch (dispatch_caller.hpp closed list).
    auto caller = d_.resolve_caller(c.principal);
    caller.approval_provenance =
        c.approval_id.empty() ? ApprovalProvenance::None : ApprovalProvenance::Ticket;

    // 4. Dispatch through the PLAIN confined path with the STABLE command_id
    //    (R1: no ADR-1007 concurrency claim — a re-drive of an already-delivered
    //    device is absorbed by the agent's command_id dedup).
    //
    //    ORDERING (PR-review, made explicit here): the wire send happens BEFORE
    //    the fenced `mark_sent` below — this loop does NOT claim-before-dispatch
    //    at the occurrence grain. A momentarily-stale leader that has not yet
    //    noticed a handover can therefore send the same command before either
    //    side's fenced write resolves. That double SEND is safe ONLY because of a
    //    CROSS-COMPONENT dependency: the agent's DURABLE command_id dedup (WS-0,
    //    ADR-2002 §6 receiver-idempotency) suppresses the re-execution and replays
    //    the original terminal outcome. Effectively-once is an end-to-end property
    //    of (this send) + (that dedup), not a property of this loop alone — do not
    //    "optimise" the fence away on the assumption the loop self-arbitrates.
    const auto outcome = d_.dispatch_fn(c.plugin, c.action, agent_ids, c.scope_expr, params,
                                        c.execution_id, caller, c.command_id);

    // #2673: this attempt's device list was not saved. If it could not announce itself either,
    // nothing else says the run's saved list (from an earlier attempt) is short, and the run
    // could finish `succeeded` without this attempt's devices. Store that BEFORE anything below
    // lets the run finish; if it cannot be stored, leave the occurrence pending (not finishable)
    // and re-drive it, exactly as a degraded mark does.
    const bool list_unsaved =
        outcome.targets_record_failed && d_.execution_tracker && !c.execution_id.empty();
    const bool unsaved_stored =
        !list_unsaved || d_.execution_tracker->mark_targets_incomplete(c.execution_id);

    // 5. A systemic transient gate/directory failure — a degraded containment
    //    read, OR (WS-4 4.2b Task D) a degraded gateway routing-directory read
    //    (`route_unreadable`), OR (#5294) a degraded presence read while a
    //    per-OS kill switch is OFF (`os_gate_unreadable`; refused before
    //    targeting, so `sent == 0` with no per-id data) — reschedules the WHOLE occurrence with back-off,
    //    leaving it pending.
    //
    //    Unlike the store consumers of this same flag (deployment_engine's
    //    `settle_claimed_batch`, policy_evaluator's `compute_delivered`, both of
    //    which must NOT treat it all-or-nothing), this reschedule is correct
    //    EVEN WHEN `outcome.sent > 0` — which `route_unreadable` permits and
    //    `containment_unreadable` does not (see
    //    `ConfinedDispatchOutcome::route_unreadable`). The re-drive re-sends the
    //    STABLE `c.command_id` (step 4), so a device already reached on this
    //    pass is suppressed by the agent's command_id dedup (WS-0) and its
    //    terminal outcome replayed — effectively-once holds. That is what lets
    //    this consumer honour ADR-2002 §7's "undeliverable command stays
    //    pending and is re-driven" for the directory-degraded devices without
    //    the double-EXECUTION a fresh command_id would cause. Do NOT "fix" this
    //    to gate on `sent == 0`: that would drop the directory-degraded devices
    //    instead of re-driving them.
    // #2673: a target list that could not be read reached nobody for a reason that can clear,
    // like the three below: re-drive it, never settle it as "no agents reached".
    //
    // ADR-3011: a chokepoint denial that is a failed READ (`zero_reach_denial(...).retryable`,
    // today `secret_unavailable` and the four-eyes `four_eyes_state_unknown`) is the same kind of
    // transient: the schedule's stored parameters name a secret the creator was allowed to name
    // at arming (`schedule_arming_permitted` judges the same escalated securable), and the store
    // being down at THIS tick says nothing about the occurrence. It is re-driven with back-off
    // until the secret can be read, never recorded as a missed occurrence. Like the other
    // unreadable-gate causes it has no time or attempts cap (#4167): the redelivery horizon
    // (#3678) bounds only a re-delivery after a possibly-sent attempt, and this attempt sent
    // nothing, so the R4 clear below resets the stamp. A permanent denial (an unknown
    // reference, a catalogue race) stays terminal below.
    const bool denial_retryable =
        outcome.denied && zero_reach_denial(outcome.denied->reason).retryable;
    if (outcome.containment_unreadable || outcome.route_unreadable ||
        outcome.os_gate_unreadable || (outcome.resolution_failed && outcome.sent == 0) ||
        denial_retryable) {
        // The existing unlabeled retry counter keeps firing for EITHER cause
        // (dashboards/alerts already key on it); the cause-labeled counter is
        // additive so a route-store degradation is separately countable
        // without redefining what the base counter means.
        count("yuzu_server_command_outbox_deliver_retry_total");
        if (d_.metrics)
            d_.metrics
                ->counter("yuzu_server_command_outbox_deliver_retry_cause_total",
                         {{"cause", outcome.containment_unreadable ? "containment_unreadable"
                                    : outcome.route_unreadable        ? "route_unreadable"
                                    : outcome.os_gate_unreadable
                                        ? "os_gate_unreadable"
                                    : denial_retryable
                                        ? std::string(detail::to_string(outcome.denied->reason))
                                        : "target_resolution_failed"}})
                .increment();
        // The retryable denial is named by its own reason token (a closed set), never by one
        // cause: today it is a secret that could not be read or the four-eyes state.
        const std::string why =
            outcome.containment_unreadable ? "containment unreadable"
            : outcome.route_unreadable     ? "gateway route directory unreadable"
            : outcome.resolution_failed    ? "target list unreadable"
            : denial_retryable
                ? "dispatch denied, retryable (" +
                      std::string(detail::to_string(outcome.denied->reason)) + ")"
                : "agent presence unreadable (per-OS kill switch set)";
        spdlog::warn("command_outbox_delivery: occurrence '{}' {} — rescheduling",
                     c.occurrence_id, why);
        // R4 (#3678): when THIS call wrote the stamp and the attempt provably reached no agent
        // (`sent == 0`), no earlier attempt can have sent either, so the stamp guards nothing:
        // clear it in the same fenced write and let the next attempt re-stamp. Otherwise a row
        // held back only by an unreadable gate would age toward a dead-letter without ever having
        // been sent. NEVER clear a stamp that predates this call (an earlier attempt, such as a
        // rolled-back bookkeeping write, may really have sent). A concurrent send by a stale
        // ex-leader inside this window is the documented stale-replica gap, not excluded by this clear.
        (void)d_.outbox->reschedule(c.occurrence_id, lock_name, epoch, d_.retry_backoff,
                                    /*clear_first_send_stamp=*/stamped_now && outcome.sent == 0);
        return;
    }

    // Four-eyes P2: the chokepoint read the mode again at the send and refused the pair as
    // needing a second person (the pre-send check above read it unreadable, or not enforcing,
    // and it changed in between, or the seam is unwired and asked nothing). Nothing was sent:
    // settle it as the four-eyes refusal, exactly as step 1b does, never as "no agents reached".
    if (outcome.sent == 0 && outcome.denied &&
        outcome.denied->reason == detail::DispatchDenialReason::SecondPersonRequired) {
        refuse_for_four_eyes(c, lock_name, epoch);
        return;
    }

    // 6. Terminal (fire-and-advance): mark sent FIRST, because the fenced claim
    //    decides whether WE own this delivery's bookkeeping. The wire send already
    //    happened (step 4). A missed occurrence (sent==0) is still recorded and
    //    skipped, never spun into a backlog.
    //    - degraded mark → row stays pending, re-drive next tick; don't finalize/
    //      count/audit here (the re-send is dedup-absorbed).
    //    - fenced out / already terminal → the TRUE leader owns finalize+count+
    //      audit; doing it here too would double-count one logical delivery (C-5).
    //
    //    #4982 round 3: a genuine dispatch (`outcome.sent > 0`, with an
    //    execution row to bookkeep) uses the ATOMIC
    //    `CommandOutboxStore::mark_sent_with_target` — the sent-transition and
    //    the real `agents_targeted` count commit in ONE transaction, closing a
    //    race where a reaper pass could observe `state='sent'` with
    //    `agents_targeted` still 0 (two separate autocommit statements, one
    //    committed and one not yet) and force-cancel a live, still-executing
    //    command with no kill RPC ever sent (see that method's own doc
    //    comment). Every other case — `sent==0`, or no execution row to
    //    bookkeep at all — keeps the plain autocommit `mark_sent`. This
    //    occurrence's CURRENT dispatch attempt reached no agents, but it is
    //    NOT necessarily true that the execution_id has never had a live
    //    agent execution — a sent>0 attempt whose OWN
    //    mark_sent_with_target then degraded rolls the whole transaction
    //    back (occurrence stays pending, re-driven here), so a redrive CAN
    //    reach sent==0 for an execution_id that already has real
    //    agent_exec_status responses from that earlier attempt (governance
    //    Gate 4 fix, unhappy-path). The `mark_cancelled` call below now
    //    checks for exactly that case first — see its own comment. An early
    //    reaper cancel racing a GENUINE no-agents-ever-reached case is still
    //    harmless (both converge on `cancelled`; `mark_cancelled`'s
    //    own terminal-exclusion guard makes a second cancel a clean, event-
    //    free no-op).
    if (!unsaved_stored) {
        count("yuzu_server_command_outbox_deliver_degrade_total");
        spdlog::warn("command_outbox_delivery: occurrence '{}' — could not store that its device "
                     "list is incomplete; will re-drive",
                     c.occurrence_id);
        return;
    }
    const bool bookkeep_target = d_.execution_tracker && !c.execution_id.empty();
    bool owns_delivery = false;
    if (bookkeep_target && outcome.sent > 0) {
        auto marked = d_.outbox->mark_sent_with_target(c.occurrence_id, lock_name, epoch,
                                                       c.execution_id, outcome.sent);
        if (!marked.has_value()) {
            count("yuzu_server_command_outbox_deliver_degrade_total");
            spdlog::warn("command_outbox_delivery: mark_sent_with_target degraded for "
                         "occurrence '{}' — will re-drive",
                         c.occurrence_id);
            return;
        }
        owns_delivery = *marked;
        if (owns_delivery) // #2673: every reply may already be in; only a recount finishes it
            d_.execution_tracker->refresh_counts(c.execution_id);
    } else {
        auto marked = d_.outbox->mark_sent(c.occurrence_id, lock_name, epoch);
        if (!marked.has_value()) {
            count("yuzu_server_command_outbox_deliver_degrade_total");
            spdlog::warn("command_outbox_delivery: mark_sent degraded for occurrence '{}' — "
                         "will re-drive",
                         c.occurrence_id);
            return;
        }
        owns_delivery = *marked;
        if (owns_delivery && bookkeep_target) {
            // sent==0: no agents reached — cancel the (fire-time-created)
            // execution row so it doesn't idle to the materialise timeout.
            //
            // governance Gate 4 fix (unhappy-path, BLOCKING, independently
            // discovered second path to the Gate 2 false-cancel class): the
            // comment above this branch ("a sent==0 occurrence never had a
            // live agent execution to falsely kill") was true before round
            // 3's atomic mark_sent_with_target existed, but round 3 itself
            // broke it — a genuine sent>0 dispatch whose bookkeeping write
            // then fails rolls the WHOLE transaction back (occurrence stays
            // pending, re-driven next tick); if reachability drops to zero
            // by the time of the re-drive, THIS branch runs for an
            // occurrence whose execution_id may already carry real
            // agent_exec_status responses from the earlier, genuinely-
            // dispatched attempt. mark_cancelled's own guard checks only
            // terminal-status exclusion — it has no agent-response
            // equivalent of the stuck-reap sweep's
            // kNoAgentResponseExistsClause (correctly so: the OPERATOR-
            // initiated cancel route also calls mark_cancelled, and an
            // operator must still be able to cancel an execution with
            // partial responses — that exclusion belongs here, at this
            // automatic-redrive call site, not inside mark_cancelled
            // itself). Mirror the sweep's own philosophy: a degraded check
            // declines toward NOT cancelling (leaving the row wedged is
            // strictly safer than falsely cancelling it; the stuck-reap
            // sweep's own exclusion then correctly leaves it alone forever
            // once it sees the same response row). Now the shared chokepoint
            // (governance sibling-sweep consolidation) every other automatic
            // cancel site in this file also routes through.
            decline_or_cancel_exec(c.execution_id, c.principal, c.occurrence_id, "sent==0");
        }
    }
    if (!owns_delivery)
        return; // fenced out or already terminal — not ours to finalize/count/audit

    // 7. We own this delivery — count and audit exactly once. sent==0 (no
    //    agents reachable right now) is a DISTINCT outcome from a real
    //    delivery — a separate counter so the delivered SLI is not inflated by
    //    no-agent misses (C-1).
    if (outcome.sent > 0) {
        count("yuzu_server_command_outbox_delivered_total");
        spdlog::info("command_outbox_delivery: delivered occurrence '{}' — command_id={} "
                     "execution_id={} agents={}",
                     c.occurrence_id, c.command_id, c.execution_id, outcome.sent);
        audit(c, "success",
              "sent=" + std::to_string(outcome.sent) + " command_id=" + c.command_id +
                  " execution_id=" + c.execution_id);
    } else {
        count("yuzu_server_command_outbox_deliver_no_agents_total");
        // A PERMANENT chokepoint denial (ADR-3011: an unknown secret reference, a catalogue race)
        // reached nobody for a reason that will not clear: it names its own token after the
        // `no_agents_reached` prefix, so a reader of the row can tell it from an offline fleet.
        const std::string denial_token =
            outcome.denied ? " reason=" + std::string(detail::to_string(outcome.denied->reason))
                           : std::string{};
        spdlog::info("command_outbox_delivery: occurrence '{}' reached no agents{} (command_id={} "
                     "execution_id={}) — recorded and skipped (fire-and-advance)",
                     c.occurrence_id, denial_token, c.command_id, c.execution_id);
        audit(c, "failure",
              "no_agents_reached" + denial_token + " command_id=" + c.command_id +
                  " execution_id=" + c.execution_id);
    }
}

std::string CommandOutboxDelivery::exec_not_cancelled_annotation(ExecCancelOutcome outcome) {
    // governance Gate 8 re-review (unhappy-path + cpp-safety, SHOULD): kCancelFailed annotates
    // too: a terminal audit row is the ONLY compliance evidence such an occurrence gets, and a
    // bare row would misrepresent an unconfirmed cancel as a clean one. #3844: kCancelFailed
    // means NOT CONFIRMED, not "still running"; docs/user-manual/audit-log.md says how to read
    // the token. switch, no `default:` (cpp-safety, PR #5226 review round 2): -Werror=switch
    // makes a future ExecCancelOutcome a BUILD FAILURE here, never an unannotated pass-through.
    switch (outcome) {
    case ExecCancelOutcome::kDeclinedHasResponse:
    case ExecCancelOutcome::kDeclinedDegraded:
        return " exec_not_cancelled=prior_agent_response_or_degraded";
    case ExecCancelOutcome::kCancelFailed:
        return " exec_not_cancelled=mark_cancelled_failed";
    case ExecCancelOutcome::kAlreadyTerminal:
    case ExecCancelOutcome::kCancelled:
        // The row reached its end state (by this call or another writer): no annotation.
        return {};
    }
    return {};
}

void CommandOutboxDelivery::refuse_for_four_eyes(const OutboxCommand& c,
                                                 const std::string& lock_name,
                                                 std::int64_t epoch) {
    // Own-the-mark gating and the exec cancel route, as on every terminal path here. A
    // redriven occurrence can carry an execution an earlier attempt reached, so the audit row
    // names a cancel that did not happen (the authority_denied branch's rule).
    const std::string cause(kFourEyesScheduleRefused);
    auto marked = d_.outbox->mark_failed(c.occurrence_id, lock_name, epoch, cause);
    if (marked.has_value() && *marked) {
        // Counted and logged only when this call settled the row, so a failed mark that the next
        // redelivery retries is counted once, not once per attempt.
        count_four_eyes_automation_refusal(d_.metrics, "schedule_delivery",
                                           detail::DispatchDenialReason::SecondPersonRequired);
        spdlog::warn("command_outbox_delivery: occurrence '{}' refused: four-eyes is enforcing "
                     "and {}.{} needs a second person",
                     c.occurrence_id, c.plugin, c.action);
        // The reason token as the workflow and deployment rows carry it, so one search matches all.
        std::string detail = cause + " reason=second_person_required";
        if (d_.execution_tracker && !c.execution_id.empty())
            detail += exec_not_cancelled_annotation(
                decline_or_cancel_exec(c.execution_id, c.principal, c.occurrence_id, cause));
        audit(c, "denied", detail);
    } else if (!marked.has_value()) {
        // Not settled: the row stays pending, nothing is sent, and the next redelivery refuses it
        // again while four-eyes is enforcing.
        spdlog::warn("command_outbox_delivery: occurrence '{}' refused for four-eyes, but marking "
                     "it failed did not succeed; retrying on the next delivery",
                     c.occurrence_id);
    }
}

CommandOutboxDelivery::ExecCancelOutcome CommandOutboxDelivery::decline_or_cancel_exec(
    const std::string& execution_id, const std::string& principal,
    const std::string& occurrence_id, std::string_view context) {
    auto statuses = d_.execution_tracker->get_agent_statuses_checked(execution_id);
    if (!statuses.has_value()) {
        spdlog::warn("command_outbox_delivery: agent_exec_status check degraded for "
                     "execution_id={} occurrence='{}' ({}) — declining to cancel this tick, "
                     "will retry on a later pass",
                     execution_id, occurrence_id, context);
        return ExecCancelOutcome::kDeclinedDegraded;
    }
    if (!statuses->empty()) {
        spdlog::warn(
            "command_outbox_delivery: occurrence='{}' reached '{}' but execution_id={} already "
            "has {} real agent response(s) from an earlier dispatch attempt — NOT cancelling "
            "(a genuinely-dispatched execution must never be force-cancelled on a later tick's "
            "terminal failure)",
            occurrence_id, context, execution_id, statuses->size());
        return ExecCancelOutcome::kDeclinedHasResponse;
    }
    const auto result = d_.execution_tracker->mark_cancelled_checked(execution_id, principal);
    // Doomgoose PR #5226 review round 2 (cpp-safety fix-round SHOULD): switch,
    // no `default:` — `-Werror=switch` (#3109 precedent, server_core's own
    // meson.build) then makes a future 4th MarkCancelledOutcome a BUILD
    // FAILURE here, never a silent fallthrough to kCancelled (which would
    // misreport an unhandled outcome as a clean success).
    switch (result) {
    case ExecutionTracker::MarkCancelledOutcome::kNoOp:
        // Distinct from a real failure — some other terminal writer (an
        // operator cancel, the stuck-reap sweep, a different occurrence's
        // own cancel of the same execution_id) got there first between our
        // agent_exec_status check above and this call. The row is already
        // in the end state we wanted; nothing failed, so this must not log
        // as an error or count as a bookkeeping failure.
        spdlog::info("command_outbox_delivery: execution_id={} occurrence='{}' ({}) was already "
                     "terminal by the time of the cancel — nothing to do",
                     execution_id, occurrence_id, context);
        return ExecCancelOutcome::kAlreadyTerminal;
    case ExecutionTracker::MarkCancelledOutcome::kFailed:
        spdlog::error("command_outbox_delivery: mark_cancelled failed for execution_id={} "
                      "occurrence='{}' ({}) — the cancel is not confirmed and may have been "
                      "stored; check the execution's status",
                      execution_id, occurrence_id, context);
        if (d_.metrics)
            d_.metrics
                ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                         {{"op", "mark_cancelled"}, {"surface", "outbox"}})
                .increment();
        return ExecCancelOutcome::kCancelFailed;
    case ExecutionTracker::MarkCancelledOutcome::kCancelled:
        return ExecCancelOutcome::kCancelled;
    }
    return ExecCancelOutcome::kCancelled; // unreachable; silences -Wreturn-type on some compilers
}

void CommandOutboxDelivery::hold_row(const OutboxCommand& c, const char* cause, bool systemic) {
    // The base degrade counter keeps counting every hold (dashboards key on it); the
    // cause-labelled companion separates an unreadable position from a stamp that did not commit.
    // The COUNTERS are never throttled (they are the evidence); only the human-readable line is,
    // because a sustained hold repeats it every tick (about 17,000 times a day for one cause).
    count("yuzu_server_command_outbox_deliver_degrade_total");
    count_cause("yuzu_server_command_outbox_deliver_hold_cause_total", cause);
    static RefusalLogThrottle hold_log_throttle;
    const bool loud = hold_log_throttle.should_warn(cause);
    if (systemic) {
        // The caller stops iterating after this row, so it is once per tick at most.
        hold_remaining_ = true;
        if (loud)
            spdlog::error("command_outbox_delivery: redelivery horizon cannot be enforced ({}); "
                          "holding this and every remaining pending occurrence this tick, first "
                          "occurrence '{}' (nothing is sent or failed; retried next tick; at most "
                          "one such line per minute per cause)",
                          cause, c.occurrence_id);
    } else if (loud) {
        spdlog::warn("command_outbox_delivery: occurrence '{}' held: {} (at most one such line "
                     "per minute per cause)",
                     c.occurrence_id, cause);
    }
}

void CommandOutboxDelivery::audit(const OutboxCommand& c, const std::string& result,
                                  const std::string& detail) {
    if (!d_.audit_store)
        return;
    AuditEvent ev;
    ev.timestamp = now_epoch_seconds();
    ev.principal = c.principal;
    ev.action = "command.outbox_delivered";
    ev.target_type = "command";
    ev.target_id = c.command_id.empty() ? c.occurrence_id : c.command_id;
    ev.result = result;
    ev.detail = "source=" + c.source + " occurrence_id=" + c.occurrence_id + " plugin=" +
                c.plugin + " action=" + c.action + " " + detail;
    // audit_store.hpp's log() is FAIL-HARD: it returns false when the compliance
    // row did not persist. This is the delivery loop's ONE audit write and the
    // whole point of the two-stage `command.outbox_delivered` verb, so a dropped
    // write must be observable — a background loop has no 503 to return (unlike
    // the REST `Sec-Audit-Failed` / MCP `audit_persisted:false` callers), so
    // surface it via a counter + a warn line rather than swallowing the signal.
    if (!d_.audit_store->log(ev)) {
        count("yuzu_server_command_outbox_audit_failed_total");
        spdlog::warn("command_outbox_delivery: audit persist FAILED for occurrence '{}' "
                     "(command_id={} result={}) — compliance row not recorded",
                     c.occurrence_id, c.command_id, result);
    }
}

void CommandOutboxDelivery::count(const char* name) {
    if (d_.metrics)
        d_.metrics->counter(name).increment();
}

void CommandOutboxDelivery::count_cause(const char* name, const char* cause) {
    if (d_.metrics)
        d_.metrics->counter(name, {{"cause", cause}}).increment();
}

} // namespace yuzu::server
