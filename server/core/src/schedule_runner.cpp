#include <yuzu/log_token.hpp>
#include "schedule_arming_check.hpp"
#include "schedule_runner.hpp"

#include "dispatch_target_shape.hpp" // kBroadcastScope (#2500)

#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "execution_tracker.hpp"
#include "instruction_store.hpp"
#include "on_behalf_guard.hpp" // onbehalf::sanitize_for_log
#include "refusal_log_throttle.hpp"
#include "schedule_arming_params.hpp" // decode_arming_parameters
#include "schedule_engine.hpp"
#include "schedule_params_parsers.hpp"

#include <yuzu/metrics.hpp>

#include <unordered_set>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <tuple>

namespace yuzu::server {

namespace {

// The outbox occurrence key and the `consumed_by` evidence of the tickets that settle it:
// ONE definition so the two can never drift.
std::string occurrence_key(const InstructionSchedule& s) {
    return s.id + ":" + std::to_string(s.next_execution_at);
}

// The audit row's timestamp is the ONE process-clock read in this file. No approval
// decision depends on a clock any more (#6096): a ticket is eligible while its
// `consumed_at` is 0 and is retired by a guarded database transition after it settles an
// occurrence, or when the person check refuses it (ApprovalManager::retire_schedule_tickets).
int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

ScheduleRunner::ScheduleRunner(Deps deps) : d_(std::move(deps)) {}

void ScheduleRunner::tick() {
    if (!d_.schedule_engine || !d_.instruction_store || !d_.enqueue_fn)
        return;

    arming_unavailable_this_tick_ = 0;
    auto due_res = d_.schedule_engine->evaluate_due_checked();
    if (!due_res) {
        // A failed read is NOT "nothing due": leave the holds and the gauge exactly as they were.
        spdlog::warn("schedule_runner: due read failed ({}); holds left as they were", due_res.error());
        return;
    }
    auto due = std::move(*due_res);
    const std::int64_t now = now_secs();
    // Forget holds for schedules that are no longer due (fired, deleted, disabled) or have lapsed.
    // A hold ending more than kArmingHoldSeconds from now was set before the clock stepped back:
    // it is forgotten too, so a backward step cannot stretch a hold past its own length. Both
    // holds are kArmingHoldSeconds long; a hold given another length needs its own limit here.
    if (!arming_held_until_.empty() || !four_eyes_held_until_.empty()) {
        std::unordered_set<std::string> due_ids;
        for (const auto& s : due)
            due_ids.insert(s.id);
        for (auto* held : {&arming_held_until_, &four_eyes_held_until_}) {
            for (auto it = held->begin(); it != held->end();) {
                if (it->second <= now || it->second - now > kArmingHoldSeconds ||
                    !due_ids.contains(it->first))
                    it = held->erase(it);
                else
                    ++it;
            }
        }
    }
    // Start after the last schedule asked unavailable (round-robin), so a lapsed hold at the head
    // cannot keep pre-empting the tail.
    if (!arming_cursor_.empty()) {
        const auto pos = std::find_if(due.begin(), due.end(),
                                      [&](const InstructionSchedule& s) { return s.id == arming_cursor_; });
        if (pos != due.end())
            std::rotate(due.begin(), std::next(pos), due.end());
        else
            arming_cursor_.clear();
    }
    bool cap_hit = false;
    for (const auto& s : due) {
        // A schedule held on an UNAVAILABLE arming answer is skipped WITHOUT asking and WITHOUT
        // counting against the cap: the schedules behind it must still get their turn.
        if (const auto h = arming_held_until_.find(s.id); h != arming_held_until_.end()) {
            count("yuzu_schedule_arming_deferred_total");
            continue;
        }
        // A schedule held on an UNKNOWN four-eyes state is skipped the same way, until its hold
        // lapses: no definition read, no arming check, no log line and no count each tick.
        if (four_eyes_held_until_.contains(s.id))
            continue;
        // The arming read is evidently failing: stop spending the shared tick thread on it. The
        // rest stay due and the cursor resumes after the last one asked.
        if (arming_unavailable_this_tick_ >= kMaxArmingUnavailablePerTick) {
            spdlog::warn("schedule_runner: {} arming checks unavailable this tick - remaining "
                         "due schedule(s) deferred to the next tick",
                         arming_unavailable_this_tick_);
            cap_hit = true;
            break;
        }
        // #3495: bounds how many MORE schedules a single tick() call fires
        // once shutdown begins — a schedule already firing below still
        // completes cleanly, this only stops the next one from starting.
        if (d_.should_stop && d_.should_stop()) {
            spdlog::info("schedule_runner: tick stopping early on shutdown - "
                         "remaining schedule(s) deferred");
            break;
        }
        // Contain per-schedule failures: one malformed schedule/definition
        // must not stop the remaining due schedules from firing this tick.
        try {
            fire(s);
        } catch (const std::exception& e) {
            count("yuzu_schedule_fire_failures_total");
            spdlog::error("schedule_runner: fire threw for schedule '{}' (id={}): {}", s.name,
                          s.id, e.what());
            // Advance anyway — a schedule whose fire path always throws must
            // not re-fire every tick forever (fire-and-advance discipline).
            d_.schedule_engine->advance_schedule(s.id);
        }
    }
    if (!cap_hit)
        arming_cursor_.clear(); // a full pass: start from the head again
    // How much scheduled work is parked on the arming hold right now (0 when nothing is).
    if (d_.metrics) {
        d_.metrics->gauge("yuzu_schedule_due_held").set(static_cast<double>(arming_held_until_.size()));
    }
}

void ScheduleRunner::on_demoted() {
    arming_held_until_.clear();
    four_eyes_held_until_.clear();
    arming_cursor_.clear();
    if (d_.metrics)
        d_.metrics->gauge("yuzu_schedule_due_held").set(0.0);
}

std::int64_t ScheduleRunner::now_secs() const {
    return d_.now_epoch_fn ? d_.now_epoch_fn() : now_epoch();
}

void ScheduleRunner::fire(const InstructionSchedule& s) {
    auto def_result = d_.instruction_store->get_definition(s.definition_id);
    if (!def_result) {
        // ADR-0058: a genuine DB error (Postgres blip) — distinguished from
        // "unknown" (id doesn't exist) below so an operator doesn't mistake a
        // transient infrastructure issue for a stale/deleted schedule reference.
        // Do NOT advance: a store-unavailable attempt is not a completed
        // occurrence — advancing would permanently consume this schedule's due
        // slot on a transient failure. Leaving it un-advanced means evaluate_due()
        // returns it again next tick, matching PolicyEvaluator::dispatch_due's
        // throttle-restore-on-store-unavailable fix (gov Gate 3 sibling finding).
        count("yuzu_schedule_fire_failures_total");
        spdlog::warn("schedule_runner: schedule '{}' (id={}) instruction store read failed for "
                     "'{}' — retrying next tick",
                     s.name, s.id, s.definition_id);
        audit(s, "instruction.schedule_fired", "failure",
              "definition_store_unavailable schedule_id=" + s.id);
        return;
    }
    if (!*def_result || !(*def_result)->enabled) {
        count("yuzu_schedule_fire_failures_total");
        spdlog::warn("schedule_runner: schedule '{}' (id={}) references {} definition '{}' — "
                     "occurrence skipped",
                     s.name, s.id, *def_result ? "disabled" : "unknown", s.definition_id);
        audit(s, "instruction.schedule_fired", "failure",
              std::string(*def_result ? "definition_disabled" : "definition_unknown") +
                  " schedule_id=" + s.id);
        d_.schedule_engine->advance_schedule(s.id);
        return;
    }
    const auto& def = **def_result;

    // D7 (PLAN-003): re-verify the arming principal BEFORE the
    // approval/direct branch below, so BOTH arms are covered — a check
    // placed only inside fire_with_approval would let every
    // approval_mode == "auto" schedule dispatch under stale authority.
    // Fail-closed: an unset callback (p14 not wired yet, or a deliberate
    // lockdown) denies the fire exactly like an explicit `false`. Always
    // advance so a permanently-denied schedule cannot spin retrying every
    // tick forever.
    // sg10: the arming check judges the schedule's own stored parameters (a parameter-escalated
    // securable, e.g. patch_connectivity + `targets`, is the arming principal's to hold). Stored
    // parameters that do not decode are a DENIAL (never a hold): authority is never decided on a
    // guess, and the check is not asked at all.
    const auto arming_params = decode_arming_parameters(s.parameter_values);
    std::expected<bool, std::string> arming{false};
    if (d_.arming_check && arming_params)
        arming = d_.arming_check(s.created_by, def.plugin, def.action, *arming_params);
    if (arming)
        arming_held_until_.erase(s.id); // any definitive answer ends the hold
    if (!arming) {
        // The answer could not be determined (a transient auth-store fault): NOT a denial. HOLD
        // without advancing, so the schedule is evaluated again on the next tick and the
        // occurrence is not lost.
        count("yuzu_schedule_arming_unavailable_total");
        ++arming_unavailable_this_tick_;
        arming_held_until_[s.id] = now_secs() + kArmingHoldSeconds;
        arming_cursor_ = s.id;
        spdlog::warn("schedule_runner: schedule '{}' (id={}) arming check unavailable ({}); "
                     "holding, not advancing",
                     s.name, s.id, ::yuzu::log_token(arming.error()));
        return;
    }
    if (!*arming) {
        count("yuzu_schedule_arming_denied_total");
        spdlog::warn("schedule_runner: schedule '{}' (id={}) arming check denied — "
                     "principal='{}' target={}.{}",
                     s.name, s.id, s.created_by, def.plugin, def.action);
        audit(s, "instruction.schedule_fired", "denied",
              std::string(arming_params ? "arming_check_denied" : "arming_parameters_undecodable") +
                  " schedule_id=" + s.id + " principal=" + s.created_by +
                  " plugin=" + def.plugin + " action=" + def.action);
        d_.schedule_engine->advance_schedule(s.id);
        return;
    }

    // Four-eyes P2 (ADR-1009, owner ruling D2 A): while four-eyes is enforcing, a schedule of a
    // pair that changes a device is refused here, whatever its approval mode, before an approval
    // is submitted, an execution row is created or an outbox row is queued. The chokepoint would
    // refuse it at delivery anyway; refusing here records a typed answer instead of an occurrence
    // that reached no agent. The schedule advances, as for an arming denial, so it does not spin.
    // While the four-eyes state is unknown nothing is advanced: the schedule is held for
    // kArmingHoldSeconds (its own hold, not the arming one: the arming gauge and alert point at the
    // auth store) and asked again once the hold lapses, so it fires at the first ask after the
    // state reads again. Without the hold every tick re-read the definition and re-ran the arming
    // check for each such schedule.
    if (const auto four_eyes = ask_four_eyes(d_.four_eyes_refusal, def.plugin, def.action)) {
        count_four_eyes_automation_refusal(d_.metrics, "schedule", *four_eyes);
        if (*four_eyes == detail::DispatchDenialReason::FourEyesStateUnknown) {
            four_eyes_held_until_[s.id] = now_secs() + kArmingHoldSeconds;
            spdlog::warn("schedule_runner: schedule '{}' (id={}) not fired: four-eyes state "
                         "unknown for {}.{}; held, asked again in {} s",
                         s.name, s.id, def.plugin, def.action, kArmingHoldSeconds);
            return;
        }
        spdlog::warn("schedule_runner: schedule '{}' (id={}) refused: four-eyes is enforcing and "
                     "{}.{} needs a second person",
                     s.name, s.id, def.plugin, def.action);
        audit(s, "instruction.schedule_fired", "denied",
              std::string(kFourEyesScheduleRefused) + " reason=second_person_required" +
                  " schedule_id=" + s.id + " plugin=" + def.plugin + " action=" + def.action);
        d_.schedule_engine->advance_schedule(s.id);
        return;
    }

    // Approval gate — mirrors the interactive execute path: "auto" dispatches
    // directly, everything else (always / role-gated / unknown) requires an
    // approval ticket. There is no operator session here, so role-gated
    // cannot be bypassed and fails closed to require-approval.
    const bool needs_approval = s.requires_approval || def.approval_mode != "auto";
    if (needs_approval) {
        // #1398 (Gate 5 chaos-injector finding, LOW): checks is_open(), not
        // pointer-nullness. `d_.approval_manager` is a non-owning pointer set
        // once at server construction and stays non-null for the process
        // lifetime regardless of whether its internal migration later fails
        // (ApprovalManager::create_tables() sets its OWN db_ to nullptr on a
        // failed migration, never this pointer) — so the old `!d_.
        // approval_manager` check could never fire on a migration-closed
        // store, and this diagnostic branch's more specific audit/log
        // message never ran for that case. Net security effect was
        // unchanged either way (fire_with_approval's own query()/submit()
        // calls already fail closed on a closed store), but this is the
        // actually-reachable check for it.
        if (!d_.approval_manager || !d_.approval_manager->is_open()) {
            // Fail closed: never dispatch an approval-gated instruction
            // without the gate. Advance so the schedule doesn't spin.
            count("yuzu_schedule_fire_failures_total");
            spdlog::error("schedule_runner: schedule '{}' (id={}) requires approval but no "
                          "approval manager is wired — occurrence skipped",
                          s.name, s.id);
            audit(s, "instruction.schedule_fired", "failure",
                  "approval_gate_unavailable schedule_id=" + s.id);
            d_.schedule_engine->advance_schedule(s.id);
            return;
        }
        if (fire_with_approval(s, def.plugin, def.action))
            d_.schedule_engine->advance_schedule(s.id);
        return; // pending → stays due, re-checked next tick
    }

    // WS-3 3.3: enqueue a durable occurrence instead of dispatching inline. Only
    // advance on a durable enqueue — a degraded/fenced-out enqueue leaves the
    // schedule due so it retries next tick, and the stable occurrence key makes
    // the retry idempotent (matching the store-unavailable no-advance posture of
    // the get_definition path above).
    if (enqueue_occurrence(s, def.plugin, def.action, /*approval_id=*/"", std::nullopt))
        d_.schedule_engine->advance_schedule(s.id);
}

bool ScheduleRunner::fire_with_approval(const InstructionSchedule& s, const std::string& plugin,
                                        const std::string& action) {
    // #1398 hardening (governance Gate 4 unhappy-path CRITICAL finding,
    // then re-hardened by security-guardian's re-review): the definition
    // this schedule fires can be MUTATED (PUT /api/instructions/{id}, gated
    // only on InstructionDefinition:Write) between a ticket's approval and
    // this schedule's next tick — `fire()` re-fetches `def` fresh every
    // time, so `plugin`/`action` here may be DIFFERENT from what was
    // actually reviewed when the ticket below was approved. Comparing
    // against `a.target_plugin`/`a.target_action` (see their doc comment,
    // approval_manager.hpp) closes that: a mismatch on EITHER field —
    // including a pre-migration empty value — simply fails the equality
    // check below and falls through to submitting a fresh ticket for the
    // NEW content, never redeeming stale review for unreviewed content.
    // TWO separate comparisons, not a concatenated string: `plugin`/`action`
    // are free text with no charset restriction, so a single `plugin+"."
    // +action` string would be collision-prone (28 shipped actions already
    // contain a literal `.`) — matching `CommandCapabilityRegistry::
    // classify`'s own independent-field shape eliminates that class.

    // 1) An APPROVED ticket for THIS schedule's occurrence, for THIS exact
    //    target → fire, then retire the observed tickets (consumed_at, database time)
    //    before returning true so the caller advances; approve == at most one scheduled
    //    run, by state and not by comparing clocks (#6096). Single
    //    tick thread, so no concurrent-fire race. Matching on
    //    a.schedule_id == s.id (M-02, #1806) is required, not just
    //    belt-and-suspenders: without it, two schedules sharing (creator,
    //    definition, scope) would both fire off ONE approval.
    // #1398 (security-guardian re-review, MEDIUM): a ticket that matches
    // this occurrence's identity but NOT its current content is exactly the
    // attack this hardening defends against (get benign content approved,
    // then swap the definition before the next tick) — worth its own
    // detectable audit signal, distinct from "no ticket found at all"
    // (step 4's ordinary first-ask path below). Captured here, AUDITED
    // BELOW (only if this tick actually reaches step 4) rather than
    // immediately: the stale mismatched ticket stays in `approved` status
    // forever (nothing re-statuses it), so auditing on every detection
    // would re-fire this event every tick for as long as the resulting
    // fresh ticket (step 4) stays pending — sre governance finding, audit
    // volume, not correctness. Firing it once, on the tick that actually
    // acts on the mismatch by requesting fresh review, is the meaningful
    // event; every subsequent tick's re-detection of the SAME stale ticket
    // is not new information (step 2 below already suppresses the
    // resubmission that would otherwise duplicate-ask).
    std::string mismatch_audit_detail;

    // The approved tickets of THIS schedule this tick OBSERVED unsettled, whatever happens to
    // them below (matched, mismatch-skipped, expired-unswept, outbox-spent). The retire is
    // scoped to exactly these ids (#6096), so a ticket approved after this snapshot, or a
    // successor occurrence's ticket, is never settled by this occurrence.
    std::vector<std::string> observed;
    // The subset of `observed` the outbox ledger shows was already used by an earlier
    // occurrence. They are settled directly (below) rather than left to linger.
    std::vector<std::string> spent_ids;

    // The leader term, read BEFORE the tickets and the ledger: a person-mapping refusal below
    // retires only under this term (settle_tickets' fence) and an approved ticket is claimed only
    // under it (claim_epoch), so a change of leader at any point after this read (even one that
    // comes back to this replica) fences both out (apart from the accepted outbox claim window
    // stated in schedule_runner.hpp).
    const auto tick_fence = leader_fence();

    auto approved = d_.approval_manager->query({.status = "approved", .submitted_by = s.created_by});
    // Collected over the WHOLE snapshot before any ticket is acted on: the loop below fires
    // (and settles) the first eligible ticket it meets, which may come before an older
    // mismatch-skipped or outbox-spent one in list order.
    for (const auto& a : approved)
        if (a.schedule_id == s.id && a.consumed_at == 0)
            observed.push_back(a.id);
    for (const auto& a : approved) {
        // Eligible = THIS schedule's, unspent (consumed_at == 0), for the same definition
        // and scope. A retired ticket is skipped silently: that is the normal state of
        // every earlier occurrence's ticket.
        if (a.definition_id != s.definition_id || a.scope_expression != s.scope_expression ||
            a.schedule_id != s.id || a.consumed_at != 0)
            continue;
        // SPENT-TICKET LEDGER (#6096): `consumed_at` is a state this runner writes AFTER the
        // enqueue, so it can lag the truth (an old-binary leader fired the ticket without
        // settling it, or a skip-advance passed over a failed retire). The outbox row carries
        // the approval id and is written with the occurrence, so it cannot lag: a ticket that
        // already has a row for a DIFFERENT occurrence was used, whatever consumed_at says.
        // Only a row for THIS occurrence is the legitimate retry (enqueue -> AlreadyEnqueued,
        // retire, advance). A store error HOLDS: an unreadable ledger is not an empty one.
        const auto spent = outbox_occurrences_for(a.id);
        if (!spent) {
            count("yuzu_schedule_fire_failures_total");
            spdlog::warn("schedule_runner: schedule '{}' (id={}) approval {} outbox ledger could "
                         "not be read ({}); holding the occurrence",
                         s.name, s.id, a.id, spent.error());
            return false;
        }
        const std::string key = occurrence_key(s);
        const bool spent_earlier = std::any_of(spent->begin(), spent->end(),
                                               [&](const std::string& o) { return o != key; });
        if (spent_earlier) {
            spdlog::info("schedule_runner: schedule '{}' (id={}) approval {} was already used by "
                         "an earlier occurrence; settling it, not firing it",
                         s.name, s.id, a.id);
            spent_ids.push_back(a.id);
            continue;
        }
        // LIFETIME (#6061, governance SG-2): an approved ticket is a live one-time
        // capability and dies at the same moment consume_ticket() would refuse it. This
        // path never calls consume_ticket (it settles the ticket itself, below), so
        // consume_ticket's checks it needs are made here (its integrity check after the
        // target match). Without this check an approved ticket older than the TTL still
        // fired unattended as the schedule's creator, fleet-wide. Same predicate, same
        // (database) clock: ApprovalManager::ticket_is_live. An expired ticket falls
        // through to step 4 and a fresh ask is raised. A store failure INSIDE this call
        // HOLDS the occurrence (no advance): an unreadable ticket is not a dead one.
        // This holds only once the query() above has succeeded: query() swallows store
        // errors into an empty vector, so with the store still failing step 4's submit()
        // fails and the schedule ADVANCES (an approved once-occurrence is then lost, with
        // a failure audit row and yuzu_schedule_fire_failures_total). Tracked in #2878
        // (use query_checked here and hold on error).
        const auto live = d_.approval_manager->ticket_is_live(a.id);
        if (!live) {
            spdlog::warn("schedule_runner: schedule '{}' (id={}) approval {} liveness could not "
                         "be read ({}); holding the occurrence",
                         s.name, s.id, a.id, live.error());
            return false;
        }
        if (!*live) {
            spdlog::info("schedule_runner: schedule '{}' (id={}) approval {} is past its "
                         "lifetime; not firing, a fresh ticket will be requested",
                         s.name, s.id, a.id);
            continue;
        }
        if (a.target_plugin != plugin || a.target_action != action) {
            spdlog::warn("schedule_runner: schedule '{}' (id={}) approval {} no longer matches "
                         "the definition's CURRENT target ({}.{} != approved {}.{}); refusing "
                         "to redeem stale review, a fresh ticket will be requested",
                         s.name, s.id, a.id, plugin, action, a.target_plugin, a.target_action);
            if (mismatch_audit_detail.empty()) {
                mismatch_audit_detail =
                    "approval_content_mismatch approval_id=" + a.id + " schedule_id=" + s.id +
                    " approved_target=" + onbehalf::sanitize_for_log(a.target_plugin, 128) + "." +
                    onbehalf::sanitize_for_log(a.target_action, 128) +
                    " current_target=" + onbehalf::sanitize_for_log(plugin, 128) + "." +
                    onbehalf::sanitize_for_log(action, 128);
            }
            continue;
        }
        // A ticket the ledger shows THIS occurrence already queued (an earlier tick enqueued it and
        // then its retire failed, or the process stopped) was used: it is never re-judged, so it is
        // never recorded as refused. It goes on to the idempotent enqueue and the normal settle
        // below (or, expired or retargeted since, was skipped above and the already-ran branch
        // settles it).
        const bool queued_for_this_occurrence = !spent->empty();
        if (!queued_for_this_occurrence) {
            // The integrity check consume_ticket makes (four-eyes P3): the person mapping can have
            // changed since the approval, so the reviewer may no longer be a second person. A check
            // that decided nothing HOLDS the occurrence, like an unreadable liveness. The check is
            // a pooled read and is not held to the claim below: a mapping change that commits in
            // between is not seen (approval_integrity_fault; version pins are the plan's P5).
            const auto verdict = d_.approval_manager->schedule_redemption_check(a);
            if (!verdict) {
                // A mapping outage holds every waiting schedule on every tick: one warn per
                // ticket per minute, the rest at debug.
                static RefusalLogThrottle hold_throttle;
                if (hold_throttle.should_warn(a.id))
                    spdlog::warn("schedule_runner: schedule '{}' (id={}) approval {} integrity "
                                 "could not be checked ({}); holding the occurrence",
                                 s.name, s.id, a.id, verdict.error().message);
                else
                    spdlog::debug("schedule_runner: schedule '{}' (id={}) approval {} still held",
                                  s.name, s.id, a.id);
                return false;
            }
            if (verdict->refusal) {
                const bool undecidable = *verdict->refusal == RedemptionRefusal::kUndecidable;
                const std::string reason =
                    undecidable ? "undecidable"
                    : *verdict->refusal == RedemptionRefusal::kSamePerson ? "same_person"
                                                                          : "integrity";
                // A retire that fails below is retried, and this line repeated, on every tick: one
                // warn per ticket per minute.
                static RefusalLogThrottle refused_throttle;
                if (refused_throttle.should_warn(a.id))
                    spdlog::warn("schedule_runner: schedule '{}' (id={}) approval {} refused "
                                 "({}: {}); not firing it",
                                 s.name, s.id, a.id, reason, verdict->cause);
                else
                    spdlog::debug("schedule_runner: schedule '{}' (id={}) approval {} still "
                                  "refused ({})",
                                  s.name, s.id, a.id, reason);
                // Retired now, never left approved: a later mapping change must not let it fire
                // beside (or after) the fresh ask raised below. A retire failure holds the
                // occurrence and the next tick checks and retires again (the retire is
                // idempotent).
                // Epoch-fenced under the term read before this tick's reads (tick_fence): if the
                // leader changed since, the retire applies nothing and holds, so it cannot mark as
                // refused a ticket another leader queued after this tick read the ledger, except
                // inside the outbox claim's own window (below).
                int retired = 0;
                if (!settle_tickets(s, {a.id}, "person-mapping",
                                    "person-mapping-refused:" + occurrence_key(s), &retired,
                                    &tick_fence))
                    return false;
                // 0: the ticket was settled between this tick's read and the retire (the expiry
                // sweep, or an earlier leader's runner, possibly as the ticket that ran), so this
                // tick records nothing.
                if (retired == 0)
                    continue;
                // Defence in depth behind the fence: the ledger shows this ticket queued after
                // this tick read it. Under the fence that needs an earlier leader's claim not yet
                // committed across the change of leader (the outbox claim's own window,
                // leader_elector.hpp), so this tick writes no denied row for it. An
                // unreadable ledger still audits.
                const auto queued_elsewhere = outbox_occurrences_for(a.id);
                if (queued_elsewhere && !queued_elsewhere->empty()) {
                    spdlog::warn("schedule_runner: schedule '{}' (id={}) approval {} was queued by "
                                 "another runner while this one refused it; no refusal recorded",
                                 s.name, s.id, a.id);
                    continue;
                }
                // Audited here, once per retired ticket (a retired ticket is never examined again),
                // so every later exit of this tick (another ticket fires, a pending ask holds, a
                // ledger read fails) still leaves the row.
                std::string detail = "approval_person_mapping_refused approval_id=" + a.id +
                                     " schedule_id=" + s.id + " reason=" + reason;
                if (undecidable)
                    detail += " cause=" + verdict->cause;
                audit(s, "instruction.schedule_fired", "denied", detail);
                continue;
            }
        }
        // WS-3 3.3: enqueue instead of inline dispatch. Propagate the enqueue
        // outcome as the settle signal; a degraded enqueue returns false so the
        // caller does NOT advance; the approved ticket stays valid and the next
        // tick re-enqueues the same (idempotent) occurrence.
        // Four-eyes P3: the claim is fenced on the term read before this tick's ticket and ledger
        // reads, like the refusal retire, so a ticket another leader refused after those reads
        // (even if leadership then came back here) is not queued under a newer term. With the
        // fence seam wired, no term (not the leader, or the seam threw) holds the occurrence.
        std::optional<std::int64_t> claim_epoch;
        if (d_.leader_fence_fn) {
            if (!tick_fence) {
                count("yuzu_schedule_fire_failures_total");
                spdlog::warn("schedule_runner: schedule '{}' (id={}) has no leader term for the "
                             "claim ({}); holding the occurrence",
                             s.name, s.id, tick_fence.error());
                return false;
            }
            claim_epoch = tick_fence->epoch;
        }
        if (!enqueue_occurrence(s, plugin, action, a.id, claim_epoch))
            return false;
        // The occurrence is durably queued (Enqueued or AlreadyEnqueued): spend the
        // tickets BEFORE the caller advances (#6096). Never earlier: a retire that
        // preceded a failed enqueue would lose the fire. A retire failure (or throw) holds
        // the occurrence; the next tick re-enqueues the same key (AlreadyEnqueued, no second
        // run) and retries the retire. It settles every ticket observed above, not just
        // `a`, so a mismatch-skipped ticket cannot fire a later occurrence.
        return settle_tickets(s, observed, a.id, occurrence_key(s));
    }

    // Ledger-spent tickets: settle them now (before the A4 check and before any fresh ask), so
    // a spent ticket does not linger and cost a ledger read and a log line on every tick. A
    // failure or exception HOLDS, like any other settle.
    if (!spent_ids.empty() &&
        !settle_tickets(s, spent_ids, "ledger", "ledger-spent:" + occurrence_key(s)))
        return false;

    // A4 (#6096): no eligible ticket. If this occurrence is ALREADY in the outbox, it ran and
    // its ticket was settled, but the schedule did not advance (the advance is a separate
    // write). Settle whatever this tick observed, then advance; raising a fresh ask here would
    // hold the schedule on an approval for an occurrence that already ran. A store error, or
    // a settle failure or exception, HOLDS.
    {
        const auto ran = outbox_has_occurrence(occurrence_key(s));
        if (!ran) {
            count("yuzu_schedule_fire_failures_total");
            spdlog::warn("schedule_runner: schedule '{}' (id={}) outbox could not be read ({}); "
                         "holding the occurrence",
                         s.name, s.id, ran.error());
            return false;
        }
        if (*ran) {
            spdlog::info("schedule_runner: schedule '{}' (id={}) occurrence {} is already in the "
                         "outbox; advancing without a new approval request",
                         s.name, s.id, occurrence_key(s));
            return settle_tickets(s, observed, "outbox", occurrence_key(s));
        }
    }

    // 2) A PENDING ticket for THIS schedule → the occurrence waits (no
    //    advance), and we never stack a duplicate ask. Scoped to
    //    a.schedule_id == s.id for the same reason as (1): otherwise a
    //    sibling schedule's pending ticket would suppress this schedule's
    //    OWN submission in step 4, and it would never get a ticket to match.
    auto pending = d_.approval_manager->query({.status = "pending", .submitted_by = s.created_by});
    for (const auto& a : pending) {
        if (a.definition_id == s.definition_id && a.scope_expression == s.scope_expression &&
            a.schedule_id == s.id)
            return false;
    }

    // 3) A REJECTED ticket for this occurrence → skip it. The next occurrence
    //    submits a fresh ticket (each occurrence is one ask).
    auto rejected = d_.approval_manager->query({.status = "rejected", .submitted_by = s.created_by});
    // This schedule's unsettled rejected tickets seen in THIS snapshot join the observed
    // approved ones; the retire below is scoped to exactly these ids (#6096).
    for (const auto& a : rejected)
        if (a.schedule_id == s.id && a.consumed_at == 0)
            observed.push_back(a.id);
    for (const auto& a : rejected) {
        if (a.definition_id != s.definition_id || a.scope_expression != s.scope_expression ||
            a.schedule_id != s.id || a.target_plugin != plugin || a.target_action != action ||
            a.consumed_at != 0)
            continue;
        spdlog::info("schedule_runner: schedule '{}' (id={}) occurrence skipped; approval {} "
                     "rejected by {}",
                     s.name, s.id, a.id, a.reviewed_by);
        audit(s, "instruction.schedule_fired", "denied",
              "approval_rejected approval_id=" + a.id + " schedule_id=" + s.id);
        // Spend the rejected ticket so it skips exactly this one occurrence (#6096). A
        // retire failure holds the occurrence (re-audited next tick, the lesser harm than
        // a rejection that could skip a second occurrence).
        return settle_tickets(s, observed, a.id, occurrence_key(s));
    }

    // 4) No ticket yet → submit one (tagged with this schedule's id, M-02,
    //    and this exact target plugin/action, #1398 hardening) and hold the
    //    occurrence at its due time. This is where a step-1 content mismatch
    //    (if any was found above) gets its one-shot audit row: reaching
    //    here means neither step 2 nor step 3 short-circuited, so this tick
    //    is genuinely the one requesting fresh review for the mismatch.
    if (!mismatch_audit_detail.empty())
        audit(s, "instruction.schedule_fired", "denied", mismatch_audit_detail);
    auto submitted = d_.approval_manager->submit(s.definition_id, s.created_by, s.scope_expression,
                                                 s.id, ApprovalOrigin::kSchedule, plugin, action);
    if (!submitted) {
        // Submit failure (pending cap, store error): drop THIS occurrence
        // (advance) rather than re-submitting every tick against a full cap.
        count("yuzu_schedule_fire_failures_total");
        spdlog::warn("schedule_runner: approval submit failed for schedule '{}' (id={}): {} — "
                     "occurrence skipped",
                     s.name, s.id, submitted.error());
        audit(s, "instruction.schedule_fired", "failure",
              "approval_submit_failed schedule_id=" + s.id + " error=" + submitted.error());
        return true;
    }
    count("yuzu_schedule_approvals_submitted_total");
    spdlog::info("schedule_runner: schedule '{}' (id={}) requires approval — submitted {}", s.name,
                 s.id, *submitted);
    // Same action string as the interactive path's approval gate so the
    // audit taxonomy stays one-vocabulary; detail marks the scheduled origin.
    audit(s, "instruction.approval_required", "pending",
          "approval_id=" + *submitted + " mode=scheduled schedule_id=" + s.id);
    return false;
}

// Retire the observed tickets after an occurrence is settled. Returns true when the caller
// may advance. An error OR an exception holds the occurrence (false): tick()'s catch advances
// the schedule, so a throw escaping from here would pass over an unsettled ticket (#6096).
bool ScheduleRunner::settle_tickets(const InstructionSchedule& s,
                                    const std::vector<std::string>& observed,
                                    const std::string& decided_by,
                                    const std::string& key, int* retired_out,
                                    const std::expected<ScheduleRetireFence, std::string>* fence) {
    std::string failure;
    try {
        std::expected<int, std::string> retired = std::unexpected(std::string("not attempted"));
        if (fence == nullptr)
            retired = d_.approval_manager->retire_schedule_tickets(s.id, key, observed);
        else if (!*fence)
            retired = std::unexpected(fence->error());
        else
            retired = d_.approval_manager->retire_schedule_tickets_fenced(s.id, key, observed,
                                                                         **fence);
        if (retired) {
            if (retired_out != nullptr)
                *retired_out = *retired;
            // Skipped, mismatched and ledger-spent tickets legitimately settle together with
            // the one that decided the occurrence, so a count above 1 is not an anomaly.
            spdlog::info("schedule_runner: schedule '{}' (id={}) settled {} ticket(s) as {} "
                         "(decided by {})",
                         s.name, s.id, *retired, key, decided_by);
            return true;
        }
        failure = retired.error();
    } catch (const std::exception& e) {
        failure = std::string("threw: ") + e.what();
    } catch (...) {
        failure = "threw a non-std exception";
    }
    count("yuzu_schedule_fire_failures_total");
    spdlog::warn("schedule_runner: schedule '{}' (id={}) could not settle tickets as {} (decided "
                 "by {}): {}; holding the occurrence",
                 s.name, s.id, key, decided_by, failure);
    return false;
}

std::expected<ScheduleRetireFence, std::string> ScheduleRunner::leader_fence() {
    if (!d_.leader_fence_fn)
        return std::unexpected("leader fence not wired");
    try {
        if (auto fence = d_.leader_fence_fn())
            return *std::move(fence);
        return std::unexpected("not the leader");
    } catch (const std::exception& e) {
        return std::unexpected(std::string("leader fence threw: ") + e.what());
    } catch (...) {
        return std::unexpected("leader fence threw a non-std exception");
    }
}

// The outbox ledger reads. An unwired seam or a throw is an ERROR (hold), never an empty
// answer: an empty answer reads as "unspent" / "never ran" and would let a spent ticket fire.
std::expected<std::vector<std::string>, std::string>
ScheduleRunner::outbox_occurrences_for(const std::string& approval_id) {
    if (!d_.outbox_occurrences_fn)
        return std::unexpected("outbox ledger not wired");
    try {
        return d_.outbox_occurrences_fn(approval_id);
    } catch (const std::exception& e) {
        return std::unexpected(std::string("threw: ") + e.what());
    } catch (...) {
        return std::unexpected("threw a non-std exception");
    }
}

std::expected<bool, std::string> ScheduleRunner::outbox_has_occurrence(const std::string& key) {
    if (!d_.outbox_exists_fn)
        return std::unexpected("outbox ledger not wired");
    try {
        return d_.outbox_exists_fn(key);
    } catch (const std::exception& e) {
        return std::unexpected(std::string("threw: ") + e.what());
    } catch (...) {
        return std::unexpected("threw a non-std exception");
    }
}

bool ScheduleRunner::enqueue_occurrence(const InstructionSchedule& s, const std::string& plugin,
                                        const std::string& action, const std::string& approval_id,
                                        std::optional<std::int64_t> fence_epoch) {
    if (!d_.enqueue_fn) {
        // Fail closed: without a wired enqueue seam a fire cannot be durably
        // recorded. Do NOT advance — the schedule stays due and retries once the
        // seam is wired (never a silently-dropped occurrence).
        count("yuzu_schedule_fire_failures_total");
        spdlog::error("schedule_runner: schedule '{}' (id={}) has no enqueue_fn wired — occurrence "
                      "not queued",
                      s.name, s.id);
        return false;
    }

    // Create-before-dispatch (executions ladder UP2-4): the execution row is
    // created HERE, at enqueue time, so scheduled runs appear in the Executions
    // history immediately; the delivery loop registers the command_id→exec_id
    // mapping and dispatches later. dispatched_by = the schedule's creator.
    std::string exec_id;
    if (d_.execution_tracker) {
        Execution exec;
        exec.definition_id = s.definition_id;
        exec.status = "running";
        exec.scope_expression = s.scope_expression;
        // PR1.5a: the schedule's own canonical parameters, not a hardcoded "{}".
        exec.parameter_values =
            s.parameter_values.empty() ? std::string(kEmptyScheduleParams) : s.parameter_values;
        exec.dispatched_by = s.created_by;
        exec.expects_targets = true; // #2673: delivered through the confined dispatch seam
        // #2673: the definition says how long its responses are gathered. An unreadable
        // definition leaves the default window.
        if (d_.instruction_store) {
            if (auto def = d_.instruction_store->get_definition(s.definition_id); def && *def)
                exec.response_window_s = (*def)->gather_ttl_seconds;
        }
        if (auto created = d_.execution_tracker->create_execution(exec); created.has_value())
            exec_id = *created;
        else
            spdlog::warn("schedule_runner: create_execution failed for schedule '{}' — queuing "
                         "untracked",
                         s.name);
    }

    OutboxEnqueueRequest req;
    // STABLE occurrence key: schedule id + the occurrence's due time. A re-fire
    // after a crash-before-advance recomputes the identical key, so the store
    // returns AlreadyEnqueued (one occurrence, never two). The delivery loop
    // dispatches by scope, so schedules carry no agent_ids.
    req.occurrence_id = occurrence_key(s);
    req.source = "schedule_runner";
    req.plugin = plugin;
    req.action = action;
    // #2500: an empty scope has always meant "the whole fleet" on this path — say
    // it explicitly (Broadcast) so the meaning survives the empty-means-everybody
    // inversion, exactly as the inline path did. (The create-route gap that lets
    // an operator store an empty scope at all is tracked separately under #2500.)
    req.scope_expr = s.scope_expression.empty() ? std::string(yuzu::server::kBroadcastScope)
                                                : s.scope_expression;
    req.agent_ids = ""; // schedules target by scope, never an id list
    req.parameters =
        s.parameter_values.empty() ? std::string(kEmptyScheduleParams) : s.parameter_values;
    req.execution_id = exec_id;
    // The schedule's creator: re-resolved to a live caller and re-authorized at
    // SEND time by the delivery loop (never a stale creation-time snapshot).
    req.principal = s.created_by;
    // #1398: carried so the delivery loop can stamp Ticket provenance for an
    // approved fire (empty on a direct auto-mode fire → None).
    req.approval_id = approval_id;
    req.fence_epoch = fence_epoch;

    // qa-1 regression fix: the former inline dispatch_tracked wrapped its dispatch
    // in try/catch and cancelled the speculative exec row on a throw. enqueue_fn
    // can also throw (e.g. an entropy failure minting the command_id). If it does,
    // cancel the row we just created so it can't idle at 'running' to the
    // materialise timeout, then rethrow — tick()'s own catch advances the schedule
    // (fire-and-advance), exactly as the old path did.
    OutboxEnqueueOutcome outcome;
    try {
        outcome = d_.enqueue_fn(req);
    } catch (...) {
        if (d_.execution_tracker && !exec_id.empty() &&
            !d_.execution_tracker->mark_cancelled(exec_id, s.created_by)) {
            spdlog::error("schedule_runner: mark_cancelled failed for execution_id={} after "
                          "enqueue_fn threw",
                          exec_id);
            // #4982 fix round 2 (Fix 5): log-only swallowed the failure with no
            // observable signal — count it alongside the log line, matching Part
            // A's REST/MCP instrumentation pattern.
            if (d_.metrics)
                d_.metrics
                    ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                             {{"op", "mark_cancelled"}, {"surface", "schedule"}})
                    .increment();
        }
        throw;
    }
    switch (outcome) {
    case OutboxEnqueueOutcome::AlreadyEnqueued:
        // Idempotent re-fire (a crash between a prior enqueue and its advance):
        // the occurrence already exists with its OWN execution row, so the row we
        // just created is a duplicate the outbox discarded (ON CONFLICT). Cancel it
        // so it cannot idle at 'running', then advance exactly as the first fire
        // would have — but do NOT re-emit the `instruction.schedule_fired`/`queued`
        // audit: the FIRST fire already audited this occurrence, and a second row
        // is the one non-cosmetic consequence of enqueue and advance not being a
        // single transaction (PR-review finding; the enqueue and ScheduleEngine
        // advance are separate writes — see the ADR-2002 §6 "documented exception"
        // note). A log line records the idempotent recovery instead.
        if (d_.execution_tracker && !exec_id.empty() &&
            !d_.execution_tracker->mark_cancelled(exec_id, s.created_by)) {
            spdlog::error("schedule_runner: mark_cancelled failed for duplicate execution_id={}",
                          exec_id);
            // #4982 fix round 2 (Fix 5)
            if (d_.metrics)
                d_.metrics
                    ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                             {{"op", "mark_cancelled"}, {"surface", "schedule"}})
                    .increment();
        }
        count("yuzu_schedule_fires_idempotent_refire_total");
        spdlog::info("schedule_runner: schedule '{}' (id={}) idempotent re-fire — occurrence_id={} "
                     "already enqueued; advancing without a duplicate audit",
                     s.name, s.id, req.occurrence_id);
        return true;
    case OutboxEnqueueOutcome::Enqueued: {
        count("yuzu_schedule_fires_total");
        spdlog::info("schedule_runner: schedule '{}' (id={}) queued — occurrence_id={} "
                     "execution_id={}",
                     s.name, s.id, req.occurrence_id, exec_id);
        std::string detail = "schedule_id=" + s.id + " occurrence_id=" + req.occurrence_id +
                             " execution_id=" + exec_id;
        if (!approval_id.empty())
            detail += " approval_id=" + approval_id;
        audit(s, "instruction.schedule_fired", "queued", detail);
        return true;
    }
    case OutboxEnqueueOutcome::FencedOut:
        // Leadership lost mid-tick — leave the occurrence for the true leader and
        // do NOT advance. Cancel the exec row we speculatively created.
        spdlog::warn("schedule_runner: schedule '{}' (id={}) enqueue fenced out (leadership "
                     "moved) — deferring",
                     s.name, s.id);
        if (d_.execution_tracker && !exec_id.empty() &&
            !d_.execution_tracker->mark_cancelled(exec_id, s.created_by)) {
            spdlog::error("schedule_runner: mark_cancelled failed for execution_id={}", exec_id);
            // #4982 fix round 2 (Fix 5)
            if (d_.metrics)
                d_.metrics
                    ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                             {{"op", "mark_cancelled"}, {"surface", "schedule"}})
                    .increment();
        }
        return false;
    case OutboxEnqueueOutcome::Degraded:
    default:
        // Transient store failure — retry next tick (do NOT advance). Cancel the
        // exec row so it cannot idle to the materialise timeout.
        count("yuzu_schedule_fire_failures_total");
        spdlog::warn("schedule_runner: schedule '{}' (id={}) enqueue degraded — retrying next tick",
                     s.name, s.id);
        if (d_.execution_tracker && !exec_id.empty() &&
            !d_.execution_tracker->mark_cancelled(exec_id, s.created_by)) {
            spdlog::error("schedule_runner: mark_cancelled failed for execution_id={}", exec_id);
            // #4982 fix round 2 (Fix 5)
            if (d_.metrics)
                d_.metrics
                    ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                             {{"op", "mark_cancelled"}, {"surface", "schedule"}})
                    .increment();
        }
        audit(s, "instruction.schedule_fired", "failure",
              "enqueue_degraded schedule_id=" + s.id + " execution_id=" + exec_id);
        return false;
    }
}

void ScheduleRunner::audit(const InstructionSchedule& s, const std::string& action,
                           const std::string& result, const std::string& detail) {
    if (!d_.audit_store)
        return;
    AuditEvent ev;
    ev.timestamp = now_epoch();
    ev.principal = s.created_by;
    ev.action = action;
    ev.target_type = "instruction";
    ev.target_id = s.definition_id;
    ev.result = result;
    ev.detail = detail;
    // Background fire-and-forget per the AuditStore::log contract — there is
    // no response to surface partial-success on; a failed persist is counted
    // by the store's own emit_failed_ metric.
    (void)d_.audit_store->log(ev);
}

void ScheduleRunner::count(const char* name) {
    if (d_.metrics)
        d_.metrics->counter(name).increment();
}

} // namespace yuzu::server
