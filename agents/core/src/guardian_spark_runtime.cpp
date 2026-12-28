#include "guardian_spark_runtime.hpp"

#include "guardian_scope_guard.hpp" // GuardianRollback (terminate-safe rollback)
#include "spark_key_rule_index.hpp"

#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <limits>
#include <new>
#include <stdexcept>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <unordered_set>
#include <utility>
#include <variant>

namespace yuzu::agent {

namespace {

/// #2233 item 3: which of GuardianIoExecutor's three bounded-I/O lanes backs a
/// SparkType's arm/disarm, or nullopt for a type whose mechanism is never a
/// blocking OS watch (Interval/Startup/Disk - timer/poll-based, matches
/// GuardianIoExecutor's own kIoClassCount==3 scope). attach_rule/detach_rule_locked
/// use nullopt to mean "keep the call inline under registry_mu_, as before".
[[nodiscard]] constexpr std::optional<IoClass> io_class_for_spark_type(SparkType t) noexcept {
    switch (t) {
    case SparkType::File:     return IoClass::File;
    case SparkType::Registry: return IoClass::Registry;
    case SparkType::Service:  return IoClass::Service;
    case SparkType::Interval:
    case SparkType::Startup:
    case SparkType::Disk:
        return std::nullopt;
    }
    return std::nullopt;
}

/// A random 64-bit hex token fixed once per runtime construction. Folded into
/// every event_id so a restart (which resets event_seq_ and can revisit a wall_ms)
/// cannot reproduce a prior id and have the server's event_id PK drop it.
std::string make_boot_nonce() {
    std::random_device rd;
    const std::uint64_t n = (static_cast<std::uint64_t>(rd()) << 32) | rd();
    static const char* d = "0123456789abcdef";
    std::string s(16, '0');
    std::uint64_t v = n;
    for (int i = 15; i >= 0; --i) {
        s[static_cast<std::size_t>(i)] = d[v & 0xF];
        v >>= 4;
    }
    return s;
}

/// #4415: identity of the content a push asks for, for the skip decision in attach_core. Every
/// RuleAssertion field that changes what the rule enforces or reports (mode, value type and retry
/// policy included), length-prefixed so no two
/// field splits collide. expected_hash is deliberately absent: attach_core compares it against the
/// LIVE effective baseline instead (a baseline-on-arm rule's authored hash is empty and its seed
/// differs push to push). rule_id is the lookup key, never content.
[[nodiscard]] std::string assertion_content_id(const RuleAssertion& a, bool emit_compliant_edge) {
    std::string id;
    const auto put = [&id](std::string_view v) {
        id += std::to_string(v.size());
        id += ':';
        id += v;
    };
    put(std::to_string(static_cast<int>(a.kind)));
    put(a.rule_name);
    put(std::to_string(a.debounce_ms));
    put(a.expect_present ? "1" : "0");
    put(std::to_string(a.max_bytes));
    put(a.expected_value);
    put(a.value_name);
    put(a.enforce ? "1" : "0");
    put(a.value_type);
    put(std::to_string(static_cast<int>(a.resilience.mode)));
    put(std::to_string(a.resilience.max_attempts));
    put(std::to_string(a.resilience.quiet_reset_ms));
    put(std::to_string(a.resilience.resume_after_ms));
    put(std::to_string(a.resilience.backoff_initial_ms));
    put(std::to_string(a.resilience.backoff_max_ms));
    put(emit_compliant_edge ? "1" : "0");
    return id;
}

} // namespace

GuardianSparkRuntime::GuardianSparkRuntime(std::shared_ptr<IStateReader> reader,
                                           std::shared_ptr<ISparkBackend> backend)
    : GuardianSparkRuntime(std::move(reader), std::move(backend), Config{}, RuntimeClock{}) {}

GuardianSparkRuntime::GuardianSparkRuntime(std::shared_ptr<IStateReader> reader,
                                           std::shared_ptr<ISparkBackend> backend, Config cfg,
                                           RuntimeClock clock)
    : reader_(std::move(reader)), backend_(std::move(backend)),
      clock_(clock ? std::move(clock)
                   : RuntimeClock{[] { return std::chrono::steady_clock::now(); }}),
      cfg_(cfg), boot_nonce_(make_boot_nonce()), index_(std::make_unique<SparkKeyRuleIndex>()),
      outbox_(std::max(kMinOutboxCapacity, cfg.outbox_capacity)),
      // The LIFECYCLE window must be able to hold at least one maximum-size journal batch.
      // Paging is all-or-nothing per batch, so a window smaller than kMaxJournalEntriesPerBatch
      // makes large batches permanently unpageable - they are skipped every pass and then
      // silently deleted at retention. That loss channel is SIZE-BIASED: the largest batches
      // are mass arm/disarm bursts, i.e. the most security-relevant audit records, so it is
      // strictly worse than a random one (#2345 Gate 5 CH-4 / Gate 4 UP-5+UP-15).
      lifecycle_log_(
          std::max({kMinOutboxCapacity, cfg.outbox_capacity, kMaxJournalEntriesPerBatch})),
      // UP-14: always non-null, so stamp_seq_locked never branches; an uninjected runtime
      // (every pre-existing fixture) draws from a private epoch-0 source and sends no pair.
      src_(cfg.emit_seq_source ? cfg.emit_seq_source : std::make_shared<GuardianEmitSeqSource>(0)) {
    if (cfg.outbox_capacity > 0 && cfg.outbox_capacity < kMaxJournalEntriesPerBatch)
        spdlog::info("Guardian: lifecycle audit window raised from the configured {} to {} - a "
                     "window smaller than one maximum-size journal batch makes large batches "
                     "permanently unpageable",
                     cfg.outbox_capacity, kMaxJournalEntriesPerBatch);
    // Reserve the staging vector ONCE - never from rule count. push_back then never
    // reallocates, which is what makes stage_pending_locked's noexcept contract real.
    pending_journal_.reserve(kMaxPendingJournalRecords);
}

GuardianSparkRuntime::~GuardianSparkRuntime() {
    // No in-flight pass can be running: a pass keeps the runtime alive through the
    // handler's captured shared_ptr, so ~runtime runs only once nothing references
    // it. begin_stop() is a defensive idempotent no-op here.
    begin_stop();
}

namespace {
/// The ONE arm-side map from an executor failure to the reason string a waiter
/// receives (and GuardianEngine logs). Shared by dispatch_arm_off_lock's admission
/// branch and on_arm_complete's worker-failure branch so the two cannot drift
/// (governance consistency c-1); the reader keeps its own read-side strings
/// (guardian_state_reader.cpp). Exhaustive: -Wswitch enforces a new IoFailure here.
[[nodiscard]] const char* arm_failure_reason(IoFailure f) noexcept {
    switch (f) {
    case IoFailure::Timeout:           return "arm timed out";
    case IoFailure::Stopped:           return "stopping";
    case IoFailure::CapacityExhausted: return "arm capacity exhausted";
    case IoFailure::AlreadyRunning:    return "arm already in progress for this key";
    case IoFailure::LaunchFailed:      return "arm worker launch failed";
    case IoFailure::WorkerThrew:       return "arm worker threw";
    case IoFailure::CeilingExhausted:  return "arm rejected at alive-worker ceiling";
    }
    return "arm failed";
}

/// up-3 (#4221): a runtime-level refusal, not an IoFailure - the compensating-
/// disarm reservation pool (compensation_reserved_count_) is exhausted for this
/// claim's IoClass. Since #5168 this is the reason string only for a DIRTY claim
/// (one the PR-5c race already resolved); a clean claim is parked and redriven
/// instead (park_congested_arm_locked). Deliberately NOT a case in arm_failure_reason's
/// switch above:
/// that map is exhaustively keyed on IoFailure (governance consistency c-1) and
/// this refusal happens BEFORE io_executor_ is ever consulted. Named here so both
/// call sites that report it route through the same string, not an ad-hoc literal.
constexpr const char* kCompensationReservationExhausted =
    "compensating-disarm reservation exhausted";
/// up-2 (#4221, rung 9c PR-5c): a genuinely new claimant (different rule_id) tried
/// to attach onto a key whose head is Wedged - refused immediately rather than
/// queued, matching kCompensationReservationExhausted's own "one named constant,
/// not an ad-hoc literal at the call site" pattern.
constexpr const char* kSparkKeyWedged = "spark key wedged";
} // namespace

std::function<void(const SparkEvent&)>
GuardianSparkRuntime::make_handler(std::shared_ptr<GuardianSparkRuntime> rt) {
    // Capture ONLY the shared_ptr: detach-safe. A late/detached dispatch touches
    // solely runtime-owned state, which this keeps alive.
    return [rt = std::move(rt)](const SparkEvent& ev) { rt->on_event(ev); };
}

bool GuardianSparkRuntime::release_claim_index_locked(KeyClaim& claim) noexcept {
    if (!claim.index_held)
        return true;
    // #4605 / #5322: `index_held` is the claim's own belief, not proof. A same-rule
    // re-attach (add() transferring the mapping to the newer generation) or a wedge
    // adoption (index_->add() moving it to the adopted key) can hand the rule's one
    // (rule_id -> key, generation) mapping to someone else while this claim still
    // says it holds it. A claim that no longer owns the mapping holds none, so its
    // release succeeds as a no-op: it clears the belief and cannot fail, which keeps
    // the failure path below (and its test seam) for a release that would actually
    // mutate the index. Checked BEFORE the try for that reason.
    if (!index_->owns(claim.key, claim.rule_id, claim.generation)) {
        claim.index_held = false;
        return true;
    }

    // Adversarial re-review r2 C2: remove FIRST, clear the ownership flag AFTER.
    // remove_rule's one allocation (its key copy) precedes its mutation, so a throw
    // leaves both the index mapping and index_held intact - the next release for this
    // claim (the drain's finished sweep, a later detach) retries and succeeds. The
    // old order cleared the flag first, so a throw left a stale mapping that nothing
    // could ever remove: the key's refcount never reached zero again (no disarm on
    // the real owner's detach - a leaked subscription) and a same-key re-attach of
    // the rule could hit a ghost entry.
    //
    // Adversarial re-review r3 C2/C3: noexcept BY CONSTRUCTION. Callers reach this
    // from on_arm_complete() (noexcept: the finished sweep, publish_locked's fill-in,
    // the refill's fail_all_claims_locked) and from begin_stop() (which runs from the
    // destructor); before this round remove_rule's one allocation - the key copy it
    // RETURNS, which this caller never needed - could cross those noexcept boundaries
    // into std::terminate. SparkKeyRuleIndex::erase_rule is the same walk without that
    // copy: finds on stored strings and erases by iterator, nothing that can throw.
    // The try/catch below exists for the test seam (which throws to prove the
    // containment shape) and as defence in depth: a failure is counted, reported as
    // `false`, and index_held stays true so the next release retries.
    try {
        index_remove_fault_here_for_test(); // seam: "the index removal threw"
        // rung 9c PR-5a (#4221 up-101): pass claim.generation, not just claim.rule_id.
        // `index_held` alone does NOT stop a stale, retried release from clobbering a
        // replacement's mapping - it only stops THIS claim object calling erase twice.
        // A DIFFERENT, older claim's legitimately-retried release (fail_all_claims_locked's
        // "the next same-key event... retries the release" case) can fire after a
        // same-rule re-attach has already installed a new mapping for this rule_id; the
        // generation check inside erase_rule() is what makes that a safe no-op instead of
        // an erroneous erase of the newer owner's entry. (The owns() check above now
        // stops that case before it gets here; this generation check stays as the second
        // line of defence. An earlier version of this comment claimed index_held alone
        // was sufficient - it was not; see the header doc comment on
        // SparkKeyRuleIndex::erase_rule.)
        // The ->0 edge erase_rule reports is discarded here on purpose: disarming a key whose
        // last mapping a release dropped is disarm_orphan_keys_locked's job, on the next
        // heartbeat pass.
        index_->erase_rule(claim.rule_id, claim.generation); // noexcept; idempotent
    } catch (...) {
        claim_index_release_failures_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    claim.index_held = false;
    return true;
}

std::shared_ptr<GuardianSparkRuntime::KeyClaim>
GuardianSparkRuntime::try_dispatch_head_locked(const std::string& key) {
    const auto eit = claims_.find(key);
    if (eit == claims_.end())
        return nullptr;
    sweep_terminal_queued_locked(eit->second); // never dispatch a tombstone the sweep can
                                               // release (pass-3 sg-3)
    if (eit->second.fifo.empty()) {
        claims_.erase(eit);
        return nullptr;
    }
    auto& head = eit->second.fifo.front();
    if (head->dispatch != ClaimDispatch::Queued)
        return nullptr;
    // #5322 INV-1: a dead Queued head (the sweep above could not release it, or it is
    // withdrawn / abandoned / terminal) is NEVER selected for a fresh dispatch. It would
    // arm and compensate in a loop on a free pool, or stamp the clean follower behind it
    // AdmissionRejected on a full one. It stays put until reap_stranded_claims_locked()
    // (or the next sweep) releases and pops it.
    if (is_dead_claim(*head))
        return nullptr;
    head->dispatch = ClaimDispatch::Dispatching;
    head->arm_parked = false; // #5168: a parked arm redriven by a same-key event
    return head;
}

void GuardianSparkRuntime::sweep_terminal_queued_locked(KeyClaimQueue& entry) noexcept {
    auto& fifo = entry.fifo;
    while (!fifo.empty()) {
        auto& c = fifo.front();
        // A Dispatching/Dispatched head belongs to its drain (which pops it); only a
        // claim that was never dispatched and is already terminal is a tombstone.
        if (c->dispatch != ClaimDispatch::Queued || (!c->outcome && !c->commit_exception))
            return;
        if (!release_claim_index_locked(*c))
            return; // release still failing (seam): keep the tombstone for the next retry
        fifo.pop_front();
    }
}

void GuardianSparkRuntime::fail_all_claims_locked(const std::string& key, const std::string& reason,
                                                  ClaimEnd end) {
    const auto eit = claims_.find(key);
    if (eit == claims_.end())
        return;
    auto& fifo = eit->second.fifo;
    bool all_released = true;
    for (auto& c : fifo) {
        // up-5: a Disarm claim reached here (this function's only Disarm-relevant
        // caller: submit_disarm_off_lock's Stopped branch) never holds index_held
        // (release_claim_index_locked's own no-op check makes its release trivially
        // succeed), so it is unconditionally dropped by this function either via
        // the all_released erase below or the erase_if filter - a genuine terminal
        // removal either way. Harmless no-op for every Arm claim.
        clear_retained_locked(*c);
        // consistency-auditor Gate 4 finding (this governance run, C-1): this
        // function gained a second caller (dispatch_arm_off_lock's reservation-
        // exhaustion path, up-3) that CAN reach an Arm claim holding a
        // compensation_permit. Today that specific caller only ever fires before
        // its own head's reservation succeeds, and a Disarm-only fifo can never
        // hold a live Arm claim (detach_rule_locked's own invariant) - so this was
        // provably a no-op on every reachable path even before this call was added.
        // Added anyway, matching clear_retained_locked's own defensive placement
        // one line above: release_compensation_locked() is idempotent (a no-op if
        // `c` never held a permit), and calling it here means a FUTURE caller or a
        // future up-3 change that violates either invariant above releases the
        // slot immediately rather than only when `c`'s shared_ptr eventually goes
        // out of scope via the RAII backstop (still correct either way, but this is
        // more predictable and directly testable).
        release_compensation_locked(*c);
        // noexcept; a failure (test seam / defence in depth - erase_rule cannot throw)
        // is counted and the claim keeps its index ownership for a retry.
        if (!release_claim_index_locked(*c)) {
            all_released = false;
            c->withdrawn = true; // tombstone: the drain that next runs on this key sweeps
                                 // it (retrying the release) and never commits it
        }
        if (!c->outcome) {
            // Adversarial re-review r3 C2: this copy of `reason` allocates, and this
            // function is reached from on_arm_complete() (noexcept) via the refill's
            // admission-failure branch. Contained per claim: a waiter left without an
            // outcome is still bounded by its own deadline (its abandon path finds no
            // entry and returns "arm timed out"); never a std::terminate.
            try {
                c->outcome = std::unexpected(reason);
            } catch (...) {
                claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (c->end == ClaimEnd::None)
            c->end = end;
    }
    if (all_released) {
        claims_.erase(eit); // noexcept: the key is free for the next same-key event
        return;
    }
    // Keep only the tombstones (Queued, withdrawn, index still held): the next
    // same-key attach queues behind them. A tombstone head is never dispatched (INV-1,
    // try_dispatch_head_locked); the next sweep (an attach's head drive, a detach, the
    // redrive lane's sweep-before-adopt) or the heartbeat's reap_stranded_claims_locked
    // retries its index release, pops it, and refills the live claim behind it.
    // Erase-by-iterator only: nothing here can throw.
    std::erase_if(fifo, [](const std::shared_ptr<KeyClaim>& c) { return !c->index_held; });
    for (auto& c : fifo)
        c->dispatch = ClaimDispatch::Queued;
}

std::string GuardianSparkRuntime::abandon_claim_locked(const std::string& key,
                                                       const std::shared_ptr<KeyClaim>& claim,
                                                       bool stopping) {
    // The caller-side half of the exactly-once decision, taken under the SAME
    // registry_mu_ acquisition the completion callback will take (#3816's shape, now on
    // the runtime side): either we get here first and the callback sees
    // waiter_abandoned, or the callback published first and the waiter never reaches
    // this. A timeout while the claim is still Dispatching (mid-submit()) is waiter
    // abandonment too - never erase a claim the dispatcher still expects to find.
    const std::string reason = stopping ? "stopping" : "arm timed out";
    if (claim->dispatch == ClaimDispatch::Queued) {
        // Never dispatched: queue-wait expiry. Erase it outright once its index mapping
        // is released; nothing is in flight. A failed release (#5323) keeps the claim in
        // its fifo as a withdrawn tombstone (the ordinary pop's rule), which the next
        // sweep or the heartbeat reaper pops: erasing it would leak the mapping.
        const bool released = release_or_retain_tombstone_locked(*claim);
        if (const auto eit = claims_.find(key); released && eit != claims_.end()) {
            auto& fifo = eit->second.fifo;
            for (auto it = fifo.begin(); it != fifo.end(); ++it) {
                if (*it == claim) {
                    fifo.erase(it);
                    break;
                }
            }
            if (fifo.empty())
                claims_.erase(eit);
            else
                adopt_undriven_arm_head_locked(eit->second); // #5168: a follower of a parked head
        }
        claim->end = stopping ? ClaimEnd::Stopped : ClaimEnd::WaiterTimedOutQueued;
    } else {
        // #4508 W0: candidacy never writes a generation owned by rules_.
        // A null rg means ordinary commit was attempted (the by-value argument
        // consumed it), whether that commit succeeded or threw. Nothing remains
        // on this claim that could be adopted.
        // W1: another candidate can only have become desired after this claim
        // was created, through a later attach or re-observation. A timeout is
        // not fresh desire: deactivate this incoming claim, not that candidate.
        // The walk and write cannot allocate; no separate locator can be lost.
        if (!stopping && claim->rg && !generation_committed_locked(*claim) &&
            wedge_candidate_exists_locked(claim->rule_id, claim.get()))
            claim->rg->active = false;
        release_claim_index_locked(*claim);
        claim->waiter_abandoned = true; // the completion callback finishes this episode
        // cpp-safety SHOULD (#4221, rung 9c PR-5c follow-up governance): when
        // `stopping` is true this writes ClaimEnd::Stopped DIRECTLY, bypassing
        // the WaiterTimedOutDispatched staging value that
        // reclassify_dispatching_race_locked()'s guard keys on. A stopping
        // runtime's own admission attempt also reports IoFailure::Stopped (see
        // dispatch_arm_off_lock's `real_end` computation), so this converges to
        // the same real-world value as the guard's own correction would have
        // produced - but that convergence is untested as an explicit
        // interleaving (a caller-side timeout landing here with `stopping`
        // already true, racing dispatch_arm_off_lock's own re-lock, is a
        // distinct 3-way race from the two Dispatching-window race tests this
        // PR already carries - see "the Dispatching-window race, Stopped
        // variant" in test_guardian_spark_runtime.cpp, which instead drives
        // WaiterTimedOutDispatched via expire_overdue_claims() and only THEN
        // calls begin_stop(), exercising the guard's correction path, not this
        // direct-write path). Flagging rather than adding a test: constructing
        // this exact interleaving deterministically needs a caller-side
        // wait_for_claim() timeout to land here with `stopping_` already true,
        // which existing seams (dispatch_entry_hook_for_test_, hang_next_arm)
        // don't currently give direct control over.
        claim->end = stopping ? ClaimEnd::Stopped : ClaimEnd::WaiterTimedOutDispatched;
    }
    if (!claim->outcome)
        claim->outcome = std::unexpected(reason);
    if (!stopping)
        backend_op_timeouts_.fetch_add(1, std::memory_order_relaxed);
    return reason;
}

std::expected<std::uint64_t, std::string>
GuardianSparkRuntime::wait_for_claim(const std::string& key, const std::shared_ptr<KeyClaim>& claim,
                                     std::chrono::steady_clock::time_point deadline) {
    std::unique_lock<std::mutex> lk{registry_mu_};
    claim_cv_.wait_until(lk, deadline, [&] {
        return claim->outcome.has_value() || claim->commit_exception || stopping_;
    });
    if (claim->commit_exception) {
        // The drain already undid this claim's own commit and erased it; the waiter
        // just re-raises on its own thread (existing "attach_rule throws" contract).
        const std::exception_ptr e = claim->commit_exception;
        lk.unlock();
        std::rethrow_exception(e);
    }
    if (claim->outcome)
        return *claim->outcome; // a real outcome wins over a concurrent stop
    // No outcome: the deadline elapsed, or begin_stop() flipped stopping_ while this
    // claim is dispatched (begin_stop drops QUEUED claims with an outcome itself).
    // Never dereference the empty optional - abandon under this same acquisition.
    if (!stopping_)
        count_expiry_behind_retained_disarm_locked(key, *claim);
    return std::unexpected(abandon_claim_locked(key, claim, stopping_));
}

void GuardianSparkRuntime::submit_disarm_off_lock(const std::shared_ptr<KeyClaim>& claim) {
    // A reference: a copy could throw, and attach_core() still has its new arm to dispatch
    // after this returns.
    const std::string& key = claim->key;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        const auto eit = claims_.find(key);
        if (eit == claims_.end() || eit->second.fifo.empty() || eit->second.fifo.front() != claim)
            return; // completed, dropped, or not yet the head
        if (claim->dispatch != ClaimDispatch::Queued)
            return; // another caller (or a prior admission-refusal retry) is already
                    // driving it, or it already completed
        claim->dispatch = ClaimDispatch::Dispatching;
        claim->release_epoch_at_flip = class_release_epoch_[io_class_index(claim->io_class)];
    }
    drive_dispatching_disarm_off_lock(claim);
}

void GuardianSparkRuntime::drive_dispatching_disarm_off_lock(
    const std::shared_ptr<KeyClaim>& claim) {
    // A reference, not a copy: the claim is already Dispatching, so nothing before the try
    // below may throw.
    const std::string& key = claim->key;
    // rung 9c PR-2 Unit 3 (Astra opine review Blocker 4): genuinely non-blocking now -
    // submit(), not run(). Every caller returns
    // as soon as this call is ADMITTED, not once the backend call physically
    // finishes; on_disarm_complete() below is the completion callback, invoked by
    // the detached worker whenever the real backend_->disarm() call actually
    // returns or throws - however long that takes. submit() itself has NO deadline
    // (guardian_io_executor.hpp: "there is no waiter to time out"), so the old
    // Timeout branch this function used to have is GONE, not merely moved: nothing
    // can ever pop this claim out from under a still-running backend call anymore
    // (Astra's own finding on the pre-Unit-3 code: "[run()'s] timeout branch pops
    // the claim while the backend call remains running... this is not the stronger
    // R5.2 guarantee that teardown finishes before rearm dispatch" - fixed by
    // construction, not by adding a new check).
    // #10874: a redrivable refusal that raced a slot release is submitted again here, at
    // most once per slot of the class (then it waits on the deque like any other).
    for (int recheck = 0;;) {
        IoResult<void> adm{std::unexpect, IoFailure::LaunchFailed};
        try {
            auto self = shared_from_this();
            adm = io_executor_.submit(
                claim->io_class, key,
                [backend = backend_, sub = claim->subscription]() -> int {
                    backend->disarm(sub);
                    return 0;
                },
                [self, key, claim](IoResult<int>&& r) {
                    self->on_disarm_complete(key, claim, std::move(r));
                });
        } catch (const std::exception& e) {
            try {
                spdlog::error(
                    "Guardian spark: building the disarm submission for key '{}' threw ({}) - "
                    "the disarm attempt itself failed, not just the backend call; the claim "
                    "is retained for the next same-key event or the retained-disarm sweep",
                    ::yuzu::log_key_token(key), e.what());
            } catch (...) {}
        }
        count_capacity_refusal(disarm_capacity_refusals_, claim->io_class, adm);
        {
            std::function<void()> hook;
            {
                std::lock_guard<std::mutex> lk{registry_mu_};
                hook = std::move(disarm_post_submit_hook_for_test_);
                disarm_post_submit_hook_for_test_ = nullptr;
            }
            if (hook)
                hook();
        }
        std::lock_guard<std::mutex> lk{registry_mu_};
        const auto eit = claims_.find(key);
        if (eit == claims_.end() || eit->second.fifo.empty() || eit->second.fifo.front() != claim)
            return; // the callback already ran (a fast completion) and popped/erased
                    // it, or begin_stop() dropped it meanwhile
        if (adm) {
            if (claim->dispatch == ClaimDispatch::Dispatching)
                claim->dispatch = ClaimDispatch::Dispatched;
            return;
        }
        if (adm.error() == IoFailure::Stopped) {
            // The executor refused admission at shutdown. Dropped with a count (R5.5
            // makes this the counted total); everything queued behind it goes with
            // it, since nothing can dispatch any more.
            claims_dropped_at_stop_.fetch_add(1, std::memory_order_relaxed);
            fail_all_claims_locked(key, "stopping", ClaimEnd::Stopped);
        } else {
            // Any OTHER synchronous admission refusal (capacity, key, ceiling,
            // launch, or the throw above): the backend call never ran. Retain the
            // claim at the head - never drop a disarm for capacity reasons (rung 9c
            // R5.2). A capacity or ceiling refusal is redriven when a slot frees
            // (#10874); the rest by the next same-key event or
            // redrive_retained_disarms().
            const bool may_recheck = recheck < compensation_capacity_for(claim->io_class);
            if (retain_disarm_locked(claim, adm.error(), may_recheck)) {
                ++recheck;
                continue;
            }
        }
        break;
    }
    claim_cv_.notify_all();
}

void GuardianSparkRuntime::on_disarm_complete(const std::string& key,
                                              const std::shared_ptr<KeyClaim>& claim,
                                              IoResult<int>&& r) noexcept {
    // Runs on the detached io_executor_ worker (GuardianDetachedWorkerRole marked -
    // nothing here may take GuardianEngine::mtx_; registry_mu_ is fine), exactly
    // like on_arm_complete. A disarm has no commit and no compensation to run - it
    // is best-effort teardown of an OS resource nobody wants any more - so this is
    // far smaller: decide the claim's fate, pop it if it is genuinely done, dispatch
    // whatever queued behind it.
    std::shared_ptr<KeyClaim> refill;
    std::shared_ptr<KeyClaim> class_refill; // #5168: a parked arm the freed quota admits
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        const auto eit = claims_.find(key);
        if (eit == claims_.end() || eit->second.fifo.empty() || eit->second.fifo.front() != claim)
            return; // cannot happen by construction (only this callback pops the
                    // head) - defensive: never touch a foreign entry
        auto& fifo = eit->second.fifo;
        if (!r) {
            // Only WorkerThrew is reachable here (submit() has no deadline, and
            // Stopped/other admission refusals are handled synchronously in
            // submit_disarm_off_lock above - a completion callback only ever fires
            // for a call that was genuinely admitted). Astra opine review Blocker 4:
            // "Record actual worker failure; retain for bounded retry rather than
            // pretend admission failed" - retained exactly like an admission
            // refusal (not popped, not marked terminal), but logged distinctly so
            // the two causes are never conflated in diagnostics.
            try {
                spdlog::error("Guardian spark: backend_->disarm() itself threw for key '{}' - "
                             "the disarm attempt failed on the worker, not at admission; the "
                             "claim is retained for the next same-key event or the sweep",
                             ::yuzu::log_key_token(key));
            } catch (...) {
            }
            // Not redrivable (a worker throw), so never queued and never redriven by
            // its own completion.
            (void)retain_disarm_locked(claim, r.error(), false);
            // #5168/#10874: the worker finished, so the class quota it held is free.
            class_refill = take_after_release_locked(claim->io_class, true, false, claim.get());
        } else {
            clear_retained_locked(*claim); // up-5: a retained claim's own successful
                                           // completion is exactly the moment it stops
                                           // being "currently retained" - see disarm_
                                           // retained()'s doc comment.
            claim->end = ClaimEnd::DisarmDone;
            claim->outcome = 0;
            fifo.pop_front();
            if (fifo.empty())
                claims_.erase(eit);
            else
                refill = try_dispatch_head_locked(key); // an arm queued behind this disarm
            // #5168: this disarm just freed executor quota of its class; a parked arm
            // refused for executor capacity (not only for the reservation pool) can go now.
            class_refill = take_after_release_locked(
                claim->io_class, true, refill && refill->io_class == claim->io_class, nullptr);
        }
    }
    claim_cv_.notify_all();
    if (refill)
        dispatch_arm_off_lock(key, refill);
    if (class_refill)
        dispatch_taken_guarded(class_refill);
}

std::size_t GuardianSparkRuntime::redrive_retained_disarms() {
    // rung 9c PR-2 Unit 3 (Astra opine review Blocker 4): "Provide a bounded, fair
    // maintenance pass for retained disarms. Otherwise rapid non-waiting
    // detach_all() submissions can exhaust capacity and leave deleted keys retained
    // indefinitely because no further same-key attach arrives." One attempted
    // submission per currently-Queued Disarm head, no sleeps/recursion/waiting for
    // quota - submit_disarm_off_lock's own admission-refusal handling re-retains it
    // if capacity is still unavailable, so this is safe to call as often as a
    // future heartbeat tick (Unit 5) likes. Also the general safety net for ANY
    // Queued disarm head nobody currently holds a live handle to (e.g. a caller's
    // own bookkeeping between detach_rule_locked() and submit_disarm_off_lock()
    // throwing) - the claim itself is always safely queued in claims_ regardless
    // of what happens to the caller's local handle, so this pass finds it either
    // way. Collected first, driven second (outside any lock, matching every other
    // off-lock dispatch site) since submit_disarm_off_lock takes registry_mu_
    // itself. Returns the number of claims this call attempted to redrive.
    std::vector<std::shared_ptr<KeyClaim>> retained;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        for (auto& [key, entry] : claims_) {
            if (entry.fifo.empty())
                continue;
            const auto& head = entry.fifo.front();
            if (head->kind == ClaimKind::Disarm && head->dispatch == ClaimDispatch::Queued)
                retained.push_back(head);
        }
    }
    for (const auto& c : retained)
        submit_disarm_off_lock(c);
    return retained.size();
}

bool GuardianSparkRuntime::retained_disarm_entry_valid_locked(
    const std::shared_ptr<KeyClaim>& c) const noexcept {
    if (!c || c->kind != ClaimKind::Disarm || c->dispatch != ClaimDispatch::Queued || c->outcome ||
        !c->retained_guard)
        return false;
    const auto eit = claims_.find(c->key);
    return eit != claims_.end() && !eit->second.fifo.empty() && eit->second.fifo.front() == c;
}

void GuardianSparkRuntime::enqueue_retained_disarm_locked(
    const std::shared_ptr<KeyClaim>& claim) noexcept {
    if (claim->redrive_queued)
        return;
    auto& dq = retained_disarm_waiters_[io_class_index(claim->io_class)];
    // Trim stale entries at the front; compact the whole deque only once it holds more
    // than twice the live retained count, so a push is not O(n) under a long backlog.
    while (!dq.empty()) {
        const auto c = dq.front().lock();
        if (retained_disarm_entry_valid_locked(c))
            break;
        if (c)
            c->redrive_queued = false;
        dq.pop_front();
    }
    if (dq.size() > 2 * disarm_retained_.load(std::memory_order_relaxed)) {
        std::erase_if(dq, [&](const std::weak_ptr<KeyClaim>& w) {
            const auto c = w.lock();
            if (retained_disarm_entry_valid_locked(c))
                return false;
            if (c)
                c->redrive_queued = false;
            return true;
        });
    }
    if (claim->redrive_seq == 0)
        claim->redrive_seq = ++last_redrive_seq_;
    try {
        fault_here_for_test(11); // test seam: the deque push failing
        // Ordered by first queueing, whatever order the retries settle in. The usual new
        // claim is the newest, so the back is checked before searching.
        const auto newer = [&](const std::weak_ptr<KeyClaim>& w) {
            const auto c = w.lock();
            return c && c->redrive_seq > claim->redrive_seq;
        };
        const auto last = dq.empty() ? nullptr : dq.back().lock();
        if (last && last->redrive_seq < claim->redrive_seq)
            dq.push_back(claim);
        else
            dq.insert(std::find_if(dq.begin(), dq.end(), newer), claim);
        claim->redrive_queued = true;
    } catch (...) {
        // Still a retained Queued head: redrive_retained_disarms() reaches it.
        claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
        try {
            spdlog::warn("Guardian spark: queueing the retained disarm for key '{}' threw - "
                         "the sweep will redrive it",
                         ::yuzu::log_key_token(claim->key));
        } catch (...) {}
    }
}

void GuardianSparkRuntime::count_expiry_behind_retained_disarm_locked(
    const std::string& key, const KeyClaim& claim) noexcept {
    const auto eit = claims_.find(key);
    if (eit == claims_.end() || eit->second.fifo.empty())
        return;
    const auto& head = eit->second.fifo.front();
    if (head.get() != &claim && head->kind == ClaimKind::Disarm && head->retained_guard)
        arms_expired_behind_retained_disarm_.fetch_add(1, std::memory_order_relaxed);
}

bool GuardianSparkRuntime::retain_disarm_locked(const std::shared_ptr<KeyClaim>& claim,
                                                IoFailure why, bool may_recheck) noexcept {
    const bool redrivable = is_redrivable_refusal(why);
    if (redrivable && stopping_) {
        // begin_stop()'s walk has passed (it skipped this Dispatching claim) and nothing
        // redrives after a sticky stop.
        claims_dropped_at_stop_.fetch_add(1, std::memory_order_relaxed);
        fail_all_claims_locked(claim->key, "stopping", ClaimEnd::Stopped);
        return false;
    }
    claim->dispatch = ClaimDispatch::Queued;
    ++claim->admission_rejections;
    mark_retained_locked(*claim);
    if (!redrivable && claim->redrive_queued) {
        // An earlier capacity refusal queued it; this one is for the sweep alone.
        std::erase_if(retained_disarm_waiters_[io_class_index(claim->io_class)],
                      [&](const std::weak_ptr<KeyClaim>& w) { return w.lock() == claim; });
        claim->redrive_queued = false;
        claim->redrive_seq = 0;
    }
    if (!redrivable || stopping_)
        return false;
    const auto epoch = class_release_epoch_[io_class_index(claim->io_class)];
    if (may_recheck && epoch != claim->release_epoch_at_flip) {
        // A slot freed between the refusal and this lock, and its hook found nothing
        // queued for this claim.
        claim->dispatch = ClaimDispatch::Dispatching;
        claim->release_epoch_at_flip = epoch;
        return true;
    }
    // A claim queued before keeps its place; one never queued goes to the back, however
    // often it has been refused.
    enqueue_retained_disarm_locked(claim);
    return false;
}

std::shared_ptr<GuardianSparkRuntime::KeyClaim> GuardianSparkRuntime::take_after_release_locked(
    IoClass freed, bool slot_freed, bool refill_takes_slot, const KeyClaim* skip) noexcept {
    const int reserved_extra = refill_takes_slot ? 1 : 0;
    if (!slot_freed)
        return take_parked_arm_after_release_locked(freed, reserved_extra);
    const auto idx = io_class_index(freed);
    // The epoch tells a refused disarm that a slot is open to it; one set aside for a
    // refill arm is not.
    if (!refill_takes_slot)
        ++class_release_epoch_[idx];
    auto& dq = retained_disarm_waiters_[idx];
    if (stopping_) {
        dq.clear();
        return nullptr;
    }
    while (!refill_takes_slot && !dq.empty()) {
        std::shared_ptr<KeyClaim> cand = dq.front().lock();
        dq.pop_front();
        if (cand)
            cand->redrive_queued = false;
        if (cand.get() == skip || !retained_disarm_entry_valid_locked(cand))
            continue;
        cand->dispatch = ClaimDispatch::Dispatching; // exactly one submitter from here
        cand->release_epoch_at_flip = class_release_epoch_[idx];
        return cand;
    }
    return take_parked_arm_after_release_locked(freed, reserved_extra);
}

void GuardianSparkRuntime::dispatch_taken_guarded(const std::shared_ptr<KeyClaim>& c) noexcept {
    if (c->kind == ClaimKind::Disarm)
        dispatch_retained_disarm_guarded(c);
    else
        dispatch_parked_arm_guarded(c);
}

void GuardianSparkRuntime::dispatch_retained_disarm_guarded(
    const std::shared_ptr<KeyClaim>& c) noexcept {
    disarm_redrives_on_release_.fetch_add(1, std::memory_order_relaxed);
    try {
        fault_here_for_test(10); // test seam: a throw between the take and the dispatch
        drive_dispatching_disarm_off_lock(c);
    } catch (...) {
        // Nothing completes a Dispatching claim that was never submitted: hand it back to
        // its place in the deque.
        claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
        try {
            spdlog::warn("Guardian spark: redriving the retained disarm for key '{}' threw",
                         ::yuzu::log_key_token(c->key));
        } catch (...) {}
        try {
            std::lock_guard<std::mutex> lk{registry_mu_};
            const auto eit = claims_.find(c->key);
            if (eit != claims_.end() && !eit->second.fifo.empty() &&
                eit->second.fifo.front() == c && c->dispatch == ClaimDispatch::Dispatching &&
                !c->outcome) {
                if (stopping_) {
                    claims_dropped_at_stop_.fetch_add(1, std::memory_order_relaxed);
                    fail_all_claims_locked(c->key, "stopping", ClaimEnd::Stopped);
                    claim_cv_.notify_all();
                } else {
                    c->dispatch = ClaimDispatch::Queued;
                    enqueue_retained_disarm_locked(c);
                }
            }
        } catch (...) {}
    }
}

std::size_t GuardianSparkRuntime::retained_disarm_waiter_depth_for_test() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::size_t n = 0;
    for (const auto& dq : retained_disarm_waiters_)
        n += dq.size();
    return n;
}

bool GuardianSparkRuntime::parked_arm_entry_valid_locked(
    const std::shared_ptr<KeyClaim>& c) const noexcept {
    if (!c || !c->arm_parked || c->dispatch != ClaimDispatch::Queued || c->outcome ||
        c->commit_exception || c->withdrawn || c->waiter_abandoned)
        return false;
    const auto eit = claims_.find(c->key);
    return eit != claims_.end() && !eit->second.fifo.empty() && eit->second.fifo.front() == c;
}

bool GuardianSparkRuntime::park_congested_arm_locked(const std::shared_ptr<KeyClaim>& claim) noexcept {
    // Dirty claims (the PR-5c Dispatching-window race: a caller timeout, a detach or a
    // stop landed between the head being flipped to Dispatching and this re-lock) keep
    // today's terminal path verbatim - they already carry an outcome or are about to.
    if (stopping_ || claim->outcome || claim->commit_exception || claim->withdrawn ||
        claim->waiter_abandoned)
        return false;
    claim->dispatch = ClaimDispatch::Queued;
    claim->arm_parked = true;
    const bool requeue = claim->arm_park_count++ > 0;
    if (!requeue)
        arms_parked_total_.fetch_add(1, std::memory_order_relaxed);
    auto& dq = parked_arm_waiters_[io_class_index(claim->io_class)];
    // Compact before the push: drop every dead or stale entry and any earlier entry for
    // THIS claim (a same-key redrive clears arm_parked without touching the deque, so a
    // re-park would otherwise leave a duplicate). Keeps the deque bounded by the number
    // of genuinely parked claims however long the permit pool stays exhausted. Nothing
    // here allocates or throws (weak_ptr::lock, a map find, deque::erase of moved
    // weak_ptrs).
    std::erase_if(dq, [&](const std::weak_ptr<KeyClaim>& w) {
        const auto c = w.lock();
        return c == claim || !parked_arm_entry_valid_locked(c);
    });
    try {
        fault_here_for_test(11); // test seam: the deque push failing
        if (requeue)
            dq.push_front(claim); // re-refused after a redrive: keep FIFO position
        else
            dq.push_back(claim);
    } catch (...) {
        // Undo the parking: the claim stays a clean Queued head that is in no deque, and
        // adopt_undriven_arm_head_locked() only adopts a head that is NOT marked parked,
        // so the mark and the counts are rolled back to let the next redrive_parked_arms()
        // pass re-park it. Failing that, its own deadline ends it (CongestionExpired,
        // counted here in claim_drain_failures_).
        claim->arm_parked = false;
        --claim->arm_park_count;
        if (!requeue)
            arms_parked_total_.fetch_sub(1, std::memory_order_relaxed);
        claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
    }
    return true;
}

void GuardianSparkRuntime::adopt_undriven_arm_head_locked(KeyClaimQueue& entry) noexcept {
    // A CLEAN Queued Arm head that is not parked has no dispatcher: heads are flipped to
    // Dispatching under the same lock that queues them, so the only ways to get here are
    // (a) the head ahead of it was erased (a parked head withdrawn or expired, leaving
    // its same-key follower), (b) a deque push failed, (c) a dispatch of a taken claim
    // threw, or (d) a double-fault recovery in on_arm_complete / finalize_arm_compensation /
    // dispatch_arm_off_lock handed a head back to Queued (its own comment says the claim
    // may already have committed: a re-arm of a committed key fails at keys_.emplace and is
    // compensated, never leaked, so driving it here is safe; the redundant arm is the cost).
    // Park it so the permit-release hooks and redrive_parked_arms() reach it.
    //
    // #5322: a dead Queued head is never parked or dispatched (INV-1), so sweep first: a
    // tombstone whose release now succeeds is popped and the follower it exposed becomes
    // the head this function adopts. An entry the sweep empties is LEFT in place (the
    // callers range-for claims_, so erasing it here would invalidate them); every consumer
    // tolerates an empty entry and reap_stranded_claims_locked() erases it.
    sweep_terminal_queued_locked(entry);
    if (entry.fifo.empty())
        return;
    const auto& head = entry.fifo.front();
    if (head->kind != ClaimKind::Arm || head->dispatch != ClaimDispatch::Queued || head->arm_parked)
        return;
    (void)park_congested_arm_locked(head);
}

std::shared_ptr<GuardianSparkRuntime::KeyClaim>
GuardianSparkRuntime::take_parked_arm_locked(IoClass c, int reserved_extra) noexcept {
    auto& dq = parked_arm_waiters_[io_class_index(c)];
    while (!dq.empty()) {
        if (stopping_) {
            dq.clear();
            return nullptr;
        }
        std::shared_ptr<KeyClaim> cand = dq.front().lock();
        if (!parked_arm_entry_valid_locked(cand)) {
            dq.pop_front(); // stale: dropped, resolved or replaced since it was parked
            continue;
        }
        if (compensation_reserved_count_[io_class_index(c)].load(std::memory_order_relaxed) +
                reserved_extra >=
            compensation_capacity_for(c))
            return nullptr; // no free permit: leave the queue intact for the next release
        dq.pop_front();
        cand->dispatch = ClaimDispatch::Dispatching;
        cand->arm_parked = false;
        return cand;
    }
    return nullptr;
}

std::shared_ptr<GuardianSparkRuntime::KeyClaim>
GuardianSparkRuntime::take_parked_arm_after_release_locked(IoClass freed,
                                                           int reserved_extra) noexcept {
    // The class whose permit/quota just freed goes first. The others follow because a
    // CeilingExhausted refusal is global: any worker finishing frees alive-count for
    // every class, so a parked arm of another class may now be admissible. The
    // reservation check inside take_parked_arm_locked is per class, so this cannot
    // over-admit.
    if (auto c = take_parked_arm_locked(freed, reserved_extra))
        return c;
    for (std::size_t i = 0; i < kIoClassCount; ++i) {
        const auto cls = static_cast<IoClass>(i);
        if (cls == freed)
            continue;
        if (auto c = take_parked_arm_locked(cls, 0))
            return c;
    }
    return nullptr;
}

void GuardianSparkRuntime::release_compensation_and_drain_locked(
    KeyClaim& claim, const std::shared_ptr<KeyClaim>& refill,
    std::shared_ptr<KeyClaim>& class_refill, bool slot_freed) noexcept {
    release_compensation_locked(claim);
    if (!class_refill)
        class_refill = take_after_release_locked(
            claim.io_class, slot_freed, refill && refill->io_class == claim.io_class, nullptr);
}

std::size_t GuardianSparkRuntime::arms_parked() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::size_t n = 0;
    for (const auto& [key, entry] : claims_) {
        if (entry.fifo.empty())
            continue;
        const auto& head = entry.fifo.front();
        if (head->kind == ClaimKind::Arm && head->arm_parked &&
            head->dispatch == ClaimDispatch::Queued && !head->outcome && !head->commit_exception)
            ++n;
    }
    return n;
}

std::size_t GuardianSparkRuntime::retained_tombstones() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::size_t n = 0;
    for (const auto& [key, entry] : claims_) {
        for (const auto& c : entry.fifo) {
            if (c->kind == ClaimKind::Arm && c->dispatch == ClaimDispatch::Queued &&
                (c->outcome || c->commit_exception) && c->index_held &&
                index_->owns(key, c->rule_id, c->generation))
                ++n;
        }
    }
    return n;
}

std::optional<std::chrono::steady_clock::duration>
GuardianSparkRuntime::oldest_pending_disarm_age_locked(
    std::chrono::steady_clock::time_point now) const {
    std::optional<std::chrono::steady_clock::duration> oldest;
    for (const auto& [key, entry] : claims_) {
        if (entry.fifo.empty())
            continue;
        const auto& head = entry.fifo.front();
        if (head->kind != ClaimKind::Disarm || head->outcome)
            continue;
        // A `now` before the claim's creation (a caller-supplied clock) reads as zero.
        const auto age = std::max(now - head->created_at, std::chrono::steady_clock::duration::zero());
        if (!oldest || age > *oldest)
            oldest = age;
    }
    return oldest;
}

std::optional<std::chrono::steady_clock::duration>
GuardianSparkRuntime::oldest_pending_disarm_age(std::chrono::steady_clock::time_point now) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return oldest_pending_disarm_age_locked(now);
}

std::optional<std::chrono::steady_clock::duration>
GuardianSparkRuntime::oldest_outstanding_compensation_age_locked(
    std::chrono::steady_clock::time_point now) const {
    std::optional<std::chrono::steady_clock::duration> oldest;
    for (const auto& [key, entry] : claims_) {
        for (const auto& c : entry.fifo) {
            if (c->compensation_finished ||
                c->compensation_deadline == std::chrono::steady_clock::time_point{})
                continue;
            // The deadline was set once, at the owed instant, plus backend_op_deadline.
            const auto owed_at = c->compensation_deadline - cfg_.backend_op_deadline;
            // A `now` before the owed instant (a caller-supplied clock) reads as zero.
            const auto age = std::max(now - owed_at, std::chrono::steady_clock::duration::zero());
            if (!oldest || age > *oldest)
                oldest = age;
        }
    }
    return oldest;
}

std::optional<std::chrono::steady_clock::duration>
GuardianSparkRuntime::oldest_outstanding_compensation_age(
    std::chrono::steady_clock::time_point now) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return oldest_outstanding_compensation_age_locked(now);
}

void GuardianSparkRuntime::observe_pending_disarms_locked(
    std::chrono::steady_clock::time_point now, ExpireWarns& warns) {
    for (auto& [key, entry] : claims_) {
        if (entry.fifo.empty())
            continue;
        auto& head = entry.fifo.front();
        if (head->kind != ClaimKind::Disarm || head->outcome || head->disarm_deadline_observed)
            continue;
        const auto age = now - head->created_at;
        if (age <= kDisarmPendingObserveThreshold)
            continue;
        // Latch and count first (neither can throw), so the once-per-claim contract holds
        // even when the warn copy below fails or the per-pass warn cap is already spent.
        head->disarm_deadline_observed = true;
        disarm_deadline_elapsed_.fetch_add(1, std::memory_order_relaxed);
        if (warns.disarms.size() >= kDisarmPendingWarnsPerPass) {
            ++warns.disarms_more; // counted, not warned individually: the summary line says so
            continue;
        }
        try {
            warns.disarms.push_back(DisarmObservation{key, age});
        } catch (...) {
            ++warns.disarms_more;
        }
    }
}

std::vector<std::string> GuardianSparkRuntime::invariant_violations_for_test(
    bool allow_orphans) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::vector<std::string> out;
    for (const auto& [rule_id, rg] : rules_) {
        const auto key = index_->key_for_rule(rule_id);
        if (!key) {
            out.push_back("rule '" + rule_id + "' has no index mapping");
            continue;
        }
        if (!index_->owns(*key, rule_id, rg->generation))
            out.push_back("rule '" + rule_id + "' generation " + std::to_string(rg->generation) +
                          " does not own its mapping");
        if (!keys_.contains(*key))
            out.push_back("rule '" + rule_id + "' maps to a key absent from keys_");
    }
    // #4472 tripwire: compensation_finished=true is written in the SAME critical section as
    // the pop (or the dispatch -> Queued double-fault hand-back), so a claim that ever owed a
    // compensation (deadline set) and now reads finished must not still be a Dispatched /
    // Dispatching head. See wedge_episode_locked's invariant comment.
    //
    // Which writer legs the tripwire test drives: the normal finalize pop, finalize's catch
    // when the claim already carries an outcome (the pop), and the direct-disarm fallback.
    // NOT driven (no clean fault seam reaches them): the dispatch -> Queued hand-back, in
    // finalize_arm_compensation's catch and in on_arm_complete's inline double-fault catch,
    // which leaves a no-outcome claim Queued with finished=true and the deadline still set.
    // Known false positive for that undriven leg: once such a claim is re-driven it reads
    // Dispatched again with finished=true, which is a legitimate in-flight state this clause
    // would flag. The clause is deliberately NOT narrowed (for example to require an outcome)
    // because that would stop it catching a finished=true written early on a claim that has no
    // outcome yet. Whoever adds a test that drives the hand-back must refine the clause then.
    for (const auto& [key, entry] : claims_)
        for (const auto& c : entry.fifo)
            if (c->compensation_finished &&
                c->compensation_deadline != std::chrono::steady_clock::time_point{} &&
                (c->dispatch == ClaimDispatch::Dispatched ||
                 c->dispatch == ClaimDispatch::Dispatching))
                out.push_back("claim on a key reads compensation_finished while still in flight "
                              "(finished must be written with the pop)");
    for (const auto& [key, pk] : keys_) {
        if (index_->refcount(key) > 0)
            continue;
        const auto cit = claims_.find(key);
        if (cit != claims_.end() && !cit->second.fifo.empty())
            continue;
        if (!allow_orphans)
            out.push_back("keys_ entry with subscription " + std::to_string(pk->subscription) +
                          " has refcount 0 and no queued claim (an unhealed orphan watcher)");
    }
    return out;
}

std::size_t GuardianSparkRuntime::parked_arm_waiter_depth_for_test() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::size_t n = 0;
    for (const auto& dq : parked_arm_waiters_)
        n += dq.size();
    return n;
}

void GuardianSparkRuntime::dispatch_parked_arm_guarded(const std::shared_ptr<KeyClaim>& c) noexcept {
    arm_redrives_.fetch_add(1, std::memory_order_relaxed);
    try {
        fault_here_for_test(10); // test seam: a throw between the take and the dispatch
        dispatch_arm_off_lock(c->key, c);
    } catch (...) {
        // The take flipped the claim to Dispatching and nothing completes a Dispatching
        // claim that was never submitted: hand it back as an un-parked Queued head so the
        // next redrive pass adopts it. If even taking registry_mu_ throws (std::system_error,
        // not reachable in practice) the claim stays Dispatching; that is the same
        // exposure every other off-lock dispatch site in this file already has.
        claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
        try {
            std::lock_guard<std::mutex> lk{registry_mu_};
            if (c->dispatch == ClaimDispatch::Dispatching && !c->outcome && !c->commit_exception) {
                if (stopping_) {
                    // begin_stop()'s walk skipped this claim (it was Dispatching), and
                    // nothing redrives after a sticky stop: drop it the way that walk
                    // drops a Queued claim (release its index mapping, publish a counted
                    // "stopping" outcome, erase it from the fifo) so the receipt does not
                    // stay Pending and no residue is left behind.
                    release_claim_index_locked(*c); // noexcept
                    c->outcome = std::unexpected(std::string{"stopping"});
                    c->end = ClaimEnd::Stopped;
                    claims_dropped_at_stop_.fetch_add(1, std::memory_order_relaxed);
                    if (const auto eit = claims_.find(c->key); eit != claims_.end()) {
                        std::erase(eit->second.fifo, c);
                        if (eit->second.fifo.empty())
                            claims_.erase(eit);
                    }
                    claim_cv_.notify_all();
                } else {
                    c->dispatch = ClaimDispatch::Queued;
                    c->arm_parked = false;
                }
            }
        } catch (...) {
        }
    }
}

std::size_t GuardianSparkRuntime::redrive_parked_arms() {
    // One claim at a time: take under the lock, dispatch off it (dispatch_arm_off_lock
    // takes registry_mu_ itself). Nothing is collected into a container, so no
    // allocation can fail between a claim being flipped to Dispatching and its
    // dispatch. At most one class-capacity's worth per class per pass, and a claim that
    // is refused again (re-parked by dispatch_arm_off_lock) ends that class's pass, so
    // this cannot spin.
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        for (auto& [key, entry] : claims_)
            adopt_undriven_arm_head_locked(entry);
    }
    std::size_t attempted = 0;
    for (std::size_t i = 0; i < kIoClassCount; ++i) {
        const auto cls = static_cast<IoClass>(i);
        for (int k = 0; k < compensation_capacity_for(cls); ++k) {
            std::shared_ptr<KeyClaim> c;
            {
                std::lock_guard<std::mutex> lk{registry_mu_};
                c = take_parked_arm_locked(cls, 0);
            }
            if (!c)
                break;
            ++attempted;
            dispatch_parked_arm_guarded(c);
            std::lock_guard<std::mutex> lk{registry_mu_};
            if (c->arm_parked || c->dispatch == ClaimDispatch::Queued)
                break; // refused again (or reverted): stop this class for this pass
        }
    }
    return attempted;
}

void GuardianSparkRuntime::dispatch_arm_off_lock(const std::string& key,
                                                 const std::shared_ptr<KeyClaim>& claim) {
    // The claim is the Dispatching head; nothing else can dispatch it. Build the
    // submit() call: `fn` is the bare backend call (it needs nothing from this
    // runtime - #3816); the completion callback captures self_keepalive, NOT `this`,
    // because it runs on a detached io_executor_ worker that may outlive
    // ~GuardianSparkRuntime() (the class's established off-thread capture pattern).
    // shared_from_this()'s documented bad_weak_ptr, a bad_alloc copying `spec`, or a
    // synchronous admission refusal all land in the same place: the claim never
    // launched, no callback will ever fire, so fail the head and every arm queued
    // behind it here (they were all waiting on this one backend call).
    if (claim->kind != ClaimKind::Arm) {
        // Defensive: only an Arm claim is ever handed here (the FIFO invariant puts a
        // Disarm only at the head of an otherwise-empty entry, and every refill site
        // pops the disarm first). Hand a mis-routed disarm back to the retained state
        // rather than arm a spec it does not carry.
        assert(false && "dispatch_arm_off_lock: not an Arm claim");
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (claim->dispatch == ClaimDispatch::Dispatching)
            claim->dispatch = ClaimDispatch::Queued;
        return;
    }
    // rung 9c PR-5c (#4221) test seam: default-empty, one-shot, fired here at entry -
    // before this function takes registry_mu_ at all, so a hook body is free to call
    // expire_overdue_claims() (or anything else needing that lock) without deadlocking.
    // This is the window a caller-side timeout needs to land in, racing either the
    // reservation check just below or the executor submission further down, to
    // reproduce the Dispatching-window race deterministically.
    {
        std::function<void()> entry_hook;
        {
            std::lock_guard<std::mutex> lk{registry_mu_};
            entry_hook = std::move(dispatch_entry_hook_for_test_);
        }
        if (entry_hook)
            entry_hook();
    }
    // up-3 (#4221): reserve this claim's compensating-disarm slot BEFORE the arm is
    // ever submitted, while no subscription exists yet - see
    // compensation_reserved_count_'s header comment for why this is a separate,
    // runtime-side pool rather than an io_executor_ admission. On exhaustion (#5168)
    // a CLEAN claim is parked (park_congested_arm_locked) and redriven when a permit
    // frees; a dirty one fails the way an ordinary capacity refusal fails. Either way
    // this happens before any backend arm runs - never leave an undriven Dispatching
    // claim, never dispatch the arm.
    {
        bool refused = false;
        {
            std::lock_guard<std::mutex> lk{registry_mu_};
            const auto eit = claims_.find(key);
            if (eit == claims_.end() || eit->second.fifo.empty() || eit->second.fifo.front() != claim)
                return; // already resolved/replaced before dispatch even began
            // #5322 INV-1 entry guard, the FIRST arm of this chain (a standalone `if` would
            // still run the reservation below on a claim this guard just erased). A
            // claim withdrawn or carrying a commit throw during the Dispatching window
            // (the entry hook above, a detach, a caller timeout) must not reach the backend:
            // arming it would only be compensated again. NOT the full dead predicate: a
            // waiter_abandoned claim that carries an outcome must still reach the
            // reservation so reclassify_dispatching_race_locked and late adoption work.
            if (claim->withdrawn || claim->commit_exception) {
                if (stopping_) {
                    // begin_stop()'s walk skipped it (it was Dispatching) and nothing
                    // redrives after a sticky stop: drop it as that walk drops a Queued
                    // claim, so the receipt does not stay Pending and no residue is left.
                    clear_retained_locked(*claim);
                    release_claim_index_locked(*claim); // noexcept
                    try {
                        if (!claim->outcome)
                            claim->outcome = std::unexpected(std::string{"stopping"});
                    } catch (...) {
                    }
                    if (claim->end == ClaimEnd::None)
                        claim->end = ClaimEnd::Stopped;
                    claims_dropped_at_stop_.fetch_add(1, std::memory_order_relaxed);
                    std::erase(eit->second.fifo, claim);
                    if (eit->second.fifo.empty())
                        claims_.erase(eit);
                } else {
                    // Back to Queued: the heartbeat's reaper (or the next sweep) releases and
                    // pops it and refills the follower behind it.
                    claim->dispatch = ClaimDispatch::Queued;
                    claim->arm_parked = false;
                }
                refused = true;
            } else if (auto permit = try_reserve_compensation_locked(claim->io_class)) {
                // rung 9c PR-5b hardening (this governance run): the permit now
                // lives on the claim itself (KeyClaim::compensation_permit, an
                // RAII CompensationPermit) rather than a plain bool - see that
                // class's own doc comment for why. Nothing else about this branch
                // changes.
                claim->compensation_permit = std::move(*permit);
            } else if (park_congested_arm_locked(claim)) {
                // #5168: a CONGESTION refusal of a clean claim is not terminal. The pool
                // is full only because earlier arms of this class have not yet published
                // (their permits are released at publish, after the executor already
                // freed the quota), so this arm is handed back to Queued and redriven
                // the moment a permit frees. It holds nothing, dispatched nothing, and
                // never entered backend arm() - up-3's guarantee is untouched.
                refused = true;
                compensation_reservation_refused_.fetch_add(1, std::memory_order_relaxed);
            } else {
                refused = true;
                compensation_reservation_refused_.fetch_add(1, std::memory_order_relaxed);
                // Dispatching-window race (rung 9c PR-5c, #4221): this claim may already
                // carry a stale WaiterTimedOutDispatched from a caller timeout that raced
                // this same re-lock - see reclassify_dispatching_race_locked()'s own doc
                // comment. Correct it before fail_all_claims_locked()'s guard would
                // otherwise leave it in place.
                reclassify_dispatching_race_locked(*claim, ClaimEnd::AdmissionRejected);
                try {
                    std::string reason{kCompensationReservationExhausted};
                    fail_all_claims_locked(key, reason, ClaimEnd::AdmissionRejected);
                } catch (...) {
                    claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
                    if (claim->dispatch == ClaimDispatch::Dispatching)
                        claim->dispatch = ClaimDispatch::Queued;
                }
            }
        }
        if (refused) {
            claim_cv_.notify_all();
            return;
        }
    }
    IoResult<void> adm{std::unexpect, IoFailure::LaunchFailed};
    try {
        auto self = shared_from_this();
        adm = io_executor_.submit(
            claim->io_class, key,
            [backend = backend_, spec = claim->spec]() -> std::expected<std::uint64_t, std::string> {
                return backend->arm(spec);
            },
            [self, key, claim](IoResult<std::expected<std::uint64_t, std::string>>&& r) {
                self->on_arm_complete(key, claim, std::move(r));
            });
    } catch (const std::exception& e) {
        try {
            spdlog::error("Guardian spark: building the arm submission for key '{}' threw ({}) - "
                          "the arm was never dispatched",
                          ::yuzu::log_key_token(key), e.what());
        } catch (...) {
        }
    }
    count_capacity_refusal(arm_capacity_refusals_, claim->io_class, adm);
    std::shared_ptr<KeyClaim> parked_refill; // #5168: a parked arm this call admits
    {
        std::unique_lock<std::mutex> lk{registry_mu_};
        const auto eit = claims_.find(key);
        if (eit == claims_.end() || eit->second.fifo.empty() || eit->second.fifo.front() != claim) {
            // The callback already ran (before submit() even returned) and erased or
            // replaced it - never touch whatever occupies the key now. If admission
            // itself failed, the callback never fired and never will; nothing else
            // will ever release this claim's reservation, so this call must, and the
            // freed permit may admit a parked arm (dispatched after the lock is dropped).
            if (!adm) {
                release_compensation_and_drain_locked(*claim, nullptr, parked_refill, false);
                lk.unlock();
                if (parked_refill)
                    dispatch_taken_guarded(parked_refill);
            }
            return;
        }
        if (adm) {
            if (claim->dispatch == ClaimDispatch::Dispatching)
                claim->dispatch = ClaimDispatch::Dispatched;
            return;
        }
        // Synchronous submission failure (a throw building the call, or an executor
        // admission refusal): no arm was ever dispatched, so nothing can ever need
        // compensation for this claim - release its reservation now, in the same
        // critical section as the rest of this failure's bookkeeping.
        release_compensation_locked(*claim);
        // #5168: executor CapacityExhausted / CeilingExhausted is congestion, like the
        // reservation pool above: park a clean claim instead of failing it. Every other
        // refusal (Stopped, AlreadyRunning, LaunchFailed, a throw building the call)
        // stays terminal. A completion callback that ran between this submit() refusal
        // and this re-lock found no parked claim to admit, so a FIRST parking gets ONE
        // immediate retry (arm_park_count == 1); a claim refused again waits for the next
        // permit-release hook or redrive_parked_arms(), so this cannot spin.
        if ((adm.error() == IoFailure::CapacityExhausted ||
             adm.error() == IoFailure::CeilingExhausted) &&
            park_congested_arm_locked(claim)) {
            if (claim->arm_park_count == 1)
                parked_refill = take_parked_arm_after_release_locked(claim->io_class, 0);
        } else {
            // Adversarial re-review r3 C2: this branch is reached from on_arm_complete()
            // (noexcept) when a refill's admission is refused, and the reason string
            // allocates. Contained: on a throw the head is handed back to Queued (a
            // nothrow enum write) so the next same-key event - an attach, a detach,
            // begin_stop - re-drives or drops it, the failure is counted, and the
            // claims' waiters stay bounded by their own deadlines. Nothing crosses the
            // noexcept boundary. fail_all_claims_locked itself is contained per claim.
            try {
                const ClaimEnd real_end = adm.error() == IoFailure::Stopped ? ClaimEnd::Stopped
                                                                            : ClaimEnd::AdmissionRejected;
                // Dispatching-window race (rung 9c PR-5c, #4221): see
                // reclassify_dispatching_race_locked()'s own doc comment. Done before the
                // reason-string allocation below so the corrected classification survives
                // even if that allocation throws.
                reclassify_dispatching_race_locked(*claim, real_end);
                // Timeout/WorkerThrew are unreachable at admission (submit() has no
                // deadline; a throw happens on the worker) - the shared map keeps them so
                // the two sites can never drift (governance consistency c-1).
                std::string reason{arm_failure_reason(adm.error())};
                fail_all_claims_locked(key, reason, real_end);
            } catch (...) {
                claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
                if (claim->dispatch == ClaimDispatch::Dispatching)
                    claim->dispatch = ClaimDispatch::Queued; // recoverable: re-driven by the next event
            }
            // No drain here even though a permit was released: a terminal refusal
            // (LaunchFailed, AlreadyRunning, Stopped) is systemic, and draining would make
            // every failed arm dispatch the next parked one from this tail, recursing once
            // per parked claim. The next completion hook or redrive_parked_arms() admits it.
        }
    }
    claim_cv_.notify_all();
    if (parked_refill)
        dispatch_taken_guarded(parked_refill);
}

void GuardianSparkRuntime::fault_here_for_test(int point) {
    int expected = point;
    if (drain_fault_point_for_test_.compare_exchange_strong(expected, 0)) {
        // ch-1 (#4221): points 6/7/9 name fill-in-outcome allocations
        // (std::unexpected(std::string{...})) - point 9 is synthesize_fallback_
        // outcome_locked()'s own equivalent line, added this governance run
        // alongside dropping that function's incorrect `noexcept` (consistency-
        // auditor Gate 4 finding: the "mirror" function had no fault seam of its
        // own, unlike the loop it mirrors). Inject the exact exception each
        // allocation would actually throw under real memory pressure, matching
        // point 1's existing precedent, not a generic runtime_error.
        if (point == 1 || point == 6 || point == 7 || point == 8 || point == 9)
            throw std::bad_alloc{};
        throw std::runtime_error("drain fault point " + std::to_string(point) + " (test seam)");
    }
}

bool GuardianSparkRuntime::release_or_retain_tombstone_locked(KeyClaim& c) noexcept {
    if (release_claim_index_locked(c))
        return true;
    c.withdrawn = true;
    c.dispatch = ClaimDispatch::Queued; // sweepable (sweep requires Queued)
    return false;
}

bool GuardianSparkRuntime::publish_arm_verdicts_locked(
    const std::string& key, const std::shared_ptr<KeyClaim>& claim,
    const std::vector<std::shared_ptr<KeyClaim>>& finished,
    std::vector<std::pair<std::shared_ptr<KeyClaim>, ArmVerdict>>& verdicts, bool firewall,
    std::shared_ptr<KeyClaim>& refill) {
    // registry_mu_ held (see the declaration's doc comment). PUBLISH the staged
    // verdicts, then pop the claims this drain finished (they are a prefix of the
    // fifo; new claims that queued behind the head meanwhile follow them), stopping at
    // the first whose index release fails: it is retained as a tombstone, with the
    // claims behind it, and the same-call refill sweep below retries it. A claim
    // that already carries an outcome (a withdrawal published by detach_rule_locked,
    // an abandonment by its waiter) keeps it - the staged verdict fills only an
    // empty slot. Called exactly once per path (on_arm_complete's inline call, or
    // finalize_arm_compensation's deferred one) - neither re-runs it after a throw.
    // What "idempotent" means here: the per-claim `c->outcome || c->commit_exception`
    // guard above is what makes a claim's terminal state stick regardless of which
    // path published it, not repeated invocation of this function.
    const auto eit = claims_.find(key);
    if (eit == claims_.end())
        return true;
    auto& fifo = eit->second.fifo;
    for (auto& [c, v] : verdicts) {
        if (c->outcome || c->commit_exception)
            continue;
        if (v.ex)
            c->commit_exception = v.ex;
        else
            c->outcome = std::move(v.outcome);
        if (c->end == ClaimEnd::None)
            c->end = v.end;
    }
    fault_here_for_test(3); // seam: "the publish threw after the outcomes were written, before the pop"
    for (const auto& c : finished) {
        if (!c->outcome && !c->commit_exception) {
            // No verdict was staged for this claim: the drain threw before it got
            // there. Say what is TRUE: if its commit already ran (rules_ carries its
            // generation) the rule is live and the waiter gets its generation -
            // never "failed" for an armed rule (C2's second window); otherwise
            // it never committed and fails plainly.
            if (c->kind == ClaimKind::Arm && generation_committed_locked(*c)) {
                c->index_held = false; // ownership is rules_/keys_'s
                c->outcome = c->generation;
                c->end = ClaimEnd::Committed;
            } else {
                release_claim_index_locked(*c);
                fault_here_for_test(6); // ch-1 (#4221): "the finished loop's own
                                        // fill-in allocation threw" - downstream of
                                        // point 3, the seam that criterion actually
                                        // names and was missing until now.
                c->outcome = std::unexpected(std::string{"arm drain failed"});
                c->end = ClaimEnd::CommitThrew;
            }
        }
        if (release_or_retain_tombstone_locked(*c) && !fifo.empty() && fifo.front() == c)
            fifo.pop_front();
    }
    if (firewall && finished.empty() && !fifo.empty() && fifo.front() == claim) {
        // finished was never filled (the drain threw before its fifo snapshot): the head
        // is still here. Drop the entry. The `finished.empty()` guard is what keeps this
        // literally true: a non-empty `finished` always starts with the head, and the loop
        // above retains it at the front when its index release fails, so without the guard
        // that retained head would fail every fifo claim - including live followers queued
        // after the snapshot, which are not in `finished` and are still owed their arm.
        for (auto& c : fifo) {
            // Governance pass-3 cs-2: a claim whose index release fails (seam /
            // defence in depth) is KEPT as a Queued tombstone holding its mapping,
            // never dropped - dropping it would leave a ghost (key, rule) mapping
            // that makes the next same-key attach take the shared-watcher branch
            // for a key that has no PerKey. The refill sweep below
            // (try_dispatch_head_locked) retries it.
            (void)release_or_retain_tombstone_locked(*c);
            if (!c->outcome) {
                fault_here_for_test(7); // ch-1: the SIBLING fill-in allocation, in
                                        // the firewall loop - shares this function
                                        // with the one above but has its own catch
                                        // recovery at each of the 3 call sites.
                c->outcome = std::unexpected(std::string{"arm drain failed"});
            }
            if (c->end == ClaimEnd::None)
                c->end = ClaimEnd::CommitThrew;
        }
        std::erase_if(fifo, [](const std::shared_ptr<KeyClaim>& c) { return !c->index_held; });
    }
    if (fifo.empty())
        claims_.erase(eit);
    else
        refill = try_dispatch_head_locked(key);
    return true;
}

void GuardianSparkRuntime::direct_disarm_fallback(const std::string& key, std::uint64_t sub) noexcept {
    try {
        backend_->disarm(sub);
    } catch (const std::exception& e) {
        try {
            spdlog::error("Guardian spark: compensating-disarm direct fallback for key '{}' "
                         "threw ({}) - best-effort teardown only, not retried again",
                         ::yuzu::log_key_token(key), e.what());
        } catch (...) {
        }
    } catch (...) {
    }
}

void GuardianSparkRuntime::finalize_arm_compensation(std::shared_ptr<ArmCompensation> cont,
                                                     bool slot_freed) noexcept {
    // Runs on the detached io_executor_ worker that completed the compensating
    // disarm (or, on a synchronous admission refusal, on-the-arm-completion worker
    // that called this directly) - same thread-role guarantees as on_arm_complete
    // itself. Carries on_arm_complete's own former step-3 shape verbatim: a single
    // try wraps the (possibly firewalled) publish, a single catch counts the
    // failure and runs the SAME best-effort recovery (hand the head back to Queued,
    // or pop it if its verdict is already published) so a throw here can never
    // wedge the key until restart.
    std::shared_ptr<KeyClaim> refill;
    std::shared_ptr<KeyClaim> class_refill; // #5168: a parked arm this permit release admits
    try {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (cont->firewalled)
            claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
        publish_arm_verdicts_locked(cont->key, cont->claim, cont->finished, cont->verdicts,
                                    cont->firewalled, refill);
        // up-3: the compensating disarm this continuation carried has now genuinely
        // completed (successfully or best-effort-failed - direct_disarm_fallback's
        // own contract) and its verdict is published. Same critical section as the
        // pop above.
        release_compensation_and_drain_locked(*cont->claim, refill, class_refill, slot_freed);
        cont->claim->compensation_finished = true;
    } catch (...) {
        claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
        try {
            std::lock_guard<std::mutex> lk{registry_mu_};
            release_compensation_and_drain_locked(*cont->claim, refill, class_refill, slot_freed);
            cont->claim->compensation_finished = true;
            const auto eit = claims_.find(cont->key);
            if (eit != claims_.end() && !eit->second.fifo.empty() &&
                eit->second.fifo.front() == cont->claim) {
                if (cont->claim->outcome || cont->claim->commit_exception) {
                    if (release_or_retain_tombstone_locked(*cont->claim))
                        eit->second.fifo.pop_front();
                    if (eit->second.fifo.empty())
                        claims_.erase(eit);
                    else
                        refill = try_dispatch_head_locked(cont->key);
                } else {
                    cont->claim->dispatch = ClaimDispatch::Queued;
                }
            }
        } catch (...) {
        }
    }
    claim_cv_.notify_all();
    try {
        if (cont->waker)
            cont->waker();
        if (cont->outbox_waker)
            cont->outbox_waker();
    } catch (...) {
    }
    if (refill)
        dispatch_arm_off_lock(cont->key, refill);
    if (class_refill)
        dispatch_taken_guarded(class_refill);
}

void GuardianSparkRuntime::on_arm_complete(const std::string& key,
                                           const std::shared_ptr<KeyClaim>& claim,
                                           IoResult<std::expected<std::uint64_t, std::string>>&& r) noexcept {
    // Runs on the detached io_executor_ worker (GuardianDetachedWorkerRole marked -
    // nothing here may take GuardianEngine::mtx_; registry_mu_/outbox_mu_ are fine).
    //
    // Shape (rung 9c R5.2, commit-in-callback; rung 9c PR-2 Unit 4 changed step 2/3
    // from a blocking wait to an async hand-off - see below): (1) under registry_mu_,
    // decide the outcome of the head and every sibling and perform the commits. Then
    // ONE of two paths, chosen by whether a live subscription is left that nobody
    // adopted:
    //   - NOTHING TO DISARM (the ordinary adopted commit, or a failure with no live
    //     subscription): the outcomes are PUBLISHED and the finished claims POPPED
    //     inside this same acquisition. There is no instant at which keys_[key] is
    //     written while the head still sits in claims_[key] without an outcome - a
    //     same-key attach arriving after the unlock sees the committed watcher and
    //     joins it (the pre-existing reuse path), and detach_rule_locked sees a plain
    //     rules_ entry, never a "pending" claim (adversarial review C1/K1': that
    //     window let a rearm re-dispatch and mint an untracked second subscription,
    //     and let a detach mark a LIVE rule "withdrawn").
    //   - A COMPENSATING DISARM IS OWED: publication is DEFERRED, and (rung 9c PR-2
    //     Unit 4) so is EVERYTHING ELSE - this function builds an ArmCompensation
    //     continuation and hands it to submit(), then RETURNS. The head stays in the
    //     fifo as the key's marker until finalize_arm_compensation() actually runs
    //     (on the real completion, whenever that is - or synchronously, right here,
    //     on a synchronous admission refusal), so a rearm on the same key queues
    //     behind it exactly as before; nothing pops the claim, publishes an outcome,
    //     or dispatches a refill until the compensating disarm has genuinely
    //     finished (Astra opine review: "An unwanted successful arm is owned
    //     continuously; its replacement cannot dispatch ahead of compensation").
    //     Publishing only after compensation finishes keeps "attach_rule threw =>
    //     the rollback disarm already happened" true for the caller (:2187's
    //     contract) without any notify-order reasoning: no waiter can observe its
    //     outcome while a subscription nobody wants is still live.
    // OWNERSHIP FIRST (adversarial review C2/K5): if the backend armed, the live
    // subscription is owned by `compensating` before ANY fallible work - every vector
    // build, stage(), make_shared and commit below can throw, and the firewall path
    // below can only reclaim what this optional holds. A nothrow assignment; the
    // adopting commit resets it.
    std::optional<std::uint64_t> compensating; // a live subscription nobody adopted
    if (r && r->has_value())
        compensating = **r;
    std::vector<std::shared_ptr<KeyClaim>> finished;
    // Verdicts are STAGED here and written into the claims by publish_arm_verdicts_
    // locked below: a waiter's predicate reads the claim's own outcome/commit_
    // exception, and claim_cv_ is runtime-wide, so on the deferred path any other
    // key's notify (or a spurious wake) would otherwise let a waiter observe its
    // verdict before the compensating disarm has run. Notification is not
    // publication; the field write is.
    std::vector<std::pair<std::shared_ptr<KeyClaim>, ArmVerdict>> verdicts;
    const auto stage = [&](const std::shared_ptr<KeyClaim>& c,
                           std::optional<std::expected<std::uint64_t, std::string>> outcome,
                           std::exception_ptr ex, ClaimEnd end) {
        for (auto& [pc, v] : verdicts)
            if (pc == c)
                return; // first verdict for a claim wins
        verdicts.emplace_back(c, ArmVerdict{std::move(outcome), std::move(ex), end});
    };
    std::function<void()> waker;
    std::function<void()> outbox_waker;
    std::function<void()> gap_hook; // test seam; copied under the lock in (1)
    bool firewalled = false;
    bool published = false;
    std::shared_ptr<KeyClaim> refill;
    std::shared_ptr<KeyClaim> class_refill; // #5168: a parked arm the permit release admits

    try {
        {
            std::unique_lock<std::mutex> lk{registry_mu_};
            // #4472: the compensation-owed marker is written in THIS critical section, on
            // every exit (normal, or an exception unwinding past staging), never in a later
            // acquisition. Between the two a heartbeat drain could read this claim as a
            // still-hung wedge (Eligible) with its compensating disarm already owed, rather
            // than CompensationPending. Under #5459 decide_retry() and can_advance() treat
            // the two identically (both outstanding, neither ever acknowledges), so the mark
            // no longer protects a suppression or acknowledgment decision. It keeps the
            // Eligible/CompensationPending classification and the readers of
            // !compensation_finished accurate (the compensation pending-age and deadline
            // observation, the expiry sweep's "teardown still outstanding" break). Declared
            // before the fallible gap_hook copy and every other fallible step below, so it
            // covers all of them; non-throwing and non-allocating (a claim field write and a
            // clock read), and destructed before `lk` releases. Reads `compensating` at scope
            // exit: an adoption reset it, so an adopted claim is never marked, and a later
            // fault with `compensating` already reset falls to the !published path that sets
            // finished.
            struct CompensationOwedMark {
                const std::optional<std::uint64_t>& compensating;
                KeyClaim& claim;
                std::chrono::steady_clock::duration deadline_after;
                ~CompensationOwedMark() noexcept {
                    if (!compensating)
                        return;
                    claim.compensation_finished = false;
                    // Set ONCE and never reset by a fallback retry (KeyClaim).
                    if (claim.compensation_deadline == std::chrono::steady_clock::time_point{})
                        claim.compensation_deadline = std::chrono::steady_clock::now() + deadline_after;
                }
            } owed_mark{compensating, *claim, cfg_.backend_op_deadline};
            gap_hook = drain_gap_hook_for_test_;
            const auto eit = claims_.find(key);
            const bool is_head = eit != claims_.end() && !eit->second.fifo.empty() &&
                                 eit->second.fifo.front() == claim;
            const bool armed_live = r && r->has_value();
            if (!is_head) {
                // Cannot happen by construction (only this callback pops the head) -
                // defensive: never leak the subscription, never touch a foreign entry.
                if (armed_live)
                    compensating = **r;
                stage(claim, std::unexpected(std::string{"arm claim orphaned"}), nullptr,
                      ClaimEnd::AdmissionRejected);
                claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
            } else {
                auto& fifo = eit->second.fifo;
                // Everything currently queued is an Arm claim behind this head (a disarm
                // is only ever created on a key with no live claim - see KeyClaim).
                // Pre-size every staging container NOW, so that after the adopting
                // commit has reset `compensating` no push/emplace below can reallocate
                // and throw (C2's second window: a throw after adoption would have
                // published "arm drain failed" for a rule that is live in rules_).
                fault_here_for_test(1);
                finished.reserve(fifo.size());
                std::vector<std::shared_ptr<KeyClaim>> live;
                live.reserve(fifo.size());
                verdicts.reserve(fifo.size());
                for (const auto& c : fifo)
                    finished.push_back(c);
                for (const auto& c : finished)
                    // Live = an Arm still wanted AND not yet terminal AND still owning
                    // its index mapping. The last two guards (governance pass-3
                    // sg-3/ar-4/cs-5) keep a tombstone or an already-published claim
                    // that survived a double fault from ever being committed twice.
                    // Ownership is asked of the index, not trusted from the claim's own
                    // `index_held` (#4605): a wedge adoption that moved the rule's
                    // mapping to another key leaves this claim believing it still
                    // holds one, and it must not commit over the rule's current owner.
                    if (c->kind == ClaimKind::Arm && !c->withdrawn && !c->waiter_abandoned &&
                        !c->outcome && !c->commit_exception && c->index_held &&
                        index_->owns(c->key, c->rule_id, c->generation))
                        live.push_back(c);

                // Adversarial-review correction (rung 9c PR-5d follow-up): this
                // comment previously claimed a wedged head is structurally the ONLY
                // claim that can ever be here - false. attach_core()'s up-2
                // immediate-refusal only fires once the head is ALREADY wedged at
                // attach time; a DIFFERENT rule_id that queued behind the head while
                // it was still Dispatching survives the transition to Wedged and
                // remains a live follower (see the up-2 comment elsewhere in this
                // file: "Live followers CAN exist behind a wedged head" - a
                // pre-existing test pins exactly this: an unrelated rule queued
                // before the wedge, still live when the wedge's late success
                // lands). What actually excludes adoption in that case is the
                // `live.empty()` runtime guard just below, not structural
                // uniqueness - when a live follower exists, the ordinary
                // live-siblings commit path handles it and this claim's own wedge
                // is not adopted (still recoverable on the next Reapply).
                // Candidacy ends by commitment or removal from claims_.
                const bool was_wedge = is_retained_wedge(*claim);

                // A still-desired wedge's late success can be adopted. Withdrawal
                // walks claims_ and clears candidacy before ordinary teardown.
                // The subscription is committed exactly
                // like an ordinary live claim's commit below, but `claim->outcome`/
                // `claim->end` are LEFT UNTOUCHED - the sticky-Wedged receipt (this
                // PR's own load-bearing invariant, pinned by test) records a fact
                // about the ORIGINAL episode's own timeout, not the rule's live
                // status; adoption is a second, independent signal entirely (R5.3's
                // "Three separate transitions, never collapsed"). `live` deliberately
                // never includes this claim (waiter_abandoned/outcome already exclude
                // it) - adoption is handled as its own branch, not by loosening that
                // filter, precisely because commit_new_generation_locked()'s siblings-
                // path assumes every `live` claim still owns its index mapping, which
                // a wedged claim does not (abandon_claim_locked released it
                // unconditionally the instant it wedged).
                bool adopted = false;
                // Governance Gate 7 fix (rung 9c PR-5d follow-up round 2,
                // defense-in-depth): a wedged claim's rg->active reading true does
                // NOT by itself prove nothing else has taken ownership of rule_id
                // in the meantime - governance Gate 2-4 found a real bug (fixed
                // at Gate 7, in attach_core's Reobserved-restore branch above)
                // that could violate that assumption on a fault-injection path.
                // Gate 8's OWN re-review then found this branch is ALSO
                // reachable via entirely ordinary desired-state churn, no fault
                // injection needed: rule R wedges on key A; R is redeployed to key
                // B (commits normally, rules_[R] now live on B); R is redeployed
                // BACK to key A while the ORIGINAL key-A arm is still in flight -
                // is_retained_wedge() never consults rg->active (see its own
                // definition), so the still-outstanding claim is genuinely
                // re-observed and its rg->active legitimately restored to true by
                // that Reobserved-restore branch, even though rules_[R] is
                // correctly live on B the whole time. Either way, wedge_may_adopt
                // intentionally does NOT itself check rules_ - that check is the
                // explicit, separately-counted-and-logged guard immediately below,
                // so BOTH the rare invariant-violation case and the ordinary churn
                // case are handled by the SAME code path rather than the latter
                // being assumed away.
                const bool wedge_may_adopt = was_wedge && !stopping_ && armed_live &&
                                             live.empty() && claim->rg && claim->rg->active;
                if (wedge_may_adopt && rules_.contains(claim->rule_id)) {
                    // rules_ already holding an entry for this rule_id while this
                    // claim's own rg->active reads true means SOMETHING else
                    // legitimately owns rule_id right now (an ordinary redeploy
                    // that landed after this claim wedged - the common case,
                    // proven reachable above - or, more rarely, the invariant
                    // violation the fix above closes) - never adopt over it.
                    // Refuse; the claim falls through to the ordinary non-adopt/
                    // compensating-disarm path below exactly as ANY other
                    // unwanted late success does (live.empty() is still true).
                    // Counted AND logged (Gate 8 finding: a bare "should be
                    // impossible" WARN mischaracterised the common redeploy-churn
                    // case as an anomaly) - see wedge_adopt_stale_refused()'s own
                    // doc comment for what a sustained, climbing rate means vs. an
                    // occasional one. INFO, not WARN (Gate 8 unhappy-path NICE
                    // finding): an occasional occurrence is expected operational
                    // noise from ordinary redeploy churn, not a fault - the
                    // counter, not the log level, is the signal a sustained rate
                    // would be worth investigating from, once wired to a fleet
                    // gauge (internal-only today, #3415).
                    wedge_adopt_stale_refused_.fetch_add(1, std::memory_order_relaxed);
                    try {
                        spdlog::info("Guardian spark: a late arm success for rule '{}' "
                                     "generation {} arrived after rules_ already gained "
                                     "a different entry for this rule_id (an ordinary "
                                     "redeploy landing while this claim was still wedged, "
                                     "or - rarely - an invariant violation) - disarming "
                                     "the stale success rather than adopting over the "
                                     "current live generation",
                                     ::yuzu::log_id_token(claim->rule_id), claim->generation);
                    } catch (...) {
                    }
                } else if (wedge_may_adopt) {
                    const std::uint64_t sub = **r;
                    bool index_readded = false;
                    try {
                        // Reacquire the mapping abandonment released. Safe to re-add at
                        // this exact (rule_id, generation): the guard immediately above
                        // has already confirmed rules_ holds NOTHING for rule_id right
                        // now, so nothing else currently owns it - a concurrent
                        // supersession is exactly what that check excludes, whether it
                        // arrived via detach_rule_locked's ordinary deactivation or (see
                        // that guard's own comment) an ordinary ongoing redeploy.
                        index_->add(key, claim->rule_id, claim->generation); // may throw
                        index_readded = true;
                        fault_here_for_test(12); // seam: adoption fails AFTER index_->add moved
                                                 // the mapping (the catch below erases it)
                        auto fresh = std::make_shared<PerKey>();
                        fresh->spec = claim->spec;
                        fresh->subscription = sub;
                        if (!keys_.emplace(key, fresh).second)
                            throw std::logic_error(
                                "spark runtime: keys_ already holds a watcher for an adopted key");
                        try {
                            // Pass rg by COPY, not std::move like the ordinary commit
                            // path below - claim keeps its own reference (harmless, one
                            // extra shared_ptr refcount) rather than being left with a
                            // null rg, since nothing here needs to null it out.
                            commit_new_generation_locked(claim->rule_id, claim->generation,
                                                         claim->guard_type, claim->rule_name,
                                                         fresh, claim->rg, claim->attach_now,
                                                         waker, outbox_waker,
                                                         CommitPath::CallbackAdopt);
                        } catch (...) {
                            rules_.erase(claim->rule_id);
                            fresh->pending_initial.erase(claim->rule_id);
                            keys_.erase(key);
                            throw;
                        }
                        compensating.reset(); // adopted - no compensating disarm owed
                        // Explicit, not relied-upon-as-already-false: the ordinary
                        // stuck-index-release fault seam (set_index_remove_fault_for_test)
                        // can leave a wedged claim's index_held stuck true from
                        // abandonment - index_->add() above is still a safe idempotent
                        // no-op against the same (key, rule_id, generation) in that case,
                        // but this claim's OWN bookkeeping must say ownership has passed
                        // to rules_/keys_ regardless of how it arrived here, matching the
                        // ordinary live-commit path's identical line below.
                        claim->index_held = false;
                        adopted = true;
                    } catch (...) {
                        // Adoption failed (index_->add or the commit itself threw):
                        // fall back to the existing safe default below - `compensating`
                        // still holds `sub` (never reset above on this path), so the
                        // deferred compensating-disarm branch runs normally, exactly as
                        // an ordinary not-wanted late success always has. No verdict is
                        // (re-)staged here: claim already carries its original "arm
                        // timed out" outcome / Wedged end from abandonment.
                        if (index_readded)
                            index_->erase_rule(claim->rule_id, claim->generation); // noexcept
                    }
                }

                if (adopted) {
                    // Nothing to stage: publish_arm_verdicts_locked's own per-claim
                    // guard (`if (c->outcome || c->commit_exception) continue;`) leaves
                    // an already-resolved claim's outcome/end untouched regardless -
                    // only the subscription changed hands. `finished`'s normal pop-
                    // from-fifo below still runs unconditionally.
                } else if (stopping_ || live.empty()) {
                    // Nobody is left to adopt the result: withdrawn, abandoned, or the
                    // runtime is stopping (R5.5: a late success is disarmed, never left
                    // live). No "armed" audit - nothing committed.
                    for (const auto& c : finished) {
                        release_claim_index_locked(*c);
                        stage(c, std::unexpected(std::string{stopping_ ? "stopping" : "withdrawn"}),
                              nullptr, stopping_ ? ClaimEnd::Stopped : ClaimEnd::Withdrawn);
                        fault_here_for_test(8); // up-4 (#4221) test seam: fires AFTER
                                                // this claim's own verdict is staged,
                                                // so on a multi-claim batch it leaves
                                                // any LATER sibling un-staged for
                                                // publish_arm_verdicts_locked's own
                                                // fill-in loop (ch-1's seam) to
                                                // backstop.
                    }
                    if (armed_live) {
                        // `compensating` already owns the subscription (entry).
                        if (claim->waiter_abandoned)
                            backend_op_late_arms_.fetch_add(1, std::memory_order_relaxed);
                    }
                } else if (!r) {
                    // The executor's own outer failure. Only WorkerThrew is reachable
                    // here (submit() has no deadline and admission refusals never reach
                    // a callback); the full map is kept for PR-5.
                    std::string reason{arm_failure_reason(r.error())};
                    if (r.error() == IoFailure::Timeout)
                        backend_op_timeouts_.fetch_add(1, std::memory_order_relaxed);
                    for (const auto& c : finished) {
                        release_claim_index_locked(*c);
                        stage(c, std::unexpected(reason), nullptr,
                              r.error() == IoFailure::WorkerThrew ? ClaimEnd::WorkerThrew
                                                                 : ClaimEnd::AdmissionRejected);
                    }
                } else if (!armed_live) {
                    // backend_->arm() itself refused (synchronously, on the worker) - the
                    // key genuinely could not be armed, so every sibling fails with it.
                    for (const auto& c : finished) {
                        release_claim_index_locked(*c);
                        stage(c, std::unexpected(r->error()), nullptr, ClaimEnd::BackendRefused);
                    }
                } else {
                    // Success: commit every live claim, in FIFO order, against the ONE
                    // new subscription. `compensating` has owned it since entry; the
                    // first surviving claim's commit adopts it, so a throw anywhere
                    // before that (make_shared, keys_.emplace, a waker copy, the
                    // lifecycle enqueue) leaves it owned by the disarm step below,
                    // never leaked - the same shape the pre-R5.2 post-wait commit's
                    // rollback had.
                    const std::uint64_t sub = **r;
                    std::shared_ptr<PerKey> pk;
                    for (const auto& c : live) {
                        if (!pk) {
                            // First surviving claim (the head may itself be withdrawn):
                            // its commit is what makes keys_[key] live. Undo on throw:
                            // erase what this claim wrote and leave `compensating` set.
                            try {
                                auto fresh = std::make_shared<PerKey>();
                                fresh->spec = claim->spec; // the spec actually armed
                                fresh->subscription = sub;
                                if (!keys_.emplace(key, fresh).second) {
                                    // A fresh attach on a key with a keys_ entry joins instead
                                    // of queuing, so this is reachable only through a
                                    // hand-back redispatch of an already-committed head (a
                                    // double fault). Committing against a PerKey that is
                                    // not the one in keys_ would leave `sub` untracked
                                    // forever (adversarial review C1); fail the claim
                                    // and let the compensating disarm reclaim `sub`.
                                    throw std::logic_error(
                                        "spark runtime: keys_ already holds a watcher for a claimed key");
                                }
                                try {
                                    commit_new_generation_locked(c->rule_id, c->generation,
                                                                 c->guard_type, c->rule_name,
                                                                 fresh, std::move(c->rg),
                                                                 c->attach_now, waker, outbox_waker,
                                                                 CommitPath::CallbackArm);
                                } catch (...) {
                                    rules_.erase(c->rule_id);
                                    fresh->pending_initial.erase(c->rule_id);
                                    keys_.erase(key);
                                    throw;
                                }
                                pk = fresh;
                            } catch (...) {
                                release_claim_index_locked(*c);
                                stage(c, std::nullopt, std::current_exception(),
                                      ClaimEnd::CommitThrew);
                                // `compensating` still holds `sub`: the remaining live
                                // claims cannot adopt a subscription whose PerKey does
                                // not exist, so they fail with a plain reason.
                                for (const auto& other : live) {
                                    if (other == c)
                                        continue;
                                    release_claim_index_locked(*other);
                                    stage(other, std::unexpected(std::string{"arm commit failed"}),
                                          nullptr, ClaimEnd::CommitThrew);
                                }
                                break;
                            }
                            compensating.reset(); // adopted
                            c->index_held = false; // ownership passed to rules_/keys_
                            fault_here_for_test(2);
                            stage(c, c->generation, nullptr, ClaimEnd::Committed); // nothrow: reserved
                        } else {
                            // A later sibling joins the existing shared watcher - the
                            // pre-existing reuse path, one commit per claim. A throw here
                            // undoes only THIS claim's own bookkeeping; the drain continues.
                            try {
                                commit_new_generation_locked(c->rule_id, c->generation,
                                                             c->guard_type, c->rule_name, pk,
                                                             std::move(c->rg), c->attach_now,
                                                             waker, outbox_waker,
                                                             CommitPath::CallbackShared);
                                c->index_held = false;
                                stage(c, c->generation, nullptr, ClaimEnd::Committed);
                            } catch (...) {
                                rules_.erase(c->rule_id);
                                pk->pending_initial.erase(c->rule_id);
                                release_claim_index_locked(*c);
                                stage(c, std::nullopt, std::current_exception(),
                                      ClaimEnd::CommitThrew);
                            }
                        }
                    }
                    // Claims that were withdrawn/abandoned while their siblings adopted,
                    // or that lost the rule's mapping to another claim (#4605: the rule
                    // is no longer wanted on this key, so the verdict is Withdrawn).
                    // Ownership is read BEFORE the release: an owner's release erases
                    // the mapping, after which every claim would read as a non-owner.
                    for (const auto& c : finished) {
                        const bool withdrawn =
                            c->withdrawn || !index_->owns(c->key, c->rule_id, c->generation);
                        release_claim_index_locked(*c);
                        stage(c, std::unexpected(std::string{withdrawn ? "withdrawn"
                                                                       : "arm timed out"}),
                              nullptr,
                              withdrawn ? ClaimEnd::Withdrawn
                                        : ClaimEnd::WaiterTimedOutDispatched);
                    }
                }
            }
            // Nothing to disarm: publish and pop NOW, under this same acquisition.
            // The deferred path (below, after this try/catch) is taken whenever
            // `compensating` is still set - either because nothing adopted it above,
            // or because staging itself threw AFTER `compensating` was set but before
            // reaching here (the exception unwinds past this call entirely).
            if (!compensating) {
                published = publish_arm_verdicts_locked(key, claim, finished, verdicts, false, refill);
                // up-3: the ordinary, non-faulted happy path (including "nothing was
                // ever owed a disarm" and "commit threw / worker threw / backend
                // refused") - `claim`'s compensation is resolved (never became owed)
                // the instant this call returns without throwing. Same critical
                // section as the pop inside it. The `if (!published)` recovery path
                // below has its own release calls for when THIS call throws instead.
                // #5168: the freed permit may admit a parked arm of this class.
                release_compensation_and_drain_locked(*claim, refill, class_refill, true);
                claim->compensation_finished = true;
            }
        }
    } catch (...) {
        firewalled = true;
    }

    // Test seam: the only gap in which the key's outcome is decided but its claims
    // are still unpublished. Reachable on the deferred (compensating) path alone -
    // an ADOPTED commit published above - so a test that parks here around a plain
    // successful attach pins that the window is gone.
    if (!published && gap_hook)
        gap_hook();

    if (compensating) {
        // rung 9c PR-2 Unit 4 (Astra opine review): reached either because nothing
        // adopted the live subscription in the ordinary case above, OR because
        // staging itself threw AFTER `compensating` was set (the old firewall path -
        // folded into this ONE shared branch instead of a separate post-hoc check,
        // since both need identical treatment: build the continuation, submit the
        // disarm, hand off the rest of the job).
        //
        // Adversarial review C1 (PR #4318, fjarvis): building `cont` is itself
        // fallible (make_shared's allocation, the `key` string copy) - it MUST run
        // under its own try while `sub` is still tracked, because this whole
        // function is noexcept and an uncaught throw here would terminate the
        // process with the OS watcher never disarmed. `sub` is captured into a
        // local FIRST so ownership never depends on `cont` existing; on a throw,
        // `finished`/`verdicts`/`waker`/`outbox_waker` are untouched (the moves
        // into `cont` happen only after the build succeeds), so the failure path
        // falls through to the same "nothing owed" recovery the ordinary
        // no-compensation case already uses below.
        //
        // Gate 8 re-review (cpp-safety + security-guardian, both independent):
        // `cont` MUST NOT become observable (non-null) until BOTH fallible steps
        // (the allocation AND the `key` copy) have succeeded - `make_shared`
        // succeeding while the very next statement (`cont->key = key`) throws
        // left a non-null `cont` behind (std::string::operator= gives the strong
        // guarantee, so `cont->key` stayed "" - not the real key), which made
        // `if (cont)` below run the FULL continuation on top of the direct
        // disarm the catch handler had already issued: a redundant
        // backend->disarm(sub) (harmless only because SparkEngine::disarm() is
        // id-idempotent and ids are never recycled - not a documented contract),
        // and a poisoned `cont->key` that made finalize_arm_compensation()'s
        // claims_.find(cont->key) miss the real key entirely - the head claim,
        // already terminal, was never popped, permanently wedging that key
        // (no arm/disarm possible again on it short of a process restart, a
        // silent enforcement hole in this exact per-rule chokepoint). Built into
        // a local FIRST and moved into `cont` only as the LAST statement of the
        // try, so `cont`'s nullity is atomic with respect to the whole build:
        // any throw anywhere in the try (allocation or the key copy) leaves
        // `cont` null, one direct_disarm_fallback() runs, and the fallthrough
        // below is reached exactly as intended - `if (cont)` is a true single
        // discriminator again.
        // up-3/up-4 (#4221), #4472: `claim`'s compensation was marked owed (not-yet-
        // finished, with its ONE absolute observation deadline) by CompensationOwedMark
        // in the first critical section above, so no heartbeat drain can read this claim
        // as an Eligible (hung) wedge between the staging decision and here, and
        // expire_overdue_claims()'s terminal-recovery pass never reaps a head whose
        // compensation is still outstanding. There is deliberately no second marking site.
        const std::uint64_t sub = *compensating;
        compensating.reset(); // ownership from here is `cont` (below) or the direct
                               // disarm on the catch path - never this optional again
        std::shared_ptr<ArmCompensation> cont;
        try {
            fault_here_for_test(4); // seam: "the continuation allocation threw"
            auto built = std::make_shared<ArmCompensation>();
            fault_here_for_test(5); // seam: "the key copy threw with `built` already alive"
            built->key = key; // the only other fallible op here (string copy)
            cont = std::move(built); // non-null ONLY once the whole build has succeeded
        } catch (...) {
            try {
                spdlog::error("Guardian spark: building the compensating-disarm continuation "
                             "for key '{}' threw - falling back to a direct disarm on this "
                             "worker", ::yuzu::log_key_token(key));
            } catch (...) {
            }
            direct_disarm_fallback(key, sub);
            firewalled = true;
        }
        if (cont) {
            cont->claim = claim;
            cont->sub = sub;
            cont->finished = std::move(finished);
            cont->verdicts = std::move(verdicts);
            cont->waker = std::move(waker);
            cont->outbox_waker = std::move(outbox_waker);
            cont->firewalled = firewalled;

            IoResult<void> adm{std::unexpect, IoFailure::LaunchFailed};
            try {
                auto self = shared_from_this();
                adm = io_executor_.submit(
                    claim->io_class, key,
                    [backend = backend_, sub]() -> int {
                        backend->disarm(sub);
                        return 0;
                    },
                    [self, cont](IoResult<int>&& res) {
                        // Only WorkerThrew is reachable here (submit() has no deadline) -
                        // Astra opine review: "A disarm exception remains best-effort
                        // teardown failure, not proof that an OS resource disappeared."
                        if (!res.has_value()) {
                            try {
                                spdlog::error("Guardian spark: compensating disarm's own worker "
                                             "threw for key '{}' - retrying once, best-effort",
                                             ::yuzu::log_key_token(cont->key));
                            } catch (...) {
                            }
                            self->direct_disarm_fallback(cont->key, cont->sub);
                        }
                        self->finalize_arm_compensation(cont, true);
                    });
            } catch (const std::exception& e) {
                try {
                    spdlog::error("Guardian spark: building the compensating-disarm submission for "
                                 "key '{}' threw ({}) - falling back to a direct call on this worker",
                                 ::yuzu::log_key_token(key), e.what());
                } catch (...) {
                }
            }
            count_capacity_refusal(disarm_capacity_refusals_, claim->io_class, adm);
            if (!adm) {
                // Synchronous admission refusal (including Stopped - Astra opine review:
                // "Stopped cannot silently discard a subscription that the late arm just
                // produced"): no worker will ever call back for this attempt, so finish
                // it right here, off-lock, on this already-detached worker (never the
                // engine caller, never under registry_mu_).
                direct_disarm_fallback(key, sub);
                // The compensating submit took no slot, so only the permit is released here.
                // The arm's own slot was freed when its fn() returned and is not announced:
                // a retained disarm of its class waits for the next release or the sweep.
                finalize_arm_compensation(cont, false);
            }
            return;
        }
        // `cont` never came into being: `sub` was already disarmed directly above,
        // and `finished`/`verdicts`/`waker`/`outbox_waker` are still intact locals -
        // fall through into the ordinary "nothing owed" recovery path below.
    }

    if (!published) {
        // Nothing was ever owed a disarm (an ordinary failure with no live
        // subscription, or staging threw before `compensating` was ever set) - the
        // same double-fault recovery shape finalize_arm_compensation() carries for
        // the deferred path, inline here since there is no continuation to build.
        try {
            std::lock_guard<std::mutex> lk{registry_mu_};
            if (firewalled)
                claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
            published = publish_arm_verdicts_locked(key, claim, finished, verdicts, firewalled, refill);
            // up-3: reached whether `claim` was never owed a disarm at all, or a
            // synchronous direct_disarm_fallback() already resolved it above (the
            // `cont`-never-built fallthrough) - either way its compensation is fully
            // resolved by this point. Same critical section as the pop above.
            release_compensation_and_drain_locked(*claim, refill, class_refill, true);
            claim->compensation_finished = true;
        } catch (...) {
            // A throw here (the lock, or the fill-in allocations, now the only
            // throwing steps left on this path since the index release became
            // noexcept - r3 C2) leaves the entry as-is; the waiters' own deadlines
            // still bound them, and the count records that this path fired.
            // Best-effort recovery so the key is not wedged until restart: if the
            // head is still this claim, hand it back to Queued so the next same-key
            // event re-drives it (its old result was already disarmed or committed
            // above; a re-arm on a committed key fails at the keys_.emplace hard
            // error and is compensated, never leaked). Double-fault only; contained
            // again.
            claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
            try {
                std::lock_guard<std::mutex> lk{registry_mu_};
                // Independent of whatever recovery below achieves: `claim`'s own
                // compensation (if any was ever owed) is already resolved by this
                // point on every path that reaches here - see this catch's own doc
                // comment above.
                release_compensation_and_drain_locked(*claim, refill, class_refill, true);
                claim->compensation_finished = true;
                const auto eit = claims_.find(key);
                if (eit != claims_.end() && !eit->second.fifo.empty() &&
                    eit->second.fifo.front() == claim) {
                    if (claim->outcome || claim->commit_exception) {
                        // Its verdict IS published (the throw came after the write):
                        // the head is terminal, so pop it rather than leave a Dispatched
                        // tombstone nothing pops - a detach would then queue a Disarm
                        // behind it that nothing drives (governance pass-3 sg-3/ar-4/cs-5).
                        if (release_or_retain_tombstone_locked(*claim)) // no-op release once committed
                            eit->second.fifo.pop_front();
                        if (eit->second.fifo.empty())
                            claims_.erase(eit);
                        else
                            refill = try_dispatch_head_locked(key); // sweeps finished siblings
                    } else {
                        claim->dispatch = ClaimDispatch::Queued;
                    }
                }
            } catch (...) {
            }
        }
    }
    // Wake + notify. Waiters were unreachable until now.
    claim_cv_.notify_all();
    try {
        if (waker)
            waker();
        if (outbox_waker)
            outbox_waker();
    } catch (...) {
    }
    if (refill)
        dispatch_arm_off_lock(key, refill);
    if (class_refill)
        dispatch_taken_guarded(class_refill);
}

std::size_t GuardianSparkRuntime::claim_queue_depth_for_test(const std::string& key) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto eit = claims_.find(key);
    return eit == claims_.end() ? 0 : eit->second.fifo.size();
}

std::pair<std::uint64_t, std::uint64_t> GuardianSparkRuntime::application_fence_for_test() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return {detach_epoch_, gen_counter_};
}

void GuardianSparkRuntime::commit_new_generation_locked(
    const std::string& rule_id, std::uint64_t gen, const char* guard_type,
    const std::string& rule_name, const std::shared_ptr<PerKey>& pk,
    std::shared_ptr<RuleGeneration> rg, std::chrono::steady_clock::time_point attach_now,
    std::function<void()>& waker, std::function<void()>& outbox_waker, CommitPath via) {
    rules_.insert_or_assign(rule_id, std::move(rg));
    pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
    // Copy the wakers (throwing std::function copies) BEFORE the lifecycle enqueue so
    // a throw here rolls back with NO audit entry yet - see the callers' own rollback
    // guards for the full reasoning.
    waker = pending_initial_waker_;
    outbox_waker = outbox_enqueue_waker_;
    enqueue_lifecycle_locked(rule_id, gen, "armed", guard_type, rule_name);
    // R5.7 T2 (docs/spark-stage2-guardian-consumer-design.md): the runtime's own
    // arm-confirmation commit - the ONLY valid log-side proxy for "this rule is
    // armed" under spark (SparkEngine's own "armed" line fires before the OS
    // watch exists - see spark_engine.cpp). `epoch` is detach_epoch_ read under
    // the registry_mu_ this function already holds - it names which application
    // (full_sync teardown) this commit belongs to; `incarnation` is `gen`, this
    // attach's own gen_counter_ token, NOT the server policy generation. Fully
    // firewalled INCLUDING the clock read and the duration math: this runs after
    // the lifecycle enqueue above, and an escaping throw here would leave an
    // "armed" audit record enqueued while every caller's own rollback (a
    // catch(...) at the callback sites, a GuardianRollback guard at the inline
    // sites) undoes rules_/pending_initial. Same firewall shape as the lifecycle
    // window-raise log above and spark_engine.cpp's own armed-log site.
    // FIELD ORDER IS PINNED by the #3990 driver's own regex
    // (docs/spark-rebuild-baselines/fullsync_blackout_diag.py's T2_RE) - change
    // both together. The line is built by format_arm_committed_line (guardian_spark_timing.cpp),
    // which neutralises the operator-authored rule id so a hostile id cannot forge a second
    // log line.
    try {
        const auto attach_to_commit_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                             clock_() - attach_now).count();
        spdlog::info("{}", format_arm_committed_line(rule_id, detach_epoch_, gen, guard_type,
                                                     commit_path_name(via), attach_to_commit_ms));
    } catch (...) {
    }
}

const char* commit_path_name(GuardianSparkRuntime::CommitPath path) {
    using P = GuardianSparkRuntime::CommitPath;
    switch (path) {
    case P::InlineArm:
        return "inline-arm";
    case P::InlineShared:
        return "inline-shared";
    case P::CallbackArm:
        return "callback-arm";
    case P::CallbackShared:
        return "callback-shared";
    case P::CallbackAdopt:
        return "callback-adopt";
    }
    return "Unknown"; // unreachable if the switch above is kept exhaustive
}

std::expected<std::uint64_t, std::string>
GuardianSparkRuntime::attach_rule(std::string rule_id, SparkSpec spec, RuleAssertion assertion,
                                  bool emit_compliant_edge) {
    const std::string key = spark_key(spec);
    std::shared_ptr<KeyClaim> arm_claim; // written by attach_core() iff it returns Pending

    // #3831 (rung 9c R5.2 shape): this guard protects the claim enqueue inside
    // attach_core()'s locked block, but the work it must ALSO wrap - the off-lock
    // dispatch and the bounded wait below, both still owned by THIS function - runs
    // OFF both locks, in a region after attach_core() has already returned. Function-
    // scoped, one object spanning both regions, .fn assigned HERE before
    // registry_mu_ is even locked, so a throw during the assignment (a multi-capture
    // closure exceeding libstdc++'s std::function SBO heap-allocates) has nothing to
    // roll back yet - the original defect was a guard whose .fn was assigned AFTER
    // the mutation it protected, which left the key's marker orphaned forever on a
    // bad_alloc. arm_claim starts null and is set (a noexcept pointer write, inside
    // attach_core()) immediately after the enqueue succeeds, so fn no-ops until then.
    // Matched on POINTER identity: a same-rule_id retry that has since queued a FRESH
    // claim is a different object, so this guard can never touch it (stronger than
    // the (rule_id, generation) match the InFlightArm shape needed).
    //
    // Lock order: fn takes registry_mu_, yet it is declared while the caller has NOT
    // locked it, and it can fire while attach_core()'s own locked block still holds
    // it. Safe only because that block's own std::unique_lock is a NARROWER scope
    // than this function-scope guard - C++ unwind destructs the narrower scope's
    // locals (releasing registry_mu_) before continuing to unwind this one. Moving
    // this declaration into attach_core() would deadlock on exactly that unwind path
    // (rung 9c PR-2, Unit 1: kept in THIS function for exactly this reason - see
    // attach_core()'s own doc comment).
    GuardianRollback claim_rollback;
    claim_rollback.fn = [this, key, &arm_claim] {
        if (!arm_claim)
            return; // never enqueued (or not yet) - nothing to undo
        std::lock_guard<std::mutex> lk{registry_mu_};
        // Only if the claim is still live in its entry: a completed/erased claim is
        // already terminal and needs no undo.
        const auto eit = claims_.find(key);
        if (eit == claims_.end())
            return;
        bool present = false;
        for (const auto& c : eit->second.fifo)
            if (c == arm_claim) {
                present = true;
                break;
            }
        if (!present || arm_claim->outcome || arm_claim->commit_exception)
            return;
        abandon_claim_locked(key, arm_claim, stopping_);
        claim_cv_.notify_all();
    };

    AttachCoreResult core = attach_core(key, std::move(rule_id), std::move(spec),
                                       std::move(assertion), emit_compliant_edge,
                                       VerdictResync::No, arm_claim);
    switch (core.state) {
    case AttachCoreState::Armed:
        return core.generation;
    case AttachCoreState::Failed:
        return std::unexpected(std::move(core.error));
    case AttachCoreState::Pending:
        break; // fall through to the bounded wait below
    case AttachCoreState::Reobserved:
        // up-2 (#4221, rung 9c PR-5c): the existing wedged head's own outcome is
        // already set (abandon_claim_locked wrote it when that claim first timed
        // out) - return it directly. This function's return type has no way to
        // expose a receipt for later polling, so there is nothing to wait on: the
        // wedge is already a known, resolved-shaped fact. Do NOT wait on or
        // re-abandon core.claim - this call owns nothing, it only observed.
        {
            // #4415: an identical attach can also re-observe this rule's own LIVE claim, which
            // has no outcome yet. Wait for one without abandoning it: this call owns nothing,
            // and abandon_claim_locked (wait_for_claim's deadline path) would cancel the first
            // caller's arm. A retained wedge's outcome is already set, so it returns at once.
            std::unique_lock<std::mutex> lk{registry_mu_};
            if (!core.claim->outcome && !is_retained_wedge(*core.claim)) {
                claim_cv_.wait_for(lk, cfg_.backend_op_deadline, [&] {
                    return core.claim->outcome.has_value() || core.claim->commit_exception ||
                           stopping_;
                });
                if (core.claim->commit_exception) {
                    const std::exception_ptr e = core.claim->commit_exception;
                    lk.unlock();
                    std::rethrow_exception(e);
                }
                if (!core.claim->outcome)
                    return std::unexpected(std::string{stopping_ ? "stopping" : "arm still in flight"});
            }
            if (core.claim->outcome)
                return *core.claim->outcome;
        }
        return std::unexpected(std::string{kSparkKeyWedged}); // defensive: outcome
                                                               // should always be set
                                                               // for a retained wedge
    }

    // The bounded wait for THIS call's own claim (PR-1's synchronous contract: a
    // caller waits at most cfg_.backend_op_deadline for this rule's arm to resolve; a
    // non-waiting entry point removes this wait entirely). GuardianEngine::apply_rules and
    // start_local use that NonWaiting overload, so nothing holding mtx_ and no mechanism
    // worker may call this blocking one. Nothing here waits on a prior generation's disarm,
    // or on a RETAINED disarm at the head of the
    // target key (Gate 4 hp-1): attach_core() only submits those off-lock
    // (submit_disarm_off_lock() returns once the disarm is ADMITTED, not finished), so
    // the time an own arm claim spends queued behind one counts against this single
    // deadline rather than adding to it. The deadline is real steady_clock time
    // captured HERE, after attach_core() returns - never the injected clock_()
    // snapshot attach_core() uses for its own bookkeeping (tests inject fake clocks)
    // and never counted from entry. Every OTHER rule's
    // attach/detach and every evaluate_key proceed freely throughout, since
    // registry_mu_ is not held here at all. The commit itself - keys_/rules_/
    // pending_initial/"armed" audit - runs in on_arm_complete on the executor
    // worker; the wait only collects its recorded outcome (or rethrows its commit
    // exception on this thread). On a deadline or stop the waiter abandons the claim
    // under registry_mu_ (a queued claim is erased, a dispatched one is left for the
    // callback to finish and disarm - #3816's late-success handling, now decided on
    // the runtime's side with the same one-mutex shape). The wakers for a claim
    // commit are fired by the callback, not here.
    const auto deadline = std::chrono::steady_clock::now() + cfg_.backend_op_deadline;
    auto outcome = wait_for_claim(key, arm_claim, deadline);
    claim_rollback.committed = true;
    return outcome;
}

GuardianSparkRuntime::ReceiptStatus
GuardianSparkRuntime::classify_claim_end(ClaimEnd end) noexcept {
    switch (end) {
    case ClaimEnd::None:
        return ReceiptStatus::Pending;
    case ClaimEnd::Committed:
        return ReceiptStatus::Committed;
    case ClaimEnd::Withdrawn:
        return ReceiptStatus::Withdrawn;
    case ClaimEnd::Stopped:
        return ReceiptStatus::Stopped;
    case ClaimEnd::WaiterTimedOutQueued:
        return ReceiptStatus::CongestionExpired;
    case ClaimEnd::WaiterTimedOutDispatched:
        return ReceiptStatus::Wedged;
    case ClaimEnd::BackendRefused:
    case ClaimEnd::WorkerThrew:
    case ClaimEnd::AdmissionRejected:
    case ClaimEnd::CommitThrew:
    case ClaimEnd::DeadSubscription:
        return ReceiptStatus::Failed;
    case ClaimEnd::DisarmDone:
        // Defensive only: an ArmReceipt is constructed solely from attach_rule's own
        // arm_claim (ClaimKind::Arm), so a Disarm claim's own terminal value can
        // never actually reach here - kept as an explicit case (not folded into a
        // default:) so this switch stays exhaustive against ClaimEnd's real set.
        return ReceiptStatus::Failed;
    }
    // unreachable (exhaustive above). No `default:` so a new ClaimEnd enumerator
    // produces a missing-case WARNING here (meson.build's werror=false repo-wide -
    // this is NOT a build failure, correcting an earlier overclaim in this comment).
    return ReceiptStatus::Failed;
}

GuardianSparkRuntime::ReceiptStatus
GuardianSparkRuntime::receipt_status(const ArmReceipt& receipt) const {
    if (!receipt.claim)
        return ReceiptStatus::Failed; // nothing to observe
    std::unique_lock<std::mutex> lk{registry_mu_};
    const auto out = classify_claim_end(receipt.claim->end);
    auto hook = take_receipt_read_hook_locked();
    lk.unlock();
    if (hook)
        hook(ReceiptReadSite::Status);
    return out;
}

bool GuardianSparkRuntime::is_terminal(const ArmReceipt& receipt) const {
    return receipt_status(receipt) != ReceiptStatus::Pending;
}

bool GuardianSparkRuntime::generation_committed_locked(const KeyClaim& claim) const noexcept {
    const auto rit = rules_.find(claim.rule_id);
    return rit != rules_.end() && rit->second->generation == claim.generation;
}

bool GuardianSparkRuntime::is_wedge_candidate_locked(const KeyClaim& claim) const noexcept {
    return is_retained_wedge(claim) && claim.rg && claim.rg->active &&
           !generation_committed_locked(claim);
}

void GuardianSparkRuntime::deactivate_wedge_candidates_locked(
    std::optional<std::string_view> rule_id, const KeyClaim* except) noexcept {
    for (const auto& [key, entry] : claims_)
        for (const auto& claim : entry.fifo)
            if (claim.get() != except && is_retained_wedge(*claim) &&
                (!rule_id || claim->rule_id == *rule_id) && is_wedge_candidate_locked(*claim))
                claim->rg->active = false;
}

bool GuardianSparkRuntime::wedge_candidate_exists_locked(
    std::optional<std::string_view> rule_id, const KeyClaim* except) const noexcept {
    for (const auto& [key, entry] : claims_)
        for (const auto& claim : entry.fifo)
            if (claim.get() != except && is_retained_wedge(*claim) &&
                (!rule_id || claim->rule_id == *rule_id) && is_wedge_candidate_locked(*claim))
                return true;
    return false;
}

void GuardianSparkRuntime::log_wedge_withdrawal_postcondition_violation(
    std::optional<std::string_view> rule_id) const noexcept {
    try {
        spdlog::critical(
            "Guardian spark #4508: a wedge candidate survived a withdrawal of rule "
            "'{}' - the sweep was skipped or reordered",
            rule_id ? ::yuzu::log_id_token(*rule_id) : std::string{"<all>"});
    } catch (...) {
    }
}

std::size_t GuardianSparkRuntime::wedge_candidate_count_for_test(const std::string& rule_id) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::size_t count = 0;
    for (const auto& [key, entry] : claims_)
        for (const auto& claim : entry.fifo)
            if (is_retained_wedge(*claim) && claim->rule_id == rule_id &&
                is_wedge_candidate_locked(*claim))
                ++count;
    return count;
}

bool GuardianSparkRuntime::receipt_wedge_candidate_for_test(const ArmReceipt& receipt) const {
    if (!receipt.claim)
        return false;
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto& claim = receipt.claim;
    const auto eit = claims_.find(claim->key);
    return eit != claims_.end() && !eit->second.fifo.empty() && eit->second.fifo.front() == claim &&
           is_wedge_candidate_locked(*claim);
}

std::optional<bool> GuardianSparkRuntime::rule_active_for_test(const std::string& rule_id) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto rit = rules_.find(rule_id);
    if (rit == rules_.end())
        return std::nullopt;
    return rit->second->active;
}

GuardianSparkRuntime::WedgeEpisode GuardianSparkRuntime::wedge_episode_locked(
    const std::shared_ptr<KeyClaim>& claim) const noexcept {
    if (claim->end != ClaimEnd::WaiterTimedOutDispatched || claim->dispatch != ClaimDispatch::Dispatched)
        return WedgeEpisode::NotOutstanding;
    const auto eit = claims_.find(claim->key);
    if (eit == claims_.end() || eit->second.fifo.empty() || eit->second.fifo.front() != claim)
        return WedgeEpisode::NotOutstanding;
    // #4472: whether the arm is physically stuck (Eligible) or its late result has
    // returned and a compensating disarm is outstanding (CompensationPending) is told
    // apart by compensation_finished, written in on_arm_complete's first critical
    // section; NOT the CompensationPermit, which is engaged for every in-flight arm (a
    // genuinely hung one included). #5459 (option D): both are OUTSTANDING (the generation
    // stays held and an identical retry is suppressed), and neither is ever acknowledged -
    // the former waiver that acknowledged the Eligible case is deleted.
    // INVARIANT (#4472): once a compensation was owed, compensation_finished=true is
    // always written in the SAME registry_mu_ critical section as the pop of that claim (or the
    // dispatch -> Queued double-fault hand-back in finalize_arm_compensation's catch), never
    // alone. So a claim that reads finished here with its teardown behind it is already gone
    // from the head or no longer Dispatched, and this cannot read Eligible for a compensated
    // claim, nor CompensationPending for a claim whose teardown has finished. A future writer
    // of compensation_finished=true that is not paired with the pop breaks that, and with it
    // the ack ledger's retry suppression (it would hold a Suppress on a finished claim until
    // the safety valve). Tripwire: invariant_violations_for_test's compensation clause and
    // the "#4472 tripwire" test.
    return claim->compensation_finished ? WedgeEpisode::Eligible : WedgeEpisode::CompensationPending;
}

GuardianSparkRuntime::WedgeAwareStatus
GuardianSparkRuntime::receipt_status_wedge_aware(const ArmReceipt& receipt) const {
    if (!receipt.claim)
        return WedgeAwareStatus{}; // Failed, flags false - nothing to observe
    WedgeAwareStatus out;
    std::function<void(ReceiptReadSite)> hook;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        const auto& claim = receipt.claim;
        out.status = classify_claim_end(claim->end);
        if (out.status == ReceiptStatus::Wedged) {
            const auto episode = wedge_episode_locked(claim);
            out.wedge_eligible = episode == WedgeEpisode::Eligible;
            out.compensation_pending = episode == WedgeEpisode::CompensationPending;
        }
        hook = take_receipt_read_hook_locked();
    }
    if (hook)
        hook(ReceiptReadSite::StatusWedgeAware);
    return out;
}

bool GuardianSparkRuntime::receipt_recovered(const ArmReceipt& receipt) const {
    if (!receipt.claim)
        return false;
    std::unique_lock<std::mutex> lk{registry_mu_};
    const bool out = generation_committed_locked(*receipt.claim);
    auto hook = take_receipt_read_hook_locked();
    lk.unlock();
    if (hook)
        hook(ReceiptReadSite::Recovered);
    return out;
}

bool GuardianSparkRuntime::receipt_wedge_k_eligible(const ArmReceipt& receipt) const {
    if (!receipt.claim)
        return false;
    std::lock_guard<std::mutex> lk{registry_mu_};
    return wedge_episode_locked(receipt.claim) == WedgeEpisode::Eligible;
}

GuardianSparkRuntime::RecoveryStatus
GuardianSparkRuntime::receipt_recovery_status(const ArmReceipt& receipt) const {
    if (!receipt.claim)
        return RecoveryStatus::Blocking;
    std::unique_lock<std::mutex> lk{registry_mu_};
    const auto out = recovery_status_locked(receipt.claim);
    auto hook = take_receipt_read_hook_locked();
    lk.unlock();
    if (hook)
        hook(ReceiptReadSite::RecoveryStatus);
    return out;
}

GuardianSparkRuntime::RecoveryStatus
GuardianSparkRuntime::recovery_status_locked(const std::shared_ptr<KeyClaim>& claim) const noexcept {
    // Every predicate observes the same instant under the caller's registry_mu_ hold.
    // Recovered keeps first priority (an adopted claim is never an outstanding wedge).
    if (generation_committed_locked(*claim))
        return RecoveryStatus::Recovered;
    switch (wedge_episode_locked(claim)) {
    case WedgeEpisode::Eligible:
        return RecoveryStatus::WedgeEligible;
    case WedgeEpisode::CompensationPending:
        return RecoveryStatus::CompensationPending;
    case WedgeEpisode::NotOutstanding:
        break;
    }
    return RecoveryStatus::Blocking;
}

std::function<void(GuardianSparkRuntime::ReceiptReadSite)>
GuardianSparkRuntime::take_receipt_read_hook_locked() const {
    if (receipt_read_hook_for_test_) {
        auto h = std::move(receipt_read_hook_for_test_);
        receipt_read_hook_for_test_ = nullptr;
        return h;
    }
    return {};
}

std::expected<GuardianSparkRuntime::ArmOutcome, GuardianSparkRuntime::ArmError>
GuardianSparkRuntime::attach_rule(NonWaiting, std::string rule_id, SparkSpec spec,
                                  RuleAssertion assertion, bool emit_compliant_edge,
                                  VerdictResync resync) {
    const std::string key = spark_key(spec);
    std::shared_ptr<KeyClaim> arm_claim; // written by attach_core() iff it returns Pending

    // Identical #3831 shape to the blocking overload just above - see its own doc
    // comment for the full reasoning (armed before registry_mu_ is even locked,
    // matched on pointer identity, narrower-scope unwind ordering - moving this
    // declaration into attach_core() would deadlock on unwind exactly as it would
    // there). The only difference from here on: this function never calls
    // wait_for_claim(), and on an unresolved claim it must NOT let claim_rollback's
    // fn fire - Accepted means "still wanted", not "abandon on the way out" (Astra
    // opine review Blocker 1/2).
    GuardianRollback claim_rollback;
    claim_rollback.fn = [this, key, &arm_claim] {
        if (!arm_claim)
            return; // never enqueued (or not yet) - nothing to undo
        std::lock_guard<std::mutex> lk{registry_mu_};
        const auto eit = claims_.find(key);
        if (eit == claims_.end())
            return;
        bool present = false;
        for (const auto& c : eit->second.fifo)
            if (c == arm_claim) {
                present = true;
                break;
            }
        if (!present || arm_claim->outcome || arm_claim->commit_exception)
            return;
        abandon_claim_locked(key, arm_claim, stopping_);
        claim_cv_.notify_all();
    };

    AttachCoreResult core = attach_core(key, std::move(rule_id), std::move(spec),
                                       std::move(assertion), emit_compliant_edge, resync,
                                       arm_claim);
    switch (core.state) {
    case AttachCoreState::Armed:
        return ArmOutcome{.kind = ArmOutcomeKind::Armed, .generation = core.generation,
                          .receipt = {}, .skipped = core.skipped,
                          .rebuild_reason = core.rebuild_reason,
                          .verdict_forced = core.verdict_forced};
    case AttachCoreState::Failed:
        // rung 9c PR-5c round 2 (#4221): carry attach_core()'s own
        // prior_state_preserved bit through to the caller - see ArmError's doc
        // comment. GuardianEngine::reconcile_rule_locked() MUST check it before
        // running its own defensive detach_rule() cleanup on this failure.
        return std::unexpected(ArmError{.message = std::move(core.error),
                                        .prior_state_preserved = core.prior_state_preserved});
    case AttachCoreState::Pending:
        break; // fall through: inspect below, without waiting
    case AttachCoreState::Reobserved:
        // up-2 (#4221, rung 9c PR-5c): return the EXISTING head's receipt directly
        // as Accepted - this call created no claim of its own (arm_claim, the
        // local out-param, is still null here), so there is nothing for
        // claim_rollback to undo either way. The caller polls receipt_status() on
        // this receipt exactly as it would for any other Accepted result - but
        // unlike an ordinary unresolved Accepted receipt, this one is already
        // terminal (Wedged) at the moment it's handed back, and STAYS Wedged
        // once *this* claim's own `end` has settled to its final value: every
        // downstream write site only sets a claim's `end` while it is still
        // None, so a Reobserved retry's receipt cannot itself move `end` off
        // Wedged (test-pinned: test_guardian_spark_runtime.cpp's sticky-Wedged-
        // after-late-success case). This is not a blanket claim that `end` can
        // never change after a Reobserved retry reads it -
        // reclassify_dispatching_race_locked() is a deliberate, narrowly-scoped
        // counter-example: for the one interleaving where a Reobserved retry
        // lands inside the Dispatching-window race (after abandon_claim_locked
        // sets the stale WaiterTimedOutDispatched but before
        // dispatch_arm_off_lock's own re-lock corrects it), the SAME shared
        // claim object's `end` is corrected to its real outcome, and both the
        // original waiter and this Reobserved receipt see that corrected value
        // (they share one claim). Don't read "eventually resolves on its own"
        // into this either way - nothing about calling attach_rule again
        // changes an already-settled `end`, short of a genuinely different
        // rule_id/spec reaching this key.
        return ArmOutcome{.kind = ArmOutcomeKind::Accepted, .generation = 0,
                          .receipt = ArmReceipt{core.claim}, .skipped = core.skipped,
                          .rebuild_reason = core.rebuild_reason,
                          .verdict_forced = core.verdict_forced};
    }

    // Astra opine review, Blocker 1 step 3: "Reacquire registry_mu_ and inspect this
    // claim object, not merely the current entry for its key" - completion can
    // precede this function's own resumption (the detached worker may finish before
    // attach_core()'s off-lock submit() call even returns control here), so a claim
    // reported Pending a moment ago may already be terminal. Mirrors wait_for_claim's
    // own terminal check exactly, minus the cv wait itself - this never blocks.
    std::unique_lock<std::mutex> lk{registry_mu_};
    // #5719 test seam (default empty, one-shot): lets a test hold this caller here until the
    // claim has settled, which forces the Armed return below. The same single lock acquisition
    // serves the empty (production) case; the hook runs with the lock released.
    if (attach_resume_hook_for_test_) {
        auto resume_hook = std::move(attach_resume_hook_for_test_);
        attach_resume_hook_for_test_ = nullptr;
        lk.unlock();
        resume_hook();
        lk.lock();
    }
    if (arm_claim->commit_exception) {
        const std::exception_ptr e = arm_claim->commit_exception;
        claim_rollback.committed = true; // terminal result observed
        lk.unlock();
        std::rethrow_exception(e);
    }
    if (arm_claim->outcome) {
        auto outcome = *arm_claim->outcome;
        claim_rollback.committed = true;
        lk.unlock();
        if (outcome)
            return ArmOutcome{.kind = ArmOutcomeKind::Armed, .generation = *outcome,
                              .receipt = {}, .rebuild_reason = core.rebuild_reason};
        // This call's own NEW claim (attach_core() already ran
        // detach_rule_locked(rule_id) on rule_id's prior generation to create it)
        // resolved to a failure by the time we re-checked - rule_id has nothing
        // left either way, so prior_state_preserved is false, unchanged from
        // before rung 9c PR-5c round 2 (#4221).
        return std::unexpected(ArmError{.message = std::move(outcome).error(),
                                        .prior_state_preserved = false});
    }
    // Still unresolved: hand off to runtime-owned state, never abandon it. True for
    // every Pending claim reaching here regardless of Queued/Dispatching/Dispatched -
    // only outcome/commit_exception decided the branch above, not dispatch state
    // (Astra opine review Blocker 1: "Queued siblings need this handoff too. They
    // may be accepted without their own executor submission. Setting the flag only
    // when submit() succeeds would still abandon them.").
    claim_rollback.committed = true;
    lk.unlock();
    return ArmOutcome{.kind = ArmOutcomeKind::Accepted, .generation = 0,
                      .receipt = ArmReceipt{arm_claim}, .rebuild_reason = core.rebuild_reason};
}

void GuardianSparkRuntime::synthesize_fallback_outcome_locked(KeyClaim& c) {
    // Mirrors publish_arm_verdicts_locked's own fill-in loop (governance
    // consistency: one place decides what an unfilled claim's outcome becomes).
    // NOT noexcept (fixed, this governance run - see this function's own
    // declaration comment in the header for the full story): the std::string
    // allocation below CAN throw, exactly like that loop's own equivalent line -
    // reap_stranded_claims_locked()'s existing try/catch around its call to this
    // now genuinely contains it, degrading a rare allocation failure to "retry next
    // pass" instead of a std::terminate.
    if (c.outcome || c.commit_exception)
        return;
    if (c.kind == ClaimKind::Arm && generation_committed_locked(c)) {
        c.index_held = false;
        c.outcome = c.generation;
        c.end = ClaimEnd::Committed;
    } else {
        release_claim_index_locked(c);
        fault_here_for_test(9); // consistency-auditor Gate 4 finding (this
                                // governance run): the ONE call site of this
                                // function's own allocating line previously had no
                                // fault seam of its own, unlike the fill-in loop it
                                // mirrors (points 6/7) - this closes that gap so the
                                // now-genuinely-contained catch path is directly
                                // testable.
        c.outcome = std::unexpected(std::string{"arm drain failed"});
        c.end = ClaimEnd::CommitThrew;
    }
}

std::size_t GuardianSparkRuntime::reap_stranded_claims_locked(
    std::chrono::steady_clock::time_point now,
    std::vector<std::pair<std::string, std::shared_ptr<KeyClaim>>>& refills,
    ExpireWarns& warns) {
    std::size_t reaped = 0;
    bool release_failed = false;
    // The key of the first claim whose release failed this pass, for the rate-limited warn.
    // A pointer to the claims_ node's key, not a copy: nothing here can throw, and the
    // element stays valid (this entry keeps its non-empty fifo, and erasing or inserting
    // OTHER unordered_map entries never invalidates references) until the warn below.
    const std::string* first_failed_key = nullptr;
    for (auto it = claims_.begin(); it != claims_.end();) {
        auto& fifo = it->second.fifo;
        bool key_changed = false;
        while (!fifo.empty()) {
            auto& c = fifo.front();
            if (c->kind != ClaimKind::Arm)
                break; // a Disarm head is redrive_retained_disarms()'s own job
            // up-3's deadline-observation contract: count-only, once, regardless of
            // whether this claim ends up reaped this pass - never release anything.
            if (!c->compensation_finished && !c->compensation_deadline_observed &&
                c->compensation_deadline != std::chrono::steady_clock::time_point{} &&
                now >= c->compensation_deadline) {
                c->compensation_deadline_observed = true;
                compensation_deadline_elapsed_.fetch_add(1, std::memory_order_relaxed);
                // #4472 hardening: the latch and the counter above are set BEFORE
                // this copy, so a failed copy only drops the warn. One record per claim (the
                // latch is once-only); the warn itself is emitted off-lock by the caller.
                if (warns.compensations.size() >= kDisarmPendingWarnsPerPass) {
                    ++warns.compensations_more;
                } else {
                    try {
                        warns.compensations.push_back(DisarmObservation{
                            it->first,
                            now - (c->compensation_deadline - cfg_.backend_op_deadline)});
                    } catch (...) {
                        ++warns.compensations_more;
                    }
                }
            }
            // NOTE: deliberately Queued-only, never Dispatched/Dispatching - a
            // Dispatched head can carry an outcome that abandon_claim_locked wrote
            // EARLY (the timeout-while-still-physically-in-flight case: the async
            // arm() call is genuinely still running, its own completion callback
            // has not run yet, and reaping it here would rip the claim out from
            // under that still-pending callback; measured directly (5b's own
            // implementation) as a real regression on "expire_overdue_claims():
            // abandons a non-waiting claim's own overdue arm... the compensating
            // disarm still runs once the late success arrives" - `compensation_
            // finished` defaults true and does not, by itself, distinguish this
            // case from a genuinely stuck Dispatched head, and no cheaper signal
            // was found in this pass to tell them apart safely). A Dispatched-head
            // reap was the kickoff's own literal ask, but neither Astra's nor
            // Fable's review could construct a real reproduction of it either -
            // left as a documented non-fix (see the PLAN doc) rather than risking
            // this exact class of defect again.
            if (c->dispatch != ClaimDispatch::Queued)
                break; // legitimately still in flight: a drain owns it
            if (!c->compensation_finished)
                break; // its own compensating disarm is genuinely still outstanding
            // #5322: the pop predicate is the sweep's (a Queued claim already carrying an
            // outcome or a commit throw: a retained tombstone, a committed Queued suffix,
            // a non-owner claim, the hand-back shape) plus the old synthesis arm (a
            // withdrawn / abandoned head with NO outcome yet, written here first). A CLEAN
            // head with neither is awaiting its turn.
            if (!c->outcome && !c->commit_exception) {
                if (!(c->withdrawn || c->waiter_abandoned))
                    break;
                try {
                    synthesize_fallback_outcome_locked(*c);
                } catch (...) {
                    claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
                    break; // leave it for the next pass rather than reap a half-written claim
                }
                // The outcome is written: a blocking waiter in wait_for_claim() sleeps on it, so
                // wake it HERE rather than rely on this pass reaping the claim - the release
                // below can still fail (that claim is then retained, and no later pass writes
                // its outcome again). Under the lock: a _locked helper cannot defer it.
                claim_cv_.notify_all();
            }
            // Decided BEFORE the release (which clears index_held): did this pass free a
            // genuine ghost mapping, not merely pop a non-owner or a committed suffix?
            const bool genuine = c->index_held && index_->owns(c->key, c->rule_id, c->generation);
            if (!release_claim_index_locked(*c)) {
                release_failed = true;
                if (!first_failed_key)
                    first_failed_key = &it->first;
                break; // one attempt per tombstone per pass (two in the pass that synthesized
                       // its outcome on the not-committed branch: the release in
                       // synthesize_fallback_outcome_locked, then this one); retry next pass
            }
            if (genuine)
                tombstones_released_by_reaper_.fetch_add(1, std::memory_order_relaxed);
            fifo.pop_front();
            ++reaped;
            key_changed = true;
        }
        if (fifo.empty()) {
            it = claims_.erase(it); // the ONLY erase of a claims_ entry in this loop
            continue;
        }
        if (key_changed) {
            // The popped claims exposed a new head. Never select a dead one (INV-1), and
            // never call try_dispatch_head_locked() here: it may erase this very entry
            // mid-iteration. The refill is pushed BEFORE the head is flipped to
            // Dispatching, so a push that throws leaves it a clean Queued head; the catch
            // parks it (the permit-release hooks and the convergence lane's
            // redrive_parked_arms() drive a parked arm, as does a same-key attach's head
            // drive). The reaper itself never re-selects a clean head.
            const auto& head = fifo.front();
            // The !is_dead_claim guard is not redundant with dispatch_arm_off_lock's entry
            // guard: that guard stops only a withdrawn or commit_exception head, so for an
            // abandoned (waiter_abandoned) or outcome-only head this check is the only thing
            // that keeps this refill from reaching a backend arm.
            if (head->kind == ClaimKind::Arm && head->dispatch == ClaimDispatch::Queued &&
                !is_dead_claim(*head)) {
                try {
                    fault_here_for_test(16); // seam: "the refill push threw"
                    refills.emplace_back(it->first, head);
                    head->dispatch = ClaimDispatch::Dispatching;
                    head->arm_parked = false;
                } catch (...) {
                    claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
                    adopt_undriven_arm_head_locked(it->second);
                }
            }
        }
        ++it;
    }
    // A release that keeps failing leaves its tombstone (and the follower behind it)
    // blocked for good; say so, rarely: every 64th consecutive pass that left one.
    if (release_failed) {
        if (++reaper_release_failed_passes_ % 64 == 0) {
            try {
                spdlog::warn("Guardian spark: a retained claim's index release has failed on {} "
                             "consecutive heartbeat passes - key '{}' (the first one affected "
                             "in this pass) stays blocked",
                             reaper_release_failed_passes_,
                             ::yuzu::log_key_token(*first_failed_key));
            } catch (...) {
            }
        }
    } else {
        reaper_release_failed_passes_ = 0;
    }
    return reaped;
}

void GuardianSparkRuntime::disarm_orphan_keys_locked(
    std::vector<std::shared_ptr<KeyClaim>>& disarms) {
    if (stopping_)
        return; // stop never starts new teardown; begin_stop owns the shutdown path
    fault_here_for_test(15); // seam: "the walk itself threw" (outside the per-orphan try)
    for (auto it = keys_.begin(); it != keys_.end();) {
        const auto cit = claims_.find(it->first);
        // An EMPTY claims_ entry is not a claim: the reaper may have left one this pass.
        const bool orphan = index_->refcount(it->first) == 0 &&
                            (cit == claims_.end() || cit->second.fifo.empty());
        if (!orphan) {
            ++it;
            continue;
        }
        auto& pk = it->second;
        if (const auto ioc = io_class_for_spark_type(pk->spec.type)) {
            std::shared_ptr<KeyClaim> c;
            try {
                fault_here_for_test(13); // seam: "the Disarm build threw"
                c = std::make_shared<KeyClaim>();
                c->kind = ClaimKind::Disarm;
                c->key = it->first;
                c->io_class = *ioc;
                c->subscription = pk->subscription;
                c->created_at = std::chrono::steady_clock::now(); // #5403: the age gauge's origin
                // Everything fallible runs BEFORE keys_.erase, while keys_ still owns the
                // watcher (detach_rule_locked's order); an inserted empty entry is rolled
                // back if the push throws.
                const auto [eit, inserted] = claims_.try_emplace(it->first);
                try {
                    eit->second.fifo.push_back(c);
                } catch (...) {
                    if (inserted)
                        claims_.erase(eit);
                    throw;
                }
            } catch (...) {
                claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
                ++it; // keys_ still owns the watcher; the next pass retries
                continue;
            }
            it = keys_.erase(it); // same critical section as the push
            orphan_disarms_started_.fetch_add(1, std::memory_order_relaxed);
            // An orphan is an anomaly (an index release, e.g. a reaper pop, a sweep, a
            // publish pop or an abandonment through release_claim_index_locked, dropped
            // the key's last mapping and no caller acted on the ->0 edge), so one line per
            // orphan; each is erased this same pass.
            try {
                spdlog::warn("Guardian spark: key '{}' held a watcher with no index mapping left; "
                             "disarming it (orphan pass)",
                             ::yuzu::log_key_token(c->key));
            } catch (...) {
            }
            try {
                fault_here_for_test(14); // seam: "the off-lock collection push threw"
                disarms.push_back(std::move(c));
            } catch (...) {
                // The Disarm is DURABLE in claims_; redrive_retained_disarms() drives it.
                claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
            }
        } else {
            // An inline-type key (no io class) never carries claims or ghost mappings, and
            // its refcount reaches 0 only inside detach_rule_locked, which tears it down
            // synchronously (a throw from the backend disarm is swallowed and counted, and
            // keys_ is still erased), so a refcount-0 inline key is not expected here.
            // Leave it alone rather than make a synchronous backend disarm under
            // registry_mu_.
            ++it;
            continue;
        }
    }
}

std::size_t GuardianSparkRuntime::expire_overdue_claims() {
    return expire_overdue_claims_impl(std::chrono::steady_clock::now());
}

std::size_t
GuardianSparkRuntime::expire_overdue_claims_impl(std::chrono::steady_clock::time_point now) {
    std::vector<std::pair<std::string, std::shared_ptr<KeyClaim>>> overdue;
    std::vector<std::pair<std::string, std::shared_ptr<KeyClaim>>> refills;
    std::vector<std::shared_ptr<KeyClaim>> disarms;
    ExpireWarns warns; // #5403/#4472: copied under the lock, warned after the dispatch loops
    try {
        warns.disarms.reserve(kDisarmPendingWarnsPerPass);
        warns.compensations.reserve(kDisarmPendingWarnsPerPass);
    } catch (...) {
    }
    std::size_t expired_count = 0;
    std::size_t reaped_count = 0;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        // Collect first, mutate second: abandon_claim_locked() erases from a key's
        // fifo (and possibly the claims_ entry itself), which must never happen
        // while a range-based for is iterating those same containers. One
        // continuous lock acquisition spans both passes, so no other thread's
        // dispatch/completion can interleave between the scan and the abandon
        // calls below.
        for (auto& [key, entry] : claims_) {
            for (auto& c : entry.fifo) {
                if (c->kind != ClaimKind::Arm)
                    continue; // since Unit 3, a Disarm claim has no caller-side deadline at
                              // all - submit_disarm_off_lock's submit() call has none
                if (c->outcome || c->commit_exception || c->waiter_abandoned)
                    continue; // already terminal or already someone else's abandon
                if (now < c->deadline)
                    continue;
                overdue.emplace_back(key, c);
            }
        }
        for (auto& [key, c] : overdue) {
            if (c->outcome || c->commit_exception || c->waiter_abandoned)
                continue; // a sibling's abandon_claim_locked() call already reached this one
            count_expiry_behind_retained_disarm_locked(key, *c);
            abandon_claim_locked(key, c, /*stopping=*/false);
            ++expired_count;
        }
        // up-4 (#4221): the terminal-recovery safety net (see this function's own
        // doc comment) - separate from the overdue-live-claim pass above, which
        // deliberately excludes anything already outcome/commit_exception/abandoned.
        reaped_count = reap_stranded_claims_locked(now, refills, warns);
        // #5322: the owner of a ->0 edge a release dropped. Contained here so the
        // reaper's refills (already flipped Dispatching) always reach their dispatch.
        try {
            disarm_orphan_keys_locked(disarms);
        } catch (...) {
            claim_drain_failures_.fetch_add(1, std::memory_order_relaxed);
        }
        // #5403: observation only (a counter and a copied key); it releases, pops and
        // cancels nothing, so it can neither strand the refills above nor change a receipt.
        observe_pending_disarms_locked(now, warns);
    }
    // A reaped claim may carry an outcome this pass just wrote (the synthesis arm), which a
    // blocking waiter in wait_for_claim() is waiting on, so a reap alone must wake it. The
    // synthesis arm also wakes waiters itself the moment it writes an outcome, so a pass
    // whose release then fails (reaped_count 0) still wakes them; this notify covers the
    // abandon, reap and refill cases.
    if (expired_count || reaped_count || !refills.empty())
        claim_cv_.notify_all();
    for (auto& [key, refill] : refills)
        dispatch_arm_off_lock(key, refill);
    for (auto& d : disarms)
        submit_disarm_off_lock(d); // takes registry_mu_ itself
    // #4472 hardening: the synchronous warns run LAST, after the waiters are woken and every
    // refill / Disarm has been dispatched, so a slow log sink delays no dispatch or waiter
    // wake-up. It is not free: the production caller reaches this from the heartbeat-cadence
    // drain, so the warns still run under GuardianEngine's mtx_ on the heartbeat thread (off
    // registry_mu_). One pass issues at most 10 warns (the Disarm and compensation warns, each
    // capped at kDisarmPendingWarnsPerPass = 4, plus one summary line for each), and each claim
    // warns once because of its latch; the production logger is async. Each warn is contained:
    // a logging failure must never escape the reaper.
    for (const auto& w : warns.disarms) {
        try {
            spdlog::warn("Guardian spark: the Disarm for key '{}' has been pending for {} s "
                         "(observation threshold {} s); its key stays held. If its backend "
                         "call was admitted, its class quota slot stays held and, if the call "
                         "is blocked inside a mechanism, that mechanism type's engine lock "
                         "stays held until it returns. Nothing was released (pending too long, "
                         "not proof the call hung)",
                         ::yuzu::log_key_token(w.key),
                         std::chrono::duration_cast<std::chrono::seconds>(w.age).count(),
                         kDisarmPendingObserveThreshold.count());
        } catch (...) {
        }
    }
    if (warns.disarms_more != 0) {
        try {
            spdlog::warn("Guardian spark: and {} more pending {} past the {} s observation "
                         "threshold this pass (counted in the disarm deadline total, not "
                         "logged individually)",
                         warns.disarms_more, warns.disarms_more == 1 ? "Disarm" : "Disarms",
                         kDisarmPendingObserveThreshold.count());
        } catch (...) {
        }
    }
    for (const auto& w : warns.compensations) {
        try {
            spdlog::warn("Guardian spark: the compensating teardown for key '{}' has been "
                         "outstanding for {} s (past its {} s compensation deadline); its key "
                         "stays held and its generation is held, not acknowledged, until the "
                         "teardown finishes. Nothing was released (pending too long, not "
                         "proof the call hung)",
                         ::yuzu::log_key_token(w.key),
                         std::chrono::duration_cast<std::chrono::seconds>(w.age).count(),
                         std::chrono::duration_cast<std::chrono::seconds>(
                             cfg_.backend_op_deadline)
                             .count());
        } catch (...) {
        }
    }
    if (warns.compensations_more != 0) {
        try {
            spdlog::warn("Guardian spark: and {} more compensating {} past {} deadline this "
                         "pass (counted in the compensation deadline total, not logged "
                         "individually)",
                         warns.compensations_more,
                         warns.compensations_more == 1 ? "teardown" : "teardowns",
                         warns.compensations_more == 1 ? "its" : "their");
        } catch (...) {
        }
    }
    return expired_count;
}

bool GuardianSparkRuntime::is_retained_wedge(const KeyClaim& head) noexcept {
    return head.kind == ClaimKind::Arm &&
           (head.dispatch == ClaimDispatch::Dispatching ||
            head.dispatch == ClaimDispatch::Dispatched) &&
           head.waiter_abandoned && head.end == ClaimEnd::WaiterTimedOutDispatched;
}

bool GuardianSparkRuntime::is_dead_claim(const KeyClaim& claim) noexcept {
    return claim.withdrawn || claim.waiter_abandoned || claim.outcome.has_value() ||
           static_cast<bool>(claim.commit_exception);
}

std::expected<GuardianSparkRuntime::AttachCoreResult, GuardianRebuildReason>
GuardianSparkRuntime::reuse_existing_locked(const std::string& key, const std::string& rule_id,
                                            const SparkSpec& spec,
                                            const RuleGeneration& pushed,
                                            const std::optional<KeyHealthProbe>& probe) const noexcept {
    // Every term below is load-bearing: a skip asserts the rule is healthy, so a term that is
    // missing turns "rebuild what is wrong" into "leave what is wrong" (#4415).
    //
    // #5719: every non-skip return names the first rebuild condition that holds, in the fixed
    // precedence of guardian_rebuild_tally.hpp. This attributes a reason to conditions that
    // already rebuilt; it adds none and removes none, so the skip decision is unchanged. The
    // order of evaluation below IS the precedence (first match wins):
    //   1. a key with any claim: own identical live arm -> skip (Reobserved); own arm with other
    //      content, spec or ownership -> ContentChanged; any other claim -> KeyBusy;
    //   2. no committed rules_/keys_ entry -> FirstAttach; likewise a committed rule whose live
    //      arm is mapped to another key (a retarget onto a key someone else holds);
    //   3. committed path, HEALTH before content: the recorded bit (its recorded cause, else
    //      KeyFaulted), an absent probe (HealthUnknown), a probe of another subscription
    //      (SubscriptionReplaced), a Dead probe (KeyDead), any other non-Healthy probe
    //      (KeyFaulted), an Unknown evaluation episode (UnknownEpisode); this is the code's
    //      order, not the declaration order of GuardianRebuildReason;
    //   4. content: a changed content id (ContentChanged), then for FileHashEquals an empty
    //      (BaselineEmpty) or differing (BaselineDiffers) pushed hash;
    //   5. defensive invariants no public path violates (inactive generation, spec mismatch, an
    //      index that does not own the generation although the rule is mapped to this key, or
    //      has no mapping at all) -> Other.
    // On the committed path (steps 3 and 4) health outranks content, so a committed rule on a
    // broken key is reported as a broken key even when its content also changed; step 1 comes
    // first, so a changed rule that still has its own arm in flight is ContentChanged even when
    // the key is unhealthy. Pure map reads under registry_mu_, no allocation: the noexcept
    // contract holds.
    const auto cit = claims_.find(key);
    if (cit != claims_.end() && !cit->second.fifo.empty()) {
        // A key with ANY claim never takes the committed path below (a disarm, a parked or
        // retained arm and a committed-unpublished head all need the existing queueing). The one
        // reuse here is this rule's own LIVE arm: Case 0's candidate predicate (withdraw_rule_after_
        // wedge_sweep_locked) with end == None and an identical content id, so a claim Case 0 would
        // withdraw and re-queue is re-observed instead. A retained wedge is waiter_abandoned and
        // never matches (attach_core's own branch owns it).
        for (const auto& c : cit->second.fifo) {
            if (c->kind != ClaimKind::Arm || c->rule_id != rule_id || is_dead_claim(*c) ||
                !c->index_held || c->end != ClaimEnd::None)
                continue;
            if (c->spec == spec && c->content_id == pushed.content_id &&
                c->pushed_hash == pushed.assertion.expected_hash &&
                index_->owns(key, rule_id, c->generation))
                return AttachCoreResult{.state = AttachCoreState::Reobserved, .generation = 0,
                                        .error = {}, .claim = c};
            // same rule, different content: the new push replaces it
            return std::unexpected(GuardianRebuildReason::ContentChanged);
        }
        return std::unexpected(GuardianRebuildReason::KeyBusy);
    }

    const auto rit = rules_.find(rule_id);
    const auto kit = keys_.find(key);
    if (rit == rules_.end() || kit == keys_.end())
        return std::unexpected(GuardianRebuildReason::FirstAttach);
    // A retarget onto a key another rule already holds: keys_ has the key, but this rule's live
    // arm is mapped to a different key. From this key's side it is a first attach, exactly as
    // when the key is new (the check above, which also precedes every health and content term).
    // It is decided here, ahead of those terms, so for such a rule they are not consulted: a
    // retarget onto a faulted or dead key, or one that also changed content, is labelled
    // first_attach, and the next full push reports the key's own cause. For a healthy,
    // unchanged rule the invariant at step 5 would report `other`, a label documented as a
    // defect (found on the flipped rig, #5719). The index is the only record of a committed
    // rule's key, so index corruption of this shape is indistinguishable from a retarget and
    // reads first_attach too. The skip decision is unchanged: owns() at step 5 needs the rule
    // mapped to this key, so no state that reaches here could have skipped. Non-allocating, so
    // the noexcept contract holds.
    if (index_->mapped_to_other_key(key, rule_id))
        return std::unexpected(GuardianRebuildReason::FirstAttach);
    const RuleGeneration& live = *rit->second;
    // Health terms first (precedence step 3). The recorded bit depends on an event having been
    // delivered, and one can be lost (a full queued channel, or a Faulted that arrived before
    // keys_ held the key). The backend's own answer, taken against THIS subscription, is the
    // authority: anything but Healthy, an absent probe or a probe of a different subscription
    // rebuilds.
    if (kit->second->faulted)
        return std::unexpected(kit->second->unhealthy_why != GuardianRebuildReason::None
                                   ? kit->second->unhealthy_why
                                   : GuardianRebuildReason::KeyFaulted);
    if (!probe)
        return std::unexpected(GuardianRebuildReason::HealthUnknown);
    if (probe->subscription != kit->second->subscription)
        return std::unexpected(GuardianRebuildReason::SubscriptionReplaced);
    if (probe->health == SubscriptionHealth::Dead)
        return std::unexpected(GuardianRebuildReason::KeyDead);
    if (probe->health != SubscriptionHealth::Healthy)
        return std::unexpected(GuardianRebuildReason::KeyFaulted);
    if (live.eval.in_unknown)
        return std::unexpected(GuardianRebuildReason::UnknownEpisode);
    // Content terms (precedence step 4).
    if (live.content_id != pushed.content_id)
        return std::unexpected(GuardianRebuildReason::ContentChanged);
    if (pushed.assertion.kind == AssertionKind::FileHashEquals) {
        // The pushed hash is the post-seed expected hash (authored, or the persisted baseline the
        // engine read). It must equal what the live rule actually compares against, which is its
        // authored/inherited hash or else the baseline it captured (the evaluator's own rule). An
        // empty seed, or a live rule that has not captured yet, rebuilds: the capture then comes
        // from the inherit path, exactly as before, so the AC-10 exposure window is not widened.
        const std::string& live_hash = !live.assertion.expected_hash.empty()
                                           ? live.assertion.expected_hash
                                       : live.eval.baseline_set ? live.eval.baseline_hash
                                                                : live.assertion.expected_hash;
        if (pushed.assertion.expected_hash.empty())
            return std::unexpected(GuardianRebuildReason::BaselineEmpty);
        if (pushed.assertion.expected_hash != live_hash)
            return std::unexpected(GuardianRebuildReason::BaselineDiffers);
    }
    // Defensive invariants (precedence step 5): unreachable through the public API, which keeps
    // an active generation, the key's spec and the index's ownership in step. The runtime
    // tests check that no attach (attach_nw) and no forced cause (forced_summary) is `other`,
    // in test_guardian_spark_reapply_skip_runtime.cpp.
    if (!live.active || !(kit->second->spec == spec) ||
        !index_->owns(key, rule_id, live.generation))
        return std::unexpected(GuardianRebuildReason::Other);
    return AttachCoreResult{.state = AttachCoreState::Armed, .generation = live.generation,
                            .error = {}, .claim = nullptr};
}

std::optional<GuardianSparkRuntime::KeyHealthProbe>
GuardianSparkRuntime::probe_key_health(const std::string& key, const std::string& rule_id) {
    std::uint64_t subscription = 0;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_ || !rules_.contains(rule_id))
            return std::nullopt;
        if (const auto cit = claims_.find(key); cit != claims_.end() && !cit->second.fifo.empty())
            return std::nullopt; // a key with a claim never takes the committed skip
        const auto kit = keys_.find(key);
        if (kit == keys_.end())
            return std::nullopt;
        subscription = kit->second->subscription;
    }
    // registry_mu_ released: the backend takes its own lock (see revalidate_subscriptions).
    try {
        return KeyHealthProbe{.subscription = subscription,
                              .health = backend_->subscription_health(subscription)};
    } catch (...) {
        // #5719 item 4: counted, exported as heartbeat tag yuzu.guardian_health_probe_failures
        // (#7658) while prefer_spark_ is true; the throw itself is not logged. registry_mu_ is
        // not held here (the lock above is scoped to its own block),
        // and a relaxed fetch_add takes no lock and allocates nothing.
        health_probe_failures_.fetch_add(1, std::memory_order_relaxed);
        return std::nullopt; // unknown health is not healthy: the rule is rebuilt
    }
}

void GuardianSparkRuntime::sweep_key_health(bool report_dead) {
    std::vector<std::pair<std::string, std::uint64_t>> snapshot;
    try {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return;
        // TEST-ONLY seam (#5719): consumed inside the try, after the lock_guard and before the
        // allocation it stands in for, so the catch below sees exactly what a real bad_alloc from
        // the reserve or an emplace_back would give it. The relaxed load comes first so that a
        // sweep with the flag clear (every production sweep) performs no read-modify-write; only
        // when the flag is set does the exchange run, and it lets exactly one concurrent sweeper
        // consume the flag.
        if (fail_next_sweep_snapshot_.load(std::memory_order_relaxed) &&
            fail_next_sweep_snapshot_.exchange(false, std::memory_order_relaxed))
            throw std::bad_alloc{};
        snapshot.reserve(keys_.size());
        for (const auto& [key, pk] : keys_)
            snapshot.emplace_back(key, pk->subscription);
    } catch (...) {
        // #5719 item 4: counted, exported as heartbeat tag yuzu.guardian_sweep_snapshot_failures
        // (#7658) while prefer_spark_ is true; the throw itself is not logged. The lock_guard
        // above was destroyed during the unwind, so registry_mu_ is
        // released here; the counter is a relaxed atomic add.
        sweep_snapshot_failures_.fetch_add(1, std::memory_order_relaxed);
        return; // best-effort: the caller's teardown must still run (same posture as the probe)
    }
    for (const auto& [key, subscription_id] : snapshot) {
        std::optional<SubscriptionHealth> health;
        try {
            health = backend_->subscription_health(subscription_id);
        } catch (...) {
            // unknown health is not healthy; the loop goes on to the other keys. #5719 item 4:
            // counted once per throwing key (registry_mu_ is not held in this loop body).
            sweep_health_query_failures_.fetch_add(1, std::memory_order_relaxed);
        }
        if (report_dead && health == SubscriptionHealth::Dead) {
            on_subscription_lost(key, subscription_id,
                                 "detected dead by the poll backstop "
                                 "(revalidate_subscriptions) - no push notification ever "
                                 "confirmed, or one was silently dropped");
            continue;
        }
        // #4415: the scoped detach tears a key down when this marks it, so a Dead or unknown
        // answer counts there exactly as a Faulted one does: a key shared by kept rules must not
        // be rejoined by each of them (revalidate reports a Dead one itself, above). The write is
        // SET-ONLY: a Faulted event delivered between the read above and this write must not be
        // overwritten by the older answer. A stale set bit costs one rebuild of the key, whose
        // fresh PerKey starts clear; a Recovered event clears it earlier.
        const bool unhealthy = health == SubscriptionHealth::Faulted ||
                               (!report_dead && (!health || *health == SubscriptionHealth::Dead));
        if (!unhealthy)
            continue;
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (const auto kit = keys_.find(key);
            kit != keys_.end() && kit->second->subscription == subscription_id) {
            kit->second->faulted = true; // a write naming a superseded subscription is dropped
            // #5719: record the cause too, FIRST CAUSE WINS. An event-edge KeyFaulted (set under
            // this same lock, possibly between the health read above and here) is authoritative
            // and a sweep answer never overwrites a cause already recorded.
            if (kit->second->unhealthy_why == GuardianRebuildReason::None)
                kit->second->unhealthy_why = !health ? GuardianRebuildReason::HealthUnknown
                                             : *health == SubscriptionHealth::Dead
                                                 ? GuardianRebuildReason::KeyDead
                                                 : GuardianRebuildReason::KeyFaulted;
        }
    }
}

GuardianSparkRuntime::AttachCoreResult
GuardianSparkRuntime::attach_core(const std::string& key, std::string rule_id, SparkSpec spec,
                                  RuleAssertion assertion, bool emit_compliant_edge,
                                  VerdictResync resync, std::shared_ptr<KeyClaim>& arm_claim) {
    // #2233 item 3: File/Registry/Service arm off registry_mu_; every other type
    // stays inline (see io_class_for_spark_type's doc).
    const std::optional<IoClass> io_class = io_class_for_spark_type(spec.type);
    std::function<void()> waker;
    std::function<void()> outbox_waker;
    std::uint64_t new_gen = 0;
    std::shared_ptr<KeyClaim> prior_disarm;
    // Snapshot BEFORE taking registry_mu_ (same outside-lock pattern evaluate_key uses
    // for its own now-snapshot): this is PendingState::first_seen, the M1 item (b)
    // elapsed-time demotion clock. A fresh attach always starts un-demoted regardless
    // of how long a PRIOR generation on this rule_id sat pending (detach_rule_locked
    // below drops that generation's PendingState entirely). It comes from the
    // INJECTED clock_() and is never used as the real wait deadline in attach_rule().
    const auto attach_now = clock_();

    // Built once, reused by both the fast (reuse-existing-watcher / inline-type) path
    // and the claim (bounded off-lock arm) path's commit.
    const std::string rule_name = assertion.rule_name;
    const char* guard_type = guard_type_for(assertion.kind);
    auto rg = std::make_shared<RuleGeneration>();
    rg->content_id = assertion_content_id(assertion, emit_compliant_edge); // before the move below
    // The hash this push carried, before the baseline inherit below may overwrite it: claims are
    // compared on it too, because content_id leaves expected_hash out (see assertion_content_id).
    const std::string pushed_hash = assertion.expected_hash;
    rg->active = true;
    rg->emit_compliant_edge = emit_compliant_edge;
    rg->assertion = std::move(assertion);
    rg->assertion.rule_id = rule_id; // keep the assertion's own rule_id authoritative

    std::uint64_t gen = 0;
    std::shared_ptr<KeyClaim> to_dispatch;  // set iff this call must dispatch it
    std::shared_ptr<KeyClaim> head_to_drive; // a retained disarm at the head to redrive first

    // #4415: the backend's health for the committed key, asked BEFORE registry_mu_ is taken (one
    // lock-only query; nullopt, so no query, for a first attach or a key with a claim). The
    // locked skip decision below revalidates it against the subscription it sees.
    const std::optional<KeyHealthProbe> health_probe = probe_key_health(key, rule_id);

    // #5719: why reuse_existing_locked did not skip; set inside the locked block below, read by the
    // returns after it. Declared here because those returns are outside that block's scope. None
    // until the skip decision has run, so every return before it carries no reason.
    GuardianRebuildReason rebuild_reason{GuardianRebuildReason::None};

    {
        std::unique_lock<std::mutex> lk{registry_mu_};
        if (stopping_)
            // rung 9c PR-5c round 2 (#4221): before detach_rule_locked(rule_id) ever
            // runs below - rule_id's prior state, if any, is untouched.
            return AttachCoreResult{.state = AttachCoreState::Failed, .generation = 0,
                                    .error = "stopping", .prior_state_preserved = true,
                                    .claim = nullptr};

        // UP-1 fix (#4221, rung 9c PR-5c follow-up governance - confirmed HIGH,
        // newly-reachable by this PR's own Reobserved/immediate-refusal design):
        // if the TARGET key `key`'s FIFO front is a retained wedge belonging to a
        // genuinely DIFFERENT rule_id, refuse right here - BEFORE
        // detach_rule_locked(rule_id) below unconditionally tears down whatever
        // generation `rule_id` itself currently holds (armed, dispatching, or
        // still queued elsewhere). Without this early check, the unconditional
        // detach followed by the immediate refusal further down would leave
        // `rule_id` with ZERO live arms and no automatic recovery path: the
        // sticky-Wedged design means a same-rule retry never un-wedges `key` by
        // itself, and a different-claimant refusal never creates a claim of its
        // own, so nothing is left in `key`'s FIFO to later adopt a late success
        // either. This is a regression from pre-PR-5c behavior, where a retry
        // queued behind a busy key at least had a chance of late-success recovery
        // if the head eventually resolved.
        //
        // Safe to evaluate here, before detach_rule_locked runs: nothing between
        // taking registry_mu_ above and this point mutates claims_, and
        // detach_rule_locked(rule_id) can only ever touch `key`'s own claims_ FIFO
        // via its Case 0 branch, which withdraws only an entry whose OWN rule_id
        // matches the rule being detached - it can never touch or reorder a front
        // claim owned by a DIFFERENT rule_id. So the different-rule_id refusal
        // below fires whenever the FRONT (computed right here, before any detach)
        // belongs to someone else, full stop - independent of whether rule_id's
        // own active generation exists elsewhere in this same FIFO as a queued,
        // non-follower ("Live followers CAN exist behind a wedged head", the up-2
        // comment below); it does not depend on rule_id's own generation being the
        // front, only on someone ELSE's being it.
        //
        // Re-observation precedes ordinary withdrawal: the caller still wants
        // this exact rule/spec, so do not sweep its own candidacy away first.
        // The restore below handles a preceding full-sync sweep and preserves
        // generation ownership if adoption committed before publication failed.
        //
        // Deliberately duplicates part of the original (post-detach) Reobserved
        // branch below rather than removing it: that branch stays as defense-in-
        // depth for any call shape that could reach it with the hoisted check
        // somehow not firing (there is none known today, matching this file's own
        // established pattern of keeping a superseded check as a redundant
        // backstop - see the UP-1 fix's own precedent immediately below).
        if (const auto pre_cit = claims_.find(key);
            io_class && pre_cit != claims_.end() && !pre_cit->second.fifo.empty()) {
            // By value: the Case 0 withdrawal below can erase a follower mid-deque, which
            // invalidates a reference to the front.
            const auto pre_head = pre_cit->second.fifo.front();
            if (is_retained_wedge(*pre_head) && pre_head->rule_id != rule_id) {
                wedged_refusals_.fetch_add(1, std::memory_order_relaxed);
                // detach_rule_locked(rule_id) has NOT run yet - rule_id's prior
                // state, if any, is untouched (rung 9c PR-5c round 2, #4221).
                return AttachCoreResult{.state = AttachCoreState::Failed, .generation = 0,
                                        .error = std::string{kSparkKeyWedged},
                                        .prior_state_preserved = true, .claim = nullptr};
            }
            // #5512: only an IDENTICAL push re-observes the wedge. The same rule and spec with
            // CHANGED content is neither a re-observation (the new content would be discarded)
            // nor a different claimant (the refusal): it falls through and queues as a follower
            // behind the wedge, replacing this rule's older claim through detach_rule_locked.
            if (is_retained_wedge(*pre_head) && pre_head->rule_id == rule_id &&
                pre_head->spec == spec && pre_head->content_id == rg->content_id &&
                pre_head->pushed_hash == pushed_hash) {
                // One desired incarnation per rule_id: the last push names the head's content,
                // so a live follower this rule queued with different content is withdrawn now
                // (Case 0, without the candidacy sweep: the head regains it just below).
                // Left alone it would commit its content at the head's late success.
                // Guarded by the candidate test: with none, the helper would fall through to
                // rule_id's CONFIRMED state, which a re-observation must not touch.
                const bool has_follower = std::ranges::any_of(
                    pre_cit->second.fifo, [&](const std::shared_ptr<KeyClaim>& c) {
                        return c->kind == ClaimKind::Arm && c->rule_id == rule_id &&
                               !c->withdrawn && !c->waiter_abandoned && !c->outcome &&
                               c->index_held && c->end != ClaimEnd::Committed;
                    });
                if (has_follower) {
                    (void)withdraw_rule_after_wedge_sweep_locked(rule_id, "disarmed"); // Case 0: nullptr
                }
                wedged_reobservations_.fetch_add(1, std::memory_order_relaxed);
                // #4508: re-observation proves this exact rule/spec is desired,
                // including after a full-sync withdrawal. Preserve W1 by sweeping
                // other candidates first, even if this claim is already active.
                // W0 excludes an adopted-but-unpublished claim: its rg aliases
                // the committed generation, whose active bit belongs to rules_.
                // attach_core's stopping gate precedes this branch.
                if (pre_head->rg && !generation_committed_locked(*pre_head)) {
                    deactivate_wedge_candidates_locked(rule_id, pre_head.get());
                    pre_head->rg->active = true;
                }
                return AttachCoreResult{.state = AttachCoreState::Reobserved, .generation = 0,
                                        .error = {}, .claim = pre_head};
            }
        }

        // #4415: a push that asks for exactly what this rule already is (healthy, committed,
        // unchanged) or already has in flight is not a reason to tear anything down. Placed after
        // the retained-wedge pre-check above, which keeps its own re-observation and refusal
        // behaviour untouched, and before the first mutation below (the prior-disarm rollback,
        // the baseline inherit, detach_rule_locked, ++gen_counter_), so a skip leaves no
        // incarnation, no lifecycle record and no claim behind.
        // A probe that found the key Faulted also repairs the recorded bit a lost event left
        // clear, so the full_sync scoped detach and every sibling on the key see it.
        if (health_probe && health_probe->health == SubscriptionHealth::Faulted) {
            if (const auto kit = keys_.find(key);
                kit != keys_.end() && kit->second->subscription == health_probe->subscription) {
                kit->second->faulted = true;
                // #5719: first cause wins here, as in sweep_key_health; only the mechanism's own
                // event edge (on_subscription_faulted) overwrites a recorded cause.
                if (kit->second->unhealthy_why == GuardianRebuildReason::None)
                    kit->second->unhealthy_why = GuardianRebuildReason::KeyFaulted;
            }
        }
        // #5719: hoisted so the reason survives the `if` for the post-check returns below. A
        // skip returns here; the reason names why every later (rebuilding) return was not one.
        auto reuse = reuse_existing_locked(key, rule_id, spec, *rg, health_probe);
        if (reuse) {
            reuse->skipped = true; // reported up so apply_rules can name the preserved rule
            // #5718: a push carrying emit_verdicts asks a healthy, unchanged, COMMITTED rule for a
            // fresh verdict. Only the Armed skip qualifies: a Reobserved skip (this rule's own
            // identical arm still in flight, or a retained wedge re-observed above) sets no bit,
            // because that arm's commit reseeds pending_initial and the first Known eval emits
            // by itself. The bit goes on the LIVE generation in rules_, never on `rg`, which here
            // is the freshly built pushed generation and is discarded on this return.
            if (resync == VerdictResync::Yes && reuse->state == AttachCoreState::Armed) {
                // The waker copy can throw; nothing has been mutated yet, so a throw leaves
                // nothing behind (the property stated before the first mutation below). The copy
                // stays first, ahead of the mark; it is invoked below only if a rule was marked.
                waker = pending_initial_waker_;
                // Only a generation that can emit a compliant verdict is ever marked: a forced
                // pass over a generation attached with emit_compliant_edge == false, when it reads
                // compliant, yields no verdict-bearing entry, so it would clear the bits having
                // emitted nothing and the request would be consumed with no verdict (#5718).
                // Refusing here leaves no bit that could be consumed that way and reports
                // verdict_forced=false, so the caller's marked count stays honest. The refusal
                // also withholds a drift re-emit for such a generation, deliberately: decide_emit
                // gates only the compliant edge, so a forced pass over a DRIFTED generation would
                // still emit drift.detected, but the combination is unreachable in production,
                // which always passes emit_compliant_edge == true.
                if (const auto live = rules_.find(rule_id);
                    live != rules_.end() && live->second->emit_compliant_edge) {
                    live->second->force_verdict = true;
                    live->second->force_verdict_deferred = false; // a new request: one more attempt
                    reuse->verdict_forced = true;
                }
                AttachCoreResult skipped_out = std::move(*reuse);
                lk.unlock();
                // Wake the drain worker only when this skip marked a rule: a skip that marked
                // nothing (the refusal above, or a rule that vanished from rules_) leaves it
                // nothing to serve. This one condition covers both unmarked cases.
                if (skipped_out.verdict_forced && waker)
                    waker();
                return skipped_out;
            }
            return std::move(*reuse);
        }
        rebuild_reason = reuse.error();

        // PR #3821 review (fjarvis, cpp-safety re-review): armed BEFORE
        // prior_disarm is even populated below, not after - fn is a std::function
        // ASSIGNMENT (a separate throwing operation from this guard's own
        // construction; a 3-capture closure exceeds libstdc++'s SBO and heap-
        // allocates), so a guard armed only once prior_disarm already held a real
        // value would itself have a bad_alloc-sized gap where the mutation was
        // real but the guard protecting it did not exist yet. Safe to install
        // this early: fn checks `if (prior_disarm)` at fire-time and correctly
        // no-ops on every exit before the assignment below actually runs.
        // Protects every return/throw between here and this locked block's normal
        // end uniformly: lk.unlock() before the off-lock submission, matching this
        // function's own established discipline. Committed only once that normal
        // end is reached. (rung 9c R5.2: the disarm claim is already queued at the
        // head of the key entry by detach_rule_locked, so a same-key rearm that
        // arrives during this unlock queues BEHIND it by construction.)
        GuardianRollback prior_disarm_rollback;
        prior_disarm_rollback.fn = [this, &prior_disarm, &lk] {
            if (prior_disarm) {
                lk.unlock();
                submit_disarm_off_lock(prior_disarm);
            }
        };

        // Fresh generation: drop any prior mapping for this rule first. This rebuilds eval
        // state from scratch; an identical re-push of a healthy rule never gets here
        // (reuse_existing_locked above, #4415), but a changed, unhealthy or baseline-less one
        // does. If a prior
        // generation existed, this already enqueued its "disarmed" lifecycle entry
        // (and, #2233 item 3, may return a disarm claim driven off-lock either
        // way: prior_disarm_rollback above fires it on an early return/throw,
        // committed=true suppresses it and the explicit call after this locked
        // block fires it instead on the normal path - exit-path-exclusive, never
        // both) - the "armed" entry below covers the new one, so ONE outbox-waker
        // firing at the end of this call covers both. A prior generation whose own
        // arm is still claimed is withdrawn in place (Case 0, generalised).
        // #4045: a baseline-on-arm file-hash rule (no authored expected_hash, none seeded from
        // the durable record by the engine) inherits a capture the PRIOR generation staged.
        // The hash is COPIED here, BEFORE the detach below, because the copy can throw
        // (bad_alloc past SSO) and a throw after the detach would leave the rule with no live
        // arm; here nothing has been mutated yet, so the unwind is a plain early return.
        // The read runs under the same registry_mu_ hold as the detach, and evaluate_key stages
        // only under registry_mu_ after rechecking that its generation is still the active
        // one, so an old evaluation either staged before this hold (seen here) or is dropped by
        // that recheck after it: no capture can be staged-but-unseen. The entry stays staged
        // (the persister writes it, then erases it). A path mismatch means a retarget, whose
        // capture is fresh by design. Pure map read, no I/O. The persister's seed fence (held
        // by the engine around its KV seed read through this call) covers the other half: an
        // entry can leave staging between the seed read and this read only after its KV write,
        // and the fence keeps a worker pass from running in that gap.
        //
        // A prior generation whose capture is committed but could not be staged
        // (baseline_unstaged: an allocation failure) is staged FIRST, on the same path, so the
        // lookup below inherits it. Without that, every identical re-push inside the failure
        // window would re-capture whatever the file holds now. If this attempt fails too, the
        // withdrawal below retries once more (detach_rule_locked salvages) and staging is read
        // AGAIN after it; only if that fails as well does the replacement capture afresh
        // (counted: stage_baseline_locked bumps the drop counter). That is the one remaining
        // window, and it closes at the first successful staging.
        // key_for_rule may allocate; nothing has been mutated yet, so a throw is a plain unwind.
        std::string inherited_hash;
        const bool baseline_on_arm_file = rg->assertion.kind == AssertionKind::FileHashEquals &&
                                          rg->assertion.expected_hash.empty() &&
                                          std::holds_alternative<FileSparkParams>(spec.params);
        if (baseline_on_arm_file) {
            if (const auto prior = rules_.find(rule_id);
                prior != rules_.end() && prior->second->baseline_unstaged &&
                prior->second->eval.baseline_set) { // registry_mu_ suffices, see eval's doc
                const auto prior_key = index_->key_for_rule(rule_id);
                const auto pkit = prior_key ? keys_.find(*prior_key) : keys_.end();
                const auto* prior_file =
                    pkit != keys_.end() ? std::get_if<FileSparkParams>(&pkit->second->spec.params)
                                        : nullptr;
                if (prior_file && prior_file->path == std::get<FileSparkParams>(spec.params).path &&
                    stage_baseline_locked(rule_id, prior_file->path,
                                          prior->second->eval.baseline_hash))
                    prior->second->baseline_unstaged = false;
            }
            if (const auto sit = staged_baselines_.find(rule_id);
                sit != staged_baselines_.end() &&
                sit->second.path == std::get<FileSparkParams>(spec.params).path) {
                if (fail_next_inherit_copy_.exchange(false, std::memory_order_relaxed))
                    throw std::bad_alloc{}; // TEST-ONLY seam: the copy below failing
                inherited_hash = sit->second.hash; // may throw: nothing is mutated yet
            }
        }

        prior_disarm = detach_rule_locked(rule_id);
        // The withdrawal above retries staging a still-unstaged capture too (its salvage), and
        // may succeed where the attempt before it failed: read staging again, or the replacement
        // captures afresh although the original is now staged. The prior generation is gone, so
        // this copy must not unwind (a throw would leave the rule with no live arm); a failure
        // costs only the inheritance, counted like any other failed staging attempt.
        if (baseline_on_arm_file && inherited_hash.empty()) {
            try {
                if (const auto sit = staged_baselines_.find(rule_id);
                    sit != staged_baselines_.end() &&
                    sit->second.path == std::get<FileSparkParams>(spec.params).path) {
                    if (fail_next_inherit_copy_.exchange(false, std::memory_order_relaxed))
                        throw std::bad_alloc{}; // TEST-ONLY seam: the copy below failing
                    inherited_hash = sit->second.hash;
                }
            } catch (...) {
                staged_baseline_drops_->fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (!inherited_hash.empty())
            rg->assertion.expected_hash = std::move(inherited_hash); // noexcept string move

        gen = ++gen_counter_;
        rg->generation = gen;

        // Gate 4 unhappy-path re-review (PR #3821 scoped governance): armed BEFORE
        // index_->add() runs, same reasoning and same fix shape as
        // prior_disarm_rollback above - a guard whose .fn is assigned only AFTER
        // the mutation it protects has a bad_alloc-sized gap during that
        // assignment itself. index_added starts false and is set true immediately
        // after index_->add() returns (a bool assignment, cannot throw), so fn
        // correctly no-ops if the assignment below never runs. Covers index_->add's
        // effect uniformly for every branch below - each branch's OWN rollback
        // (still correctly armed-before-mutation within its own branch) now
        // protects only ITS OWN additional state, not this shared one, so nothing
        // double-removes it. On the claim branches the claim's own index_held flag
        // takes over once the claim is queued (committed below), so the two never
        // both remove the mapping.
        bool index_added = false;
        GuardianRollback index_add_rollback;
        index_add_rollback.fn = [this, rule_id, gen, &index_added] {
            if (index_added)
                // rung 9c PR-5a (#4221 up-101): pass `gen` - this rollback only ever
                // fires within THIS same attach_core() call, before anything else could
                // have transferred ownership elsewhere, so `gen` is always still the
                // recorded owner here; passing it keeps this call symmetric with every
                // other erase_rule() call site now that the parameter is required for
                // safety elsewhere.
                index_->erase_rule(rule_id, gen); // noexcept (adversarial r4 K2/C5): remove_rule's
                                                  // key copy could throw inside ~GuardianRollback,
                                                  // which swallows it and leaves a ghost mapping
        };

        // rung 9c R5.2: a key that already has a claim entry (an arm in flight with
        // or without siblings, a disarm in flight, or a disarm RETAINED after an
        // admission refusal) is checked FIRST - before the 0->1 edge decides
        // anything - so this call queues behind it instead of double-arming or
        // failing fast. The old fail-fast "busy" rejection lived here (#2233 item 3);
        // it was unreachable via GuardianEngine's mtx_-serialised production callers
        // and is replaced, not removed: a second same-key call is now a QUEUED claim
        // that commits against the same subscription when the head's arm lands.
        // (#5322: not when keys_ already has an entry for the key - committed_live below
        // routes that attach to a join instead of the claim path.)
        const auto cit = claims_.find(key);
        const bool key_claimed = io_class && cit != claims_.end() && !cit->second.fifo.empty();

        // up-2 (#4221, rung 9c PR-5c): when the key is already claimed, its FIFO
        // front is always the claim that matters (try_dispatch_head_locked only
        // ever dispatches the front; abandon_claim_locked retains a
        // dispatching/dispatched claim in place rather than removing it - a
        // genuinely unresolved dispatched arm can never have a live claim queued
        // ahead of it). Live followers CAN exist behind a wedged head - irrelevant
        // here, only the front matters. Checked BEFORE index_->add() below and
        // BEFORE any index mutation: re-observation must construct nothing new and
        // touch no index state at all (see the PLAN doc's "Correction to the
        // kickoff" - a fresh index_->add() here would create a ghost mapping
        // nothing ever cleans up, since the abandoned head's own completion
        // already unconditionally releases its index ownership independent of
        // this call).
        if (key_claimed) {
            const auto& head = cit->second.fifo.front();
            // Compare the underlying ClaimEnd/ClaimDispatch fields directly, never
            // the public receipt_status() accessor - it acquires registry_mu_
            // itself, and this locked block already holds it.
            const bool retained_wedge = is_retained_wedge(*head);
            // Do NOT require index_held == false to recognize this state -
            // abandonment releases the index unconditionally in the ordinary case,
            // but the existing fault seam can make that release fail and leave
            // index_held true; that seam must never corrupt this classification.
            if (retained_wedge && head->rule_id == rule_id && head->spec == spec &&
                (head->content_id != rg->content_id || head->pushed_hash != pushed_hash)) {
                // #5512: changed content over this rule's own wedge: queue as a follower below.
            } else if (retained_wedge) {
                if (head->rule_id == rule_id && head->spec == spec) {
                    // Re-observe: return the EXISTING claim's receipt, construct
                    // nothing new. Must not reset outcome, abandonment, dispatch
                    // state, or deadline - re-observation never revives or
                    // restarts anything, it only reports what is already true.
                    wedged_reobservations_.fetch_add(1, std::memory_order_relaxed);
                    // No rebuild_reason: a wedge re-observation constructs nothing and appears
                    // in neither the rebuilt nor the preserved line.
                    return AttachCoreResult{.state = AttachCoreState::Reobserved,
                                            .generation = 0, .error = {}, .claim = head};
                }
                // A genuinely different claimant (different rule_id - the "same
                // rule_id, different spec" case is structurally unreachable:
                // spark_key() canonically encodes the full spec into the key
                // itself, so two different specs on the same rule_id can never
                // reach this branch with the SAME key in the first place).
                //
                // UP-1 fix (#4221): the hoisted pre-check above already refuses
                // (and returns) every call that would land here - it runs the
                // identical condition (now is_retained_wedge(), rung 9c PR-5c
                // round 2 governance fold) on the identical FIFO front BEFORE
                // detach_rule_locked, and detach_rule_locked can never touch a
                // front owned by a rule_id other than the one it was called
                // with. This branch is kept, unchanged, as defense-in-depth
                // rather than removed: it still fires correctly (redundantly)
                // if it were ever reached, and removing it would make the
                // Reobserved branch above stand alone in a way that is easy to
                // accidentally break on a future edit. Unlike the hoisted
                // pre-check, detach_rule_locked(rule_id) already ran earlier in
                // THIS call by the time we reach here - rule_id has nothing left
                // to preserve, so prior_state_preserved is (explicitly) false: a
                // caller's defensive cleanup on this Failed result is a genuine
                // no-op, not a live-arm teardown (rung 9c PR-5c round 2, #4221).
                wedged_refusals_.fetch_add(1, std::memory_order_relaxed);
                return AttachCoreResult{.state = AttachCoreState::Failed, .generation = 0,
                                        .error = std::string{kSparkKeyWedged},
                                        .prior_state_preserved = false, .claim = nullptr};
            }
        }

        const bool arm_edge = index_->add(key, rule_id, gen); // may throw; index_added still false
                                                              // then. rung 9c PR-5a (#4221 up-101):
                                                              // `gen` is this attach's own incarnation
                                                              // token - see erase_rule()'s doc comment.
        index_added = true;
        // #5322: a key with a keys_ entry is a subscription rules_/keys_ already owns (a
        // live watcher, an orphan with no rules, or a committed head whose drain has not
        // yet published). ANY attach on it joins - never queues behind a residue or an
        // unpublished head, where the refill would collide at the keys_.emplace.
        const bool committed_live = keys_.contains(key);
        if (!committed_live && (key_claimed || (arm_edge && io_class))) {
            // Claim path: mark and return to the caller below WITHOUT touching
            // keys_/rules_/pending_initial/lifecycle - all deferred to the completion
            // callback's commit, so a same-key racer never sees a half-built PerKey.
            auto c = std::make_shared<KeyClaim>(); // may throw -> index_add_rollback
            c->kind = ClaimKind::Arm;
            c->key = key;
            c->io_class = *io_class;
            c->rule_id = rule_id;
            c->generation = gen;
            c->spec = spec;
            c->content_id = rg->content_id;
            c->pushed_hash = pushed_hash;
            c->rg = std::move(rg);
            c->rule_name = rule_name;
            c->guard_type = guard_type;
            c->attach_now = attach_now;
            // rung 9c PR-2 Unit 2: the real monotonic deadline expire_overdue_claims()
            // consults - std::chrono::steady_clock::now(), NOT the injected clock_()
            // attach_now uses above, matching the blocking wrapper's own
            // wait_for_claim() deadline (computed at the same point, just after this
            // function returns).
            c->deadline = std::chrono::steady_clock::now() + cfg_.backend_op_deadline;
            auto& entry = claims_[key];               // may throw -> index_add_rollback
            entry.fifo.push_back(c);                  // may throw -> index_add_rollback
            c->index_held = true;                     // noexcept; ownership handed over
            arm_claim = c;                            // noexcept; arms claim_rollback (#3831)
            if (key_claimed) {
                backend_op_queued_.fetch_add(1, std::memory_order_relaxed);
                // A retained (Queued, refused-before) disarm at the head is re-driven
                // by THIS call after it unlocks; a Dispatching/Dispatched head needs
                // nothing from us.
                if (entry.fifo.front() != c && entry.fifo.front()->kind == ClaimKind::Disarm &&
                    entry.fifo.front()->dispatch == ClaimDispatch::Queued)
                    head_to_drive = entry.fifo.front();
                // Adversarial re-review r3 C2: a Queued ARM head that is not this call's
                // own claim is one a contained failure handed back (a refill whose
                // admission-failure cleanup threw, a drain whose publish threw) or a
                // withdrawn tombstone still holding its index mapping. Nothing else
                // drives it, so THIS call does: try_dispatch_head_locked sweeps terminal
                // heads first (retrying a tombstone's index release and popping it) and
                // dispatches the head it exposes. A head that is STILL dead (INV-1: a
                // tombstone whose release keeps failing) is not selected; this call's
                // claim stays queued behind it until the heartbeat's reaper releases it.
                else if (entry.fifo.front() != c && entry.fifo.front()->kind == ClaimKind::Arm &&
                         entry.fifo.front()->dispatch == ClaimDispatch::Queued)
                    to_dispatch = try_dispatch_head_locked(key);
                assert(entry.fifo.front()->kind == ClaimKind::Disarm ||
                       entry.fifo.front()->kind == ClaimKind::Arm);
            } else {
                to_dispatch = try_dispatch_head_locked(key); // it is the head
            }
        } else if (!committed_live && arm_edge) {
            // Inline type (Interval/Startup/Disk): unchanged synchronous arm, still
            // under registry_mu_ - these are never a blocking OS watch.
            std::shared_ptr<PerKey> pk;
            std::uint64_t sub = 0;
            bool armed_here = false;
            GuardianRollback rollback;
            rollback.fn = [this, rule_id, key, &sub, &armed_here, &pk] {
                if (armed_here) {
                    keys_.erase(key);
                    backend_->disarm(sub);
                }
                rules_.erase(rule_id);
                if (pk)
                    pk->pending_initial.erase(rule_id);
            };
            auto armed = backend_->arm(spec); // may THROW -> rollback + index_add_rollback undo it
            if (!armed)
                // rollback + index_add_rollback undo it. detach_rule_locked(rule_id)
                // already ran earlier in this call, and this attempt's own new state
                // is fully rolled back above - rule_id has nothing left either way,
                // so prior_state_preserved stays false (rung 9c PR-5c round 2, #4221).
                return AttachCoreResult{.state = AttachCoreState::Failed, .generation = 0,
                                        .error = armed.error(),
                                        .prior_state_preserved = false, .claim = nullptr};
            sub = *armed;
            armed_here = true;
            pk = std::make_shared<PerKey>();
            pk->spec = spec;
            pk->subscription = sub;
            keys_.emplace(key, pk);

            commit_new_generation_locked(rule_id, gen, guard_type, rule_name, pk, std::move(rg),
                                         attach_now, waker, outbox_waker, CommitPath::InlineArm);
            rollback.committed = true;
        } else {
            // A committed watcher, whatever the claims fifo holds (committed_live): a
            // live shared watcher, an orphan, or a committed head still unpublished.
            // keys_.at cannot throw when committed_live. The one other way here would be
            // no claims, no keys_ entry and add() false (a mapping that outlived both its
            // claim and its watcher), and keys_.at would then throw out_of_range. No
            // known path produces that state: the abandon path that used to (#5323) now
            // retains the claim when its release fails, and the other sites that erase a
            // claim from its fifo release (or retain) its mapping first, except at stop,
            // after which attach_core refuses. Treat this as a defensive branch, not a
            // reachable one. No backend call, but a throw below (map insert, or a
            // throwing waker/outbox_waker COPY) must still undo the index_->add - mirrors the
            // original unified rollback's armed_here=false shape (never disarms;
            // there is no new watcher to tear down, only this rule's own bookkeeping;
            // index_add_rollback above handles the index_->add undo).
            auto pk = keys_.at(key);
            GuardianRollback rollback;
            rollback.fn = [this, rule_id, pk] {
                rules_.erase(rule_id);
                pk->pending_initial.erase(rule_id);
            };
            commit_new_generation_locked(rule_id, gen, guard_type, rule_name, pk, std::move(rg),
                                         attach_now, waker, outbox_waker,
                                         CommitPath::InlineShared);
            rollback.committed = true;
        }
        new_gen = gen;
        index_add_rollback.committed = true;
        prior_disarm_rollback.committed = true;
    }

    // Off-lock: any watcher a superseded prior generation owed a disarm to. Its claim
    // is already at the head of its key entry, so if this redeploy kept the SAME key
    // our own arm claim is queued behind it by construction (the "disarm completes
    // before its own rearm dispatches" property R5.2 asks for) and driving it here
    // refills straight into our arm; a different key just runs the disarm first, as
    // before, so the two never race their own teardown against their own re-arm.
    if (prior_disarm)
        submit_disarm_off_lock(prior_disarm);
    if (head_to_drive && head_to_drive != prior_disarm)
        submit_disarm_off_lock(head_to_drive); // a retained disarm from an earlier detach on the
                                               // TARGET key. Governance Gate 4 hp-1: a rule moving
                                               // from key A onto key B can owe BOTH (A's prior
                                               // generation, B's retained head); an else-if left
                                               // B's undriven and this call's own arm waited it
                                               // out. Same object on a same-key redeploy -> once.
    if (to_dispatch)
        dispatch_arm_off_lock(key, to_dispatch);

    if (!arm_claim) {
        // Resolved synchronously (inline type, or an existing committed shared
        // watcher was reused) - nothing pending, so fire the wakers here rather than
        // deferring them to a caller that has nothing further to wait for.
        if (waker)
            waker();
        if (outbox_waker)
            outbox_waker();
        return AttachCoreResult{.state = AttachCoreState::Armed, .generation = new_gen,
                                .error = {}, .claim = nullptr, .rebuild_reason = rebuild_reason};
    }

    // Still pending: `arm_claim` (the caller's own local, written above) is this
    // call's own live claim, already enqueued and (if selected) already dispatched
    // off-lock. The wakers for a claim's eventual commit are fired by
    // on_arm_complete's own callback, not here - unlike the resolved branch above,
    // there is nothing to fire yet. attach_rule() waits on this claim via
    // wait_for_claim(); a future non-waiting entry point would return it as
    // Accepted(claim) instead, without waiting.
    return AttachCoreResult{.state = AttachCoreState::Pending, .generation = 0,
                            .error = {}, .claim = arm_claim, .rebuild_reason = rebuild_reason};
}

void GuardianSparkRuntime::detach_rule(const std::string& rule_id) {
    std::function<void()> outbox_waker;
    std::shared_ptr<KeyClaim> work;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        work = detach_rule_locked(rule_id);
        outbox_waker = outbox_enqueue_waker_;
    }
    // #2233 item 3: off both locks - the confirmed-state mutation + "disarmed" audit
    // above are already committed regardless of what follows here.
    if (work)
        submit_disarm_off_lock(work);
    if (outbox_waker)
        outbox_waker();
}

void GuardianSparkRuntime::detach_all() { (void)detach_rules_except({}); }

std::vector<GuardianSparkRuntime::ForcedRebuild>
GuardianSparkRuntime::detach_rules_except(const std::set<std::string, std::less<>>& keep) {
    std::function<void()> outbox_waker;
    std::vector<std::shared_ptr<KeyClaim>> works;
    std::vector<ForcedRebuild> forced; // #5719: see the declaration; built under registry_mu_
    // #4415: the faulted bit below decides which kept rules are torn down with their key, and a
    // lost Faulted event leaves it clear. Refresh it from the backend first (registry_mu_ is not
    // held yet). Nothing is kept for detach_all(), so it pays nothing there.
    if (!keep.empty())
        sweep_key_health(/*report_dead=*/false);
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        // R5.7 application fence (docs/spark-stage2-guardian-consumer-design.md):
        // bumped FIRST, before any of this block's own mutation, so every commit
        // this teardown's own re-arm eventually produces carries an epoch strictly
        // greater than whatever a still-in-flight PRIOR application's callback
        // could log - see the T0d line at the end of this block for the full
        // reasoning (both share registry_mu_, so no commit can interleave between
        // this increment and that line). #4508: a trivial, non-throwing counter
        // bump that touches no wedge-candidacy state, so it's harmless ahead of
        // the postcondition guard below - the guard's own contract only requires
        // it precede the sweep and any wedge-relevant withdrawal work.
        ++detach_epoch_;
        WedgeWithdrawalPostcondition postcondition{*this, std::nullopt};
        deactivate_wedge_candidates_locked(std::nullopt, nullptr);
        // Withdraw pending arms as well as committed rules. Both loops use the
        // pre-swept helper: neither can create a candidate under this lock.
        std::vector<std::string> claimed;
        {
            std::size_t claim_count = 0;
            for (const auto& [k, entry] : claims_)
                claim_count += entry.fifo.size();
            claimed.reserve(claim_count); // Astra opine review Blocker 4: pre-reserve
                                          // where possible - a throw growing this
                                          // vector must not skip a withdrawal
        }
        for (const auto& [k, entry] : claims_)
            for (const auto& c : entry.fifo)
                if (c->kind == ClaimKind::Arm && !c->withdrawn && !c->waiter_abandoned &&
                    !c->outcome && !keep.contains(c->rule_id))
                    claimed.push_back(c->rule_id);
        for (const auto& rid : claimed)
            (void)withdraw_rule_after_wedge_sweep_locked(rid, "disarmed");
        std::vector<std::string> rule_ids;
        rule_ids.reserve(rules_.size());
        // #5719: at most one entry per kept rule. Deliberately not reserved, so a push that
        // tears down no kept rule allocates nothing for it. The consequence: `forced` grows by
        // push_back under registry_mu_ and that can throw std::bad_alloc part-way through this
        // loop (the entry copies the rule id and moves its key string, which key_for_rule
        // allocated just above), before the withdrawals below have run. Nothing catches it
        // here; it propagates to apply_rules' teardown firewall, which counts a reconcile
        // failure and holds the generation so the server retries the push.
        // State when such a throw leaves this block: detach_epoch_ has been bumped, the wedge
        // candidates have been deactivated, and the pending-arm (claimed) withdrawals for the
        // rules the push omits have run. The withdrawals of the rules_ entries below have NOT run
        // (this loop only reads rules_, so the retry sees the same rules_), and neither has the
        // detach_all complete log line. The engine's teardown catch counts the failure and holds
        // the generation, and the retried push runs this teardown again over that unchanged
        // rules_. The window is unreachable in production: a push_back happens only for a kept
        // rule whose key is marked faulted, keys_ is filled only by attach_rule, and the engine
        // reaches attach_rule only when prefer_spark_ is true, so keys_ is empty while
        // prefer_spark_ is false (the production configuration).
        for (const auto& [rid, rg] : rules_) {
            // A kept rule on a key the mechanism reported faulted is detached too. Every rule on
            // a key shares its bit, so the key's refcount reaches zero and its deaf watcher is
            // torn down and re-armed, as detach_all() did. Left kept, two rules sharing the key
            // would each rejoin the same faulted watcher (the per-rule reconcile cannot skip
            // them, but a refcount of 2 stops its detach from dropping the watcher).
            bool rebuild_key = false;
            GuardianRebuildReason why = GuardianRebuildReason::None;
            std::optional<std::string> old_key; // the key the teardown inspected (#5719)
            if (keep.contains(rid)) {
                old_key = index_->key_for_rule(rid);
                const auto kit = old_key ? keys_.find(*old_key) : keys_.end();
                rebuild_key = kit != keys_.end() && kit->second->faulted;
                if (rebuild_key)
                    why = kit->second->unhealthy_why != GuardianRebuildReason::None
                              ? kit->second->unhealthy_why
                              : GuardianRebuildReason::KeyFaulted;
            }
            if (!keep.contains(rid) || rebuild_key)
                rule_ids.push_back(rid);
            if (rebuild_key)
                // a kept rule torn down with its key; old_key is not used again
                forced.push_back(ForcedRebuild{rid, why, std::move(*old_key)});
        }
        works.reserve(rule_ids.size()); // Astra opine review Blocker 4: "detach_all()
                                        // currently accumulates returned claims in a
                                        // vector after individual mutations... If
                                        // those steps throw, queued work must remain
                                        // discoverable by maintenance." Pre-reserving
                                        // is the cheap half of that; the real safety
                                        // net is that a dropped handle still leaves
                                        // the claim safely queued in claims_ itself -
                                        // see redrive_retained_disarms().
        for (const auto& rid : rule_ids)
            if (auto work = withdraw_rule_after_wedge_sweep_locked(rid, "disarmed"))
                works.push_back(std::move(work));
        outbox_waker = outbox_enqueue_waker_;
        // R5.7 T0d (docs/spark-stage2-guardian-consumer-design.md): the runtime's
        // own teardown-complete marker - the #3990 diagnostic's T0d line. Logged
        // LAST in this locked block so its timestamp means "registry cleared for
        // this application" and every commit this application goes on to produce
        // is guaranteed to log AFTER it. `incarnation_floor` is gen_counter_ NOW:
        // every attach this application makes gets an incarnation strictly above
        // it (ordinary paths) or, for a Reobserved wedge adoption specifically,
        // AT OR BELOW it (the diagnostic's own epoch-fence design treats that as
        // the one legal exception - see the design doc's R5.7 section). Firewalled:
        // an escaping throw here is caught by this function's own caller
        // (GuardianEngine's full_sync teardown catch, which counts a reconcile
        // failure and proceeds to re-arm what it can) - a missing T0d line for an
        // epoch that then produces commits anyway is the diagnostic's own signal
        // to void that repeat, not a correctness problem for the engine itself.
        // FIELD ORDER IS PINNED by the #3990 driver's own regex
        // (docs/spark-rebuild-baselines/fullsync_blackout_diag.py's T0D_RE) -
        // change both together.
        try {
            // #4415: the line keeps its shape (T0D_RE) when `keep` is non-empty; its counts are
            // then the rules this call detached, not every rule the runtime holds.
            spdlog::info("Guardian spark: detach_all complete (epoch={}, incarnation_floor={}, "
                         "detached_rules={}, withdrawn_claims={})",
                         detach_epoch_, gen_counter_, rule_ids.size(), claimed.size());
        } catch (...) {
        }
    }
    // rung 9c PR-2 Unit 3: submitted sequentially, off-lock, through
    // submit_disarm_off_lock() - each returns as soon as its disarm is ADMITTED, not
    // once the backend call physically finishes (see on_disarm_complete()). No
    // longer bounded by cfg_.backend_op_deadline per call the way the pre-Unit-3
    // run()-based dispatch was; this loop itself is therefore fast regardless of how
    // long any individual backend disarm takes.
    for (const auto& work : works)
        submit_disarm_off_lock(work);
    if (outbox_waker)
        outbox_waker();
    return forced;
}

std::shared_ptr<GuardianSparkRuntime::KeyClaim>
GuardianSparkRuntime::detach_rule_locked(const std::string& rule_id, std::string_view lifecycle_kind) {
    WedgeWithdrawalPostcondition postcondition{*this, rule_id};
    deactivate_wedge_candidates_locked(rule_id, nullptr);
    return withdraw_rule_after_wedge_sweep_locked(rule_id, lifecycle_kind);
}

std::shared_ptr<GuardianSparkRuntime::KeyClaim>
GuardianSparkRuntime::withdraw_rule_after_wedge_sweep_locked(
    const std::string& rule_id, std::string_view lifecycle_kind) {

    // rung 9c R5.2 (Case 0, generalised from #2233 item 3): rule_id belongs to a key
    // whose arm is still CLAIMED - in flight as the head, or queued behind it - so it
    // has no rules_/keys_ entry to withdraw yet. Mark the claim withdrawn and release
    // its index mapping NOW (matches the immediate-index-cleanup semantics the
    // confirmed path below already has). A queued (never dispatched) claim is erased
    // outright and its waiter woken; a dispatched one stays as the key's marker and
    // its completion skips it (a live sibling adopts the subscription, or it is
    // disarmed). No "disarmed" audit - the rule was never actually armed (same
    // "pending arm withdrawn -> no lifecycle entry" contract the confirmed path's
    // `known` gate already encodes). The search excludes withdrawn AND abandoned
    // claims so a retained stale claim can never match ahead of its live replacement
    // (wedged candidates were swept before entering this helper), and a claim
    // already marked Committed. Publication failure can retain a committed head;
    // confirmed-state withdrawal below remains responsible for its generation.
    if (const auto key_opt = index_->key_for_rule(rule_id); key_opt) {
        if (const auto eit = claims_.find(*key_opt); eit != claims_.end()) {
            auto& fifo = eit->second.fifo;
            for (auto it = fifo.begin(); it != fifo.end(); ++it) {
                auto& c = *it;
                if (c->kind != ClaimKind::Arm || c->rule_id != rule_id || c->withdrawn ||
                    c->waiter_abandoned || c->outcome || !c->index_held ||
                    c->end == ClaimEnd::Committed)
                    continue; // a committed claim is a rules_ entry now, never "pending"
                c->withdrawn = true;
                const bool released = release_claim_index_locked(*c); // noexcept
                // The waiter returns "withdrawn" NOW in either state - the rule is no
                // longer wanted, so there is nothing for its caller to wait for. A
                // dispatched claim keeps its place as the key's marker and the drain
                // skips it by the `withdrawn` flag (a live sibling adopts the result, or
                // it is disarmed); a queued one is erased outright - UNLESS its index
                // release failed (r3 C2/C3 containment; only the test seam can make
                // erase_rule fail): then it stays as a withdrawn tombstone so the next
                // drain on this key sweeps it and retries the release, exactly as the
                // pre-containment code left it in the fifo by throwing before the erase.
                c->outcome = std::unexpected(std::string{"withdrawn"});
                c->end = ClaimEnd::Withdrawn;
                if (c->dispatch == ClaimDispatch::Queued && released) {
                    fifo.erase(it);
                    if (fifo.empty())
                        claims_.erase(eit);
                    else
                        adopt_undriven_arm_head_locked(eit->second); // #5168: a follower of a parked head
                }
                claim_cv_.notify_all(); // under the lock: a _locked helper cannot defer it
                return nullptr; // nothing to disarm yet; the claim's completion handles it
            }
        }
    }

    const auto rit = rules_.find(rule_id);
    const bool known = (rit != rules_.end());
    const std::uint64_t gen = known ? rit->second->generation : 0;
    // Capture the lifecycle metadata before rules_.erase below drops the generation.
    const std::string rule_name = known ? rit->second->assertion.rule_name : std::string{};
    const char* guard_type = known ? guard_type_for(rit->second->assertion.kind) : "";
    const auto key_opt = index_->key_for_rule(rule_id); // capture BEFORE removal
    // #2233 item 3 / rung 9c R5.2: the confirmed-state mutation below (index_/rules_/
    // keys_) and the "disarmed" audit at the end are the durable commit; the actual
    // backend_->disarm() call is the CALLER's job, off-lock, by driving the DISARM
    // CLAIM queued here (submit_disarm_off_lock). Queued in THIS critical section, the
    // same one that erases keys_[key]: a same-key attach that lands in the off-lock
    // gap sees the claim and queues its arm behind it, rather than seeing "no keys_
    // entry, no claim" and dispatching an arm ahead of the teardown. Changes WHERE
    // the call runs, not whether its success is confirmed - disarm() is void and was
    // never awaited for success even in the old inline call.
    //
    // Adversarial re-review r2 C1 (#3831's arm-before-mutation discipline, applied
    // here): EVERY fallible step of building and queueing that claim - the
    // make_shared, the key string copy, the claims_ node, the deque push - runs
    // BEFORE index_->remove_rule / rules_.erase / keys_.erase, while keys_[key] still
    // owns the subscription. A bad_alloc in any of them therefore leaves the
    // confirmed state exactly as it was (the claim, if already pushed, is popped
    // again below). Previously the claim was built AFTER the erases, so a throw there
    // stranded a live subscription in keys_ with no rule, no index entry and no
    // claim - and the next same-key attach then hit the keys_.emplace hard error.
    // The ->0 edge is PREDICTED from the refcount (same lock, nothing can change it
    // between here and remove_rule) instead of learned from remove_rule's return.
    // (A ->0 edge dropped anywhere else, e.g. release_claim_index_locked's erase_rule,
    // is owned by disarm_orphan_keys_locked on the next heartbeat pass.)
    // Adversarial re-review r3 C4: the lifecycle kind is copied HERE, before the durable
    // mutation, not at the enqueue call after it - that copy allocates, and a throw
    // there used to unwind past the claim hand-off with rules_/index_/keys_ already
    // erased (the queued disarm never driven, the audit record lost).
    detach_post_fault_here_for_test(1); // seam: "the lifecycle-kind copy threw" (pre-mutation)
    const std::string kind_str{lifecycle_kind};
    std::shared_ptr<KeyClaim> work;
    bool claim_pushed = false;
    std::optional<std::uint64_t> inline_disarm; // inline type: disarmed synchronously below
    const bool last_on_key = key_opt && index_->refcount(*key_opt) == 1;
    if (last_on_key) {
        if (const auto kit = keys_.find(*key_opt); kit != keys_.end()) {
            if (const auto ioc = io_class_for_spark_type(kit->second->spec.type)) {
                detach_fault_here_for_test(); // seam: "the claim allocation threw"
                auto c = std::make_shared<KeyClaim>();
                c->kind = ClaimKind::Disarm;
                c->key = *key_opt;
                c->io_class = *ioc;
                c->subscription = kit->second->subscription;
                c->created_at = std::chrono::steady_clock::now(); // #5403: the age gauge's origin
                const auto [eit, inserted] = claims_.try_emplace(*key_opt);
                // A disarm is only ever created on a key with no LIVE claim (an arm
                // never writes keys_ until it commits, and commit erases the entry);
                // a never-dispatched terminal tombstone may still sit here after a
                // double fault, and is swept first (governance pass-3 sg-3/ar-4/cs-5).
                //
                // rung 9c PR-5a (#4221 cs-103) / #4605: what this sweep can leave behind.
                // It pops never-dispatched terminal Arm claims from the front and stops
                // at the first one whose index release fails, or at a front that is not
                // such a claim. A release can fail only for a claim that still OWNS its
                // mapping: a non-owner's release is a no-op (release_claim_index_locked),
                // so a stale generation cannot be what stops it. The branch below is
                // therefore REACHABLE, not a should-never-happen: an earlier version of
                // this note concluded from call-graph reasoning that nothing survives the
                // sweep and paired that with a debug-only assert; the conclusion did not
                // hold (a retained owner tombstone can hold an orphan key's last mapping
                // when its own rule re-attaches or detaches), and the assert is gone.
                //
                // What still holds, and what the fallback below relies on:
                //  - this branch is entered only with `last_on_key` AND keys_[key]
                //    present;
                //  - a DIFFERENT rule's claim that holds a mapping keeps the key's
                //    refcount above 1, which blocks `last_on_key`, so any residue claim
                //    that owns a mapping belongs to `rule_id` (by_key_ counts a rule_id
                //    once whatever its generation);
                //  - when the sweep's release FAILED, remove_rule(rule_id) below erases
                //    that mapping, so such a claim no longer owns anything and its next
                //    release is a no-op that succeeds. The residue is therefore left for
                //    the next same-key sweep (try_dispatch_head_locked, or this function)
                //    to pop; nothing here waits on the failing release succeeding. The
                //    heartbeat's reap_stranded_claims_locked() pops it too (shown by the
                //    "#5322: Lost with the ghost detached last" test, which reaches this
                //    branch and then sees the residue gone after one
                //    expire_overdue_claims());
                //  - when the sweep's release SUCCEEDS for this rule's own owner
                //    tombstone (the index-release seam has cleared since it was
                //    retained), that release IS the key's ->0 edge: the mapping is gone
                //    before remove_rule runs, so remove_rule returns nullopt although
                //    this was the key's last rule. Whether the Disarm claim is pushed
                //    below (an emptied fifo) or the residue fallback runs, the teardown
                //    after remove_rule still runs because it is gated on `last_on_key`,
                //    not on remove_rule's return (pinned by the two "#5322: ... tears
                //    the key down without aborting" tests; an assert on the two
                //    agreeing used to abort here).
                sweep_terminal_queued_locked(eit->second);
                // The sweep's precondition (an empty fifo) is established by call-graph
                // reasoning, not by construction, and the branch above is reachable, so
                // the check below is a REAL runtime guard (counted via
                // detach_sweep_left_residue(), logged, safe fallback) with no assert in
                // front of it: assert() is live in every project-authored build
                // configuration (meson.build sets no b_ndebug, which defaults to false
                // even for --buildtype=release; release.yml and
                // deploy/docker/Dockerfile.agent and Dockerfile.server all build release
                // without defining NDEBUG; scripts/setup.sh can pass one through), so an
                // assert here aborted the agent on the reachable shape. The fallback
                // never risks inserting this Disarm claim behind (or ahead of) something
                // whose state this code does not model, and the counted outcome is the
                // accepted one.
                //
                // Gate 8 re-review correction (G2, both cpp-expert and cpp-safety):
                // this comment and this commit's own message originally claimed the
                // disarm itself is "deferred to the next same-key event" - that is
                // WRONG. Deliberately not pushing the new Disarm claim here just leaves
                // `claim_pushed` false and `inline_disarm` unset, so control falls
                // through to the PRE-EXISTING (unrelated to this PR) `!claim_pushed`
                // last-resort fallback in the `if (last_on_key)` block later in this
                // function: that fallback runs SYNCHRONOUSLY, in this SAME call, under
                // this SAME lock -
                // it calls backend_->disarm() on the real subscription directly and then
                // unconditionally erases keys_[key]. So the real disarm and the key's
                // teardown both happen immediately, not deferred. The ONLY thing
                // genuinely left for the next same-key event is the unexpected residue
                // still sitting in claims_[key]'s own fifo (this rule's own
                // rules_/index_ cleanup below also runs unconditionally regardless).
                if (!eit->second.fifo.empty()) {
                    detach_sweep_left_residue_.fetch_add(1, std::memory_order_relaxed);
                    try {
                        spdlog::error("Guardian spark: key '{}' still has {} queued claim(s) "
                                     "after the last-on-key sweep for rule '{}' - the real "
                                     "disarm still runs synchronously via the existing "
                                     "last-resort fallback, but this leftover fifo residue "
                                     "is left for the next same-key event to sweep (see "
                                     "detach_sweep_left_residue())",
                                     ::yuzu::log_key_token(*key_opt), eit->second.fifo.size(),
                                     ::yuzu::log_id_token(rule_id));
                    } catch (...) {
                    }
                } else {
                    try {
                        eit->second.fifo.push_back(c);
                    } catch (...) {
                        if (inserted)
                            claims_.erase(eit); // never leave an empty entry behind
                        throw;
                    }
                    work = c;
                    claim_pushed = true;
                }
            } else {
                inline_disarm = kit->second->subscription;
            }
        }
    }
    if (known)
        rit->second->active = false; // in-flight evals will not commit
    [[maybe_unused]] std::optional<std::string> disarm_key; // see the teardown gate below
    try {
        // remove_rule is strong-guarantee (its one allocation precedes its mutation);
        // on a throw pop the pre-pushed claim so the key is left exactly as found -
        // subscription still owned by keys_, rule still confirmed.
        disarm_key = index_->remove_rule(rule_id);
    } catch (...) {
        if (claim_pushed) {
            if (const auto eit = claims_.find(work->key); eit != claims_.end()) {
                eit->second.fifo.pop_back();
                if (eit->second.fifo.empty())
                    claims_.erase(eit);
            }
        }
        if (known)
            rit->second->active = true;
        detach_claim_failures_.fetch_add(1, std::memory_order_relaxed);
        throw;
    }
    // From here to the claim hand-off (`return work`) the function ALWAYS reaches the
    // hand-off: rules_.erase, keys_.erase, pending_initial.erase and the shared_ptr copy
    // are noexcept; the two remaining allocating steps are CONTAINED, not absent
    // (adversarial re-review r3 C4, which found the earlier "nothing can throw" claim
    // false): outbox_.drop_rule builds an owning Key string per matching entry
    // (guardian_outbox.hpp) and is wrapped below - a throw there is counted and the
    // teardown continues; enqueue_lifecycle_locked's disarm branch is firewalled
    // inside itself (journal_stage_failures_) and its only caller-side allocation, the
    // kind string, was moved ahead of the mutation above. The inline-type synchronous
    // backend_->disarm is contained too: a throw is counted and keys_ is still erased
    // (containment, not completion: the engine subscription may remain live and unowned).
    if (known) {
        (void)salvage_unstaged_baseline_locked(rule_id, *rit->second, key_opt); // noexcept
        rules_.erase(rule_id);
    }
    try {
        detach_post_fault_here_for_test(2); // seam: "drop_rule's Key allocation threw"
        std::lock_guard<std::mutex> ob{outbox_mu_};
        outbox_.drop_rule(rule_id); // compliance/health only - Lifecycle lives in lifecycle_log_
    } catch (...) {
        // Compliance/health entries for a withdrawn rule may linger in the outbox until
        // its generation-supersede purge or the drain's own staleness check; the
        // durable state and the queued disarm are unaffected. Counted.
        detach_post_commit_failures_.fetch_add(1, std::memory_order_relaxed);
    }
    // Teardown is owed iff this was the key's last rule (the refcount read above), NOT iff
    // remove_rule returned the key: the last-on-key sweep may already have released this
    // rule's own owner tombstone, which drops the ->0 edge before remove_rule runs and makes
    // it return nullopt. When remove_rule did return a key it is *key_opt, so that case is
    // unchanged. The two can disagree, so this is deliberately not an assert (assert() is
    // live in every project build configuration, see the note above, and it aborted the
    // agent on this shape). The opposite disagreement (remove_rule returning a key while
    // last_on_key is false) cannot occur: registry_mu_ is held from the refcount read to
    // remove_rule, and the only release in between is the sweep inside the last_on_key
    // branch.
    if (last_on_key) {
        const auto kit = keys_.find(*key_opt);
        if (kit != keys_.end()) {
            if (inline_disarm) {
                // inline type: synchronous. SparkEngine::disarm can raise only a
                // std::system_error from its lock acquisitions (spark_engine.hpp), so this is
                // defensive: a throw is swallowed and counted, and keys_ is still erased
                // below (rules_ and the index mapping are already gone, so a surviving
                // refcount-0 inline entry would be joined by the next attach on this key).
                // The count means "inspect": the engine subscription may be left live and
                // unowned, because the throw can come from a lock acquisition before or
                // after SparkEngine::disarm's own bookkeeping.
                try {
                    backend_->disarm(*inline_disarm);
                } catch (...) {
                    detach_post_commit_failures_.fetch_add(1, std::memory_order_relaxed);
                }
            } else if (!claim_pushed) {
                // Gate 8 re-review correction (G3): this used to read "cannot happen by
                // construction" - that stopped being true the moment the residue-sweep
                // branch above (rung 9c PR-5a, #4221 cs-103) was added. That branch
                // deliberately leaves `claim_pushed` false whenever the last-on-key sweep
                // finds leftover fifo residue it can't safely reorder past, so THIS
                // fallback is now the real, live disarm+cleanup path for that case, not
                // just an unreachable last resort. It remains the defensive last resort
                // for any other path that leaves `claim_pushed` false; this is the
                // last-resort real disarm, counted so a subscription is NEVER stranded.
                detach_claim_failures_.fetch_add(1, std::memory_order_relaxed);
                try {
                    backend_->disarm(kit->second->subscription);
                } catch (...) {
                }
            }
            keys_.erase(kit); // the in-flight pass (if any) holds its own shared_ptr; safe
        }
    } else if (key_opt) {
        const auto kit = keys_.find(*key_opt);
        if (kit != keys_.end())
            kit->second->pending_initial.erase(rule_id);
    }
    if (known)
        enqueue_lifecycle_locked(rule_id, gen, kind_str, guard_type, rule_name); // disarm
                                                        // branch: firewalled inside
    return work;
}

void GuardianSparkRuntime::on_subscription_lost(const std::string& key,
                                                 std::uint64_t subscription_id,
                                                 const std::string& detail) {
    // #2818: the underlying watch for `key` was torn down entirely - every rule
    // currently on it lost its enforcement, not just withdrew from it. Report each as
    // "errored" (guardian_outbox.hpp's documented vocabulary) rather than "disarmed" -
    // no immediate self-heal in this PR (Dave's call, 2026-09-06: smaller, safer diff,
    // no new blocking-retry policy).
    //
    // RECOVERY PATH, STATED PRECISELY (governance Gate 4 unhappy-path UP-4 - an
    // earlier version of this comment overclaimed "the next server-issued
    // PushRules"): a subscription dying is LOCAL to this agent and never changes the
    // server's policy generation, so server.cpp's heartbeat reconcile gate
    // (`if (agent_gen >= current) ...`, i.e. it re-pushes only when the SERVER's
    // generation has moved past what the agent last reported) is NOT triggered by
    // this event on its own. The two things that DO recover an errored rule are an
    // UNRELATED rule/policy edit bumping the server generation (whatever its cause),
    // or an agent restart (whose boot re-arm calls reconcile_rule_locked for every
    // persisted rule unconditionally). Absent either, an errored rule can sit
    // un-enforced for the life of the deployment with no proactive operator signal
    // beyond the "errored" audit entry itself - a real, undocumented-until-now
    // residual, tracked as a hardening candidate before the prefer_spark_ flip.
    std::function<void()> outbox_waker;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return;
        const auto kit = keys_.find(key);
        // Staleness guard: a fresh re-arm may have already superseded this
        // notification by the time it's dispatched (async queue hop) - subscription_id
        // pins it to the EXACT dead id the engine told us about, mirroring
        // evaluate_key's own shared_ptr-identity re-check for the ordinary Fired case.
        if (kit == keys_.end() || kit->second->subscription != subscription_id)
            return;
        // enterprise-readiness Gate 6: the mechanism's failure reason (SparkEvent::detail)
        // was being silently dropped entirely - unretrievable by engineering or a customer
        // reading their own journal, since the "errored" audit entry itself has no free-text
        // field for it. Logged here rather than added to the wire payload: extending the
        // Lifecycle wire event's schema is a protocol change, deliberately deferred (folded
        // into this doc's pre-PR-5 list) rather than made under a hardening round's time
        // pressure. This log line is the interim "why", for local debugging only.
        const std::vector<std::string> rule_ids = index_->rules_for(key); // copy: mutates below
        try {
            spdlog::warn("Guardian spark: key '{}' subscription {} lost ({}) - detaching {} "
                         "rule(s) as errored",
                         ::yuzu::log_key_token(key), subscription_id,
                         detail.empty() ? "no reason given" : ::yuzu::log_key_token(detail),
                         rule_ids.size());
        } catch (...) {
        }
        for (const auto& rid : rule_ids)
            (void)detach_rule_locked(rid, "errored");
        // The last detach above queued a Disarm claim for the dead id at the key's
        // head (rung 9c R5.2). The guard above already proves that id dead, so driving
        // it would be a guaranteed no-op backend call that the next same-key attach
        // would have to wait out first (governance pass-3 cs-1). Complete it HERE, in
        // the same critical section, and count it: no undriven claim lingers, the key
        // is clean, and the next attach arms straight away.
        if (const auto eit = claims_.find(key); eit != claims_.end() && !eit->second.fifo.empty()) {
            auto& head = eit->second.fifo.front();
            if (head->kind == ClaimKind::Disarm && head->dispatch == ClaimDispatch::Queued &&
                head->subscription == subscription_id) {
                clear_retained_locked(*head); // up-5: terminal removal - this claim
                                              // may have been retained by an
                                              // earlier admission refusal
                head->outcome = std::uint64_t{0};
                head->end = ClaimEnd::DeadSubscription;
                eit->second.fifo.pop_front();
                if (eit->second.fifo.empty())
                    claims_.erase(eit);
                dead_subscription_disarms_skipped_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        // #5322 post-condition: keys_ never keeps the dead id. The detach loop erases it
        // when it detaches the last rule on the key; a refcount-0 orphan has no rules, so
        // the loop ran zero times and the entry would survive for the next attach to JOIN.
        // Re-find: an erase inside the loop may have invalidated `kit`.
        if (const auto dead = keys_.find(key);
            dead != keys_.end() && dead->second->subscription == subscription_id) {
            keys_.erase(dead);
            dead_watchers_erased_on_lost_.fetch_add(1, std::memory_order_relaxed);
        }
        outbox_waker = outbox_enqueue_waker_;
    }
    if (outbox_waker)
        outbox_waker();
}

void GuardianSparkRuntime::on_subscription_faulted(const std::string& key,
                                                    std::uint64_t subscription_id, bool faulted,
                                                    const std::string& detail) {
    // #2818: the watch reported itself unhealthy (or recovered) WITHOUT the key being
    // torn down - Armed still exists at the engine level, so unlike Lost this does NOT
    // touch keys_/rules_/index_. Just surfaces a Health-domain entry per active rule.
    std::vector<OutboxEntry> entries;
    std::function<void()> outbox_waker;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return;
        const auto kit = keys_.find(key);
        if (kit == keys_.end() || kit->second->subscription != subscription_id)
            return; // stale - same guard as on_subscription_lost
        // #4415: record it so an identical re-push does not skip a rule whose watch is deaf.
        kit->second->faulted = faulted; // a recovered edge clears it
        // #5719: the event edge is AUTHORITATIVE for the cause: KeyFaulted while faulted, cleared
        // with the bit. It overwrites a cause a sweep recorded first (the mechanism itself says
        // faulted, which outranks the sweep's Dead / unknown inference).
        kit->second->unhealthy_why =
            faulted ? GuardianRebuildReason::KeyFaulted : GuardianRebuildReason::None;
        const auto now_wall = std::chrono::system_clock::now().time_since_epoch();
        const std::int64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now_wall).count();
        const std::int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(now_wall).count();
        const std::string agent_id = agent_id_fn_ ? agent_id_fn_() : std::string{};
        for (const auto& rid : index_->rules_for(key)) {
            const auto rit = rules_.find(rid);
            if (rit == rules_.end() || !rit->second->active)
                continue;
            const auto& rg = rit->second;
            entries.push_back(OutboxEntry::health(
                rid, rg->generation, make_event_id(rid, ms, agent_id), ns,
                /*healthy=*/!faulted, faulted ? detail : std::string{},
                guard_type_for(rg->assertion.kind), rg->assertion.rule_name));
        }
        if (!entries.empty()) {
            std::lock_guard<std::mutex> ob{outbox_mu_};
            for (auto& e : entries)
                stamp_seq_locked(e);
            outbox_.enqueue_all(std::move(entries)); // best-effort, same posture as
                                                      // evaluate_key's own enqueue - a
                                                      // rejected (full) enqueue is dropped
            outbox_waker = outbox_enqueue_waker_;
        }
    }
    if (outbox_waker)
        outbox_waker();
}

void GuardianSparkRuntime::revalidate_subscriptions() {
    // Snapshot under registry_mu_, query health with it released (subscription_health()
    // is cheap/lock-only on a DIFFERENT mutex, but this keeps the same
    // snapshot-then-act discipline the rest of this file uses rather than nesting
    // locks). on_subscription_lost re-validates staleness itself before acting, so a
    // fresh re-arm landing between this snapshot and that call is still handled
    // correctly - no duplicated detach logic here.
    sweep_key_health(/*report_dead=*/true);
}

void GuardianSparkRuntime::on_event(const SparkEvent& ev) {
    switch (ev.kind) {
    case SparkEventKind::Fired: {
        // The event is an invalidation HINT; evaluate_key re-reads live state.
        // #4606 criterion-10: T_handler (diagnostic) captured here, at queued-handler entry;
        // T_mechanism read from ev.at (already stamped by SparkEngine::emit_event(), no
        // producer change needed — this is purely consuming an existing value).
        const auto handler_wall = std::chrono::system_clock::now();
        const auto handler_mono = std::chrono::steady_clock::now();
        EvalTrigger trigger;
        trigger.mechanism_wall_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                        ev.at.time_since_epoch()).count();
        trigger.handler_wall_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                       handler_wall.time_since_epoch()).count();
        trigger.handler_mono_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                       handler_mono.time_since_epoch()).count();
        trigger.seq = ev.seq;
        if (!dispatch_event(ev.key, trigger))
            evaluate_key(ev.key, EvalReason::Event, trigger);
        return;
    }
    case SparkEventKind::Lost:
        on_subscription_lost(ev.key, ev.subscription_id, ev.detail);
        return;
    case SparkEventKind::Faulted:
        on_subscription_faulted(ev.key, ev.subscription_id, /*faulted=*/true, ev.detail);
        return;
    case SparkEventKind::Recovered:
        on_subscription_faulted(ev.key, ev.subscription_id, /*faulted=*/false, ev.detail);
        return;
    }
}

bool GuardianSparkRuntime::dispatch_event(const std::string& key,
                                          const std::optional<EvalTrigger>& trigger) {
    try {
        FixDispatch dispatch;
        {
            std::lock_guard<std::mutex> lk{registry_mu_};
            const auto kit = keys_.find(key);
            if (stopping_ || kit == keys_.end() || (kit->second->spec.type != SparkType::Registry &&
                                                    kit->second->spec.type != SparkType::Service))
                return false;
            dispatch = fix_dispatch_;
        }
        return dispatch && dispatch(key, [self = shared_from_this(), key,
                                          trigger](const FixPreRead& pre) {
                   self->evaluate_key(key, EvalReason::Event, trigger, &pre);
               });
    } catch (...) {
        return false;
    }
}

void GuardianSparkRuntime::set_fix_dispatcher(FixDispatch dispatcher) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    fix_dispatch_ = std::move(dispatcher);
}

void GuardianSparkRuntime::evaluate_key(const std::string& key, EvalReason reason,
                                        std::optional<EvalTrigger> trigger,
                                        const FixPreRead* pre) {
    std::shared_ptr<PerKey> pk;
    SparkSpec spec;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return;
        const auto kit = keys_.find(key);
        if (kit == keys_.end())
            return;
        pk = kit->second;
        spec = pk->spec;
    }

    // Serialise the whole pass (plan + read + fan-out + commit) for THIS key, so
    // read order == commit order and the freshest read commits last (no backward
    // compliance). The exception is a pass given `pre`: those values were read before a
    // write, outside this lock, so it can commit an older reading over a newer one. The
    // recheck that follows the write's record settles the rule. Per-key, so sibling keys run concurrently. unique_lock (not
    // lock_guard) so #4606 criterion-10's deferred log emission below can explicitly
    // release it before doing any I/O.
    std::unique_lock<std::mutex> eval_lk{pk->eval_mu};

    const bool is_file = spec.type == SparkType::File;
    const bool is_reg = spec.type == SparkType::Registry;
    const bool is_svc = spec.type == SparkType::Service;

    // Snapshot the active generations + derive the read plan BEFORE any I/O (under
    // registry_mu_). We evaluate ONLY these generations: a rule that joins during the
    // read is not in the plan, so its value_name / hash cap was not read - evaluating
    // it against a snapshot that lacks its data would be wrong. It stays dirty in
    // pending_initial and the priority lane re-runs the key for it.
    std::vector<std::shared_ptr<RuleGeneration>> planned;
    FileReadPlan fplan;
    RegistryReadPlan rplan;
    std::string agent_id;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return;
        const auto kit = keys_.find(key);
        if (kit == keys_.end() || kit->second.get() != pk.get())
            return;
        std::set<std::string> reg_values; // distinct value_names (the plan's contract)
        for (const std::string& rid : index_->rules_for(key)) {
            const auto rrit = rules_.find(rid);
            if (rrit == rules_.end() || !rrit->second->active)
                continue;
            const auto& rg = rrit->second;
            planned.push_back(rg);
            if (is_file && rg->assertion.kind == AssertionKind::FileHashEquals)
                fplan.hash_cap = std::max(fplan.hash_cap, rg->assertion.max_bytes);
            if (is_reg)
                reg_values.insert(rg->assertion.value_name);
        }
        rplan.value_names.assign(reg_values.begin(), reg_values.end());
        agent_id = agent_id_fn_ ? agent_id_fn_() : std::string{}; // snapshot here, not post-read
    }
    if (planned.empty())
        return;

    // #4606 criterion-10: T_detect/T_fire staging for this pass, emitted as a
    // best-effort deferred log line after both registry_mu_ and eval_lk release
    // (see the end of this function). Purely diagnostic — read by nothing else here.
    // BEST-EFFORT means it may never change what is enqueued: every allocation this
    // bookkeeping does is inside a try, and a failure drops the timing, not the event.
    std::vector<EvalTimingRecord> staged;
    try {
        if (fail_timing_reserve_for_test_.exchange(false, std::memory_order_relaxed))
            throw std::bad_alloc{}; // test seam: as if the reserve below failed
        staged.reserve(planned.size() * 2); // most rules produce 0-1 entries; recovery+compliance
                                             // pairs produce 2 sharing one detect stamp
    } catch (...) { // diagnostic only; the staging loop below re-guards its own allocations
    }

    // Snapshot the debounce clock BEFORE the blocking read too, so neither the clock
    // nor the agent-id provider is invoked on the detached-post-read path (a provider
    // that borrowed agent state would UAF if shutdown destroyed it during the read).
    const auto now = clock_();

    // The one blocking I/O, OUTSIDE registry_mu_, driven by the plan. Every event is
    // a hint: re-read live state rather than trust a queued payload.
    ReadResult<FileSnapshot> file_read;
    RegistryRead reg_read;
    ReadResult<ServiceRunState> svc_read;
    if (is_file)
        file_read = reader_->read_file(std::get<FileSparkParams>(spec.params), fplan);
    else if (is_reg || is_svc) {
        // No read when every rule brings its own from before its write: a read that
        // blocks must not hold their report.
        const bool own = pre && std::all_of(planned.begin(), planned.end(), [&](const auto& g) {
            const auto* mine = pre->of(g->assertion.rule_id, g->generation);
            return mine && (is_reg ? mine->registry.has_value() : mine->service.has_value());
        });
        if (!own && is_reg)
            reg_read = reader_->read_registry(std::get<RegistrySparkParams>(spec.params), rplan);
        else if (!own)
            svc_read = reader_->read_service(std::get<ServiceSparkParams>(spec.params));
    }
    else
        return; // non-event-driven type is never armed here

    // Commit section: IO-free, under registry_mu_ so a concurrent detach cannot
    // interleave between the eval and the enqueue (which would re-add a purged
    // entry). Commit ONLY the planned generations, and re-check each is STILL the
    // active current generation for its rule - one withdrawn or re-attached during
    // the read must drop here (its new generation gets its own pass).
    bool enqueued_any = false;
    std::function<void()> outbox_waker;
    FixObserver fix_observer;
    std::vector<FixSignal> fix_signals;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return;
        const auto kit = keys_.find(key);
        if (kit == keys_.end() || kit->second.get() != pk.get())
            return; // key withdrawn or re-armed under a new PerKey during the read
        try {
            fix_observer = fix_observer_; // copy; call after releasing registry_mu_
        } catch (...) {                   // no signals this pass; the events below are unaffected
        }

        // A service that stays between two states past the hold is unreadable, not held.
        bool svc_hold = false;
        if (is_svc && !svc_read.known && svc_read.pending) {
            if (!pk->svc_pending_since)
                pk->svc_pending_since = now;
            svc_hold = now - *pk->svc_pending_since <
                       std::chrono::milliseconds(cfg_.service_pending_hold_ms);
        } else if (is_svc) {
            pk->svc_pending_since.reset();
        }

        for (const std::shared_ptr<RuleGeneration>& rg : planned) {
            const auto rrit = rules_.find(rg->assertion.rule_id);
            if (rrit == rules_.end() || rrit->second.get() != rg.get() || !rg->active)
                continue; // withdrawn or superseded during the read

            // A service between two states: no verdict, no event, eval state untouched.
            // The rule's initial evaluation stays owed, and still leaves the priority
            // lane by the same demotion bounds as an unreadable one.
            // A rule that wrote in this pass is judged by what it read before its write.
            const FixPreRead::Written* mine =
                pre ? pre->of(rg->assertion.rule_id, rg->generation) : nullptr;
            if (svc_hold && !(mine && mine->service)) {
                note_unanswered_initial_locked(*pk, rg->assertion.rule_id, reason, now);
                if (rg->force_verdict)
                    rg->force_verdict_deferred = true;
                continue;
            }

            // copy-eval-enqueue-commit: eval mutates a COPY; commit only if what we
            // needed to buffer was accepted, else leave the eval pending for retry.
            // #5718 freshness contract: a forced-verdict request made at time T (the SET, under
            // registry_mu_) is satisfied by the FIRST pass for this key whose commit section runs
            // after T, even when that pass's blocking read started before T. Passes for one key
            // are serialised by eval_mu, so that read is the newest observation of the key that
            // exists at commit time; any later change produces its own Event or lane pass and its
            // own edge, because the forced pass commits last_compliant. The staleness bound is
            // one read duration. The bit is read HERE, never in the plan snapshot, so a request
            // that lands during the read is still served by this pass. A pass given `pre` answers
            // a request with the reading from before its write. The scratch copy and the
            // commit below are one registry_mu_ hold, so the bit cannot change between them.
            // Resetting the scratch decider makes a compliant read an edge again and lets a drift
            // re-emit inside its debounce window; `suppressed` is left alone so the forced
            // drift.detected carries the true collapsed_count, and `in_unknown` is left alone.
            // A generation with emit_compliant_edge == false cannot produce a compliant verdict
            // (production always passes true), so attach_core never sets force_verdict on one:
            // the request is refused at the set site, and this commit can only consume a bit
            // that a verdict-capable generation was given.
            const bool forced = rg->force_verdict;
            RegistryRead rule_reg = reg_read;
            ReadResult<ServiceRunState> rule_svc = svc_read;
            if (mine && mine->registry) {
                rule_reg.values.insert_or_assign(rg->assertion.value_name, *mine->registry);
                rule_reg.latency_us = mine->latency_us;
            }
            if (mine && mine->service)
                rule_svc = *mine->service;
            RuleEvalState scratch = rg->eval;
            if (forced) {
                scratch.emit.last_compliant.reset();
                scratch.emit.last_emit.reset();
            }
            const EvalOutcome out =
                eval_rule(spec, rg->assertion, scratch, now, rg->emit_compliant_edge,
                          is_file ? &file_read : nullptr, is_reg ? &rule_reg : nullptr,
                          is_svc ? &rule_svc : nullptr);
            // #4606 criterion-10: T_detect — the REAL clock, never clock_() (that's the
            // injected eval-window seam for debounce logic, not a latency measurement).
            const auto detect_wall = std::chrono::system_clock::now();
            const auto detect_mono = std::chrono::steady_clock::now();

            // Built BEFORE the enqueue below, so a full outbox still signals. Allocates:
            // a failure drops the signal, never the event.
            bool drift_report_is_signalled = false;
            if (fix_observer && rg->assertion.enforce && (is_reg || is_svc)) {
                try {
                    if (fail_next_fix_signal_for_test_.exchange(false, std::memory_order_relaxed))
                        throw std::bad_alloc{}; // test seam
                    FixSignal sig;
                    sig.key = key;
                    sig.rule_id = rg->assertion.rule_id;
                    sig.generation = rg->generation;
                    sig.reason = reason;
                    sig.verdict = out.verdict;
                    sig.would_report = out.status == EvalStatus::Emit && !out.drift.compliant;
                    sig.drift = out.drift;
                    sig.spec = spec;
                    sig.assertion = rg->assertion;
                    sig.repushed = std::exchange(rg->fix_repushed, false);
                    sig.detected_wall_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                               detect_wall.time_since_epoch())
                                               .count();
                    // A drift that follows a compliant verdict is reported even inside the
                    // debounce window. The server's last word is "compliant", and a drift
                    // the observer does not write would otherwise wait for a later sweep.
                    // Since #10543 the fix-write sites clear the anchor themselves, so the
                    // decider already reports these natively; this is now live only for a
                    // generation with emit_compliant_edge false (a compliant read no write made).
                    const bool folded_edge = !sig.would_report &&
                                             out.verdict == ComplianceVerdict::Drifted &&
                                             rg->eval.emit.last_compliant == true;
                    if (folded_edge) {
                        sig.would_report = true;
                        // This drift was counted as folded; it is the one being reported.
                        if (scratch.emit.suppressed > 0)
                            sig.drift.collapsed_count = scratch.emit.suppressed - 1;
                    }
                    const bool would_report = sig.would_report;
                    fix_signals.push_back(std::move(sig));
                    drift_report_is_signalled = would_report;
                    if (folded_edge) {
                        scratch.emit.suppressed = 0;
                        scratch.emit.last_emit = now;
                    }
                } catch (...) {}
            }

            // M1 item (a): a committed repeat Unknown (edge already fired earlier in this
            // errored episode) is due a REFRESH once errored_refresh_ms has elapsed since
            // the last emission (edge or refresh) - a lost/coalesced edge must not leave
            // the server's errored view stale forever now that the edge is the sole
            // primary emission. `scratch.last_unhealthy_emit` reflects the LAST COMMITTED
            // emission (untouched by eval_rule); errored_refresh_ms == 0 disables refresh
            // entirely (edge-only, pre-F5 behaviour).
            const bool refresh_due =
                out.status == EvalStatus::Unhealthy && !out.unhealthy_edge &&
                (rg->unhealthy_resend ||
                 (cfg_.errored_refresh_ms > 0 &&
                  (now - scratch.last_unhealthy_emit) >=
                      std::chrono::milliseconds(cfg_.errored_refresh_ms)));

            // M1 item (b), decided on the READ outcome (this pass observed Unknown),
            // independent of the WIRE-side accept/reject check below (#2992). A
            // rejected enqueue still consumed a read - a rule whose first edge is
            // perpetually rejected at the outbox cap must still eventually leave the
            // 5s priority lane, not retry the identical read forever - and the
            // elapsed-time arm is a clock, not a sweep count, so it is checked on
            // EVERY Unknown pass regardless of reason. Only the sweep COUNTER stays
            // Convergence-only: an Event-reason eval (an OS-level change notification,
            // not a poll) must not fast-demote a rule that is merely noisy.
            if (out.status == EvalStatus::Unhealthy)
                note_unanswered_initial_locked(*pk, rg->assertion.rule_id, reason, now);

            std::vector<OutboxEntry> entries = build_entries(*rg, out, agent_id, refresh_due);
            // The observer owns the report of a drift it was signalled: it sends the fix
            // result, or the plain drift when it does not write. A signal that could not
            // be built leaves the drift to go out here.
            if (drift_report_is_signalled)
                std::erase_if(entries, [](const OutboxEntry& e) {
                    return e.domain == OutboxDomain::Compliance && !e.drift.compliant;
                });
            const bool had_entries = !entries.empty(); // captured BEFORE the move below

            // #4606 criterion-10: stage one EvalTimingRecord per entry (event_id/domain
            // already final, minted by build_entries above) BEFORE entries moves into
            // enqueue_all below.
            const std::size_t staged_begin = staged.size();
            try {
                const int fail_at = fail_timing_stage_at_for_test_.load(std::memory_order_relaxed);
                for (const OutboxEntry& e : entries) {
                    if (fail_at >= 0 && staged.size() == static_cast<std::size_t>(fail_at)) {
                        // One-shot: the erase below restores staged.size(), so a seam left armed
                        // would fire again on the next rule.
                        fail_timing_stage_at_for_test_.store(-1, std::memory_order_relaxed);
                        throw std::bad_alloc{}; // test seam: as if the copy below failed
                    }
                    EvalTimingRecord r;
                    r.event_id = e.event_id; // the only allocating copy: a throw here must not
                                             // prevent the enqueue below
                    r.domain = e.domain;
                    r.detect_wall_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                           detect_wall.time_since_epoch()).count();
                    r.detect_mono_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                           detect_mono.time_since_epoch()).count();
                    r.trigger = trigger; // copied as-is; absent stays absent
                    staged.push_back(std::move(r));
                }
            } catch (...) {
                // Best-effort: drop THIS rule's timing (including any of its entries already staged
                // before the failure), never its event, and keep earlier rules' records. erase() of a
                // tail range does not allocate, so this handler cannot itself throw.
                staged.erase(staged.begin() + static_cast<std::ptrdiff_t>(staged_begin),
                             staged.end());
            }

            bool accepted = true;
            if (had_entries) {
                std::lock_guard<std::mutex> ob{outbox_mu_};
                for (auto& e : entries)
                    stamp_seq_locked(e);
                accepted = outbox_.enqueue_all(std::move(entries)); // both-or-neither
            }

            // #4606 criterion-10: backfill T_fire (or accepted=false) into the records
            // just staged for this rule. MUST run regardless of `accepted` — placed
            // before the `continue` below so a rejected batch's records still get
            // accepted=false written, not silently left at their struct defaults. On a
            // rejection fire_wall_ns/fire_mono_ns are deliberately left at their -1
            // "never fired" sentinel defaults (guardian_spark_timing.hpp), never a
            // fabricated 0. noexcept field writes only; nothing here may throw.
            {
                const auto fire_wall = accepted ? std::chrono::system_clock::now()
                                                 : std::chrono::system_clock::time_point{};
                const auto fire_mono = accepted ? std::chrono::steady_clock::now()
                                                 : std::chrono::steady_clock::time_point{};
                for (std::size_t i = staged_begin; i < staged.size(); ++i) {
                    staged[i].accepted = accepted;
                    if (accepted) {
                        staged[i].fire_wall_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                     fire_wall.time_since_epoch()).count();
                        staged[i].fire_mono_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                     fire_mono.time_since_epoch()).count();
                    }
                }
            }

            if (!accepted) {
                // #5718: the forced pass used this request's priority-lane attempt; the bit stays
                // set (a pass for another reason still owes the verdict) but the key leaves
                // keys_with_forced_verdict() until a new request.
                if (forced)
                    rg->force_verdict_deferred = true;
                continue; // outbox full: RuleEvalState scratch stays uncommitted (nothing
                          // written to rg->eval/last_unhealthy_emit), so eval retries the
                          // identical read next pass. The M1 demotion bookkeeping above
                          // already ran on this same read, unaffected by the rejection (#2992).
            }
            if (had_entries)
                enqueued_any = true;

            // Stamp the emission clock in the SAME scratch that is about to commit, so a
            // rejected enqueue (continue above) leaves it untouched and the refresh is
            // retried, not lost, on the next sweep - the same transactional guarantee
            // copy-eval-enqueue-commit already gives every other field here.
            if (out.status == EvalStatus::Unhealthy && (out.unhealthy_edge || refresh_due))
                scratch.last_unhealthy_emit = now;

            // #4045: the baseline-on-arm capture EDGE (guardian_rule_eval.cpp's eval_file sets
            // baseline_set on the first good hash read). Staged (a bounded insert, no I/O) for the
            // engine-owned persister; the runtime holds no KvStore (file header). Placed after the
            // `accepted` check and before the commit so the persisted hash is always the hash the
            // live RuleEvalState committed: a rejected enqueue leaves scratch uncommitted and the
            // next pass re-captures. `spec` is the local copy; std::get is safe because is_file.
            //
            // Staging is fallible (an allocation failure, counted) and the baseline is committed
            // either way. Dropping it on a failed stage would make the NEXT evaluation, often the
            // very change event, capture the drifted content as the baseline and report it
            // compliant; so the capture stays live, the generation is marked baseline_unstaged,
            // and every later commit retries staging the COMMITTED hash until it succeeds (the
            // retry is counted on each failure and re-emits nothing: the verdict and emit state
            // commit exactly as on a normal evaluation). Both reads and writes of the flag are
            // under registry_mu_, which this commit section holds.
            if (is_file && rg->assertion.kind == AssertionKind::FileHashEquals &&
                scratch.baseline_set && (!rg->eval.baseline_set || rg->baseline_unstaged)) {
                rg->baseline_unstaged =
                    !stage_baseline_locked(rg->assertion.rule_id,
                                           std::get<FileSparkParams>(spec.params).path,
                                           scratch.baseline_hash);
            }

            rg->eval = std::move(scratch); // COMMIT
            rg->unhealthy_resend = false;  // this pass has had its say
            // This drift was read before a write that succeeded: the target is compliant now.
            // Also clears the debounce anchor this pass's own emit just set (#10543): on the
            // dispatcher path mark_fixed runs BEFORE this pass, so this is the site that counts.
            if (mine && mine->fixed && out.verdict == ComplianceVerdict::Drifted)
                mark_told_compliant(rg->eval.emit);
            // #5718: any committed pass satisfies the request: a Known compliant read (the
            // guard.compliant entry), a Known drifted read (drift.detected) or an Unknown edge
            // (guard.unhealthy, itself a census verdict). Both bits clear together. A REPEAT
            // Unknown (no edge, refresh not due, so no entry) cannot clear the bit silently:
            // the bit is only ever SET on a committed generation whose eval.in_unknown is false
            // (reuse_existing_locked rebuilds an in_unknown rule with UnknownEpisode, so such a
            // rule is never marked); in_unknown is written only on the scratch copy, which this
            // section commits in the same registry_mu_ hold that clears the bit; and this is the
            // only commit of rg->eval. So the first committed pass after a SET always starts
            // from in_unknown == false, and an Unknown read there is the edge and emits. A pass
            // whose enqueue is rejected commits nothing and defers the bit instead (above).
            if (forced) {
                rg->force_verdict = false;
                rg->force_verdict_deferred = false;
            }
            // M1: every committed repeat Unknown is counted on exactly one of these two
            // channels - REFRESHED (put on the wire) or SUPPRESSED (not) - so the
            // edge/refresh split is observable, never silent (Option-A: every loss/
            // suppression/resource-shedding channel is a counted metric).
            if (out.status == EvalStatus::Unhealthy && !out.unhealthy_edge) {
                if (refresh_due)
                    unhealthy_refreshed_.fetch_add(1, std::memory_order_relaxed);
                else
                    unhealthy_suppressed_.fetch_add(1, std::memory_order_relaxed);
            }
            // A Known verdict (Emit or steady-Silent) satisfies the initial eval; an
            // Unknown does not (it still owes a real verdict). The demotion bookkeeping
            // for the Unknown case already ran above, on the read outcome.
            if (out.status != EvalStatus::Unhealthy) {
                pk->pending_initial.erase(rg->assertion.rule_id);
            }
        }
        if (enqueued_any)
            outbox_waker = outbox_enqueue_waker_; // copy; call after releasing registry_mu_
    }
    // Fire once for the whole pass (not per-rule/per-key concurrently - this
    // local is per-call, no cross-thread sharing) - the drain worker (rung 7.5)
    // drains everything pending regardless of how many entries accumulated.
    if (outbox_waker)
        outbox_waker();
    // Delivered with registry_mu_ released and eval_mu still held, so one key's batches
    // arrive in evaluation order.
    if (!fix_signals.empty()) {
        try {
            fix_observer(fix_signals);
        } catch (...) { // the contract is noexcept; a throw must not escape evaluate_key
            // The observer did not take the batch: send the drifts left to it here, or
            // nobody reports them.
            for (const FixSignal& s : fix_signals) {
                if (!s.would_report)
                    continue;
                try {
                    (void)report_fix(s.rule_id, s.generation, s.drift, s.detected_wall_ns);
                } catch (...) { // out of memory twice: the next drifted pass reports again
                }
            }
        }
    }

    // #4606 criterion-10: release eval_lk (this key's serialisation) BEFORE any I/O
    // below, so a slow log write does not extend the window in which OTHER threads wait
    // on this key, and the waker above has already fired, so nothing below delays the
    // ENQUEUE or the drain worker's wake. That is the whole extent of the decoupling:
    // the T_detect line is written synchronously on THIS thread (the Spark consumer
    // thread for an Event pass, a convergence lane or the priority thread otherwise) and
    // the T_wire line on a send worker, so a log sink that blocks stalls whichever thread
    // is writing, including the next Event evaluation queued behind it on the consumer
    // thread (see guardian_spark_timing.hpp). The waker also means a T_wire line can
    // reach the log before its own T_detect line - correlate by event_id and the
    // embedded *_wall_ns fields, never file order.
    eval_lk.unlock();
    if (!staged.empty()) {
        try {
            for (const EvalTimingRecord& r : staged)
                spdlog::info("{}", format_eval_timing_line(r));
        } catch (...) { // best-effort diagnostic; never propagate out of evaluate_key
        }
    }
    {
        // Test accessor only. Assigned AFTER the emission so it adds no allocation between the
        // waker and the log line; the move is noexcept and `staged` is not used again.
        std::lock_guard<std::mutex> lt{last_eval_timings_mu_};
        last_eval_timings_ = std::move(staged);
    }
}

EvalOutcome GuardianSparkRuntime::eval_rule(const SparkSpec& /*spec*/, const RuleAssertion& a,
                                            RuleEvalState& state,
                                            std::chrono::steady_clock::time_point now, bool edge,
                                            const ReadResult<FileSnapshot>* file,
                                            const RegistryRead* reg,
                                            const ReadResult<ServiceRunState>* svc) {
    if (file)
        return eval_file(a, *file, state, now, edge);
    if (reg) {
        // Pick THIS rule's value from the per-value_name map (the plan requested it).
        const auto it = reg->values.find(a.value_name);
        if (it == reg->values.end())
            return eval_registry(a, read_unknown<RegistrySnapshot>("value not in read plan"), state,
                                 reg->latency_us, now, edge);
        return eval_registry(a, it->second, state, reg->latency_us, now, edge);
    }
    if (svc)
        return eval_service(a, *svc, state, now, edge);
    return EvalOutcome{}; // Silent (unreachable for an armed event-driven key)
}

std::vector<OutboxEntry> GuardianSparkRuntime::build_entries(const RuleGeneration& gen,
                                                            const EvalOutcome& out,
                                                            const std::string& agent_id,
                                                            bool refresh) {
    // Wall clock for the wire timestamp + id (the steady clock used for debounce has
    // an arbitrary epoch and is not a valid observation time; system_clock::now
    // captures nothing, so it is detach-safe). registry_mu_ is held. agent_id was
    // snapshotted at pass start.
    const auto wall = std::chrono::system_clock::now().time_since_epoch();
    const std::int64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wall).count();
    const std::int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(wall).count();
    const std::string& rid = gen.assertion.rule_id;
    // Health entries carry guard_type/rule_name explicitly (the compliance path carries
    // both inside out.drift). Derived from the assertion, not a spec (#2237 item 4).
    const char* gtype = guard_type_for(gen.assertion.kind);
    const std::string& rname = gen.assertion.rule_name;
    std::vector<OutboxEntry> v;
    if (out.recovered) // Unknown -> Known: clear the health stream's errored state first
        v.push_back(OutboxEntry::health(rid, gen.generation, make_event_id(rid, ms, agent_id), ns,
                                        /*healthy=*/true, {}, gtype, rname));
    if (out.status == EvalStatus::Emit)
        v.push_back(OutboxEntry::compliance(rid, gen.generation, make_event_id(rid, ms, agent_id),
                                            ns, out.drift));
    else if (out.status == EvalStatus::Unhealthy && (out.unhealthy_edge || refresh))
        // EDGE + REFRESH (M1): the first Unknown of an errored episode mints one
        // guard.unhealthy; the caller (evaluate_key) additionally sets `refresh` at
        // errored_refresh_ms cadence so a lost/coalesced edge cannot leave the server's
        // errored view stale forever - the edge is the primary emission, refresh is the
        // backstop. A repeat Unknown that is NEITHER produces NO entry here (the caller
        // counts it via unhealthy_suppressed_ instead of unhealthy_refreshed_).
        // out.health_detail is this eval's CURRENT read-error string (eval_rule refreshes
        // it on every Unknown, not just the edge), so a refresh - unlike a merely-
        // suppressed tick - re-surfaces a changed reason (EACCES -> ENODEV) on the wire at
        // errored_refresh_ms cadence, retiring the prior edge-only staleness trade.
        v.push_back(OutboxEntry::health(rid, gen.generation, make_event_id(rid, ms, agent_id), ns,
                                        /*healthy=*/false, out.health_detail, gtype, rname));
    // Silent, a suppressed repeat-Unknown, + !recovered -> empty (nothing to publish).
    return v;
}

std::string GuardianSparkRuntime::make_event_id(const std::string& rule_id, std::int64_t wall_ms,
                                                const std::string& agent_id) {
    // registry_mu_ is held by the caller; event_seq_ is guarded by it. boot_nonce_
    // makes the id restart-unique (wall_ms + seq alone are not); agent_id was
    // snapshotted at pass start (not called on the detached-post-read path).
    return agent_id + "-" + boot_nonce_ + "-" + rule_id + "-" + std::to_string(wall_ms) + "-" +
           std::to_string(++event_seq_);
}

bool GuardianSparkRuntime::enqueue_lifecycle_locked(const std::string& rule_id,
                                                    std::uint64_t generation,
                                                    const std::string& kind,
                                                    const std::string& guard_type,
                                                    const std::string& rule_name) {
    // Called under registry_mu_ from attach_rule's inline paths, detach_rule_locked
    // AND - since rung 9c R5.2 (commit-in-callback) - from on_arm_complete on a
    // detached GuardianIoExecutor worker. Calling agent_id_fn_() directly (not
    // pre-snapshotted) is safe ONLY because set_agent_id_provider requires a
    // provider callable from any thread that never takes GuardianEngine::mtx_ (the
    // production provider is a value-capturing lambda); an earlier version of this
    // comment claimed "never on the detached path" (governance pass-3 sg-2/ar-6).
    const auto wall = std::chrono::system_clock::now().time_since_epoch(); // noexcept arithmetic
    const std::int64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wall).count();
    const std::int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(wall).count();

    if (kind == "armed") {
        // ARM: every throwing op here PROPAGATES, so attach_rule's GuardianRollback undoes the
        // arm and nothing is staged (no phantom). The event_id is minted ONCE and shared by the
        // window entry + the durable record (rev-4.1 #4). The window enqueue is the LAST throwing
        // op before the caller's noexcept commit; the journal push after it is noexcept.
        const std::string agent_id = agent_id_fn_ ? agent_id_fn_() : std::string{};
        const std::string event_id = make_event_id(rule_id, ms, agent_id);
        auto entry =
            OutboxEntry::lifecycle(rule_id, generation, event_id, ns, kind, guard_type, rule_name);
        std::shared_ptr<JournalRecord> record =
            build_journal_record(rule_id, generation, event_id, ns, kind, guard_type, rule_name);
        std::lock_guard<std::mutex> ob{outbox_mu_};
        stamp_seq_locked(entry);
        const bool accepted = lifecycle_log_.enqueue(std::move(entry)); // throwing, rolls back arm
        // #2233 item 7: a capacity-rejected lifecycle entry previously counted
        // (lifecycle_backpressure_drops(), fleet-visible via the journal heartbeat) but
        // was never itself logged - "loudly observable" per this log's own doc comment
        // meant an aggregate a human had to go check, not a line an operator would see
        // at the moment it happened. Log-once-then-count-only (n==1), mirroring
        // drain_log_unlocked's identical shape for send-side losses just below - the
        // counter, not a latch, still tracks every occurrence.
        // Firewalled: this whole line is documented (a few lines above) as the LAST
        // throwing op before the caller's noexcept commit, but spdlog::warn's own fmt
        // formatting can allocate and throw. A throw here still rolls back cleanly
        // (stage_pending_locked hasn't run yet, so attach_rule's rollback/
        // index_add_rollback undo the arm with no phantom staged record) - firewalled
        // anyway so a logging-only failure can never surprise a future reader of the
        // "last throwing op" comment above.
        if (!accepted && lifecycle_log_.backpressure_drops() == 1) {
            lifecycle_backpressure_log_fires_.fetch_add(1, std::memory_order_relaxed);
            try {
                spdlog::warn("Guardian spark: lifecycle audit log at capacity - '{}' entry for "
                            "rule '{}' dropped (further occurrences counted, not logged)",
                            kind, ::yuzu::log_id_token(rule_id));
            } catch (...) {
            }
        }
        stage_pending_locked(std::move(record));                        // noexcept
        return accepted;
    }

    // DISARM: the teardown already happened, so NO throw may propagate (it would break the
    // caller mid-teardown). Firewall the WHOLE construction: agent_id, the event_id mint, the
    // OutboxEntry, and the record all allocate, and a bad_alloc in ANY of them post-teardown is
    // the reachable journal_stage_failures loss channel (rev-4.1 #5 / review B3). Then stage the
    // durable record FIRST so a best-effort window-enqueue throw cannot lose a real disarm.
    OutboxEntry entry;
    std::shared_ptr<JournalRecord> record;
    try {
        const std::string agent_id = agent_id_fn_ ? agent_id_fn_() : std::string{};
        const std::string event_id = make_event_id(rule_id, ms, agent_id);
        entry =
            OutboxEntry::lifecycle(rule_id, generation, event_id, ns, kind, guard_type, rule_name);
        record = build_journal_record(rule_id, generation, event_id, ns, kind, guard_type, rule_name);
    } catch (...) {
        journal_stage_failures_.fetch_add(1, std::memory_order_relaxed);
        return false; // nothing built, nothing to stage or enqueue
    }
    std::lock_guard<std::mutex> ob{outbox_mu_};
    stage_pending_locked(std::move(record)); // durable disarm staged first (noexcept)
    try {
        stamp_seq_locked(entry);
        const bool accepted = lifecycle_log_.enqueue(std::move(entry)); // best-effort live window
        // #2233 item 7 (see the ARM-side twin above for the full rationale). Distinct
        // from THIS try's own catch just below: that one covers enqueue() itself
        // throwing (not a capacity rejection, which enqueue() reports via its return
        // value) - a genuinely different failure, so it must not double-log here. The
        // separate construction try/catch above (agent_id/event_id/OutboxEntry/record
        // build) already returned early on its own throw and never reaches this line.
        if (!accepted && lifecycle_log_.backpressure_drops() == 1) {
            lifecycle_backpressure_log_fires_.fetch_add(1, std::memory_order_relaxed);
            // Firewalled (see ARM-side twin): a throw here must not fall into this
            // try's own catch, which returns false and would misreport `accepted`
            // (already true) as an enqueue rejection.
            try {
                spdlog::warn("Guardian spark: lifecycle audit log at capacity - '{}' entry for "
                            "rule '{}' dropped (further occurrences counted, not logged)",
                            kind, ::yuzu::log_id_token(rule_id));
            } catch (...) {
            }
        }
        return accepted;
    } catch (...) {
        return false; // window enqueue failed post-teardown; the durable record already stands
    }
}

std::shared_ptr<JournalRecord> GuardianSparkRuntime::build_journal_record(
    const std::string& rule_id, std::uint64_t generation, const std::string& event_id,
    std::int64_t enqueued_ns, const std::string& kind, const std::string& guard_type,
    const std::string& rule_name) {
    auto jr = std::make_shared<JournalRecord>(
        JournalRecord{.rule_id = rule_id, .generation = generation, .event_id = event_id,
                      .enqueued_ns = enqueued_ns, .kind = kind, .guard_type = guard_type,
                      .rule_name = rule_name});
    switch (validate_record(*jr)) {
    case JournalReject::None:
        return jr;
    case JournalReject::SkewedClock:
        journal_clock_rejected_.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    default: // EmbeddedNul / Oversized / InvalidUtf8 / EmptyRuleId - a field the journal cannot carry
             // byte-exact, or one the server would refuse at ingest
        journal_field_rejected_.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    }
}

void GuardianSparkRuntime::stage_pending_locked(std::shared_ptr<JournalRecord> record) noexcept {
    // #2303 K6. The noexcept below is only real because the ctor's reserve() means push_back
    // never reallocates. That is an invariant of a DIFFERENT function, so assert it here where
    // it is relied on - if a future edit drops or shrinks the reserve, a debug build trips
    // immediately instead of a release build calling std::terminate on an OOM realloc.
    assert(pending_journal_.capacity() >= kMaxPendingJournalRecords &&
           "pending_journal_ reserve is what makes stage_pending_locked's noexcept real");
    if (!record)
        return; // rejected at build - sent live, never journaled
    if (pending_journal_.size() >= kMaxPendingJournalRecords) {
        pending_journal_.erase(pending_journal_.begin()); // drop oldest; O(n) only under sustained failure
        journal_stage_dropped_.fetch_add(1, std::memory_order_relaxed);
    }
    // Reserve is fixed at construction, so this never reallocates and shared_ptr move is
    // noexcept - the push cannot throw (the enclosing noexcept documents + enforces it).
    pending_journal_.push_back(std::move(record));
}

GuardianSparkRuntime::PendingSnapshot GuardianSparkRuntime::snapshot_pending() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    // The drop counter is read HERE, under the same lock as the snapshot. Reading it from the
    // caller just before this call left a gap in which a drop could land: it would then be
    // attributed to "after the snapshot", the erase would come up short, and a durably-written
    // record would stay staged to be persisted again under a second key. That is the safe
    // direction (a duplicate, which the server de-dupes) rather than loss - but it is the same
    // read-outside-the-lock mistake this whole mechanism exists to fix (#2345 focused review).
    return PendingSnapshot{{pending_journal_.begin(), pending_journal_.end()},
                          journal_stage_dropped_.load(std::memory_order_relaxed)};
}

// #4045: staged baseline captures. The runtime only STAGES (no I/O, no KvStore); the
// engine-owned GuardianBaselinePersister drains via snapshot/erase-if-unchanged (header block).
bool GuardianSparkRuntime::stage_baseline_locked(const std::string& rule_id,
                                                 const std::string& path,
                                                 const std::string& hash) noexcept {
    try {
        if (fail_next_stage_baseline_.load(std::memory_order_relaxed) > 0) {
            fail_next_stage_baseline_.fetch_sub(1, std::memory_order_relaxed);
            throw std::bad_alloc{}; // TEST-ONLY seam: the allocation-failure path
        }
        const auto it = staged_baselines_.find(rule_id);
        if (it != staged_baselines_.end()) {
            // First capture wins on one path (a re-arm that re-captured drifted content must not
            // beat the capture on record). A different path is a retarget: its capture
            // obsoletes the old target's, which was never persisted (it is still staged), so
            // that capture is lost and counted. Legacy loses its capture on any failed write
            // too, with no retry; the count keeps this path from being silent.
            if (it->second.path != path) {
                CapturedBaseline replacement{rule_id, path, hash};
                it->second = std::move(replacement);
                staged_baseline_drops_->fetch_add(1, std::memory_order_relaxed);
            }
            return true;
        }
        staged_baselines_.emplace(rule_id, CapturedBaseline{rule_id, path, hash});
        // #5605: still inside the try, so a throwing emplace leaves map and mirror both untouched.
        staged_baseline_count_->store(staged_baselines_.size(), std::memory_order_relaxed);
        return true;
    } catch (...) {
        // bad_alloc: counted, and reported to the caller, which keeps the committed baseline,
        // marks the generation baseline_unstaged and retries (evaluate_key). Never a throw out of
        // the commit section.
        staged_baseline_drops_->fetch_add(1, std::memory_order_relaxed);
        return false;
    }
}

bool GuardianSparkRuntime::salvage_unstaged_baseline_locked(
    const std::string& rule_id, const RuleGeneration& rg,
    const std::optional<std::string>& key) noexcept {
    if (!rg.baseline_unstaged || !rg.eval.baseline_set || !key)
        return false;
    const auto kit = keys_.find(*key); // called before keys_ is erased
    if (kit == keys_.end())
        return false;
    const auto* file = std::get_if<FileSparkParams>(&kit->second->spec.params);
    if (!file)
        return false;
    // stage_baseline_locked counts a failed attempt itself. A withdrawal's flag dies with the
    // generation, so it ignores the result; the stop-time sweep clears the flag on success.
    return stage_baseline_locked(rule_id, file->path, rg.eval.baseline_hash);
}

std::size_t GuardianSparkRuntime::stage_unstaged_baselines() {
    if (fail_next_unstaged_sweep_.exchange(false, std::memory_order_relaxed))
        throw std::bad_alloc{}; // TEST-ONLY seam: as if the lock below failed
    std::lock_guard<std::mutex> lk{registry_mu_};
    unstaged_sweep_stopping_for_test_.store(stopping_ ? 1 : 0, std::memory_order_relaxed);
    std::size_t still_unstaged = 0;
    for (auto& [rule_id, rg] : rules_) {
        if (!rg->baseline_unstaged)
            continue;
        try {
            if (salvage_unstaged_baseline_locked(rule_id, *rg, index_->key_for_rule(rule_id)))
                rg->baseline_unstaged = false;
            else
                ++still_unstaged;
        } catch (...) {
            // key_for_rule allocates: an allocation failure here is one more failed staging
            // attempt for this capture, counted like stage_baseline_locked's own.
            staged_baseline_drops_->fetch_add(1, std::memory_order_relaxed);
            ++still_unstaged;
        }
    }
    return still_unstaged;
}

std::vector<GuardianSparkRuntime::CapturedBaseline>
GuardianSparkRuntime::snapshot_staged_baselines() const {
    // NOT gated on stopping_: the engine's stop() flush runs after begin_stop(). Allocation
    // happens OUTSIDE the lock where it can (the vector), and the strings are copied under it
    // WITHOUT mutating staging, so a throw anywhere leaves staging exactly as it was.
    if (fail_next_snapshot_.exchange(false, std::memory_order_relaxed))
        throw std::bad_alloc{}; // TEST-ONLY seam: as if the reserve below failed
    std::vector<CapturedBaseline> out;
    for (;;) {
        std::size_t want = 0;
        {
            std::lock_guard<std::mutex> lk{registry_mu_};
            resync_staged_baseline_mirror_locked();
            want = staged_baselines_.size();
        }
        if (want == 0)
            return out; // a valid snapshot of the empty instant: one lock take, no allocation
        out.reserve(want + 8); // slack: a capture staged between the two holds
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (staged_baselines_.size() > out.capacity())
            continue; // grew past the slack: reserve again, outside the lock
        out.clear();
        for (const auto& [rule_id, cap] : staged_baselines_)
            out.push_back(cap); // within capacity: only the string copies can throw
        return out;
    }
}

void GuardianSparkRuntime::resync_staged_baseline_mirror_locked() const noexcept {
    const std::uint64_t real = staged_baselines_.size();
    if (staged_baseline_count_->load(std::memory_order_relaxed) == real)
        return;
    staged_baseline_count_->store(real, std::memory_order_relaxed);
    // Log once (the 0 -> 1 transition); every later occurrence is counted only. Firewalled:
    // spdlog's own formatting can allocate and this function is noexcept.
    if (staged_baseline_mirror_resyncs_.fetch_add(1, std::memory_order_relaxed) == 0) {
        try {
            spdlog::error("Guardian spark: the staged-baseline count mirror disagreed with the "
                          "staging map ({} staged) and was repaired; the unpersisted-capture "
                          "figure was briefly wrong (further occurrences counted, not logged)",
                          real);
        } catch (...) {
        }
    }
}

void GuardianSparkRuntime::erase_staged_baselines_if_unchanged(
    std::span<const CapturedBaseline> done) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    resync_staged_baseline_mirror_locked();
    for (const CapturedBaseline& d : done) {
        const auto it = staged_baselines_.find(d.rule_id);
        if (it != staged_baselines_.end() && it->second.path == d.path && it->second.hash == d.hash)
            staged_baselines_.erase(it);
    }
    // #5605: the one erase site; store (not fetch_sub) so the mirror re-syncs to the exact size.
    staged_baseline_count_->store(staged_baselines_.size(), std::memory_order_relaxed);
}

void GuardianSparkRuntime::stage_baseline_for_test(const std::string& rule_id,
                                                   const std::string& path,
                                                   const std::string& hash) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    (void)stage_baseline_locked(rule_id, path, hash);
}

std::size_t GuardianSparkRuntime::staged_baseline_count_for_test() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return staged_baselines_.size();
}

bool GuardianSparkRuntime::has_staged_baselines() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return !staged_baselines_.empty();
}

void GuardianSparkRuntime::erase_persisted_prefix(std::size_t n, std::uint64_t drops_at_snapshot) {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    // The prefix must be identified by IDENTITY, not by position (#2345 Gate 8b). The caller
    // snapshots under this lock, RELEASES it to do KvStore I/O, then comes back to erase what
    // it wrote. In that window stage_pending_locked can hit kMaxPendingJournalRecords and
    // drop from the FRONT - so slot 0 is no longer the record slot 0 was when the snapshot was
    // taken, and erasing n positions deletes n records of which the last few were never
    // written. That is silent, uncounted destruction of audit records, and it is worst exactly
    // when it matters most: staging only fills when persist is failing or the link is dead.
    //
    // Front-drops remove a PREFIX of the same ordered sequence, so the count of drops since the
    // snapshot is all that is needed to realign: those records are already gone, and they were
    // the oldest - i.e. the front of what was just persisted.
    const std::uint64_t dropped_since =
        journal_stage_dropped_.load(std::memory_order_relaxed) - drops_at_snapshot;
    if (dropped_since >= n)
        return; // every record we persisted has already been dropped from staging
    n -= static_cast<std::size_t>(dropped_since);
    n = std::min(n, pending_journal_.size());
    pending_journal_.erase(pending_journal_.begin(),
                           pending_journal_.begin() + static_cast<std::ptrdiff_t>(n));
}

std::size_t GuardianSparkRuntime::pending_journal_depth() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return pending_journal_.size();
}

GuardianSparkRuntime::PageOutcome
GuardianSparkRuntime::try_page_batch(std::vector<OutboxEntry> entries) {
    PageOutcome out;
    if (entries.empty())
        return out;
    std::lock_guard<std::mutex> ob{outbox_mu_};
    // Build the window membership set ONCE (O(window)) rather than re-scanning the window per
    // record (O(records x window)); the latter runs on the heartbeat/run-loop thread and can
    // starve heartbeats under a large backlog (review UP-12 / perf P-2).
    // Scoped: `present` holds string_views borrowed from the window's own entries. They are
    // valid here (the log's nodes are stable and nothing is erased under this lock), but the
    // enqueue loop below moves entries, so keeping a borrowed view alive across it is one edit
    // away from a use-after-free for no benefit (#2345 Gate 8 cpp-safety).
    std::unordered_set<std::string> want;
    {
    const auto present = lifecycle_log_.event_id_set();

    // Required headroom is the count of NET-NEW event_ids, not the raw batch size (#2345
    // Gate 5 CH-7). Charging the raw size is not merely pessimistic, it can wedge replay:
    // a 256-entry batch with 255 entries already in the window needs ONE slot, but reporting
    // 256 makes the worker's refill re-arm wait for 256 free slots - room the window may
    // never have while those same 255 entries are what is occupying it. The batch then never
    // pages and its one unsent record is eventually pruned: a permanent, silent audit gap
    // produced by the accounting rather than by any real shortage.
    //
    // Deduplicated, so a batch that repeats an event_id (a torn or hand-edited journal row)
    // cannot inflate the requirement past what enqueue would actually consume, nor enqueue
    // the same record twice against a membership set built before the loop.
    want.reserve(entries.size());
    for (const auto& e : entries)
        if (!present.count(e.event_id))
            want.insert(e.event_id);
    }
    if (want.empty())
        return out; // every entry is already windowed: nothing to do, and nothing is blocked

    // Headroom gate (design §5): page the batch only if its net-new records fit whole; else
    // leave it for a later pass once the window drains (never a partial page that splits a
    // batch).
    //
    // Reporting WHY nothing was added has to happen here, under the lock. A caller's own
    // pre-check can be stale by the time it gets here - a concurrent arm can consume the room
    // in between - and if that case is misread as "already a member" the caller never learns a
    // backlog is waiting and replay stalls for a whole cadence interval (#2345 Gate 3).
    if (lifecycle_log_.headroom() < want.size()) {
        out.blocked_for_headroom = true;
        out.required = want.size();
        return out;
    }
    for (auto& e : entries) {
        if (want.erase(e.event_id) == 0) // already windowed, or an intra-batch duplicate
            continue;
        // Page-time stamp: a prior-boot entry sorts after live enqueues so far. The seq is the
        // hold key only (wire_ordered=false => boot_epoch 0 => no wire pair, see
        // stamp_seq_locked): this record was produced earlier and its original position is gone.
        stamp_seq_locked(e, /*wire_ordered=*/false);
        if (lifecycle_log_.enqueue(std::move(e)))
            ++out.added;
    }
    return out;
}

void GuardianSparkRuntime::backfill_batch_provenance(const std::string& batch_key,
                                                     const std::vector<std::string>& event_ids,
                                                     const std::string& last_event_id) {
    if (event_ids.empty())
        return;
    const std::unordered_set<std::string> ids(event_ids.begin(), event_ids.end());
    std::lock_guard<std::mutex> ob{outbox_mu_};
    lifecycle_log_.stamp_provenance(batch_key, ids, last_event_id);
}

namespace {
// Drain one log with outbox_mu_ RELEASED across each send: copy the head under the
// lock, unlock, send (the gRPC Write - previously run UNDER outbox_mu_, so a stalled
// write blocked every evaluate_key emit / arm-disarm enqueue / heartbeat behind it -
// item 4), then re-lock and pop the head ONLY if it is still the entry we sent. A
// coalesce/drop during the unlocked window replaces or removes it; pop_front_if(event_id)
// then no-ops and the current head is handled on the next pass.
struct DrainPassLimits {
    std::size_t budget{0};                            ///< decremented per successful send
    std::chrono::steady_clock::time_point deadline{}; ///< zero-valued when unbounded
    bool has_deadline{false};
    const std::function<bool()>* should_stop{nullptr};
    /// Sends allowed to proceed even past `deadline`. The wall slice alone guarantees only
    /// that compliance gets to START, and only if the in-flight lifecycle send returns in
    /// time - so a single send slower than the whole pass budget left compliance's restored
    /// deadline permanently in the past and it shipped NOTHING, every pass, forever
    /// (#2345 Gate 4 UP-3). This converts that into a hard floor. It does NOT bypass
    /// should_stop: shutdown still wins immediately.
    std::size_t guaranteed_attempts{0};
};

template <typename Log>
std::size_t drain_log_unlocked(Log& log, std::mutex& mu,
                               const std::function<SendResult(const OutboxEntry&)>& send,
                               std::atomic<std::uint64_t>& send_exceptions,
                               DrainPassLimits& lim, bool& truncated) {
    std::size_t sent = 0;
    while (true) {
        OutboxEntry entry;
        {
            std::lock_guard<std::mutex> ob{mu};
            std::optional<OutboxEntry> front = log.front_copy();
            if (!front)
                return sent; // drained - NOT truncated, whatever the budget says
            entry = std::move(*front);
        }
        // Limits are evaluated only once an entry is known to exist, and always BEFORE the
        // send: the point is to avoid STARTING work, since an in-flight send cannot be
        // interrupted and the caller may be holding a lock across a thread join
        // (#2298 Sol review). Checking them earlier would report a drained log as truncated.
        // A guaranteed attempt overrides the DEADLINE only - never the budget, and never the
        // stop predicate.
        const bool guaranteed = lim.guaranteed_attempts > 0;
        if (lim.should_stop && *lim.should_stop && (*lim.should_stop)()) {
            truncated = true;
            return sent;
        }
        if (lim.budget == 0 ||
            (!guaranteed && lim.has_deadline &&
             std::chrono::steady_clock::now() >= lim.deadline)) {
            truncated = true;
            return sent;
        }
        if (guaranteed)
            --lim.guaranteed_attempts;
        SendResult r = SendResult::Retain;
        try {
            r = send(entry); // outbox_mu_ RELEASED here
        } catch (...) {
            // A send throw is treated as stream-down (keep the head, stop), BUT unlike a
            // Retain it can be entry-specific (an un-serializable entry jamming the head
            // forever). Count it + log the first so a permanent jam is visible, not
            // silent (Fable). The head is retained either way.
            const auto n = send_exceptions.fetch_add(1, std::memory_order_relaxed) + 1;
            if (n == 1) {
                try {
                    spdlog::error("Guardian drain: send threw (head retained; may be a "
                                  "permanently-unsendable entry). Further occurrences counted only.");
                } catch (...) {
                }
            }
            return sent;
        }
        if (r != SendResult::Sent)
            return sent; // Retain: keep the head, stop
        {
            std::lock_guard<std::mutex> ob{mu};
            log.pop_front_if(entry.event_id); // remove IFF unchanged during the unlocked send
        }
        ++sent;
        --lim.budget;
    }
}
} // namespace

std::size_t GuardianSparkRuntime::lifecycle_headroom() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return lifecycle_log_.headroom();
}

std::unordered_set<std::string> GuardianSparkRuntime::lifecycle_event_ids() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    const auto present = lifecycle_log_.event_id_set(); // borrowed views, valid under the lock
    // Materialise element-by-element rather than via the iterator-range ctor (#2484).
    // The range ctor routes through libstdc++'s `_Hashtable::_S_forward_key`, which on
    // libstdc++ 13 forwards the source key type instead of converting it — so building an
    // unordered_set<string> from string_view iterators is a hard compile error there
    // (hashtable.h:890, "could not convert ... basic_string_view<char> ... to
    // basic_string<char>"). GCC 14+ accepts it, which is why only the ubuntu-24.04 canary
    // leg — the sole leg on the distro's system GCC 13 — caught it. CLAUDE.md declares
    // GCC 13+ as a supported compiler, so this must build there. Same explicit-emplace
    // idiom the sibling `want` set above already uses.
    std::unordered_set<std::string> out;
    out.reserve(present.size());
    for (const std::string_view sv : present)
        out.emplace(sv);
    return out;
}

std::size_t GuardianSparkRuntime::drain(const std::function<SendResult(const OutboxEntry&)>& send) {
    // Drain lifecycle (audit) BEFORE compliance/health so a rule's "armed" precedes its
    // first drift on the wire in the common case (stream up, both drain fully). This is
    // BEST-EFFORT ordering, NOT a hard gate: an earlier version gated compliance on the
    // lifecycle log being empty, but that let a lifecycle head that could not send (a
    // persistent send throw) block ALL compliance/health for the agent indefinitely - a
    // detection blackout, far worse than the narrow ordering blip it prevented (Gate 4
    // UP-3). Both logs now drain every pass; failure isolation beats strict ordering.
    // THIS function's phase order is still only best-effort: it never reads OutboxEntry::seq.
    // The cross-lane order guarantee (#3972) lives in the production caller's send wrapper,
    // GuardianOutboxDrainWorker::wrapped_send() - see drain_bounded()'s note below for what it
    // gives and does not give. A caller that passes a raw `send` here (the test-only
    // GuardianOutboxDrainWorker::drain_once(), tests) gets only the phase order, and so keeps
    // the residual the phase order alone leaves: a reconnect flap between the two phases, or a
    // concurrent arm during the compliance phase, can still send a drift a pass ahead of its
    // "armed".
    DrainLimits unbounded;
    return drain_bounded(send, unbounded).sent;
}

GuardianSparkRuntime::DrainOutcome
GuardianSparkRuntime::drain_bounded(const std::function<SendResult(const OutboxEntry&)>& send,
                                    const DrainLimits& limits) {
    // Production caller: GuardianOutboxDrainWorker::drain_bounded() (#3847/#3961), which
    // routes `send` through TWO INDEPENDENTLY SCHEDULED GuardianOutboxSendExecutor
    // instances (one per lane), each on its own bounded per-attempt wait and its own
    // detached worker thread. The two-executor split makes a SAME-PASS cross-lane wire
    // reordering reachable that the prior single shared executor structurally prevented
    // (a compliance/health event landing between two lifecycle entries while the lifecycle
    // lane's send is still detached past its own bounded wait), so that wrapper additionally
    // gates each lane's LAUNCH on the other lane (#3972). This function itself is unchanged by
    // that gate: it neither reads seq nor knows the hold exists.
    //
    // GUARANTEE (wrapped_send(), guardian_outbox_drain_worker.cpp; seq is stamped under
    // outbox_mu_ at enqueue, stamp_seq_locked()): for entries a, b on different lanes with
    // 0 < seq(a) < seq(b), b is NOT launched while a is pending at its lane's head or running
    // in its executor, UNLESS b's lane has been denied for a cumulative cross_lane_order_hold
    // (H, default 1 s) in this blocking episode (it ends when the lane finds no blocker or
    // empties). The lane is then released for up to cross_lane_release_allowance (N, default 64)
    // overtaking launches, cleared the moment it next finds no blocker or its lane has emptied
    // since the hold began; a further overtake needs a further H. When b launches because a's
    // send finished, b's launch follows a's send() RETURNING, and send_guardian_outbox_entry
    // returns after Write() under stream_write_mu_ (agent.cpp:3917-3920), so b is written after
    // a. Within a lane FIFO is unchanged. Each release is counted
    // (cross_lane_order_release_count(), heartbeat tag yuzu.guardian_send_order_hold_releases).
    //
    // NOT GIVEN:
    //  - ordering during an allowance (at most N overtakes per H per lane);
    //  - the server's census ordering, #5690: if the older send is still waiting on
    //    stream_write_mu_ when the hold releases, the released entry can reach the wire first.
    //    The server orders by the event's stamp (millisecond on the legacy path, nanosecond on this
    //    one), then by arrival, and flags a pair whose arrival order disagrees with its stamp order
    //    (`order_uncertain`); it no longer keeps the overtaking verdict silently;
    //  - enqueued_ns is system_clock (stamped at the enqueue sites, wall = system_clock::now();
    //    replayed lifecycle entries keep the original persisted ns):
    //    a backward wall-clock step between an older compliant and a newer errored makes the
    //    errored timestamp earlier, so the server's census ordering key keeps compliant and
    //    flags the pair `order_uncertain` when the errored event arrives second (after the
    //    one-hour stale-mark recovery it follows arrival order, still flagged); the cross-lane
    //    hold cannot affect this. UP-14 puts the (boot_epoch,
    //    emit_seq) pair on every live entry; a server that compares the pair orders by it
    //    AHEAD of the census ordering key, one that does not ignores it and keeps ordering by the
    //    census ordering key (the comparator is the server's, not this function's), so this bullet
    //    applies in full to entries sent without a pair (an unclaimed epoch, or a replayed
    //    entry) and to any server that does not compare it;
    //  - replayed journal entries vs live compliance (seq is stamped at page time, and carries
    //    no wire pair: OutboxEntry::boot_epoch stays 0);
    //  - seq == 0 entries: an unstamped head is never held and never blocks (fail-open);
    //  - entries behind a head: only each lane's HEAD (front_seq) and the one running send are
    //    compared, so with a coalesced head (higher seq, same position) an older entry behind
    //    it is invisible to the other lane and a coalesced head can hold its own lane for up to
    //    H while an older entry waits behind it;
    //  - the legacy Guardian drift-sink (agent.cpp:3878-3881) writes on the same stream and is
    //    in neither lane, so it is unordered relative to both;
    //  - a pending head that is link-down-Retained or persistently throwing still blocks while
    //    pending (it holds the other lane for H, then N launches per H).
    // `running` stays true through journaled_send's mark_batch_sent KV write after the wire
    // write (`journaled_send` in guardian_engine.cpp): a longer hold, never a shorter one.
    std::lock_guard<std::mutex> dg{drain_mu_};
    DrainOutcome out;

    const bool unbounded = limits.max_entries == 0;
    const std::size_t total =
        unbounded ? std::numeric_limits<std::size_t>::max() : limits.max_entries;

    // Reserve a share for compliance/health BEFORE lifecycle runs. Draining lifecycle first
    // out of one shared budget means a busy lifecycle log can consume the entire pass and
    // compliance never runs at all - which is the detection blackout the comment above says
    // was removed for exactly that reason (Gate 4 UP-3), reintroduced in bounded form.
    // Unused lifecycle allowance rolls over below, so this costs nothing when lifecycle is
    // quiet, and the overall cap is still `total`.
    // Normalise the reserve ratio ONCE, defensively: den == 0 (disabled), num > den
    // (nonsensical), and the wall-only case where max_entries == 0 all have to land somewhere
    // explicit rather than dividing by zero or over-reserving (Sol review).
    // A ratio denominator beyond this is nonsense and only invites overflow in the wall
    // arithmetic below; treat it as "no reserve" rather than trusting the cast.
    constexpr std::size_t kMaxReserveRatio = 1'000'000;
    const std::size_t reserve_den =
        (limits.compliance_reserve_den > kMaxReserveRatio) ? 0 : limits.compliance_reserve_den;
    const std::size_t reserve_num =
        (reserve_den == 0) ? 0 : std::min(limits.compliance_reserve_num, reserve_den);

    std::size_t reserve = 0;
    if (!unbounded && reserve_den > 0) {
        reserve = total / reserve_den * reserve_num;
        if (reserve > total)
            reserve = total;
        // Integer division floors to 0 whenever total < den, which silently removes the
        // reserve and reopens the starvation this exists to prevent - with no diagnostic
        // (#2298 Gate 4 UP-8). Guarantee at least one slot whenever there is more than one
        // to give; at total == 1 there is nothing to split and lifecycle keeps first claim.
        if (reserve == 0 && total > 1 && reserve_num > 0)
            reserve = 1;
    }

    DrainPassLimits lim;
    lim.budget = total - reserve;
    lim.should_stop = limits.should_stop ? &limits.should_stop : nullptr;

    // Slice the WALL the same way the count is sliced. A single shared deadline made the
    // count reserve dead on arrival under time pressure: drain_log_unlocked checks the
    // deadline BEFORE the budget, so once lifecycle consumed the wall, compliance returned on
    // entry without ever spending a reserved slot - the Gate-4 UP-3 detection blackout reached
    // through the other limit (#2345 important-1).
    //
    // GUARANTEE, stated precisely: compliance gets an opportunity to START, provided the
    // in-flight lifecycle send returns before the full-pass deadline. It is NOT "compliance
    // gets time" - a lifecycle send begun just inside its slice can return after the full
    // deadline, and no bound here can interrupt it. You cannot have both a hard pass deadline
    // and a guaranteed compliance attempt while sends are uninterruptible (Sol review).
    const auto pass_start = std::chrono::steady_clock::now();
    if (limits.max_wall.count() > 0) {
        lim.has_deadline = true;
        // CLAMP BEFORE THE CAST. The count path clamps (min(num,den), reserve <= total) and an
        // unclamped wall path recreated the very asymmetry this round exists to remove: with a
        // pathological denominator the size_t->int64_t cast could yield a lifecycle slice
        // LONGER than the whole pass, leaving compliance's restored deadline already in the
        // past - zero compliance sends, i.e. the UP-3 detection blackout reached through a
        // sign flip. Unreachable from the sole production caller (1/2), which is exactly why
        // it needed a bound rather than an argument (#2345 Gate 2 sec-MEDIUM-1).
        std::chrono::milliseconds lifecycle_wall = limits.max_wall;
        // Gated on the WALL, not on max_entries: a {max_entries = 0, max_wall = X} config looks
        // bounded but previously received neither the count reserve (skipped by !unbounded) nor
        // a wall slice, i.e. the UP-3 blackout reachable purely by configuration
        // (#2345 Gate 3 cpp-safety).
        if (reserve_den > 0 && reserve_den <= kMaxReserveRatio) {
            // DIVIDE FIRST. Multiplying max_wall by (den - num) before dividing overflows a
            // signed 64-bit millisecond count for a large max_wall with a large denominator -
            // undefined behaviour, not merely a wrong slice. Unreachable from the sole
            // production caller, but the comment above claims a bound, so it needs to be one
            // (#2345 Gate 8 security). Dividing first costs at most (den - 1) ms of slice.
            lifecycle_wall = std::chrono::milliseconds{
                limits.max_wall.count() / static_cast<std::int64_t>(reserve_den) *
                static_cast<std::int64_t>(reserve_den - reserve_num)};
        }
        // Never longer than the pass itself, whatever the ratio said.
        // FLOOR the slice, mirroring the count reserve's floor. Without it a small max_wall
        // truncates lifecycle_wall to 0, lifecycle gets a deadline equal to pass_start and
        // ships NOTHING - the same starve-a-lane bug this round fixed for compliance, simply
        // pointed the other way (#2345 Gate 4 consistency S5). One millisecond is enough to
        // guarantee an attempt; the count budget still bounds the work.
        if (lifecycle_wall < std::chrono::milliseconds{1})
            lifecycle_wall = std::chrono::milliseconds{1};
        lim.deadline = pass_start + std::min(lifecycle_wall, limits.max_wall);
    }

    bool lifecycle_truncated = false;
    out.sent = drain_log_unlocked(lifecycle_log_, outbox_mu_, send, send_exceptions_, lim,
                                 lifecycle_truncated);
    // Hand the compliance pass its reserve PLUS whatever lifecycle did not use, and restore
    // the FULL pass deadline - lifecycle only ever held a slice of it.
    lim.budget += reserve;
    if (limits.max_wall.count() > 0)
        lim.deadline = pass_start + limits.max_wall;
    // Guarantee compliance at least one attempt even if lifecycle already overran the pass.
    // Without this the "compliance gets to start" property is conditional on the in-flight
    // lifecycle send returning in time, and a persistently slow send makes it never true.
    lim.guaranteed_attempts = (reserve > 0) ? 1 : 0;
    bool compliance_truncated = false;
    out.sent += drain_log_unlocked(outbox_, outbox_mu_, send, send_exceptions_, lim,
                                  compliance_truncated);

    // Give any STILL-unused allowance back to lifecycle. Without this the transfer is
    // one-directional and the reserve becomes a hard cap on lifecycle even when compliance
    // is completely idle - which at a small budget throttles audit delivery for no benefit.
    // Spend or drop the guaranteed attempt HERE. If the compliance log was empty the token is
    // never consumed, and carrying it into the lifecycle retry below lets lifecycle start one
    // send past the whole pass deadline - the deadline this exception exists to relax for
    // COMPLIANCE only (#2345 Gate 8 security). should_stop still bounds shutdown either way.
    lim.guaranteed_attempts = 0;
    bool lifecycle_retry_truncated = false;
    const bool retried = lifecycle_truncated && lim.budget > 0;
    if (retried)
        out.sent += drain_log_unlocked(lifecycle_log_, outbox_mu_, send, send_exceptions_, lim,
                                      lifecycle_retry_truncated);

    out.truncated =
        compliance_truncated || (retried ? lifecycle_retry_truncated : lifecycle_truncated);
    return out;
}

void GuardianSparkRuntime::begin_stop() {
    std::shared_ptr<IStateReader> reader;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        stopping_ = true;
        // #5168: parked arms are Queued, so the walk below drops each with its
        // counted "stopping" outcome; the weak waiter entries just die with them.
        for (auto& dq : parked_arm_waiters_)
            dq.clear();
        for (auto& dq : retained_disarm_waiters_)
            dq.clear();
        for (auto& [rid, rg] : rules_)
            rg->active = false;
        // rung 9c R5.2: every QUEUED (never dispatched) claim is dropped here with a
        // counted "stopping" outcome so its waiter wakes now rather than riding out
        // its deadline; a Dispatching/Dispatched head is left in place - its
        // completion callback finishes it (a late success is disarmed, R5.5). A
        // retained disarm dropped here leaks its watcher exactly as the old
        // silent Stopped drop did, now counted.
        for (auto eit = claims_.begin(); eit != claims_.end();) {
            auto& fifo = eit->second.fifo;
            for (auto it = fifo.begin(); it != fifo.end();) {
                auto& c = *it;
                if (c->dispatch == ClaimDispatch::Queued) {
                    // Adversarial re-review r3 C3: begin_stop() runs from the destructor
                    // (implicitly noexcept) and from GuardianEngine::stop() AHEAD of the
                    // executor/scheduler/worker shutdown, so nothing in this walk may
                    // propagate. The index release is noexcept (counted on failure,
                    // ownership kept - moot after stop); the outcome copy is contained,
                    // and a waiter that never sees one still wakes on stopping_
                    // (wait_for_claim's predicate) and returns "stopping".
                    clear_retained_locked(*c); // up-5: terminal removal (erased below)
                    release_claim_index_locked(*c);
                    try {
                        if (!c->outcome)
                            c->outcome = std::unexpected(std::string{"stopping"});
                    } catch (...) {
                    }
                    if (c->end == ClaimEnd::None)
                        c->end = ClaimEnd::Stopped;
                    claims_dropped_at_stop_.fetch_add(1, std::memory_order_relaxed);
                    it = fifo.erase(it);
                } else {
                    ++it;
                }
            }
            if (fifo.empty())
                eit = claims_.erase(eit);
            else
                ++eit;
        }
        reader = reader_; // copy under the lock; call request_stop() outside it
    }
    claim_cv_.notify_all(); // after the lock: wake every claim waiter
    // request_stop() is an extensible virtual - never invoke it under registry_mu_
    // (the runtime already avoids calling copied wakers under its central lock). It
    // is contractually noexcept + nonblocking, so it is safe here even though
    // begin_stop() also runs from ~GuardianSparkRuntime().
    if (reader)
        reader->request_stop();
    // #2233 item 3: wake any attach_rule/detach_rule currently parked in a bounded
    // backend wait immediately, rather than making it ride out cfg_.backend_op_deadline.
    // rung 9c PR-2 Unit 6 removed the only production caller of that blocking wait:
    // GuardianEngine::reconcile_rule_locked() now calls attach_rule(NonWaiting{}, ...)
    // (guardian_engine.cpp), which never calls wait_for_claim(). The blocking
    // attach_rule(rule_id, spec, deadline) overload above still exists and this wake
    // still applies to it, but nothing in production calls it today - only test code
    // does.
    // NOTE this does NOT make GuardianEngine::stop() itself prompt (§R5.5): stop()
    // takes GuardianEngine::mtx_ BEFORE calling begin_stop() (guardian_engine.cpp), and
    // apply_rules() still does real synchronous work under that lock regardless of this
    // change: a full_sync's KV sweep and detach_all() (scales with the rule count being
    // torn down), the per-rule reconcile loop, and an unbounded lifecycle-journal persist
    // on scope exit. It is not the only mtx_ holder that can delay stop() this way - the
    // boot-time start_local()/wire_spark_engine() calls do their own synchronous work
    // under the same lock unconditionally, and journal_maintenance_tick() (every
    // heartbeat) does too, but ONLY when prefer_spark_ is true - it no-ops immediately
    // after taking mtx_ otherwise (guardian_engine.cpp:767), which is production's
    // default today. None of that is a *backend* wait this wake-up reaches - stop()
    // is decoupled from backend-arm latency, not from any mtx_ holder's own
    // duration. This DOES matter for a caller that
    // already holds mtx_ across a DIFFERENT blocking section calling begin_stop()
    // directly, and for the runtime's own destructor path.
    //
    // Contained in try/catch (adversarial review C4/k2): idempotent and DOCUMENTED
    // as nonblocking, but its internal std::lock_guard is, per the standard, permitted
    // to throw std::system_error - not "non-throwing" as an earlier version of this
    // comment claimed. begin_stop() runs from ~GuardianSparkRuntime(), implicitly
    // noexcept; an escaping exception there would std::terminate the agent. Mirrors
    // GuardianStateReader::request_stop()'s identical containment of the same
    // executor's stop() call, just above.
    try {
        io_executor_.stop();
    } catch (...) {
    }
}

std::size_t GuardianSparkRuntime::armed_key_count() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return keys_.size();
}
std::size_t GuardianSparkRuntime::rule_count() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return rules_.size();
}
std::size_t GuardianSparkRuntime::outbox_size() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return outbox_.size();
}
std::optional<std::uint64_t> GuardianSparkRuntime::lifecycle_front_seq() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return lifecycle_log_.front_seq();
}
std::optional<std::uint64_t> GuardianSparkRuntime::outbox_front_seq() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return outbox_.front_seq();
}
std::uint64_t GuardianSparkRuntime::lifecycle_empty_epoch() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return lifecycle_log_.empty_epoch();
}
std::uint64_t GuardianSparkRuntime::outbox_empty_epoch() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return outbox_.empty_epoch();
}
std::uint64_t GuardianSparkRuntime::outbox_backpressure_drops() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return outbox_.backpressure_drops();
}
std::uint64_t GuardianSparkRuntime::io_ceiling_rejections() const {
    // GuardianIoExecutor::stats() is self-locking (state_->mu) - no additional lock
    // needed at this level, matching io_executor_stats_for_test()'s own shape.
    std::uint64_t total = 0;
    for (const auto& c : io_executor_.stats().counters)
        total += c.rejected_ceiling;
    return total;
}
std::uint64_t GuardianSparkRuntime::lifecycle_backpressure_drops() const {
    std::lock_guard<std::mutex> ob{outbox_mu_};
    return lifecycle_log_.backpressure_drops();
}
std::optional<GuardianSparkRuntime::RuleStatusSnapshot>
GuardianSparkRuntime::status_for_rule(const std::string& rule_id) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto it = rules_.find(rule_id);
    if (it == rules_.end())
        return std::nullopt;
    RuleStatusSnapshot snap;
    snap.in_unknown = it->second->eval.in_unknown;
    snap.last_compliant = it->second->eval.emit.last_compliant;
    return snap;
}
std::vector<std::string> GuardianSparkRuntime::pending_initial(const std::string& key) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto kit = keys_.find(key);
    if (kit == keys_.end())
        return {};
    std::vector<std::string> out;
    out.reserve(kit->second->pending_initial.size());
    for (const auto& [rule_id, state] : kit->second->pending_initial)
        out.push_back(rule_id); // membership means "never Known" - includes demoted rules
    return out;
}

std::vector<std::string>
GuardianSparkRuntime::pending_demoted_for_test(const std::string& key) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto kit = keys_.find(key);
    if (kit == keys_.end())
        return {};
    std::vector<std::string> out;
    for (const auto& [rule_id, state] : kit->second->pending_initial)
        if (state.demoted)
            out.push_back(rule_id);
    return out;
}

std::vector<EvalTimingRecord> GuardianSparkRuntime::last_eval_timings_for_test() const {
    std::lock_guard<std::mutex> lk{last_eval_timings_mu_};
    return last_eval_timings_;
}

bool GuardianSparkRuntime::stopping() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return stopping_;
}

std::vector<std::string> GuardianSparkRuntime::keys_for_type(SparkType type) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::vector<std::string> out;
    for (const auto& [key, pk] : keys_)
        if (pk->spec.type == type)
            out.push_back(key);
    return out;
}

std::vector<std::string> GuardianSparkRuntime::keys_with_pending_initial() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::vector<std::string> out;
    for (const auto& [key, pk] : keys_) {
        // M1 item (b): a key leaves the priority worklist only once EVERY pending rule
        // on it is demoted - a key with a mixed demoted/non-demoted pending set already
        // pays the per-key read cost for its non-demoted sibling, so excluding it would
        // silently starve that sibling's priority-lane cadence for free.
        const bool has_active_pending =
            std::any_of(pk->pending_initial.begin(), pk->pending_initial.end(),
                       [](const auto& entry) { return !entry.second.demoted; });
        if (has_active_pending)
            out.push_back(key);
    }
    return out;
}

std::vector<std::string> GuardianSparkRuntime::keys_with_forced_verdict(std::size_t max_keys) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    std::vector<std::string> out;
    for (const auto& entry : keys_) {
        const std::string& key = entry.first;
        if (out.size() >= max_keys)
            break;
        for (const std::string& rid : index_->rules_for(key)) {
            const auto rit = rules_.find(rid);
            if (rit == rules_.end() || !rit->second->active)
                continue;
            if (rit->second->force_verdict && !rit->second->force_verdict_deferred) {
                out.push_back(key);
                break;
            }
        }
    }
    return out;
}

std::optional<GuardianSparkRuntime::ForceVerdictState>
GuardianSparkRuntime::force_verdict_state_for_test(const std::string& rule_id) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto it = rules_.find(rule_id);
    if (it == rules_.end())
        return std::nullopt;
    return ForceVerdictState{.forced = it->second->force_verdict,
                             .deferred = it->second->force_verdict_deferred};
}

void GuardianSparkRuntime::set_drain_fault_point_for_test(int point) noexcept {
    drain_fault_point_for_test_.store(point);
}

void GuardianSparkRuntime::set_detach_post_fault_point_for_test(int point) noexcept {
    detach_post_fault_point_for_test_.store(point);
}

void GuardianSparkRuntime::set_index_remove_fault_for_test(bool on) noexcept {
    index_remove_fault_for_test_.store(on ? 1 : 0);
}

void GuardianSparkRuntime::set_index_remove_fault_count_for_test(int n) noexcept {
    index_remove_fault_for_test_.store(n);
}

void GuardianSparkRuntime::set_detach_fault_for_test(bool on) noexcept {
    detach_fault_for_test_.store(on);
}

void GuardianSparkRuntime::set_drain_gap_hook_for_test(std::function<void()> hook) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    drain_gap_hook_for_test_ = std::move(hook);
}

void GuardianSparkRuntime::set_dispatch_entry_hook_for_test(std::function<void()> hook) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    dispatch_entry_hook_for_test_ = std::move(hook);
}

void GuardianSparkRuntime::set_disarm_post_submit_hook_for_test(std::function<void()> hook) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    disarm_post_submit_hook_for_test_ = std::move(hook);
}

void GuardianSparkRuntime::set_attach_resume_hook_for_test(std::function<void()> hook) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    attach_resume_hook_for_test_ = std::move(hook);
}

void GuardianSparkRuntime::set_receipt_read_hook_for_test(std::function<void(ReceiptReadSite)> hook) {
    // The swap leaves the previous callable in the by-value parameter `hook`, which
    // outlives the inner block, so it is destroyed after registry_mu_ is released and a
    // callable whose destructor re-enters the runtime cannot self-deadlock.
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        receipt_read_hook_for_test_.swap(hook);
    }
}

void GuardianSparkRuntime::set_pending_initial_waker(std::function<void()> waker) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    pending_initial_waker_ = std::move(waker);
}

std::function<void()> GuardianSparkRuntime::pending_initial_waker_for_test() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return pending_initial_waker_;
}

void GuardianSparkRuntime::set_outbox_enqueue_waker(std::function<void()> waker) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    outbox_enqueue_waker_ = std::move(waker);
}

std::function<void()> GuardianSparkRuntime::outbox_enqueue_waker_for_test() const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    return outbox_enqueue_waker_;
}

void GuardianSparkRuntime::note_unanswered_initial_locked(
    PerKey& pk, const std::string& rule_id, EvalReason reason,
    std::chrono::steady_clock::time_point now) {
    const auto pit = pk.pending_initial.find(rule_id);
    if (pit == pk.pending_initial.end() || pit->second.demoted)
        return;
    if (reason == EvalReason::Convergence)
        ++pit->second.unknown_sweeps;
    const bool sweep_due =
        cfg_.pending_demote_sweeps > 0 && pit->second.unknown_sweeps >= cfg_.pending_demote_sweeps;
    const bool time_due =
        cfg_.pending_demote_ms > 0 &&
        (now - pit->second.first_seen) >= std::chrono::milliseconds(cfg_.pending_demote_ms);
    if (sweep_due || time_due) {
        pit->second.demoted = true;
        priority_demoted_.fetch_add(1, std::memory_order_relaxed);
    }
}

bool GuardianSparkRuntime::report_fix(const std::string& rule_id, std::uint64_t generation,
                                      const GuardDrift& record, std::int64_t detected_wall_ns) {
    std::function<void()> waker;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return true;
        const auto it = rules_.find(rule_id);
        const bool current =
            it != rules_.end() && it->second->active && it->second->generation == generation;
        // A write that was made is reported even if its rule has since changed or gone.
        if (!current && !record.remediation_attempted)
            return true;
        const std::string agent_id = agent_id_fn_ ? agent_id_fn_() : std::string{};
        const std::int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::system_clock::now().time_since_epoch())
                                    .count();
        std::vector<OutboxEntry> entries;
        entries.push_back(OutboxEntry::compliance(
            rule_id, generation, make_event_id(rule_id, ms, agent_id), detected_wall_ns, record));
        {
            std::lock_guard<std::mutex> ob{outbox_mu_};
            for (auto& e : entries)
                stamp_seq_locked(e);
            if (!outbox_.enqueue_all(std::move(entries)))
                return false;
        }
        // The record is now the newest word on this rule; if the rule cannot be read, the
        // next pass must say so again, or the server keeps the record's verdict.
        if (current && it->second->eval.in_unknown)
            it->second->unhealthy_resend = true;
        // A successful write restored the value: the result already says so, so the
        // compliant read that follows is not a second edge (as the legacy guards do), and
        // the next drift is reported whatever the window says (#10543).
        if (!current) {
            // The server now holds the old rule's result as this rule id's last word. Make the
            // live rule say its own verdict again, compliant or drifted, on its next pass.
            if (it != rules_.end() && it->second->active) {
                it->second->eval.emit.last_compliant.reset();
                it->second->eval.emit.last_emit.reset();
                it->second->unhealthy_resend = true; // and an unreadable one says so again
            }
        } else if (record.remediation_attempted && record.remediation_success)
            mark_told_compliant(it->second->eval.emit); // #10543; a FAILED write still folds
        // A drift record can arrive after a newer pass committed compliant. Note that the
        // last word sent is now drifted, so the next compliant pass says compliant again.
        else if (it->second->eval.emit.last_compliant == true)
            it->second->eval.emit.last_compliant = false;
        waker = outbox_enqueue_waker_;
    }
    if (waker)
        waker();
    return true;
}

bool GuardianSparkRuntime::report_fix_stalled(const std::string& rule_id,
                                              std::uint64_t generation) {
    std::function<void()> waker;
    {
        std::lock_guard<std::mutex> lk{registry_mu_};
        if (stopping_)
            return true;
        const auto it = rules_.find(rule_id);
        if (it == rules_.end() || !it->second->active || it->second->generation != generation)
            return true;
        const std::string agent_id = agent_id_fn_ ? agent_id_fn_() : std::string{};
        // Nanoseconds, as a drift is stamped: without a boot epoch the server orders the two
        // by this stamp, and a truncated one sorts before a drift of the same millisecond.
        const auto wall = std::chrono::system_clock::now().time_since_epoch();
        const std::int64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wall).count();
        const std::int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(wall).count();
        std::vector<OutboxEntry> entries;
        entries.push_back(OutboxEntry::health(
            rule_id, generation, make_event_id(rule_id, ms, agent_id), ns,
            /*healthy=*/false,
            "fix write has not finished; its registry key or service is not written again "
            "until it does",
            guard_type_for(it->second->assertion.kind), it->second->assertion.rule_name));
        entries.back().write_stalled = true; // its own slot: a later health event keeps it
        {
            std::lock_guard<std::mutex> ob{outbox_mu_};
            for (auto& e : entries)
                stamp_seq_locked(e);
            if (!outbox_.enqueue_all(std::move(entries)))
                return false;
        }
        waker = outbox_enqueue_waker_;
    }
    if (waker)
        waker();
    return true;
}

void GuardianSparkRuntime::set_fix_observer(FixObserver observer) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    fix_observer_ = std::move(observer);
}

void GuardianSparkRuntime::mark_repushed(const std::string& rule_id) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    if (const auto it = rules_.find(rule_id); it != rules_.end())
        it->second->fix_repushed = true; // taken by the next fix signal
}

bool GuardianSparkRuntime::repush_marked_for_test(const std::string& rule_id) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto it = rules_.find(rule_id);
    return it != rules_.end() && it->second->fix_repushed;
}

void GuardianSparkRuntime::mark_fixed(const std::string& rule_id, std::uint64_t generation) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto it = rules_.find(rule_id);
    if (it != rules_.end() && it->second->active && it->second->generation == generation)
        mark_told_compliant(it->second->eval.emit); // #10543: the next drift is reported
}

void GuardianSparkRuntime::forget_sent_verdict(const std::string& rule_id,
                                               std::uint64_t generation) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto it = rules_.find(rule_id);
    if (it != rules_.end() && it->second->active && it->second->generation == generation) {
        it->second->eval.emit.last_compliant.reset();
        it->second->eval.emit.last_emit.reset();
    }
}

bool GuardianSparkRuntime::still_current(const std::string& rule_id,
                                         std::uint64_t generation) const {
    std::lock_guard<std::mutex> lk{registry_mu_};
    const auto it = rules_.find(rule_id);
    return it != rules_.end() && it->second->active && it->second->generation == generation;
}

void GuardianSparkRuntime::set_agent_id_provider(std::function<std::string()> provider) {
    std::lock_guard<std::mutex> lk{registry_mu_};
    agent_id_fn_ = std::move(provider);
}

} // namespace yuzu::agent
