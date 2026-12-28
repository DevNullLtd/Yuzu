/**
 * spark_registry.cpp - the Registry spark mechanism (ADR-0021 Stage 1 PR 1b;
 * watch establishment moved off the engine's per-type lock in #2012/#3840 PR-B1).
 *
 * Windows: one PRIVATE threadpool wait-group (TP_WAIT, min=2/max=4) servicing
 * RegNotifyChangeKeyValue across every watched key — O(mechanism), never
 * O(rules), in its threads, with the ancestor chain OFF. With the chain on (see below) each
 * watch also holds one extra pool wait, up to K events (one per ancestor node and one shared) and
 * up to K-1 ancestor key handles (K = the components of its path): the pool waits are two per watch
 * and the wait-servicing threads about one per 64 waits, neither depending on the path depth, while
 * the handles grow with the watches times (K-1) (create_chain_wait; the ADR-0021 amendment is owed,
 * #9658). This is the #1907-spike mechanism, NOT a port of guard_registry's
 * one-dedicated-thread-per-guard + 64-handle WaitForMultipleObjects model
 * (which is the O(rules)-capped ceiling the SparkEngine removes). Two spike
 * facts are load-bearing:
 *   - REG_NOTIFY_THREAD_AGNOSTIC on every RegNotifyChangeKeyValue: TP_WAIT
 *     recycles pool threads, and a notification registered without the flag is
 *     bound to the (transient) registering thread and dies when the pool
 *     recycles it. Since PR-B1 the registration is issued from a detached probe
 *     worker that EXITS right after, so the flag is now what keeps every
 *     notification alive at all, not only across pool recycling.
 *   - Re-arm before processing (spike condition 4) is now split: the known-good
 *     Target-mode fire is delivered immediately from the callback, the re-arm is
 *     a detached probe committed later by the sweeper, and the window between
 *     the two is covered by a synthetic fire on commit (`needs_resync`) - see
 *     "Ownership / dispatch protocol" below.
 *
 * PORTS THE WATCH, NOT THE ASSERTION: no expected-value compare, no write-back,
 * no ResilienceStrategy retry — a fired spark is a raw "this key changed" fact
 * (the old TriggerEngine RegistryChange shape). Compare + enforce are
 * Guardian's, Stage 2. It DOES port guard_registry's nearest-ancestor resilience
 * (survive a deleted+recreated key) and arm-before-check ordering.
 *
 * WHY THE PR-B1 SHAPE (issues #2012/#3840, T6 = #4181). The engine serialises
 * every watch()/unwatch() of one SparkType under SparkEngine::mech_ops_mu_by_type_
 * [type]. Before PR-B1, watch() ran five OS calls (open, notify, the unbounded
 * nearest-ancestor walk) under that lock and unwatch() blocked in
 * WaitForThreadpoolWaitCallbacks(TRUE) under it - so one slow hive stalled every
 * other Registry arm/disarm, and (#4181) a disarm racing an in-flight callback
 * whose Inline consumer re-entered the same type deadlocked outright: the
 * disarmer held the per-type lock waiting for the callback, the callback waited
 * for the per-type lock. Now:
 *   - watch(): reserve under mu_ -> release -> launch the probe on a detached,
 *     F3-counted worker (`probe_lane_`) -> wait at most kRegCallerWaitBudget ->
 *     relock, re-validate, commit; a probe still outstanding is PUBLISHED to the
 *     sweeper and watch() returns success-with-pending. Per-type lock hold is
 *     <= budget + microseconds, never an OS-call duration.
 *   - unwatch(): mark inactive, disarm the wait, hand the whole RegWatch to a
 *     detached drain worker (`drain_lane_`) that performs the blocking callback
 *     drain and closes the handles. O(microseconds) on the control path.
 *   - on_fire(): records the observation gap, emits the known-good fire with
 *     mu_ released, then launches the re-arm probe (launch-and-poll, never a
 *     bounded wait on the pool thread - amendment 8); a timed retry backstop
 *     replaces the old code's deaf-forever failure.
 *   - a joined `sweeper_` thread polls outstanding probes/drains, commits late
 *     results, retries on a schedule, and is the SINGLE producer of fault()
 *     edges and synthetic fires (dispatched with mu_ released).
 *   - periodic path verification (#5719 item 5, #7836): a notify handle follows
 *     its KEY, so a renamed PARENT key leaves the watch healthy and silent on
 *     the renamed tree. When the operator opts in (OFF by default, see below) the
 *     sweeper stages, once per configured interval (floor 5 s), an idle,
 *     armed watch of either mode (not the empty-subkey root-key watch, which has no path to
 *     resolve) as a Deferred probe (RegWatch::verify_probe) that
 *     runs on its own F3-counted verification lane (`verify_lane_`,
 *     kRegVerifyLaneCap slots, apart from the probe lane that serves arms, re-arms and
 *     retries): no new long-lived thread, but one short-lived detached worker per
 *     watched key per check. For a
 *     Target-mode watch a result that resolves in Ancestor mode (the path no longer names a
 *     key) faults the watch and re-opens the path at once, within the watch's move budget
 *     (#10167, fail_decided_move_locked), else on the ordinary backend retry. An
 *     Ancestor-mode watch (its target does not exist; it holds the nearest existing
 *     ancestor, the "shelter") is re-resolved the same way, every sample, and judged by a
 *     total verdict table (registry_verdict::ancestor_verdict; resolve_ancestor_verify_locked):
 *     a better shelter stages an ordinary re-arm, the target's appearance stages an ordinary
 *     confirmed re-arm, a shelter moved or re-pointed with nothing committable faults, and a
 *     result that cannot decide is a strike (see below). A
 *     Target result is also checked by NAME (#7877 item 31, R1; see resolve_verify_
 *     locked): the probe records the canonical NT name of every key it commits, and
 *     a verification compares the HELD handle's current name (NtQueryKey through
 *     the worker's own reference to the watch's target set) with that
 *     commit-time name, whether or not its own fresh open succeeded, and then the
 *     fresh open's name with the held one. A parent renamed away with a key
 *     re-created at the original path is therefore detected on the first
 *     verification after the rename (the held name has moved), including a re-creation
 *     the agent can no longer open; it faults the watch like the Ancestor verdict
 *     and recovers the same way (at once within the move budget; only the 'hive unloaded'
 *     name verdict stays on the backend retry, and a check that runs once the hive is
 *     already gone sees the path as lost and re-opens at once). An undecided result (open refused,
 *     probe threw, a name that could not be read) leaves the live handle in place: it
 *     is counted (exported as stats().registry_verify, #7658), warned once per watch per blind
 *     episode in the agent log, which says the watch is not protected until a check
 *     decides, and, since R2 item 32, is a strike: the third consecutive one faults the
 *     watch (see resolve_verify_locked). A name past the buffer (the 4096-byte stack buffer
 *     holds a 4-byte header, so
 *     one call covers names up to about 4092 bytes, 2046 UTF-16 units; a deep path of
 *     255-character components is longer) is read
 *     through a one-time retry up to 64 KiB, and one past that cap is a proven mismatch
 *     against a recorded name. With the check ON, a commit (establishment, re-arm, retry) is
 *     accepted only when a second by-path read of the name agrees with the first (a rename
 *     landing between the open and the first read is retried on the admission backoff,
 *     never recorded), and a verification that a concurrent fire converts into the re-arm is
 *     retried as an ordinary re-arm so that it gets the same confirmation. Both were
 *     residuals before the governance fix rounds and are closed in R1 (the confirmation
 *     narrows the window to a flip between two back-to-back reads; the next verification
 *     catches that one). With the check OFF (the default) none of this runs: see below.
 *     Residuals, the family is NOT closed (register: docs/spark-flip-gate.md; the
 *     decisions below are Dave, no independent adjudicator, 2026-11-26): a rename away
 *     and back inside one interval is not noticed BY THE SAMPLED VERIFICATION (the held name is
 *     back at its commit-time value), and is noticed only through a level the ancestor
 *     event chain holds a live notification on (see the chain paragraph below): the chain's
 *     signal stages an event verification and its decided answer pushes a resync, so the
 *     consumer evaluates again. It stays unnoticed where there is no chain (an interval of 0, an
 *     HKEY_CLASSES_ROOT watch, a root key), through a level a partial chain does not watch, after
 *     the one-shot wait is spent (below), and when a registry link is re-pointed away and back
 *     (a link signals nothing; the owner accepted that residual); an undecided verification keeps
 *     the old handle, so a rename it saw but could not
 *     conclude on is missed until a verification that decides, but R2 item 32 (while the opt-in
 *     check is enabled) turns the persistent case into a visible fault: an administrator can
 *     FORCE it (UP-1: a link re-pointed, or an HKCR key shadowed, onto a target that denies
 *     only KEY_NOTIFY to the agent, so the fresh open is refused while the held name is
 *     unmoved; also an unreadable name, handle exhaustion), and the THIRD
 *     consecutive undecided verification RESULT now faults the watch (reason "registry watch
 *     unverifiable") and the ordinary backend retry re-opens the path; refused launches and
 *     never-returning probes are not results, so the time to the fault is an estimate and not a
 *     bound; the verification phase is deterministic (commit time plus a fixed
 *     interval), so an attacker who observes one sample can schedule a decoy between two
 *     (UP-3): jitter is deferred to a follow-up; an Ancestor-mode watch is verified since R2
 *     item 33 (while the check is enabled), so a rename of its shelter ancestor is detected at
 *     the next sample; a refused ancestor of the walk makes the shelter shallower than the path
 *     allows (the pre-existing gap, now counted, warned at most once per commit and verified
 *     as a steady state: ShelterConstrained, tracked as a follow-up issue); a root-sheltered watch
 *     is verified by path and the hive root is never opened, closed or armed by a
 *     verification (verification-only root outcome); the strike rule on an unreadable held
 *     name is measured only on Windows build 26100, earlier builds are not covered (on a build
 *     that refuses NtQueryKey on a KEY_NOTIFY-only handle, three consecutive refusals
 *     fault the watch); a verification of an Ancestor watch runs the walk every sample and
 *     the walk's own traversal budget (kRegProbeTraversalBudget, 50 ms) is NOT widened for it,
 *     so a hive slow enough to exceed it is an undecided result (a strike) each sample, three
 *     of which fault the watch; a flip of the name between the two
 *     back-to-back reads of the commit confirmation is not caught by it (the next
 *     verification does); HKCR is a
 *     merged view, so a user-hive key appearing later changes what the path resolves
 *     to, and a registry link re-pointed to another target is the same class (the
 *     verification open follows links): the fresh-versus-held compare catches both.
 *     Measured on the rig (2026-11-26): NtQueryKey on a key opened through HKCR
 *     reports the underlying key's canonical name (a per-user `_Classes` key where
 *     one exists, a machine `SOFTWARE\Classes` key otherwise), not an HKCR spelling.
 *     A per-user key appearing over a machine one while a watch holds the machine key
 *     leaves the held name and the held notify unchanged (no signal) while a fresh open
 *     names the per-user key; a link re-pointed from one target to another does the
 *     same. Both are pinned through the real mechanism by committed cases in
 *     test_spark_mechanism.cpp (titles ending "(#7877 item 31, HKCR)" and "(#7877 item
 *     31, link)"): one "re-pointed" fault, recovery onto the new key. A per-user key
 *     deleted while held answers 0xC000017C on the held name and fires the notify, so
 *     it settles without a fault (also a committed HKCR case);
 *     every watch commits at about the same time at startup, so a large fleet of
 *     watches launches its verifications together (verification lane cap, refusals
 *     defer without demoting coverage); a registry open that hangs in a
 *     verification pins one of the kRegVerifyLaneCap (4) slots of the verification
 *     lane, never a slot of the 16-slot probe lane, so four such opens stall every
 *     later verification but no arm, re-arm or retry of another watch; a hung open
 *     in an arm, a re-arm or a retry still pins a probe-lane slot, and 16 such opens
 *     stall every arm and re-arm until they return; a verification that a fire
 *     converted into the re-arm AFTER it launched keeps its verification-lane slot,
 *     and that one watch's re-arm waits for it; a write in
 *     the renamed (ghost) tree during the Faulted window can still deliver one
 *     Fired for the registered key (an accepted residual, adjudicated LOW, see
 *     #7877 item 34 and the governance ledger row REG-03; pre-existing emission): it
 *     costs one idempotent evaluation that re-reads live state, ends at the
 *     retry, and the File mechanism suppresses it.
 *     OFF BY DEFAULT (REG-15-I2, owner ruling 2026-11-16): each verification
 *     opens the watched key by path, and on a key carrying an auditing SACL
 *     the events it writes can evict older ones (irreversible). A verification
 *     OPENS, READS THE NAME AND CLOSES: it registers no notification on the target or
 *     shelter handle it opened (#9604; ProbeResult::armed, and commit_locked refuses a
 *     result without it). A handle's first registration is what writes the event under
 *     Registry auditing alone. MEASURED on two builds (#9604; one box, Windows
 * 11 build 26100.2605, 2026-12-20, one run per cell, by the author; a debug build of
 *     yuzu_agent_core only; the real mechanism driven through its test controls; a
 *     success-and-failure audit rule for the Notify right only on a scratch hive root,
 *     inherited by the keys under it; 10 watches at depth 8, interval 5 s, a 30 s window,
 *     so 60 checks per cell; a record is a Security-log record 4656, 4658, 4663 or 4690
 *     that names the probe's own process as ProcessId, SourceProcessId or TargetProcessId):
 *     records per verification, with Registry auditing alone / with Handle Manipulation also
 *     on, on dev 553604cdec (the merge of PR #10632) then on the code of PR #10845 (the
 * healthy-watch and event-verification cells on dev 7f125aabfa, the other cells on its branch head
 * f7d10f8aff). Periodic check of a healthy complete-chain watch: 1.00 / 8.60 then 0.00 / 7.60. Of
 * an Ancestor-mode watch (target absent, holding the nearest existing ancestor): 7.00 / 38.60 then
 * 0.00 / 7.60. Of a watch whose chain is partial (a denied ancestor), a periodic check that repairs
 * the chain: 7.00 / 39.60 then 6.00 / 38.60 (on dev 553604cdec every check of a partial
 * chain repaired it), because the repair path reinstalls the chain. A periodic check repairs a
 * partial chain at every check for a transient cause (budget, exhausted, no_wait) and for a stale
 * or install_failed chain, and for a permanent cause only while the watch's warn is unclaimed
 * (periodic_wants_chain), so once, at the first check, and for a chain whose armed nodes have no
 * wait (wait_missing) at every check whatever its cause. Measured on the same box on the
 * repair-once build 562f88d685 (one run, 46 s observed): 6 records at that check (repair count
 * inferred) and 0 at every later check with Registry auditing alone, 38.6 and then 7.6 with Handle
 * Manipulation also on; the every-check cases are by construction from the code, not measured.
 * CONSEQUENCE: after that one repair a periodic check does not retry a permanent partial chain:
 * loosening the ancestor's ACL is noticed only by an event verification, a fire of the watched key,
 * the retry after a fault, a move of the shelter, a fresh watch (the rule pushed again) or an agent
 * restart (see docs/user-manual/guaranteed-state.md, which also states the hold-off corner). Event
 * verification of the chain under sibling churn (all 60 resolved "same" and reinstalled the chain
 * at depth 8): 8.00 / 42.27 then 7.00 / 41.27, which saves exactly the one record of arming the
 * target; the other 7 are the chain reinstall. The 7.60 of a healthy periodic check is 456 records
 * over 60 checks: 60 opens (4656), 228 closes (4658), 168 duplicate-handle records (4690) and no
 * object-access record (4663), so the second build writes exactly one 4663 less per check, and with
 * Handle Manipulation on the open, the close and the duplicate of the held handle still write
 * records. This build duplicates the held handle in no verification, by-path ones included; a
 * healthy periodic check of it measured 0 and 4.0 (the audit-run record, 3 runs), and the other
 * by-path verifications are NOT measured on it. A check that finds a moved shelter or an appeared
 * target re-establishes the watch, and a check that faults the watch is followed by a retry that
 * re-establishes it; both write events (by construction from the code, not measured). An event
 * verification answered on the held handles opens nothing and registers the fired nodes again: it
 * wrote 0 records in the one case measured (60 of 60; the audit-run record). NOT measured: the
 * other cases of the held check (the by-path verification that follows when it cannot answer), the
 * fall-through rate of event verification, real fleet SACLs (other rights), many keys, checks that
 * start together after a boot, the second confirming open below, and a release build. A repair
 * attempt of a partial chain and every BY-PATH event verification still register on the chain nodes
 * (an event verification answered on the held handles opens nothing: see the chain paragraph), and
 * a verdict that moves the shelter opens a second time, in the re-arm it stages, which registers on
 * the new shelter and arms the chain again. With the check ON, every establishment, re-arm and
 * retry of a non-root Target watch (not a verification) whose first name read succeeds also opens
 * the key by path a second time for the commit-capture confirmation (no event with Registry
 * auditing alone, about four with Handle Manipulation also on: DERIVED from the 2026-12-13
 * per-operation measurement of an open, name read and close, and still not measured on this code
 * for the confirming read itself; the same per-operation derivation put a whole periodic check at
 * about four with Handle Manipulation, and a periodic check then measured 7.60 on dev 7f125aabfa
 * (it also duplicated the held handle), so about four is a derivation, not an estimate of the
 * measured cost). With the check OFF (the default) the only addition of the name check is ONE
 * NtQueryKey per establishment or re-arm on the handle the probe already holds (a peer measured no
 * audit event for a name query): no second open, no duplicate, no warn. The interval is seeded
 * once, at construction, by make_registry_mechanism()'s path_verify argument (zero = off), which
 * production fills from
 *     --spark-registry-path-verify-interval via clamp_registry_path_verify().
 *     A watch whose notify handle has been renamed away from its registered path
 *     is therefore NOT detected unless the operator opted in. This file does not
 *     observe or assert Security-log behaviour. The flag governs ONLY the periodic
 *     verification opens: the failure-driven retry opens (30 s doubling to a 300 s
 *     cap, fail_backend_locked) are unchanged by it, and on an audited key they too
 *     can write failure-audit events. The detection bound when enabled is one
 *     interval plus a sweep wake plus the probe's own latency, plus the admission
 *     backoff (50 ms doubling to kRegAdmissionBackoffCap, 30 s) on each launch the
 *     verification lane refused: a refused verification launch increments
 *     verify_admission_attempts (not admission_attempts, so it never lengthens the
 *     backoff of a re-arm or retry of the same watch), which is reset by a resolved
 *     verification, by a fire's conversion of the verification and by a commit, so with more than
 *     kRegVerifyLaneCap (4) watches verifying together the bound is NOT the configured
 *     interval. The interval is a sampling period,
 *     not a measured value; the test control
 *     RegistryMechanismTestControls::path_verify_interval overrides it, and the
 *     smallest operator value is kRegistryPathVerifyFloor (spark_mechanism.hpp).
 *
 * ANCESTOR EVENT CHAIN (#7877 R3 PR-A; spark_registry_chain.hpp is its pure half). A watch whose
 *     path-verification interval is above 0 (and whose root is not HKEY_CLASSES_ROOT and whose
 *     subkey is not empty: chain_enabled) also tries to hold a non-recursive NAME-only
 *     notification on each ancestor of its path that arm_chain can open and register (one open
 *     per level per arm), all on ONE shared event with ONE threadpool wait, so a rename or delete
 *     of such an ancestor is an event and not only something the next sample finds. Each node's
 *     handle carries a second registration on the node's own event (ChainNode), which names the
 *     node that fired: one event handle per node beside the key handle. THE HELD CHECK (#9604):
 *     an event verification of a Target watch whose chain is complete and whose name is recorded
 *     opens nothing. A worker registers the fired nodes again on the held handles and reads the
 *     held target's name once (HeldVerifyJob). The same name is "same": the debt settles, a
 *     resync is pushed, the wait is armed again and the watch is Idle (resolve_held_locked).
 *     It looks at no path, so it leaves every strike state alone, and the periodic check takes a
 *     visit in which both are due. Anything else (no node fired, a registration refused, a name
 *     unread or different) is followed at once by the by-path event verification below, and no
 *     further held check runs on that chain. The chain can
 *     be PARTIAL: an ancestor that was refused, absent, unreadable or beyond the time budget, or a
 *     key with an empty component (a leading or doubled backslash), leaves that part of the path
 *     unwatched; a path deeper than 63 ancestors (`too_deep`) arms NO node at all; and a failed
 *     wait (`no_wait`) leaves the armed nodes with nothing to deliver their signals
 *     (registry_chain::ChainCause names the cause). A persistent change in an unwatched part is
 *     found by the next sample, while a rename away and back through it inside one interval is
 *     found by neither an event nor a sample. The wait is ONE-SHOT: it is armed by an install
 *     (a commit or a verification harvest) and by a held check that answered same, so after a
 *     signal the chain delivers nothing until the verification that answers it has finished (a
 *     change meanwhile stays signalled on the shared event and fires once the wait is armed
 *     again), and a by-path verification that cannot decide strikes
 *     (the third consecutive strike faults the watch, about three floors, 15 s, from the signal).
 *     The interval is the one enable switch: 0 means no chain and no extra open, and a positive
 *     value is not a rate governor (an event verification runs up to once per watch per floor
 *     whatever the interval). The ChainPartial warn is a first-occurrence marker, not a
 *     heartbeat: a persistent partial chain logs once (the flag clears only when a complete or
 *     root chain installs) and a later episode logs no sooner than an hour after the last line
 *     (claim_warn). A signal owes "chain debt"; the sweeper turns owed debt into ONE
 *     event verification per watch per kRegChainFloor (5 s), only when the verification lane
 *     has room (kRegVerifyLaneCap, 4 in flight), and that verification is judged by the same
 *     rows as a periodic one (the harvest tells them apart by `chain.snap`). Debt stays owed
 *     only when the harvest has no result or the install degraded at its entry; an installed
 *     partial or empty chain settles a decided harvest, and a periodic verification repairs it
 *     only when registry_chain::periodic_wants_chain says so (every check for a transient, stale
 *     or install_failed cause, or a chain whose armed nodes have no wait; for a permanent cause
 *     otherwise only while its warn is unclaimed, so once:
 *     a later one is re-armed by an event verification, a fire, a retry, a shelter move, a fresh
 *     watch or an agent restart, not by a periodic check). In that harvest (finish_verify_locked)
 *     only an EVENT verification's
 *     decided answer on a Target watch pushes a resync, and only the resync that same harvest
 *     set. NO rate bound is enforced on commits or confirming opens
 *     (see the note at the budget-broken resume in sweep_locked); the per-watch, per-kind warn
 *     hold-off (kRegWarnHoldOff, 1 h) bounds the log lines only. After a hive RELOAD alone no
 *     notification is PROMISED to bring a root-sheltered watch back (measured on the rig, cases
 *     W20a and W20b: in some runs the load's signal or an owed event verification does, in some
 *     nothing does): it is recovered by the SAMPLED verification only. With interval 0 there is no
 *     sampled verification, so such a watch stays deaf until the next change among the names
 *     directly under the HKU root; with a positive interval the deaf window is bounded by the
 *     interval (at least 5 s) plus the sweep wake, the probe latency and the lane-refusal backoff.
 *     A bounded post-reload recheck is a recorded follow-up (docs/spark-flip-gate.md, chain row).
 *
 * OWNERSHIP / DISPATCH PROTOCOL (plan amendment 5 - the same rules PR-B2/B3
 * apply to File/Service):
 *   1. Reserve the obligation under mu_ (probe state + a mechanism-global
 *      generation stamped on the watch), release, launch off-lock.
 *   2. Only the initiating control-path caller (watch()) performs a bounded
 *      wait; the sweeper and on_fire only poll (try_take), never block for D.
 *   3. Reacquire mu_, re-validate key + generation + lifecycle, then commit,
 *      hand off (publish as Pending) or discard - the discard's handle closes
 *      run after mu_ is released.
 *   4. Neither watch() nor unwatch() calls emit()/fault() synchronously on ANY
 *      path, immediate success included: the engine's per-type lock is still on
 *      that call stack even though our own mu_ is not.
 *   5. Caller and sweeper never touch the same DetachedCall concurrently: the
 *      launching thread owns the handle until it commits or publishes it under
 *      mu_; a retirement racing that window cancels the reservation and the
 *      launcher observes cancellation (generation/active mismatch), not a
 *      stolen value.
 *   6. `needs_resync` carries an epoch: set (epoch bumped) whenever an accepted
 *      watch has an observation gap (a Target-mode fire consumed, an initial
 *      probe published past the caller budget, or an Ancestor -> Target
 *      appearance found at commit); cleared by the sweeper when the synthetic
 *      fire is SUBMITTED through emit (SparkEmitFn returns void - there is no
 *      delivery acknowledgement to wait for); restored if that submit threw and
 *      the epoch is unchanged, then re-staged on a D-doubling backoff (30 s cap)
 *      rather than at the sweep cadence. REGISTRY-SPECIFIC consequence of this
 *      point under launch-and-poll (not a protocol requirement File/Service
 *      must copy): a consumed TARGET-mode notification produces two emit
 *      SUBMISSIONS (immediate + synthetic), not two changes - an Ancestor-mode
 *      notification produces none or one (appearance at commit).
 *      RegNotifyChangeKeyValue is one-shot, so N writes before the re-arm
 *      coalesce into one notification, and the consumer's own dedup decides
 *      what reaches the wire.
 *
 * LIFETIME INVARIANT that makes the raw `RegWatch*` TP_WAIT context safe: a
 * RegWatch whose wait was ever armed is destroyed ONLY after that wait has been
 * disarmed and drained (drain_watch), on a thread that is not the callback
 * itself - so on_fire(w) always runs against a live object. A wait created by a
 * probe but never committed is never armed, so its (possibly dangling) context
 * is never dereferenced; it is simply closed.
 *
 * D (50 ms) is the #2012/#3840 series' chosen initial policy value, not a proven statistical
 * bound - the measured inputs (docs/spark-rebuild-baselines/stage2-watch-
 * establish-latency.md: Registry direct-target summed per-call p99 82 us, R2
 * ancestor-walk total p99 1264 us, R4 unmeasured) sit far below it. Its five
 * meanings are separate named constants below so they can be tuned apart.
 *
 * Off Windows the factory returns nullptr → SparkEngine rejects arm(Registry).
 */

#include "spark_mechanism.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "guard_win_handle.hpp" // detail::EventHandle
#include "spark_detached_call.hpp"
#include "spark_registry_chain.hpp"   // the pure chain half (every-platform header)
#include "spark_registry_verdict.hpp" // the pure verdict classifier (every-platform header)
#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace yuzu::agent {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr DWORD kNotifyFilter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
#ifndef REG_NOTIFY_THREAD_AGNOSTIC
#define REG_NOTIFY_THREAD_AGNOSTIC 0x10000000L // Win8+; define for older SDK headers
#endif

// ── D and its five meanings (PR-B1 initial policy: all 50 ms, tuned apart) ──
/// How long watch() waits for its own probe before publishing it to the
/// sweeper and returning success-with-pending. The per-type lock hold bound.
constexpr std::chrono::milliseconds kRegCallerWaitBudget{50};
/// How long an accepted obligation (initial establishment or re-arm) may stay
/// unestablished before the watch is reported Faulted and slow_op_total bumps.
constexpr std::chrono::milliseconds kRegHealthGrace{50};
/// Sweeper poll cadence while any probe or drain is outstanding - a CEILING on
/// how long a completed probe waits to be committed, not an added latency:
/// every launch and state change nudges the sweeper, so the common case is
/// committed on the next pass.
constexpr std::chrono::milliseconds kRegSweepCadence{50};
/// First delay after an admission refusal (lane cap / launch failure): D, 2D,
/// 4D, ... capped at kRegAdmissionBackoffCap, never counted as a backend attempt.
constexpr std::chrono::milliseconds kRegAdmissionBackoffSeed{50};
/// Elapsed budget for the nearest-ancestor walk once the target open failed:
/// a dead hive costs ~one OS timeout plus this, not depth x timeout.
constexpr std::chrono::milliseconds kRegProbeTraversalBudget{50};

constexpr std::chrono::milliseconds kRegAdmissionBackoffCap{30'000};
/// Genuine backend failure (open/notify refused, probe threw): 30 s doubling to
/// a 300 s cap, attempts reset on a successful establishment.
constexpr std::chrono::milliseconds kRegBackendRetryBase{30'000};
constexpr std::chrono::milliseconds kRegBackendRetryCap{300'000};
/// The hold-off between two emissions of the SAME kind of per-watch warning on one watch (#8848):
/// the episode flags say "once per episode", this says "and not again inside an hour even if a new
/// episode starts", so a watch that flaps in and out of an episode cannot log every cycle. Stamps
/// live on the RegWatch, which watch_incarnation creates only for a key that has none: they start
/// fresh when the key's watch is removed (unwatch, or an establishment that failed outright) and
/// the key is watched again, or when the agent restarts. A renewed spark that the mechanism adopts
/// (watch_incarnation's rebind) and the backend retry keep the same RegWatch and its stamps.
constexpr std::chrono::milliseconds kRegWarnHoldOff{std::chrono::hours{1}};
/// The number of per-watch warning kinds (SweepWork::StagedWarn::Kind): one hold-off stamp and one
/// `warned_ever` bit each. A seventh kind must extend the mapping table (warn_index), which
/// static_asserts it, and may not pass 8 (the bitmask is a uint8_t).
constexpr std::size_t kWarnKinds = 6;
static_assert(kWarnKinds <= 8, "warned_ever is a std::uint8_t bitmask");
constexpr std::size_t kProbeLaneCap = 16; ///< concurrent detached probe workers
/// Concurrent detached VERIFICATION workers (periodic path checks and chain event verifications):
/// their own lane, so a registry open that hangs in a verification pins one of these slots and
/// never a slot an establishment, a re-arm or a retry needs (spark_file.cpp's kVerifyLaneCap, same
/// value).
constexpr std::size_t kRegVerifyLaneCap = 4;
constexpr std::size_t kDrainLaneCap = 8;  ///< concurrent detached drain workers
/// Retirements (drains launched or backlogged, not yet completed) past which
/// watch() refuses new watches - the same bound spark_file.cpp places on its
/// retiring_ (#1979); teardown itself is never gated.
constexpr std::size_t kRetiringCap = 256;
/// Per-sweep budget under mu_: items visited / wall time before the sweeper
/// yields (not N x D per pass - Astra correction). A yielding pass that made
/// progress (visited at least one watch) re-nudges itself only while the visits
/// counted since the wake's first pass are fewer than the watches present
/// (#10013). The count is of visits against the live watch count, so for a
/// stable watch set every watch is visited at least once per wake. A watch
/// erased between passes can end a rotation early (the count includes visits to
/// watches since erased); an owed watch is then picked up by the next wake from
/// next_wake_locked(), and an inserted watch starts Pending and wakes within one
/// sweep cadence. The pass loop wraps, so a watch can be visited twice in one
/// wake (at N=300 the second pass can run 256 visits). It used to re-nudge
/// unconditionally, which never slept above 256 watches.
constexpr std::size_t kSweepMaxItems = 256;
constexpr std::chrono::milliseconds kSweepTimeBudget{5};
/// Consecutive failed sweeper passes after which the mechanism reports itself
/// inert on the heartbeat (the existing capability-gap signal) - a dark sweeper
/// must never read as a healthy idle one (governance sre6-1).
constexpr unsigned kSweeperInertAfterFailures = 3;
/// Consecutive verification RESULTS that could not decide after which the watch is reported
/// Faulted (#7877 item 32, Registry R2; the File mechanism's twin is
/// kVerifyUnverifiableFaultStreak). Only a RESULT counts, one strike per result however many of
/// its checks (the path, the fresh name, the held name) were undecided: a refused launch, a job
/// that was never launched, a verification a fire converted into the re-arm and a job that never
/// returns are not results. A decided result and an accepted commit reset the streak; a deleted
/// held key that is the SOLE indecision is excused once per installed handle and neither counts
/// nor resets (see resolve_verify_locked). The fault is reached at about this many intervals
/// plus a sweep wake and the probe latencies in the ordinary case: an estimate, not a bound (a
/// blocked OS call has no completion bound, and a refused launch adds the admission backoff).
constexpr unsigned kRegVerifyUnverifiableFaultStreak = 3;

// The caller wait budget is the only one of the five that a Guardian control-path
// caller can be made to wait through under the per-type lock; it must sit inside
// Guardian's backend_op deadline. This is a configuration check, not a proof that
// an arbitrary same-type caller completes inside that deadline (lock waiters are
// not bounded by the lane cap).
static_assert(spark_deadline_below_guardian_backend_op(kRegCallerWaitBudget),
              "kRegCallerWaitBudget must be strictly below Guardian's backend_op deadline");

/// True for a PREDEFINED registry handle (HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
/// HKEY_USERS and the rest of the 0x80000000 range): one process-wide pseudo-handle, never a
/// kernel handle that a close releases. The SDK writes them sign-extended on a 64-bit build and a
/// real handle is a small positive multiple of four, so bit 31 plus a pure sign or zero extension
/// above it is a test no opened key can pass. Rig measurements, build 26100.2605 (round 1 and 2,
/// RESULTS.md): closing the pseudo-handle completes EVERY notification pending on it, so closing
/// it as a retired watch's superseded handle makes each root-sheltered watch consume the fire of
/// every other (and of itself), the runaway re-arm loop. Used by RegKeyHandle::reset below.
[[nodiscard]] inline bool is_predefined_hkey(HKEY h) noexcept {
    const auto v = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(h));
    const std::uint64_t hi = v >> 32;
    return (v & 0x80000000u) != 0 && (hi == 0 || hi == 0xFFFFFFFFu);
}

/// Hand-rolled HKEY owner (the ScopedWinHandle template is HANDLE-typed;
/// mirrors guard_registry.cpp's RegKeyHandle). Movable since PR-B1 so a probe
/// result can carry an opened key across threads (by move; nothing releases).
/// A predefined hive root held here is never closed: it is not owned (it is the process-wide
/// pseudo-handle) and closing it signals every pending notify on it (is_predefined_hkey).
class RegKeyHandle {
public:
    RegKeyHandle() = default;
    ~RegKeyHandle() { reset(); }
    RegKeyHandle(const RegKeyHandle&) = delete;
    RegKeyHandle& operator=(const RegKeyHandle&) = delete;
    RegKeyHandle(RegKeyHandle&& o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    RegKeyHandle& operator=(RegKeyHandle&& o) noexcept {
        if (this != &o) {
            reset();
            h_ = o.h_;
            o.h_ = nullptr;
        }
        return *this;
    }
    void reset(HKEY h = nullptr) {
        if (h_ && h_ != h && !is_predefined_hkey(h_))
            ::RegCloseKey(h_);
        h_ = h;
    }
    [[nodiscard]] HKEY get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }

private:
    HKEY h_ = nullptr;
};

/// Owner of a TP_WAIT that has NEVER been armed (SetThreadpoolWait never called
/// with a handle) - closing it needs no drain. An armed wait lives as a raw
/// PTP_WAIT inside RegWatch and is closed only by drain_watch().
class TpWaitHandle {
public:
    TpWaitHandle() = default;
    ~TpWaitHandle() { reset(); }
    TpWaitHandle(const TpWaitHandle&) = delete;
    TpWaitHandle& operator=(const TpWaitHandle&) = delete;
    TpWaitHandle(TpWaitHandle&& o) noexcept : w_(o.w_) { o.w_ = nullptr; }
    TpWaitHandle& operator=(TpWaitHandle&& o) noexcept {
        if (this != &o) {
            reset();
            w_ = o.w_;
            o.w_ = nullptr;
        }
        return *this;
    }
    void reset(PTP_WAIT w = nullptr) {
        if (w_ && w_ != w)
            ::CloseThreadpoolWait(w_);
        w_ = w;
    }
    [[nodiscard]] PTP_WAIT release() noexcept {
        PTP_WAIT w = w_;
        w_ = nullptr;
        return w;
    }
    [[nodiscard]] PTP_WAIT get() const { return w_; }
    explicit operator bool() const { return w_ != nullptr; }

private:
    PTP_WAIT w_ = nullptr;
};

std::wstring to_wide(const std::string& s) {
    if (s.empty())
        return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

HKEY root_for(const std::string& hive) {
    if (hive == "HKLM")
        return HKEY_LOCAL_MACHINE;
    if (hive == "HKCU")
        return HKEY_CURRENT_USER;
    if (hive == "HKCR")
        return HKEY_CLASSES_ROOT;
    if (hive == "HKU")
        return HKEY_USERS;
    return nullptr;
}

std::string parent_path(const std::string& key) {
    const auto pos = key.find_last_of('\\');
    return pos == std::string::npos ? std::string{} : key.substr(0, pos);
}

// -- Canonical key names (#7877 item 31, R1) ---------------------------------
// Local, distinctly-named NTSTATUS values, NOT <ntstatus.h> (which needs the
// WIN32_NO_STATUS dance next to <windows.h>). Each is a static_cast<LONG> because a bare
// 0xC... literal is an unsigned int and narrows into a signed LONG. The decision table in
// resolve_verify_locked names the rows; the status verdicts are:
//   0xC0000425 hive unloaded                  -> LOST (the held handle's hive is gone);
//   0x80000005 buffer overflow, on the HELD   -> a name past the 64 KiB cap while the commit
//              query                            recorded one that fit: a PROVEN move;
//   0x80000005 buffer overflow, on the FRESH  -> a path name past the cap while the held name
//              query                            was readable: the path names another key;
//   everything else (0xC0000008 invalid handle, 0xC0000022 access denied, 0xC0000023 buffer
//   too small, 0xC000017C key deleted, the local sentinels below) -> UNDECIDED: a strike of
//   the item 32 streak (#7877, R2), except that a deleted HELD key which is the sole
//   indecision is excused once per installed handle (the delete's own notify is in flight).
// [[maybe_unused]]: a named undecided row need not have a branch of its own.
constexpr LONG kStatusBufferOverflow = static_cast<LONG>(0x80000005);
constexpr LONG kStatusInvalidHandle [[maybe_unused]] = static_cast<LONG>(0xC0000008);
constexpr LONG kStatusAccessDenied [[maybe_unused]] = static_cast<LONG>(0xC0000022);
constexpr LONG kStatusBufferTooSmall [[maybe_unused]] = static_cast<LONG>(0xC0000023);
constexpr LONG kStatusKeyDeleted [[maybe_unused]] = static_cast<LONG>(0xC000017C);
constexpr LONG kStatusHiveUnloaded = static_cast<LONG>(0xC0000425);
// LOCAL sentinels, not values the kernel returns for this query; each lands in "any other
// failure" (undecided). 0xC0000017 is STATUS_NO_MEMORY (the catches below); 0xC000007A is
// STATUS_PROCEDURE_NOT_FOUND (ntdll export missing). The two 0xE... values carry the
// NTSTATUS customer bit (bit 29), which the kernel never sets, so they cannot be mistaken
// for a real status: the length the kernel wrote is malformed, and the name changed length
// between the two calls of the overflow retry.
constexpr LONG kStatusNoMemory = static_cast<LONG>(0xC0000017);
constexpr LONG kStatusProcNotFound = static_cast<LONG>(0xC000007A);
constexpr LONG kStatusNameMalformed = static_cast<LONG>(0xE0000001);
constexpr LONG kStatusNameUnstable = static_cast<LONG>(0xE0000002);
// KEY_INFORMATION_CLASS value; the buffer is { ULONG NameLength (bytes); WCHAR Name[]; }.
constexpr int kKeyNameInformation = 3;
// The most NtQueryKey output (header included) the helper will allocate for: 64 KiB, i.e. a
// name of at most 32766 UTF-16 units, about 128 levels of 255-character components (each level
// adds its separator). A name past it is answered with the raw STATUS_BUFFER_OVERFLOW instead
// of an ever larger allocation. Whether the Configuration Manager lets a real path grow that
// long has NOT been tried: the real-name test builds 9 levels (a name past the single-call
// limit of the 4096-byte stack buffer, about 4092 bytes of name), and the cap branch is
// exercised with an injected status. The verdict reads the raw
// overflow as a proven mismatch only when the commit recorded a name (which then fit under the
// cap) and as undecided otherwise (see name_verdict_locked).
constexpr std::size_t kMaxKeyNameInfoBytes = 64 * 1024;
using NtQueryKeyFn = LONG(NTAPI*)(HANDLE, int, PVOID, ULONG, PULONG);

/// Validate a KeyNameInformation answer held in `buf` (`size` bytes, at least the 4-byte
/// header) and copy the name out as UTF-16. 0 on success; kStatusNameMalformed when the length
/// is zero, odd, or does not fit `size`; kStatusNoMemory when the copy cannot allocate (`out`
/// is left empty on every failure). The name is memcpy'd (not read through a wchar_t pointer),
/// so no alignment or aliasing question arises for either the stack or the heap buffer.
[[nodiscard]] LONG parse_key_name_info(const unsigned char* buf, std::size_t size,
                                       std::wstring& out) noexcept {
    ULONG name_bytes = 0;
    // The bound is written `name_bytes > size - header`, never `header + name_bytes > size`:
    // the sum of a kernel-supplied length and the header is the form that can wrap. Every
    // caller passes at least the header (4096 or more); the first test keeps that explicit.
    if (size < sizeof name_bytes) {
        out.clear();
        return kStatusNameMalformed;
    }
    std::memcpy(&name_bytes, buf, sizeof name_bytes);
    if (name_bytes == 0 || name_bytes % sizeof(wchar_t) != 0 ||
        static_cast<std::size_t>(name_bytes) > size - sizeof name_bytes) {
        out.clear();
        return kStatusNameMalformed;
    }
    try {
        out.resize(name_bytes / sizeof(wchar_t));
        std::memcpy(out.data(), buf + sizeof name_bytes, name_bytes);
    } catch (...) { // std::bad_alloc is the only throwing step
        out.clear();
        return kStatusNoMemory;
    }
    return 0;
}

/// NtQueryKey(KeyNameInformation) of an open key into `out` as UTF-16 (the units the
/// kernel wrote: no NUL, no conversion). Returns the raw NTSTATUS, 0 on success; on ANY
/// failure `out` is left EMPTY, so a half name is never stored or compared. Failures:
/// the import is missing, a non-zero status, a length that is zero, odd or past the
/// buffer (kStatusNameMalformed, a local sentinel: the kernel's own 0xC0000023 stays
/// 0xC0000023), an allocation failure. A name past the stack buffer (4096 bytes
/// including the 4-byte header, so about 4092 bytes of name, 2046 UTF-16 units, fit one
/// call) is answered once more into a worker-local heap buffer sized from the length
/// the kernel reported (STATUS_BUFFER_OVERFLOW carries it), up to kMaxKeyNameInfoBytes;
/// past that cap the RAW 0x80000005 is returned. A second overflow whose reported size
/// is within the cap means the name changed length between the two calls
/// (kStatusNameUnstable: undecided, the next verification re-reads). noexcept with an
/// internal catch: this runs on the probe worker for EVERY establishment and re-arm, so
/// nothing in it may turn into WorkerThrew; the heap allocation sits inside the try.
///
/// Shape copied from the registry plugin's query_key_name() (agents/plugins/registry/
/// src/registry_win.cpp; not linked into agent-core), with these stated differences:
/// the raw NTSTATUS is kept (the verdict needs 0xC0000425 and 0x80000005 apart from the
/// rest; the plugin folds them to a Win32 code), the name stays UTF-16 (the compare is exact
/// on units, so there is no lossy conversion that a lone-surrogate or NUL check would have
/// to guard, and refusing such a name here would let a renamed ancestor that carries one
/// read as undecided and hide the move), the overflow is retried, and ntdll is resolved here.
[[nodiscard]] LONG query_key_name_w(HKEY key, std::wstring& out) noexcept {
    out.clear();
    static const NtQueryKeyFn fn = []() noexcept -> NtQueryKeyFn {
        const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        if (ntdll == nullptr)
            return nullptr;
        return reinterpret_cast<NtQueryKeyFn>(
            reinterpret_cast<void*>(::GetProcAddress(ntdll, "NtQueryKey")));
    }();
    if (fn == nullptr)
        return kStatusProcNotFound; // fail closed: undecided
    alignas(8) unsigned char buf[4096];
    ULONG got = 0;
    const LONG status =
        fn(reinterpret_cast<HANDLE>(key), kKeyNameInformation, buf, sizeof buf, &got);
    if (status == 0)
        return parse_key_name_info(buf, sizeof buf, out);
    if (status != kStatusBufferOverflow)
        return status;
    // Overflow: `got` is the size the kernel needs (header included). One that does not exceed
    // what was offered contradicts the status; a size of zero is the same lie.
    if (got <= sizeof buf)
        return kStatusNameMalformed;
    if (got > kMaxKeyNameInfoBytes)
        return status; // the raw 0x80000005: a name past the cap
    std::vector<unsigned char> heap;
    try {
        heap.resize(got);
    } catch (...) { // std::bad_alloc (or length_error): no memory for the retry
        return kStatusNoMemory;
    }
    ULONG got2 = 0;
    const LONG status2 = fn(reinterpret_cast<HANDLE>(key), kKeyNameInformation, heap.data(),
                            static_cast<ULONG>(heap.size()), &got2);
    if (status2 == 0)
        return parse_key_name_info(heap.data(), heap.size(), out);
    if (status2 == kStatusBufferOverflow)
        return got2 > kMaxKeyNameInfoBytes ? status2 : kStatusNameUnstable;
    return status2;
}

// The three fault reasons of the name verdicts (static strings: a registry path never
// appears in a reason or a log line), the path-level verdict's own, and the strike reason of
// #7877 item 32 (the third consecutive undecided verification result).
constexpr const char* kReasonKeyMoved = "registry watch key moved from its path";
constexpr const char* kReasonRepointed = "registry watch path re-pointed to another key";
constexpr const char* kReasonHiveUnloaded = "registry watch hive unloaded";
constexpr const char* kReasonPathLost = "registry watch key renamed or replaced";
constexpr const char* kReasonUnverifiable = "registry watch unverifiable";

// The classifier header carries its own signed-32-bit copies of the three statuses it
// distinguishes (it names no Windows type); they must be the values above.
static_assert(registry_verdict::kNtBufferOverflow == kStatusBufferOverflow);
static_assert(registry_verdict::kNtKeyDeleted == kStatusKeyDeleted);
static_assert(registry_verdict::kNtHiveUnloaded == kStatusHiveUnloaded);

/// The private pool + its callback environment, shared by lease: the mechanism
/// holds one reference for its started lifetime, every probe worker that must
/// call CreateThreadpoolWait(&env) holds another for the duration of its call
/// and of the (unarmed) wait it produced. The pool is therefore closed by
/// whichever holder is last - normally stop(), otherwise a probe worker that was
/// still parked when the mechanism stopped (the F3-counted orphan case).
struct PoolCore {
    PTP_POOL pool{nullptr};
    TP_CALLBACK_ENVIRON env{};
    PoolCore() = default;
    PoolCore(const PoolCore&) = delete;
    PoolCore& operator=(const PoolCore&) = delete;
    ~PoolCore() {
        if (pool) {
            ::DestroyThreadpoolEnvironment(&env);
            ::CloseThreadpool(pool);
        }
    }
};

enum class WatchMode { Target, Ancestor };

/// Pending-operation state of one watch - INDEPENDENT of its health (a watch
/// can be Faulted with a retry in flight, or healthy with a re-arm pending).
enum class ProbeState : std::uint8_t {
    Idle,     ///< nothing outstanding; `armed` says whether a notify is live
    Pending,  ///< a probe is reserved or in flight (call engaged once published)
    Deferred, ///< a probe will be relaunched at next_retry_at (`armed` can stay true, see RegWatch)
};

// The watch's handles live in two reference-counted sets (#9604). Each is filled once on the probe
// worker and never edited after it is published: the watch holds one reference, a held check or a
// verification worker may hold another, and a replacement swaps the whole set. The handles close
// when the last reference drops, which is never under mu_. A registration call on a held handle is
// the one use of a published set, and it changes no member.

/// The target's (or, for an Ancestor watch, the shelter's) notify handle and the event it signals.
/// Declaration order is the destruction-order pin: the key closes first, then the event.
struct TargetSet {
    detail::EventHandle event;
    RegKeyHandle key;
};

/// One armed ancestor node. Its one handle carries TWO registrations with the same filter and
/// subtree flag: first on `fired` (this node's own event), then on the chain's shared event. The
/// shared event wakes the sweeper; a zero-timeout poll of `fired` names the node that changed, so
/// a held check registers again only on nodes whose registrations completed (a second call while
/// one is pending adds a wait that is released only when the handle closes).
struct ChainNode {
    detail::EventHandle fired; ///< declared first: destroyed after the key that signals it
    RegKeyHandle key;          ///< never a predefined root
};

/// An installed ancestor chain: the shared event and the armed nodes, c1 first.
struct ChainSet {
    detail::EventHandle
        event; ///< the one auto-reset event every node's second registration signals
    std::vector<std::shared_ptr<ChainNode>> nodes; ///< destroyed before `event`
};

/// What one detached probe produced. Every OS resource it opened is owned here
/// (RAII), so a discarded result closes itself on whichever thread drops it -
/// never under mu_ by construction of the call sites. `core` is declared FIRST
/// so it is destroyed LAST, after `wait` (a TP_WAIT must be closed before its
/// pool). nothrow-move by construction (launch() static_asserts it).
struct ProbeResult {
    std::shared_ptr<PoolCore> core;
    TpWaitHandle wait; ///< created (never armed) only for an initial establishment
    detail::EventHandle event; ///< the per-probe auto-reset event the notify is bound to; empty
                               ///< for a verification, which registers none (#9604)
    RegKeyHandle key;          ///< target (Target mode) or nearest ancestor (Ancestor mode); null
                               ///< only for a verification's root outcome (see probe_once). A
                               ///< notification is registered on it only when `armed`
    /// `event` and `key` of an ARMED result, moved here by operator() as the set the commit
    /// installs; null for every verification, which keeps its handle in `key` until disposal.
    std::shared_ptr<TargetSet> target;
    /// The ancestor event chain this probe armed (#7877 R3 PR-A), written only by arm_chain and
    /// only for a job built with `want_chain`; null otherwise (and for a root-held or too-deep
    /// result). DECLARATION ORDER IS THE DESTRUCTION-ORDER PIN: the members run in reverse, so the
    /// chain set closes first (its node keys, then its events), then the (never armed) chain wait,
    /// then the target's own handles and wait, and `core` last (a TP_WAIT must be closed before
    /// its pool; keys before the event they signal, so a retired registration signals an event
    /// nobody waits on).
    TpWaitHandle chain_wait; ///< created never armed, only when `create_chain_wait`
    std::shared_ptr<ChainSet> chain_set;
    WatchMode mode{WatchMode::Target};
    bool ok{false};
    DWORD err{0};
    const char* stage{""}; ///< which step failed, for the log / fault reason
    /// True when a change notification is registered on `key` against `event`. Written only by
    /// probe_once, directly after a successful RegNotifyChangeKeyValue, so it is false for every
    /// verification result (a verification opens, reads the name and closes; #9604). commit_locked
    /// refuses a result without it: installing an unarmed handle would leave the watch deaf.
    bool armed{false};
    /// Canonical names (#7877 item 31, R1), captured on the worker after the fresh step
    /// whatever its outcome, never under a lock. `key_name` is the fresh key the probe
    /// opened (captured only when `ok`), `held_name` the watch's HELD handle, read through
    /// the job's reference to the watch's target set (captured on every exit path that returns
    /// a result, including a failed fresh open; a `probe_hook` throw unwinds before any
    /// capture and yields no result, so the verdict is then undecided). A held check
    /// (HeldVerifyJob) fills the held fields only. `*_status` is the raw
    /// NTSTATUS (0 = the name is valid; on any other value the name is empty), `*_queried`
    /// says a query was attempted at all.
    /// `held_queried` is false for an establishment, a re-arm and a root-key (empty subkey)
    /// watch. Plain strings, nothrow-moved like the handles.
    std::wstring key_name;
    LONG key_name_status{0};
    bool key_name_queried{false};
    std::wstring held_name;
    LONG held_name_status{0};
    bool held_queried{false};
    /// Commit-capture confirmation (#7877 item 31, R1): set by the worker on an `ok` Target
    /// result of a job that ran the confirming read (ProbeJob::confirm_commit: the check was
    /// on at launch and the job is not a verification) when that second by-path read of the
    /// key's name did not agree with the first, or could not be made. `ok` stays true (a
    /// caller still waiting in watch() must not see an establishment failure): the COMMIT
    /// sites refuse to accept such a result and defer the watch on the admission schedule
    /// instead (defer_commit_unconfirmed_locked). Never set for a verification job (its
    /// result is judged) nor when the check was off at launch (no second read is made then).
    /// A verification result that a concurrent fire converted into the re-arm carries no
    /// confirmation and no notification; resolve_probe_locked retries that one instead of
    /// committing it.
    bool commit_unconfirmed{false};
    /// Ancestor-walk evidence (#7877 item 33, Registry R2; written for EVERY probe, read only by
    /// the commit and the verification verdict): `walk_refused` counts the ancestor opens of the
    /// walk that failed with anything but "absent" (saturating at 255), `walk_refused_err` is the
    /// Win32 error of the last of them (a code, never a path), `walk_reached_root` says the walk
    /// ended at the hive root itself. Scalars only, so a result stays nothrow-move and a probe
    /// allocates nothing for them. All zero for a Target result.
    std::uint8_t walk_refused{0};
    bool walk_reached_root{false};
    DWORD walk_refused_err{0};
    /// The chain's scalars (#7877 R3 PR-A). `held_components` is written by probe_once at each
    /// `ok` return (the component count of the key the result holds, saturating at 65; zero for a
    /// root-held or root-outcome result); everything below it is written only by arm_chain, which
    /// never touches `ok`, `err`, `stage` or `key`. `chain_cause` is the FIRST degrade arm_chain
    /// recorded, `off` when none (the install derives complete, root and no_wait from it, 6.2).
    std::uint8_t held_components{0};
    std::uint64_t chain_armed_mask{0}; ///< bit k-1 set: node k (c1 = node 1) is armed
    std::uint8_t chain_nodes{0};       ///< the number of armed nodes (== chain_set->nodes.size())
    registry_chain::ChainResult chain_result{registry_chain::ChainResult::NotAttempted};
    registry_chain::ChainCause chain_cause{registry_chain::ChainCause::off};
    /// The Win32 status of the first degrade. The chain_observable refinement at the end of the arm
    /// replaces `chain_cause`, but not this code (it stays that of the first degrade, or 0).
    DWORD chain_err{0};
    /// A held check's answer (written only by HeldVerifyJob): bit i = the i-th node of the chain
    /// set. `held_fired` are the nodes whose own event was signalled, `held_registered` those of
    /// them registered again on both events.
    std::uint64_t held_fired{0};
    std::uint64_t held_registered{0};
};
static_assert(std::is_nothrow_move_constructible_v<ProbeResult>);

/// True when `r` is a result whose name a commit would record and whose name is worth a second
/// read: a Target result of a non-root watch whose first name read succeeded. (An Ancestor
/// commit is not confirmed: the name of a shelter guards nothing against a rename-and-recreate of
/// the TARGET, and confirming one would take a second by-path open, one more open on the
/// sibling-churn path and one more audit event on an audited key. A poisoned name is caught by a
/// later completed verification, with no wall-clock bound. A failed first read records nothing to
/// confirm.) resolve_probe_locked also asks it of a fire-converted verification's result, only to
/// decide whether that retry counts as a confirmation retry.
[[nodiscard]] bool name_worth_confirming(const ProbeResult& r, bool non_root) noexcept {
    return non_root && r.ok && r.mode == WatchMode::Target && r.key_name_queried &&
           r.key_name_status == 0;
}

class WindowsRegistryMechanism;
struct RegWatch;
void CALLBACK reg_on_wait_cb(PTP_CALLBACK_INSTANCE, PVOID ctx, PTP_WAIT, TP_WAIT_RESULT);
void CALLBACK reg_on_chain_wait_cb(PTP_CALLBACK_INSTANCE, PVOID ctx, PTP_WAIT, TP_WAIT_RESULT);

using ProbeHook = std::function<void(std::string_view subkey)>;
/// Test seam: see RegistryMechanismTestControls::name_hook.
using NameHook = decltype(RegistryMechanismTestControls::name_hook);

/// One name query on a worker: the test hook (if any), then the real query, all inside try/catch.
/// A capture failure is a status with an empty name, never a failed establishment and never
/// WorkerThrew. The hook runs IMMEDIATELY before the query so a test can land a rename between an
/// open (or a re-registration) and the query.
void capture_key_name(const NameHook* hook, const std::string& subkey, HKEY key, bool held,
                      std::wstring& name, LONG& status, bool& queried) noexcept {
    queried = true;
    name.clear();
    status = kStatusNoMemory; // what a throw below leaves behind
    try {
        if (hook && *hook) {
            if (auto injected = (*hook)(subkey, held)) {
                status = static_cast<LONG>(injected->first);
                if (status == 0)
                    name = std::move(injected->second);
                return;
            }
        }
        status = query_key_name_w(key, name);
    } catch (...) {
        status = kStatusNoMemory;
        name.clear();
    }
}

/// The detached probe: reconcile()'s old body minus the final SetThreadpoolWait,
/// run on a counted worker off every lock. An arming probe owns its own
/// auto-reset event (a verification creates no target event), and an initial
/// establishment also creates the (unarmed) TP_WAIT - so nothing
/// that can block, and no allocation of a pool object, happens on the control
/// path. `wait_ctx` is an opaque RegWatch* handed to CreateThreadpoolWait and
/// NEVER dereferenced here (the watch may already be retired by the time this
/// runs; an uncommitted wait is never armed, so that context is never used).
///
/// `held_target` (#7877 item 31, R1; #9604) is a second reference to the watch's target set,
/// handed to a by-path VERIFICATION job only (null for an establishment, a re-arm, or a watch
/// with no held name to read). The sweeper copies it under mu_ and operator() moves it into a
/// local FIRST, so every exit of the call - a return or an exception, including a probe_hook
/// throw that unwinds before any query - drops it on the worker, off every lock, inside the
/// F3-counted call. A job that is never launched hands it to SweepWork::old_targets
/// (reconcile_probe_launches_locked); a refused launch hands the job back to run_off_lock,
/// which drops it off-lock. The reference keeps the handle open while the worker reads it, so
/// a watch retired or re-armed meanwhile cannot leave the worker with a recycled handle value.
struct ProbeJob {
    HKEY root{nullptr};
    std::wstring subkey_w; ///< pre-widened on the launching thread
    std::string subkey;
    std::shared_ptr<PoolCore> core;
    void* wait_ctx{nullptr};
    bool create_wait{false};
    std::shared_ptr<const ProbeHook> hook; ///< test seam; may be null
    std::chrono::milliseconds traversal_budget{kRegProbeTraversalBudget};
    std::shared_ptr<const NameHook> name_hook; ///< test seam; may be null
    std::shared_ptr<const TargetSet> held_target; ///< see the struct doc; null unless verifying
    /// Run the commit-capture confirmation (confirm_fresh_name): the path-verification check
    /// was ON when this job was launched (`path_verify_interval() > 0`) and the job is not a
    /// verification (`!w.verify_probe`). Fixed at launch under mu_, so a test that raises the
    /// interval after establishment does not change what an in-flight job does. With the check
    /// off nothing ever compares a recorded name, so the confirming read (a second by-path
    /// open, an audit event on a SACL'd key) is not made: the cost of a default agent stays
    /// one NtQueryKey on the already-open handle per establishment or re-arm.
    bool confirm_commit{false};
    /// This job is a path verification (`w.verify_probe` at launch), periodic or event, with or
    /// without a held reference (a root-held shelter has none). A
    /// verification is judged, never committed: it registers no notification on the target or
    /// shelter handle it opens (probe_once; that handle's first registration is what writes a
    /// Security-log event under Registry auditing, #9604) and it never runs the confirming read.
    /// The ancestor chain nodes of a job built with `want_chain` are still registered.
    bool is_verification{false};
    /// The ancestor event chain (#7877 R3 PR-A), the LAST four members, in this order: positional
    /// brace-initialised at the three construction sites, where an omitted trailing member would
    /// value-initialise to `false` SILENTLY (the lexical gate counts the initialisers).
    /// `want_chain` asks arm_chain to run after a successful probe (the mechanism's one predicate,
    /// want_chain_locked, decides it at each site; true for every watch with a positive
    /// verification interval, the seed being TRUE); `create_chain_wait` asks it to create the
    /// chain's (never armed) TP_WAIT;
    /// `chain_budget` is the wall-clock budget of one arm; `chain_hook` is the test seam (may be
    /// null).
    bool want_chain{false};
    bool create_chain_wait{false};
    std::chrono::milliseconds chain_budget{registry_chain::kRegChainTraversalBudget};
    std::shared_ptr<const RegistryChainHook> chain_hook;

    /// The chain hook's answer for `stage`: the injected non-zero status, or nullopt to run the
    /// real step (no hook installed, the hook declined, or it answered 0, which cannot stand in
    /// for a handle). A throw from the hook propagates to arm_chain's own catch.
    [[nodiscard]] std::optional<long> chain_inject(RegistryChainStage stage,
                                                   std::size_t level) const {
        if (!chain_hook || !*chain_hook)
            return std::nullopt;
        const std::optional<long> code = (*chain_hook)(stage, level);
        if (!code || *code == 0)
            return std::nullopt;
        return code;
    }

    /// The ancestor event chain's arm (#7877 R3 PR-A), run on the detached worker after a
    /// successful probe_once of a job built with `want_chain`. For a key of K components it opens
    /// each CONFIGURED prefix c1 .. c(K-1) (the ancestors of the held key; the held key's own
    /// handle already carries the NAME filter) and registers a non-recursive NAME-only
    /// notification twice on the node's one handle, on the node's own event and then on the ONE
    /// chain event (ChainNode says why), node 1 first. A node that cannot be opened or
    /// registered is unarmed with a cause and the walk goes on; nothing here ever fails the probe:
    /// `ok`, `err`, `stage` and `key` are decided before this runs and are not touched (the
    /// lexical gate pins that), every failure is a degrade, and the catch-all makes the whole body
    /// noexcept. Every node handle is an owned RegKeyHandle, so a node that is not kept closes
    /// through RegKeyHandle::reset (the file's one RegCloseKey, which never closes a predefined
    /// handle) and a node is never the predefined root (the zero guard, the loop from component
    /// one and the is_predefined_hkey refusal). The path is the configured one: for an Ancestor
    /// result the held path is a prefix of `subkey_w`, so the first held_components - 1 cuts of
    /// `subkey_w` are the same nodes.
    ///
    /// Defined here, once and inline, ahead of its one use: the lexical gate reads the first
    /// occurrence of this header, so a forward declaration would make it read the wrong body.
    void arm_chain(ProbeResult& r) noexcept {
        r.chain_result = registry_chain::ChainResult::Attempted; // FIRST: whatever fails below
        // The zero guard precedes every reservation: a root-held or root-outcome result has no
        // ancestor, and held_components - 1 on a zero uint8_t would wrap before the reserve.
        if (r.held_components == 0) {
            r.chain_cause = registry_chain::ChainCause::root;
            return;
        }
        if (r.held_components > registry_chain::kRegChainMaxDepth) {
            r.chain_cause = registry_chain::ChainCause::too_deep; // saturated at 65: no node
            return;
        }
        // Keeps the FIRST cause recorded; the final refinement below may replace it.
        const auto degrade = [&r](registry_chain::ChainCause cause, DWORD code) noexcept {
            if (!registry_chain::is_partial(r.chain_cause)) {
                r.chain_cause = cause;
                r.chain_err = code;
            }
        };
        try {
            const auto last = static_cast<std::uint8_t>(r.held_components - 1); // nodes 1 .. last
            if (const auto inj = chain_inject(RegistryChainStage::reserve, 0)) {
                degrade(registry_chain::ChainCause::exhausted, static_cast<DWORD>(*inj));
                return;
            }
            r.chain_set = std::make_shared<ChainSet>();
            r.chain_set->nodes.reserve(last); // after this a per-node push_back cannot throw
            if (last == 0)
                return; // a one-component key has no ancestor: a complete chain of no node needs
                        // no event and no wait (the install adopts an empty chain)
            if (const auto inj = chain_inject(RegistryChainStage::event, 0)) {
                degrade(registry_chain::ChainCause::exhausted, static_cast<DWORD>(*inj));
                return;
            }
            r.chain_set->event.reset(::CreateEventW(nullptr, FALSE, FALSE, nullptr)); // auto-reset
            if (!r.chain_set->event) {
                degrade(registry_chain::ChainCause::exhausted, ::GetLastError());
                return;
            }
            if (create_chain_wait) {
                if (const auto inj = chain_inject(RegistryChainStage::wait, 0)) {
                    degrade(registry_chain::ChainCause::no_wait, static_cast<DWORD>(*inj));
                } else {
                    r.chain_wait.reset(
                        ::CreateThreadpoolWait(&reg_on_chain_wait_cb, wait_ctx, &core->env));
                    if (!r.chain_wait)
                        degrade(registry_chain::ChainCause::no_wait, ::GetLastError());
                }
            }
            std::wstring path = subkey_w; // ONE mutable copy: the k-th separator cut is node k
            const auto t0 = Clock::now();
            bool cut_short = false;
            for (std::uint8_t k = 1; k <= last; ++k) {
                if (Clock::now() - t0 > chain_budget) {
                    degrade(registry_chain::ChainCause::budget, ERROR_TIMEOUT);
                    cut_short = true;
                    break;
                }
                const std::size_t cut = registry_chain::prefix_end(subkey_w, k);
                if (cut == registry_chain::kPrefixNone) { // fewer separators than counted
                    degrade(registry_chain::ChainCause::exhausted, ERROR_INVALID_DATA);
                    cut_short = true;
                    break;
                }
                // An EMPTY prefix (a key that starts with a backslash: cut 0) or a prefix that
                // ends in a separator (a doubled one) is never opened: RegOpenKeyExW(root, L"")
                // returns the predefined root, whose open completes every notification pending on
                // it (see held_is_hive_root and probe_once's walk). A degrade like any other: the
                // first cause stays, the nodes before this cut stay armed, and the cause is
                // partial and permanent (`denied` is not transient: the path causes it), so no
                // prompt repair is pulled forward for it.
                if (!registry_chain::prefix_cut_usable(subkey_w, cut)) {
                    degrade(registry_chain::ChainCause::denied, ERROR_INVALID_NAME);
                    cut_short = true;
                    break;
                }
                path[cut] = L'\0'; // RegOpenKeyExW reads to the NUL: the prefix, not the full path
                HKEY h = nullptr;
                LONG orc = ERROR_SUCCESS;
                if (const auto inj = chain_inject(RegistryChainStage::open, k))
                    orc = static_cast<LONG>(*inj); // injected: no real open, no handle
                else
                    orc = ::RegOpenKeyExW(root, path.c_str(), 0, KEY_NOTIFY, &h);
                path[cut] = L'\\';
                RegKeyHandle node; // closes on every exit of this iteration unless it is kept
                if (orc == ERROR_SUCCESS)
                    node.reset(h);
                if (orc != ERROR_SUCCESS) {
                    if (orc == ERROR_NO_SYSTEM_RESOURCES || orc == ERROR_NOT_ENOUGH_MEMORY) {
                        degrade(registry_chain::ChainCause::exhausted, static_cast<DWORD>(orc));
                        cut_short = true;
                        break;
                    }
                    degrade(orc == ERROR_FILE_NOT_FOUND || orc == ERROR_PATH_NOT_FOUND
                                ? registry_chain::ChainCause::vanished
                                : registry_chain::ChainCause::denied,
                            static_cast<DWORD>(orc));
                    continue;
                }
                if (is_predefined_hkey(node.get())) { // unreachable at one component or more
                    degrade(registry_chain::ChainCause::denied, ERROR_INVALID_HANDLE);
                    continue; // reset() never closes a predefined handle
                }
                auto armed = std::make_shared<ChainNode>(); // a throw: the catch below degrades
                armed->fired.reset(::CreateEventW(nullptr, FALSE, FALSE, nullptr)); // auto-reset
                if (!armed->fired) {
                    degrade(registry_chain::ChainCause::exhausted, ::GetLastError());
                    cut_short = true;
                    break;
                }
                armed->key = std::move(node);
                LONG nrc = ERROR_SUCCESS;
                if (const auto inj = chain_inject(RegistryChainStage::notify, k)) {
                    nrc = static_cast<LONG>(*inj); // injected: no real registration
                } else {
                    // The node's own event FIRST, then the shared one (ChainNode).
                    nrc = ::RegNotifyChangeKeyValue(armed->key.get(), FALSE,
                                                    REG_NOTIFY_CHANGE_NAME |
                                                        REG_NOTIFY_THREAD_AGNOSTIC,
                                                    armed->fired.get(), TRUE /*async*/);
                    if (nrc == ERROR_SUCCESS)
                        nrc = ::RegNotifyChangeKeyValue(armed->key.get(), FALSE,
                                                        REG_NOTIFY_CHANGE_NAME |
                                                            REG_NOTIFY_THREAD_AGNOSTIC,
                                                        r.chain_set->event.get(), TRUE /*async*/);
                }
                if (nrc != ERROR_SUCCESS) { // the node closes again, never kept
                    const bool resources =
                        nrc == ERROR_NO_SYSTEM_RESOURCES || nrc == ERROR_NOT_ENOUGH_MEMORY;
                    degrade(resources ? registry_chain::ChainCause::exhausted
                                      : registry_chain::ChainCause::notify_failed,
                            static_cast<DWORD>(nrc));
                    if (resources) {
                        cut_short = true;
                        break;
                    }
                    continue;
                }
                r.chain_set->nodes.push_back(std::move(armed)); // reserved above: cannot throw
                r.chain_armed_mask |= std::uint64_t{1} << (k - 1);
            }
            r.chain_nodes = static_cast<std::uint8_t>(r.chain_set->nodes.size());
            if (!cut_short) {
                // A node with no armed neighbour above it is invisible to the chain: name it.
                const auto obs = registry_chain::chain_observable(r.chain_armed_mask, last);
                if (!obs.observable)
                    r.chain_cause = obs.cause;
            }
        } catch (...) { // bad_alloc, a throwing hook: some nodes may be armed, the rest are not
            r.chain_nodes = r.chain_set ? static_cast<std::uint8_t>(r.chain_set->nodes.size())
                                        : std::uint8_t{0};
            // A throw is a degrade like any other: the FIRST cause recorded stays, with its own
            // status. A wait that could not be created (no_wait) followed by a throw at the path
            // copy keeps no_wait and its error code; only an arm with no cause yet becomes
            // exhausted, and then with the memory status a bad_alloc stands for.
            degrade(registry_chain::ChainCause::exhausted, ERROR_NOT_ENOUGH_MEMORY);
        }
    }

    ProbeResult operator()() {
        const auto held = std::move(held_target); // FIRST: every exit below drops it, here
        ProbeResult r;
        r.core = core;
        probe_once(r); // the body below: nine early returns, each leaving `r` as it stood
        // The ancestor event chain, only for a job that asked for it and only after the probe
        // SUCCEEDED: arm_chain degrades, never fails, and writes only the chain fields.
        if (want_chain && r.ok)
            arm_chain(r);
        // Names, AFTER the fresh step whatever its outcome (the held query must run on the
        // failure paths too: a deny-ACE re-creation fails the fresh open yet moves the
        // held name) and fresh BEFORE held, so a held name is never older than the fresh
        // one: a delete-plus-case-variant-recreate between the two queries then answers
        // STATUS_KEY_DELETED on the held side instead of a case-only mismatch.
        // Only a result that holds a key has a fresh name to read: a verification's root outcome
        // (ok, no key) is never name-queried, so `key_name_queried` stays false by code and the
        // name_hook seam cannot inject a name for a result that has nothing to name.
        if (r.ok && r.key)
            capture_name(r.key.get(), /*held=*/false, r.key_name, r.key_name_status,
                         r.key_name_queried);
        if (held)
            capture_name(held->key.get(), /*held=*/true, r.held_name, r.held_name_status,
                         r.held_queried);
        // A result that may be COMMITTED (not a judged verification) names the key the watch
        // will hold for its life, so, with the check on, the name just read must be right.
        // See confirm_fresh_name. With the check off (or for a verification, with or without
        // a held reference) this read is not made.
        if (confirm_commit && !is_verification && !held &&
            name_worth_confirming(r, !subkey.empty()))
            r.commit_unconfirmed = !confirm_fresh_name(r.key_name);
        // An armed result's handle and event become the set the commit installs, allocated here
        // so that nothing is allocated under mu_ for it. A throw leaves `r` owning both.
        if (r.armed) {
            auto set = std::make_shared<TargetSet>();
            set->event = std::move(r.event);
            set->key = std::move(r.key);
            r.target = std::move(set);
        }
        return r; // `held` drops here, on the worker
    }

    /// The commit-capture confirmation (#7877 item 31, R1). The fresh handle was opened and
    /// armed BEFORE its name was read, so a rename of an ancestor (with the path re-created)
    /// landing between the open and the read would record the MOVED name as the committed one
    /// while the handle follows the renamed tree: held == committed for ever, and every later
    /// verification would call that healthy. This reads the path's name once more, by a SECOND
    /// by-path open (KEY_NOTIFY, never notify-armed, never stored in the result, closed by RAII
    /// on every exit, no lock held) and accepts the commit only when it names the same key:
    /// true when the second read agrees with `first`; false when the second open is refused or
    /// fails, the second read is not a clean name, or the names differ (the path moved or was
    /// re-created between the open and the read, or is being flipped right now).
    ///
    /// Order for the name_hook seam: the fresh read, then THIS read (`held == false` both
    /// times). The hook for this read runs BEFORE its by-path open, so a test parked here
    /// lands a change after the first read and before the second open; a hook that returns a
    /// value supplies the second name and skips the open (a refused open is not modelled).
    /// The window is not removed, only narrowed to a flip between the two back-to-back reads,
    /// which the next verification then catches. A false answer is never a fault by itself: the
    /// commit sites retry on the admission schedule (defer_commit_unconfirmed_locked), and the
    /// ordinary grace reports a watch that stays unestablished. Runs only when
    /// `confirm_commit` (the check was on at launch, the job is not a verification).
    /// noexcept: every step is a noexcept call or sits in the try.
    [[nodiscard]] bool confirm_fresh_name(const std::wstring& first) const noexcept {
        try {
            if (name_hook && *name_hook) {
                if (auto injected = (*name_hook)(subkey, /*held=*/false))
                    return injected->first == 0 && injected->second == first;
            }
            HKEY h = nullptr;
            if (::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h) != ERROR_SUCCESS)
                return false;
            RegKeyHandle second; // closes on every exit below
            second.reset(h);
            std::wstring name;
            if (query_key_name_w(second.get(), name) != 0)
                return false;
            return name == first;
        } catch (...) { // a throwing hook or a failed copy: not confirmed
            return false;
        }
    }

    /// capture_key_name with this job's hook and subkey.
    void capture_name(HKEY key, bool held, std::wstring& name, LONG& status,
                      bool& queried) const noexcept {
        capture_key_name(name_hook.get(), subkey, key, held, name, status, queried);
    }

    /// Today's probe body (the original operator()), unchanged apart from taking `r`.
    void probe_once(ProbeResult& r) {
        if (hook && *hook)
            (*hook)(subkey); // test seam: may park (a "hung hive") or throw
        // A verification registers nothing (#9604), so it has no use for a target event: only an
        // arming probe creates one. An unarmed result never reaches the target install
        // (commit_locked refuses it before it reads `event`).
        if (!is_verification) {
            r.event.reset(::CreateEventW(nullptr, FALSE, FALSE, nullptr)); // auto-reset
            if (!r.event) {
                r.err = ::GetLastError();
                r.stage = "CreateEventW";
                return;
            }
        }
        // A verification is launched only for a committed watch, which holds its wait already,
        // so `create_wait` is false for it.
        if (create_wait) {
            r.wait.reset(::CreateThreadpoolWait(&reg_on_wait_cb, wait_ctx, &core->env));
            if (!r.wait) {
                r.err = ::GetLastError();
                r.stage = "CreateThreadpoolWait";
                return;
            }
        }
        // Prefer the target key. KEY_NOTIFY is all RegNotifyChangeKeyValue needs
        // (the value read is Guardian's, on its own handle). REG_NOTIFY_THREAD_
        // AGNOSTIC is a dwNotifyFilter bit (3rd arg), NOT the fAsynchronous flag
        // (5th) - it must be OR'd into the filter or it is silently dropped and
        // the notification dies with this very worker thread, which exits as soon
        // as it returns.
        HKEY h = nullptr;
        const LONG trc = ::RegOpenKeyExW(root, subkey_w.c_str(), 0, KEY_NOTIFY, &h);
        if (trc == ERROR_SUCCESS) {
            r.key.reset(h);
            // A verification registers nothing (#9604): the handle is read for its name and
            // closed. A key that would refuse a notification is therefore seen only by the next
            // job that arms it, not by a verification.
            if (!is_verification) {
                const LONG nrc = ::RegNotifyChangeKeyValue(
                    r.key.get(), FALSE, kNotifyFilter | REG_NOTIFY_THREAD_AGNOSTIC, r.event.get(),
                    TRUE /*async*/);
                if (nrc != ERROR_SUCCESS) {
                    // The key EXISTS and refused a notify: that is a backend failure to be
                    // reported and retried, never a fall-back to the ancestor watch (which
                    // would leave an existing key silently unobserved - UP-2).
                    r.key.reset();
                    r.err = static_cast<DWORD>(nrc);
                    r.stage = "RegNotifyChangeKeyValue(target)";
                    return;
                }
                r.armed = true;
            }
            r.mode = WatchMode::Target;
            r.ok = true;
            r.held_components = registry_chain::held_components(subkey_w); // the wide count
            return;
        }
        if (trc != ERROR_FILE_NOT_FOUND && trc != ERROR_PATH_NOT_FOUND) {
            // Same rule for the open: only ABSENCE means "watch the ancestor for its
            // creation". Access denied, a locked hive, or any other refusal on an
            // existing key is a Faulted watch on the backend ladder, so the operator
            // sees a deaf key instead of a healthy one (UP-2; the pre-PR-B1 code
            // fell through here too).
            r.err = static_cast<DWORD>(trc);
            r.stage = "RegOpenKeyExW(target, KEY_NOTIFY)";
            return;
        }
        // Target absent: watch the nearest existing ancestor for its (re)creation.
        // The hive root is always reachable (the walk assigns the predefined handle, it does
        // not open it), so the walk ends. The elapsed budget bounds the WALK (started here,
        // after the target open, so a slow-but-healthy hive is not pushed onto the backend
        // ladder by its target open alone - UP-5); a single blocked OS call is not
        // interruptible and holds its lane slot until it returns (UP-3, documented
        // limit; the pre-PR-B1 code held the whole per-type lock for it instead).
        const auto t0 = Clock::now();
        std::string p = parent_path(subkey);
        for (;;) {
            if (Clock::now() - t0 > traversal_budget) {
                r.err = ERROR_TIMEOUT;
                r.stage = "ancestor walk exceeded its traversal budget";
                return;
            }
            // The verification-only ROOT OUTCOME (#7877 item 33, decision C'). The walk has found
            // nothing but the hive root, a predefined pseudo-handle, and nothing about the root
            // itself needs verifying (a predefined root cannot be renamed or re-pointed): what a
            // verification owes is that every key of the path BELOW it was re-resolved, which the
            // walk has just done. So it answers "the walk reached the root" and returns BEFORE the
            // root is assigned, armed or committed: never opened, closed, duplicated, name-queried
            // or armed here (opening or closing that handle signals every notify pending on it,
            // arming a notify on it would add a pending one; rig, build 26100.2605). `ok` with a
            // null key and no armed event. A verification a fire converted into the re-arm gets
            // this result too and must not be committed: resolve_probe_locked retries it.
            if (p.empty() && is_verification) {
                r.mode = WatchMode::Ancestor;
                r.ok = true;
                r.walk_reached_root = true;
                r.held_components = 0; // no key is held: nothing above it to chain
                return;
            }
            HKEY a = nullptr;
            LONG rc = ERROR_SUCCESS;
            if (p.empty()) {
                // The hive root. RegOpenKeyExW(root, null) returns the predefined value itself
                // (rig, build 26100.2605, round 1 and 2, RESULTS.md) but its OPEN completes every
                // notification pending on that one process-wide pseudo-handle, so opening it here
                // made each root-sheltered watch consume every other's fire. Assign it instead:
                // identical handle, no side effect. It always succeeds, so no refusal evidence.
                a = root;
            } else {
                const std::wstring wp = to_wide(p);
                rc = ::RegOpenKeyExW(root, wp.c_str(), 0, KEY_NOTIFY, &a);
            }
            if (rc == ERROR_SUCCESS) {
                r.key.reset(a);
                if (!is_verification) { // as for the target: a verification registers nothing
                    const LONG nrc = ::RegNotifyChangeKeyValue(
                        r.key.get(), FALSE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC,
                        r.event.get(), TRUE /*async*/);
                    if (nrc != ERROR_SUCCESS) {
                        r.key.reset();
                        r.err = static_cast<DWORD>(nrc);
                        r.stage = "RegNotifyChangeKeyValue(ancestor)";
                        return;
                    }
                    r.armed = true;
                }
                r.mode = WatchMode::Ancestor;
                r.ok = true;
                r.walk_reached_root = p.empty();
                // The shelter's component count, on the narrow path the walk is at (`wp` is
                // local to the else branch above): zero when sheltered on the hive root.
                r.held_components = registry_chain::held_components(p);
                return;
            }
            // Evidence only (no behaviour change): an ancestor that EXISTS but refused the open
            // is not an absent one, and the shelter found above it is then possibly shallower
            // than the path allows (the UP-2 argument above, applied to an ancestor: a
            // pre-existing gap whose fix is a follow-up issue). Counted for every walked level;
            // never a path. It is no longer silent: a commit with refusals counts and warns
            // (ShelterConstrained, at most once per commit), and a
            // verification reproducing the same refusals is decided (A6c), never a strike.
            // A NEW refusal below a working shelter is judged by the verdict table
            // (spark_registry_verdict.hpp, Held::Readable x FAc): a deeper shelter reached
            // through it (FreshDeeper) gets a re-arm (RecommitDeeper, surfaced by the
            // ShelterConstrained warn and counter, not a strike); the same shelter with the
            // refusals already known (Equal + shelter_constrained) is SteadyConstrained; the
            // same shelter with a refusal that was not known at commit, and every other
            // relation, is a strike.
            if (rc != ERROR_FILE_NOT_FOUND && rc != ERROR_PATH_NOT_FOUND) {
                if (r.walk_refused < 255)
                    r.walk_refused = static_cast<std::uint8_t>(r.walk_refused + 1);
                r.walk_refused_err = static_cast<DWORD>(rc);
            }
            p = parent_path(p);
        }
    }
};
static_assert(std::is_nothrow_move_constructible_v<ProbeJob>);

/// The held check (#9604): an event verification answered on the handles the watch already holds.
/// It registers again the chain nodes whose registrations completed, then reads the held target's
/// name once. It opens nothing, closes nothing while the watch still holds the sets, and takes no
/// duplicate. It never sees a RegWatch: it holds a reference to each set, so the handles stay open
/// for as long as it runs, and it moves both into locals first so they drop on the worker. The
/// result is a ProbeResult with only the held fields set; resolve_held_locked judges it, and
/// anything but "same" is followed by the by-path event verification.
struct HeldVerifyJob {
    std::shared_ptr<const TargetSet> target;
    std::shared_ptr<const ChainSet> chain_set; ///< at least one node
    std::string subkey;                        ///< for the name_hook seam
    std::shared_ptr<const NameHook> name_hook; ///< test seam; may be null
    /// Test seam; may be null. Asked at the `notify` stage for each node about to be registered
    /// again, with the node's position (1 = first): a non-zero answer stands for a refused call.
    std::shared_ptr<const RegistryChainHook> chain_hook;

    [[nodiscard]] LONG register_again(const ChainNode& node, HANDLE shared,
                                      std::size_t position) const noexcept {
        try {
            if (chain_hook && *chain_hook) {
                const std::optional<long> code =
                    (*chain_hook)(RegistryChainStage::notify, position);
                if (code && *code != 0)
                    return static_cast<LONG>(*code);
            }
        } catch (...) {
            return ERROR_GEN_FAILURE;
        }
        // The same filter, subtree flag and order as arm_chain: the node's own event first.
        const LONG own = ::RegNotifyChangeKeyValue(
            node.key.get(), FALSE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC,
            node.fired.get(), TRUE /*async*/);
        if (own != ERROR_SUCCESS)
            return own;
        return ::RegNotifyChangeKeyValue(node.key.get(), FALSE,
                                         REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC,
                                         shared, TRUE /*async*/);
    }

    ProbeResult operator()() noexcept {
        const auto held = std::move(target); // FIRST: both references drop on the worker
        const auto set = std::move(chain_set);
        ProbeResult r;
        // Cleared BEFORE the nodes are polled: a change that lands from here on stays signalled
        // and wakes the sweeper once the harvest arms the wait again.
        ::ResetEvent(set->event.get());
        std::uint64_t fired = 0;
        for (std::size_t i = 0; i < set->nodes.size(); ++i)
            if (::WaitForSingleObject(set->nodes[i]->fired.get(), 0) == WAIT_OBJECT_0)
                fired |= std::uint64_t{1} << i;
        r.held_fired = registry_chain::held_reregister_mask(fired, set->nodes.size());
        for (std::size_t i = 0; i < set->nodes.size(); ++i) {
            const std::uint64_t bit = std::uint64_t{1} << i;
            if ((r.held_fired & bit) != 0 &&
                register_again(*set->nodes[i], set->event.get(), i + 1) == ERROR_SUCCESS)
                r.held_registered |= bit;
        }
        // The name is read AFTER the registrations: a change before them is in the name read, a
        // change after them signals. Not read when the answer is already "not same".
        if (r.held_fired != 0 && r.held_registered == r.held_fired)
            capture_key_name(name_hook.get(), subkey, held->key.get(), /*held=*/true, r.held_name,
                             r.held_name_status, r.held_queried);
        return r;
    }
};
static_assert(std::is_nothrow_move_constructible_v<HeldVerifyJob>);

/// One watched registry key. Every field is guarded by the mechanism's mu_
/// EXCEPT that a retired watch (active=false, moved into a DrainJob) is owned
/// by its drain worker, which touches only the OS handles - and only after the
/// callback that could be reading the other fields has been drained.
struct RegWatch {
    std::string spark_key;
    HKEY root{nullptr};
    std::string subkey;
    std::wstring subkey_w;
    // committed live resources
    /// The live notify handle (target in Target mode, ancestor in Ancestor mode) and the
    /// auto-reset event it signals, which `wait` waits on. Null until a commit. Replaced only by
    /// commit_locked and dropped only by drain_watch (or a retire into SweepWork::old_targets).
    std::shared_ptr<const TargetSet> target;
    PTP_WAIT wait{nullptr}; ///< armed at least once => drain before destroy
    /// The installed ancestor event chain (#7877 R3 PR-A), written ONLY by install_chain_locked and
    /// dropped only by drain_watch (or a retire into SweepWork::old_chains). The chain wait is a
    /// raw PTP_WAIT like `wait`, armed by install_chain_locked and again by resolve_held_locked
    /// (on the installed set's shared event), and closed only by drain_watch AFTER its callbacks
    /// drained, before the watch drops the set it could still be waiting on.
    std::shared_ptr<const ChainSet> chain_set;
    PTP_WAIT chain_wait{nullptr};         ///< armed at least once => drain before destroy
    std::uint64_t chain_armed_mask{0};    ///< bit k-1 set: node k is armed
    std::uint8_t chain_nodes{0};          ///< == chain_set->nodes.size()
    /// The held-key component count the installed chain was ARMED for (the replacing result's
    /// `held_components`; zero for a root-held depth or before any install). The KEEP tripwire
    /// measures a kept PARTIAL chain by this, not by `chain_nodes`: a partial chain holds fewer
    /// nodes than its depth calls for by construction (registry_chain::kept_chain_stale).
    std::uint8_t chain_armed_held{0};
    /// Why the installed chain is, or is not, complete (`off` until one is installed: no chain by
    /// design, or never installed). Partial is DERIVED: registry_chain::is_partial(chain_cause).
    registry_chain::ChainCause chain_cause{registry_chain::ChainCause::off};
    /// Set when the ChainPartial warn was claimed; cleared by the install of a complete (or root)
    /// chain, so a partial episode warns once.
    bool chain_partial_warned{false};
    /// The unnamed-watch strike bound (see finish_verify_locked). `unnamed_strike_count` counts the
    /// event verifications of this watch that were turned into a strike because it has no recorded
    /// name; a DECIDED result (periodic or event) does NOT reset it, unlike `unverifiable_streak`.
    /// At the strike limit the watch faults. `unnamed_strike_spent` is set when a strike ladder
    /// faults on a watch whose committed name is empty AND the ladder contained at least one of
    /// those conversions (`unnamed_strike_count > 0`); a ladder of purely genuine undecided results
    /// (for example a fresh name that cannot be read) sets nothing, so it cannot switch the
    /// unnamed-watch strike off. While it is set, a decided event verification of the unnamed
    /// watch settles normally instead of striking again. Both are cleared when a commit records a
    /// NON-empty name (a new RegWatch starts with both clear).
    unsigned unnamed_strike_count{0};
    bool unnamed_strike_spent{false};
    /// Set by install_chain_locked when the pull-forward applies; consumed by
    /// apply_chain_repair_pull_locked once the caller has made its own last_verify_at stamp (a
    /// commit stamps it after the install, so the pull must come after that stamp).
    bool chain_repair_pull_pending{false};
    /// The warn hold-off state (#8848), one slot per StagedWarn::Kind (index warn_index), all under
    /// mu_. `warned_ever` is the explicit never-emitted state (a bit per kind): a default
    /// `time_point{}` stamp means nothing on a recently booted machine (it can sit close to
    /// `now`) and would suppress a first warning. A kind is held off while its bit is set and
    /// `now - last_warn_at[kind]` is under the hold-off. Written by claim_warn, restored by
    /// unclaim_warn; a new RegWatch starts with nothing emitted.
    std::array<Clock::time_point, kWarnKinds> last_warn_at{};
    std::uint8_t warned_ever{0};
    WatchMode mode{WatchMode::Target};
    /// Canonical NT name of `target`'s key (#7877 item 31, R1): the PROBE-TIME name of the
    /// handle commit_locked() installed (captured on the probe worker, moved here at
    /// commit - not an atomic snapshot taken at commit). Set for a Target and an Ancestor
    /// commit alike (`mode` says which key it names); EMPTY when the capture failed, the watch
    /// is a root key (empty subkey) or an Ancestor watch is sheltered on a predefined hive root.
    /// READ by the verification's primary compare (both modes), which is disabled while it is
    /// empty. Replaced only by commit_locked (nothrow move
    /// assignment: commit_locked runs under mu_ and must not allocate for it).
    std::wstring committed_name;
    /// Per-watch "already warned" flags (#7877 item 31, R1), all under mu_ and bounded by the
    /// number of watches. Each is CLAIMED off-lock at log time (claim_warn, with a restore when
    /// the log call throws) and re-armed where the condition it announced ends: a commit that
    /// records a name clears `name_missing_warned`; a verification that decides, and any
    /// accepted commit (#7877 item 32: the episode ends with the old handle), clears
    /// `undecided_warned`. So a blind
    /// watch warns once per blind episode, never once per agent per boot.
    bool name_missing_warned{false};
    bool undecided_warned{false};
    /// Set when the "commit could not be confirmed" warn was claimed; cleared by the next
    /// ACCEPTED commit (commit_locked), so a watch that keeps failing its confirmation warns
    /// once per episode.
    bool commit_unconfirmed_warned{false};
    /// Mechanism-wide unique, never reused (assigned under mu_ from watch_serial_ when the
    /// watch is created). The staged-warn claim compares it, so a new watch that reuses a
    /// retired watch's ADDRESS (and a spark key) cannot take the flag a line staged for the
    /// old one. The engine incarnation cannot serve: it is kNoSparkIncarnation for direct
    /// callers, and it moves forward on adoption of the SAME watch.
    std::uint64_t serial{0};
    /// A notify + wait is currently established. After a Lost verification verdict
    /// it STAYS true while the probe is Deferred for the retry: a callback for the OLD
    /// event can still arrive when the wait is re-pointed at the retry's commit; it
    /// clears `armed` on the fresh watch, emits one Fired and re-arms from Idle, so the
    /// state converges (#7877 item 46).
    bool armed{false};
    bool active{true}; ///< false once retired (unwatch / stop)
    // health (single producer: the sweeper dispatches the edges)
    bool faulted_now{false};
    bool faulted_reported{false};
    const char* fault_reason{""};
    // pending operation
    ProbeState probe{ProbeState::Idle};
    std::uint64_t probe_gen{0}; ///< mechanism-global gen stamped at reservation
    std::optional<DetachedCall<ProbeResult>> call; ///< engaged once a launch is PUBLISHED
    /// Obligation acceptance - grace runs from here and a retry never resets it.
    Clock::time_point accepted_at{};
    Clock::time_point next_retry_at{};
    unsigned backend_attempts{0};
    unsigned admission_attempts{0};
    /// The admission schedule of a VERIFICATION launch (`verify_probe`), apart from
    /// `admission_attempts` so a refused verification never ratchets the backoff of the
    /// arm, re-arm or retry the same watch needs next (a fire converts a verification into
    /// one). Written by defer_admission_locked only while `verify_probe` is set; reset at
    /// every verification that reaches finish_verify_locked, at the two fire conversions
    /// and at every commit. Under mu_.
    unsigned verify_admission_attempts{0};
    bool grace_counted{false};
    bool needs_resync{false};
    std::uint64_t resync_epoch{0};
    /// Periodic path verification (#7836), under mu_ like everything else here.
    /// `last_verify_at` is stamped at every commit and at every verification
    /// start (a due test is `now - last_verify_at >= interval`, never a
    /// precomputed due time, so a shortened interval takes effect at once).
    /// `verify_probe` marks the outstanding probe as a verification of an
    /// ARMED watch rather than an establishment or a re-arm: its result is
    /// judged, never committed. Set only with probe Deferred/Pending. Cleared at
    /// resolution, and earlier when the verification is converted into the re-arm
    /// before its job runs (on_fire's Deferred arm, and refuse_launch_locked for a
    /// launch refused after a fire). A fire that consumes the notification while its
    /// job is Pending leaves it set: resolve_probe_locked() then sees `armed` false,
    /// so the result is neither judged nor committed (it holds no notification,
    /// #9604): an ok result is retried as an ordinary re-arm, a failed one takes the
    /// ordinary backend retry.
    Clock::time_point last_verify_at{};
    bool verify_probe{false};
    /// The held check (#9604), under mu_. `verify_held`: the verification staged or outstanding is
    /// a held check, written at every Deferred staging and consumed at resolution.
    /// `chain_held_barred`: a held check was launched on the installed chain and has not answered
    /// Same, so its per-node registrations are in an unknown state and event verifications go by
    /// path until install_chain_locked adopts a new chain.
    bool verify_held{false};
    bool chain_held_barred{false};
    /// Undecided-verification strike state (#7877 item 32, Registry R2), under mu_.
    /// `unverifiable_streak` counts consecutive verification RESULTS that could not decide (one
    /// per result); the kRegVerifyUnverifiableFaultStreak-th faults the watch. Reset by a
    /// decided result and by every accepted commit. `deleted_excused` is set when a result whose
    /// ONLY indecision was "the held key is deleted" was excused; it is cleared only by
    /// commit_locked (a new handle replenishes the excuse), so a second such answer on the same
    /// handle is a strike. `shelter_constrained` records that the walk which produced the
    /// installed shelter was refused at an ancestor (ProbeResult::walk_refused > 0) and
    /// `shelter_constrained_warned` is its warn flag, claimed when the warn is logged: at
    /// most once per commit. Both are written at every commit (commit_locked resets the flag)
    /// and both are cleared by a clean decided sample (finish_verify_locked), but only a
    /// commit sets `shelter_constrained` again, so that clear never produces a second warn
    /// before the next commit; an Ancestor watch that re-arms on a moved shelter can log it
    /// once per commit.
    /// Read only by the Ancestor verdict (#7877 item 33).
    unsigned unverifiable_streak{0};
    bool deleted_excused{false};
    bool shelter_constrained{false};
    bool shelter_constrained_warned{false};
    /// Establishment-signal state (rung 9c PR-6 item 1), all under mu_ like
    /// everything else in this struct. `incarnation` identifies WHICH watch a
    /// staged/dispatched report is about — forward-only rebind (never
    /// decreases); `coverage`/`coverage_at` are the LAST-MARKED transition (set
    /// by every coverage-transition site, never gated on the prior value);
    /// `coverage_report_due` is the sweep's staging flag, cleared only after
    /// the entry is pushed into SweepWork::established.
    SparkIncarnation incarnation{kNoSparkIncarnation};
    SparkCoverage coverage{SparkCoverage::None};
    Clock::time_point coverage_at{};
    bool coverage_report_due{false};
    /// The outstanding re-arm was fire-triggered while in Ancestor mode. If it
    /// commits in Target mode the key APPEARED, which the base mechanism emitted
    /// (`old_mode == Target || w.mode == Target`) and this one must too. Kept as
    /// its own bit, NOT derived from `armed` (on_fire clears `armed` before the
    /// probe is even launched, so `armed` cannot tell a fire-triggered commit
    /// from an initial establishment). Survives a failed probe; cleared only by
    /// a successful commit.
    bool rearm_from_ancestor{false};
    /// Resync debt whose Emit submit THREW (SparkEmitFn can - see its declaration)
    /// is restored and re-staged on this schedule, never at the sweep cadence.
    unsigned resync_attempts{0};
    Clock::time_point resync_retry_at{};
    /// Chain debt (#7877 R3 PR-A): "an ancestor signalled and no decided verification has looked
    /// since", plain scalars written ONLY through the transition functions of
    /// spark_registry_chain.hpp, under mu_: a signal (on_chain_fire), the sweeper's staging of an
    /// event verification (chain_due_locked), its launch (reconcile_probe_launches_locked), its
    /// harvest (the verify resolvers) and the conversions that void its snapshot.
    registry_chain::ChainDebt chain;
    /// The at-once re-arms a decided key move may still spend (#10167). No commit resets it.
    registry_chain::MoveBudget move_budget;
    /// The starvation observation of owed chain debt, under mu_ (chain_due_locked writes it; the
    /// launch of an event verification, a settled debt and any visit that finds the watch not
    /// eligible (unarmed, an event verification outstanding, a probe in flight or waiting out a
    /// retry) clear it). `chain_due_since` is the first pass the debt was due and not launched
    /// (default = none); `chain_starved` is the once-per-episode latch that counted
    /// chain_debt_starved_ after registry_chain::kRegChainDebtStarvedFloors floors of that wait.
    /// Observation only: no fault and no escalation. It does stage the DebtStarved warn (see
    /// `chain_starved_warned`), and a claimed warn stamps that kind's hold-off (`last_warn_at`,
    /// `warned_ever`); it changes no other field.
    Clock::time_point chain_due_since{};
    bool chain_starved{false};
    /// Set when the DebtStarved warn was claimed (claim_warn, at log time) and handed back when
    /// the log call threw; cleared with `chain_starved` when the episode ends. The staging is
    /// level-triggered: while `chain_starved` holds and this flag is clear, chain_due_locked stages
    /// the line again once the kind's hold-off has elapsed (at once when no earlier line set a
    /// stamp). A line the hold-off held off, or that was not emitted (a failed staging push, or a
    /// log call that threw and was given back whole), is therefore tried again while the starvation
    /// lasts, after the hold-off where one applies. A claimed line is not repeated within the
    /// episode; the hold-off bounds a run of episodes to one line an hour per watch.
    bool chain_starved_warned{false};
    WindowsRegistryMechanism* owner{nullptr};
    /// Intrusive link while this RETIRED watch waits for a drain worker: the
    /// allocation-free backlog a refused or untrackable drain launch parks it on
    /// (governance sg-1/cs-1: no inline drain anywhere, ever). Guarded by mu_; a
    /// listed watch is owned by the list.
    RegWatch* lost_next{nullptr};

    ~RegWatch(); // drain_watch() safety net - see below
};

/// True when the handle the watch holds is a predefined hive root (HKLM/HKCU/HKCR/HKU): an
/// empty-subkey watch, or an Ancestor watch sheltered at the root. Measured on the rig
/// (#7877 R2, RESULTS R item 1): RegOpenKeyExW(root, null or empty) returns the predefined
/// value itself and NtQueryKey on it answers STATUS_INVALID_HANDLE, so such a watch has no held
/// name to read.
/// One pointer compare; the value compared with is the watch's own `root`.
[[nodiscard]] inline bool held_is_hive_root(const RegWatch& w) noexcept {
    return w.target && w.target->key && w.target->key.get() == w.root;
}

/// Disarm + drain + close a watch's wait, then close its handles. Blocking
/// (WaitForThreadpoolWaitCallbacks waits for a running callback), so it runs
/// only on a drain worker, or inline in stop(), never under mu_. Idempotent.
/// A pending probe call inside the watch is destroyed with the watch: that is
/// an abandon(), so its worker self-disposes whatever it eventually produced.
void drain_watch(RegWatch& w) noexcept {
    // Disarm the chain wait BEFORE the target's drain blocks, so a chain registration completing
    // meanwhile cannot queue a new callback behind it; its own drain follows the target's.
    if (w.chain_wait)
        ::SetThreadpoolWait(w.chain_wait, nullptr, nullptr);
    if (w.wait) {
        ::SetThreadpoolWait(w.wait, nullptr, nullptr);
        ::WaitForThreadpoolWaitCallbacks(w.wait, TRUE);
        ::CloseThreadpoolWait(w.wait);
        w.wait = nullptr;
    }
    // The chain: wait first (both callbacks borrow the RegWatch and must be gone before it is
    // freed), then the watch's reference to the set. A worker still holding a reference closes the
    // handles when it returns.
    if (w.chain_wait) {
        ::WaitForThreadpoolWaitCallbacks(w.chain_wait, TRUE);
        ::CloseThreadpoolWait(w.chain_wait);
        w.chain_wait = nullptr;
    }
    w.chain_set.reset();
    w.target.reset();
}

RegWatch::~RegWatch() {
    // Safety net only: every designed destruction path (DrainJob, stop()) has
    // already drained. Kept so a future path that forgets cannot leave an
    // armed wait pointing at freed memory.
    drain_watch(*this);
}

/// The detached retirement: owns the RegWatch, drains it, frees it. The result
/// is a unit value - the sweeper only needs to learn "done" to shrink retiring_.
struct DrainJob {
    std::unique_ptr<RegWatch> w;
    std::monostate operator()() noexcept {
        if (w)
            drain_watch(*w);
        w.reset();
        return {};
    }
};
static_assert(std::is_nothrow_move_constructible_v<DrainJob>);

/// Everything one sweep pass wants to do OUTSIDE mu_: launches, dispatch, and
/// the disposal of anything whose destructor closes an OS handle or abandons a
/// call. Destroyed only with mu_ released.
struct SweepWork {
    struct ProbeLaunch {
        std::string key;
        std::uint64_t gen{0};
        std::optional<ProbeJob> job; ///< exactly one of `job` and `held_job` is engaged at staging
        DetachedLaunch status{DetachedLaunch::LaunchFailed};
        std::optional<DetachedCall<ProbeResult>> call;
        /// The lane this launch goes to, recorded at staging from RegWatch::verify_probe as
        /// explicit data and never recovered later from mutable watch state: a verification
        /// (true: verify_lane_) or an establishment, re-arm or retry (false: probe_lane_).
        bool verify{false};
        /// The PURPOSE of a verification, recorded at staging the same way: an EVENT verification
        /// (the sweeper staged it to answer owed chain debt, `snap != 0` at staging) versus a
        /// periodic one. An event verification launches on verify_lane_ but is counted in
        /// chain_verify_launched_ and advances the floor anchor, never in verify_launched_; a
        /// refused one is counted in chain_verify_refused_. Always false when `verify` is false.
        /// The LAST member, with a default member initialiser, because ProbeLaunch is
        /// positionally brace-initialised at its one staging site (sweep_locked's Deferred case):
        /// an omitted trailing member would value-initialise to false SILENTLY, and the
        /// consequence is an event verification counted as a periodic one.
        bool event{false};
        /// A held check (#9604), engaged instead of `job`; an event verification only.
        std::optional<HeldVerifyJob> held_job{};
    };
    struct Action {
        enum class Kind : std::uint8_t { Fault, Emit } kind{Kind::Emit};
        std::string key;
        bool faulted{false};
        const char* reason{""};
        std::uint64_t epoch{0};
        /// Fault actions only: the watch this edge was recorded FOR. The engine
        /// keys health by spark key, so a Fault staged for W1 and dispatched after
        /// Guardian re-created the key (detach + arm = W1') would land on W1' and
        /// stick (UP-1). run_off_lock() re-validates identity under mu_ right
        /// before the call and skips a stale edge.
        RegWatch* watch{nullptr};
        /// Fault actions only: RegWatch::serial of that watch at staging. Compared with the
        /// pointer, because a watch retired and re-created at the SAME address under the same
        /// key passes the pointer compare alone (#8849; the twin of StagedWarn::serial).
        std::uint64_t serial{0};
        /// What became of this action, recorded IN PLACE by run_off_lock()'s actions loop
        /// (a scalar store, never an allocation) and read by publish_locked() and
        /// unwind_pass_locked() to decide what to restore. The LAST member, with a default
        /// member initialiser, because Action is positionally brace-initialised at its three
        /// staging sites, none of which names it (the shape of spark_file.cpp's
        /// FilePassWork::Notice::Outcome).
        ///   Unattempted - never offered to a sink (the pass threw before the loop reached it).
        ///   Submitted   - emit_/fault_ returned.
        ///   Failed      - emit_/fault_ threw.
        ///   Stale       - deliberately not delivered and never restored: a Fault edge for a
        ///                 re-created key (UP-1), or no sink to deliver to.
        enum class Outcome : std::uint8_t { Unattempted, Submitted, Failed, Stale };
        Outcome outcome{Outcome::Unattempted};
    };
    /// A staged establishment-signal report (rung 9c PR-6 item 1). Mirrors
    /// spark_service.cpp's PendingEstablished, minus `key_epoch`: Registry's
    /// staged incarnation IS the identity check (SparkEngine::report_established
    /// drops a report whose incarnation no longer names the key's current
    /// watch), so no separate staleness token is needed here. A SEPARATE
    /// vector, not a new Action::Kind — Action's
    /// positional-brace-init layout stays untouched.
    struct PendingEstablished {
        std::string key;
        SparkIncarnation incarnation{kNoSparkIncarnation};
        Clock::time_point at{};
        SparkCoverage coverage{SparkCoverage::None};
    };
    std::vector<ProbeLaunch> probe_launches;
    std::vector<DrainJob> drain_launches;
    std::vector<Action> actions; ///< in recorded order - per-watch ordering matters
    std::vector<PendingEstablished> established; ///< staged coverage reports, dispatch-first order
    // discards (destroyed off-lock)
    std::vector<std::shared_ptr<const TargetSet>> old_targets;
    /// Retired ancestor chains (#7877 R3 PR-A): ONE entry per visited watch at most (an install
    /// retires the watch's superseded chain, or disposes the result's, never both). DECLARED AFTER
    /// `old_targets`, so it is destroyed BEFORE them.
    std::vector<std::shared_ptr<const ChainSet>> old_chains;
    std::vector<ProbeResult> dead_results;
    std::vector<DetachedCall<ProbeResult>> stale_calls;
    std::vector<std::unique_ptr<RegWatch>> dead_watches;
    /// Per-watch diagnostics staged under mu_ and logged off-lock (a formatted log line is an
    /// allocation): a watch with no recorded name (a Target commit that recorded none, or a
    /// verification of such a watch; only while path verification is on), a verification that
    /// could not decide, a commit that could not be confirmed, and a
    /// shelter installed or verified as constrained (#7877 item 33, ShelterConstrained), an
    /// installed partial ancestor chain (ChainPartial) and owed chain debt that went unlaunched for
    /// three floors (DebtStarved): six kinds, each with its own flag and hold-off slot.
    /// The per-pass reservation is 3 * `cap` entries, three per visited watch: a verification
    /// visit can stage a no-name warn, one of the undecided and constrained warns and a
    /// ChainPartial one; a commit a no-name warn, a constrained one and a ChainPartial one;
    /// every other visit stages at most one (the Idle arm's DebtStarved comes from
    /// chain_due_locked, once per Idle visit, and an Idle visit stages no other kind). By code
    /// reading (not tested) one corner stages four: an event verification of an unnamed
    /// Ancestor watch that reads SteadyConstrained is converted into a strike, so both the
    /// constrained and the undecided warns are staged beside the other two. The push is inside a
    /// try/catch that drops the line on an allocation failure (a lost diagnostic, never a failed
    /// pass).
    /// `watch` and `serial` are the identity the claim re-checks under mu_ (the pointer is
    /// compared, never dereferenced; the serial is what makes a reused address distinct).
    struct StagedWarn {
        enum class Kind : std::uint8_t {
            NameMissing,
            Undecided,
            CommitUnconfirmed,
            ShelterConstrained, ///< an ancestor of the path refused the walk's open (code = Win32)
            ChainPartial, ///< the installed ancestor chain is partial (#7877 R3 PR-A; `what` names the cause)
            DebtStarved   ///< owed chain debt went unlaunched for kRegChainDebtStarvedFloors floors
        } kind{Kind::NameMissing};
        std::string key;
        LONG code{0};            ///< an NTSTATUS, or a Win32 error when `win32`; 0 = none
        bool win32{false};       ///< `code` is a Win32 error (a refused open)
        const char* what{""};    ///< static text naming the step the code belongs to
        const RegWatch* watch{nullptr};
        std::uint64_t serial{0}; ///< RegWatch::serial of the watch the line was staged for
        /// What claim_warn replaced, so unclaim_warn can give it back (#8848): the kind's previous
        /// hold-off stamp and whether the kind had been emitted before. Written by claim_warn only.
        Clock::time_point prev_warn_at{};
        bool prev_warned_ever{false};
    };
    std::vector<StagedWarn> warns;
    /// Captured under mu_ at the top of sweep_locked() (the live member can be
    /// rewritten off-lock by a test at any time - this is the pass's own
    /// snapshot, race-free to read in run_off_lock()). Null outside tests.
    std::shared_ptr<const std::function<void()>> emit_bookkeeping_hook;
    /// Same capture rule, for the warn log-failure seam (RegistryMechanismTestControls::log_hook).
    std::shared_ptr<const std::function<void(StagedWarnKind)>> log_hook;
};

/// The slot of a warn kind in the hold-off tables (RegWatch::last_warn_at, the `warned_ever`
/// bit). The static_asserts below are the guard that ties the table to the enum and to the public
/// StagedWarnKind (a seventh kind fails them until it is given a slot); the switch itself is not
/// one: MSVC does not warn about an unhandled enumerator (C4061/C4062 are off). Nothing in this
/// file forms a kind from an integer, so control never leaves the switch: the closing
/// `std::unreachable()` says so, the same closing statement as guardian_backend.hpp's two enum
/// switches.
[[nodiscard]] constexpr std::size_t warn_index(SweepWork::StagedWarn::Kind kind) noexcept {
    switch (kind) {
    case SweepWork::StagedWarn::Kind::NameMissing:
        return 0;
    case SweepWork::StagedWarn::Kind::Undecided:
        return 1;
    case SweepWork::StagedWarn::Kind::CommitUnconfirmed:
        return 2;
    case SweepWork::StagedWarn::Kind::ShelterConstrained:
        return 3;
    case SweepWork::StagedWarn::Kind::ChainPartial:
        return 4;
    case SweepWork::StagedWarn::Kind::DebtStarved:
        return 5;
    }
    std::unreachable();
}
static_assert(static_cast<std::size_t>(SweepWork::StagedWarn::Kind::DebtStarved) + 1 == kWarnKinds,
              "kWarnKinds must count every StagedWarn::Kind: extend warn_index with the new kind");
static_assert(static_cast<std::size_t>(StagedWarnKind::DebtStarved) + 1 == kWarnKinds,
              "the public StagedWarnKind mirrors StagedWarn::Kind one for one");
static_assert(warn_index(SweepWork::StagedWarn::Kind::NameMissing) ==
                      static_cast<std::size_t>(StagedWarnKind::NameMissing) &&
                  warn_index(SweepWork::StagedWarn::Kind::Undecided) ==
                      static_cast<std::size_t>(StagedWarnKind::Undecided) &&
                  warn_index(SweepWork::StagedWarn::Kind::CommitUnconfirmed) ==
                      static_cast<std::size_t>(StagedWarnKind::CommitUnconfirmed) &&
                  warn_index(SweepWork::StagedWarn::Kind::ShelterConstrained) ==
                      static_cast<std::size_t>(StagedWarnKind::ShelterConstrained) &&
                  warn_index(SweepWork::StagedWarn::Kind::ChainPartial) ==
                      static_cast<std::size_t>(StagedWarnKind::ChainPartial) &&
                  warn_index(SweepWork::StagedWarn::Kind::DebtStarved) ==
                      static_cast<std::size_t>(StagedWarnKind::DebtStarved),
              "the two kind enums and the slot table agree");

class WindowsRegistryMechanism final : public ISparkMechanism {
public:
    /// `f3_counter` (may be null) is the agent-lifetime orphan-exit counter every
    /// detached worker this mechanism launches is admitted against (#2012/#3840
    /// PR-B1, F3). All three lanes (probe, verification, drain) are constructed here, once
    /// - SparkDetachedLane is non-movable - and keep their identity across start()/stop().
    /// `drain_lane_` takes the std::move of `f3_counter`, so it is initialised LAST (member
    /// initialisers run in declaration order, and verify_lane_ is declared before it): a lane
    /// initialised after the move would copy a moved-from pointer and never be counted.
    ///
    /// `path_verify` seeds the periodic path verification interval (zero = OFF, the
    /// default every factory passes unless the operator opted in). Stored in the body,
    /// not the initializer list: path_verify_ms_ is declared after the lanes (registry_engaged_
    /// and chain_enabled_ follow it), so it is not among the initialisers.
    WindowsRegistryMechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter,
                             std::chrono::milliseconds path_verify)
        : probe_lane_(f3_counter, kProbeLaneCap),
          verify_lane_(f3_counter, kRegVerifyLaneCap),
          drain_lane_(std::move(f3_counter), kDrainLaneCap) {
        path_verify_ms_.store(path_verify.count(), std::memory_order_relaxed);
    }
    ~WindowsRegistryMechanism() override {
        stop();
        reap_residual_drains(); // nothing may outlive `this` while holding `owner`
    }

    void start(SparkEmitFn emit, SparkFaultFn fault) override {
        std::lock_guard lk(mu_);
        // One-way seal (rung 9c PR-6 item 1): start() being CALLED is what seals
        // the establishment sink, whether or not this call does anything else —
        // set first, before the idempotent early-return, so a repeat start()
        // can never re-open the window (mirrors spark_service.cpp). Never
        // cleared by stop(): SparkEngine is single-shot, so no production
        // caller ever re-arms the sink after a stop().
        sink_sealed_ = true;
        if (core_)
            return; // idempotent
        emit_ = std::move(emit);
        fault_ = std::move(fault);
        auto core = std::make_shared<PoolCore>();
        core->pool = ::CreateThreadpool(nullptr);
        if (!core->pool) {
            spdlog::error("spark_registry: CreateThreadpool failed (err={}) — registry sparks inert",
                          ::GetLastError());
            // Publish the inertness: without this the mechanism stays REGISTERED and
            // reports byte-identically to a healthy idle one on the heartbeat, so the
            // fleet sees a registry capability that can never watch anything
            // (governance Gate-3 cross-platform / Gate-6 sre). BOOT-TIME (#4685):
            // CreateThreadpool failing means every watch() is refused.
            boot_inert_.store(true, std::memory_order_release);
            return;
        }
        // #1907 condition 2: a pinned PRIVATE pool, bounded min=2/max=4 — the
        // watch count, not the thread count, is what scales.
        // Symmetric with spark_file.cpp: clear BOTH flags on the SUCCESS path too
        // (#4685) - a failed-then-successful start() would otherwise report a working
        // mechanism as inert forever and silently drop it from the capability CSV
        // (governance Gate-3 cpp-expert), and a restart after a runtime-degraded
        // episode must boot clean.
        boot_inert_.store(false, std::memory_order_release);
        degraded_.store(false, std::memory_order_release);
        ::SetThreadpoolThreadMinimum(core->pool, 2);
        ::SetThreadpoolThreadMaximum(core->pool, 4);
        ::InitializeThreadpoolEnvironment(&core->env);
        ::SetThreadpoolCallbackPool(&core->env, core->pool);
        // Every allocation start() needs happens BEFORE core_ is published: a
        // throw here leaves core_ null, so a retried start() is a real retry and
        // never the silent `if (core_) return` no-op (governance sg-7).
        drains_in_flight_.reserve(2 * kDrainLaneCap + 16);
        // PR #4225 review (LOW, test-seam-only): reserved against the
        // COMPILE-TIME cap, but sweep_locked() batches drain_launches against
        // the RUNTIME-overridable drain_lane_cap_ (set_registry_test_controls_
        // for_test). No test today raises drain_lane_cap above kDrainLaneCap
        // (verified - the one override in test_spark_mechanism.cpp sets it to
        // 1, below this constant), so run_off_lock()'s drain_outcomes_.emplace_
        // back stays within this reservation in every case exercised. A future
        // test that raises the cap above kDrainLaneCap would need this reserve
        // raised to match drain_lane_cap_'s new value.
        drain_outcomes_.reserve(kDrainLaneCap);
        core_ = std::move(core);
        stopping_ = false;
        sweeper_stop_ = false;
        nudged_ = false;
        sweep_rotation_visited_ = 0;
        sweep_rotation_pending_ = false;
        drain_refusals_ = 0;
        drain_retry_at_ = {};
        try {
            sweeper_ = std::thread([this] { sweeper_main(); });
        } catch (...) {
            // No sweeper => no late commits, no retries, no health edges: refuse to
            // run half-alive. The caller (agent boot) treats a throw here as
            // "spark unavailable", which is the honest posture.
            core_.reset();
            throw;
        }
        started_ = true;
    }

    std::expected<void, std::string> watch(const std::string& key,
                                           const SparkParams& params) override {
        // The engine never calls this overload in production (it always calls
        // watch_incarnation() below) — kept for direct/test callers that predate
        // the establishment signal. kNoSparkIncarnation is a valid, harmless
        // identity: nothing rejects it, it simply never matches a real engine
        // incarnation.
        return watch_incarnation(key, params, kNoSparkIncarnation);
    }

    std::expected<void, std::string> watch_incarnation(const std::string& key,
                                                        const SparkParams& params,
                                                        SparkIncarnation incarnation) override {
        const auto* rp = std::get_if<RegistrySparkParams>(&params);
        if (!rp)
            return std::unexpected("registry mechanism: params are not RegistrySparkParams");
        HKEY root = root_for(rp->hive);
        if (!root)
            return std::unexpected("registry mechanism: unknown hive '" + rp->hive + "'");
        std::wstring subkey_w = to_wide(rp->key); // allocation off mu_

        // 1) Reserve under mu_: the watch exists (so stop() can retire it) but
        //    owns no OS resource yet.
        RegWatch* w = nullptr;
        std::uint64_t gen = 0;
        std::optional<ProbeJob> job;
        {
            std::lock_guard lk(mu_);
            if (!started_ || stopping_)
                return std::unexpected("registry mechanism not started");
            if (auto existing = watches_.find(key); existing != watches_.end()) {
                // Adoption / join (rung 9c PR-6 item 1): the engine
                // skips unwatch() on a renewed key (SparkEngine::disarm() /
                // unregister_consumer()), so without this the fresh incarnation
                // would never be reported and subscription_establishment() would
                // stay default-None for it forever. Forward-only rebind (never
                // decreases); the re-report carries the watch's CURRENT coverage
                // against the NEW incarnation, re-stamped `now()` so a first-wins
                // established_at on the adopting incarnation can never predate its
                // own armed_at. Unlike spark_service.cpp there is no `fired`
                // guard here: the watch's raw coverage is re-reported, so an
                // adoption landing between the OS signal and on_fire() taking
                // mu_ can briefly report Notification for a watch whose
                // notification has already fired (None follows).
                RegWatch& existing_w = *existing->second;
                if (incarnation > existing_w.incarnation)
                    existing_w.incarnation = incarnation;
                existing_w.coverage_at = Clock::now();
                existing_w.coverage_report_due = true;
                nudge_locked();
                return {}; // idempotent (engine dedups, but stay safe)
            }
            if (sweep_cursor_.capacity() < key.size()) {
                // The sweeper assigns the visited key into sweep_cursor_ under mu_;
                // growing it HERE (a throw is an ordinary arm() failure, before any
                // state changed) is what makes that assignment allocation-free.
                try {
                    sweep_cursor_.reserve(key.size() * 2 + 16);
                } catch (...) {
                    return std::unexpected("registry mechanism: allocation failure");
                }
            }
            if (retiring_count_ >= retiring_cap()) {
                watch_rejected_.fetch_add(1, std::memory_order_relaxed);
                return std::unexpected(std::string("registry mechanism: ") +
                                       std::to_string(retiring_count_) +
                                       " watch(es) awaiting callback drain (cap " +
                                       std::to_string(retiring_cap()) +
                                       ") - refusing new watches until the backlog clears");
            }
            auto uw = std::make_unique<RegWatch>();
            uw->spark_key = key;
            uw->root = root;
            uw->subkey = rp->key;
            uw->subkey_w = subkey_w;
            uw->owner = this;
            uw->incarnation = incarnation;
            uw->accepted_at = Clock::now();
            uw->probe = ProbeState::Pending;
            uw->probe_gen = ++gen_;
            gen = uw->probe_gen;
            w = uw.get();
            uw->serial = ++watch_serial_;
            // The ONE chain predicate (a new watch holds no chain wait, so it creates one when
            // the chain is wanted; its root and subkey are set above).
            const bool chain_wanted = want_chain_locked(*uw, /*verification=*/false);
            job.emplace(ProbeJob{root, std::move(subkey_w), rp->key, core_, w, /*create_wait=*/true,
                                 probe_hook_, traversal_budget(), name_hook_, nullptr,
                                 /*confirm_commit=*/path_verify_interval().count() > 0,
                                 /*is_verification=*/false, // a new watch has no verification
                                 /*want_chain=*/chain_wanted,
                                 /*create_chain_wait=*/chain_wanted, chain_traversal_budget(),
                                 chain_hook_});
            watches_.emplace(key, std::move(uw));
        }

        // 2) Launch off-lock; the deadline is computed BEFORE launch so launch
        //    overhead cannot silently extend the wait.
        const auto deadline = Clock::now() + caller_wait_budget();
        auto lr = probe_lane_.launch(std::move(*job));
        std::optional<DetachedCall<ProbeResult>> call;
        std::optional<DetachedResult<ProbeResult>> taken;
        if (lr.status == DetachedLaunch::Launched) {
            probe_launched_.fetch_add(1, std::memory_order_relaxed);
            call = std::move(lr.call);
            taken = call->wait_take(deadline); // the ONE bounded wait - control-path caller only
        }

        // 3) Relock, re-validate, commit / publish / retire.
        std::optional<std::string> error;
        SweepWork discards;
        // This call ever produces AT MOST one of each: reserve before the lock so
        // a push_back below cannot throw AFTER a state change it would then leave
        // half-done (governance cs-8-1 - the same class cf6e96792 closed for the
        // sweeper's own SweepWork, missed here because this one is local to watch()).
        discards.stale_calls.reserve(1);
        discards.dead_results.reserve(1);
        discards.dead_watches.reserve(1);
        // A commit retires at most one target set and one chain set (the commit and its chain
        // install push into these; the reservation is made so a push can never allocate under
        // mu_).
        discards.old_targets.reserve(1);
        discards.old_chains.reserve(1);
        discards.warns.reserve(3); // three per call at most (a commit's warns; never logged here)
        {
            std::lock_guard lk(mu_);
            auto it = watches_.find(key);
            const bool live = it != watches_.end() && it->second.get() == w &&
                              w->probe_gen == gen && w->active && !stopping_;
            if (!live) {
                // Reservation cancelled underneath us (stop()). Whatever we hold is
                // ours to discard - off-lock, below.
                if (call) {
                    if (stopping_ && !call->done())
                        quarantined_.fetch_add(1, std::memory_order_relaxed); // sg-6
                    discards.stale_calls.push_back(std::move(*call));
                }
                if (taken && taken->has_value())
                    discards.dead_results.push_back(std::move(**taken));
                probe_discarded_.fetch_add(1, std::memory_order_relaxed);
                error = "registry mechanism stopped during watch establishment";
            } else if (lr.status != DetachedLaunch::Launched) {
                // Admission refused: keep the obligation, retry on the admission
                // schedule (never an inline probe under the per-type lock - that
                // would reinstate the unbounded stall on exactly the contended path).
                defer_admission_locked(*w, lr.status);
                w->needs_resync = true;
                w->resync_epoch = ++resync_epoch_;
                nudge_locked();
            } else if (taken) {
                if (taken->has_value() && (*taken)->ok && (*taken)->commit_unconfirmed) {
                    // The probe's name did not survive its confirming read (#7877 item 31,
                    // R1): the commit is NOT accepted. Not a failure the engine should roll
                    // back (the key exists and armed): retry on the admission schedule, with
                    // the observation gap owed, exactly like a refused launch. The result
                    // (its handles) is discarded off-lock below.
                    discards.dead_results.push_back(std::move(**taken)); // reserved: nothrow
                    defer_commit_unconfirmed_locked(*w, discards); // its warn is counter-only here
                    w->needs_resync = true;
                    w->resync_epoch = ++resync_epoch_;
                    nudge_locked();
                } else if (taken->has_value() && (*taken)->ok) {
                    // `discards` (this call's local SweepWork) is destroyed
                    // unread at the end of this scope — staging
                    // into it here would be silently dropped. commit_locked()
                    // marks coverage on `w` itself, which survives past this
                    // function's return, so the mark is what carries the
                    // establishment report forward, not anything pushed here.
                    commit_locked(*w, std::move(**taken), discards);
                    // Without this nudge a fast-established watch
                    // would wait up to next_wake_locked()'s 1h idle ceiling
                    // before the sweeper ever visits it to stage the report.
                    nudge_locked();
                } else {
                    // Definite failure while the caller is still here: retire the
                    // insertion and report it - the engine rolls the arm back.
                    error = describe_failure(*taken);
                    if (taken->has_value())
                        discards.dead_results.push_back(std::move(**taken));
                    probe_backend_failed_.fetch_add(1, std::memory_order_relaxed);
                    // No wait was ever armed on it: a plain destroy, off-lock.
                    discards.dead_watches.push_back(std::move(it->second));
                    watches_.erase(it);
                }
            } else {
                // Still outstanding past the caller budget: publish to the sweeper.
                // From here the watch is armed-from-the-engine's-view but not yet
                // watching; a change in this window is caught by the synthetic fire
                // the sweeper emits on commit.
                w->call = std::move(call);
                mark_coverage_locked(*w, SparkCoverage::None);
                w->needs_resync = true;
                w->resync_epoch = ++resync_epoch_;
                nudge_locked();
            }
        }
        // No diagnostic is logged on this path (watch() runs under the engine's per-type lock,
        // ADR-0021 / #4704): a warn staged into `discards` (the NameMissing of a commit that
        // recorded no name, the CommitUnconfirmed of a deferral) is destroyed unread and its
        // per-watch flag is never claimed (claims happen at log time), so the first sweeper pass
        // that meets the same condition still logs it. The initial-establishment case is therefore
        // counter-only (commit_name_missing_, commit_capture_retry_), and a watch whose FIRST
        // commit recorded no name is announced at its first verification (resolve_verify_locked
        // stages the no-name warn again). A ChainPartial warn staged here (the establishment's own
        // install was partial) is destroyed unread the same way, but it is re-staged only when a
        // LATER install is again partial: the first periodic verification of a partial-chain watch
        // whose warn has not been claimed re-arms the chain (periodic_wants_chain), so a persistent
        // partial chain is logged at that verification, and one that has become complete by then is
        // never logged. A permanent partial cause is repaired by a periodic check only that once
        // while the warn is unclaimed (a refused claim, within the hold-off, or a dropped staged
        // line leaves it unclaimed, so such a watch repairs at every check until a claim succeeds).
        // `discards` destroyed here, with mu_ released.
        if (error)
            return std::unexpected(std::move(*error));
        return {};
    }

    bool set_established_sink(SparkEstablishedFn sink) override {
        std::lock_guard lk(mu_);
        if (sink_sealed_)
            return false;
        established_ = std::move(sink);
        return true;
    }

    void unwatch(const std::string& key) override {
        std::lock_guard lk(mu_);
        auto it = watches_.find(key);
        if (it == watches_.end())
            return;
        // Deliberately NOT reported: the engine has
        // already erased armed_[key] before calling unwatch() (or skipped the
        // call entirely on adoption — watch_incarnation()'s rebind branch
        // above), so a None report from here would be dropped by
        // SparkEngine::report_established's identity check by construction.
        // unwatch() also runs under the engine's per-type lock and must not
        // call established_() synchronously (spark_mechanism.hpp's mechanism
        // contract, the same reentrancy prohibition as emit()/fault()).
        std::unique_ptr<RegWatch> victim = std::move(it->second);
        watches_.erase(it);
        victim->active = false; // no re-arm, no commit, no dispatch from here on
        ++gen_;
        ++retiring_count_;
        retiring_gauge_.fetch_add(1, std::memory_order_relaxed);
        if (victim->call && !victim->call->done())
            probe_discarded_.fetch_add(1, std::memory_order_relaxed); // abandoned with the watch
        // Disarm (cheap, non-blocking; a callback already running keeps running and
        // observes active=false). The blocking drain is the worker's. Held under
        // mu_ TOGETHER with the launch below (governance cs-2): stop()'s swap of
        // drains_in_flight_ either sees this drain or finds the watch already
        // gone, so a drain can never land untracked after stop() took the set.
        if (victim->wait)
            ::SetThreadpoolWait(victim->wait, nullptr, nullptr);
        if (victim->chain_wait)
            ::SetThreadpoolWait(victim->chain_wait, nullptr, nullptr); // beside the target's
        retire_locked(std::move(victim));
    }

    void stop() override {
        {
            std::lock_guard lk(mu_);
            if (!core_ && !sweeper_.joinable())
                return;
            stopping_ = true;
            sweeper_stop_ = true;
            nudged_ = true;
        }
        cv_.notify_all();
        if (sweeper_.joinable())
            sweeper_.join(); // outside mu_: the sweeper may be mid-dispatch into the engine

        std::map<std::string, std::unique_ptr<RegWatch>> victims;
        std::vector<DetachedCall<std::monostate>> drains;
        RegWatch* lost = nullptr;
        {
            std::lock_guard lk(mu_);
            for (auto& [k, w] : watches_)
                w->active = false;
            victims.swap(watches_);
            drains.swap(drains_in_flight_);
            lost = take_lost_locked();
            ++gen_;
        }
        // Drain every callback-bearing watch OUTSIDE mu_ - an UNBOUNDED drain, on
        // purpose (parity with spark_file; the #3737 shutdown watchdog is the
        // backstop). These contexts hold `owner`, so they must be gone before the
        // mechanism is. Only an UNCOMMITTED probe - whose captures are independent
        // of this object - may outlive stop(): it is leaked-and-counted.
        for (auto& [k, w] : victims) {
            if (w->wait)
                ::SetThreadpoolWait(w->wait, nullptr, nullptr);
            if (w->chain_wait)
                ::SetThreadpoolWait(w->chain_wait, nullptr, nullptr); // both disarmed before any drain
        }
        std::uint64_t orphaned = 0;
        for (auto& [k, w] : victims) {
            if (w->call && !w->call->done())
                ++orphaned;
            drain_watch(*w); // explicit: stop() drains; the destructor is only a net
            w.reset();       // a pending call is abandoned with the watch
        }
        while (lost) { // retirements that never got a worker: drain them here
            std::unique_ptr<RegWatch> w(lost);
            lost = w->lost_next;
            if (w->call && !w->call->done())
                ++orphaned; // UP-7: a published probe parked on a backlogged retirement
            drain_watch(*w);
        }
        for (auto& d : drains) {
            unsigned waited_s = 0;
            for (;;) { // wait for the drain worker (unbounded - see above)
                if (d.wait_take(Clock::now() + 1s)) {
                    drains_completed_.fetch_add(1, std::memory_order_relaxed);
                    break;
                }
                if (d.done())
                    break; // already taken (cannot happen - only stop() reaps these)
                if (++waited_s == 5 || waited_s % 30 == 0) // sre-3: a stuck drain is named, not silent
                    spdlog::warn("spark_registry: stop() still waiting for a callback drain after "
                                 "{} s (a callback is parked inside a consumer)",
                                 waited_s);
            }
        }
        if (orphaned)
            quarantined_.fetch_add(orphaned, std::memory_order_relaxed);
        std::lock_guard lk(mu_);
        retiring_count_ = 0;
        retiring_gauge_.store(0, std::memory_order_relaxed);
        core_.reset(); // closes the pool now, or when the last leased worker finishes
        started_ = false;
        emit_ = nullptr;
        fault_ = nullptr;
        established_ = nullptr; // after the sweeper is joined, like emit_/fault_ above
        stopping_ = false;
        sweeper_stop_ = false;
        nudged_ = false;
        sweep_cursor_.clear();
        sweep_rotation_visited_ = 0;
        sweep_rotation_pending_ = false;
    }

    /// Each atomic read exactly ONCE into a local here (#4685 / governance Gate-8
    /// risk-7): `.inert` and `.boot_inert` are then both derived from those SAME two
    /// reads, so the `boot_inert => inert` implication holds within this one returned
    /// snapshot without a lock or a cross-field runtime assert across
    /// independently-sampled atomics.
    [[nodiscard]] SparkMechanismStats stats() const override {
        const bool boot = boot_inert_.load(std::memory_order_acquire);
        const bool degraded = degraded_.load(std::memory_order_acquire);
        // #7658: engaged when the path check is configured (an interval above 0) AND a watch
        // registration has committed (registry_engaged_); nullopt means "not measured", never
        // zero. Eight more loads (seven relaxed, one acquire inside active_workers()), not one
        // coherent snapshot. Lock-free like every other line here: no mu_, no allocation, no OS
        // call, no debug_counters() (which takes mu_). SparkEngine::stats_by_type() holds the
        // engine's mu_ across this call, so a lock here would close an ABBA cycle. This body is
        // LIVE on every Windows agent (the engine runs its mechanisms whether or not
        // prefer_spark_ is set); it returns nullopt there while the interval is 0.
        std::optional<SparkRegistryVerifyStats> rv;
        if (path_verify_ms_.load(std::memory_order_relaxed) > 0 &&
            registry_engaged_.load(std::memory_order_relaxed)) {
            rv = SparkRegistryVerifyStats{
                .verify_launched_total = verify_launched_.load(std::memory_order_relaxed),
                .verify_admission_rejected_total =
                    verify_admission_rejected_.load(std::memory_order_relaxed),
                .verify_lost_total = verify_lost_.load(std::memory_order_relaxed),
                .verify_undecided_total = verify_undecided_.load(std::memory_order_relaxed),
                .verify_name_undecided_total =
                    verify_name_undecided_.load(std::memory_order_relaxed),
                .commit_name_missing_total = commit_name_missing_.load(std::memory_order_relaxed),
                .verify_strike_faults_total = verify_strike_faults_.load(std::memory_order_relaxed),
                .verify_workers_active =
                    static_cast<std::uint64_t>(verify_lane_.active_workers()),
            };
        }
        return {
            .retiring = retiring_gauge_.load(std::memory_order_relaxed),
            .retiring_cap = retiring_cap(),
            .watch_rejected_total = watch_rejected_.load(std::memory_order_relaxed),
            .quarantined_total = quarantined_.load(std::memory_order_relaxed),
            .slow_op_total = slow_op_.load(std::memory_order_relaxed),
            .inert = boot || degraded,
            .boot_inert = boot,
            .registry_verify = rv,
        };
    }

    // ── test seams (spark_mechanism.hpp free functions forward here) ─────────
    void apply_test_controls(RegistryMechanismTestControls c) {
        std::lock_guard lk(mu_);
        if (c.probe_hook)
            probe_hook_ = std::make_shared<const ProbeHook>(std::move(c.probe_hook));
        else
            probe_hook_.reset();
        if (c.sweep_hook)
            sweep_hook_ = std::make_shared<const std::function<void()>>(std::move(c.sweep_hook));
        else
            sweep_hook_.reset();
        if (c.emit_bookkeeping_hook)
            emit_bookkeeping_hook_ =
                std::make_shared<const std::function<void()>>(std::move(c.emit_bookkeeping_hook));
        else
            emit_bookkeeping_hook_.reset();
        warn_holdoff_ms_.store(c.warn_holdoff ? c.warn_holdoff->count() : kRegWarnHoldOff.count(),
                               std::memory_order_relaxed); // assigned every call, like `chain`
        if (c.log_hook)
            log_hook_ = std::make_shared<const std::function<void(StagedWarnKind)>>(
                std::move(c.log_hook));
        else
            log_hook_.reset();
        if (c.failed_result_hook)
            failed_result_hook_ =
                std::make_shared<const std::function<void()>>(std::move(c.failed_result_hook));
        else
            failed_result_hook_.reset();
        if (c.probe_lane_cap)
            probe_lane_.set_cap_for_test(c.probe_lane_cap);
        if (c.verify_lane_cap)
            verify_lane_.set_cap_for_test(c.verify_lane_cap);
        // Assigned on every control call (sticky until a later call clears it), like
        // the hooks above: the lane then answers every launch LaunchFailed.
        verify_lane_.set_fail_launch_for_test(c.verify_lane_fail_launch);
        if (c.drain_lane_cap) {
            drain_lane_.set_cap_for_test(c.drain_lane_cap);
            drain_lane_cap_.store(c.drain_lane_cap, std::memory_order_relaxed);
        }
        if (c.retiring_cap)
            retiring_cap_.store(c.retiring_cap, std::memory_order_relaxed);
        if (c.caller_wait_budget.count() > 0)
            caller_wait_ms_.store(c.caller_wait_budget.count(), std::memory_order_relaxed);
        if (c.health_grace.count() > 0)
            health_grace_ms_.store(c.health_grace.count(), std::memory_order_relaxed);
        if (c.backend_retry_base.count() > 0)
            backend_retry_base_ms_.store(c.backend_retry_base.count(), std::memory_order_relaxed);
        if (c.admission_backoff_seed.count() > 0)
            admission_seed_ms_.store(c.admission_backoff_seed.count(), std::memory_order_relaxed);
        if (c.sweep_cadence.count() > 0)
            sweep_cadence_ms_.store(c.sweep_cadence.count(), std::memory_order_relaxed);
        if (c.path_verify_interval.count() > 0)
            path_verify_ms_.store(c.path_verify_interval.count(), std::memory_order_relaxed);
        if (c.name_hook)
            name_hook_ = std::make_shared<const NameHook>(std::move(c.name_hook));
        else
            name_hook_.reset();
        if (c.chain_floor.count() > 0)
            chain_floor_ms_.store(c.chain_floor.count(), std::memory_order_relaxed);
        if (c.chain_traversal_budget.count() > 0)
            chain_traversal_budget_ms_.store(c.chain_traversal_budget.count(),
                                             std::memory_order_relaxed);
        if (c.chain_hook)
            chain_hook_ = std::make_shared<const RegistryChainHook>(std::move(c.chain_hook));
        else
            chain_hook_.reset();
        chain_control_ = c.chain; // under mu_, like the hooks; overrides the seed only
        fault_serial_skew_ = c.staged_fault_serial_skew;  // under mu_, read at staging
        nudge_locked();
    }

    [[nodiscard]] RegistryMechanismDebugCounters debug_counters() const {
        RegistryMechanismDebugCounters d;
        d.probe_launched = probe_launched_.load(std::memory_order_relaxed);
        d.probe_admission_rejected = probe_admission_rejected_.load(std::memory_order_relaxed);
        d.probe_launch_failed = probe_launch_failed_.load(std::memory_order_relaxed);
        d.probe_backend_failed = probe_backend_failed_.load(std::memory_order_relaxed);
        d.probe_discarded = probe_discarded_.load(std::memory_order_relaxed);
        d.drains_launched = drains_launched_.load(std::memory_order_relaxed);
        d.drains_completed = drains_completed_.load(std::memory_order_relaxed);
        d.drains_admission_rejected = drains_admission_rejected_.load(std::memory_order_relaxed);
        d.synthetic_fires = synthetic_fires_.load(std::memory_order_relaxed);
        d.health_edges = health_edges_.load(std::memory_order_relaxed);
        d.emit_failed = emit_failed_.load(std::memory_order_relaxed);
        d.resync_retries = resync_retries_.load(std::memory_order_relaxed);
        d.established_failed = established_failed_.load(std::memory_order_relaxed);
        d.probe_workers_active = probe_lane_.active_workers();
        d.verify_workers_active = verify_lane_.active_workers();
        d.drain_workers_active = drain_lane_.active_workers();
        std::lock_guard lk(mu_);
        d.live_watches = watches_.size();
        d.retiring = retiring_count_;
        d.drain_backlog = lost_count_;
        d.drains_untracked = drains_untracked_.load(std::memory_order_relaxed);
        d.fault_failed = fault_failed_.load(std::memory_order_relaxed);
        d.sweep_pass_failed = sweep_pass_failed_.load(std::memory_order_relaxed);
        d.verify_launched = verify_launched_.load(std::memory_order_relaxed);
        d.verify_admission_rejected = verify_admission_rejected_.load(std::memory_order_relaxed);
        d.verify_lost = verify_lost_.load(std::memory_order_relaxed);
        d.verify_undecided = verify_undecided_.load(std::memory_order_relaxed);
        d.verify_name_lost = verify_name_lost_.load(std::memory_order_relaxed);
        d.verify_name_undecided = verify_name_undecided_.load(std::memory_order_relaxed);
        d.commit_name_recorded = commit_name_recorded_.load(std::memory_order_relaxed);
        d.commit_name_missing = commit_name_missing_.load(std::memory_order_relaxed);
        d.commit_capture_retry = commit_capture_retry_.load(std::memory_order_relaxed);
        d.warns_claimed_name_missing = warns_claimed_name_missing_.load(std::memory_order_relaxed);
        d.warns_claimed_undecided = warns_claimed_undecided_.load(std::memory_order_relaxed);
        d.warns_claimed_commit_unconfirmed =
            warns_claimed_commit_unconfirmed_.load(std::memory_order_relaxed);
        d.verify_strike_faults = verify_strike_faults_.load(std::memory_order_relaxed);
        d.verify_deleted_excused = verify_deleted_excused_.load(std::memory_order_relaxed);
        d.verify_ancestor_recommitted =
            verify_ancestor_recommitted_.load(std::memory_order_relaxed);
        d.verify_ancestor_appeared = verify_ancestor_appeared_.load(std::memory_order_relaxed);
        d.verify_walk_constrained = verify_walk_constrained_.load(std::memory_order_relaxed);
        d.commit_shelter_constrained = commit_shelter_constrained_.load(std::memory_order_relaxed);
        d.warns_claimed_shelter_constrained =
            warns_claimed_shelter_constrained_.load(std::memory_order_relaxed);
        d.notifications_consumed = notifications_consumed_.load(std::memory_order_relaxed);
        // The chain gauges (#7877 R3 PR-A), derived from the live watches under mu_ (held above):
        // nodes armed across them, watches whose installed chain is partial, watches with
        // unsettled event debt. A retired watch is no longer in watches_, so its chain leaves
        // the gauges with it.
        for (const auto& [key, wp] : watches_) {
            d.chain_nodes_live += wp->chain_nodes;
            if (registry_chain::is_partial(wp->chain_cause))
                ++d.chain_partial_now;
            if (wp->chain.owed())
                ++d.chain_debt_owed_now;
        }
        d.warns_claimed_chain_partial =
            warns_claimed_chain_partial_.load(std::memory_order_relaxed);
        d.warns_claimed_chain_debt_starved =
            warns_claimed_chain_debt_starved_.load(std::memory_order_relaxed);
        d.warns_suppressed_holdoff = warns_suppressed_holdoff_.load(std::memory_order_relaxed);
        d.chain_installed_total = chain_installed_total_.load(std::memory_order_relaxed);
        d.chain_installed_partial = chain_installed_partial_.load(std::memory_order_relaxed);
        for (std::size_t i = 0; i < chain_partial_total_.size(); ++i)
            d.chain_partial_total[i] = chain_partial_total_[i].load(std::memory_order_relaxed);
        d.chain_signals = chain_signals_.load(std::memory_order_relaxed);
        d.chain_callbacks_entered = chain_callbacks_entered_.load(std::memory_order_relaxed);
        d.chain_kept_stale = chain_kept_stale_.load(std::memory_order_relaxed);
        d.chain_repair_pulls = chain_repair_pulls_.load(std::memory_order_relaxed);
        d.chain_unnamed_strikes = chain_unnamed_strikes_.load(std::memory_order_relaxed);
        d.chain_verify_launched = chain_verify_launched_.load(std::memory_order_relaxed);
        d.chain_verify_same = chain_verify_same_.load(std::memory_order_relaxed);
        d.chain_verify_lost = chain_verify_lost_.load(std::memory_order_relaxed);
        d.chain_verify_unverifiable = chain_verify_unverifiable_.load(std::memory_order_relaxed);
        d.chain_verify_refused = chain_verify_refused_.load(std::memory_order_relaxed);
        d.chain_same_resync = chain_same_resync_.load(std::memory_order_relaxed);
        d.chain_debt_starved = chain_debt_starved_.load(std::memory_order_relaxed);
        d.chain_held_launched = chain_held_launched_.load(std::memory_order_relaxed);
        d.chain_held_same = chain_held_same_.load(std::memory_order_relaxed);
        d.chain_held_fallthrough = chain_held_fallthrough_.load(std::memory_order_relaxed);
        d.chain_held_no_fired_node = chain_held_no_fired_node_.load(std::memory_order_relaxed);
        d.chain_event_path_launched = chain_event_path_launched_.load(std::memory_order_relaxed);
        d.path_verify_ms = path_verify_ms_.load(std::memory_order_relaxed);
        return d;
    }

    /// Test observer: the commit-time name recorded for `key`'s watch (see
    /// registry_committed_name_for_test). A copy made under mu_.
    [[nodiscard]] std::optional<std::wstring>
    committed_name_for_test(const std::string& key) const {
        std::lock_guard lk(mu_);
        const auto it = watches_.find(key);
        if (it == watches_.end())
            return std::nullopt;
        return it->second->committed_name;
    }

    /// The lock-free test read behind registry_chain_callbacks_entered_for_test: a relaxed load
    /// of a counter that publishes nothing but itself, taking no lock.
    [[nodiscard]] std::uint64_t chain_callbacks_entered_for_test() const {
        return chain_callbacks_entered_.load(std::memory_order_relaxed);
    }

    /// Test observer: a copy of the per-watch admission scalars of `key`'s watch (see
    /// registry_watch_admission_for_test), taken under mu_ on the caller's thread.
    [[nodiscard]] std::optional<RegistryWatchAdmission>
    watch_admission_for_test(const std::string& key) const {
        std::lock_guard lk(mu_);
        const auto it = watches_.find(key);
        if (it == watches_.end())
            return std::nullopt;
        const RegWatch& w = *it->second;
        RegistryWatchAdmission a;
        switch (w.probe) {
        case ProbeState::Idle:
            a.probe = RegistryWatchAdmission::Probe::Idle;
            break;
        case ProbeState::Deferred:
            a.probe = RegistryWatchAdmission::Probe::Deferred;
            break;
        case ProbeState::Pending:
            a.probe = RegistryWatchAdmission::Probe::Pending;
            break;
        }
        a.verify_probe = w.verify_probe;
        a.armed = w.armed;
        a.admission_attempts = w.admission_attempts;
        a.verify_admission_attempts = w.verify_admission_attempts;
        a.next_retry_in =
            std::chrono::duration_cast<std::chrono::milliseconds>(w.next_retry_at - Clock::now());
        return a;
    }

    // Called from the TP_WAIT callback (reg_on_wait_cb) with `w` guaranteed live. Not noexcept and
    // no catch around the lock_guard on mu_: a pool callback that lets an exception escape is
    // process death (std::system_error from the lock does not occur in practice on the
    // SRWLOCK-backed mutex), the same exposure as on_chain_fire.
    void on_fire(RegWatch& w) {
        bool do_emit = false;
        std::optional<ProbeJob> job;
        std::uint64_t gen = 0;
        {
            std::lock_guard lk(mu_);
            if (!w.active || stopping_)
                return; // being torn down - no re-arm, no dispatch
            const WatchMode old_mode = w.mode;
            // Build the re-arm job (two string copies) BEFORE any state changes: this
            // runs inside a TP_WAIT callback where an escaping std::bad_alloc is
            // process death (ce-1/cs-3). On failure the notification is consumed
            // into a Deferred re-arm with scalar-only bookkeeping and the sweeper
            // retries; the observation gap is recorded as usual and covered by the
            // synthetic fire on commit.
            if (w.probe == ProbeState::Idle) {
                // Scalar reads only (want_chain_locked is noexcept): a Target fire re-arms the
                // chain too, since every commit that attempted a chain replaces it.
                const bool chain_wanted = want_chain_locked(w, w.verify_probe);
                try {
                    job.emplace(ProbeJob{
                        w.root, w.subkey_w, w.subkey, core_, &w,
                        /*create_wait=*/w.wait == nullptr, probe_hook_, traversal_budget(),
                        name_hook_, nullptr,
                        /*confirm_commit=*/path_verify_interval().count() > 0 && !w.verify_probe,
                        /*is_verification=*/w.verify_probe,
                        /*want_chain=*/chain_wanted,
                        /*create_chain_wait=*/chain_wanted && w.chain_wait == nullptr,
                        chain_traversal_budget(), chain_hook_});
                } catch (...) {
                    w.armed = false;
                    if (old_mode == WatchMode::Target) {
                        w.needs_resync = true;
                        w.resync_epoch = ++resync_epoch_;
                    } else {
                        w.rearm_from_ancestor = true;
                    }
                    w.accepted_at = Clock::now();
                    w.grace_counted = false;
                    defer_admission_locked(w, DetachedLaunch::LaunchFailed);
                    nudge_locked();
                    return;
                }
            }
            w.armed = false; // this notification is consumed; the watch must re-establish
            notifications_consumed_.fetch_add(1, std::memory_order_relaxed);
            // RegNotifyChangeKeyValue is one-shot: every
            // consumed notification is a genuine coverage loss, Target mode or
            // Ancestor mode alike, until the re-arm below commits. Unconditional
            // - the mode gate lives only at commit_locked's positive site.
            mark_coverage_locked(w, SparkCoverage::None);
            // Emit when the key existed before this fire (it changed / was deleted).
            // The (re)appearance case - Ancestor mode resolving to Target - is only
            // knowable at commit: `rearm_from_ancestor` carries it there. Pure-
            // ancestor noise (a sibling changed while our target stays absent)
            // emits nowhere.
            do_emit = (old_mode == WatchMode::Target);
            if (old_mode == WatchMode::Target) {
                // Observation gap: from now until the re-arm commits, a change on
                // the key is not observed - the commit's synthetic fire covers it.
                w.needs_resync = true;
                w.resync_epoch = ++resync_epoch_;
            } else {
                w.rearm_from_ancestor = true;
            }
            if (job) {
                w.probe = ProbeState::Pending;
                w.probe_gen = ++gen_;
                gen = w.probe_gen;
                w.accepted_at = Clock::now();
                w.grace_counted = false;
            } else {
                // A probe is already outstanding (Pending/Deferred) - it will
                // re-establish; launching a second one would duplicate the
                // obligation. Nothing else in this branch wakes the sweeper for
                // the coverage mark just staged above (the `if (job)` branch's
                // own off-lock launch reaches its own nudge further down), so
                // nudge explicitly here.
                if (w.verify_probe) {
                    // It is a path VERIFICATION of this watch (#7836) and `armed` was
                    // just cleared above, so it now stands for the re-arm. It was staged with
                    // grace_counted = true and an old accepted_at; restart the ordinary re-arm
                    // grace from this fire. Scalar writes only (this is a TP_WAIT callback).
                    const auto now = Clock::now();
                    w.accepted_at = now;
                    w.grace_counted = false;
                    if (w.probe == ProbeState::Deferred) {
                        // The verification has NOT launched (a Deferred probe has no job
                        // and holds no target-set reference yet), so it is converted outright: it
                        // is now the re-arm, which the sweeper's Deferred case launches next pass
                        // as an ordinary one (the confirming read runs, the probe lane is used,
                        // verify_launched is not counted) at once, instead of at a verification
                        // backoff deadline stored before the fire. The refusals it took as a
                        // verification no longer apply.
                        w.verify_probe = false;
                        w.verify_admission_attempts = 0;
                        w.next_retry_at = now;
                        // An EVENT verification that never launched is gone, so its snapshot is
                        // void and the floor holds (row 5c; guarded on `snap != 0` inside the
                        // helper, so a converted PERIODIC verification leaves the debt alone).
                        // Scalar writes only (this is a TP_WAIT callback).
                        registry_chain::fire_converted_void(w.chain, now, chain_floor());
                    }
                    // A Pending verification is unchanged: its job really is running (or
                    // is staged for this pass, where refuse_launch_locked converts it if
                    // the launch is refused), and resolve_probe_locked, seeing the cleared
                    // `armed`, never commits its result (it holds no notification, #9604): an
                    // ok result is retried at once as an ordinary re-arm, a failed one takes
                    // the ordinary backend retry.
                }
                nudge_locked();
            }
        }
        // Fire before the re-arm is launched: a consumer may be fixing this change, and
        // the launch starts a thread. Every debt the re-arm carries is already recorded.
        // Fire with mu_ RELEASED: emit re-enters the engine under its own lock, and
        // an inline consumer re-arming would take our mu_ -> deadlock if held.
        // GUARDED: this runs inside a TP_WAIT callback, where an escaping exception
        // is process death, and SparkEmitFn can throw (std::bad_alloc from the
        // engine's own copies / queue push - see its declaration). The debt is
        // already recorded under mu_ above (`needs_resync`, set on exactly the
        // `do_emit` path), so a lost immediate fire is covered by the commit's
        // synthetic fire.
        // emit_ is read without a copy: stop() nulls it only after every callback
        // has been drained, so no write can race this read (ce-1).
        if (do_emit && emit_) {
            try {
                emit_(w.spark_key, SparkData{std::monostate{}});
            } catch (...) {
                emit_failed_.fetch_add(1, std::memory_order_relaxed);
                try {
                    spdlog::warn("spark_registry: emit for '{}' threw from the fire callback - "
                                 "the re-arm's synthetic fire covers it",
                                 ::yuzu::log_key_token(w.spark_key));
                } catch (...) {
                }
            }
        }
        std::optional<DetachedCall<ProbeResult>> stale;
        if (job) {
            // Launch-and-poll (amendment 8): never park one of the four pool
            // threads waiting on a probe. The sweeper commits the result.
            auto lr = probe_lane_.launch(std::move(*job));
            std::lock_guard lk(mu_);
            if (w.active && !stopping_ && w.probe == ProbeState::Pending && w.probe_gen == gen &&
                !w.call) {
                if (lr.status == DetachedLaunch::Launched) {
                    probe_launched_.fetch_add(1, std::memory_order_relaxed);
                    w.call = std::move(lr.call);
                } else {
                    defer_admission_locked(w, lr.status);
                }
                nudge_locked();
            } else if (lr.call) {
                stale = std::move(lr.call); // reservation cancelled (retired) - abandon off-lock
                probe_discarded_.fetch_add(1, std::memory_order_relaxed);
                if (stopping_ && !stale->done())
                    quarantined_.fetch_add(1, std::memory_order_relaxed); // sg-6: parked across stop
            }
        }
        // `stale` (if any) destroyed here: an abandon, the worker self-disposes.
    }

    /// The chain callback's first act, BEFORE any lock (#7877 R3 PR-A): one relaxed increment of
    /// the counter a test reads lock-free (registry_chain_callbacks_entered_for_test), so a test
    /// can tell a callback was entered while the sweeper it parked still holds mu_.
    void note_chain_callback_entered() noexcept {
        chain_callbacks_entered_.fetch_add(1, std::memory_order_relaxed);
    }

    // Called from the chain TP_WAIT callback (reg_on_chain_wait_cb) with `w` guaranteed live. A
    // chain signal is DEBT, never a fire: it records that an ancestor changed and nudges the
    // sweeper, which turns due debt into one event verification (chain_due_locked). Nothing here
    // allocates, emits, faults, launches, touches `armed`, coverage, `needs_resync` or a handle.
    // The one operation that can throw is the std::lock_guard on mu_ (std::system_error), which
    // on the SRWLOCK-backed mutex does not fail in practice; the function is not noexcept and has
    // no catch, deliberately: a pool callback that lets an exception escape is process death, the
    // same exposure as the merged on_fire, and a swallowing catch here would lose the signal and
    // with it the chain debt.
    void on_chain_fire(RegWatch& w) {
        std::lock_guard lk(mu_);
        if (!w.active || stopping_)
            return; // being torn down: the drain closes the wait, no debt to record
        chain_signals_.fetch_add(1, std::memory_order_relaxed);
        registry_chain::note_signal(w.chain, Clock::now(), chain_floor());
        nudge_locked();
    }

private:
    // ── tunables (atomics so the test seam can override without a rebuild) ──
    [[nodiscard]] std::chrono::milliseconds caller_wait_budget() const {
        return std::chrono::milliseconds(caller_wait_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds health_grace() const {
        return std::chrono::milliseconds(health_grace_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds sweep_cadence() const {
        return std::chrono::milliseconds(sweep_cadence_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds path_verify_interval() const {
        return std::chrono::milliseconds(path_verify_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds backend_retry_base() const {
        return std::chrono::milliseconds(backend_retry_base_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds admission_seed() const {
        return std::chrono::milliseconds(admission_seed_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds traversal_budget() const {
        return kRegProbeTraversalBudget;
    }
    /// The event-verification floor and the chain arm's own budget (#7877 R3 PR-A): their
    /// production constants (spark_registry_chain.hpp) unless a test control set a positive value.
    [[nodiscard]] std::chrono::milliseconds chain_floor() const {
        return std::chrono::milliseconds(chain_floor_ms_.load(std::memory_order_relaxed));
    }
    [[nodiscard]] std::chrono::milliseconds chain_traversal_budget() const {
        return std::chrono::milliseconds(
            chain_traversal_budget_ms_.load(std::memory_order_relaxed));
    }

    /// The enablement predicate of the ancestor event chain (#7877 R3 PR-A): ONE function, under
    /// mu_ (it reads `chain_control_`). The first term is the seed (TRUE), unless the `chain`
    /// test control overrides it; the seed is the ONLY thing
    /// the control overrides. The second term is the one-switch ruling (D2): an interval of 0
    /// means no chain, so the agent opens no watched key for rename detection when the sampled
    /// check is off. The last two are per-watch structural terms, fixed at watch(): a
    /// HKEY_CLASSES_ROOT view is a merged hive with no ancestors of its own to arm, and an empty
    /// subkey names a predefined root, which has none. Nothing here changes at run time in
    /// production (the interval and the seed are fixed at boot and at build); only the test
    /// control can flip it.
    [[nodiscard]] bool chain_enabled(const RegWatch& w) const noexcept {
        const bool on = chain_control_.has_value() ? *chain_control_
                                                   : chain_enabled_.load(std::memory_order_relaxed);
        return on && path_verify_ms_.load(std::memory_order_relaxed) > 0 &&
               w.root != HKEY_CLASSES_ROOT && !w.subkey.empty();
    }

    /// Whether a job built for `w` carries `want_chain` (the whole of the one rule, evaluated at
    /// the three ProbeJob construction sites). Every ARMING job (the establishment in watch(), the
    /// fire's re-arm, every Deferred retry) and every EVENT verification carries it while the
    /// chain is enabled; a PERIODIC verification (`verification` true) only when
    /// registry_chain::periodic_wants_chain says so: a partial chain that a retry can help (a
    /// transient, stale or install-failed cause, or any cause while the armed nodes have no wait
    /// (`wait_missing`), every interval) or whose warn has not been
    /// claimed yet (a permanent cause: once, unless the claim is refused by the hold-off or the
    /// staged line is dropped, which leaves the warn unclaimed), in either mode. The EVENT term is
    /// `snap != 0`: a verification the sweeper staged to answer owed chain debt (chain_due_locked)
    /// carries the snapshot until its harvest or its void, so it re-arms the chain like any arming
    /// job and the periodic rule never applies to it. `create_chain_wait` is decided beside it at
    /// each site: `w.chain_wait == nullptr`, never from the target's `create_wait`. Under mu_;
    /// scalar reads, noexcept (on_fire calls it from a TP_WAIT callback).
    [[nodiscard]] bool want_chain_locked(const RegWatch& w, bool verification) const noexcept {
        if (!chain_enabled(w))
            return false;
        if (!verification || w.chain.snap != 0)
            return true;
        return registry_chain::periodic_wants_chain(
            w.chain_cause, w.chain_partial_warned,
            registry_chain::wait_missing(w.chain_nodes, w.chain_wait != nullptr));
    }

    /// Under mu_: the chain test hook's `install` stage, at the ENTRY of install_chain_locked. The
    /// hook may throw (the install degrades) or park; a hook answer is ignored (no handle can be
    /// fabricated). A null hook is a no-op.
    void chain_stage_install_locked() const {
        if (chain_hook_ && *chain_hook_)
            (void)(*chain_hook_)(RegistryChainStage::install, 0);
    }

    /// Under mu_: the RECORD-ONLY stages (`repoint`, `disarm`, `retire`): they let a test see the
    /// order the install performed them in. They never throw and never park by contract, and a
    /// hook that does anyway is swallowed here so a test hook can never break the ordering
    /// guarantee the install gives the real handles.
    void chain_record_locked(RegistryChainStage stage) const noexcept {
        try {
            if (chain_hook_ && *chain_hook_)
                (void)(*chain_hook_)(stage, 0);
        } catch (...) {
        }
    }

    [[nodiscard]] std::size_t retiring_cap() const {
        return retiring_cap_.load(std::memory_order_relaxed);
    }

    void nudge_locked() {
        nudged_ = true;
        cv_.notify_one();
    }

    /// Coverage-transition marker (rung 9c PR-6 item 1):
    /// every coverage-transition site calls this and nothing else — three
    /// scalar writes, unconditional, never gated on the watch's prior
    /// coverage (there is no "edge" logic anywhere in this mechanism).
    /// Staging into SweepWork::established happens exactly once, later, at
    /// the sweep visit (sweep_locked()); dispatch happens exactly once, later
    /// still, in run_off_lock() with mu_ released (the established_ sink is
    /// never called from here, or from any of this function's callers).
    /// noexcept: reached from the noexcept recovery paths
    /// (reconcile_probe_launches_locked(), on_fire()'s TP_WAIT-callback catch)
    /// where an escaping exception is process death; std::chrono::steady_clock::now()
    /// is itself noexcept, so three scalar writes is all this may ever be.
    static void mark_coverage_locked(RegWatch& w, SparkCoverage c) noexcept {
        w.coverage = c;
        w.coverage_at = Clock::now();
        w.coverage_report_due = true;
    }

    static std::string describe_failure(const DetachedResult<ProbeResult>& r) {
        if (!r.has_value()) {
            switch (r.error()) {
            case DetachedCallError::WorkerThrew:
                return "registry mechanism: probe threw";
            case DetachedCallError::ResultAllocFailed:
                return "registry mechanism: probe result could not be boxed";
            }
            return "registry mechanism: probe failed";
        }
        return std::string("registry mechanism: could not arm any watch for the key (") + r->stage +
               ", err=" + std::to_string(r->err) + ")";
    }

    static std::chrono::milliseconds doubled(std::chrono::milliseconds base, unsigned attempts,
                                             std::chrono::milliseconds cap) {
        // base * 2^(attempts-1), saturating at cap (attempts >= 1).
        std::chrono::milliseconds d = base;
        for (unsigned i = 1; i < attempts && d < cap; ++i)
            d *= 2;
        return std::min(d, cap);
    }

    /// Count one refused launch: a VERIFICATION's refusal (either status) in
    /// `verify_admission_rejected_` ONLY, an arm's, re-arm's or retry's in the lane-cap and
    /// launch-failure counters as before, so those two count ordinary refusals and nothing
    /// else. Atomic increments only.
    void count_admission_refusal(bool verification, DetachedLaunch status) noexcept {
        if (verification)
            verify_admission_rejected_.fetch_add(1, std::memory_order_relaxed);
        else if (status == DetachedLaunch::Rejected)
            probe_admission_rejected_.fetch_add(1, std::memory_order_relaxed);
        else
            probe_launch_failed_.fetch_add(1, std::memory_order_relaxed);
    }

    /// Admission refused (lane cap / launch failure): keep the obligation, retry
    /// on the admission schedule. Never counts as a backend attempt. A refused
    /// VERIFICATION (`w.verify_probe`) is counted apart (count_admission_refusal) and backs
    /// off on its own schedule (`verify_admission_attempts`), leaving `admission_attempts`
    /// untouched. Under mu_.
    void defer_admission_locked(RegWatch& w, DetachedLaunch status) {
        count_admission_refusal(w.verify_probe, status);
        w.probe = ProbeState::Deferred;
        w.call.reset(); // nothing published (a launched call is never handed here)
        unsigned& attempts = w.verify_probe ? w.verify_admission_attempts : w.admission_attempts;
        ++attempts;
        w.next_retry_at =
            Clock::now() + doubled(admission_seed(), attempts, kRegAdmissionBackoffCap);
        // No coverage established on this path, in every calling context
        // (watch_incarnation's admission-refused branch, on_fire's job-throw
        // catch and re-arm-launch-refused branch, reconcile_probe_launches_
        // locked()'s noexcept recovery) - mark unconditionally, EXCEPT for a
        // refused VERIFICATION launch of a still-armed watch: its notify is
        // live, so a lane cap or launch failure must not demote it (#7836).
        if (!(w.verify_probe && w.armed))
            mark_coverage_locked(w, SparkCoverage::None);
    }

    /// A probe result whose commit-capture confirmation failed (#7877 item 31, R1; see
    /// ProbeJob::confirm_fresh_name): the commit is not accepted and the watch is retried on
    /// the ADMISSION schedule (D, 2D, ... capped at kRegAdmissionBackoffCap; `admission_attempts`
    /// resets at the next commit), not the 30 s backend ladder: a mismatch between two
    /// back-to-back reads is transient or adversarial, never an OS refusal, and a flapping
    /// path then costs a bounded, doubling number of probes. Not a fault by itself (the watch
    /// stays whatever it was); the ordinary grace still reports an overdue obligation, as for
    /// a refused launch, and the watch has no rename-and-recreate coverage until a commit is
    /// accepted: coverage is None meanwhile, and a once-per-episode warn (kind
    /// CommitUnconfirmed) is staged into `work` (logged off-lock by the sweeper; from
    /// watch() `work` is the call's local discard set, so there it is counter-only). Counts
    /// only its own counter: the DetachedLaunch statuses that defer_admission_locked counts
    /// would be a lie here. No log (under mu_, and watch() must never log). Under mu_.
    void defer_commit_unconfirmed_locked(RegWatch& w, SweepWork& work) {
        commit_capture_retry_.fetch_add(1, std::memory_order_relaxed);
        w.probe = ProbeState::Deferred;
        w.call.reset();
        ++w.admission_attempts;
        w.next_retry_at = Clock::now() + doubled(admission_seed(), w.admission_attempts,
                                                 kRegAdmissionBackoffCap);
        // No coverage is established by an unaccepted result, in every calling context.
        mark_coverage_locked(w, SparkCoverage::None);
        stage_warn_locked(work, SweepWork::StagedWarn::Kind::CommitUnconfirmed, w, 0,
                          /*win32=*/false,
                          "the key's name could not be confirmed by a second read at commit");
    }

    /// A VERIFICATION result that a concurrent fire converted into the re-arm (the fire cleared
    /// `armed` while the verification was outstanding), for a result with a name a commit would
    /// have to confirm: the job registered no notification (#9604) and ran no confirming read
    /// (it was launched as a verification), so it is NOT committed. The watch is retried at once
    /// as an ordinary re-arm (not a verification, so the retry job arms and confirms) with
    /// the observation gap the fire already recorded. At once, not on the admission backoff:
    /// the fire is a real change the verification merely collided with, a 50 ms wait would
    /// only push the watch past its 50 ms grace and report a fault for it, and the loop is
    /// bounded by the fires themselves: a verification is staged at most once per interval
    /// (`last_verify_at`), so this can recur at most once per interval. A retry whose own
    /// confirmation fails takes the ordinary backoff (defer_commit_unconfirmed_locked).
    /// Grace: the retry REPLACES the re-arm the fire's own probe was to complete, so while the
    /// grace of that obligation has not yet been counted its clock restarts here, as on_fire
    /// restarted it at the fire; an obligation already reported overdue keeps its fault and its
    /// count (no second count). The restart is bounded: this runs at most once per verification,
    /// and the extra latency is one probe plus the sweeper's polling of it. Counts in
    /// commit_capture_retry_. No warn: nothing unusual happened. Coverage stays the None the fire
    /// marked (on_fire marks it unconditionally); the sweeper's next wake is computed from
    /// `next_retry_at` (a Deferred watch), so no nudge is needed. Under mu_.
    void retry_fire_converted_locked(RegWatch& w) {
        commit_capture_retry_.fetch_add(1, std::memory_order_relaxed);
        retry_rearm_now_locked(w);
    }

    /// The scalar half of an at-once re-arm retry, shared by retry_fire_converted_locked, by
    /// fail_decided_move_locked, by every other fire-converted verification result (an
    /// Ancestor-mode result, an unreadable name or the verification-only root outcome: no name to
    /// confirm, so not a confirmation retry and no `commit_capture_retry` count) and by
    /// refuse_launch_locked. The grace of the obligation a fire recorded restarts here unless it
    /// was already reported. fail_decided_move_locked has no fire: the verification it judges was
    /// staged with `grace_counted` set, so grace does not restart there, and its fault is already
    /// staged. Scalar writes only. Under mu_.
    void retry_rearm_now_locked(RegWatch& w) {
        w.probe = ProbeState::Deferred;
        w.call.reset();
        w.next_retry_at = Clock::now();
        if (!w.grace_counted)
            w.accepted_at = w.next_retry_at;
    }

    /// A verification of an Ancestor-mode watch found the TARGET present (A3: the key was
    /// re-created above a moved shelter, or the key appeared beside a shelter that vanished): the
    /// result is NOT committed (it holds no notification, its fresh name was read after an open
    /// an administrator can race and it carried no confirming read), so an ordinary confirmed
    /// re-arm is staged at once; its
    /// Target commit marks Notification and emits the appearance, both eventually, in no order.
    /// This is a NEW obligation, not a continuation: staging the verification set
    /// `grace_counted` (so grace could not fault it), and only a fire resets that, so the
    /// retry restarts the grace itself (`accepted_at = now`, `grace_counted = false`);
    /// otherwise a hung, refused or never-confirmed retry would leave the watch unfaulted. Never
    /// counts in `commit_capture_retry` (that counter keeps its two causes). The appearance bit is
    /// set so the retry emits only if it lands on the target. Scalar writes only. Under mu_.
    void retry_ancestor_appeared_locked(RegWatch& w) {
        verify_ancestor_appeared_.fetch_add(1, std::memory_order_relaxed);
        stage_ancestor_rearm_locked(w);
    }

    /// The scalar tail of an Ancestor-mode verdict that found the watch must MOVE: the appeared
    /// target (above) and a re-commit verdict (A1, A4 and the RootHeld and Deleted rows with a
    /// clean walk), which stages an ordinary re-arm here because the verification's own handle
    /// holds no notification (#9604). The held notify is left in place until that re-arm commits,
    /// but it need not cover what was found (a moved shelter's handle follows the renamed key, and
    /// a deleted held key has already completed its notify), so any unobserved window lasts until
    /// the re-arm commits. The re-arm is a new obligation (grace restarts here) and carries the
    /// appearance bit, so it emits if the target exists by the time it runs. Scalar writes only.
    /// Under mu_.
    void stage_ancestor_rearm_locked(RegWatch& w) noexcept {
        w.probe = ProbeState::Deferred;
        w.call.reset();
        w.next_retry_at = Clock::now();
        w.accepted_at = w.next_retry_at;
        w.grace_counted = false;
        w.rearm_from_ancestor = true;
        w.unverifiable_streak = 0; // a decided result
        w.undecided_warned = false;
    }

    /// The harvest of an EVENT verification (`snap != 0`: nothing else sets it) ended WITHOUT a
    /// decided, installed answer: a strike, an excused delete, a fault, an Ancestor re-arm verdict,
    /// an appearance, or a decided answer whose install degraded. The snapshot is void and the
    /// floor holds (`snap = 0; due_at = max(now, last_launch_at + floor)`,
    /// registry_chain::void_snapshot);
    /// `gen` and `settled` are untouched, so the debt stays owed. A harvest of a PERIODIC job
    /// (`snap == 0`) owed nothing and touches no debt scalar, so the guard is here, once, for
    /// design rows 7 to 9. The fire-converted resolution (row 10) has its own guarded call. Scalar
    /// writes only, nothing allocates (the callers run it BEFORE anything that can throw). Under
    /// mu_.
    void void_event_snapshot_locked(RegWatch& w) noexcept {
        if (w.chain.snap != 0)
            registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());
    }

    /// Genuine backend failure: retry on the 30 s doubling schedule, report the
    /// watch Faulted (the sweeper dispatches the edge). Under mu_.
    void fail_backend_locked(RegWatch& w, const char* reason) {
        probe_backend_failed_.fetch_add(1, std::memory_order_relaxed);
        w.probe = ProbeState::Deferred;
        w.call.reset();
        ++w.backend_attempts;
        const auto now = Clock::now();
        w.next_retry_at =
            now + doubled(backend_retry_base(), w.backend_attempts, kRegBackendRetryCap);
        if (!w.faulted_now) {
            w.faulted_now = true;
            w.fault_reason = reason;
        }
        // A decided-move re-arm token does not accrue while the watch waits out this delay.
        registry_chain::hold_moves(w.move_budget, now, w.next_retry_at, backend_retry_base());
        // Genuine backend failure - no coverage, in every calling context
        // (commit_locked's no-TP_WAIT branch, resolve_probe_locked's failure
        // branch) - mark unconditionally.
        mark_coverage_locked(w, SparkCoverage::None);
        spdlog::warn("spark_registry: establishing '{}' failed ({}) - watch is deaf until the retry",
                     ::yuzu::log_key_token(w.spark_key), reason);
    }

    /// A verification DECIDED that a Target watch no longer covers its path (#10167): the key
    /// moved, the path names another key, or the path is lost. That is not a backend failure, so
    /// while the watch's move budget has a token the fault edge is staged and the watch re-arms at
    /// once, with no backend attempt counted; the re-arm's commit emits the owed resync. With no
    /// token, and for the 'hive unloaded' name verdict, it takes the backend retry like any
    /// failure. That exception covers the name verdict only: a check that runs after a user hive
    /// is already gone sees the path as lost and re-arms at once, and the ordinary unload route
    /// (the held handle fires, the watch re-arms by path) does not come through here and was
    /// already immediate. Under mu_.
    void fail_decided_move_locked(RegWatch& w, const char* reason) {
        if (std::string_view{reason} == kReasonHiveUnloaded ||
            !registry_chain::take_move(w.move_budget, Clock::now(), backend_retry_base())) {
            fail_backend_locked(w, reason);
            return;
        }
        if (!w.faulted_now) {
            w.faulted_now = true;
            w.fault_reason = reason;
        }
        mark_coverage_locked(w, SparkCoverage::None);
        retry_rearm_now_locked(w);
        spdlog::warn("spark_registry: '{}': {} - re-establishing the watch at once",
                     ::yuzu::log_key_token(w.spark_key), reason);
    }

    /// THE ancestor chain install (#7877 R3 PR-A): the only WRITER of the chain handles and the
    /// chain cause of a live watch (`w.chain_set`, `w.chain_wait`, `w.chain_cause`, the node
    /// scalars; drain_watch drops the set at teardown). The chain wait is armed here and, for a
    /// held check that answered Same, again on the same set in resolve_held_locked. Other
    /// `w.chain*` fields are written elsewhere: `chain_due_since` and `chain_starved` by
    /// chain_due_locked and clear_chain_starvation_locked (called from chain_due_locked, from the
    /// sweep for a watch that is not Idle and from the launch of an event verification),
    /// `chain_starved_warned` also by the warn claim and its give-back, `chain_partial_warned` by
    /// the warn claim and the install of a complete chain, `chain_repair_pull_pending` by this
    /// function and apply_chain_repair_pull_locked.
    /// Returns whether it installed (or, by rule 1, kept the watch's chain): false ONLY when it
    /// degraded at its entry (cause `install_failed`). An installed partial or empty chain,
    /// `exhausted`, `too_deep`, `budget` and `no_wait` included, returns true. Under mu_, called
    /// only with an `ok` result. Defined here, once and inline: the lexical gate (chain pin 10)
    /// reads the first occurrence of this header, so a forward declaration would make it read the
    /// wrong body.
    ///
    /// RULE 0, for every path: the result's chain is taken OUT of `res` (into the watch, or into
    /// `work.old_chains`), never left in it, because commit_locked's `res` dies at scope end
    /// UNDER mu_ and would close up to 63 keys there. A visit INSTALLS (retiring the WATCH's
    /// superseded chain) or DISPOSES (retiring the RESULT's), never both, so at most one
    /// old_chains entry per visit is what it pushes, inside the reservations every caller makes
    /// (the sweeper's per pass, watch()'s local `discards`).
    /// Nothing here allocates after that: the one allocation-capable call is the try-guarded
    /// stage_warn_locked.
    ///
    /// RULE 1, a result that attempted no chain (`NotAttempted`: the job was built with
    /// `want_chain` false): KEEP the watch's chain. The KEEP TRIPWIRE: if the watch HAD a chain
    /// (cause not `off`) that was armed for a different depth than the new held depth, mark it
    /// `stale` (partial, so the next periodic verification re-arms it) and count that once per
    /// episode; no warn. A complete, root or stale chain is measured by its node count, a kept
    /// partial chain by `chain_armed_held`, because a partial chain holds fewer nodes than its
    /// depth calls for by construction (registry_chain::kept_chain_stale). A watch whose chain is
    /// `off` never installed one and is exempt.
    ///
    /// Otherwise a REPLACEMENT (the result attempted a chain, with zero or more nodes) of EVERY
    /// node arm_chain armed, in configured-path order: the wait is repointed at the new event, or
    /// disarmed when the new chain has no node, BEFORE the superseded chain is retired, so a
    /// retired key never signals an event a live wait still points at.
    bool install_chain_locked(RegWatch& w, ProbeResult& res, SweepWork& work) {
        using registry_chain::ChainCause;
        using registry_chain::ChainResult;
        // Rule 0's result-side disposal. Pushes only what exists, inside the reservations.
        const auto dispose_result = [&]() {
            if (res.chain_set)
                work.old_chains.push_back(std::move(res.chain_set));
        };
        try {
            chain_stage_install_locked(); // the test seam: may throw or park, at the ENTRY
        } catch (...) {
            // Degrade, never fail: the result's chain is disposed off-lock, the watch's own chain
            // is KEPT (the throw precedes the repoint) with a cause that says it may be deaf.
            dispose_result();
            w.chain_cause = ChainCause::install_failed;
            chain_partial_total_[static_cast<std::size_t>(ChainCause::install_failed)].fetch_add(
                1, std::memory_order_relaxed);
            return false;
        }
        if (res.chain_result == ChainResult::NotAttempted) {
            dispose_result(); // empty in practice: nothing was armed
            if (registry_chain::kept_chain_stale(w.chain_cause, w.chain_nodes, res.held_components,
                                                 w.chain_armed_held)) {
                const bool first_of_episode = registry_chain::kept_chain_counts(
                    w.chain_cause, w.chain_nodes, res.held_components, w.chain_armed_held);
                w.chain_cause = ChainCause::stale;
                if (first_of_episode) {
                    chain_kept_stale_.fetch_add(1, std::memory_order_relaxed);
                    chain_partial_total_[static_cast<std::size_t>(ChainCause::stale)].fetch_add(
                        1, std::memory_order_relaxed);
                }
            }
            return true;
        }
        // A REPLACEMENT. (a) An initial establishment (or the first chain of a watch) brings its
        // own never-armed wait.
        if (!w.chain_wait && res.chain_wait)
            w.chain_wait = res.chain_wait.release();
        // (b) BEFORE anything is retired: repoint the wait at the new event, or disarm it.
        if (res.chain_nodes > 0 && w.chain_wait) {
            ::SetThreadpoolWait(w.chain_wait, res.chain_set->event.get(), nullptr);
            chain_record_locked(RegistryChainStage::repoint);
        } else if (w.chain_wait) {
            ::SetThreadpoolWait(w.chain_wait, nullptr, nullptr);
            chain_record_locked(RegistryChainStage::disarm);
        }
        // (c) Retire the superseded chain (every registration on it is on the OLD event).
        chain_record_locked(RegistryChainStage::retire);
        if (w.chain_set)
            work.old_chains.push_back(std::move(w.chain_set));
        // (d) Adopt the new one. A set with zero nodes is still installed; it closes at the next
        // replacement. A new chain has all its registrations, so held checks may run on it.
        w.chain_set = std::move(res.chain_set);
        w.chain_held_barred = false;
        // (e) Scalars, and the cause by PRECEDENCE (a recorded degrade first, never the count).
        w.chain_armed_mask = res.chain_armed_mask;
        w.chain_nodes = res.chain_nodes;
        w.chain_armed_held = res.held_components;
        const ChainCause previous_cause = w.chain_cause;
        const ChainCause cause = registry_chain::install_cause(
            res.chain_cause, res.chain_nodes, registry_chain::expected_nodes(res.held_components),
            /*has_wait=*/w.chain_wait != nullptr, /*root_outcome=*/res.held_components == 0);
        w.chain_cause = cause;
        chain_installed_total_.fetch_add(1, std::memory_order_relaxed);
        if (registry_chain::is_partial(cause))
            chain_installed_partial_.fetch_add(1, std::memory_order_relaxed);
        chain_partial_total_[static_cast<std::size_t>(cause)].fetch_add(1, std::memory_order_relaxed);
        if (registry_chain::is_partial(cause))
            // The line is claimed off-lock once per partial episode (stage_warn_locked checks the
            // flag; a claim the one hour hold-off refuses, or a staged line that is dropped, leaves
            // the flag clear, so the watch is then repaired at every periodic check until a claim
            // succeeds); try-guarded inside, so a failure drops the diagnostic and never the
            // install. A refused empty or doubled-separator cut records `denied` with
            // ERROR_INVALID_NAME (arm_chain); the shared cause text would read as an access refusal
            // there, so this site alone says what it is (an open that the registry itself refused
            // as an invalid name reads the same, hence "or invalid"). The cause enum and its text
            // are unchanged.
            stage_warn_locked(work, SweepWork::StagedWarn::Kind::ChainPartial, w,
                              static_cast<LONG>(res.chain_err), /*win32=*/true,
                              (cause == ChainCause::denied &&
                               res.chain_err == static_cast<DWORD>(ERROR_INVALID_NAME))
                                  ? "the key path has an empty or invalid component"
                                  : registry_chain::chain_cause_text(cause));
        else
            w.chain_partial_warned = false; // a complete (or root) chain ends the episode
        if (registry_chain::is_transient_partial(cause) && !registry_chain::is_partial(previous_cause) &&
            previous_cause != ChainCause::off && path_verify_interval().count() > 0) {
            // PROMPT REPAIR of a transient degrade (a scheduling rule beyond the debt table, which
            // it does not touch, and beyond the rule that an installed partial chain still settles
            // a decided harvest). A complete or root chain was just REPLACED by a partial one for a
            // TRANSIENT cause (registry_chain::is_transient_partial: the arm's time budget, a
            // resource error, no wait): without this the watch stays partial until its next
            // PERIODIC verification, which can be a whole interval away (the interval is the
            // operator's, up to 86400 s). The periodic verification already carries the chain for a
            // transient partial chain (periodic_wants_chain) and repairs it, so this only moves its
            // next-due time to about one floor from now: last_verify_at is set so that `now -
            // last_verify_at >= interval` holds after one chain floor, and next_wake_locked already
            // reads last_verify_at, so the sweeper's existing wait computes the new wake (no new
            // wait point). It never makes the verification due LATER than it already was, it needs
            // a previous chain that exists (`previous_cause` is not `off`: a first install gets no
            // pull), it launches through the ordinary staging (the verification lane's room test
            // and the admission backoff apply unchanged), and it is used AT MOST ONCE per partial
            // episode: it needs a NON-partial previous chain, and an episode ends only when a
            // complete or root chain installs, so a repair that also degrades (the previous chain
            // is then partial) falls back to the normal interval. Permanent causes (denied,
            // vanished, too deep, ...) are never pulled: the path itself causes them, so a retry
            // would repeat. Counted in chain_repair_pulls (test counter). The stamp itself is
            // applied by apply_chain_repair_pull_locked, AFTER the caller's own last_verify_at
            // stamp (commit_locked stamps at its end, past this install).
            w.chain_repair_pull_pending = true;
            chain_repair_pulls_.fetch_add(1, std::memory_order_relaxed);
        }
        return true;
    }

    /// Under mu_, scalar writes only. Applies the pull-forward install_chain_locked decided: sets
    /// last_verify_at so that `now - last_verify_at >= interval` holds after one chain floor (never
    /// later than it already was). Called by the two install callers after their own stamp.
    void apply_chain_repair_pull_locked(RegWatch& w) noexcept {
        if (!w.chain_repair_pull_pending)
            return;
        w.chain_repair_pull_pending = false;
        const auto due_last = Clock::now() + chain_floor() - path_verify_interval();
        if (w.last_verify_at > due_last)
            w.last_verify_at = due_last;
    }

    /// A probe result for a LIVE watch, matched by generation. Under mu_; every
    /// handle it supersedes goes into `work` for off-lock disposal.
    void commit_locked(RegWatch& w, ProbeResult res, SweepWork& work) {
        w.probe = ProbeState::Idle;
        w.call.reset();
        // The structural guard of #9604: only a result that registered a notification may be
        // installed. resolve_probe_locked routes every verification result away from here, so
        // this is not reached; if it ever is, the unarmed handle is disposed off-lock and the
        // watch takes the visible backend fault and retry instead of going silently deaf.
        if (!res.armed || !res.target) {
            work.dead_results.push_back(std::move(res));
            fail_backend_locked(w, "registry probe result holds no notification");
            return;
        }
        if (!w.wait)
            w.wait = res.wait.release(); // initial establishment brought its own wait
        if (!w.wait) {
            work.dead_results.push_back(std::move(res));
            fail_backend_locked(w, "no TP_WAIT to arm");
            return;
        }
        // #7658: a watch has now COMMITTED (the one commit chokepoint: watch() and the sweeper's
        // harvest of an arm, retry or re-arm both reach it), so stats().registry_verify engages
        // once the path check is also configured. Under mu_, one relaxed atomic store: no OS call,
        // no emit(), no fault(), no allocation. commit_locked runs on whichever thread holds mu_:
        // watch()'s caller, or the sweeper thread for its retry and its re-arm. A fresh
        // establishment that failed returned above and never reaches this line. Never reset: not by
        // the last unwatch(), not by stop() (which is sticky).
        registry_engaged_.store(true, std::memory_order_relaxed);
        // Retire the superseded key/event (closing a real key signals the OLD event, which is
        // exactly why each arming probe brings its own) - off-lock. A superseded or retired
        // predefined root is never closed (RegKeyHandle::reset, guard 1): that close would
        // signal every notify pending on the shared pseudo-handle. So its own pending notify
        // registration (about 90 B of kernel paged pool plus the event reference) stays
        // queued on the shared pseudo-handle. Measured on HKCU (Round 2 rig, build
        // 26100.2605): it drains at the next change of a top-level child of that root, and at
        // an open of the pseudo-handle with a null or empty subkey, or a close of it, by any
        // code in the process (the legacy guard does this); a pending HKU root notify also
        // signalled on a hive load (12 of 12; a user logon is expected to load one, inferred).
        // For HKLM and HKCR this was not measured: it is inferred that they drain rarely, so
        // the registration may live until process exit. The cost is bounded per arm or retire
        // cycle, not capped in aggregate. A verification never opens,
        // arms or closes the root handle itself, but the re-arm staged by a RootHeld x FA verdict
        // (ancestor_verdict answers Recommit) retires a root registration when it commits, as do
        // policy pushes, retries and abandoned probe results.
        // Round 2 rig, build 26100.2605, RESULTS.md.
        if (w.target)
            work.old_targets.push_back(std::move(w.target));
        w.target = std::move(res.target);
        w.mode = res.mode;
        // The ancestor chain, after the target install: REPLACE when the job attempted one, KEEP
        // otherwise (rule 1). Never throws out of here (it degrades), so the commit proceeds.
        (void)install_chain_locked(w, res, work);
        // The name of the handle just installed (probe-time, then confirmed by a second read
        // when the check was on at launch; allocated on the worker, so this is a nothrow
        // move). A commit of a non-root watch that recorded none (a Target key, or an Ancestor
        // shelter that is not a predefined hive root, which has no name to read) disables the
        // primary name compare for this watch until a later commit does: counted every time,
        // never a fault (an unreadable name is not proof of a rename), and warned once per
        // watch while the check is on (a commit that records a name re-arms the warn).
        w.commit_unconfirmed_warned = false; // an accepted commit ends a deferral episode
        // A new handle ends the episode of the old one (#7877 item 32): the strike streak, the
        // deleted excuse and the blind-episode warn all belong to the handle that was replaced,
        // so the next blind result after a recovery warns again and a repeated delete race on a
        // long-lived watch cannot walk it to a false fault. The lines item 32 and 33 add to
        // commit_locked cannot throw out of it: scalar writes plus stage_warn_locked, whose
        // staging allocation is try-guarded (a failure drops the line). commit_locked as a whole
        // is NOT nothrow: the Emit staging below (under a pending resync debt) copies spark_key
        // into a std::string and can throw bad_alloc. The push precedes the needs_resync clear, so the debt is kept, and the sweep pass
        // unwinds (unwind_pass_locked); the sweeper re-stages the debt on a later pass.
        w.undecided_warned = false;
        w.unverifiable_streak = 0;
        w.deleted_excused = false;
        w.shelter_constrained_warned = false;
        w.shelter_constrained = res.walk_refused > 0;
        w.committed_name = std::move(res.key_name);
        if (!w.committed_name.empty()) {
            commit_name_recorded_.fetch_add(1, std::memory_order_relaxed);
            w.name_missing_warned = false;
            w.unnamed_strike_spent = false; // a recorded name ends the unnamed episode
            w.unnamed_strike_count = 0;
        } else if ((w.mode == WatchMode::Target && !w.subkey.empty()) ||
                   (w.mode == WatchMode::Ancestor && !held_is_hive_root(w))) {
            commit_name_missing_.fetch_add(1, std::memory_order_relaxed);
            // Only with the check on: with it off nothing ever compares this name, so "the
            // rename check is off for this watch" would describe a check that is not running.
            if (path_verify_interval().count() > 0)
                stage_warn_locked(work, SweepWork::StagedWarn::Kind::NameMissing, w,
                                  res.key_name_status, /*win32=*/false,
                                  "the key's canonical name could not be read at commit");
        }
        // A shelter installed after the walk was refused at an ancestor (#7877 item 33): counted
        // at every such commit, and warned while the check is on (the flag was reset above, so
        // each commit may warn at most once, and nothing re-arms it between commits: a clean
        // decided sample clears shelter_constrained together with the flag, and only a commit
        // sets shelter_constrained again), so a constrained shelter is never silent.
        if (res.walk_refused > 0) {
            commit_shelter_constrained_.fetch_add(1, std::memory_order_relaxed);
            if (path_verify_interval().count() > 0)
                stage_warn_locked(work, SweepWork::StagedWarn::Kind::ShelterConstrained, w,
                                  static_cast<LONG>(res.walk_refused_err), /*win32=*/true,
                                  "an ancestor of the path refused the walk's open");
        }
        ::SetThreadpoolWait(w.wait, w.target->event.get(),
                            nullptr); // the ONLY place the TARGET wait is armed
        // (the chain's wait is armed only in install_chain_locked)
        w.armed = true;
        w.backend_attempts = 0;
        w.admission_attempts = 0;
        w.verify_admission_attempts = 0;
        w.grace_counted = false;
        w.last_verify_at = Clock::now(); // the commit just opened the path: counts as verified
        apply_chain_repair_pull_locked(w); // a transient chain degrade pulls the next check in
        // The one positive coverage site: Target mode has live OS-level
        // notification coverage, Ancestor mode does not (it watches the PARENT
        // for the target's appearance, not the target itself) - unconditional
        // gate on res.mode alone, never special-cased away for Ancestor:
        // a Target -> Ancestor transition (the target was deleted; the re-arm
        // resolved to the parent) is a real coverage loss that must overwrite
        // whatever Notification the engine has cached. This single line also
        // covers the Ancestor -> Target appearance case below (w.mode is
        // already the new mode here) and the ordinary re-arm-stays-Target case.
        mark_coverage_locked(w, w.mode == WatchMode::Target ? SparkCoverage::Notification
                                                             : SparkCoverage::None);
        if (w.faulted_now) {
            w.faulted_now = false;
            w.fault_reason = "recovered";
        }
        // Appearance: a fire-triggered re-arm that left Ancestor mode and landed on
        // the target. Folded into the resync obligation (fresh epoch) so it takes
        // the one Emit staging path below - and its restore-on-throw handling.
        // An initial establishment never sets the bit, so it never emits here.
        if (w.rearm_from_ancestor && w.mode == WatchMode::Target) {
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
        }
        w.rearm_from_ancestor = false;
        if (w.needs_resync) {
            work.actions.push_back(
                {SweepWork::Action::Kind::Emit, w.spark_key, false, "", w.resync_epoch});
            w.needs_resync = false; // submitted below; restored only if the submit throws
            synthetic_fires_.fetch_add(1, std::memory_order_relaxed);
        }
        // `res` (now holding only the pool lease) drops here - not the last ref.
    }

    /// The verdict on a periodic path verification (#7836); `r` came from a probe
    /// that was launched against an ARMED watch of either mode (never the empty-subkey root-key
    /// watch). The result is never committed: it holds no notification (#9604). The live handle
    /// and notify stay in place unless the path is lost or a re-arm the verdict staged replaces
    /// them, and whatever the probe opened is discarded off-lock. Under mu_. The name
    /// verdict (name_verdict_locked) is string compares and counters only (no OS call,
    /// no allocation); the failure branches reach fail_backend_locked, which logs.
    ///
    /// A TARGET-mode watch is judged by rows 1-6 below. An ANCESTOR-mode watch (its target does not
    /// exist; it holds the nearest existing ancestor) skips row 1 and is judged by
    /// resolve_ancestor_verify_locked: the same C, H, F and the same strike rule, but a TOTAL
    /// table, registry_verdict::ancestor_verdict (held kind or proven loss x fresh class: the
    /// target opened, a clean readable ancestor, a refused ancestor, the hive root, an unreadable
    /// ancestor name, no result), which stages a re-arm on a better shelter (A1, A4), stages an
    /// ordinary confirmed re-arm when the target appeared (A3), faults on a proven loss with
    /// nothing committable or a shallower or unrelated shelter (A2, A5f), discards an unchanged
    /// shelter (A6, A6c) and strikes on every undecided cell (A7). The verification of a
    /// root-sheltered watch never opens, closes, duplicates, name-queries or arms the hive root
    /// (probe_once's root outcome); a result that outcome produced for a verification a fire
    /// converted into the re-arm is retried at once, never committed (resolve_probe_locked). A
    /// root-sheltered watch is recovered after a hive reload by THIS sampled verification: no
    /// notification is PROMISED to bring it back (in some runs the load's signal or an owed event
    /// verification does, in some nothing does; the load's notification can be consumed while the
    /// re-arm finds the path not yet openable; see the header block near :224-231, and cases W20a
    /// and W20b, which run a 1 s interval), and no chain signal substitutes. An EVENT verification
    /// (staged for owed chain debt, `w.chain.snap != 0`) is judged by the same rows;
    /// finish_verify_locked tells the two apart. R-1 limit: the walk runs every sample, and its 50
    /// ms traversal budget (kRegProbeTraversalBudget) is not widened for verification, so a hive
    /// slow enough to exceed it answers ERROR_TIMEOUT (a failed result, a strike): three in a row
    /// fault the watch, and the retry re-establishes it. The strike rule on an unreadable held name
    /// is measured only on Windows build 26100; earlier builds are not covered.
    ///
    /// Notation (#7877 item 31, R1): C = w.committed_name, the probe-time name of
    /// the handle the watch holds; H = r->held_name, that SAME handle's name read now
    /// through the verification's own reference to the target set; F = r->key_name, the fresh key
    /// the probe opened. Precedence, first match wins:
    ///   1. A Target-mode watch whose result is in Ancestor mode: the target path no longer
    ///      resolves (a parent was renamed away, or the key deleted before its notification
    ///      was consumed). The live handle follows the renamed tree and is deaf to the path:
    ///      fault, owe a synthetic fire, and re-open the path at once within the watch's move
    ///      budget (#10167, fail_decided_move_locked), else on the ordinary backend retry
    ///      (either recovers through commit_locked). While the path is still absent that retry
    ///      commits in Ancestor mode, and that watch is then verified like any other (item 33).
    ///   2. PRIMARY, held versus commit-time: H != C, with both readable and C recorded.
    ///      Unconditional on `r->ok`: it runs on every result the worker returns,
    ///      including a failed fresh open (a deny-ACE re-creation fails the open with
    ///      access-denied, yet the held name has still moved). C is the name the probe read
    ///      on the worker after its open and arm, and (when the check was on at launch, which
    ///      it is for any watch this function judges unless a test raised the interval after
    ///      establishment) a commit is accepted only when a second by-path read confirmed it
    ///      (ProbeJob::confirm_fresh_name), so a rename landing between the open and the first
    ///      read is not recorded as C; a verification a concurrent fire converted into the
    ///      re-arm is retried so that it is confirmed too (retry_fire_converted_locked).
    ///      The window that remains is a flip between the two back-to-back reads, which the
    ///      next verification catches. H is read once, so a rename still in effect when H was read
    ///      is caught on the first verification after it, whether or not the path was re-created.
    ///      Runs only for a watch whose commit RECORDED a name (commit_name_missing counts the ones
    ///      that did not). A held name past the 64 KiB cap (raw 0x80000005) while C was recorded is
    ///      the same verdict: C fit, H does not, so they differ. Fault: key moved.
    ///   3. STATUS_HIVE_UNLOADED (0xC0000425) on the held query: lost, fault "hive
    ///      unloaded". RACE-REACHABLE ONLY: a profile unload fires every held handle
    ///      (a standalone probe on the rig saw all four held handles answer 0xC0000425,
    ///      probes/unload-run5.local.out, 2026-11-24, author-reported; an unload against
    ///      THIS mechanism is not measured), and normally the TP callback reaches on_fire
    ///      first, clears `armed` and turns this verification into the re-arm (so this row is
    ///      not reached and the re-arm walks to the HKU root without a fault; the shelter
    ///      there is the predefined handle itself, assigned by the walk, never closed, and a
    ///      verification of it never touches it); this verdict
    ///      stands only when the sweeper resolves the probe BEFORE the callback takes mu_.
    ///      Same event, two outcomes, both converge; the absence of this reason is not
    ///      evidence about unloads.
    ///   4. SECONDARY, fresh versus held (a Target result only): F != H, both readable
    ///      (or F past the cap while H was readable: they differ):
    ///      the path now resolves to a DIFFERENT key object while the held key did not
    ///      move (a user-hive HKCR class key shadowing the machine one, a registry link
    ///      re-pointed). Its window is a shadowing landing between the fresh open and the
    ///      fresh-name query, which the next sample catches. Measured on a rig
    ///      (2026-11-26): NtQueryKey through HKCR reports the underlying key's name (per-user
    ///      `_Classes` or machine `SOFTWARE\Classes`); a per-user key appearing over a held
    ///      machine key and a link re-pointed are each pinned through the real mechanism
    ///      by a committed case (test_spark_mechanism.cpp, "(#7877 item 31, HKCR)" and
    ///      "(#7877 item 31, link)") and give one fault with this reason.
    ///      Fault: re-pointed.
    ///   5. Otherwise, UNDECIDED: the open was refused, the hook or probe threw, a
    ///      name could not be read, or no held name was asked for. The watch keeps its handle,
    ///      and an undecided result is a STRIKE (#7877 item 32, R2): the THIRD consecutive strike
    ///      faults the watch with kReasonUnverifiable, owing the observation gap, so an
    ///      administrator who can FORCE the persistent case (UP-1: a link re-pointed, or an HKCR
    ///      key shadowed, onto a target that denies only KEY_NOTIFY to the agent, so the fresh
    ///      open is refused while the held name does not move; also an unreadable name, an
    ///      unreadable held name, handle exhaustion) cannot leave it Healthy and deaf; the
    ///      ordinary backend retry then re-opens the path. The streak (RegWatch::
    ///      unverifiable_streak) counts RESULTS, one per call of this function however many of
    ///      the path, the fresh name and the held name failed; a refused launch, a job that was
    ///      never launched, a verification a fire converted into the re-arm and a job that never
    ///      returns are not results. It is reset by a decided result (row 6) and by every
    ///      accepted commit, and it is NOT time-bounded: results separated by refused launches
    ///      or a long quiet stretch still add up. A held key that answers STATUS_KEY_DELETED
    ///      (0xC000017C) where that is the SOLE indecision (the path resolved and the fresh name
    ///      was readable) is EXCUSED once per installed handle (RegWatch::deleted_excused,
    ///      cleared only by commit_locked): the delete signals its own CHANGE_NAME notify
    ///      (delivery measured 20 of 20 on the rig, 0.05 to 0.11 ms; that a verification which
    ///      sees the answer is ahead of the callback is inferred from it), so such a
    ///      verification is in the race window before the callback takes mu_; a fault there would
    ///      run fail_backend_locked (Deferred 30 s) and the arriving callback could not shorten
    ///      it (a callback on a Deferred watch builds no job). The excused result neither
    ///      counts nor resets the streak; a SECOND deleted answer on the same handle means the
    ///      callback did not re-arm within an interval and is a strike, as is a deleted answer
    ///      beside any other indecision. The strike's fault stages today's "could not decide"
    ///      warn first when this blind episode has not warned (when no held name could be
    ///      read, that warn already carries the cause: the held key's name could not be read).
    ///      Residual: a fire-converted re-arm between two blind verifications re-arms that warn, so
    ///      that episode can log the "could not decide" line twice. A fault cycle of a watch whose
    ///      names stay unreadable is about four lines: that warn, fail_backend_locked's
    ///      "establishing ... failed" warn, the engine's FAULTED warn and its "recovered" info
    ///      after the retry (spark_engine.cpp). One rule for both modes (D13): an Ancestor watch
    ///      with a deleted held shelter is excused once only beside a DECIDED constrained or root
    ///      fresh walk (the sole indecision); beside a clean readable walk it stages a re-arm (the
    ///      Deleted row: the shelter is re-resolved), beside an appeared target it stages the
    ///      re-arm (A3), and beside an unreadable fresh name or no result it strikes.
    ///   6. Otherwise a Target result: healthy; the path still resolves to the held key.
    /// Any other name-query failure (invalid handle, access-denied, no memory, an unstable
    /// length; a name past the cap on the held side with NO recorded C, or on the
    /// fresh side with an unreadable H) is UNDECIDED by name: counted in verify_name_undecided
    /// and a strike (row 5). A deleted held key is counted there too, and excused once.
    ///
    /// A lost verdict beats a healthy one, so every disagreement between the compares is
    /// a fault. Two classes of false fault are ACCEPTED, both self-healing at the retry
    /// (which re-opens through commit_locked and records a fresh C): an administrator who
    /// renames P to P1 and creates a link P pointing at P1 leaves the path resolving to the
    /// same key but H names the P1 spelling; and a case-only rename of an ancestor (P to p)
    /// resolves to the same key but the exact UTF-16 compare sees a different spelling. A
    /// rename that straddles the two queries, or lands between the probe's capture of C
    /// and the commit, yields one fault for a real rename. A same-path delete and
    /// recreate adds NO name-verdict fault (the held query is read AFTER the fresh one, so
    /// it answers deleted, not a case-variant mismatch); the path-level false fault of
    /// #7877 item 37 (the fresh open landing in the delete-to-recreate gap) is unchanged.
    ///
    /// Counters: `verify_undecided` keeps its PATH-level meaning and is counted BEFORE the
    /// name verdict, so a result with a failed fresh open counts it even when the name verdict
    /// then faults; `verify_name_lost` counts every name verdict (rows 2-4);
    /// `verify_deleted_excused` counts the excused results and `verify_strike_faults` the
    /// threshold-triggered fault transitions (counted when the transition is decided, so a fault
    /// whose dispatch later fails is still counted). For an Ancestor watch `verify_name_lost`
    /// counts the faulting verdicts only (A2, A5f; never an A1 or A4 staged re-arm, which
    /// `verify_ancestor_recommitted` counts), `verify_ancestor_appeared` the staged re-arms of an
    /// appeared target, and `verify_walk_constrained` the results whose walk was refused at an
    /// ancestor that were decided (A6c) or struck (A7).
    void resolve_verify_locked(RegWatch& w, DetachedResult<ProbeResult> r, SweepWork& work) {
        w.call.reset();
        // Row 1, a TARGET watch only: the path no longer names a key, only an ancestor. (An
        // Ancestor watch's result in Ancestor mode is the normal case, judged below.)
        if (w.mode == WatchMode::Target && r.has_value() && r->ok &&
            r->mode == WatchMode::Ancestor) {
            verify_lost_.fetch_add(1, std::memory_order_relaxed);
            if (w.chain.snap != 0)
                chain_verify_lost_.fetch_add(1, std::memory_order_relaxed);
            void_event_snapshot_locked(w); // row 9: scalars first, before anything that can throw
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
            w.undecided_warned = false; // a verdict decides: the blind episode (if any) is over
            fail_decided_move_locked(w, kReasonPathLost);
            return; // grace_counted stays true: this is not a missed obligation
        }
        const bool path_undecided = !(r.has_value() && r->ok);
        if (path_undecided)
            verify_undecided_.fetch_add(1, std::memory_order_relaxed);
        if (w.mode == WatchMode::Ancestor) {
            resolve_ancestor_verify_locked(w, r, work, path_undecided);
            return;
        }
        registry_verdict::TargetNameOutcome names;
        if (const char* lost = r.has_value() ? name_verdict_locked(w, *r, names) : nullptr) {
            verify_name_lost_.fetch_add(1, std::memory_order_relaxed);
            if (w.chain.snap != 0)
                chain_verify_lost_.fetch_add(1, std::memory_order_relaxed);
            void_event_snapshot_locked(w); // row 9
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
            w.undecided_warned = false; // a verdict decides
            fail_decided_move_locked(w, lost);
            return; // grace_counted stays true, as for the path verdict above
        }
        const bool name_undecided = names.undecided;
        if (name_undecided)
            verify_name_undecided_.fetch_add(1, std::memory_order_relaxed);
        // The strike gate (#7877 item 32): ONE strike per undecided RESULT. A deleted held key
        // that is the sole indecision is excused once per installed handle (it neither counts nor
        // resets); every other undecided result strikes. The excuse is decided before the
        // streak moves so that a second deleted answer on the same handle strikes.
        StrikeGate gate = StrikeGate::Decided;
        if (path_undecided || name_undecided) {
            const bool deleted_only =
                names.held_deleted && !path_undecided && !names.other_undecided;
            gate = (deleted_only && !w.deleted_excused) ? StrikeGate::Excuse : StrikeGate::Strike;
        }
        finish_verify_locked(w, r, work, gate, name_undecided, path_undecided);
    }

    /// How a verification result that reached the shared tail counts against the streak.
    enum class StrikeGate : std::uint8_t {
        Decided, ///< the result decided: the streak ends
        Excuse,  ///< a deleted held key as the sole indecision, first time for this handle
        Strike   ///< one undecided result
    };

    /// The tail every verification result that neither faulted on a verdict nor staged a
    /// re-arm shares, Target and Ancestor mode alike (under mu_): the no-name warn, the excuse, the
    /// streak and its fault at the third strike, the blind-episode warn, and the disposal of the
    /// result. `name_undecided` / `path_undecided` are what the caller already counted; they
    /// only decide whether the blind-episode warn is staged (a strike with both false, such as a
    /// new refusal below a working shelter, is still staged: it is a blind sample).
    void finish_verify_locked(RegWatch& w, DetachedResult<ProbeResult>& r, SweepWork& work,
                              StrikeGate gate, bool name_undecided, bool path_undecided) {
        // This verification has launched and answered: the admission refusals it took before
        // launching (verify_admission_attempts) end here, whichever way the strike gate below
        // goes, so the next verification starts its backoff from the seed.
        w.verify_admission_attempts = 0;
        // A watch whose commit recorded NO name has nothing to compare the held name with: the
        // primary compare is disabled and a readable held name takes the decided branch below
        // without a word. Say so here too (the commit-time warn is counter-only when the
        // first commit was made by watch(), which never logs, and is gone after a log
        // rotation): staged at most once per episode (the flag), never a fault. The check is
        // on by construction (a verification ran). Never for a watch that holds a predefined
        // hive root: it has no name to record, and its root cannot be renamed.
        if (!w.subkey.empty() && w.committed_name.empty() && !held_is_hive_root(w))
            stage_warn_locked(work, SweepWork::StagedWarn::Kind::NameMissing, w, 0, /*win32=*/false,
                              "no canonical name is recorded for this watch, so the held key's "
                              "name has nothing to be compared with");
        // An EVENT verification is exactly one whose snapshot is set (the snapshot rule: nothing
        // else sets it, and every site that clears `verify_probe` consumes it). Read once, here,
        // before any step below consumes it.
        const bool event = w.chain.snap != 0;
        // UNNAMED-WATCH STRIKE (an event verification of a watch with no recorded name): with no
        // recorded name the primary compare (held name against the commit-time name) is disabled,
        // so after a persistent rename of an ancestor the held key and the fresh key can still
        // agree and the answer reads `Decided Same`: the debt settles, a chain with a vanished
        // level installs and a resync is pushed, and the watch is deaf until the next periodic
        // check. An event verification of such a watch therefore cannot DECIDE: it is taken as
        // one undecided result (a strike, through the existing row 7 path, with its warn and its
        // third-strike fault, after which the backend retry re-establishes the watch and tries to
        // record a name). BOUND: ONE strike ladder per unnamed episode, counted by
        // `unnamed_strike_count`, which a decided result (a periodic verification inside the floor
        // decides Same and zeroes `unverifiable_streak` between two event strikes) does NOT reset:
        // the watch faults when the count reaches the strike limit, whatever the streak says. When
        // a ladder faults on a watch whose committed name is empty AND the ladder contained at
        // least one of these conversions (`unnamed_strike_count > 0`), `unnamed_strike_spent` is
        // set (also when the last strike was a genuine undecided result), and from then on a
        // decided event verification of the still-unnamed watch settles normally (Same settles the
        // debt) until a commit records a non-empty name, which clears the count and the flag. A
        // ladder made only of genuine undecided results sets nothing. Without them a watch that can
        // never record a name would
        // loop: strike, fault, retry, re-commit with the name still empty and the debt still owed,
        // strike again, with no further signal needed. After the one ladder the original gap
        // remains for such a watch: a persistent rename of an ancestor is not observed by an event
        // verification until a name is recorded. A watch whose fresh name read always fails keeps
        // repeating the ordinary strike, fault and retry ladder every few intervals, exactly as
        // before this rule existed (item 32); this rule does not bound it. The PERIODIC
        // verification of an unnamed watch (snap == 0) is unchanged.
        bool unnamed_converted = false;
        if (event && gate == StrikeGate::Decided && !w.unnamed_strike_spent && !w.subkey.empty() &&
            w.committed_name.empty() && !held_is_hive_root(w)) {
            gate = StrikeGate::Strike;
            unnamed_converted = true;
            ++w.unnamed_strike_count;
            chain_unnamed_strikes_.fetch_add(1, std::memory_order_relaxed);
        }
        if (gate == StrikeGate::Excuse) {
            w.deleted_excused = true;
            verify_deleted_excused_.fetch_add(1, std::memory_order_relaxed);
        }
        const bool striking = gate == StrikeGate::Strike;
        const bool fault_now =
            striking && (++w.unverifiable_streak >= kRegVerifyUnverifiableFaultStreak ||
                         (unnamed_converted && w.unnamed_strike_count >= kRegVerifyUnverifiableFaultStreak));
        if (name_undecided || path_undecided || striking) {
            // A blind verification (the watch is not protected against a rename-and-recreate
            // for this sample).
            stage_undecided_warn_locked(w, r, work,
                                        unnamed_converted && !name_undecided && !path_undecided);
        } else {
            w.undecided_warned = false; // decided (equal names or none to compare): re-arm the warn
            w.unverifiable_streak = 0;  // a decided result ends the streak
            if (r.has_value() && r->walk_refused == 0) {
                w.shelter_constrained = false; // a clean sample: no refusal below the shelter
                w.shelter_constrained_warned = false;
            }
        }
        if (fault_now) {
            // The third consecutive undecided result. The warn above is staged BEFORE the move
            // of `*r` (it reads the result) and only when this blind episode has not warned
            // (stage_warn_locked checks the flag); nothing here resets `undecided_warned`, so the
            // off-lock claim of that warn can never be undone, and the next blind episode after
            // the retry's commit warns again (commit_locked resets it). The observation gap is
            // owed as for rows 1-4: a Target watch's debt is the synthetic fire, an Ancestor
            // watch's is the appearance bit (an existing debt is never cleared).
            w.unverifiable_streak = 0;
            if (w.unnamed_strike_count > 0 && !w.subkey.empty() && w.committed_name.empty() &&
                !held_is_hive_root(w))
                w.unnamed_strike_spent = true; // the ladder ran: settle normally until a name is recorded
            verify_strike_faults_.fetch_add(1, std::memory_order_relaxed);
            if (w.mode == WatchMode::Target) {
                w.needs_resync = true;
                w.resync_epoch = ++resync_epoch_;
            } else {
                w.rearm_from_ancestor = true;
            }
            // Row 9: the result and its chain are disposed (NOT installed: the retry re-establishes
            // everything), the snapshot is void, the debt stays owed.
            if (event)
                chain_verify_unverifiable_.fetch_add(1, std::memory_order_relaxed);
            void_event_snapshot_locked(w);
            if (r.has_value())
                work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            fail_backend_locked(w, kReasonUnverifiable);
            return; // grace_counted stays true, as for the verdicts above
        }
        // Rows 6 and 7 (see the ROWS legend in spark_registry_chain.hpp). THE ORDER IS BINDING:
        // every scalar write and every move that
        // cannot throw comes BEFORE the one allocating push (the Emit's key copy), so a throw
        // there leaves an Idle watch with its debt already converted into resync debt
        // (`needs_resync` set, which the sweeper re-stages), never a Pending watch with no call.
        // (i) install: a DECIDED harvest installs whatever the job attempted (REPLACE) or keeps the
        // installed chain (KEEP, where the stale tripwire lives); a strike or an excuse (row 7)
        // installs only a chain the job actually attempted, and a missing or failed result (no
        // result, `!ok`) never reaches the install: no KEEP decision, no tripwire. `installed`
        // is false only when the install degraded at its entry: an installed partial
        // or empty chain, `exhausted` included, counts as installed.
        const bool decided = gate == StrikeGate::Decided;
        bool installed = false;
        // `root_outcome_admitted`: the fresh walk's ROOT outcome (held_components 0) replaces only
        // the chain of a watch that itself holds the hive root; for a watch that holds a real
        // ancestor it would install a zero-node chain with cause `root` over its live one (a strike
        // or an excused delete reaches this), so such a result is not installed and the watch's
        // chain stays (#7877 R3 PR-A, Gate 8 round 5, g4-up-1).
        if (r.has_value() && r->ok &&
            registry_chain::root_outcome_admitted(r->held_components, held_is_hive_root(w)) &&
            (decided || r->chain_result == registry_chain::ChainResult::Attempted))
            installed = install_chain_locked(w, *r, work);
        apply_chain_repair_pull_locked(w); // takes the minimum with whatever stamp stands
        // (ii) the Idle / grace tail (today's, moved up).
        w.probe = ProbeState::Idle;
        w.grace_counted = false; // as after a commit
        // (iii) chain debt, and the resync debt it converts into. A PERIODIC harvest (`snap == 0`)
        // owed nothing: it settles nothing and stages no resync.
        const bool stage_resync = event && decided && w.mode == WatchMode::Target;
        if (event) {
            if (decided) {
                chain_verify_same_.fetch_add(1, std::memory_order_relaxed);
                if (installed)
                    registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());
                else
                    registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());
            } else {
                chain_verify_unverifiable_.fetch_add(1, std::memory_order_relaxed);
                registry_chain::void_snapshot(w.chain, Clock::now(), chain_floor());
            }
        }
        if (stage_resync) {
            // A decided Same after a signal is the resync trigger whatever the install did (an
            // Ancestor watch has no key to have changed: it stages none).
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
        }
        // (iv) the result (its chain was moved out by the install) goes off-lock.
        if (r.has_value())
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
        // (v) the ONE allocating step, last: the push copies the key and may throw. It pushes only
        // the resync THIS harvest set in (iii) (`stage_resync`), never a pending one a failed
        // submit restored earlier: that one keeps its own backoff (resync_retry_at).
        if (stage_resync) {
            work.actions.push_back(
                {SweepWork::Action::Kind::Emit, w.spark_key, false, "", w.resync_epoch});
            w.needs_resync = false; // submitted below; restored only if the submit throws
            synthetic_fires_.fetch_add(1, std::memory_order_relaxed);
            chain_same_resync_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// The harvest of a held check (#9604) of an ARMED watch (under mu_; rows 6h and 7h).
    ///
    /// `Same` (every fired node registered again and the held name still the commit-time name)
    /// does exactly four things: settle the chain debt, mark and push the resync (Target watches
    /// only), arm the chain wait again on the installed set's shared event, and go Idle. It never
    /// tried the fresh open, so it is NOT a decided path verification: `unverifiable_streak`,
    /// `undecided_warned`, `deleted_excused` and the shelter flags are left exactly as they were,
    /// and a periodic check that cannot open the path still reaches its third strike.
    ///
    /// Anything else settles nothing and faults nothing: the same event verification is staged
    /// again at once, BY PATH (the snapshot is kept, and `chain_held_barred`, set at the launch,
    /// keeps the build from choosing a held check), and that verification judges the watch.
    void resolve_held_locked(RegWatch& w, DetachedResult<ProbeResult> r, SweepWork& work) {
        using registry_chain::HeldAnswer;
        w.call.reset();
        const bool named = r.has_value() && r->held_queried && r->held_name_status == 0;
        const HeldAnswer answer =
            registry_chain::held_answer(r.has_value(), r.has_value() ? r->held_fired : 0,
                                        r.has_value() ? r->held_registered : 0, named,
                                        named && r->held_name == w.committed_name);
        if (r.has_value())
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
        w.verify_admission_attempts = 0;                // this launch answered
        if (answer != HeldAnswer::Same) {
            chain_held_fallthrough_.fetch_add(1, std::memory_order_relaxed);
            if (answer == HeldAnswer::NoFiredNode)
                chain_held_no_fired_node_.fetch_add(1, std::memory_order_relaxed);
            w.verify_probe = true;
            w.probe = ProbeState::Deferred;
            w.next_retry_at = Clock::now();
            nudged_ = true;
            return;
        }
        chain_held_same_.fetch_add(1, std::memory_order_relaxed);
        chain_verify_same_.fetch_add(1, std::memory_order_relaxed);
        registry_chain::settle_decided(w.chain, Clock::now(), chain_floor());
        w.chain_held_barred = false;
        const bool stage_resync = w.mode == WatchMode::Target;
        if (stage_resync) {
            w.needs_resync = true;
            w.resync_epoch = ++resync_epoch_;
        }
        // The wait is one-shot and nothing was installed: arm it again on the same event. A change
        // that landed while the check ran left that event signalled, so it fires at once.
        if (w.chain_wait && w.chain_set)
            ::SetThreadpoolWait(w.chain_wait, w.chain_set->event.get(), nullptr);
        w.probe = ProbeState::Idle;
        w.grace_counted = false;
        // The ONE allocating step, last, as in finish_verify_locked.
        if (stage_resync) {
            work.actions.push_back(
                {SweepWork::Action::Kind::Emit, w.spark_key, false, "", w.resync_epoch});
            w.needs_resync = false; // submitted below; restored only if the submit throws
            synthetic_fires_.fetch_add(1, std::memory_order_relaxed);
            chain_same_resync_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// The verdict on a verification of an ANCESTOR-mode watch (#7877 item 33; under mu_, after
    /// the path-level count). The decision is registry_verdict::ancestor_verdict, a pure TOTAL
    /// table; this function only performs what it says. A1/A4 stage an ordinary re-arm
    /// (stage_ancestor_rearm_locked; nothing of the verification's result is installed, #9604,
    /// and the re-arm's commit resets the attempt counters and clears the appearance bit);
    /// A3 stages an ordinary confirmed re-arm because the target exists now (the verification's own
    /// result is never committed: its name was read after an open an administrator can race); A2
    /// and A5f fault, owing the appearance bit (never a resync: an Ancestor watch has no key to
    /// have changed); A6 and A6c keep the live notify and the attempt history; A7 and the
    /// deleted rows reach the shared tail as a strike or an excuse. No cell sets `needs_resync`.
    void resolve_ancestor_verify_locked(RegWatch& w, DetachedResult<ProbeResult>& r,
                                        SweepWork& work, bool path_undecided) {
        using namespace registry_verdict;
        const AncestorInputs in = ancestor_inputs_locked(w, r);
        const AncestorAction act = ancestor_verdict(in);
        switch (act) {
        case AncestorAction::Appeared:
            void_event_snapshot_locked(w); // row 9
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            retry_ancestor_appeared_locked(w);
            return;
        case AncestorAction::Recommit:
        case AncestorAction::RecommitDeeper:
            verify_ancestor_recommitted_.fetch_add(1, std::memory_order_relaxed);
            // Row 8: the verification's result holds no notification, so nothing of it is
            // installed: an ordinary re-arm is staged, which arms the shelter it then finds and
            // builds its chain (and whose commit resets the streak, the flags and the warns). An
            // event verification's snapshot is void and the debt stays owed: the first event
            // verification on the new shelter settles with a Discard. A periodic one touches no
            // debt scalar.
            void_event_snapshot_locked(w);
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            stage_ancestor_rearm_locked(w);
            return;
        case AncestorAction::FaultHeldLost:
        case AncestorAction::FaultRepointed:
            verify_name_lost_.fetch_add(1, std::memory_order_relaxed);
            if (w.chain.snap != 0)
                chain_verify_lost_.fetch_add(1, std::memory_order_relaxed);
            void_event_snapshot_locked(w); // row 9
            if (r.has_value())
                work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            w.rearm_from_ancestor = true;
            w.undecided_warned = false; // a verdict decides
            fail_backend_locked(w, act == AncestorAction::FaultRepointed
                                       ? kReasonRepointed
                                       : held_loss_reason(in.held.loss));
            return; // grace_counted stays true, as for the Target verdicts
        case AncestorAction::Discard:
        case AncestorAction::SteadyConstrained:
        case AncestorAction::ExcusedDeleted:
        case AncestorAction::Strike:
            break;
        }
        // A result whose fresh walk was refused at an ancestor and was decided or struck.
        if (in.fresh == FreshClass::FAc &&
            (act == AncestorAction::SteadyConstrained || act == AncestorAction::Strike)) {
            verify_walk_constrained_.fetch_add(1, std::memory_order_relaxed);
        }
        if (act == AncestorAction::SteadyConstrained)
            stage_warn_locked(work, SweepWork::StagedWarn::Kind::ShelterConstrained, w,
                              static_cast<LONG>(r->walk_refused_err), /*win32=*/true,
                              "an ancestor of the path refused the walk's open");
        const bool undecided_cell =
            act == AncestorAction::Strike || act == AncestorAction::ExcusedDeleted;
        const bool name_undecided =
            undecided_cell && (in.held.kind == Held::NotQueried || in.held.kind == Held::Unreadable ||
                               in.held.kind == Held::Deleted || in.fresh == FreshClass::FAu);
        if (name_undecided)
            verify_name_undecided_.fetch_add(1, std::memory_order_relaxed);
        const StrikeGate gate = act == AncestorAction::Strike          ? StrikeGate::Strike
                                : act == AncestorAction::ExcusedDeleted ? StrikeGate::Excuse
                                                                        : StrikeGate::Decided;
        finish_verify_locked(w, r, work, gate, name_undecided, path_undecided);
    }

    /// The inputs of ancestor_verdict for one result of an Ancestor-mode watch (under mu_;
    /// compares only, no allocation, no OS call). A probe that produced no result at all is FX
    /// with no held information.
    [[nodiscard]] registry_verdict::AncestorInputs
    ancestor_inputs_locked(const RegWatch& w, const DetachedResult<ProbeResult>& r) const noexcept {
        using namespace registry_verdict;
        AncestorInputs in;
        in.shelter_constrained = w.shelter_constrained;
        in.deleted_excused = w.deleted_excused;
        const bool root_held = held_is_hive_root(w);
        if (!r.has_value()) {
            in.held = {root_held ? Held::RootHeld : Held::NotQueried, HeldLoss::None};
            in.fresh = FreshClass::FX;
            return in;
        }
        const ProbeResult& pr = *r;
        in.held = classify_held(root_held, pr.held_queried,
                                static_cast<std::int32_t>(pr.held_name_status), pr.held_name,
                                w.committed_name);
        // A fresh name exists only for a result that holds an ancestor key and queried it.
        const bool fresh_considered =
            pr.ok && pr.mode == WatchMode::Ancestor && static_cast<bool>(pr.key) &&
            pr.key_name_queried;
        const Fresh name =
            classify_fresh(fresh_considered, static_cast<std::int32_t>(pr.key_name_status));
        in.fresh = classify_ancestor_fresh(true, pr.ok, pr.mode == WatchMode::Target,
                                           pr.walk_refused, pr.walk_reached_root, name);
        if (in.held.kind == Held::Readable && name == Fresh::Readable)
            in.rel = relation<wchar_t>(pr.key_name, pr.held_name);
        return in;
    }

    [[nodiscard]] static const char* held_loss_reason(registry_verdict::HeldLoss loss) noexcept {
        switch (loss) {
        case registry_verdict::HeldLoss::KeyMoved:
            return kReasonKeyMoved;
        case registry_verdict::HeldLoss::HiveUnloaded:
            return kReasonHiveUnloaded;
        case registry_verdict::HeldLoss::None:
            break;
        }
        return nullptr;
    }

    /// The name half of the verdict (rows 2-4 of resolve_verify_locked's table): the
    /// fault reason if the held tree moved or the path now names another key, else
    /// nullptr. `out` carries what the strike rule reads: whether a name query was attempted and
    /// could not yield a comparable pair, whether the held key answered "deleted", and whether
    /// anything other than that was undecided. The raw answers are classified by the every-platform
    /// header (spark_registry_verdict.hpp) and the Target precedence lives there too. Under mu_;
    /// compares only, no allocation, no OS call.
    [[nodiscard]] const char* name_verdict_locked(const RegWatch& w, const ProbeResult& r,
                                                  registry_verdict::TargetNameOutcome& out) const
        noexcept {
        using namespace registry_verdict;
        // A root-key watch (empty subkey) or a watch holding a predefined hive root has no name
        // to compare and is skipped by design: no held name is read for it and no undecided
        // count is made.
        const bool root_held = w.subkey.empty() || held_is_hive_root(w);
        const HeldVerdict hv = classify_held(root_held, r.held_queried,
                                             static_cast<std::int32_t>(r.held_name_status),
                                             r.held_name, w.committed_name);
        const bool fresh_considered =
            !w.subkey.empty() && r.ok && r.mode == WatchMode::Target && r.key_name_queried;
        const Fresh fv =
            classify_fresh(fresh_considered, static_cast<std::int32_t>(r.key_name_status));
        out = target_name_outcome(NameVerdict{hv.loss, hv.kind, fv}, r.key_name, r.held_name);
        if (const char* lost = held_loss_reason(out.lost))
            return lost; // row 2 (moved, whatever the fresh open did) or row 3 (hive unloaded)
        return out.repointed ? kReasonRepointed : nullptr; // row 4
    }

    /// The reference to the watch's target set a by-path verification reads the held name
    /// through (#7877 item 31, R1; #9604), taken under mu_; null when there is no held name to
    /// read or the job is not a verification of an armed watch. Never for a watch that holds a
    /// predefined hive root (an empty subkey, or a root-sheltered Ancestor watch): NtQueryKey on
    /// the pseudo-handle answers STATUS_INVALID_HANDLE (measured on the rig, build 26100,
    /// 2026-11-25), so there is no name, and opening or closing that handle signals every notify
    /// pending on it. A root-key watch (an empty subkey) is never verified at all (the due test
    /// and the wake exclude it).
    ///
    /// The worker's reference keeps the handle open while it is read, so a watch re-armed or
    /// retired meanwhile cannot hand the worker a recycled handle value. NtQueryKey takes the
    /// registry lock, which is why it runs only on the worker (measured 2026-11-26, one box,
    /// docs/spark-flip-gate.md: it stalled up to 1.3 s while another process looped a save of
    /// the hive).
    [[nodiscard]] static std::shared_ptr<const TargetSet>
    held_name_ref_locked(const RegWatch& w) noexcept {
        if (!w.verify_probe || !w.armed || w.subkey.empty() || held_is_hive_root(w))
            return nullptr;
        return w.target;
    }

    /// Whether the event verification about to be staged can be a held check (#9604): the chain
    /// is enabled, the watch holds a target set and a chain set with a node and a wait, and
    /// registry_chain::held_check_eligible says so. Under mu_; scalar and pointer reads only.
    [[nodiscard]] bool held_check_ready_locked(const RegWatch& w) const noexcept {
        return chain_enabled(w) && w.chain_wait != nullptr && w.target && w.chain_set &&
               !w.chain_set->nodes.empty() &&
               registry_chain::held_check_eligible(w.mode == WatchMode::Target, w.chain_cause,
                                                   !w.committed_name.empty(), !w.chain_held_barred);
    }

    /// The per-watch flag a warn kind claims. Under mu_.
    [[nodiscard]] static bool& warned_flag(RegWatch& w, SweepWork::StagedWarn::Kind kind) noexcept {
        switch (kind) {
        case SweepWork::StagedWarn::Kind::NameMissing:
            return w.name_missing_warned;
        case SweepWork::StagedWarn::Kind::Undecided:
            return w.undecided_warned;
        case SweepWork::StagedWarn::Kind::CommitUnconfirmed:
            return w.commit_unconfirmed_warned;
        case SweepWork::StagedWarn::Kind::ShelterConstrained:
            return w.shelter_constrained_warned;
        case SweepWork::StagedWarn::Kind::ChainPartial:
            return w.chain_partial_warned;
        case SweepWork::StagedWarn::Kind::DebtStarved:
            break;
        }
        return w.chain_starved_warned;
    }

    [[nodiscard]] std::chrono::milliseconds warn_holdoff() const {
        return std::chrono::milliseconds(warn_holdoff_ms_.load(std::memory_order_relaxed));
    }

    /// Under mu_. True when `kind` was never emitted for the watch or its last emission is at
    /// least the hold-off old: the inverse of claim_warn's refusal test, read at `now`, so a
    /// caller that stages on it never stages a line the hold-off would refuse (and so never makes
    /// claim_warn count one).
    [[nodiscard]] bool warn_holdoff_elapsed_locked(const RegWatch& w,
                                                   SweepWork::StagedWarn::Kind kind,
                                                   Clock::time_point now) const {
        const std::size_t idx = warn_index(kind);
        const auto bit = static_cast<std::uint8_t>(1u << idx);
        return (w.warned_ever & bit) == 0 || now - w.last_warn_at[idx] >= warn_holdoff();
    }

    /// Under mu_. Ends the starvation episode of owed chain debt: the anchor, the latch and the
    /// warn claim flag (so a later episode may warn again, at most once an hour: the hold-off
    /// stamps are untouched). Scalar writes only.
    static void clear_chain_starvation_locked(RegWatch& w) noexcept {
        w.chain_due_since = {};
        w.chain_starved = false;
        w.chain_starved_warned = false;
    }

    /// Under mu_. Stages a per-watch diagnostic for off-lock logging, unless this watch's flag for
    /// the kind is already claimed. The claim is NOT taken here but in log_staged_warns (at log
    /// time), so a staged line that is never logged (a pass that threw before run_off_lock, or
    /// watch(), which logs nothing) does not consume the watch's warn: the next occurrence stages
    /// it again. The per-pass reservation is 3 * cap (sweep_locked), three entries per visited
    /// watch (see StagedWarn for the one corner with four). A failed push_back drops the line
    /// (a lost diagnostic, never a failed pass or commit).
    void stage_warn_locked(SweepWork& work, SweepWork::StagedWarn::Kind kind, RegWatch& w,
                           LONG code, bool win32, const char* what) {
        if (warned_flag(w, kind))
            return;
        try {
            work.warns.push_back({kind, w.spark_key, code, win32, what, &w, w.serial});
        } catch (...) {
        }
    }

    /// Under mu_. Stages the "could not decide" warn of a blind verification, naming the step that
    /// failed (the held name, the fresh name, the open itself, a refused ancestor of the walk, or
    /// nothing readable). `unnamed_converted` is the unnamed-watch strike (a decided answer of an
    /// event verification converted into a strike because the watch recorded no key name): the
    /// names DID compare and agree there, so the generic "could not be compared" would be wrong,
    /// and the cause named is the missing name (the staged kind and the hold-off are the same
    /// Undecided ones).
    void stage_undecided_warn_locked(RegWatch& w, const DetachedResult<ProbeResult>& r,
                                     SweepWork& work, bool unnamed_converted) {
        LONG code = 0;
        bool win32 = false;
        const char* what = "the verification's probe produced no result";
        if (unnamed_converted) {
            what = "the watch recorded no key name, so an ancestor signal cannot be settled";
        } else if (r.has_value()) {
            const ProbeResult& pr = *r;
            if (pr.held_queried && pr.held_name_status != 0) {
                code = pr.held_name_status;
                what = "the held key's name could not be read";
            } else if (pr.ok && pr.key_name_queried && pr.key_name_status != 0) {
                // A Target key or an Ancestor shelter alike; a verification's root outcome has no
                // key and is never name-queried, so it never reaches here.
                code = pr.key_name_status;
                what = "the path's key name could not be read";
            } else if (!pr.ok) {
                code = static_cast<LONG>(pr.err);
                win32 = true;
                what = "the path could not be opened for the check";
            } else if (pr.walk_refused > 0) {
                // A strike with decided names: the walk was refused at an ancestor, so the
                // shelter found is possibly shallower than the path allows (a code, never a path).
                code = static_cast<LONG>(pr.walk_refused_err);
                win32 = true;
                what = "an ancestor of the path refused the check's open";
            } else {
                what = "the names could not be compared";
            }
        }
        stage_warn_locked(work, SweepWork::StagedWarn::Kind::Undecided, w, code, win32, what);
    }

    /// Off-lock: claim `wn`'s per-watch flag, re-checking under mu_ that the key still maps to
    /// the very watch the line was staged for: the pointer (compared, never dereferenced from
    /// the staged copy) AND the watch's serial, so a new watch that was allocated at a retired
    /// watch's address under the same key cannot take a flag staged for the old one (the
    /// pointer compare alone, as fault_action_still_current makes it, cannot tell them
    /// apart). True when this call took the flag (the caller then logs). A short mu_
    /// acquisition off the sweeper's own lock, like fault_action_still_current; noexcept with a
    /// catch (a lock failure is a lost diagnostic).
    ///
    /// The hold-off (#8848) is tested AFTER the episode flag: a flag that is already claimed
    /// returns false exactly as before and counts nothing. A kind with its `warned_ever` bit set
    /// whose last emission is younger than the hold-off is REFUSED without setting the flag and
    /// counted in `warns_suppressed_holdoff`: the next occurrence after the hold-off stages and
    /// warns again, the flag having stayed clear (for DebtStarved that is the next visit of the
    /// still-starved watch once the hold-off has elapsed, chain_due_locked staging it only then, so
    /// one episode counts one refusal here and not one per sweep). A successful claim records what
    /// it replaced (`prev_warn_at`, `prev_warned_ever`, into the staged line, which is the pass's
    /// own copy) and stamps `now`, so unclaim_warn can give the whole claim back.
    [[nodiscard]] bool claim_warn(SweepWork::StagedWarn& wn) noexcept {
        try {
            std::lock_guard lk(mu_);
            const auto it = watches_.find(wn.key);
            if (it == watches_.end() || it->second.get() != wn.watch ||
                it->second->serial != wn.serial)
                return false;
            RegWatch& w = *it->second;
            bool& flag = warned_flag(w, wn.kind);
            if (flag)
                return false;
            const std::size_t idx = warn_index(wn.kind);
            const auto bit = static_cast<std::uint8_t>(1u << idx);
            const auto now = Clock::now();
            const bool emitted_before = (w.warned_ever & bit) != 0;
            if (emitted_before && now - w.last_warn_at[idx] < warn_holdoff()) {
                warns_suppressed_holdoff_.fetch_add(1, std::memory_order_relaxed);
                return false;
            }
            wn.prev_warn_at = w.last_warn_at[idx];
            wn.prev_warned_ever = emitted_before;
            w.last_warn_at[idx] = now;
            w.warned_ever = static_cast<std::uint8_t>(w.warned_ever | bit);
            flag = true;
            return true;
        } catch (...) {
            return false;
        }
    }

    /// Off-lock: give the claim back after a log call that threw (an exception that escaped the
    /// logger; a sink failure the logger swallowed or handed to its async worker is not seen), so
    /// that the next occurrence warns. The flag AND the hold-off stamp and bit are restored (a
    /// stamp left behind would hold the kind off for the whole hold-off for a line that was never
    /// logged). Only for the very watch the line was staged for (pointer and serial), like
    /// claim_warn.
    void unclaim_warn(const SweepWork::StagedWarn& wn) noexcept {
        try {
            std::lock_guard lk(mu_);
            const auto it = watches_.find(wn.key);
            if (it != watches_.end() && it->second.get() == wn.watch &&
                it->second->serial == wn.serial) {
                RegWatch& w = *it->second;
                warned_flag(w, wn.kind) = false;
                const std::size_t idx = warn_index(wn.kind);
                const auto bit = static_cast<std::uint8_t>(1u << idx);
                w.last_warn_at[idx] = wn.prev_warn_at;
                w.warned_ever = static_cast<std::uint8_t>(
                    wn.prev_warned_ever ? (w.warned_ever | bit) : (w.warned_ever & ~bit));
            }
        } catch (...) {
        }
    }

    /// The code of a staged warn as text: "no status" / "no error code" when the line carries
    /// none (a warn about a step that produced no NTSTATUS, or about no result at all), so a
    /// zero is never printed as if the OS had answered STATUS_SUCCESS. `buf` is the caller's.
    static const char* code_text(const SweepWork::StagedWarn& wn, char (&buf)[48]) noexcept {
        if (wn.code == 0)
            return wn.win32 ? "no error code" : "no status";
        const unsigned long v = static_cast<unsigned long>(static_cast<unsigned>(wn.code));
        if (wn.win32)
            std::snprintf(buf, sizeof buf, "Win32 error %lu", v);
        else
            std::snprintf(buf, sizeof buf, "NTSTATUS 0x%08lx", v);
        return buf;
    }

    /// Off-lock; a non-static member, noexcept with an internal catch (the same backstop as
    /// log_pass_outcome). Logs the per-watch diagnostics staged by this pass. The watch's flag
    /// is claimed HERE, at log time, and handed back if the log call throws, so a failed log
    /// never burns a watch's warn. Never logs a registry path or name (the key token only).
    /// A pass that throws between this call and publish_locked is not re-logged: the flag is
    /// already set, which is the intended one-line-per-blind-episode behaviour. The
    /// `warns_claimed_*` test counters count a line when its flag was claimed and the log call
    /// returned without throwing; they cannot see whether the sink wrote it (the one text
    /// assertion in the tests captures a sink).
    void log_staged_warns(SweepWork& work) noexcept {
        for (auto& wn : work.warns) { // mutable: claim_warn writes the previous stamp into it
            if (!claim_warn(wn))
                continue;
            bool logged = false;
            try {
                // The log-failure seam (null outside tests): before the log call of this kind, so a
                // throw takes the catch below and the claim is given back whole.
                if (work.log_hook && *work.log_hook)
                    (*work.log_hook)(static_cast<StagedWarnKind>(warn_index(wn.kind)));
                char buf[48];
                const char* code = code_text(wn, buf);
                switch (wn.kind) {
                case SweepWork::StagedWarn::Kind::NameMissing:
                    spdlog::warn("spark_registry: no canonical name is recorded for '{}' ({}, {}) - "
                                 "the held-handle rename check is disabled for this watch until a "
                                 "later commit records one, so the watch is NOT protected against "
                                 "a parent rename and re-create until then; not logged again for "
                                 "this watch until a name is recorded, and then at most once an hour",
                                 ::yuzu::log_key_token(wn.key), wn.what, code);
                    break;
                case SweepWork::StagedWarn::Kind::Undecided:
                    spdlog::warn("spark_registry: the rename check for '{}' could not decide ({}, "
                                 "{}); this is not evidence that a rename happened, but the watch "
                                 "is NOT protected against a parent rename and re-create until a "
                                 "check decides; not logged again for this watch until a check "
                                 "decides, and then at most once an hour",
                                 ::yuzu::log_key_token(wn.key), wn.what, code);
                    break;
                case SweepWork::StagedWarn::Kind::CommitUnconfirmed:
                    spdlog::warn("spark_registry: the key name for '{}' could not be confirmed by a "
                                 "second read when the watch was (re)established ({}: the two "
                                 "back-to-back name reads differed, or the second open or read was "
                                 "refused or failed), so the commit was retried and has not been "
                                 "accepted; until a commit is confirmed the watch has no "
                                 "notification coverage and no rename-and-recreate check, and is "
                                 "reported as pending past its grace; not logged again for this "
                                 "watch until one is, and then at most once an hour",
                                 ::yuzu::log_key_token(wn.key), wn.what);
                    break;
                case SweepWork::StagedWarn::Kind::ShelterConstrained:
                    spdlog::warn("spark_registry: the shelter is constrained for '{}' ({}, {}): the "
                                 "watch is sheltered on an ancestor of its path that may be "
                                 "shallower than the path allows, because a key between them "
                                 "refused the open, so a change below the refused key is found "
                                 "only by the periodic path check and never by a notification; "
                                 "not logged again for this watch until its next commit, and then at "
                                 "most once an hour",
                                 ::yuzu::log_key_token(wn.key), wn.what, code);
                    break;
                case SweepWork::StagedWarn::Kind::ChainPartial:
                    spdlog::warn("spark_registry: the ancestor chain for '{}' is partial ({}, {}): a "
                                 "change to an ancestor of the watched key that the chain holds no "
                                 "notification on is not seen as an event: a rename away and back "
                                 "through it is not noticed at all, and a persistent rename or "
                                 "delete is found only by the next periodic path check; logged once "
                                 "for this partial episode (until a complete chain is installed), "
                                 "and a later episode at most once an hour after this line",
                                 ::yuzu::log_key_token(wn.key), wn.what, code);
                    break;
                case SweepWork::StagedWarn::Kind::DebtStarved:
                    spdlog::warn(
                        "spark_registry: '{}' is owed an ancestor verification that has not "
                        "been launched for at least {} s ({}), so a rename or delete of an "
                        "ancestor that the chain signalled is found only after the debt "
                        "is served; observation only, nothing is faulted; this line is not "
                        "repeated within a starvation episode and is logged at most once an "
                        "hour for a watch; one that was held off or not emitted is tried "
                        "again while the starvation lasts, after the hold-off where one applies",
                        ::yuzu::log_key_token(wn.key),
                        (registry_chain::kRegChainDebtStarvedFloors * chain_floor() +
                         std::chrono::milliseconds(999)) /
                            std::chrono::seconds(1),
                        wn.what);
                    break;
                }
                logged = true;
            } catch (...) {
            }
            if (!logged) {
                unclaim_warn(wn);
                continue;
            }
            switch (wn.kind) {
            case SweepWork::StagedWarn::Kind::NameMissing:
                warns_claimed_name_missing_.fetch_add(1, std::memory_order_relaxed);
                break;
            case SweepWork::StagedWarn::Kind::Undecided:
                warns_claimed_undecided_.fetch_add(1, std::memory_order_relaxed);
                break;
            case SweepWork::StagedWarn::Kind::CommitUnconfirmed:
                warns_claimed_commit_unconfirmed_.fetch_add(1, std::memory_order_relaxed);
                break;
            case SweepWork::StagedWarn::Kind::ShelterConstrained:
                warns_claimed_shelter_constrained_.fetch_add(1, std::memory_order_relaxed);
                break;
            case SweepWork::StagedWarn::Kind::ChainPartial:
                warns_claimed_chain_partial_.fetch_add(1, std::memory_order_relaxed);
                break;
            case SweepWork::StagedWarn::Kind::DebtStarved:
                warns_claimed_chain_debt_starved_.fetch_add(1, std::memory_order_relaxed);
                break;
            }
        }
    }

    void resolve_probe_locked(RegWatch& w, DetachedResult<ProbeResult> r, SweepWork& work) {
        // `&& w.armed` is mandatory: a fire that landed while the verification was
        // outstanding consumed the notification (armed=false), so this probe now stands
        // for the watch's RE-ARM; judging it would leave the watch deaf. Its result is
        // not committed either (it holds no notification, #9604): the branches below
        // retry it.
        const bool was_verification = std::exchange(w.verify_probe, false);
        const bool was_held = std::exchange(w.verify_held, false);
        if (was_verification && w.armed) {
            if (was_held)
                resolve_held_locked(w, std::move(r), work);
            else
                resolve_verify_locked(w, std::move(r), work);
            return;
        }
        // Row 10, common to the fire-converted resolutions below (10b, 10c, 10e): this job was an
        // event verification the target's fire turned into the watch's re-arm, so no decided
        // harvest will ever consume its snapshot. Void it here, once, before any branch, so the
        // snapshot invariant holds on every path (`snap != 0` implies an event verification is
        // staged or outstanding) and the floor holds across the cycle. A fire-converted PERIODIC
        // job (`snap == 0`) owed nothing: the helper leaves every debt scalar alone.
        if (was_verification && !w.armed && w.chain.snap != 0)
            registry_chain::fire_converted_void(w.chain, Clock::now(), chain_floor());
        // A held check a fire converted into the re-arm (#9604): it opened nothing and holds
        // nothing to commit, so the watch is retried at once as an ordinary re-arm.
        if (was_held) {
            if (r.has_value())
                work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
            retry_rearm_now_locked(w);
            return;
        }
        if (r.has_value() && r->ok) {
            // A verification a fire converted into the re-arm (the fire cleared `armed`). Its
            // result registered no notification (#9604), so it is never committed, in either
            // mode, with or without a key (the verification-only root outcome has none). The
            // watch is retried at once as an ordinary re-arm, which opens, arms and confirms.
            // It counts as a confirmation retry (commit_capture_retry) only for a result whose
            // name a commit would have had to confirm.
            if (was_verification) {
                const bool confirmable = path_verify_interval().count() > 0 &&
                                         name_worth_confirming(*r, !w.subkey.empty());
                work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
                if (confirmable)
                    retry_fire_converted_locked(w);
                else
                    retry_rearm_now_locked(w);
                return;
            }
            if (r->commit_unconfirmed) { // #7877 item 31, R1: retry, never commit it
                work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
                defer_commit_unconfirmed_locked(w, work);
                return;
            }
            commit_locked(w, std::move(*r), work);
            return;
        }
        // The fault channel carries the CLASS (fault_reason is a static const
        // char*); the specific stage and Win32 error go to the log line, read
        // BEFORE the result is moved out for off-lock disposal (ca-1).
        const char* reason = "registry establishment failed";
        if (!r.has_value()) {
            reason = r.error() == DetachedCallError::WorkerThrew
                         ? "registry probe threw"
                         : "registry probe result could not be boxed";
        } else {
            reason = w.wait ? "registry re-arm failed" : "registry establishment failed";
            // DIAGNOSTIC ONLY, and contained: the key token and the log line allocate, and the
            // sweeper has already cleared `w.call` and (above) the verification flag, so a throw
            // that escaped here would strand the watch Pending with no call and nothing to wake it
            // (the pass-level unwind restores staged launches and actions, not this consumed
            // harvest). Losing the line is acceptable; skipping the two statements below is not.
            try {
                if (failed_result_hook_ && *failed_result_hook_)
                    (*failed_result_hook_)(); // test seam: a throw models bad_alloc in the diagnostic
                spdlog::warn("spark_registry: probe for '{}' failed at {} (err={})",
                             ::yuzu::log_key_token(w.spark_key), r->stage, r->err);
            } catch (...) {
            }
            work.dead_results.push_back(std::move(*r)); // reserved per visit: nothrow
        }
        fail_backend_locked(w, reason);
    }

    void grace_check_locked(RegWatch& w, Clock::time_point now) {
        if (w.grace_counted || now - w.accepted_at <= health_grace())
            return;
        w.grace_counted = true;
        // slow_op_total has exactly one meaning here: an obligation missed its grace.
        slow_op_.fetch_add(1, std::memory_order_relaxed);
        if (!w.faulted_now) {
            w.faulted_now = true;
            w.fault_reason = "registry watch establishment pending past grace";
        }
    }

    /// Rows 2 and 3 of the chain debt table (ROWS legend in spark_registry_chain.hpp), called from
    /// sweep_locked's Idle case: turn OWED chain debt into ONE event verification, at the floor. A
    /// verification staged here is the same Deferred probe the periodic due test stages
    /// (`verify_probe`, `probe = Deferred`, due now, grace pre-empted), carrying `snap = gen` so
    /// its harvest settles exactly the signals that landed before it; the Deferred branch of the
    /// NEXT pass builds its job (`want_chain` through want_chain_locked's event term) and records
    /// `ProbeLaunch::event` from `snap != 0`. Returns true when it staged.
    ///
    /// Due test (row 2): the watch is armed, Idle, owes debt, no event verification is staged or
    /// outstanding (`snap == 0`) and `now >= due_at`, where due_at already carries the floor (row 1
    /// stamps `max(now, last_launch_at + floor)`; every void restamps it from the launch anchor).
    /// It reads NO interval and NO enablement predicate (lexical pin 6a): debt exists only where a
    /// chain was armed, so a watch that owes debt is always staged, and the job's own `want_chain`
    /// is decided at the Deferred build. Room (row 3): a BEST-EFFORT check of the verification
    /// lane's live worker count only, so a full lane restamps `due_at = now + sweep_cadence()` and
    /// stages nothing (never a zero timeout twice); verifications already staged Deferred are
    /// invisible to it and the Deferred branch stages with no room check, so a lane that refuses
    /// anyway is row 5's refusal, not a failure here. Staging (row 2): `stage()` writes
    /// `due_at = now + admission seed` FIRST (a staging that fails can never spin), then
    /// `snap = gen`; it NEVER writes `last_verify_at` (the periodic phase's stamp; row 2b: when the
    /// periodic due test fires in the same visit, sweep_locked stages the periodic check and does
    /// not call this). Scalar writes only; the one allocation is the starvation warn's
    /// staging, inside stage_warn_locked's try/catch (a dropped line, never a throw). Under mu_.
    ///
    /// The starvation observation: the first pass the debt is due and not launched anchors
    /// `chain_due_since`; kRegChainDebtStarvedFloors floors later chain_debt_starved_ is counted
    /// once per episode. A settled debt, a launched event verification and any visit that finds
    /// the watch not eligible (unarmed, an event verification outstanding, a probe in flight)
    /// clear the episode; a watch only sleeping until `due_at` keeps it. The DebtStarved warn is
    /// staged when the latch sets and, while the starvation lasts and no line has been claimed,
    /// again on a later visit once the kind's hold-off has elapsed. A claimed line is not repeated
    /// within an episode, and the hold-off bounds a run of episodes to one line an hour per watch.
    /// Only a watch that is Idle at two visits at least `kRegChainDebtStarvedFloors` floors apart
    /// with the debt due and no launch between them can latch: the verification lane had no room
    /// for it, or the sweeper did not reach it in that time. A watch whose launch is refused is
    /// Deferred, not Idle, at the next visit, and that visit clears the episode (see the sweep):
    /// a refusal loop is seen in `chain_verify_refused` and `verify_admission_rejected`, not here.
    /// Defined once and inline, before next_wake_locked: the lexical gate reads the first
    /// occurrence of this header.
    bool chain_due_locked(RegWatch& w, SweepWork& work, Clock::time_point now) {
        // Staging is scalar (the Deferred branch of the next pass builds the job); `work` carries
        // only the starvation warn, staged through the try-guarded stage_warn_locked.
        if (!w.chain.owed()) {
            clear_chain_starvation_locked(w);
            return false;
        }
        // Debt that is owed but cannot be launched BECAUSE the watch is not eligible (unarmed, an
        // event verification outstanding, a probe in flight or a retry window) is not starvation:
        // the episode is cleared here, so the three floors are counted from the first pass the
        // watch is eligible again, never from a pass before the ineligible window. A watch that is
        // only sleeping until its `due_at` keeps its anchor (the next return below).
        if (!w.armed || w.chain.snap != 0 || w.probe != ProbeState::Idle) {
            clear_chain_starvation_locked(w);
            return false;
        }
        if (now < w.chain.due_at)
            return false;
        if (w.chain_due_since == Clock::time_point{}) {
            w.chain_due_since = now;
        } else if (!w.chain_starved &&
                   now - w.chain_due_since >=
                       registry_chain::kRegChainDebtStarvedFloors * chain_floor()) {
            w.chain_starved = true;
            chain_debt_starved_.fetch_add(1, std::memory_order_relaxed);
            // Staged here (the log call is off-lock) through the same per-watch claim and hold-off
            // as every other kind. A hold-off that refuses this first staging is counted once, by
            // claim_warn.
            stage_warn_locked(work, SweepWork::StagedWarn::Kind::DebtStarved, w, 0, /*win32=*/false,
                              "the verification lane had no room, or the sweeper did not reach the "
                              "watch in time");
        } else if (w.chain_starved && !w.chain_starved_warned &&
                   warn_holdoff_elapsed_locked(w, SweepWork::StagedWarn::Kind::DebtStarved, now)) {
            // Level-triggered: a line that was staged and never logged (the hold-off refused it, a
            // throwing log call gave the claim back, the staging push failed) is staged again once
            // the hold-off has elapsed, while the starvation lasts. The elapsed test keeps this
            // from staging, and claim_warn from counting a refusal, on every sweep inside the
            // hold-off.
            stage_warn_locked(work, SweepWork::StagedWarn::Kind::DebtStarved, w, 0, /*win32=*/false,
                              "the verification lane had no room, or the sweeper did not reach the "
                              "watch in time");
        }
        // The room test compares the CONSTANT kRegVerifyLaneCap, not the lane's effective cap, so
        // the `verify_lane_cap` test control (which lowers the lane's own cap) cannot make this row
        // fire: a full lane that refuses the launch anyway is row 5's refusal instead.
        if (verify_lane_.active_workers() >= kRegVerifyLaneCap) {
            w.chain.due_at = now + sweep_cadence(); // row 3: due, no room
            return false;
        }
        registry_chain::stage(w.chain, now, admission_seed());
        w.verify_probe = true;
        w.probe = ProbeState::Deferred;
        w.next_retry_at = now;
        w.grace_counted = true;
        nudged_ = true;
        return true;
    }

    /// The wake clause of owed chain debt (the sweeper sleeps until `due_at` while debt is owed and
    /// nothing is staged), called from next_wake_locked's Idle
    /// case: the sweeper must wake no later than `due_at` for an armed, Idle watch that owes debt
    /// with no event verification outstanding, so debt recorded while the sweeper sleeps to its
    /// one-hour ceiling is still staged at the floor. Like chain_due_locked it reads NO interval
    /// and NO enablement predicate (lexical pin 6a) and sits outside the `interval > 0` guard
    /// (pin 6b): with the interval OFF the periodic clause is silent and this one is not. Every
    /// state in which debt cannot launch is handled by the clause that already wakes it (Pending
    /// and Deferred: the cadence and the retry deadline; an outstanding verification: `snap != 0`
    /// is silent here). A due_at in the past cannot spin the sweeper: a visit that finds the
    /// debt due either stages it or restamps due_at (chain_due_locked). Defined once and inline.
    void chain_wake_locked(const RegWatch& w, Clock::time_point& wake) const {
        if (w.armed && w.chain.owed() && w.chain.snap == 0)
            wake = std::min(wake, w.chain.due_at);
    }

    [[nodiscard]] Clock::time_point next_wake_locked(Clock::time_point now) const {
        auto wake = now + std::chrono::hours(1);
        const auto cadence = sweep_cadence();
        const auto grace = health_grace();
        const auto verify_interval = path_verify_interval();
        for (const auto& [k, w] : watches_) {
            // A marked-but-not-yet-staged coverage report must be
            // picked up on the very next pass, never left for an idle watch's
            // 1h default ceiling. Checked BEFORE the switch (not after it,
            // like the grace check below) because the Idle case `continue`s
            // past everything that follows the switch.
            if (w->coverage_report_due)
                wake = std::min(wake, now);
            // A health edge that is owed (faulted_now differs from faulted_reported) is staged
            // by the next pass. A Failed or never-attempted edge is un-marked reported by
            // publish_locked()/unwind_pass_locked() exactly so that this holds; without a wake
            // here an Idle watch (whose case `continue`s below) sleeps to the 1 h ceiling with
            // the consumer still holding the old state. Paced at the sweep cadence, the rate a
            // Pending watch already wakes at. The File mechanism's wake has the same trigger but
            // fires at once; this one is paced.
            if (w->faulted_now != w->faulted_reported)
                wake = std::min(wake, now + cadence);
            switch (w->probe) {
            case ProbeState::Pending:
                wake = std::min(wake, now + cadence);
                break;
            case ProbeState::Deferred:
                wake = std::min(wake, w->next_retry_at);
                break;
            case ProbeState::Idle:
                if (w->armed && w->needs_resync)
                    wake = std::min(wake, w->resync_retry_at); // restored debt, on its backoff
                // Owed chain debt: wake no later than its due time, whatever the interval says.
                // BEFORE the periodic clause and outside its guard (lexical pin 6b).
                chain_wake_locked(*w, wake);
                // Without this an idle sweeper sleeps to its 1 h ceiling and the
                // periodic verification never runs.
                if (w->armed && !w->subkey.empty() && verify_interval.count() > 0)
                    wake = std::min(wake, w->last_verify_at + verify_interval);
                continue;
            }
            if (!w->grace_counted)
                wake = std::min(wake, w->accepted_at + grace);
        }
        if (!drains_in_flight_.empty())
            wake = std::min(wake, now + cadence);
        if (lost_head_)
            wake = std::min(wake, std::max(drain_retry_at_, now + cadence));
        return wake;
    }

    /// One pass under mu_: reap finished drains, pick backlog drains to relaunch,
    /// visit watches under an item/time budget (rotating cursor), record health
    /// edges. Everything blocking or dispatching is deferred into `work`.
    void sweep_locked(SweepWork& work) {
        const auto t_start = Clock::now();
        work.emit_bookkeeping_hook = emit_bookkeeping_hook_; // shared_ptr copy: nothrow
        work.log_hook = log_hook_;                           // same rule, the warn log-failure seam
        // RESERVE BEFORE MUTATE (governance sg-7/cs-3): every container this pass
        // can push into is sized here, before any state changes (including the lost-list unlink
        // below), so a std::bad_alloc surfaces with nothing half-done - the pass-level catch in
        // sweeper_main() then retries with the state exactly as it was. Bounds: at
        // most `cap` watches are visited per pass; each visit stages <= 2 actions
        // (one Emit, one Fault edge), <= 1 launch, <= 1 superseded target set, <= 1
        // dead result, <= 1 stale call.
        const std::size_t cap = std::min(watches_.size(), kSweepMaxItems) + 1;
        work.actions.reserve(2 * cap); // Emit + health edge per visit
        work.probe_launches.reserve(cap);
        // A commit retires at most one target set and one chain set (the chain install either
        // installs, retiring the watch's, or disposes the result's). A never-launched job hands
        // back at most one of each, on a visit that committed nothing.
        work.old_targets.reserve(cap);
        work.old_chains.reserve(cap);
        // Three staged warns reserved per visited watch (one visit runs one arm of the
        // switch: a commit's NameMissing plus ShelterConstrained plus ChainPartial, or a
        // deferral's CommitUnconfirmed, a verification's NameMissing plus one of Undecided
        // and ShelterConstrained plus ChainPartial; see
        // StagedWarn for the one corner with four). An Idle visit runs the one arm that
        // stages at most one warn (the DebtStarved of chain_due_locked, once per visit).
        work.warns.reserve(3 * cap);
        work.dead_results.reserve(cap);
        work.stale_calls.reserve(cap + kDrainLaneCap);
        work.drain_launches.reserve(drain_lane_cap_.load(std::memory_order_relaxed));
        work.established.reserve(cap); // rung 9c PR-6 item 1: one entry per visited watch
        if (sweep_hook_ && *sweep_hook_)
            (*sweep_hook_)(); // test seam: a throw here models an allocation failure

        for (auto it = drains_in_flight_.begin(); it != drains_in_flight_.end();) {
            if (it->try_take()) {
                it = drains_in_flight_.erase(it);
                if (retiring_count_)
                    --retiring_count_;
                retiring_gauge_.fetch_sub(1, std::memory_order_relaxed);
                drains_completed_.fetch_add(1, std::memory_order_relaxed);
            } else {
                ++it;
            }
        }
        if (lost_head_ && Clock::now() >= drain_retry_at_) {
            // Batch size is the lane's OWN cap (overridable for tests), never the
            // compile-time constant: relaunching more than the lane can actually
            // admit wastes a launch()/reject()/re-park round trip per excess item.
            const std::size_t lane_cap = drain_lane_cap_.load(std::memory_order_relaxed);
            // Tracking capacity BEFORE unlinking: a throw here leaves the list intact.
            if (drains_in_flight_.size() + lane_cap > drains_in_flight_.capacity())
                drains_in_flight_.reserve(drains_in_flight_.size() + 2 * lane_cap);
            while (lost_head_ && work.drain_launches.size() < lane_cap) {
                RegWatch* w = lost_head_;
                lost_head_ = w->lost_next;
                w->lost_next = nullptr;
                --lost_count_;
                work.drain_launches.push_back(DrainJob{std::unique_ptr<RegWatch>(w)}); // in capacity
            }
        }

        // Per-pass output (#10013): only the truncation site below may set it again. Cleared
        // BEFORE the empty-map return so a pass over no watches never leaves a continuation.
        sweep_rotation_pending_ = false;
        if (watches_.empty())
            return;
        auto it = sweep_cursor_.empty() ? watches_.begin() : watches_.upper_bound(sweep_cursor_);
        std::size_t visited = 0;
        for (std::size_t n = 0; n < watches_.size(); ++n) {
            if (it == watches_.end())
                it = watches_.begin();
            // Budget check BEFORE the cursor moves past this entry, so a truncated
            // pass resumes AT the unprocessed watch, never one past it (ce-2).
            if (++visited > kSweepMaxItems || Clock::now() - t_start > kSweepTimeBudget) {
                // Resume from the cursor without sleeping ONLY while this wake's rotation is
                // incomplete (#10013; before, the nudge was unconditional and the sweeper never
                // slept above 256 watches). One wake earns one rotation: sweeper_main() starts a
                // new rotation on any wake that is not a continuation, and this site continues
                // it until the visits counted since the wake began reach the watches present.
                // For a stable watch set that visits every watch at least once per wake (a
                // single pass does exactly that at 256 watches or fewer, unless the 5 ms budget
                // truncates it). A watch erased between passes (under mu_, which the sweeper
                // releases around run_off_lock) can end the rotation early, because the count
                // includes visits to watches since erased; owed work is not lost, since the
                // next wake comes from next_wake_locked() (a Pending watch, including a new
                // one, wakes within a sweep cadence). The loop above wraps, so above 256
                // watches a watch can be visited twice in one wake (at N=300 the second pass
                // runs 256 visits, 212 of them repeats), and a wake takes at least ceil(N/256)
                // back-to-back passes. NOTE (#8848, plan D12): nothing here
                // or in the wait below rate-limits commits or re-arms; the only enforced bounds
                // are the admission backoff (a refused launch, or a commit whose confirming read
                // failed to confirm; an accepted commit takes none) and, for event verifications,
                // one per watch per kRegChainFloor. A commit's own cost is a probe round trip.
                // Adding a scheduling limit is a decision for the owner (it widens the gap
                // between a fire and its re-arm). Decided for #10013: no scheduling limit was
                // added; the rotation applies the 256-watch cadence per wake.
                //
                // `visited` counted the unprocessed entry, so `visited - 1` were processed. Zero
                // progress (the budget was spent before the first visit, for example by the
                // reserves or a slow sweep_hook above) must not re-nudge: that is an
                // N-independent spin, and the next wake is next_wake_locked()'s. Never CLEAR
                // nudged_ here: chain_due_locked() and the periodic staging set it for a Deferred
                // probe that is due now. Scalar writes under mu_, nothing here can throw.
                const std::size_t processed = visited - 1;
                sweep_rotation_visited_ += processed;
                if (processed > 0 && sweep_rotation_visited_ < watches_.size()) {
                    sweep_rotation_pending_ = true;
                    nudged_ = true;
                }
                break;
            }
            RegWatch& w = *it->second;
            sweep_cursor_ = it->first; // capacity pre-grown in watch(): no allocation here
            ++it;
            const auto now = Clock::now();
            // Drain the coverage marker BEFORE the switch: if the switch below
            // commits Notification in
            // this SAME visit (a Deferred retry resolving synchronously would
            // not - probe launches are always off-lock - but a future direct
            // caller must not silently break this), draining after would
            // overwrite the just-staged None and it would never be reported.
            // push_back (the key string copy, can throw) BEFORE clearing
            // `due` (mirrors the Fault-edge staging below):
            // a throw here leaves the marker set, so the NEXT pass re-attempts
            // rather than silently believing the report already went out.
            if (w.coverage_report_due) {
                work.established.push_back(
                    {w.spark_key, w.incarnation, w.coverage_at, w.coverage});
                w.coverage_report_due = false;
            }
            // This clear covers every non-Idle watch (chain_due_locked is reached only for an Idle
            // one). A probe in flight or in a fault/retry window is not starvation of owed chain
            // debt: the episode ends here, so the floors are counted from the first Idle pass after
            // the window, not from before it. A watch parked Deferred because the saturated
            // verification lane refused its launch also ends the episode here, so the starvation
            // line cannot report a refusal loop; that is visible only through
            // chain_verify_refused (test-only) and verify_admission_rejected (exported as
            // stats().registry_verify, #7658).
            if (w.probe != ProbeState::Idle)
                clear_chain_starvation_locked(w);
            switch (w.probe) {
            case ProbeState::Pending:
                if (w.call) {
                    if (auto r = w.call->try_take()) {
                        w.call.reset(); // taken: dispose_or_abandon is a no-op now
                        resolve_probe_locked(w, std::move(*r), work);
                    } else {
                        grace_check_locked(w, now);
                    }
                }
                // Pending with no call: a launch is in progress on another thread.
                break;
            case ProbeState::Deferred:
                if (now >= w.next_retry_at) {
                    // Build + stage the launch FIRST (the ProbeJob copies two strings):
                    // a throw leaves the watch Deferred and retried next pass, never
                    // Pending-with-no-call (sg-7's own warning against a bare catch).
                    // The one chain predicate: every retry arms a chain (when enabled), an EVENT
                    // verification (`snap != 0`, staged by chain_due_locked) always does, a
                    // periodic one only by periodic_wants_chain.
                    const bool chain_wanted = want_chain_locked(w, w.verify_probe);
                    // An EVENT verification of an eligible watch is answered on the handles it
                    // holds (#9604), with no open: a HeldVerifyJob instead of a ProbeJob.
                    const bool held = w.verify_probe && w.armed && w.chain.snap != 0 &&
                                      held_check_ready_locked(w);
                    std::optional<ProbeJob> job;
                    std::optional<HeldVerifyJob> held_job;
                    if (held)
                        held_job.emplace(HeldVerifyJob{w.target, w.chain_set, w.subkey, name_hook_,
                                                       chain_hook_});
                    else
                        job.emplace(
                            ProbeJob{w.root, w.subkey_w, w.subkey, core_, &w,
                                     /*create_wait=*/w.wait == nullptr, probe_hook_,
                                     traversal_budget(), name_hook_, held_name_ref_locked(w),
                                     /*confirm_commit=*/path_verify_interval().count() > 0 &&
                                         !w.verify_probe,
                                     /*is_verification=*/w.verify_probe,
                                     /*want_chain=*/chain_wanted,
                                     /*create_chain_wait=*/chain_wanted && w.chain_wait == nullptr,
                                     chain_traversal_budget(), chain_hook_});
                    work.probe_launches.push_back(
                        {w.spark_key, gen_ + 1, std::move(job), DetachedLaunch::LaunchFailed,
                         std::nullopt, /*verify=*/w.verify_probe,
                         /*event=*/w.verify_probe && w.chain.snap != 0, std::move(held_job)});
                    w.verify_held = held;
                    w.probe = ProbeState::Pending;
                    w.probe_gen = ++gen_;
                } else {
                    grace_check_locked(w, now);
                }
                break;
            case ProbeState::Idle: {
                // Restored resync debt (its Emit submit threw): re-stage on the
                // backoff publish_locked() set, not at every sweep. Only while the
                // watch is established - an un-armed watch has a probe outstanding
                // and its commit stages the debt itself.
                if (w.armed && w.needs_resync && now >= w.resync_retry_at) {
                    work.actions.push_back(
                        {SweepWork::Action::Kind::Emit, w.spark_key, false, "", w.resync_epoch});
                    w.needs_resync = false;
                    resync_retries_.fetch_add(1, std::memory_order_relaxed);
                }
                // Periodic path verification (#7836, #7877 item 33): an idle, healthy watch of
                // either mode is due (an empty subkey names a predefined root: nothing to
                // resolve, never verified). Stage it as a Deferred probe due now, so the NEXT
                // pass launches it through the ordinary launch/publish path (a plain
                // Pending state would let grace_check_locked fault a healthy watch
                // after the grace period: grace_counted = true pre-empts that). Scalar writes
                // only, nothing here can throw.
                //
                // ELSE owed chain debt (#7877 R3 PR-A, rows 2 and 3): stage ONE event
                // verification when it is due and the verification lane has room. The periodic
                // check takes a visit in which both are due (row 2b, #9604): an event
                // verification may be answered on the held handles, which looks at no path, so
                // letting it stand for the sample would drop the by-path check of that interval.
                // The debt stays owed with its due time unchanged and is staged at a later Idle
                // visit. The chain call sits outside the interval test (lexical pin 6b): the
                // chain is a function of the debt and the floor, never of the interval.
                if (w.armed && !w.subkey.empty() && path_verify_interval().count() > 0 &&
                    now - w.last_verify_at >= path_verify_interval()) {
                    w.last_verify_at = now;
                    w.verify_probe = true;
                    w.probe = ProbeState::Deferred;
                    w.next_retry_at = now;
                    w.grace_counted = true;
                    nudged_ = true;
                } else {
                    (void)chain_due_locked(w, work, now);
                }
                break;
            } // Idle
            } // switch
            if (w.faulted_now != w.faulted_reported) {
                // Stage the record BEFORE flipping state (PR #4225 review,
                // same root cause as the probe-launch fix above): push_back's
                // capacity is reserved but the Action's own string-key copy
                // can still throw. Ordered this way, a throw here leaves
                // faulted_reported untouched, so the NEXT pass simply
                // re-attempts this same edge instead of believing (wrongly)
                // that it was already reported.
                // `fault_serial_skew_` is 0 outside a test: a seam that stages the edge for a
                // different incarnation at this watch's own address (#8849).
                work.actions.push_back({SweepWork::Action::Kind::Fault, w.spark_key, w.faulted_now,
                                        w.fault_reason, 0, &w, w.serial + fault_serial_skew_});
                w.faulted_reported = w.faulted_now;
                health_edges_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    /// Off-lock half of a pass: launches, then dispatch in recorded order.
    void run_off_lock(SweepWork& work) {
        const bool had_probe_launches = !work.probe_launches.empty();
        for (auto& pl : work.probe_launches) {
            // A periodic path verification goes to its own lane (staged as data, `pl.verify`):
            // a hung verification open pins one of kRegVerifyLaneCap slots, never one of the
            // probe lane's.
            const auto launch = [&](auto& job) {
                auto lr = (pl.verify ? verify_lane_ : probe_lane_).launch(std::move(*job));
                job.reset();
                pl.status = lr.status;
                pl.call = std::move(lr.call);
            };
            if (pl.held_job)
                launch(pl.held_job);
            else
                launch(pl.job);
        }
        // PR #4225 review: nothing below this point is wrapped in a try/catch
        // that would keep a throw from escaping run_off_lock() entirely - the
        // actions loop's own try/catch(...) absorbs a throw from emit_()/
        // fault_() (it records the outcome on the action by a scalar store, so
        // the catch itself cannot throw), but a throw from drain-outcome
        // bookkeeping, or ANY throw at this exact point, propagates straight
        // out, with the staged actions not yet attempted still Unattempted:
        // unwind_pass_locked() then settles each by its own recorded
        // outcome: an action already recorded Submitted or Stale is left
        // alone, while an Emit recorded Failed or still Unattempted gets its
        // resync debt back and a Fault edge recorded Failed or still
        // Unattempted is re-staged, whether or not this function was entered.
        // If a probe launch above already succeeded
        // (its `pl.job` is now reset), the caller's catch handler must still
        // reconcile it - see reconcile_probe_launches_locked()'s doc comment.
        // The test-only hook below (fired only on a pass that actually staged
        // a launch, so a test can arm it once, up front, with no timing race
        // against the sweeper) models exactly that interleaving without
        // needing a genuine allocation failure.
        if (had_probe_launches && work.emit_bookkeeping_hook && *work.emit_bookkeeping_hook)
            (*work.emit_bookkeeping_hook)();
        // drain_outcomes_ is reserved to kDrainLaneCap in start() and cleared by
        // publish_locked(); drain_launches never exceeds that cap, so these
        // emplacements do not allocate (sweeper-private scratch).
        for (auto& dj : work.drain_launches) {
            auto lr = drain_lane_.launch(std::move(dj));
            if (lr.status == DetachedLaunch::Launched)
                drain_outcomes_.emplace_back(lr.status, std::move(*lr.call));
            else
                drain_outcomes_.emplace_back(lr.status, std::move(*lr.fn));
        }
        work.drain_launches.clear();
        log_staged_warns(work); // off-lock, noexcept; the per-watch diagnostics

        // Dispatch establishment reports before this pass's emits/faults
        // (rung 9c PR-6 item 1; same order as spark_service.cpp). What that
        // order guarantees: within ONE dispatch pass, `work.established` is
        // delivered before that pass's own emits/faults. It does NOT cover a
        // commit's own Notification: the commit stages its Emit in this visit
        // but re-marks coverage after the visit's drain, so the Notification
        // is staged one pass AFTER that Emit. Nor does it cover the immediate
        // emit from on_fire(). established_ is read by
        // reference, no copy, no mu_ - the write happens-before this thread
        // exists (set_established_sink(), pre-seal, under mu_) and the only
        // later write is stop()'s null-out, after this thread has been
        // joined. A throw on one report is counted (established_failed_; the
        // first one is also logged) and the report is dropped, NOT re-staged:
        // the engine's cache keeps the last delivered value until the next
        // transition of that key, and a persistent throw would otherwise spin
        // the sweeper.
        // This DIVERGES from spark_service.cpp by design: Service has no
        // per-call catch, so a throw there reaches its run() catch, which
        // invalidates every key to None; here the sweeper never exits on an
        // exception, so no such invalidation exists. (A throw elsewhere in the
        // pass is different: unwind_pass_locked re-marks every staged report.)
        // No key_epoch/staleness re-check is needed: the staged incarnation IS
        // the identity, and SparkEngine::report_established drops any report
        // whose incarnation no longer names the key's current watch.
        if (established_) {
            for (const auto& e : work.established) {
                try {
                    established_(e.key, e.incarnation, e.at, e.coverage);
                } catch (...) {
                    // Log only the FIRST drop; the rest are counted. The log
                    // itself must never throw out of this handler.
                    if (established_failed_.fetch_add(1, std::memory_order_relaxed) == 0) {
                        try {
                            spdlog::warn("spark_registry: an establishment report for '{}' was "
                                         "dropped (sink threw); further drops are not logged",
                                         ::yuzu::log_key_token(e.key));
                        } catch (...) {
                        }
                    }
                }
            }
        }

        // emit_/fault_ are read here with mu_ released: they are written only by
        // start() (before this thread exists) and by stop() after this thread has
        // been joined, so no copy is needed - and a std::function copy under mu_
        // was an allocation the sweeper must not make (governance cs-3).
        //
        // Each action's delivery is recorded on the action itself (`outcome`) by a
        // scalar store, so nothing after a sink returns, and nothing in the catch,
        // allocates or can throw: an Emit that needs restoring is never lost to a
        // second allocation failure. A null sink is unreachable while this thread
        // runs (start() sets both before the thread exists and stop() nulls them
        // after the join); that branch exists for totality and records Stale, never
        // Unattempted, so a sinkless pass could not re-stage the same Emit on every
        // pass (there is no sink to deliver to, so no obligation is lost).
        for (auto& a : work.actions) {
            try {
                if (a.kind == SweepWork::Action::Kind::Fault) {
                    if (!fault_action_still_current(a)) {
                        a.outcome = SweepWork::Action::Outcome::Stale;
                        continue; // UP-1: the key was re-created since this edge was staged
                    }
                    if (fault_) {
                        fault_(a.key, a.faulted, a.reason);
                        a.outcome = SweepWork::Action::Outcome::Submitted;
                    } else {
                        a.outcome = SweepWork::Action::Outcome::Stale;
                    }
                } else if (emit_) {
                    emit_(a.key, SparkData{std::monostate{}});
                    a.outcome = SweepWork::Action::Outcome::Submitted;
                } else {
                    a.outcome = SweepWork::Action::Outcome::Stale;
                }
            } catch (...) {
                a.outcome = SweepWork::Action::Outcome::Failed;
                if (a.kind == SweepWork::Action::Kind::Emit)
                    emit_failed_.fetch_add(1, std::memory_order_relaxed);
                else
                    fault_failed_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    /// A staged health edge is dispatched only if the key still maps to the very
    /// watch it was recorded for (pointer AND serial: a reused address is a different watch,
    /// #8849) and that watch still wants that state reported
    /// (a same-key re-arm in between would otherwise inherit W1's edge - UP-1).
    /// A short mu_ acquisition off the sweeper's own lock; never blocks.
    [[nodiscard]] bool fault_action_still_current(const SweepWork::Action& a) {
        std::lock_guard lk(mu_);
        auto it = watches_.find(a.key);
        if (it == watches_.end() || it->second.get() != a.watch || it->second->serial != a.serial)
            return false;
        const RegWatch& w = *it->second;
        return w.active && w.faulted_reported == a.faulted && w.faulted_now == a.faulted;
    }

    /// A staged launch of a watch's Pending probe was refused or never made (the two refused
    /// branches of reconcile_probe_launches_locked): the refusal is counted first, in either
    /// case. If the probe is a VERIFICATION and `armed` is already clear, the notification
    /// fired inside run_off_lock's window (after the sweeper published Pending, before this
    /// reconcile), so the verification is now the watch's re-arm: it becomes an ordinary
    /// re-arm and is retried at once (retry_rearm_now_locked: Deferred, next_retry_at = now,
    /// grace restarted unless already counted) rather than waiting out a verification
    /// backoff that only delays the re-arm of a watch that is already deaf. Otherwise the
    /// ordinary deferral (defer_admission_locked, on the verification schedule for a
    /// verification of a still-armed watch). `event` is the staged purpose of the refused launch
    /// (ProbeLaunch::event): a refused EVENT verification is also counted in chain_verify_refused_.
    /// The conversion is a snapshot-consuming site (row 5b): the event verification that would
    /// have consumed `snap` is gone, so the snapshot is void and the floor holds
    /// (fire_converted_void, guarded on `snap != 0`: a converted PERIODIC job leaves the debt
    /// alone), BEFORE anything else changes. A refusal of a still-armed watch keeps `snap` (row
    /// 5): its Deferred retry relaunches the SAME purpose. Scalar and atomic writes only,
    /// noexcept. Under mu_.
    void refuse_launch_locked(RegWatch& w, DetachedLaunch status, bool event) noexcept {
        if (event)
            chain_verify_refused_.fetch_add(1, std::memory_order_relaxed);
        if (w.verify_probe && !w.armed) {
            count_admission_refusal(/*verification=*/true, status);
            w.verify_probe = false;
            w.verify_admission_attempts = 0;
            registry_chain::fire_converted_void(w.chain, Clock::now(), chain_floor());
            retry_rearm_now_locked(w);
            return;
        }
        defer_admission_locked(w, status);
    }

    /// Resolve every staged probe launch, under mu_. Shared by the normal-pass
    /// path (publish_locked, where run_off_lock() ran its launch loop to
    /// completion so every entry's `pl.job` is already reset) and the
    /// threw-mid-pass recovery path (unwind_pass_locked, where the launch loop
    /// may have been aborted partway through - some entries launched, some
    /// not). An entry whose `pl.job` is still populated never reached the
    /// launch call at all: defer it exactly as sweep_locked staged it, same as
    /// before. An entry whose `pl.job` is empty already ran the real launch
    /// (`pl.status`/`pl.call` are its actual outcome) - `publish_locked` would
    /// have committed that outcome; if a LATER throw in the same pass
    /// (fault-edge/emit-action string copies, drain-outcome bookkeeping)
    /// preempted it, this must still do so, not skip it (PR #4225 review
    /// finding: skipping left the watch stuck ProbeState::Pending with
    /// w.call == nullptr forever - sweep_locked's Pending case is then a
    /// permanent no-op, unrescuable by on_fire, which only relaunches from
    /// Idle, or watch(), which is an idempotent no-op on an already-watched
    /// key - nothing signals the operator, and the key reports
    /// last-known-healthy indefinitely).
    /// noexcept: every operation here is scalar/atomic or a noexcept optional
    /// move (DetachedCall's move ops are noexcept) - no allocation, so this is
    /// safe to call from the noexcept recovery path too. `pl.call`, if it
    /// exists on the never-launched branch, is abandoned right here (never
    /// launched, so nothing to close). On the `!live` branch it is instead
    /// MOVED into `work.stale_calls` (pre-reserved by sweep_locked - the move
    /// itself cannot throw) so its handle-closing destructor runs when `work`
    /// is destroyed by the caller, off-lock - never destroyed here, under mu_.
    /// The same rule covers a never-launched job's references to the watch's sets (a by-path
    /// verification's ProbeJob::held_target, a held check's two): they move into
    /// `work.old_targets` / `work.old_chains` (reserved to the pass cap; at most one of each per
    /// visited watch), never dropped here, since a last reference closes handles.
    void reconcile_probe_launches_locked(SweepWork& work) noexcept {
        for (auto& pl : work.probe_launches) {
            if (pl.job || pl.held_job) {
                // Never reached run_off_lock's launch call for this entry.
                auto it = watches_.find(pl.key);
                if (it != watches_.end() && it->second->probe == ProbeState::Pending &&
                    it->second->probe_gen == pl.gen && !it->second->call)
                    refuse_launch_locked(*it->second, DetachedLaunch::LaunchFailed, pl.event);
                // A job's references to the watch's sets must not be dropped here, under
                // mu_: hand them to the pass's off-lock disposal (#7877 item 31, R1). Both
                // vectors are reserved to the pass cap and a visited watch stages at most one
                // launch OR commits, never both, so these nothrow moves stay inside the
                // reservation and the function keeps its noexcept.
                if (pl.job && pl.job->held_target)
                    work.old_targets.push_back(std::move(pl.job->held_target));
                if (pl.held_job) {
                    work.old_targets.push_back(std::move(pl.held_job->target));
                    work.old_chains.push_back(std::move(pl.held_job->chain_set));
                }
                continue;
            }
            auto it = watches_.find(pl.key);
            RegWatch* w = it != watches_.end() ? it->second.get() : nullptr;
            const bool live = w && w->active && !stopping_ && w->probe == ProbeState::Pending &&
                              w->probe_gen == pl.gen && !w->call;
            if (!live) {
                if (pl.call)
                    work.stale_calls.push_back(std::move(*pl.call)); // reserved: nothrow
                probe_discarded_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (pl.status == DetachedLaunch::Launched) {
                probe_launched_.fetch_add(1, std::memory_order_relaxed);
                // A periodic path verification (staged by the sweeper with
                // verify_probe set) actually left the building: the count a test uses to
                // prove "opens per key". Counted from what was staged (`pl.verify`, the lane
                // it launched on), not from the live watch: a verification a fire converted
                // into the re-arm while it was DEFERRED relaunches as an ordinary re-arm
                // (on_fire clears verify_probe) and is not counted, while one converted
                // after it launched (it is still a verification job) is.
                if (pl.verify && !pl.event)
                    verify_launched_.fetch_add(1, std::memory_order_relaxed);
                // An EVENT verification (row 4) is counted apart and advances the floor anchor:
                // `last_launch_at` is what every later restamp measures the floor from, whether
                // or not the target fires meanwhile (a fire-converted event verification still
                // LAUNCHED). It also ends a starvation episode, if one was running. A refused or
                // never-launched one never reaches here, so the anchor never moves for it.
                if (pl.event) {
                    registry_chain::launched(w->chain, Clock::now());
                    chain_verify_launched_.fetch_add(1, std::memory_order_relaxed);
                    // A held check leaves the per-node registrations unknown until it answers
                    // Same (#9604); a by-path one is counted apart.
                    if (w->verify_held) {
                        w->chain_held_barred = true;
                        chain_held_launched_.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        chain_event_path_launched_.fetch_add(1, std::memory_order_relaxed);
                    }
                    clear_chain_starvation_locked(*w);
                }
                w->call = std::move(pl.call);
            } else {
                refuse_launch_locked(*w, pl.status, pl.event);
            }
        }
        work.probe_launches.clear();
    }

    /// Relock half: publish launched probes with re-validation; file drain
    /// outcomes; restore any resync obligation whose submit threw.
    void publish_locked(SweepWork& work) {
        reconcile_probe_launches_locked(work);
        for (auto& [status, payload] : drain_outcomes_) {
            if (status == DetachedLaunch::Launched) {
                drains_launched_.fetch_add(1, std::memory_order_relaxed);
                drain_refusals_ = 0;
                try {
                    drains_in_flight_.push_back(
                        std::move(std::get<DetachedCall<std::monostate>>(payload)));
                } catch (...) {
                    // Capacity was reserved under mu_ before the launch, so this needs
                    // another thread to have consumed it in between AND a fresh reserve
                    // to fail. The worker still drains and frees the watch; stop() can
                    // no longer wait for it - counted and logged, never silent (sg-2).
                    drains_untracked_.fetch_add(1, std::memory_order_relaxed);
                    if (retiring_count_)
                        --retiring_count_;
                    retiring_gauge_.fetch_sub(1, std::memory_order_relaxed);
                    spdlog::warn("spark_registry: a launched drain could not be tracked "
                                 "(allocation failure) - stop() will not wait for it");
                }
            } else {
                park_lost_locked(std::get<DrainJob>(payload).w.release(), status);
            }
        }
        drain_outcomes_.clear();
        // LAST, so that any throw earlier in this function reaches unwind_pass_locked()
        // with every action still carrying its outcome (the point of the order). The drain
        // loop above cannot throw: park_lost_locked() guards its log call as a whole. The
        // walk allocates nothing and cannot throw either (an enum compare, map::find on a
        // const std::string&, scalar writes); the log lines come after it, each guarded.
        for (const auto& a : work.actions) {
            if (a.kind != SweepWork::Action::Kind::Emit) {
                // A Fault edge whose fault_() threw is counted (fault_failed_) AND un-marked
                // reported, so it is re-staged by a later pass, which the sweeper is woken for
                // within about one sweep cadence (next_wake_locked()). This restore is
                // defensive in production: SparkEngine::report_fault swallows its own submit
                // failures, so fault_() normally does not throw. A sink that keeps throwing is
                // re-sent every cadence, with no backoff and no log line (only fault_failed_
                // counts it). Same pointer-and-serial identity test as
                // fault_action_still_current(): the key may have been re-created while the
                // pass ran off mu_.
                if (a.outcome == SweepWork::Action::Outcome::Failed) {
                    auto fit = watches_.find(a.key);
                    if (fit != watches_.end() && fit->second.get() == a.watch &&
                        fit->second->serial == a.serial)
                        fit->second->faulted_reported = !fit->second->faulted_now;
                }
                continue;
            }
            auto it = watches_.find(a.key);
            switch (a.outcome) {
            case SweepWork::Action::Outcome::Submitted:
                if (it != watches_.end() && it->second->resync_epoch == a.epoch)
                    it->second->resync_attempts = 0;
                break;
            case SweepWork::Action::Outcome::Failed: {
                if (it == watches_.end() || !it->second->active ||
                    it->second->resync_epoch != a.epoch)
                    break; // retired, or a newer obligation already superseded this one
                RegWatch& w = *it->second;
                w.needs_resync = true;
                ++w.resync_attempts;
                w.resync_retry_at = Clock::now() + doubled(admission_seed(), w.resync_attempts,
                                                           kRegAdmissionBackoffCap);
                break;
            }
            case SweepWork::Action::Outcome::Unattempted:
                // Unreachable once the null-sink branches record Stale; kept for totality.
                // Restored with no backoff: the sink was never asked.
                if (it != watches_.end() && it->second->resync_epoch == a.epoch)
                    it->second->needs_resync = true;
                break;
            case SweepWork::Action::Outcome::Stale:
                break;
            }
        }
        // The diagnostics for the Failed restores above: the same identity test the walk
        // applied, so a line is written exactly for an obligation the walk restored.
        for (const auto& a : work.actions) {
            if (a.kind != SweepWork::Action::Kind::Emit ||
                a.outcome != SweepWork::Action::Outcome::Failed)
                continue;
            auto it = watches_.find(a.key);
            if (it == watches_.end() || !it->second->active || it->second->resync_epoch != a.epoch)
                continue;
            const RegWatch& w = *it->second;
            try {
                const auto delay =
                    doubled(admission_seed(), w.resync_attempts, kRegAdmissionBackoffCap);
                spdlog::warn("spark_registry: synthetic fire for '{}' threw on submit (attempt {}) - "
                             "retrying in {} ms",
                             ::yuzu::log_key_token(w.spark_key), w.resync_attempts,
                             std::chrono::duration_cast<std::chrono::milliseconds>(delay).count());
            } catch (...) {
            }
        }
    }

    /// Undo a pass that threw, under mu_, without allocating: retirements it
    /// unlinked go back on the lost list; launches it staged but never made go
    /// back to Deferred on the admission schedule; and, whatever point the pass had
    /// reached, each staged action is settled by the outcome run_off_lock() recorded
    /// on it: an Emit still Unattempted or Failed gets its resync debt back (the
    /// same restore publish_locked() makes, epoch-checked so a re-created key is
    /// not handed a stale one), and a Fault edge still Unattempted or recorded Failed
    /// is un-marked reported so a later pass re-stages it (pointer and serial
    /// checked), the sweeper being woken for it (after the pass-failure backoff that
    /// follows a thrown pass, then at the sweep cadence). The Fault
    /// restore is defensive in production (SparkEngine::report_fault swallows submit
    /// failures and ignores a repeat of the same state); a persistently throwing sink
    /// is re-sent every cadence with no backoff. A Submitted or Stale action is never
    /// touched: restoring a Submitted Emit would deliver it twice.
    void unwind_pass_locked(SweepWork& work) noexcept {
        for (auto& dj : work.drain_launches) {
            if (dj.w) {
                RegWatch* w = dj.w.release();
                w->lost_next = lost_head_;
                lost_head_ = w;
                ++lost_count_;
            }
        }
        work.drain_launches.clear();
        // PR #4225 review fix (BLOCKING): reconcile EVERY staged launch the
        // same way publish_locked() would have, whether or not
        // run_off_lock() reached its launch call for a given entry - the
        // previous inline logic here skipped any entry whose `pl.job` was
        // already reset (i.e. actually launched), on the assumption
        // publish_locked()'s re-validation would still run for it - which it
        // does not, on exactly this (threw-mid-pass) path, permanently
        // stranding that entry's watch. See reconcile_probe_launches_locked()'s
        // doc comment for the full failure chain and why it is safe to call
        // unconditionally here.
        reconcile_probe_launches_locked(work);
        // Re-mark every staged establishment report REGARDLESS of how far the
        // pass got: run_off_lock() may have been entered without reaching this
        // pass's established-dispatch loop before the throw that brought us
        // here. (The actions below carry their own per-action outcome for the
        // same reason.) Do NOT restore the staged value: the next pass
        // re-stages the watch's CURRENT coverage, which is at least as fresh
        // as what was lost here.
        // map::find on a const std::string& does not allocate, so this stays
        // safe for the noexcept contract.
        for (const auto& e : work.established) {
            auto it = watches_.find(e.key);
            if (it != watches_.end())
                it->second->coverage_report_due = true;
        }
        work.established.clear();
        for (const auto& a : work.actions) {
            auto it = watches_.find(a.key);
            if (it == watches_.end())
                continue;
            RegWatch& w = *it->second;
            if (a.kind == SweepWork::Action::Kind::Emit) {
                if (w.resync_epoch != a.epoch)
                    continue; // a newer obligation (or a re-created key) superseded this one
                if (a.outcome == SweepWork::Action::Outcome::Unattempted) {
                    w.needs_resync = true;
                } else if (a.outcome == SweepWork::Action::Outcome::Failed && w.active) {
                    // As publish_locked()'s Failed restore, minus its log line (noexcept).
                    w.needs_resync = true;
                    ++w.resync_attempts;
                    w.resync_retry_at = Clock::now() + doubled(admission_seed(), w.resync_attempts,
                                                               kRegAdmissionBackoffCap);
                }
            } else if ((a.outcome == SweepWork::Action::Outcome::Unattempted ||
                        a.outcome == SweepWork::Action::Outcome::Failed) &&
                       it->second.get() == a.watch && w.serial == a.serial) {
                // The same identity test fault_action_still_current() applies (pointer AND
                // serial): this arm is reachable for a throw inside run_off_lock(), which
                // runs off mu_, so the key may have been re-created since staging. A Failed
                // edge (fault_() threw) is restored the same way as publish_locked() does.
                // "Next pass" below means a later pass the sweeper is woken for
                // (next_wake_locked()), after the pass-failure backoff that follows a thrown
                // pass; defensive in production, as documented above.
                w.faulted_reported = !w.faulted_now; // re-stage the edge next pass
            }
        }
        nudged_ = false; // the backoff wait below decides when the next pass runs
        // A thrown pass never continues a rotation across its backoff (#10013).
        sweep_rotation_pending_ = false;
        sweep_rotation_visited_ = 0;
    }

    /// What sweeper_main() logs once mu_ is released (#4704). Before #4704 the
    /// three pass-outcome lines were written while mu_ was held, so a blocked or
    /// slow log sink stalled every other mu_ taker (watch()/unwatch() behind
    /// arm()/disarm(), apply_test_controls(), stop()'s first block), not only this
    /// worker - the "one stalled operation blocks the type's arm/disarm" shape
    /// PR-B1 removed for the OS calls. Same shape as spark_file.cpp's
    /// PassOutcome / log_pass_outcome() (#4658). Values only, captured on the
    /// sweeper's own stack before the unlock; nothing is re-read afterwards, so
    /// the line always describes the pass that produced it.
    struct PassOutcome {
        unsigned failures{0};
        std::int64_t delay_ms{0};
        bool flipped_inert{false};
        bool recovered{false};
    };

    /// Off-lock, static (touches no member), noexcept with an internal catch:
    /// an ordinary formatting/allocation failure is already handled inside
    /// spdlog's own logging pipeline and does not reach here (verified against
    /// spdlog's SPDLOG_TRY/CATCH machinery, #4704 review). This catch(...) is
    /// a last-resort backstop for a genuinely exceptional failure surviving
    /// that pipeline, so the sole producer of health edges cannot be brought
    /// down by a diagnostic log call - sweeper_main() has no outer catch of
    /// its own. Content, level and the 1/2/4/8 gate are exactly what
    /// sweeper_main() wrote under mu_ before #4704; a default-constructed
    /// outcome (a clean pass) logs nothing.
    static void log_pass_outcome(const PassOutcome& o) noexcept {
        try {
            if (o.recovered) {
                spdlog::info("spark_registry: sweeper pass recovered after {} failure(s)",
                             o.failures);
                return;
            }
            if (o.failures != 0 && (o.failures & (o.failures - 1)) == 0) // 1, 2, 4, 8 ... : bounded log rate (sre6-2)
                spdlog::error("spark_registry: sweeper pass failed (consecutive #{}) - retrying in {} ms",
                              o.failures, o.delay_ms);
            if (o.flipped_inert)
                spdlog::error("spark_registry: sweeper failing persistently - registry sparks "
                              "reported inert until a pass succeeds");
        } catch (...) {
        }
    }

    void sweeper_main() {
        std::unique_lock lk(mu_);
        unsigned failures = 0; // consecutive failed passes
        for (;;) {
            const auto wake = next_wake_locked(Clock::now());
            cv_.wait_until(lk, wake, [&] { return sweeper_stop_ || nudged_; });
            if (sweeper_stop_)
                return;
            nudged_ = false;
            // One wake earns one rotation (#10013): a wake that is not the continuation of a
            // truncated pass starts a new rotation. A nudge landing mid-rotation does not
            // restart it.
            if (!sweep_rotation_pending_)
                sweep_rotation_visited_ = 0;
            SweepWork work;
            bool ok = true;
            try {
                sweep_locked(work);
                lk.unlock();
                run_off_lock(work);
                lk.lock();
                publish_locked(work);
            } catch (...) {
                // A pass threw (std::bad_alloc is the only expected source). This
                // thread is the SOLE producer of health edges and late commits, so an
                // escaping exception was agent death (sg-7) and a silently-retrying
                // loop would be a mechanism that reads healthy while it is dark
                // (sre6-1). Neither: put back what this pass took, count, back off,
                // and after kSweeperInertAfterFailures consecutive failures publish
                // inertness through the existing wire signal (the capability CSV).
                // The outcome lines are written after the branch's unlock (#4704, PassOutcome).
                ok = false;
                if (!lk.owns_lock())
                    lk.lock();
                unwind_pass_locked(work);
            }
            if (ok) {
                PassOutcome po;
                if (failures) {
                    po.recovered = true;
                    po.failures = failures;
                    failures = 0;
                    // RUNTIME half only (#4685) - never boot_inert_, which start() alone
                    // writes.
                    if (core_)
                        degraded_.store(false, std::memory_order_release);
                }
                lk.unlock();
                log_pass_outcome(po); // #4704: off mu_ - see PassOutcome
                {
                    SweepWork dead = std::move(work); // handle closes + abandons run off-lock
                }
                lk.lock();
                continue;
            }
            sweep_pass_failed_.fetch_add(1, std::memory_order_relaxed);
            ++failures;
            const auto delay = doubled(sweep_cadence(), failures, kRegAdmissionBackoffCap);
            // #4685: RUNTIME half only - degraded_, never boot_inert_ (start() alone writes
            // that one). #4704: constructed here, logged off-lock via PassOutcome below.
            PassOutcome po;
            po.failures = failures;
            po.delay_ms = delay.count();
            if (failures >= kSweeperInertAfterFailures && !degraded_.load(std::memory_order_acquire)) {
                degraded_.store(true, std::memory_order_release);
                po.flipped_inert = true;
            }
            lk.unlock();
            log_pass_outcome(po); // #4704: off mu_ - see PassOutcome
            {
                SweepWork dead = std::move(work);
            }
            lk.lock();
            cv_.wait_until(lk, Clock::now() + delay, [&] { return sweeper_stop_; });
            if (sweeper_stop_)
                return;
        }
    }

    /// Hand an already-inactive watch to the drain lane. Under mu_: a thread
    /// creation, not an OS wait (microseconds, inside the per-type-lock bound).
    /// Never blocks and never drains inline: a refused launch parks the watch on
    /// the allocation-free lost list for the sweeper to relaunch on a backoff, and
    /// a tracking-vector growth failure parks it the same way BEFORE any launch,
    /// so a launched drain is always tracked and stop() can wait for it.
    void retire_locked(std::unique_ptr<RegWatch> victim) {
        if (drains_in_flight_.size() == drains_in_flight_.capacity()) {
            try {
                drains_in_flight_.reserve(drains_in_flight_.capacity() * 2 + kDrainLaneCap);
            } catch (...) {
                park_lost_locked(victim.release(), DetachedLaunch::LaunchFailed);
                nudge_locked();
                return;
            }
        }
        auto lr = drain_lane_.launch(DrainJob{std::move(victim)});
        if (lr.status == DetachedLaunch::Launched) {
            drains_launched_.fetch_add(1, std::memory_order_relaxed);
            drain_refusals_ = 0;
            drains_in_flight_.push_back(std::move(*lr.call)); // within capacity: nothrow
        } else {
            park_lost_locked(lr.fn->w.release(), lr.status);
        }
        nudge_locked();
    }

    /// Park a retired watch on the lost list (allocation-free) and advance the
    /// relaunch backoff (D, 2D, 4D ... capped, the admission schedule). Under mu_.
    /// Logs on the first refusal and at every doubling of the refusal count, so a
    /// thread-exhausted box is visible without a per-cadence log storm (UP-4).
    void park_lost_locked(RegWatch* w, DetachedLaunch why) {
        w->lost_next = lost_head_;
        lost_head_ = w;
        ++lost_count_;
        drains_admission_rejected_.fetch_add(1, std::memory_order_relaxed);
        ++drain_refusals_;
        drain_retry_at_ =
            Clock::now() + doubled(admission_seed(), drain_refusals_, kRegAdmissionBackoffCap);
        if ((drain_refusals_ & (drain_refusals_ - 1)) == 0) {
            // Guarded as a whole: log_key_token() builds a std::string BEFORE spdlog's own
            // exception handling is entered, so an allocation failure here would escape out
            // of publish_locked()'s drain loop and skip the drain_outcomes_.clear() after it,
            // leaving a released DrainJob for the next pass to re-walk. The park above is
            // already complete, so losing the line loses only the diagnostic.
            try {
                spdlog::warn("spark_registry: drain worker for '{}' {} ({} retirement(s) "
                             "backlogged, refusal #{}) - relaunching on a backoff",
                             ::yuzu::log_key_token(w->spark_key),
                             why == DetachedLaunch::Rejected ? "refused by the lane cap"
                                                              : "could not be started",
                             lost_count_, drain_refusals_);
            } catch (...) {
            }
        }
    }

    /// Take the whole lost list. Under mu_.
    [[nodiscard]] RegWatch* take_lost_locked() {
        RegWatch* head = lost_head_;
        lost_head_ = nullptr;
        lost_count_ = 0;
        return head;
    }

    /// Wait for any drain still tracked after stop() - there should be none (the
    /// mu_-held launch in retire_locked closes the stop()/unwatch() window), so
    /// this is the destructor's belt and braces. Unbounded, like stop()'s own
    /// drain wait, for the same reason: those workers own watches whose
    /// callbacks hold `owner`.
    void reap_residual_drains() {
        std::vector<DetachedCall<std::monostate>> drains;
        {
            std::lock_guard lk(mu_);
            drains.swap(drains_in_flight_);
        }
        for (auto& d : drains)
            while (!d.wait_take(Clock::now() + 1s) && !d.done()) {
            }
    }

    mutable std::mutex mu_;
    std::condition_variable cv_;
    SparkEmitFn emit_;
    SparkFaultFn fault_;
    /// Establishment-signal sink (rung 9c PR-6 item 1) - written once by
    /// set_established_sink() before start(), read only by run_off_lock() on
    /// the sweeper thread with mu_ released (same happens-before argument as
    /// emit_/fault_ above: the write happens-before the sweeper thread spawns
    /// in start(), and stop() nulls it only after the sweeper has been
    /// joined).
    SparkEstablishedFn established_;
    /// One-way latch (rung 9c PR-6 item 1): set as the FIRST statement of
    /// start(), never cleared by stop() - SparkEngine itself is single-shot,
    /// so no production caller ever needs to re-arm the sink after a stop().
    bool sink_sealed_{false};
    std::shared_ptr<PoolCore> core_;
    bool started_{false};
    bool stopping_{false};
    bool sweeper_stop_{false};
    bool nudged_{false};
    std::thread sweeper_;
    /// Ordered (not unordered_) so the sweep cursor can rotate over it by key.
    std::map<std::string, std::unique_ptr<RegWatch>> watches_;
    std::vector<DetachedCall<std::monostate>> drains_in_flight_;
    /// Allocation-free retirement backlog (intrusive via RegWatch::lost_next):
    /// watches whose drain launch was refused or could not be tracked, owned by
    /// the list until the sweeper relaunches them or stop() drains them.
    RegWatch* lost_head_{nullptr};
    std::size_t lost_count_{0};
    unsigned drain_refusals_{0}; ///< consecutive refusals; drives the relaunch backoff
    Clock::time_point drain_retry_at_{};
    std::atomic<std::size_t> drain_lane_cap_{kDrainLaneCap}; ///< mirrors drain_lane_'s cap (test-overridable)
    std::size_t retiring_count_{0};
    /// Mechanism-global (never per-watch, so a stale pointer cannot alias a fresh
    /// watch): bumped at every probe reservation and every retirement.
    std::uint64_t gen_{0};
    std::uint64_t watch_serial_{0}; ///< under mu_: the next RegWatch::serial
    /// Mechanism-global: bumped whenever an observation gap is recorded.
    std::uint64_t resync_epoch_{0};
    std::string sweep_cursor_;
    /// #10013: one wake earns one rotation. `sweep_rotation_visited_` counts the watch visits
    /// since this rotation began (visits, not distinct watches: the pass loop wraps);
    /// `sweep_rotation_pending_` is set by a truncated pass that made progress with the rotation
    /// still incomplete, and is the ONLY reason the truncation site in sweep_locked() nudges.
    /// Both are written under mu_ by the sweeper thread (sweeper_main, sweep_locked,
    /// unwind_pass_locked), plus the start() and stop-side resets, which run when no sweeper
    /// does. Allocation-free scalars, so the RESERVE-BEFORE-MUTATE rule of
    /// sweep_locked() is untouched.
    std::size_t sweep_rotation_visited_{0};
    bool sweep_rotation_pending_{false};
    std::vector<std::pair<DetachedLaunch, std::variant<DetachedCall<std::monostate>, DrainJob>>>
        drain_outcomes_; ///< sweeper-thread private scratch between run_off_lock and publish_locked
    std::shared_ptr<const ProbeHook> probe_hook_;                ///< test seam
    std::shared_ptr<const NameHook> name_hook_;                  ///< test seam (#7877 item 31, R1)
    std::shared_ptr<const RegistryChainHook> chain_hook_;        ///< test seam (#7877 R3 PR-A)
    std::optional<bool> chain_control_; ///< test seam, under mu_: overrides the chain seed only
    std::uint64_t fault_serial_skew_{0}; ///< test seam, under mu_: added to a staged edge's serial
    std::shared_ptr<const std::function<void()>> sweep_hook_; ///< test seam (sre6-1 coverage)
    std::shared_ptr<const std::function<void()>> emit_bookkeeping_hook_; ///< test seam (PR #4225 review)
    std::shared_ptr<const std::function<void(StagedWarnKind)>> log_hook_; ///< warn log-failure seam
    /// Test seam, under mu_ (failed-result diagnostic): runs inside the contained failed-result
    /// diagnostic.
    std::shared_ptr<const std::function<void()>> failed_result_hook_;
    SparkDetachedLane probe_lane_;
    /// Periodic path checks and chain event verifications. DECLARED BEFORE drain_lane_ (see the
    /// constructor).
    SparkDetachedLane verify_lane_;
    SparkDetachedLane drain_lane_;

    /// BOOT-TIME (#4685): CreateThreadpool failed at start() - every watch() is
    /// refused. Cleared only by a successful start(). Atomic so stats() (const,
    /// heartbeat thread) reads it without mu_.
    std::atomic<bool> boot_inert_{false};
    /// RUNTIME (#4685): the sweeper has failed kSweeperInertAfterFailures passes in a
    /// row (no late commit, no health edge would be produced), but watch() is still
    /// accepted - the obligation is served once a pass next succeeds. Cleared by the
    /// first successful pass after failures, and by a successful start() (a restart
    /// must boot clean). Atomic so stats() (const, heartbeat thread) reads it without
    /// mu_.
    std::atomic<bool> degraded_{false};
    std::atomic<std::uint64_t> retiring_gauge_{0};
    std::atomic<std::uint64_t> watch_rejected_{0};
    std::atomic<std::uint64_t> quarantined_{0};
    std::atomic<std::uint64_t> slow_op_{0};
    std::atomic<std::uint64_t> probe_launched_{0};
    std::atomic<std::uint64_t> probe_admission_rejected_{0};
    std::atomic<std::uint64_t> probe_launch_failed_{0};
    std::atomic<std::uint64_t> probe_backend_failed_{0};
    std::atomic<std::uint64_t> probe_discarded_{0};
    std::atomic<std::uint64_t> drains_launched_{0};
    std::atomic<std::uint64_t> drains_completed_{0};
    std::atomic<std::uint64_t> drains_admission_rejected_{0};
    std::atomic<std::uint64_t> drains_untracked_{0}; ///< launched, tracking alloc failed (sg-2)
    std::atomic<std::uint64_t> synthetic_fires_{0};
    /// Health edges STAGED by sweep_locked(): an edge re-staged after a failed submission
    /// counts again, so this is not a count of distinct health transitions.
    std::atomic<std::uint64_t> health_edges_{0};
    std::atomic<std::uint64_t> emit_failed_{0};    ///< an emit() submit threw (either path)
    std::atomic<std::uint64_t> resync_retries_{0}; ///< restored debt re-staged by the sweeper
    std::atomic<std::uint64_t> established_failed_{0}; ///< an established() call threw
    std::atomic<std::uint64_t> fault_failed_{0};     ///< a fault() submit threw (sweeper path)
    std::atomic<std::uint64_t> sweep_pass_failed_{0}; ///< sweeper passes that threw (sg-7/sre6-1)
    // #7658: verify_launched_, verify_admission_rejected_, verify_lost_, verify_undecided_,
    // verify_name_undecided_, commit_name_missing_ and verify_strike_faults_ are exported on
    // stats().registry_verify (with verify_lane_.active_workers()); the rest stay test-only.
    std::atomic<std::uint64_t> verify_launched_{0};  ///< periodic verification probes actually launched (exported, #7658)
    std::atomic<std::uint64_t> verify_admission_rejected_{0}; ///< verification launches refused, lane cap or launch failure (exported, #7658)
    std::atomic<std::uint64_t> verify_lost_{0};      ///< path verifications (periodic or event) that found the path lost (exported, #7658)
    std::atomic<std::uint64_t> verify_undecided_{0}; ///< path verifications (periodic or event) that could not decide (exported, #7658)
    // #7877 item 31, R1: name verdicts (moved, re-pointed, hive unloaded), a name
    // query attempted without a comparable pair (verify_name_undecided_, exported, #7658),
    // commits that recorded a canonical name, Target commits of a non-root watch that recorded
    // none (commit_name_missing_, exported, #7658). The others are test-only.
    std::atomic<std::uint64_t> verify_name_lost_{0};
    std::atomic<std::uint64_t> verify_name_undecided_{0};
    std::atomic<std::uint64_t> commit_name_recorded_{0};
    std::atomic<std::uint64_t> commit_name_missing_{0};
    /// Commit-capture confirmations that failed: a commit not accepted and retried.
    std::atomic<std::uint64_t> commit_capture_retry_{0};
    // Per-watch warns whose flag was claimed and whose log call returned (test-only; the
    // per-watch flags are on RegWatch).
    std::atomic<std::uint64_t> warns_claimed_name_missing_{0};
    std::atomic<std::uint64_t> warns_claimed_undecided_{0};
    std::atomic<std::uint64_t> warns_claimed_commit_unconfirmed_{0};
    // #7877 item 32, Registry R2: threshold-triggered strike faults (verify_strike_faults_,
    // exported, #7658), deleted-key results excused once (test-only), and fire callbacks that
    // consumed a notification (test-only).
    std::atomic<std::uint64_t> verify_strike_faults_{0};
    std::atomic<std::uint64_t> verify_deleted_excused_{0};
    std::atomic<std::uint64_t> notifications_consumed_{0};
    // #7877 item 33, Registry R2 (test-only): Ancestor-mode verifications that staged a re-arm
    // because the watch must move to another shelter (#9604), that found the target present,
    // results whose walk was refused at an
    // ancestor and decided or struck, commits that installed such a shelter, and the claimed
    // once-per-episode warn for it.
    std::atomic<std::uint64_t> verify_ancestor_recommitted_{0};
    std::atomic<std::uint64_t> verify_ancestor_appeared_{0};
    std::atomic<std::uint64_t> verify_walk_constrained_{0};
    std::atomic<std::uint64_t> commit_shelter_constrained_{0};
    std::atomic<std::uint64_t> warns_claimed_shelter_constrained_{0};
    // #7877 R3 PR-A (test-only): the ancestor event chain's counters. The three GAUGES (nodes
    // armed, partial chains, owed debt) are derived from the live watches under mu_ in
    // debug_counters(), never stored, so they cannot drift from the watches' own fields. The
    // install counts and the warn count are written by install_chain_locked and the warn
    // logger; the event-verification counts are written by the consumer (the launch, the refusal
    // and the harvest), and chain_debt_starved_ by chain_due_locked.
    std::atomic<std::uint64_t> warns_claimed_chain_partial_{0};
    std::atomic<std::uint64_t> warns_claimed_chain_debt_starved_{0};
    std::atomic<std::uint64_t> warns_suppressed_holdoff_{0}; ///< due warnings held off (#8848)
    std::atomic<std::uint64_t> chain_installed_total_{0};
    std::atomic<std::uint64_t> chain_installed_partial_{0};
    std::array<std::atomic<std::uint64_t>, registry_chain::kChainCauseCount> chain_partial_total_{};
    std::atomic<std::uint64_t> chain_signals_{0};
    std::atomic<std::uint64_t> chain_callbacks_entered_{0}; ///< read lock-free (the W33 barrier)
    std::atomic<std::uint64_t> chain_kept_stale_{0};
    std::atomic<std::uint64_t> chain_repair_pulls_{0}; ///< prompt-repair pull-forwards used
    std::atomic<std::uint64_t> chain_unnamed_strikes_{0}; ///< event verifications of an unnamed watch taken as a strike
    std::atomic<std::uint64_t> chain_verify_launched_{0};
    std::atomic<std::uint64_t> chain_verify_same_{0};
    std::atomic<std::uint64_t> chain_verify_lost_{0};
    std::atomic<std::uint64_t> chain_verify_unverifiable_{0};
    std::atomic<std::uint64_t> chain_verify_refused_{0};
    std::atomic<std::uint64_t> chain_same_resync_{0};
    std::atomic<std::uint64_t> chain_debt_starved_{0};
    // The held check (#9604), test-only: launched, answered Same, fell through to the by-path
    // event verification (any other answer), of which no node had fired, and event
    // verifications launched by path.
    std::atomic<std::uint64_t> chain_held_launched_{0};
    std::atomic<std::uint64_t> chain_held_same_{0};
    std::atomic<std::uint64_t> chain_held_fallthrough_{0};
    std::atomic<std::uint64_t> chain_held_no_fired_node_{0};
    std::atomic<std::uint64_t> chain_event_path_launched_{0};
    std::atomic<std::size_t> retiring_cap_{kRetiringCap};
    std::atomic<std::int64_t> caller_wait_ms_{kRegCallerWaitBudget.count()};
    std::atomic<std::int64_t> health_grace_ms_{kRegHealthGrace.count()};
    std::atomic<std::int64_t> sweep_cadence_ms_{kRegSweepCadence.count()};
    std::atomic<std::int64_t> chain_floor_ms_{registry_chain::kRegChainFloor.count()};
    std::atomic<std::int64_t> warn_holdoff_ms_{kRegWarnHoldOff.count()}; ///< the hold-off (#8848)
    std::atomic<std::int64_t> chain_traversal_budget_ms_{
        registry_chain::kRegChainTraversalBudget.count()};
    std::atomic<std::int64_t> backend_retry_base_ms_{kRegBackendRetryBase.count()};
    std::atomic<std::int64_t> admission_seed_ms_{kRegAdmissionBackoffSeed.count()};
    /// OFF (0) until the constructor seeds it from the factory argument or a test
    /// control sets a non-zero value; every use is guarded by `count() > 0`.
    std::atomic<std::int64_t> path_verify_ms_{0};
    /// A watch registration has been COMMITTED (#7658). Stored (true, idempotent) under mu_ at
    /// every commit_locked that gets past the no-wait refusal; never reset, so it outlives the
    /// last unwatch() and stop(). With a configured path check (path_verify_ms_ > 0) it gates
    /// stats().registry_verify only. Read lock-free.
    std::atomic<bool> registry_engaged_{false};
    /// The SEED of the chain switch (#7877 R3 PR-A), read by chain_enabled(). TRUE (A-6c): a
    /// watch with a positive verification interval arms the ancestor event chain, so it is live
    /// for any Spark-enabled agent that sets an interval; the factory default interval stays 0,
    /// which keeps every production watch chain-free (the one switch, D2). The `chain` test
    /// control overrides it (and only it) through `chain_control_`.
    std::atomic<bool> chain_enabled_{true};
};

void CALLBACK reg_on_wait_cb(PTP_CALLBACK_INSTANCE, PVOID ctx, PTP_WAIT, TP_WAIT_RESULT) {
    auto* w = static_cast<RegWatch*>(ctx);
    w->owner->on_fire(*w);
}

// The chain wait's callback: the SAME borrowed context (`RegWatch*`) as reg_on_wait_cb, valid
// until BOTH waits are drained, and a different function so the callback, not the context, says
// which wait fired. The counter bump precedes every lock (the W33 barrier reads it lock-free).
void CALLBACK reg_on_chain_wait_cb(PTP_CALLBACK_INSTANCE, PVOID ctx, PTP_WAIT, TP_WAIT_RESULT) {
    auto* w = static_cast<RegWatch*>(ctx);
    w->owner->note_chain_callback_entered();
    w->owner->on_chain_fire(*w);
}

} // namespace

std::unique_ptr<ISparkMechanism> make_registry_mechanism() {
    // no shared F3 counter (tests); path verification OFF, the same default as below
    return std::make_unique<WindowsRegistryMechanism>(nullptr, std::chrono::milliseconds{0});
}

std::unique_ptr<ISparkMechanism>
make_registry_mechanism(std::shared_ptr<std::atomic<std::size_t>> f3_counter,
                        std::chrono::milliseconds path_verify) {
    return std::make_unique<WindowsRegistryMechanism>(std::move(f3_counter), path_verify);
}

bool set_registry_test_controls_for_test(ISparkMechanism& mech,
                                         RegistryMechanismTestControls controls) {
    auto* real = dynamic_cast<WindowsRegistryMechanism*>(&mech);
    if (!real)
        return false;
    real->apply_test_controls(std::move(controls));
    return true;
}

std::optional<RegistryMechanismDebugCounters>
registry_debug_counters_for_test(const ISparkMechanism& mech) {
    const auto* real = dynamic_cast<const WindowsRegistryMechanism*>(&mech);
    if (!real)
        return std::nullopt;
    return real->debug_counters();
}

std::optional<std::wstring> registry_committed_name_for_test(const ISparkMechanism& mech,
                                                             const std::string& spark_key) {
    const auto* real = dynamic_cast<const WindowsRegistryMechanism*>(&mech);
    if (!real)
        return std::nullopt;
    return real->committed_name_for_test(spark_key);
}

std::optional<RegistryWatchAdmission>
registry_watch_admission_for_test(const ISparkMechanism& mech, const std::string& spark_key) {
    const auto* real = dynamic_cast<const WindowsRegistryMechanism*>(&mech);
    if (!real)
        return std::nullopt;
    return real->watch_admission_for_test(spark_key);
}

std::optional<std::uint64_t> registry_chain_callbacks_entered_for_test(const ISparkMechanism& mech) {
    const auto* real = dynamic_cast<const WindowsRegistryMechanism*>(&mech);
    if (!real)
        return std::nullopt;
    return real->chain_callbacks_entered_for_test(); // lock-free: a relaxed load, no mu_
}

} // namespace yuzu::agent

#else // ── Non-Windows: registry-change spark is Windows-only ─────────────────

namespace yuzu::agent {

std::unique_ptr<ISparkMechanism> make_registry_mechanism() {
    return nullptr; // no mechanism → SparkEngine rejects arm(Registry) off Windows
}

std::unique_ptr<ISparkMechanism>
make_registry_mechanism(std::shared_ptr<std::atomic<std::size_t>> /*f3_counter*/,
                        std::chrono::milliseconds /*path_verify*/) {
    return nullptr; // same platform contract as the zero-argument form
}

bool set_registry_test_controls_for_test(ISparkMechanism&, RegistryMechanismTestControls) {
    return false; // nothing to control off Windows
}

std::optional<RegistryMechanismDebugCounters>
registry_debug_counters_for_test(const ISparkMechanism&) {
    return std::nullopt;
}

std::optional<std::wstring> registry_committed_name_for_test(const ISparkMechanism&,
                                                             const std::string&) {
    return std::nullopt;
}

std::optional<RegistryWatchAdmission>
registry_watch_admission_for_test(const ISparkMechanism&, const std::string&) {
    return std::nullopt;
}

std::optional<std::uint64_t> registry_chain_callbacks_entered_for_test(const ISparkMechanism&) {
    return std::nullopt;
}

} // namespace yuzu::agent

#endif // _WIN32
