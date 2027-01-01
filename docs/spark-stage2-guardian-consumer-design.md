---
status: draft
date: 2026-07-17
owner: Dave Rae
scope: agent — Guardian detection cutover onto SparkEngine; server — spark/guard health surface
adr: 0021 (Sparks as sole detection layer); amends Decisions 3 & 11
tracks: #1939 (Stage-2 readiness checklist), #2011, #2014, #1938, #1929, #1933, #1936, #2015
governance:
  - original design - 9-agent /governance pipeline, 2026-07-11 (report local, not committed to git); hardening round folded all findings into the sections below.
  - rung 9a addition (the §Rung-2 decision record + inner ladder) - 4-agent pipeline (security-guardian, docs-writer, architect, consistency-auditor), 2026-07-17; every embedded code-claim verified against origin/dev; security MEDIUMs on the F3 blast radius and intra-class lane exhaustion folded in.
  - rung 9c addition (§Async-arm acknowledgment / R5) - the design itself went through six external review rounds (Astra/Codex ×4, Fable ×multiple, Kimi K3 ×2), 2026-09-07, against the plan document, not this doc directly; a seventh round (round 7, 2026-09-07) then adversarially reviewed this PR-0 write-up itself (Kimi + Codex, two HIGH findings against the transcription, folded in - see A3's Epistemic cell and the H-section citation fix); a full `/governance` pass then ran on this PR-0 commit (2026-09-07: Gate 2 security-guardian+docs-writer, Gate 3 architect+cpp-safety, Gate 4 happy-path+unhappy-path+consistency-auditor, Gate 6 compliance-officer+sre+enterprise-readiness - 10 agents total; Gate 5 chaos-injector skipped, no executable-chaos-shaped findings). No BLOCKING findings anywhere; ~25 non-blocking findings folded in directly (citation fixes, an "episode"/"expired" terminology clarification, telemetry-tag gauge-semantics guidance, a restart-remediation caveat cross-referencing this doc's own F3 crash-loop finding, an acknowledged-≠-compliant callout, a changelog fragment). One finding is a genuine, still-open design ambiguity rather than a wording fix: whether a queued-waiter's congestion-only "expired" outcome should count toward decision 7's K-bound the same as a genuine wedge - the plan's own decision-7 headline and its D3 mechanism disagree, unnoticed across all six prior review rounds; recorded as an explicit open question (R5.2) for PR-1/PR-2's own design pass, not resolved here.
history:
  - 2026-07-11 - initial design; 2 governance rounds; landed as PR #2051.
  - 2026-07-17 - rung 9a - §Rung-2 decision record (R1-R4) + the inner-ladder
    decomposition of rung 2 into the §Implementation PR ladder (rungs 1-7 merged as
    PR #2224; the 7.7a/7.7b/8/10/11/12 remainder). Records what was previously held
    only in commit messages and a local plan; the full as-built rewrite is rung 9b,
    after 7.7b.
  - 2026-09-07 - rung 9c - §Async-arm acknowledgment (R5): decouples Guardian's rearm
    window (`apply_rules`) from OS-watch confirmation, closing the ~55ms spark-vs-legacy
    gap the #3990 diagnostic measured. Independent of 9b; sequenced after PR-2c (#3848)
    and before the `prefer_spark` flip (PR-5). Matching rows added to
    `docs/spark-legacy-delta-registry.md` (A3) and `docs/spark-flip-gate.md`.
  - 2026-09-08 - rung 9c PR-1 doc pass (no design change, corrections only): ruling 14
    recorded in R5.2/R5.3 as settled design (congestion-only outcomes excluded from the wedge/K treatment;
    late results apply by current desired state; #2012/#3840 pulled forward into rung
    9c's own ladder); "expired" split into three named outcomes (admission rejection /
    queue-wait expiry / dispatched-operation timeout) with wedged vs
    congestion-expired stated side by side; F3's orphan-grace binding pinned to the
    PHYSICAL alive-worker count and the ceiling value pinned (#4147); R5.2(a)/R5.3/A3
    made mutually consistent (#4148); R5.4's timing split into staging /
    acknowledgment / persistence to match the PR-1 implementation. Reviewed by Astra
    (`/codex opine`) against the PR-1 plan before the edits.
  - 2026-09-13 - status sweep (no design change): PR-B3 (#2012/#3840, Service) recorded
    as merged 2026-09-12 (PR #4302, closing #2012/#3840/#4181), superseding several
    "in review as of 2026-09-11" mentions; `CloseServiceHandle`'s teardown call
    corrected from "not a blocking call" to its actual disclosed status (same LRPC
    transport as `OpenServiceW`, unverified against hanging - governance review found
    no evidence it cannot hang under a wedged SCM; the #4181 non-applicability argument
    was re-grounded on `unwatch()` releasing `mu_` before teardown runs, since it can
    no longer rest on the retracted not-blocking claim); rung 9c PR-2 recorded as merged
    2026-09-13 (PR #4318) in `docs/spark-flip-gate.md` and
    `docs/spark-legacy-delta-registry.md` (this doc's own R5.2-R5.4 "as implemented"
    stamps already reflected PR-2 from PR #4318's own commits, so only the two
    cross-referencing docs needed the update).
  - 2026-09-14 - rung 9c PR-4.5 (no design change, terminology only): renamed R5.3's
    dispatched-and-timed-out key state "quarantined" to "wedged" ("quarantine" to
    "wedge"/"wedge marking") throughout this doc, `docs/spark-flip-gate.md`, registry
    row A3, and five agent code comments (`guardian_arm_ack.{cpp,hpp}`,
    `guardian_arm_heartbeat.hpp`, `guardian_io_executor.hpp`,
    `guardian_spark_runtime.hpp`), resolving the collision with Guardian's real
    operator-facing network-isolation quarantine (v1.1 §11.7), the shipped
    firewall containment actions/`QuarantineStore`/`quarantine_device` MCP tool, and the
    `mech_quarantined_total` SparkEngine fault counter - all three left unchanged.
    Earlier entries above now read "wedged" for this state; they said "quarantined"
    when written. Full `/governance` pass (commit 9256f6189): security-guardian,
    docs-writer, cpp-expert, cpp-safety, architect, happy-path, unhappy-path,
    consistency-auditor, chaos-injector, compliance-officer, sre,
    enterprise-readiness - no BLOCKING findings; this history entry and a
    `guardian_io_executor.hpp` reword (the sentence's physical-stuck clause moved
    off the word "wedge", leaving "wedge marking" its only wedge-rooted term)
    folded in directly as a same-round hardening commit.
  - 2026-09-21 - #4659, R5.7 consumer preconditions - (b) records the inert overlay on
    `subscription_establishment()`, its two stale windows and the first reader's counter rule;
    (c) replaces "not verified" with the measured rename, move, remove and SMB outcomes (the
    resolution is tracked in #4676; raw probe transcripts in
    `docs/spark-rebuild-baselines/raw/4659-file-rename-probe.txt`); (e), (f) and (g) verified
    already consistent with the corrected (b) and left unchanged (an earlier draft of (b),
    written before #4658 landed on this branch, narrowed the check to Registry-only and
    contradicted them — caught and fixed in adversarial review before merge, see the counter
    rule's `pass_failed` fix too).
  - 2026-09-27 - #4704, R5.7 (g)(4) - the Registry sweeper's three pass-outcome lines (`pass
    failed`, `failing persistently`, `pass recovered`) now use File's `PassOutcome` /
    `log_pass_outcome()` shape and are written after `mu_` is released (they ran under `mu_`
    before, stalling `arm()`/`disarm()` on a blocked sink). (g)(4)'s blocked-sink bullet
    rewritten from "the two mechanisms are not the same shape" to the shared shape, with
    Registry's remaining under-`mu_` per-key warn sites named as the residual (#4999); (g)(3)'s
    deadline-stamp bullet gains the matching clause. The operator manual's "Diagnosing an inert
    File worker or Registry sweeper" bullet is corrected the same way; `docs/spark-flip-gate.md`
    gains a closed-by-fix #4704 entry in section 5 and section 7's #4704 precondition is marked
    fixed. PR #5004, merged `063885c9e`, full `/governance` (Spark row).
  - 2026-11-14 - #5719 item 5, R5.7 (c) - the File mechanism is now run against a rename of
    the watched directory (it was only inferred before; Windows rig, local NTFS, see
    `docs/spark-flip-gate.md` precondition (e) for what was run and what was only the author's
    report). Result: the handle follows the rename and the old read stays quiet, as measured in
    the 2026-09-21 probe, so the mechanism now re-opens the path every `path_verify_interval`
    (5 s in production) on a detached worker and compares the directory identity (volume serial
    plus `FileIdInfo` file id) with the identity its handle was opened on; a different identity or
    a path that names nothing reports the watch faulted, cancels the stale read and hands the
    watch to the ordinary retry (on the ordinary drain route the first backend retry, 30 s in production, doubling on repeated failure to a 300 s cap; if a pass throws while the lost path drains, recovery uses the 50 ms admission backoff instead, still bounded by the 30 s admission cap).
    Sampled, Windows only, verified on local NTFS only.
    **#4676 is NOT resolved by this change** (it is partly addressed: File, local NTFS, sampled);
    still open there: filesystems that give no file id (reported on one FAT32 volume, author-reported,
    to go undetected), SMB and ReFS (untested), an ancestor shelter whose own parent is renamed,
    a rename away and back between two samples, and, for the Registry twin (#7836), a rename followed by a re-creation of the path before the next sample (detected from #7877 item 31 R1 when the opt-in check is on and the held name is readable; residuals in docs/spark-flip-gate.md). The
    statement below that a rename of the PARENT is refused while the handle is open rests on the
    2026-09-21 probe (three runs); the File code comment that a handle follows its directory when
    "an ancestor" is renamed is NOT backed by any run and has been reworded.
  - 2026-11-28 - #2084 status notes (no design change): the Windows File and Registry
    mechanism alerts ship (R5.7 (g)(5), with how they fall short of the recorded requirement);
    the deferral notes record that `mech_unsupported_total` is a gauge and not an arm-rejection
    counter, and that liveness is partial; (g)(2) says what a failing Registry sweeper can still
    report. Owner ruling the same day: the shipped alerts satisfy the flip precondition for the
    per-mechanism alert, and the Service worker-death liveness and arm-rejection counter
    remainders moved to follow-up issues (#8985, #8986).
  - 2026-11-29 - #2084 (no design change): R5.7 (g)(4)'s blocked-sink limit corrected to the
    asynchronous log hand-off (#4666 PR-2). Owner ruling (Dave, 2026-11-29): the liveness
    remainder, a dead or wedged Spark worker that is not reported, still blocks the
    `prefer_spark` flip until it is resolved or explicitly accepted (R5.7 (g)(5)). A second
    ruling: that the fleet series cannot tell an unsupported mechanism from a failed or
    runtime-degraded one does not block the flip and is tracked separately
    (#8987). A third ruling: the untuned alert threshold, window and hold and
    the missing Service, Linux and macOS alerts go to one ordinary, non-blocking follow-up issue
    (#8988).
  - 2026-11-30 - #7877 F2, R5.7 (c) and #4676 (Windows only; the File mechanism is not enabled
    in production, `prefer_spark_` is false) - the File mechanism also watches the parent of each
    watched directory, and of an ancestor shelter while the watched directory does not exist: one
    shared directory-name-only read per distinct parent, whose records owe the named directory an
    identity check, spaced at least 5 s apart per directory. This addresses two of the #4676
    residuals listed in the 2026-11-14 entry (an ancestor shelter whose own parent is renamed, and
    a rename away and back between two samples) where the parent watch is armed. It is not armed
    where the agent may not list the parent, on a network share, for a volume root, where there is
    no usable file id, and for other causes; a watched directory there rests on the periodic check,
    which does not run at interval 0 and needs a file id for the directory itself, and a shelter
    there has only a re-confirmation about every 300 s. The parent watch has no setting, opens each watched directory's parent at any interval
    including 0 (Security-log audit cost not measured), and only `--spark-disable` removes it.
    Not covered: a junction or mount point retargeted, non-NTFS and remote filesystems, files over
    `max_bytes`, drift made and undone before evaluation. Also not covered, because unmeasured:
    end-to-end latency, SMB, ReFS, FAT32, RDP or logoff, a standard user, a UAC-filtered token, the service identities, the
    kernel cost of the parent watches, repeat runs. **#4676 is NOT closed by this change.**
  - 2026-12-02 - #8985 (Linux and Windows Service mechanisms; no design change): the Service
    mechanisms now report a dead worker thread (the Linux poll thread; the Windows SCM thread, after an
    exception or a failed wait), a worker pass that has run past a 180 s stall deadline and, on
    Linux only, a lost system bus through `inert` (three new fields on `SparkMechanismStats`,
    `worker_dead`, `backend_down` and `stalled`; Windows has no bus concept, so its `backend_down`
    stays false), so `service` leaves `yuzu.spark_mechs` while any holds. None of them
    sets `boot_inert`, so Guardian's capability filter is unchanged. A dead thread also refuses new
    watches and stays inert until the agent restarts. Accepted limits (owner rulings, 2026-12-02): a worker that
    dies or wedges while parked in its idle wait is not detected; the wire carries no cause
    (#8987); a dead Service worker is log-only for Guardian, and the rule stays supported; on Windows and macOS
    a pass in flight across a long suspend can read stalled on wake; forced native thread termination is
    not proven covered. No Service alert (#8988). This change does not resolve the liveness remainder
    for any other mechanism (R5.7 (g)(5)).
  - 2026-12-03 - #8985 (governance round; no design change): the Linux bus-lost cause clears only when
    the reopen connected, the bus answered a bus-level probe (a `GetId` call in that round; replaced the
    same day, see the next entries), and the re-arm pass saw no transport failure. A failed open, a
    failed probe or a re-arm pass that finds the bus dead again now waits for the next retry (30 s in
    production) instead of retrying at once. Limits added: a flaky bus can flap `service` in and out of
    the fleet series with no hysteresis (no Service alert, #8988); a pause longer than the stall deadline
    that is not a suspend (`SIGSTOP`, a container freeze, a virtual machine snapshot) can read as a
    stalled pass on Linux too; after a worker dies the refusal of new watches starts a moment after the
    inert reading; that window is exact only for the exception exits, where a watch queued in it is never
    served and gets no fault either, whereas on the Linux poll() failure exit the queued additions are
    faulted ("mechanism thread terminating") under the same lock that clears started_; stop() waits for
    the worker, and a bus daemon that accepts a connection but never authenticates can hold the worker
    (the reopen probe, and the subscribe() after the swap) and so stop()'s join for about 90 s (the sd-bus
    connect and authentication timeout, measured, ENOTCONN; below the 180 s stall deadline); an agent
    not yet upgraded still advertises a dead Service worker. Found by reading, not run: at the
    `prefer_spark` flip Guardian withdraws the legacy guard before attaching the Spark rule, so a dead
    worker's refused arm would leave a rule with neither (a flip-gate item; `prefer_spark` is never true
    in production today).
  - 2026-12-03 - #8985 (owner ruling, behaviour change): a system bus with no `org.freedesktop.systemd1`
    owner is not capable of serving Service sparks. That round had left it as a stated residual (such a
    bus counted as healthy, every unit read Stopped, and `service` stayed advertised); the residual is
    gone. One bus-level probe, `org.freedesktop.DBus.NameHasOwner("org.freedesktop.systemd1")` sent to
    the bus daemon (HasOwner, NoOwner or NoAnswer), replaces `GetId`. As first built, `start()` ran the
    probe and made NoOwner or NoAnswer boot-inert. That design was REPLACED the same day after review, in
    the next entry; it is recorded here only so the history stays honest. The reopen runs the same probe:
    a reopened bus with no owner is handled like a failed open and stays down, retried every
    `absent_retry`, with a reason that says which in the once-per-outage info line. Runtime absence of
    one unit on a bus that has an owner (`NoSuchUnit`, `UnknownObject`, `FileNotFound`) is unchanged: it
    reads Stopped by design. Windows has no bus concept and is untouched.
  - 2026-12-04 - #8985 (review round on the owner ruling; the start-time boot-inert design is replaced):
    one negative answer at `start()` (systemd not yet registered at agent boot, a daemon-reexec, a
    transient error) made the mechanism boot-inert until an agent restart, while the same answer at a
    reopen was retried; and `start()` made a synchronous bus call (up to about 90 s against a daemon that
    never authenticates) while holding `teardown_mu_`, `mu_` and the engine's lifecycle lock on the agent's
    boot path. Now `start()` makes no bus call, as before the ruling, and `boot_inert` has one reason
    again (the mechanism could not start: the bus did not open or the eventfd failed). The worker makes
    the owner check as the first act of `run()`, with no lock held, and after every bus loss: no owner or
    no answer is a bus fault (`backend_down`, so `inert`, never `boot_inert`), logged once per outage and
    retried every `absent_retry` (30 s in production), so a boot race or a systemd that starts late heals
    within one retry. A watch queued before the first check resolves is faulted from the moment it arms.
    A systemd1 owner that disappears on a live connection answers `ServiceUnknown` to the next unit
    lookup; that is now a bus fault too, not the unit's absence (the legacy `guard_systemd.cpp` reads it the
    same way: a transient fault that reopens the bus, never Absent). The 90 s bound on a daemon that
    never authenticates applies to the worker's first check, below the 180 s stall deadline, and not
    to `start()`. Consequence for R5.7 (g)(5) and the `prefer_spark` flip: a host with a system bus but no systemd never advertises
    `service`, and Guardian does NOT reclassify its rules Unsupported (the mechanism is not boot-inert, so
    the rule stays supported); the watch is ACCEPTED, not refused, and reads faulted (`system bus lost`)
    until a systemd1 owner appears (a refusal happens only after the worker has died). At the flip
    such a rule arms and stays faulted instead of being classified Unsupported (the UP-3 class); that is
    dormant while `prefer_spark` is false.
    Three readers treat `ServiceUnknown` (the bus daemon's answer for a destination with no owner)
    in the same spirit, never as the unit's absence: `guardian_state_reader.cpp` reads it as Unknown, the
    Spark Service mechanism reads it as a bus fault, and the legacy `guard_systemd.cpp` reads it as a
    transient fault and reopens the bus (`systemd_unit_error_is_absence`, #8985; it used to read Absent,
    a false drift for a `service-running` rule on a reachable bus with no systemd). The shared
    `systemd_error_name_is_absence` still lists `ServiceUnknown`; only a call addressed to
    `org.freedesktop.systemd1` is carved out.
  - 2026-12-04 - #8985 Stage 2 (the File mechanism on Windows; no design change): the File worker now
    reports a stalled pass through `inert`, using the same `stalled` field and the same 180 s stall
    deadline as the Service mechanisms. The worker's thread is marked active from its wake from the
    completion-port wait until it next waits on it, so the interval covers the pass, the pass's tail
    after it releases the lock, and any wait of that thread for the mechanism's lock. A worker that stays
    in that interval past the deadline reads inert, so `file` leaves `yuzu.spark_mechs` and the shipped
    `YuzuSparkFileMechanismInert` rule (a deficit rule that names no cause) can fire after its 10 minute
    hold. It clears by itself when the pass ends, and the worker then logs one warning-level line
    (unless the agent is stopping: the loop exits first and nothing is logged),
    `spark_file: worker ran one pass for N ms (stall deadline M ms): the file mechanism read inert from
    the deadline until the pass ended`. Nothing is logged when the stall begins, because a stuck thread
    cannot log. `boot_inert` is untouched: Guardian still treats the mechanism as armable (a rule is not
    reclassified Unsupported). If the mechanism's lock is held across the stalled interval, either by
    the worker's own pass or by a caller thread the worker is waiting on, `watch()` waits for the lock
    rather than failing and is neither refused nor completed until the lock is released. The File worker has no death path to report (it leaves its loop only
    when stopped), so `worker_dead` stays false. Accepted limits (owner rulings): a worker parked in its idle
    wait that dies or wedges is not detected, nor is a hung operating system call on the detached probe,
    verify or re-arm lanes; the wire carries no cause (#8987); on Windows a pass in flight across a long
    suspend can read stalled on wake; forced native thread termination is not proven covered. Also not
    covered, and not an owner ruling: a worker whose passes keep completing but starve an obligation (the
    pulse measures an interval, not progress), so a listed `file` is not proof the worker is serving. The
    Registry sweeper still has no hang detection (a later stage).
  - 2026-12-05 - #7877 R3 PR-A and #8848 (Windows only; the Registry mechanism is not enabled in
    production, `prefer_spark_` is false, and the factory path-verification interval is 0) - the
    Registry mechanism can also hold a name-only change notification on each ancestor of a watched
    key that it can open and register (the ancestor event chain), armed only by a positive
    path-verification interval. A signal stages one event verification per watch per 5 s on the
    verification lane, and a decided answer settles the chain debt (only when the install ran:
    otherwise the snapshot is voided and the debt stays owed) and, for a Target watch, sends the
    watch's synthetic fire (an Ancestor watch has no key to have changed and stages none): that is
    how a parent renamed away and back inside one interval is noticed, through an ancestor the chain
    holds. Two rules go beyond the original plan. The repair pull: when a re-arm replaces a
    complete chain with a partial one for a transient cause, the periodic check can be pulled
    forward to about one floor (5 s) after the install, once per partial episode. The unnamed-watch
    strike: an event verification of a watch that recorded no key name cannot
    decide, so a decided answer is counted as a strike and three strikes fault the watch; any
    signal counts, so unrelated sibling churn can fault an unnamed watch after about three floors
    (15 s), once per unnamed episode (a residual in the flip-gate register). A parent renamed away and back
    is not noticed through a level a partial chain does not watch, while the one-shot wait is spent
    (up to about 15 s after a signal when the verification lane has room, and longer while launches are refused; derived), for a re-pointed registry link, for the ancestors of
    an `HKCR` watch, or for a root-sheltered watch after a hive reload (no notification is promised to
    recover that one, only the sampled check does; with the check off it stays deaf until the next change among the names under the HKU root, with it on the deaf window is bounded by the interval (at least 5 s) plus the sweep wake, probe latency and back-off; a bounded post-reload recheck for root-sheltered watches is a recorded follow-up, #9650). The chain has no switch of its own, and no rate bound is enforced on commits or
    confirming opens. The per-watch Registry warnings (six kinds: the last two, a partial chain and owed chain work that stayed unlaunched for three floors while the watch was Idle, are new here) gain a one-hour hold-off per watch and kind. The sixth, the starvation warn, prints a threshold ("for at least N s", 15 at the 5 s floor), gives the cause as "the verification lane had no room, or the sweeper did not reach the watch in time", is not repeated within a starvation episode and is logged at most once an hour per watch; a line the hold-off held off waits until the hour is over, and a line that was never emitted (a failed staging, or a log call that threw and was given back whole) is staged again on the next Idle visit. A launch the lane declines parks the watch Deferred, and that ends the episode, so a persistent launch refusal does not produce the line and is seen only in the test-only counters `chain_verify_refused` and `verify_admission_rejected` (residual (5) in the flip-gate register).
    The chain's cost (handles, thread-pool waits, Security-log events) is not measured. Handles and
    kernel registrations grow with the number of watches times (K-1) ancestors (K path components);
    the pool waits are two per watch and the waiter threads about one per 64 waits, and neither
    depends on the path depth. The ADR-0021 amendment is owed (#9658): the opt-in cost is no longer
    O(mechanisms) threads. (#7877 was closed 2026-12-05; the live tracker is #9604.)
  - 2026-12-14 - #8988 (status note; no design change): the Service mechanism alerts ship,
    `YuzuSparkServiceMechanismInertWindows` and `YuzuSparkServiceMechanismInertLinux` (the File and
    Registry query shape with `mechanism="service"`, one rule per OS, warning, 10 m hold, untuned).
    The "No Service alert (#8988)" limits recorded in the 2026-12-03 entries above are superseded.
    The Linux rule also counts every agent that never lists `service` (no systemd system bus, a bus
    without systemd, or a build without libsystemd), so it stays firing where such agents report. A
    flapping worker or bus restarts the hold on each healthy sample and may never fire (no
    hysteresis, #9508); a worker that wedges in its idle wait is still not detected.
  - 2026-12-16 - #9604 (status note; Windows only; the Registry mechanism is not enabled in
    production) - a Registry path verification never arms: it opens, reads the name and closes, and
    registers no change notification on the key or ancestor handle it opens (ancestor chain nodes
    are still registered). A verdict that moves a watch's shelter stages an ordinary re-arm instead
    of committing the verification's result, and a verification that a fire converted into the
    re-arm is retried, never committed. The periodic check arms the ancestor chain only for a
    partial chain. The audit cost of a check is derived from a per-operation measurement, not
    measured on this change.
  - 2026-12-20 - #9604 (status note; supersedes the last two sentences of the 2026-12-16 entry
    above; Windows only; the Registry mechanism is not enabled in production) - the audit cost
    was measured on this change (one box, one run per cell): a periodic check that succeeds and
    leaves the watch where it is wrote 0 Security-log records with Registry auditing alone and
    7.6 with Handle Manipulation also on. A periodic check repairs a partial chain at every
    check for a transient, stale or install-failed cause, and for a permanent cause only while
    the watch's warning is unclaimed, so once (6 records, 38.6 with Handle Manipulation), and for
    a chain whose armed nodes have no wait at every check whatever its cause; a
    permanent cause that later clears is not retried by a periodic check (an hourly retry and the
    event verification's chain reinstall are owed before the default interval changes). The
    figures and their limits are in `docs/spark-rebuild-baselines/9604-registry-verify-audit-run.md`.

---

# Spark Stage 2 — Guardian as the first SparkEngine consumer

## Context

ADR-0021 makes SparkEngine the agent's only detection layer and Guardian, DEX,
and Reflex its sovereign consumers. Stage 1 (PR #1927) shipped SparkEngine plus
the File, Registry, and Service mechanisms; the pre-Stage-2 hardening batch
(PR #2019) landed the resource/latency fixes. Both are merged to `dev`, green,
and **entirely unconsumed** — nothing in `agent.cpp` instantiates `SparkEngine`.

Guardian still runs its own detection: one dedicated OS thread per armed rule,
built by `GuardianEngine::start_guard_for_rule_locked()`
(`agents/core/src/guardian_engine.cpp`) into
`std::unordered_map<std::string, std::unique_ptr<IGuard>> guards_`
(`agents/core/include/yuzu/agent/guardian_engine.hpp:170`). Stage 2 begins the
cutover away from that per-rule-thread detection (both paths stay compiled through
rung 4; the `IGuard` files are deleted only at rung 5) and
re-homes all three guard types onto the shared, multiplexed mechanisms —
Guardian's first real use of SparkEngine, and the point at which the old and
new detection worlds first coexist on a running agent.

This document is the design; implementation follows as a governed PR ladder
(bottom of this doc). It also carries two ADR-0021 amendments — Decision 3
(§Enforce path) and Decision 11 (§Parity, §24, and gates).

## Scope

**In:** File + Registry + Service guard detection moves from per-rule `IGuard`
threads onto `SparkEngine` mechanisms; Guardian becomes a queued consumer that
keeps all of its meaning-assignment (assertions, compliance verdicts, event
shaping) on top of raw `SparkEvent`s. Agent-side kill-switch. Spark/guard health
surfaced on heartbeat metrics **and** the per-rule REST + MCP status surface.

**Out (unchanged, later stages, or other consumers):**
- Wire protocol: `GuaranteedStatePush`, the `__guard__` event channel, the
  `__guardian__` KV enforce cache, and census semantics stay byte-compatible.
  The compiled per-device policy wire (ADR-0021 Decision 8) is a **later stage**.
- DEX collectors, TriggerEngine watchers, and Reflex — separate consumer
  cutovers, separate stages.
- `PolicyEvaluator` (server-polled instruction compliance) — untouched,
  ADR-0021 Decision 12.

## Rung-2 decision record (rung 9a)

Four questions that rung 2's inner ladder depends on, settled 2026-07-17. They are
recorded here because they were previously settled only in conversation, and rung 7.7's
shape is undefined without them. Each states the ruling, the reason that decided it, and
what it costs.

### R1 - Backend selection: `--spark-disable` is the only switch

`prefer_spark` is set from the existing kill-switch, at the single production
construction site:

```cpp
guardian_ = std::make_unique<GuardianEngine>(kv_store_.get(), cfg_.agent_id,
                                             /*prefer_spark=*/!cfg_.spark_disable);
```

This lands in rung 7.7b, and **7.7b is therefore the cutover**. No second flag is added.

The problem it solves: `GuardianEngine`'s ctor takes `bool prefer_spark = false` and
production passed only two arguments, so the only `prefer_spark=true` in the tree was a
unit test. Spark was unreachable in any production configuration, which would have made
every pre-cutover gate measure the legacy path or a test constructor.

A temporary opt-in selector (`--guardian-spark`, staged cohort, removed later) was
considered and **rejected**: Yuzu is installed only in small labs, so a staged rollout has
no value, and a hard cutover is acceptable (owner decision, 2026-07-17). This matches the
rung-2 posture this document already specifies (detect-only by default; `--spark-disable`
keeps the enforcing legacy path), so **no ADR amendment is required**.

Behaviour, traced through `reconcile_rule_locked`:

| `--spark-disable` | `prefer_spark_` | `SparkAvailability` | Guardian backend |
|---|---|---|---|
| set | `false` | `SparkDisabled` | legacy - **enforcement intact** (escape hatch) |
| unset | `true` | `Available` | spark |
| unset, spark boot threw | `true` | `SparkFailed` | **errored - never a silent legacy fallback** |

`--spark-disable` carries three jobs from 7.7b on: the kill-switch, the resource gate's
legacy comparison arm, and the enforcement escape hatch.

**Fail-visible is fail-closed-for-protection, and that has a correlated-outage tail.** The
`SparkFailed` → errored path is the right posture (a boot failure must be loud, never a
silent restore of legacy enforcement), but note the residual risk it commits to: a
*correlated* spark boot failure - a bad release that throws on every agent - withdraws
every Guardian rule fleet-wide until an operator sets `--spark-disable`. The rung-11 alert
group must therefore alert on `SparkFailed` *prevalence* (a fleet-wide spike), not only
per-agent, so this failure mode is caught in minutes rather than discovered as silent
non-enforcement.

**Accepted cost:** Guardian enforcement is absent from 7.7b until rung 3, because rung-2
posture is detect-but-do-not-enforce. The enforce gap was already accepted (rung 3 follows
immediately, no extended burn-in); the hard cutover makes it start at 7.7b rather than at
a later flip. `--spark-disable` restores enforcement if that is not tolerable on a given
box.

**Consequences for the ladder:** the separate "default flip" rung dissolves into 7.7b; its
residue is the boot WARN, the `yuzu_fleet_spark_enforce_active` gauge, the `changelog.d`
fragment and the `guaranteed-state.md` upgrade note. Rung 4 no longer gates the cutover,
because R4 brings the `unsupported` telemetry forward into 7.7b (only `guard_healthy`
waits for rung 4).

**Note for any future flag:** unknown CLI flags are **fatal** (`main.cpp`'s `CLI11_PARSE`
does not set `allow_extras`). Adding a flag to a fleet agent and later removing it would
refuse to start every device whose service definition still carries it. Any flag
retirement must be staged: accepted-and-ignored with a warning for at least one release.
This applies to `--spark-disable`'s semantic change at rung 5.

### R2 - Mutual exclusion is per-agent, not per-rule

On a spark-preferred agent, `RulePlacement::Unsupported` routes to the distinct
`unsupported` state (§Platform-rejection). It **never** falls through to legacy. ADR-0021
Decision 11's "the flag selects one path" stands unamended.

What decided it: **rung 5 forces this regardless.** When the legacy backend is deleted
there is nothing to fall through to, so `Unsupported` must become a distinct terminal
state then. Keeping the fallthrough means implementing the same outcome twice, and
teaching the parity suite, the telemetry, and the operator model two behaviours.

Verified safe to change now:
- **Enforcement behaviour is identical for the File/Registry case.** The legacy
  File/Registry guards already return false from `start()` off-Windows: a silent
  no-op, no `guards_` entry. Nothing enforces either way. What changes is reporting,
  from silence to an explicit state. This is scoped to File/Registry, not a blanket
  guarantee across every mechanism: the Service guard's legacy path (`guard_systemd.cpp`)
  opens its own independent D-Bus connection, so a spark-side registration failure or
  registered-but-inert mechanism (a containerised host with no systemd bus, per
  `guaranteed-state.md`'s own worked example) can in principle diverge from legacy's
  outcome on that one mechanism - see `reconcile_rule_locked`'s own comment on the
  `Unsupported` branch (enterprise-readiness governance finding, F7/#2298; by
  inspection, the one documented inert case shows no delta - legacy fails identically
  there too - but the guarantee is narrower than this bullet's original wording
  implied). A runtime-inert File worker or Registry sweeper (R5.7 (b)/(g), #4658) is a
  second inert case, and PRE-#4685 it DID show a delta: the legacy File guard does not depend on
  Spark's `inert`, while under `prefer_spark_` a rule reconciled during the episode was
  classified `Unsupported` and stayed disarmed after recovery until the next reconcile or
  restart (R5.7 (g)(1)). **FIXED (#4685):** Guardian's capability filter now keys off the
  additive `boot_inert` field rather than the union `inert`, so a rule reconciled during a
  transient runtime-degraded episode stays Arm/Committed instead - the delta this bullet used to
  document no longer exists for that case. The same holds for the runtime states the Service
  mechanisms gained in #8985 (worker thread dead, system bus lost on Linux, pass stalled) and for a File worker
  stalled inside a pass (#8985 Stage 2): they fold into `inert`
  and never into `boot_inert`, so its rules stay supported rather than `Unsupported`; a dead
  Service thread then refuses new watches (a failed arm, not an unsupported rule), while a stalled worker is
  never refused as unsupported (if the mechanism lock is held across a File stall, by the worker's own pass or
  by a caller thread the worker is waiting on, `watch()` waits for the lock rather than failing, and
  is neither refused nor completed until the lock is released).
  Where Guardian records such a refused arm, and whether a later reconcile retries it, has not
  been verified: a check for the flip.
  At the Guardian layer (dormant while `prefer_spark_` is false) a lock-held stall is not seen as
  a refused arm. The engine's arm is the non-waiting attach (`attach_rule(NonWaiting{}, ...)`,
  `guardian_engine.cpp`), so the backend call runs on a detached runtime worker. A claim still
  unresolved after `backend_op_deadline` (5 s by default, `guardian_spark_runtime.hpp`) is
  abandoned as Wedged by the maintenance pass on the next heartbeat tick: it is counted as a failed
  resolution in the arm-acknowledgment ledger, the policy generation is held and not acknowledged,
  an identical re-push is Suppressed for up to `kWedgeSuppressMaxDecisions` (10) decisions and only while the Application is
  younger than `kWedgeSuppressMaxAge` (270 s), and a forced Reapply after that does not unstick the wedged claim (`guardian_arm_ack.hpp`). The claim
  is released only when the blocked worker returns: a late success is adopted, a late failure lets
  the next push re-arm the rule. The blocked worker also holds the engine's per-type
  mechanism-operations mutex (`spark_engine.cpp`), so other File arms and disarms queue behind it.
  This is read from the code and comments and was not measured with a stalled worker.
- **Nothing server-side breaks.** The Guardian status surface is still mock/placeholder
  (§Health/status surface), so no server code validates status tokens yet. This is the
  cheapest moment to introduce one; rung 4 owns its wiring.

**Consequences to book:**
1. **The existing reconcile tests assert the old semantics.** `test_guardian_engine_spark_reconcile.cpp`
   contains `TEST_CASE("an unsupported type falls through to legacy, never attempted on spark")`
   and a same-id replace case that assumes legacy is reachable on a spark agent. They are
   rewritten in the same PR as the code change, or the suite goes red on a deliberate
   change and the next person "fixes" it back.
2. **Parity needs an intentional-delta registry.** Legacy silently no-ops where spark
   reports `unsupported`. Zero-tolerance parity cannot be literal across that dimension;
   rung 10's gate artifact must carry the documented delta list, or the gate fails
   spuriously and gets quietly weakened until it means nothing. **Shipped (F12,
   #3386):** `docs/spark-legacy-delta-registry.md`.
3. **macOS under spark preference is all-unsupported.** Both mechanism factories return
   nullptr off their platforms, so every rule on a spark-preferred macOS agent classifies
   `Unsupported`. That matches today's macOS enforcement reality, but the macOS CI leg
   must assert exactly that posture or it passes by testing nothing.

**Landed (F7, #2298):** `reconcile_rule_locked` gives `RulePlacement::Unsupported` a
distinct terminal-state branch - withdraws from both backends, tracks the rule_id in a
new `unsupported_rules_` map (per-outcome erase/insert at every other return path, swept
against the actual push contents on `full_sync`, cleared in `stop()`). All three
consequences above are addressed: (1) the reconcile tests were rewritten in the same PR,
plus a real macOS-factory test asserting the all-unsupported posture directly (not (3),
which is a rung-10 parity-gate item, still open); (2) **shipped (F12, #3386)** -
`docs/spark-legacy-delta-registry.md`. Also shipped in **the F7 PR**: the `mech_unsupported_total`
per-mechanism fleet gauge and `yuzu.guardian_backend` heartbeat tag (§Platform-rejection,
§Fleet metrics, items 8-9 below).

### R3 - I/O executor quota semantics

**Ruled:** the per-class bulkheads must be exact. `GuardianIoExecutor`'s class quotas
(File 4, Registry 3, Service 3) sum to 10 against `total_quota{8}`, and admission is
first-come-first-served against the two caps with no per-class floor - so File and
Registry at their own limits starve Service to 1 of its 3 slots with nothing wedged,
contradicting the header's own guarantee that "a dead mount saturating the file lane never
starves a healthy service reconcile".

The governing algebra: **if `sum(class_quota) <= total_quota`, the total can never be the
binding constraint.** Admitting class `c` requires `class_inflight[c] <= quota[c]-1`, and
every other class is bounded by its own cap, so `total_inflight <= sum(quota) - 1 < sum <=
total_quota`. The total check cannot fire while any class has room; when every class is at
cap the class caps reject anyway. So the choice is binary: exact bulkheads with a
structurally inert total, or oversubscription plus reserved floors.

Oversubscription-plus-floors is **rejected**: it buys 8 versus 10 concurrent
spawn-per-read *detached* workers (not resident threads), which does not justify new
admission logic on a safety-critical path.

**Open at time of writing:** whether to satisfy the invariant by setting `total_quota = 10`
with a constructor-time check, or to remove `total_quota` from `Config` and derive the
bound from the class quotas. Deriving cannot desynchronise; an explicit total plus an
invariant check is a tripwire that forces a conscious decision when a fourth `IoClass` is
added. A synthesis - derive the bound, and `static_assert` the default quotas against an
explicit `kMaxProcessIoWorkers` - gets both, and is the current preference. Note the check
cannot be `static_assert` alone: `Config` is runtime-injectable, so the defaults are
statically asserted and injected values runtime-checked. **Resolve when implementing;
the semantics above are settled either way.** Whichever is chosen, the `total_quota{8}`
field comment ("< sum(class quotas) so it actually binds") states the intent this ruling
*reverses* and must be corrected in the same rung, or a future reader trusts a stale intent.

**Intra-class exhaustion is a separate, unsettled axis (settle it in 7.7a).** The bulkhead
ruling above is about *cross*-class starvation only. Within a class, keyed single-flight
plus `class_quota{File:4}` means four distinct wedged file targets saturate the file lane
and silently kill detection for every file rule - at runtime, with no F3 trip and no crash.
The load-bearing question the record must pin, not leave to implementer judgement: **when a
per-class deadline elapses, the admission slot is freed immediately** (the wedged read's
orphan thread lives on under the F3 count, but the lane recovers), so a wedged target
degrades to skip-and-continue rather than holding its slot until the orphan returns. Lane
availability must be decoupled from orphan-thread liveness.

### R4 - Observability contract

**Constraint:** the agent has no `/metrics` endpoint. `spark_heartbeat.hpp` → status_tags
→ the server-side rollup is the only metric path, and rung 1 already shipped that rail, so
this is an increment on working rails. `GuardianIoExecutor` already computes per-class
`Counters{timed_out, rejected_capacity, rejected_key}`, but `stats()` has no production
caller - they are write-only today, so routing them is new wiring rather than a relabel.

**Standing rule: log state transitions and sampled failures only.** Never per-event or
per-convergence-read. A chatty file watcher at fleet scale is a self-inflicted denial of
service on the log pipeline. This rule governs the initial logging pass itself: write this
set once, rather than a "stopgap" that a later rung has to rip out.

**7.7a (threads live, no rules placed) - logs:** wiring outcome and selected backend;
scheduler and drain-worker thread start/stop; active I/O workers at shutdown, including
whether the F3 hard-exit path fired.

**7.7b (rules flow) - logs:** arm/disarm failure transitions, unsupported classification,
mechanism liveness transitions. **Heartbeat tags:** the executor's per-class counters;
outbox occupancy, oldest-entry age and drops; scheduler lag; and `yuzu.guardian_backend`,
without which the server cannot tell which backend a device is running or distinguish
`SparkFailed` from `Unsupported`.

**The F3 hard-exit signal cannot be a live heartbeat.** `hard_exit()` skips teardown by
design; the process is gone before anything could be sent. It is a best-effort marker
persisted before the exit, then read, reported and cleared on the next boot.

## Async-arm acknowledgment (rung 9c)

Sequenced after PR-2c (#3848) and before the `prefer_spark` flip (PR-5) — lands dormant
behind `prefer_spark_=false`, same posture as every other pre-flip PR in this document.
Settled 2026-09-07 after six external review rounds (Astra/Codex ×4, Fable ×multiple,
Kimi K3 ×2) against the plan document, transcribed into this doc as §R5, into the
registry as row A3, and into the flip-gate as §3a - plus a seventh round, an
adversarial review of this doc's own committed PR-0 transcription (not the plan),
which found and fixed real transcription defects (**corrected round, 2026-09-07**:
an earlier version of this sentence collapsed the split, reading as if all seven
rounds reviewed the plan document - contradicted its own round-7 parenthetical in the
same sentence; see the front-matter `governance:` entry above for the precise split).

### R5 - Accepted is not acknowledged: `apply_rules` never waits for an OS watch

**Ruled:** `GuardianEngine::apply_rules()` and `GuardianSparkRuntime::attach_rule()`/
`detach_all()` stop blocking on the real backend OS call (`CreateFileW`,
`RegOpenKeyExW`, the SCM enqueue). Acceptance and acknowledgment become two distinct
events: `apply_rules()` returns as soon as a push is *accepted* (queued for arming),
and the policy generation reported to the server on `yuzu.guardian_generation` only
*advances* once every accepted rule's arm has actually resolved.

**Motivation.** The #3990 diagnostic measured Guardian's synchronous rearm window
(window B: from "full_sync cleared N prior rule(s)" to "apply_rules ok") on a 62-rule
cohort: legacy median 70-86 ms, spark 127-140 ms — both figures are the diagnostic's
own committed measurand (`b_ms` in `fullsync-blackout-results.jsonl`). A teardown-vs-
rearm-span sub-split (**corrected governance round, 2026-09-07**: an earlier version
of this sentence gave specific millisecond figures for that split — spark 39 ms
teardown / legacy 11-13 ms, spark 85-92 ms rearm / legacy 59-71 ms — attributed to the
#3990 diagnostic itself; verified directly against the diagnostic's own committed run
doc and raw results file, neither of which records any teardown/rearm sub-split at
all, only the single `B` window quoted above. The split figures traced to an
uncommitted local review brief's own log-timestamp analysis during the #3990 run, not
to the diagnostic's committed measurand — removed here rather than misattributed)
is not restated as a measured fact; the root cause below explains where within B the
gap plausibly sits, without claiming a specific measured split. Root cause:
`attach_rule()` already dispatches each rule's
`backend->arm()` onto a detached `GuardianIoExecutor` worker, but the caller blocks on
`cv.wait_until` for the result while `apply_rules()` holds `mtx_`, and `detach_all()`
blocks the same way per disarm. Legacy's guards return as soon as their own thread is
spawned; spark pays the full OS-watch establishment cost inside the window legacy
never does. The requirement is that the rearm window returns fast, not that
time-to-watch-live shrinks — those are different quantities, and this design closes
the gap between them by decoupling the two, not by making the underlying OS calls
faster.

**Warrant: zero wire-protocol change.** ADR-0021 Decision 8 states the generation
counter is a reconcile trigger only, never a compliance signal — deferring
acknowledgment past `apply_rules()`'s own return is therefore consistent with the
counter's designed meaning, not a reinterpretation of it. Two further facts confirm no
new wire surface is needed: `GuardianEngine::get_status()` is dead in production
(never dispatched; a fallback that reports every rule `errored`), and a solicited
`__guard__` reply on the direct agent-to-server path is dropped by the server on
arrival (gateway-connected agents' solicited replies ARE correlated and answered
server-side — a different path, unaffected by this design either way).
`yuzu.guardian_generation` was already the only channel a client's arm state reaches
the server's *reconcile/acknowledgment* logic through (the server separately ingests an
unsolicited `guard.armed` lifecycle stream, a different channel, D2 in the delta
registry) — reporting the *acknowledged* value on the existing reconcile tag is a
purely internal change.

**R5.1 - Executor: a non-waiting dispatch form.** `GuardianIoExecutor` gains a
`submit()` overload alongside the existing `run()`: the backend call still executes on
a detached worker, but the caller does not block for the result — it is handed to a
completion callback on the worker thread instead, with the admission-time quota/
single-flight-key checks (`Stopped`/`AlreadyRunning`/`CapacityExhausted`) unchanged and
still synchronous. Today's quota/`active_worker_count()` accounting conflates "holds a
quota slot" with "counts toward the orphan-exit grace"; those become two independent
counts. **The quota slot and single-flight key release when the backend call (`fn()`)
itself returns — before the completion callback runs, not after.** A worker wedged
*inside* the real OS call therefore still holds its slot and key for as long as it
stays wedged; the existing dead-target bulkhead against a hung backend call is
unaffected by this change. The window this design actually widens is *after* `fn()`
returns but before the worker thread fully exits — while the completion callback runs
— since a non-waiting call can dispatch a fresh operation on completion, and that
refill must not itself be starved by its own predecessor's still-unreleased slot. **A slow or wedged completion callback frees its
quota slot while its thread stays alive, so quota alone no longer bounds the total
count of simultaneously-alive detached workers** — `GuardianIoExecutor` therefore also
enforces a separate physical ceiling on total alive workers (strictly greater than the
sum of all quotas; exact value pinned in the implementing PR's description, per this
document's own §7.7b item 5, which already required this for any two-count split):
admission is refused once that ceiling is reached, regardless of quota availability.
**Accepted consequence, named (governance pass-3 ar-7 / up-3):** a completion callback may
itself dispatch (the compensating disarm, a refill), and when the executor refuses that
nested dispatch the runtime falls back to a direct backend call on the same worker, which
holds no quota and is bounded only by this ceiling; a wedged direct call therefore
accumulates alive workers up to the per-instance ceiling, after which the instance refuses
every admission until a worker exits. Until PR-5's deadline/wedge mechanism, the ceiling is the
only bound on that loop; it is recorded as a PR-5 acceptance criterion in
`docs/spark-flip-gate.md` §3a. A
new `GuardianDetachedWorkerRole` thread-local marker extends the existing
`WorkerHostileMutex` tripwire (`guardian_engine.cpp`'s `abort_if_worker_thread()`) to
executor worker threads, so nothing dispatched this way can ever take
`GuardianEngine::mtx_` — enforced in debug/sanitizer builds, not only by review.

**Two counts, one F3 binding (#4147, pinned in the PR-1 doc pass, 2026-09-08).** After
the split, `GuardianIoExecutor` keeps two counts: a *quota-held* count (per class and
total, checked against the class quotas at admission) and a *physical alive* count
(every detached worker whose payload has not yet been destroyed, including one that has
already returned from `fn()` and is running its completion callback while holding no
quota). `GuardianIoExecutor::active_worker_count()` reports the PHYSICAL count, released
in `TicketCore`'s destructor when the trampoline destroys the worker's payload
(`guardian_io_executor.hpp`): the latest point a detached worker can self-observe before
its OS thread exits. The uncounted tail after that release is the `State` handle release,
a `notify_all`, the payload deallocation, the trampoline epilogue and the CRT thread
exit: it runs only process-lifetime runtime code (the C++ standard library, libc /
pthread or the CRT), never the Guardian, OpenSSL, libsystemd or Win32-RPC code F3
exists to keep out of DSO teardown. No grace covers that tail (`wait_for_workers_to_drain`
returns on the first zero it reads, and `main.cpp` / `service_win.cpp` skip the wait when
the initial sample is zero, `hard_exit.hpp`); the exposure is identical for every `run()`
worker since rung 7 and is accepted as such. A self-decremented count cannot certify its
own thread's exit, so the release point is stated as what it is rather than as
"OS-thread exit" (adversarial review rounds 1-3). That count is
the count `GuardianEngine::active_io_workers()` (`guardian_engine.cpp`) sums for the
F3 orphan-exit grace; F3 never binds to the early-releasing quota count.
`GuardianDetachedWorkerRole` workers are in that sum by construction, callback phase
included. The physical ceiling is `kMaxAliveIoWorkers = kAliveCeilingFactor *
kMaxProcessIoWorkers` = 2 x 10 = 20 per executor instance, derived from the instance's
clamped quota total rather than exposed as a `Config` knob (an injected ceiling at or
below the quota sum would recreate the R3 starvation). A hit is reported as
`IoFailure::CeilingExhausted`, distinct from `CapacityExhausted` because the remediation
differs: quota-full means a backend call is stuck inside `fn()`; ceiling-hit means
workers are outstanding past `fn()` with quota free (slow or wedged completion
callbacks, delayed ticket release), possibly all of one mechanism type. The factor is a
policy allowance, not a structural bound: successive submissions can reuse released
quota while earlier callbacks are still alive, so it is a per-instance backstop that
can impose cross-class back-pressure. Two disarms behave differently under a refusal:
the caller-driven R5.2 disarm claim (`submit_disarm_off_lock`) is RETAINED at the head
of its key entry and re-driven by a freed slot of its class (see the #10874 amendment
below), the next same-key event or the retained-disarm sweep, never dropped by a
capacity refusal while the runtime is running; the drain's
own compensating disarm (a subscription nobody adopted) runs as a bounded `run()` on
the worker and, on a non-timeout refusal at admission, falls back to a direct
`backend_->disarm` call on that worker: alive-counted for F3, outside the class
bulkhead, never a retained claim (`guardian_spark_runtime.cpp`, `on_arm_complete`).

**R5.2 - Runtime: a per-key claim/queue state machine.** Each spark key gets a single
entry tracking its current claim (an in-flight arm or disarm, or none) and a FIFO queue
of siblings waiting behind it. A key that is already wedged (see R5.3) rejects a
new claim immediately, before any backend call is attempted. A second rule attaching to
a key that is mid-arm queues behind the in-flight owner rather than issuing a redundant
backend call; on the owner's success every queued sibling commits inline against the
same subscription (Guardian's existing shared-watcher reuse, unchanged); on the owner's
genuine failure every sibling fails with it, since the underlying key genuinely
couldn't be armed. A disarm claim is retained until it actually executes or is
terminally superseded — never silently dropped for capacity reasons — which is what
makes "a key's disarm completes before its own rearm dispatches" true by construction
rather than by a separately-maintained ordering rule. Each claim also records a
facts-only `ClaimEnd` (how it ended: committed, backend refused, worker threw, admission
rejected, withdrawn, waiter timed out while queued or while dispatched, stopped, commit
threw, disarm done, or dead subscription: a Disarm whose subscription id was already reported dead, completed without a backend call, rung 9c PR-1) as the plug point PR-5's wedge / retry-suppression / `arm_failed`
classification reads; PR-1 carries no classification logic on it - the only reads are
bookkeeping guards (a committed claim is a `rules_` entry, never a pending one).

**Three distinct non-success outcomes, named once (PR-1 doc pass, 2026-09-08; an
earlier version of this section used "expired" for two of them).** (1) **Admission
rejection**: a TERMINAL synchronous refusal (`AlreadyRunning`, `LaunchFailed`,
`Stopped`); no backend call was attempted. Since #5168 a CONGESTION refusal of a clean
arm claim (`CapacityExhausted`, `CeilingExhausted`, or the compensating-disarm
reservation pool exhausted) is not an outcome at all: the claim is parked (see the
amendment below) until it is admitted or ends as (2). (2) **Queue-wait expiry**: a
queued sibling's, or a parked arm's, own wait ends before it is dispatched - its
claim deadline elapses; it was never dispatched. (3) **Dispatched-operation timeout**: a
dispatched operation has not returned by its deadline, location unknown - it may be
inside the real OS call, or parked on `SparkEngine`'s per-type lock (`arm_impl()`
takes `mech_ops_mu_by_type_` before `watch_guarded()`, `spark_engine.cpp`), and the
runtime cannot tell which. Only (3) is bounded by a deadline and marks the key
**wedged**; every waiter on a wedged key fails without a further backend
attempt until the original worker's call completes (if ever) and clears the marker.
The two stuck states, side by side so they are never conflated: **wedged** =
dispatched, timed out, holds its generation and has identical re-pushes suppressed
while it is outstanding (R5.3, #5459 option D; a push that carries `emit_verdicts` is never suppressed, see the 2026-11-24 update below), recoverable when its late result
arrives (ruling 14(b) below); **congestion-expired** = outcome (2), never dispatched,
never suppressed (ruling 14(a) below), recovers only on the next successful re-apply.
This
per-key wedge marker is distinct from — and not wired to — the existing
per-mechanism `mech_quarantined_total` counter (a fleet-alerting signal expected to
stay at 0); this design's wedge is the ordinary, non-alerting outcome of a single
wedged key (held and suppressed, never acknowledged), not a mechanism-wide fault.

**Amended for #10874 - a retained disarm takes a freed slot of its class.** Dormant for
the same reason as the #5168 amendment below. A disarm refused with `CapacityExhausted` or
`CeilingExhausted` joins a per-class queue, and an announced slot release of that class submits
the oldest one; the queue is ordered by when a claim was first queued, so one refused again
keeps its place. A freed slot
can still wait for the sweep: the taker is refused for another reason, or the same-class
refill that was to use the slot is parked or does not use it. Other refusals
(launch failure, key already running, worker threw, a throw while building the
submission) are left to a same-key event or `redrive_retained_disarms()`. A release serves
a retained disarm BEFORE a parked arm (a release does not offer the slot to a disarm when a
same-class refill arm is due it, but a new detach, a retry, the sweep, or a disarm rechecking
after an earlier release can still be admitted first, and the arm then parks), and a
release of a compensation permit alone admits only a parked arm. The trade-off is
deliberate: a standing disarm backlog in a class delays that class's parked arms, which
keep their deadline, and `arms_expired_behind_retained_disarm` counts only an arm
waiting behind its own key's disarm. Re-derive this before `prefer_spark_` is turned on.

**Amended for #5168 - a congestion refusal is PARKED, not failed.** This applies to the
spark arm path only, which is dormant in shipped agents until the ADR-0021 F14 flip
(`prefer_spark_` is false in production, so no rule reaches this runtime). A CONGESTION
refusal at dispatch (the compensating-disarm reservation pool exhausted, or the
executor's `CapacityExhausted` / `CeilingExhausted`) is no longer an immediate terminal
outcome. A claim that is still clean (no outcome, not withdrawn, not abandoned, runtime
not stopping) is handed back to `Queued` and marked parked; it holds no permit and no
executor quota, and it never reaches backend `arm()` without first reserving its
compensating-disarm permit, so the up-3 guarantee is unchanged. It is redriven (a) when
a compensation permit frees (the permit-release hook in the arm-completion callbacks),
(b) when a class's executor quota frees (the disarm-completion hook), (c) once
immediately if an executor refusal raced a completion, (d) by a same-key attach that
lands on the parked head, and (e) by the convergence scheduler's
`redrive_parked_arms()`, a last-resort sweep on the priority lane's ~5 s cadence (it also
adopts any clean Queued arm head that is parked nowhere). ("Parked" is deliberate: "retained" already names a disarm held after a
refusal and a wedge held after a timeout.) The claim keeps its attach-time deadline,
`cfg.backend_op_deadline` (5 s by default), and that deadline is NOT reset when the
claim is redriven. A parked arm that is never admitted therefore ends as
congestion-expired, exactly as before this amendment, but only after the deadline is
observed by the maintenance pass that runs `expire_overdue_claims()` (the heartbeat
tick, `heartbeat_interval` 30 s by default), not at the 5 s mark itself: its effective
wait is the deadline plus up to one heartbeat interval. An arm redriven after its
deadline but before that pass can be abandoned in flight and is then reported as
dispatched-timeout (Wedged) until its late result lands; that result is still applied
(ruling 14(b)). What changes is the size of the surplus that survives: with quota `q` and per-arm latency
`t`, roughly `q` arms are admitted per `t`, so `N` same-class rules arm only if about
`ceil(N/q) * t` fits inside the deadline plus that heartbeat window; rules beyond that
still end congestion-expired and recover on the next successful re-apply. Real
`watch()` latency was not measured. A terminal refusal (`Stopped`,
`AlreadyRunning`, `LaunchFailed`) and every dirty claim (the PR-5c Dispatching-window
race shapes) keep the immediate-failure path unchanged. Before this amendment a pushed
or cached policy with more rules of one I/O class than that class's reservation
capacity (Service 3, File 4, Registry 3) had its surplus refused at dispatch, so those
rules were not enforced until a later push, including at pre-network boot.

**Resolved (ruling 14, 2026-09-08 - routed to Astra via `/codex opine`, then Fable as
advisor, ruled by Dave; previously flagged open by round 7's adversarial review; closes
#4148):** (a) **Congestion-only outcomes are EXCLUDED from the wedge treatment.** This
ruling was written against the K=3 wedge waiver ("K"); #5459 (option D, the operator ruling of 2026-10-06)
DELETED that waiver (see R5.3 "as implemented, as amended by #5459"), and the
exclusion now reads as follows. Neither a queued
waiter's own expiry nor a congestion refusal at dispatch (since #5168 parked as a
Queued head and redriven, ending as a queue-wait expiry if it is never admitted) is a
suppressible wedge: `decide_retry()` answers either with a Reapply; only a
dispatched-and-timed-out operation whose claim is still retained (a hung arm, or, since
#4472, one whose late result has returned and whose compensating disarm is outstanding)
is held and suppressed. No wedge of either kind is ever acknowledged. Both
congestion outcomes hold the
acknowledgment, exactly as R5.3's "genuine refusal" list already did for "arm queue
full" - the two sections now agree. Accepted cost, stated as a load consequence rather
than a silent side effect: sustained same-type mechanism contention
(`mech_ops_mu_by_type_`, #2012/#3840) holds a generation's acknowledgment indefinitely
and drives repeated 25 s `full_sync` re-applies for the congestion's duration; it
self-heals once the contention clears, and it can never cause a healthy sibling
whose backend call was never attempted to be treated as a wedge. (b) **Late results apply by CURRENT DESIRED
STATE, not by acknowledgment status.** A late success on a still-wanted rule commits
normally (subscription retained, `yuzu.guardian_arm_failed` cleared for that rule, its
"armed" record staged per R5.4); a late success on a withdrawn, replaced, or stopping
rule is disarmed - no leak either way. **Narrower carve-out, governance-adjudicated
(architect, rung 9c PR-5d /governance run):** when a DIFFERENT rule_id already shares
the wedged claim's key and is LIVE at the moment the late success lands, the wedged
claim's own subscription is not independently adopted - the live sibling's ordinary
commit path handles the key (one shared watcher), and the wedged claim's own distinct
assertion is not evaluated again until the next full-sync Reapply (~25 s), not
immediately. This is a real, bounded gap in "commits normally," not a leak (no
subscription is lost or duplicated) - see R5.3 as implemented below for the exact
`live.empty()` guard. This is not a reversal of #3816 (PR #3979):
#3816's invariant (exactly-once result delivery, no leaked subscription) survives
intact; what changes is that `on_abandoned`'s disarm goes from unconditional to
conditional on "rule no longer wanted", because R5 removes the synchronous-wait model
in which "the caller gave up" was the only trigger. PR-5 implements both; PR-1 records
them here so the implementing PR reads settled design. The plan record of the ruling
(`~/.claude/plans/let-s-take-a-step-jazzy-jellyfish.md`, operator-local) is provenance
only; this section is the durable statement.

**What stays deferred, and what was pulled forward (ruling 14(c), 2026-09-08):**
same-type mechanism serialization (`mech_ops_mu_by_type_`, #2012/#3840) is unchanged by
this design, and a single stalled `watch()` can still delay sibling arms of the same
type. It is no longer deferred to the post-flip mechanism-hardening package: because
ruling 14(a)'s accepted cost (unbounded `full_sync` churn under sustained same-type
contention) is only cheap while same-type stalls are rare, the #2012/#3840 fix lands
inside rung 9c's own ladder, between PR-1 and PR-2 (kickoff:
`~/.claude/plans/spark-2012-3840-mechanism-walkoffmu-KICKOFF.md`, operator-local; that
PR appends its own landed-in line here). #2011 (lock granularity) and #2014 stay in the
post-flip package. **Consequence under ruling 14(a), stated explicitly:** a same-type
stall can no longer cause healthy sibling keys to be treated as wedges, because
admission congestion is not a suppressible wedge (ruling 14(a), as amended by #5459);
the consequence is instead that the affected generation's acknowledgment
is HELD, with the server's `full_sync` retry (25 s, backing off to 300 s since #5612) re-applying the whole push until the
contention clears. `yuzu.guardian_arm_failed` is therefore intended to carry a reason/phase
(admission-expiry / admission-rejection / dispatched-timeout, R5.3; since #5168 a
congestion refusal that is parked and never admitted is logged as
`status=CongestionExpired`, and admission-rejection is the terminal refusals only. The
reason/phase breakdown itself is still unbuilt (see the PR-5e "Explicit narrowing"
bullet further down), so an operator
paged on it can tell a genuinely dead target from a key queued behind a slow sibling of
the same mechanism type. PR-B1 (#2012/#3840, Registry) and PR-B2 (#2012/#3840, File) have since landed - see the landed-in notes below. **PR-B3 (Service) merged 2026-09-12 as PR #4302, closing this series** (corrected 2026-09-13, superseding the prior "in review" wording) - **with one correction found during PR-B3's own delivery**: Service never actually had the per-type-lock stall this paragraph describes (`watch()`/`unwatch()` were already O(1) queue pushes before any of PR-B1/B2/B3). Service's real, structurally different gap was `OpenServiceW` running head-of-line on its own dedicated worker thread, stalling sibling watches sharing that thread rather than the engine-wide per-type lock. #3840's issue text carries the full correction. PR-B3 isolates `OpenServiceW` onto a probe-only lane; `NotifyServiceStatusChangeW`'s registration stays on the mechanism thread by design (Win32 thread-affinity requirement) - an accepted residual, not a gap this fix claims to close.

**R5.2 as implemented (rung 9c PR-2 Unit 2/6).** `GuardianSparkRuntime` exposes the
non-waiting counterpart directly: `attach_rule(NonWaiting{}, rule_id, spec, assertion,
emit_compliant_edge)` returns `ArmOutcome{kind, generation, receipt}` -
`kind == Armed` for exactly the synchronous outcomes the blocking overload already
produced (an inline type, an already-committed shared watcher, or a claim observed
already-terminal before this call returns), `kind == Accepted` for everything the
blocking overload used to wait on via `wait_for_claim()`. Both overloads share
`attach_core()`; the non-waiting one simply never calls `wait_for_claim()`. The
deadline this section's "dispatched-operation timeout" bullet (3) describes is
therefore no longer discovered by a blocked waiter's own timeout - nothing is
blocked to notice it - but by `expire_overdue_claims()`, a registry-locked
transition callable directly: it does exactly what `wait_for_claim()`'s timeout
branch always did (`abandon_claim_locked()` every live Arm claim whose deadline has
passed), just relocated out of a waiter, never removed. `GuardianEngine::
reconcile_rule_locked()` is the production caller of the non-waiting overload as of
Unit 6; `GuardianArmAckLedger::drain_locked()` (R5.3) is the production caller of
`expire_overdue_claims()`, from `journal_maintenance_tick()`'s own heartbeat cadence.

**Structural consequence, found during Unit 6's own regression-test design:**
`attach_core()`'s only synchronous `Failed` return is the `stopping_` guard, and
`GuardianEngine::stop()` holds `mtx_` across `spark_runtime_->begin_stop()` -
`apply_rules()` can never observe it. Post-cutover, a genuine per-rule synchronous
`ReconcileOutcome::Failed` for a File/Registry/Service rule is therefore
unreachable outside engine shutdown; every real backend arm failure now surfaces
only asynchronously, through the ledger's drain (R5.3 below).

**R5.2 as implemented (#4605 / #5322 / #5323): ownership is asked of the index, and a
dead `Queued` claim is never dispatched.** (1) A claim's `index_held` is its own belief,
not proof: a wedge adoption can move the rule's one `(rule_id -> key, generation)`
mapping to another key while the claim keeps the flag. The drain therefore commits a
claim only if `SparkKeyRuleIndex::owns()` agrees (#4605, S2: ownership decides the
winner), and a claim that no longer owns its mapping releases as a successful no-op.
(2) A dead `Queued` Arm claim (withdrawn, waiter-abandoned, outcome-bearing or carrying a
commit exception) is never selected for dispatch (`is_dead_claim`); the dispatch entry
guard is narrower (withdrawn or commit-exception only). `expire_overdue_claims()`'s
reaper pops terminal `Queued` heads with one index-release attempt per tombstone per
pass (at most two in the pass that synthesizes the outcome of a withdrawn or waiter-abandoned head
that has none; the second is a no-op if the first succeeded) and refills the follower it
exposes; a synthesized outcome wakes blocking waiters at once, even if the release that
follows it fails; an attach on a key that already has a `keys_`
entry joins that watcher instead of queuing; `on_subscription_lost` never leaves `keys_`
holding the dead subscription id; and an orphan watcher (index refcount 0, no claim) of an
io-class type (File, Registry, Service) is given a durable Disarm claim by the same
heartbeat pass (an inline-type key is left alone). (3) An abandoned `Queued` claim whose
release fails is retained as a tombstone instead of being erased with its mapping
(#5323). Four distinctions the counters and `retained_tombstones()` rely on: a tombstone
holds a genuine mapping (`index_held` AND `owns()`), a stale local flag does not; a pending
clean claim is not a committed claim left in a fifo (the reaper pops the latter without
counting it as a released tombstone); `orphan_disarms_started` counts an orphan Disarm claim
queued, not a backend teardown completed; and the reaper leaves a key alone
while its head claim is in flight (it only pops a `Queued` head), so recovery there waits for
that claim's completion. The flip-gate rows are in `docs/spark-flip-gate.md`.

**R5.3 - Ack model: accepted vs. acknowledged.** **Acknowledged ≠ compliant/enforced,
stated explicitly (Gate 6 compliance-officer) — mirroring this codebase's own
"flag ≠ revoke" precedent for a similarly-named-but-distinct signal** (Periodic Access
Reviews, `docs/security-reviews/access-reviews-2026-07-21.md`): an acknowledged
generation means the server stops re-pushing it, NOT that every rule in it is
actually enforced. Before #5459 (option D) a K-waived wedged rule was one way to be
acknowledged-but-unarmed, with `yuzu.guardian_arm_failed>0` the only signal; the
waiver is deleted (below), so a wedge now HOLDS the generation instead. The
acknowledged-is-not-enforced reading still stands for the other outcomes this
paragraph names, such as an `Inert` legacy-guard rule, which never enters the
accepted-arm accounting at all.
"Accepted" means `reconcile_rule_locked()` returned `Accepted` specifically — the async-arm outcome, as
opposed to `Armed` (an inline type or already-committed shared watcher, resolved
synchronously with no ack tracking needed), `Failed`, or `Inert` (a legacy-guard rule,
unrelated to spark). An `Inert` outcome never enters the pending-arm set at all, exactly
as it does not today — the ack predicate is structurally blind to it, so a push whose
rules are entirely `Inert` (all legacy) satisfies the predicate immediately, with
nothing to wait on. `apply_rules()` tracks, per accepted
rule, whether its arm has resolved. The policy generation advances (and is persisted)
only once every rule accepted under it has armed - a wedged rule HOLDS the
generation (see "A wedged key HOLDS", below) - never on acceptance alone. An **episode**, here, is one accepted
rule's not-yet-resolved arm attempt under a given generation — a rule that has already
armed has no episode left to be pending, so it does not count against the condition
below. A same-generation re-push (the server's `full_sync=true` heartbeat retry, 25 s backing off to 300 s since #5612)
is a no-op while every *outstanding* episode for that generation is still genuinely
pending and within its deadline, or is an outstanding wedge (#5459) — including the ordinary case where SOME rules in the
push have already armed and the rest are still resolving, the common shape of a
retry landing mid-drain (R5.3's own bounded drain, below, routinely spans several
ticks) — and only triggers a full re-apply once something has actually failed,
expired, or the push's content has changed underneath it.
**A wedged key HOLDS the generation and suppresses identical re-pushes; it is never
waived (#5459, option D, the operator ruling of 2026-10-06; the decision record is in `docs/spark-flip-gate.md` §3a, sources in `docs/reviews/5459-optionD-decision-record/README.md`).** Only a dispatched-and-timed-out key
qualifies (a congestion-expired or admission-rejected rule never does, ruling 14(a)).
While such a wedge is outstanding - its arm is still hung, or its late result has
returned and a compensating teardown is outstanding (#4472) - the agent never
acknowledges the generation (`GuardianArmAckLedger::can_advance()` has no wedge
escape) and `decide_retry()` answers the server's identical same-generation
`full_sync` re-push with Suppress: no teardown, no re-arm, the open Application and
every healthy sibling survive untouched. **This replaces the K=3 wedge waiver** of
rung 9c PR-5e (#4221, PR #4529), under which the generation acknowledged after three
identical re-applies; that acknowledgment stopped the server's re-push, so a late
failure of the hung arm left an acknowledged-but-unarmed rule with no retry owner
(#5459). Acknowledgment now comes only from genuine recovery (a late success that is
adopted: the recovery drain decrements `resolved_failed` and `can_advance()` becomes
true) or from a fresh successful application. When the wedged claim pops without
recovery (a late refusal, a throw, a failed adoption, or a completed compensating
teardown) the live re-read in `decide_retry()` no longer finds an outstanding wedge,
the next identical push is a Reapply, and the rule re-arms through the normal path.
**Safety valve:** `decide_retry()` returns a forced Reapply once it has suppressed on a
wedge `kWedgeSuppressMaxDecisions` (10) times in an Application, or once the Application is
`kWedgeSuppressMaxAge` (270 s) old, whichever comes first (#10432). Both are reset by
`begin_full_application()`, `begin_delta_application()` and `retire()` (#5547: a delta
replacement restarts them, so alternating deltas and full pushes give no per-wedge
elapsed-time bound). `decide_retry()` has one production caller (`apply_rules()`), so
neither acts without a push. The server backs off an agent that stays behind (25 s doubling
to 300 s, #5612): at the 30 s heartbeat the first forced Reapply of a continuous hold is
about 7 minutes in and later ones about 5 minutes apart (arithmetic).
The forced Reapply re-arms every
rule in the push that is not healthy and unchanged (#4415, flip gate AC-18; every rule before
it) but does NOT unstick the wedged claim (an identical re-observation
returns the existing claim); it bounds the dependence on the suppress classification
and is not a recovery guarantee against a classifier that misidentifies a dead claim.
Two side effects are accepted and recorded in the flip gate (AC-10, AC-16): re-arming
a rule can recapture a Spark-first `FileHashEquals` baseline that was lost, never written or overwritten (#4045), and
while a same-type mechanism call is hung, the Disarm of a healthy same-type rule queues
behind it on `SparkEngine`'s per-type mechanism lock, so that rule is logically
withdrawn at once and its re-arm may expire as `CongestionExpired`; the same collateral
already occurred on every Reapply before #5459. Since #4415 a healthy, unchanged same-type
sibling is skipped (flip gate AC-18), so this applies only to a sibling the push changes or
that is not skip-eligible. Before #4415 the valve only delayed the onset for a healthy
sibling: the first forced Reapply withdrew it, its expired re-arm was a counted non-wedge
failure, and the `resolved_failed != failed_receipts.size()` check below answered Reapply on
every later push (one per heartbeat at first, one per 300 s once backed off, #5612) for as long as the hang lasted. `[5459fu10]`
now pins the skip, not the old cascade.

**Agent-side retry of a congestion expiry (#10874).** `journal_maintenance_tick()`, after the
drain and before the `can_advance()` check, re-arms through `reconcile_rule_locked()` the rules
whose arm ended `CongestionExpired` (`retry_scope_admits()`, the one statement of the scope).
The ledger holds the per-rule retry state in the application: five attempts per rule, counted afresh once a push replaces the rule's state, at
+1, +2, +4, +8 and +16 ticks from the observing tick, with a 10 s floor after the previous
attempt. A tick takes one due rule at a time, at most 32, and ends the batch once about 1 s has
passed on the ack clock, after a stored rule or baseline that cannot be read, or once `stop()`
has been called (`stop_requested_`, set before `stop()` waits for `mtx_`). A rule the batch does
not reach is not charged an attempt. A commit removes the counted failure; a retried arm that
wedges moves from `failed_ids` to the retained wedges without being counted again, and retrying
ends if it later settles as a failure. An unreadable stored rule or baseline consumes an attempt
and keeps the state, and nothing is armed: a push and the boot walk still arm a file rule whose
baseline cannot be read, a retry does not. A refusal on a wedged key (seen as a move of
`wedged_refusals()` across the call) consumes an attempt and keeps the state; any other
synchronous or drained non-expiry outcome ends retrying and leaves the failure counted, as does a
stored rule that does not parse (logged). A retried arm that fails again, and a failure that
runs out of attempts, are logged. A delta carries the state of a carried failure and keeps
watching its retried arm in flight, a full application starts with none, and nothing is retried
while the boot application is open. The tick takes no baseline persist pass and holds no
`ApplyScope`, so a retry of a baseline-on-arm file rule can wait on the persist fence for one
in-flight write. Scope is `CongestionExpired` only.

**Update 2026-11-24 (#5718): a flagged push (`emit_verdicts`, the census resync) is never
Suppressed.** The paragraphs above describe `decide_retry()` suppressing an identical re-push
while a wedge is outstanding. `GuardianEngine::apply_rules` now skips that check for a push
that carries `emit_verdicts`, which only the operator push routes set (never the heartbeat
reconcile re-push, a Baseline deploy or a Baseline delete). The flag is not part of the push
content id, so without the bypass an identical flagged push could not be told from the
heartbeat retry and would be swallowed while a wedge is outstanding. A flagged push is always a
Reapply: it starts a new Application, and `wedge_suppress_count` restarts at 0, the same effect
as the safety valve's own forced Reapply, with no new state. **The hold is NOT waived.** An
identical arm of the wedged key is re-observed (the existing claim is returned, no second arm
is started), the generation is not acknowledged, and `can_advance()` still has no wedge
escape. A healthy unchanged rule is left alone and a rule that is not healthy is rebuilt, as in
any Reapply. The storm cases S1 to S7 in
`tests/unit/test_guardian_spark_reapply_skip_engine.cpp` pin this for three flagged pushes in a
row.
A wedged key stays wedged until its own worker returns or the agent restarts
(**restart is a
remediation only for a *transient* wedge — for a *permanently* wedged target, restart
re-arms the same rule against the same dead target and re-wedges, matching this
document's own F3 × `Restart=always` crash-loop finding above, "a security finding,
not only an ops one"; an operator paged on this tag should not treat restart as a
default first action without first checking whether the target is transient or
permanently dead**); a later policy change re-evaluates the rule but cannot by itself
re-attempt the arm. A push at a different generation, with different content or of a
different `full_sync` kind makes `decide_retry()` answer Reapply and opens a fresh
Application, but that alone does NOT end the hold: `attach_core()` finds the retained
wedge at the head of the key (same rule id, same spec) and re-observes it, so the rule
is counted failed again, `can_advance()` stays false and the new generation is held with
a fresh `kWedgeSuppressMaxDecisions` budget. What ends the hold without a restart: the
hung call returning; a full push (`full_sync=true`) that no longer contains the wedged
rule (`apply_rules()` tears down and rebuilds only on a full push, so a `full_sync=false`
push is additive and leaves the rule armed or wedged); or an edit to the wedged rule's own
spec, which changes its key (`spark_key()` encodes the type and the whole watch target: path,
service name, or registry hive and key) so it is no longer matched to the hung claim. Getting
the rule out of the push has an ordering rule: the push is built from the deployed snapshot
and then filtered on the live rule row, so disabling the rule or narrowing its scope or OS
target flows with the next automatic re-push, whereas removing a member from the Baseline is
staged until a Re-deploy (a full push, to the agents connected to the server that handles it, that also publishes every other staged member
edit on that Baseline). Neither the full-push exit nor the re-key exit is unconditional: the
hung call keeps the call lock of its mechanism type while it is inside a mechanism call (the
holder can be any hung same-type watch, unwatch or compensating teardown, including one the
wedge being exited was only queued behind), so any other rule of the same type in the new application, and the
re-keyed rule itself when its type is unchanged, queues behind it and expires, and the new
generation stays held until the hung call returns or the agent restarts (flip-gate AC-1,
AC-16). A restart ends it only if the target is no longer hung. Neither the full-push exit nor
the re-key exit releases the hung call itself: it keeps its key and, while inside a mechanism
call, the same-type serialisation until it returns; while the rule stays omitted a late
success is torn down, whereas re-adding the same rule and spec re-observes the claim, re-wedges
at once and lets a late success be adopted; a different rule id on that key is refused
(`kSparkKeyWedged`) and becomes an ordinary failure. The operator-facing statement is in the
user manual's wedged-rule hold note and flip-gate AC-1. An omitting delta push is a
different case: since #5547 it does not end the hold. The ledger carries the omitted
rule's unresolved outcome into the new application, so the generation stays held until a
full push, or a push naming the rule, replaces it (known limit below; flip-gate AC-1 and
AC-11). A genuine refusal
(a DISPATCHED call that returned a failure - backend refused or worker threw - or an
admission rejection that is TERMINAL - `AlreadyRunning`, `LaunchFailed` or
`Stopped` - where no call was attempted; a congestion rejection is parked and redriven
per #5168, so it holds the acknowledgment while it is Pending and, if it is never
admitted before its claim deadline, as congestion-expired) or a
queue-wait expiry is a different case: it holds the acknowledgment indefinitely AND
forces a Reapply on every identical push (it is never suppressed, and neither is a
push whose unresolved set mixes a wedge with any such failure). **A held generation
is not a generation-wide liveness bound** (ruling 14(a)): a single wedged worker that
exhausts its class quota pushes its siblings into `CapacityExhausted` (parked and
redriven since #5168, congestion-expired at their claim deadline if never admitted),
and those held rules force Reapplies while the wedge itself stays outstanding; no
generation is promised to acknowledge within any number of re-applies.
**Zero-accepted push:** a push whose every rule is refused at
admission has nothing pending and nothing armed; its generation does NOT advance
vacuously - it stays behind and the server's retry (25 s, backing off to 300 s since #5612) re-applies it, because an
admission-rejected rule counts as accepted-and-unresolved for the predicate.
**Completion ownership and recovery under the hold:** a held wedge's dispatched
operation has an owner (its retained per-key claim, R5.2), and its eventual result is
applied under ruling 14(b); holding the generation never discards or orphans that
completion. A late success on a still-wanted rule is adopted and the recovery drain
acknowledges the generation; a late failure, or a late result that is not adopted,
pops the claim and the next push re-arms the rule (above). Because the generation is
never acknowledged in between, the server's `full_sync` re-push (25 s, backing off to 300 s since #5612; minimum
interval, `server.cpp`) keeps arriving and is the retry owner: an unadopted late
failure can no longer leave an acknowledged-but-unarmed rule. **The costs, stated
plainly:** (1) the hold is UNBOUNDED, a never-returning arm holds the generation
forever (intended; `yuzu.guardian_generation` lag is NECESSARY for a held wedge but
NOT specific to one, because an ordinary refusal, a congestion expiry or a latched
apply failure also holds the generation (`can_advance()` needs `resolved_failed == 0`;
`decide_retry()` answers Reapply on an ordinary failure, the
`resolved_failed != failed_receipts.size()` check; `check_boot_inert_false_but_watch_refused_stays_failed` in
`test_guardian_engine_spark_reconcile.cpp` holds `policy_generation() == 0` across
retries), so corroborate with `yuzu.guardian_arm_failed`/`arm_pending`, the
compensation age/deadline tags and the agent log before concluding wedge); (2) #5459 added no server back-off (FU-13 in the flip gate, tracked on #5504) and #5612 adds one, so a held agent
costs one `guaranteed_state.reconcile` audit row per push, about one per 30 s
heartbeat at first and one per 300 s once backed off (the push interval is `ceil(25 s / heartbeat) x heartbeat`, so other intervals scale), plus a forced Reapply
after every 10 suppressed pushes from the safety valve, or once the Application is 270 s old (about 7 minutes in, then about every 5, at the 30 s heartbeat) (before #4415 a full teardown and re-arm of every rule;
since then only of a rule that is not healthy and unchanged, AC-18, and a healthy same-type
sibling no longer turns every later push into a Reapply, AC-16) (re-arm recaptures only
a Spark-first-captured `FileHashEquals` baseline that was lost, never written or overwritten, #4045: the
remaining cases are enumerated in the flip gate's AC-10; `apply_rules` persists staged
captures within its pass budget first (the remainder is handed to the new arm from memory)
and persisted baselines are re-seeded on every arm); (3) an operator delta push (`full_sync=false`)
during a hold flips the push identity twice and resets the suppression budget (#5547: the
budget restarts on every replacement, delta or full, so alternating deltas and full pushes
give no per-wedge elapsed-time bound);
(4) recovery needs a live connection (the maintenance tick runs on the per-connection
heartbeat thread). Known limits NOT fixed here: a delta push (`full_sync=false`) that
OMITS a still-desired unresolved rule no longer drops that rule's retry obligation
(#5547; before it, `GuardianArmAckLedger::begin_application` replaced the sole
application wholesale, so the fresh application could satisfy `can_advance()` and
acknowledge while the omitted wedged claim had no owning application).
`begin_delta_application()` now carries every unresolved per-rule outcome of a rule the
delta does not name: pending receipts, retained wedges, drained failures
(`failed_ids`) and synchronous failures (`sync_failed_ids`), each with its boot-origin tag.
A rule the delta names is not carried, and a full push carries none of them. What the
carry guarantees and what it does not: it holds the generation; a carried pending arm stays
counted in `arm_pending`, and a carried wedge or drained failure in `arm_failed` (Spark path
only), whereas a carried synchronous failure and the application-wide latch hold the
generation without being counted in either (`arm_stats()` reads `pending.size()` and
`resolved_failed` only), and `prefer_spark_=false` emits no arm
pair; the carry itself does not re-attempt the omitted rule (only a congestion expiry is
re-attempted, by the agent's own retry, #10874, above), because a repeat of the delta
processes only the rules it names, and the server's heartbeat reconcile re-pushes a full
push only while the agent reports a generation behind the server's. The REST and MCP
pushes do not bump the generation (`server.cpp`, the comments in the push lambda that read,
never bump, the generation), so a delta applied at the generation the agent already holds
is not followed by an automatic full push: the hold lasts (a congestion expiry also ends when a
retry of it commits, #10874) until a full push or a later
generation (baseline deploy does bump it and sends a full push to the agents connected to the server that handles it, which retries the hold, except that a wedged rule stays held until its hung call returns, or another exit in flip gate AC-1 applies (a full push that drops it, an edit that changes its watch target, or an agent restart, each with AC-1's conditions); deleting a deployed Baseline does too, but withdraws every Guard that no other deployed
Baseline delivers, so it is not a repair; `guardian_routes.cpp`). The suppress budget restarts on every replacement (flip gate AC-11 (4); as before #5547).
The unattributed legacy debt (the application-wide latch from a full push's rule-key
sweep, key delete or teardown failure, or a put_rule failure) is carried as
`inherited_latch` and discharged only at the tail of a full push whose synchronous phases
all succeeded (a clean synchronous tail shows that withdrawals were issued and queued, not
that, for a Spark-attached rule, its backend disarm completed; the ledger does not track Disarm claims); this is live at
`prefer_spark_=false`, where before the next operator delta forgot it. Known costs: the carried set is bounded by the distinct rule ids pushed since
the last full push (a cardinality bound, not a work or memory cap; each replacement copies
it under the engine lock); the carried AC-15 shape (a wedge adopted or settled before the
agent retained it) is counted as an ordinary failure and persists until a full push or a
push naming the rule, where before it cost one avoidable Reapply (flip-gate AC-15, FU-14).
The omitting-delta exposure is not claimed to be impossible on any production route; the
REST and MCP operator pushes and the `guardian_push_fn_` fan-out build each push from the
deployed set, so the default flag alone is not proven to omit a rule (follow-up FU-12 in
the flip gate, #5547); an
agent restart gap (the boot
Application opens at the loaded acknowledged generation with an empty `content_id`;
a failed boot re-arm, formerly never retried, is resolved by #5513: the agent reports
generation 0 (intermittently, with an agent-side back-off between failed catch-ups) with the
`yuzu.guardian_boot_rearm_unresolved` tag until a push applies cleanly (an unrelated delta
does not clear it since #5547, except when the boot application could not be opened, the
known residual in flip gate AC-13); a legacy guard that returns false at arm is the boot-path analogue of #2797's
`apply_rules` defect and stays uncovered); a content-identity gap (before #4415 an
identical re-observation matched `rule_id` and spec only, #5512; since then it also requires
identical content, and changed content over a wedge queues a follower, flip gate AC-14); a wedge that is adopted or
settles before the agent has retained it costs one avoidable Reapply on the next identical
push: one minted in the Dispatching window is counted in `resolved_failed` but never retained
in `failed_receipts`, and one not yet drained (before its first drain, or beyond one tick's
bound) stays in `pending`, not counted, until it is adopted or settles (see the
"Known limits" bullets of "R5.3 as implemented ... as amended by #5459" below). See
`docs/spark-flip-gate.md` for the accepted-cost rows.
**Three separate transitions, never collapsed:** wedge-release (the wedged
worker's call returns and clears the marker), arm-recovery (a still-wanted rule's late
success commits and clears its `arm_failed` entry), and policy-acknowledgment (the
generation advances) each have their own trigger; none implies another.
`yuzu.guardian_arm_failed` carries a reason/phase per rule - admission-expiry,
admission-rejection, dispatched-refusal (backend refused or worker threw), or
dispatched-timeout - and only the last bears on whether an
agent restart is sane remediation (see the restart caveat above). **Commit timing
under the implementation (PR-1, commit-in-callback):** the runtime commits a resolved
arm on the completion callback's own thread, immediately when the backend call
returns - `commit_new_generation_locked()` (`guardian_spark_runtime.cpp`) stages the
"armed" lifecycle record right there. The heartbeat-bounded drain below is the
ACKNOWLEDGMENT bookkeeping (PR-2); durable persistence of the lifecycle journal stays
the engine layer's job; three timings, not one. The drain that resolves pending arms
against incoming results is bounded
per tick, matching the existing lifecycle-journal's 4-batch/1024-record shape, so a
large outstanding batch drains over several heartbeat ticks rather than risking a
heartbeat-thread stall.

**R5.3 as implemented (rung 9c PR-2 Unit 5/6).** `GuardianArmAckLedger` is the
concrete per-application tracker this section's "apply_rules() tracks, per accepted
rule, whether its arm has resolved" describes. `begin_full_application(generation,
content_id, applied)` and `begin_delta_application(generation, content_id, applied,
named_rules)` (#5547; they replaced the single `begin_application(generation, content_id,
full_sync, applied)`) open ONE current application, never a history -
a receipt from a superseded application resolving later is simply no longer in any
ledger's pending set, safe by construction since an `ArmReceipt` is an OBSERVATION
handle, never an owning one. `add_pending()` registers each `Accepted` rule's
receipt. `drain_locked()` - called every `journal_maintenance_tick()`, bounded
(`kAckDrainMaxPerTick`) - sweeps `expire_overdue_claims()` (R5.2) first, then
resolves as many still-pending receipts as its bound allows via
`GuardianSparkRuntime::receipt_status()`. `can_advance()` is what the
generation-hold gate reads: true only with a current application, nothing pending,
and nothing resolved to anything but Committed - and, deliberately, ALSO true for a
current application with an empty pending set because every one of its rules
resolved synchronously (Armed/Inert, nothing Accepted) - matching this document's
own "an `Inert` outcome... satisfies the predicate immediately" language above,
never the "zero-accepted push" vacuous-advance case this section separately warns
against (that case is refused AT ADMISSION and never reaches the ledger as a
receipt at all). `decide_retry(generation, content_id, full_sync, runtime)` is this
section's own same-generation-retry suppression (the paragraph above, "is a no-op
while every outstanding episode... is still genuinely pending"): it consults the
runtime directly, not just its own resolved-failure count, since `drain_locked()`'s
per-tick bound means a receipt past one call's cap can already be resolved without
yet being retired from `pending`. `apply_rules()` calls `decide_retry()` before
anything else, including its own full_sync teardown - REQUIRED, not an
optimization: without it, every same-generation `full_sync` heartbeat retry while
an episode is still genuinely pending would re-run the whole teardown+re-arm, and
an arm slower than the 25 s retry interval would never converge.

**R5.3 correction (governance hardening round, rung 9c PR-2 gate; sec-1/arch-1,
five independently-confirming reviewers): `decide_retry()` must Reapply, never
Suppress, when nothing is pending AND no outstanding wedge is retained** (as
amended by #5459 option D: an empty `pending` map with a retained outstanding
wedge in `failed_receipts` is a Suppress, pinned by the `decide_retry()` "an outstanding wedge in a pending-EMPTY" case in `test_guardian_arm_ack.cpp`;
the unconditional "whenever `pending` is EMPTY" wording below is the PR-2 form
and now holds only when no outstanding wedge is retained). The paragraph above's "is a no-op while
every outstanding episode ... is still genuinely pending" was under-specified: it
never stated what happens when there is NOTHING outstanding at all - the ordinary
case at `prefer_spark_=false` (today's production default), where `Accepted`
never occurs and `pending` is therefore always empty. The dedup this section
describes exists ONLY to protect a claim that is genuinely still in flight from a
spurious re-teardown+re-arm; with nothing pending there is nothing to protect,
and Suppressing anyway also swallowed the one thing `apply_rules()`'s own tail
gate still needed to do on an identical retry: retry a `persist_generation_locked()`
write that failed on the prior call. Before this correction, an empty `pending`
map reached a vacuous Suppress and that retry never ran - the server's own
25 s `full_sync` heartbeat resend (exactly the retry this section's REQUIRED
ordering exists to serve) was therefore unable to recover a stuck generation by
itself; only an agent restart could. This is corrected in
`GuardianArmAckLedger::decide_retry()`: an empty `pending` map returns `Reapply`
immediately, restoring exactly the pre-PR-2 behavior for that case - a full
re-run, NOT a free one (correction, Gate 8: three independent reviewers caught
an earlier draft of this paragraph claiming the reapply "costs nothing" -
`attach_core()` rebuilt eval state from scratch on every push, identical
re-push included, so a `full_sync` retry still paid the same real
teardown+re-arm cycle it always paid before this ledger existed; what changed
was that the retry ran AT ALL again, not that it became cheap. Since #4415 that cycle is
skipped for a healthy, unchanged rule, flip gate AC-18, and still paid for every other rule). Two further
precision fixes landed alongside it: (a) a
`content_id` that is not a real 64-hex-char SHA-256 digest (the `start_local()`
boot placeholder, or `guardian_push_content_id()`'s own throw fallback) is now
NEVER trusted as a content match, even against an identical sentinel from a
different push, since neither sentinel means "this content" in the first place;
(b) `guardian_push_content_id()`'s canonicalization was not block-boundary-
injective - two rules with different `(spark, assertion)` splits of the same
flat field sequence could hash identically, which `decide_retry()`'s content
comparison depends on being collision-resistant.

**R5.3 as implemented (rung 9c PR-5d, "Three separate transitions" - arm-recovery
and wedge-release).** The "arm-recovery (a still-wanted rule's late success
commits and clears its `arm_failed` entry)" transition named above is built as
two genuinely separate mechanisms, matching the two concerns ruling 14(b) folds
together in prose but which do not share one signal in code:

- **Adoption (does the late arm's subscription get committed).**
  `claims_` is the sole source of pending wedge adoption candidacy (#4508).
  `is_wedge_candidate_locked(c)` means `is_retained_wedge(c) && c.rg &&
  c.rg->active && !generation_committed_locked(c)`. `is_retained_wedge`, defined
  in `guardian_spark_runtime.cpp`, accepts both Dispatching and Dispatched Arm
  claims with `waiter_abandoned` and `end == WaiterTimedOutDispatched`.
  Receipt history stays sticky-Wedged even after recovery: it records the
  original timeout, not current desired state or current enforcement.

  **W0 (ownership):** no candidacy writer changes `active` on a generation
  owned by `rules_`. Adoption commits `rg` by shared ownership, so a retained,
  unpublished claim can alias the live generation during publication failure.
  `generation_committed_locked` compares the exact generation in `rules_`;
  all four publication, receipt-recovery, recovery-status and fallback-outcome
  sites share it. No independent adopted bit or completion locator is needed.
  Ordinary commitment moves `rg` into a by-value parameter: a null claim `rg`
  means commit was attempted, whether it succeeded or threw, and leaves no
  generation eligible for adoption on that claim.

  **W1 (uniqueness):** at most one candidate per rule_id, the most recently
  attached or re-observed. Three allocation-free writer sites preserve it:
  withdrawal sweeps matching candidates; hoisted Reobserved restore sweeps
  other candidates before setting its own desire; abandonment deactivates its
  incoming uncommitted generation if another candidate already exists. That
  other candidate became desired after the incoming claim was created. A
  timeout itself provides no fresh desired-state signal. Re-observation is
  decided before ordinary attach withdrawal, and a committed generation is
  excluded even when its retained claim is re-observed.

  `detach_rule_locked` constructs its debug postcondition guard first, sweeps
  candidates second, then calls `withdraw_rule_after_wedge_sweep_locked`.
  Thus Case 0's early return and every throwing withdrawal path follow the
  sweep. `detach_all` constructs the global guard and sweeps once immediately
  after locking, then calls the same pre-swept helper in both its claimed-rule
  and committed-rule loops. The postcondition checks absence of candidates,
  including during unwind. The helper cannot create candidacy under that lock.

  Completion ends candidacy through commitment or removal from `claims_`.
  A receipt can retain a popped, refused claim with all candidate fields still
  set, so its test accessor checks FIFO-front identity membership as well as
  the predicate. The existing late-adoption policy remains: the runtime must
  not be stopping, the claim must be desired, no live follower may take the
  subscription, and `rules_` must not already contain that rule_id. Refusal
  increments `wedge_adopt_stale_refused` and compensates the stale subscription
  without touching the live generation. A re-observation after another key
  commits can reach this refusal during ordinary desired-state churn.
  The hoisted Reobserved branch still touches no index state (#4605): a rule
  re-observed on key A while a same-rule claim is in flight on key B is not
  withdrawn from B, and when A's wedge then adopts, `index_->add` moves the
  rule's mapping to A. B's claim keeps its stale `index_held`, but the drain
  commits only a claim for which `SparkKeyRuleIndex::owns()` agrees, so B
  cannot commit after a withdrawal or over the adopted rule (S2, ownership
  decides the winner). Last-attach-wins for the same-rule case (S1) is a
  recorded follow-up decision, not implemented here.

  **Cost:** let N be the total FIFO population, C the rule_ids with claims,
  R the committed rules, f the largest FIFO, and R_idx/K_idx the ordered
  index's rule/key counts. Each added global candidacy walk is linear in N,
  with average O(1) hash work for relevant retained wedges. `detach_rule_locked`
  adds one sweep and one debug walk; A attaches add O(A*N) work. Abandonment
  adds O(N) per expiring wedge, on top of maintenance's existing O(N) collection.
  `detach_all` adds two global walks, retaining the existing withdrawal cost:
  O(N) + (C+R)*(f + log R_idx) + existing confirmed-path work. Case 0 scans a
  key's FIFO for committed rules too; the (C+R)*f term is pre-existing.
  `index_` uses ordered maps: rule lookups cost O(log R_idx), key lookups
  O(log K_idx), and inner set lookups O(log S_k), where S_k is the number of
  rules sharing the key. Under the index invariant those latter terms are
  absorbed by O(log R_idx). Runtime maps use average O(1) hash lookups.
  Retained-wedge heads satisfy W <= 10 + D, where D counts retained-wedge
  heads awaiting compensation reservation, including heads in collected refill
  batches. D has no bound supplied by the permit pool, executor quota, or
  concurrent caller count. Executor quota is released before completion drain;
  the ten compensation permits persist through it. Neither pool bounds N:
  same-key followers and retained Disarm heads can accumulate. This trades
  constant-time locator reads for linear candidacy walks without another cache.
- **Arm-recovery telemetry (does the CURRENT application's `arm_failed`
  clear).** `GuardianArmAckLedger` retains the `ArmReceipt` for any receipt
  `drain_locked()` resolves to `Wedged` specifically (`Application::
  failed_receipts`, rule_id -> receipt - the only failure status a later
  adoption can retroactively recover), because `drain_locked()`'s own erase
  from `pending` otherwise discards the per-rule identity needed to notice a
  recovery later. Each subsequent `drain_locked()` call re-checks every
  retained failure via `GuardianSparkRuntime::receipt_recovered()` (does
  `rules_` currently carry this EXACT (rule_id, generation) incarnation, not
  merely SOME generation of the rule) and, on a match, decrements
  `resolved_failed` and drops the entry - clearing `can_advance()`'s block for
  that application without ever decrementing the cumulative `arm_failures_` counter (read
  only by tests today, `arm_failure_count()` has no production caller, #4062) (`failed_out` is untouched on recovery; that counter
  answers "how many arm failures have ever happened", a different question
  from "does the current application still have one outstanding").

Both mechanisms are **scoped to the current application/claim only** - neither
is the durable, cross-application "last known arm outcome for every currently-
desired rule" gauge a fleet-wide dashboard would need.

**R5.3 as implemented (rung 9c PR-5e, #4221, decision 1), as amended by #5459
(option D, the operator ruling of 2026-10-06).** Rung 9c PR-5e (PR #4529) built the K=3 wedge waiver this
section's original text named ("A wedged key is K-bounded, not held forever"): after
three identical same-generation re-applies whose only unresolved rules were wedged,
the generation acknowledged anyway. #5459 REPLACED it. The waiver acknowledged a
generation while an arm was genuinely hung, which made the server stop re-pushing,
so a later failure of that arm stranded the rule (acknowledged but unarmed, no retry
owner). Option D deletes the waiver and moves its predicate from the ACKNOWLEDGE gate
to the RETRY gate. The bullets below describe what is built now; where the earlier
design is mentioned it is named as the earlier design.

- **What was removed.** `kReapplyWaiverThreshold`, `Application::reapply_count` and its
  test accessor, the identical-content carry-forward in the former `begin_application()`, and the
  waiver branch of `can_advance()`. With them went the cross-rule funding consequence
  the waiver had (a sibling's ordinary, now-cleared failure could prime the shared
  counter so that a different rule's wedge was waived on its first observation, and a
  hold could spend a later hung arm's retry budget): there is no counter left to fund,
  so the earlier accept-or-fix question about it is moot, not accepted.
- **The retry gate.** `GuardianArmAckLedger::decide_retry()` (non-const since #5459
  because it increments the valve counter) decides, in this order: Reapply if there is
  no open application; Reapply if the generation, `content_id` or `full_sync` differ,
  or either `content_id` is not a real SHA-256 digest (the sentinel guard); Reapply if
  `latched_failure`; Reapply if `resolved_failed != failed_receipts.size()` (some
  counted failure has no retained outstanding-wedge candidate, so it is a genuine
  non-wedge failure); EVERY `failed_receipts` entry is re-read LIVE through the one
  combined accessor `receipt_recovery_status()` (the retained map is never trusted, it
  can be stale between drains): `WedgeEligible`, `CompensationPending` and `Recovered`
  all count as OUTSTANDING work, and only `Blocking` (the claim ended without recovery)
  is Reapply. `Recovered` is the case of a retained wedge whose late success was adopted
  after the last drain: its sticky status still reads `Wedged` but it is no longer the
  FIFO front (adoption and the pop are one `registry_mu_` critical section), so an
  eligible-only read would have called it a settled failure and torn down the rule that
  had just armed. It is Suppressed instead (it never acknowledges: `resolved_failed` is
  still counted until the next tick's recovery scan decrements it, and then
  `can_advance()` acks) and spends the safety-valve budget like any other Suppress; every
  `pending` entry must be `Pending`/`Committed` or a live
  outstanding wedge the bounded drain has not reached yet, else Reapply. If no
  outstanding wedge was found the old result stands (empty `pending` is Reapply, which
  preserves the failed-generation-persist retry, sec-1/arch-1; non-empty all-pending is
  Suppress). Otherwise the safety valve applies: after
  `kWedgeSuppressMaxDecisions` (10) wedge suppressions, or once the Application is
  `kWedgeSuppressMaxAge` (270 s) old, one forced Reapply, and both reset in `begin_full_application()`, `begin_delta_application()` and `retire()`; else Suppress. A popped,
  late-failed claim therefore never suppresses, even before the next drain (its sticky
  `Wedged` status may remain, but it is no longer the Dispatched FIFO front).
- **The "outstanding wedge" classification (formerly the "K-eligibility gap").**
  `ClaimEnd::WaiterTimedOutDispatched` ("Wedged") is sticky by design (§R5.2), but the
  underlying episode is not always SETTLED at the instant it is observed - (1) a
  caller-side timeout can stamp it while the claim is still mid-dispatch, racing
  `dispatch_arm_off_lock()`'s own re-lock, which (on a synchronous admission refusal)
  corrects the REAL outcome via `reclassify_dispatching_race_locked()` (§R5.2/PR-5c)
  - but only while `dispatch` is still `Dispatching`; (2) a genuinely-dispatched
  claim's backend call can LATER resolve to a real refusal, popping the claim from its
  key's FIFO while `end` stays stuck at Wedged (the sticky-Wedged contract, PR-5d) -
  the "still-claimed" requirement this doc's own §A row already named in prose. One
  private runtime helper, `wedge_episode_locked()`, classifies it under
  `registry_mu_` into three values: `Eligible` (`end == WaiterTimedOutDispatched &&
  dispatch == Dispatched`, still its key's FIFO front, `compensation_finished` true:
  the arm is physically stuck), `CompensationPending` (the same base but
  `compensation_finished` false: the late result has returned and its compensating
  disarm is outstanding, #4472) and `NotOutstanding`. Three public accessors read that
  one definition, each with ONE `registry_mu_` acquisition so a status and its
  classification are never taken from two different instants:
  `receipt_status_wedge_aware()` (status plus `wedge_eligible` and
  `compensation_pending`, used by `drain_locked()`'s per-pending loop and by
  `decide_retry()`'s pending loop), `receipt_recovery_status()` (`Recovered`,
  `WedgeEligible`, `CompensationPending` or `Blocking`, with `Recovered` keeping first
  priority; used by `drain_locked()`'s recovery-scan loop and by `decide_retry()`'s
  live read of every `failed_receipts` entry) and the standalone
  `receipt_wedge_k_eligible()` (true for `Eligible` only; the name is historical).
  Both drain loops retain a compensating wedge in `failed_receipts` as well as a hung
  one (#5497 had erased it as `Blocking`, which left the ledger no handle and would
  have made every held push pay a full teardown). **Suppression may include
  compensation; acknowledgment never does.**
- **Acknowledgment is the conservative branch only.** `can_advance()` is `current_ &&
  pending.empty() && !latched_failure && !inherited_latch && resolved_failed == 0 &&
  sync_failed_ids.empty()` (`guardian_arm_ack.cpp`). An outstanding wedge, a
  compensation-pending wedge and every ordinary failure keep `resolved_failed > 0`,
  so the generation stays held until a genuine recovery (the recovery drain
  decrements it for an adopted late success) or a fresh successful application
  replaces the Application.
- **Suppression never touches the runtime.** A Suppress returns before
  `begin_*_application()` and before any teardown: no failed receipt is erased, no
  failure telemetry decremented, no application retired, no rule withdrawn, no claim
  or compensation permit released, no failed rule represented as armed - matching
  "Completion ownership and recovery under the hold" and "Three separate transitions,
  never collapsed" above. `arm_stats().failed` stays correctly nonzero through the
  hold and clears on a genuine recovery (PR-5d's existing mechanism, unchanged). Note
  the claim-scoped #5403/#5404 age and deadline gauges do NOT dip on a forced
  Reapply (they are scoped to the claim/runtime); only `yuzu.guardian_arm_pending` and
  `yuzu.guardian_arm_failed` are Application-scoped and reset on one. Since #5547 a forced
  Reapply that is a delta no longer resets the entries of the rules it omits (they are carried);
  a full push resets them.
- **The drain-time linearization gap is removed, not relocated.** Under the waiver an
  eligibility read taken at the heartbeat drain authorized an acknowledgment, so a
  completion landing between that read and `persist_generation_locked()` (a late
  refusal, a failed adoption) produced the acknowledged-but-unarmed state, and no
  achievable linearization point could eliminate it (an earlier revision of this
  section recorded exactly that, as the #5459 precondition). Now an observation never
  authorizes anything: a counted wedge keeps `resolved_failed > 0`, and only recorded
  recovery or a new successful application removes it. A completion landing after
  `decide_retry()`'s live read can cost one extra suppressed push; it cannot
  permanently stop retries (Suppress acknowledges nothing) and cannot publish a false
  advancement. In particular a late success adopted between the last drain and the
  next push no longer causes a teardown of the freshly armed rule when the wedge is a
  RETAINED entry (in `failed_receipts`): that push is Suppressed (`Recovered` is
  outstanding work) and the following tick's recovery scan lets the generation
  acknowledge. A wedge still in `pending` is not covered by this; see the known limit
  below.
- **Explicit narrowing (Fable-reviewed decision, not a silent default; still true).**
  PR-5e delivered ONLY the wedge-retry policy. The durable, cross-application "last
  known arm outcome for every currently-desired rule" gauge, and `arm_failed`'s
  reason/phase breakdown, both named as rung 9c PR-5e's scope in this section's
  original text, remain UNBUILT - narrowed out of that PR's actual scope rather than
  silently dropped. A reader must not infer either stronger semantic was delivered;
  track them as a separate, explicit follow-up if a fleet-wide dashboard later needs
  them.
- **#4472 under the hold.** An earlier reassessment of #4472 in this section concluded
  it was unaffected by the waiver because the server's routine retry never un-wedges a
  key. That reassessment was wrong: a claim whose compensating disarm was still
  outstanding at the heartbeat drain was waiver-eligible, so the third identical
  re-apply acknowledged the generation, the server stopped re-pushing, and the
  compensation then popped the claim with no replacement arm. The #4472 fix
  (`compensation_finished` false, set by `CompensationOwedMark` in `on_arm_complete`'s
  first critical section, makes the claim not waiver-eligible) held the generation.
  Under #5459 the same marker now classifies the claim `CompensationPending`: the
  generation is held, nothing acknowledges it, and identical pushes are suppressed
  until the teardown pops the claim, after which the next push re-arms the rule. The
  hold is bounded only by the teardown returning, and the waiver granted EARLIER for a
  hung arm whose late result then failed (the gap #4472's fix did not cover) no longer
  exists because no waiver is granted at all. Reproduced by the `[4472]` tests and
  covered for #5459 by the `[5459]` engine tests (run `[5459],[4472]` together; a wildcard in the tag filter matches no tag and runs no tests).
- **Known limit (accepted, flip-gate AC-15): a wedge still in `pending` costs one
  avoidable Reapply.** `drain_locked()` retains a wedge in `failed_receipts` only when
  its classification is still outstanding at the drain (wedge-eligible or compensation
  pending). Two shapes differ. A wedge minted in the Dispatching window
  (`expire_overdue_claims()` can stamp `Wedged` before the dispatch settles) is counted in
  `resolved_failed` at the drain without being retained, so `decide_retry()` finds
  `resolved_failed != failed_receipts.size()` and answers Reapply. A wedge not yet drained
  (its first drain has not run, or it lies beyond the per-tick bound `kAckDrainMaxPerTick`)
  stays in `pending` and is NOT counted in `resolved_failed`; the pending loop of
  `decide_retry()` treats it as outstanding while it still reads wedge-eligible or
  compensation pending, and answers Reapply once it has been ADOPTED (its late success
  commits) or has settled, because a settled `Wedged` receipt is no longer outstanding.
  Either way the next identical push is a Reapply, which was avoidable: before #4415 it tore
  the rule that had just armed down and re-armed it, and since then it skips that rule
  (healthy, committed, unchanged; flip gate AC-18). (A claim that
  pops without recovery is a genuine failure, for which the Reapply is correct.) The safe
  direction: the Reapply never acknowledges anything, and the application it opens
  re-observes the true state. Accepted by the operator; retaining such entries in
  `failed_receipts` would remove the cost and is not done here.
- **Known limits #5459 does NOT fix (record, do not widen scope).** Agent restart gap:
  the boot Application opens at the loaded acknowledged generation with an empty
  `content_id`. A failed boot re-arm, formerly never retried, is resolved by #5513 (the
  agent reports generation 0, intermittently with an agent-side back-off between failed
  catch-ups, with the `yuzu.guardian_boot_rearm_unresolved` tag until a
  push applies cleanly; a legacy guard that returns false at arm is the boot-path analogue
  of #2797's `apply_rules` defect and stays uncovered, and a server at generation 0 does
  not push); an acknowledgment
  persisted by the old waiver is not revoked. A never-returning arm holds the
  generation forever (intended). A push whose unresolved set mixes a wedge with a
  congestion or ordinary failure forces a Reapply every time (a congestion expiry is also
  retried by the agent, #10874, above). A delta push
  (`full_sync=false`) during a hold flips identity twice and resets the suppression
  budget (and, since #5547, restarts it on every replacement, delta or full). A delta push that OMITS a
  still-desired unresolved rule no longer drops that rule's retry obligation (#5547):
  `GuardianArmAckLedger::begin_delta_application` carries the omitted rule's unresolved
  outcome into the new application, so the generation stays held; this is live at
  `prefer_spark_=false` for the application-wide latch (see the known-limits list above for
  what the carry does and does not guarantee, including the same-generation case the
  server's reconcile does not retry); follow-up FU-12 in the flip gate (#5547). Recovery needs a
  live connection (the maintenance tick runs on the per-connection heartbeat thread).
  Content identity (#5512, closed by the #4415 PR): an identical re-observation now requires
  identical content as well as `rule_id` and spec, so an edit that leaves the watch target the
  same (a registry rule's value name lives in the assertion, not the spec) queues as a follower
  behind the wedge instead of being discarded (flip gate AC-14); before it, the late success
  armed the content the claim started with and the stale content stayed until the next
  generation. #4045: a forced Reapply re-arms every rule in the push that is not skipped (AC-18),
  but persisted baselines are re-seeded on every arm
  (`guardian_engine.cpp`), `apply_rules` persists staged captures within its pass budget first
  (a leftover is handed to the new arm from memory), and a capture an
  in-flight evaluation stages after that drain is seeded from the runtime's staging at attach
  (`attach_core`, under the same `registry_mu_` hold as the detach, with the persister's
  seed fence ordering a worker write against the engine's KV seed read), so a baseline
  recapture is exposed only for a Spark-first-captured `FileHashEquals` baseline that was
  lost, never written or overwritten, and a rule whose arm-time seed read failed while a valid record
  existed is judged against re-captured content until its next re-arm (the "refused
  window"; the record is kept). The known cases (eight) are the flip gate's AC-10.

**Known accepted residual (governance Gate 4/8, rung 9c PR-5d /governance run,
independently traced and REFUTED as permanent):** a withdraw immediately
followed by a re-add of the identical (rule_id, spec) can race the still-
in-flight original claim's own eventual `on_arm_complete` - if the withdrawal's
`rg->active = false` is observed by `on_arm_complete`'s adopt-check BEFORE the
immediate re-add's Reobserved-restore runs, the restore reactivates a claim
whose disposal is already decided (a compensating disarm is owed). This is
NOT permanent: nothing acknowledges the generation while the disarm is outstanding
(#4472 fix, kept under #5459: a claim with an outstanding compensating disarm is
`CompensationPending`, never acknowledged, so the generation is held and identical
pushes are suppressed until it pops); the disarm is bounded by the same I/O-completion
class as the original `arm()` call, `finalize_arm_compensation()` unconditionally pops the
claim from its key's FIFO once that disarm completes regardless of
`rg->active`'s value, and the re-add caller receives the ORIGINAL wedge's own
already-decided outcome synchronously (never blocks, never silently succeeds)
- so the practical effect is a bounded window in which one re-add attempt on
that key returns a stale answer instead of triggering a fresh arm. External
review precision correction (PR #4485, fjarvis): the healing clock is NOT a
flat ~25s cadence - it starts at the compensating disarm's own I/O completion,
which is bounded by each mechanism's own `watch()`/`unwatch()` contract
(`spark_mechanism.hpp`'s per-type-serialised, CATASTROPHIC-tier "must bound
blocking OS work" invariant - unchanged and unweakened by this PR), not by the
25s full-sync interval itself; the next full-sync Reapply AFTER the disarm lands
is what re-desires the key, on whatever cadence already governs this codebase's
pre-existing disarm path, and the generation is held (not acknowledged) until
then. "Must bound blocking OS work" is a mechanism contract, not a
runtime-enforced deadline: the runtime only observes a pending teardown
(`yuzu.guardian_compensation_pending_age_seconds`,
`yuzu.guardian_compensation_deadline_elapsed`) and never releases or cancels it.
Tracked as #4472. The permanent-stranding half is fixed by holding the generation
while the compensation is outstanding (described above); the bounded window this paragraph describes remains. The
regression tests pinning this interleaving exist (the `[4472]` tests, runtime
plus ledger level and engine level), and `docs/spark-flip-gate.md` already names
re-running them as a required flip criterion, so whether #4472 becomes a named
flip-ladder precondition is no longer an open question. The #4605 commit-time
ownership check (R5.2 as implemented, #4605 / #5322 / #5323) does not change
this: it does not fix #4472, because the Reobserved branch re-observes the same
claim and does not touch the index.

**A late FAILURE (refusal, not success) on a still-desired wedged rule is a
no-op by construction, not a third mechanism**: the claim was already terminal
(`Wedged`) at abandonment, `armed_live` is false when the backend eventually
answers with a failure, and the adoption branch above requires a live
subscription to commit - nothing new is armed, nothing new fails, and
`arm_failed` correctly stays set. The completion itself attempts no re-arm, but since
#5459 the generation was never acknowledged, so the server's next `full_sync` push
reaches `decide_retry()`, which finds the claim popped and answers Reapply, and the
rule re-arms (an earlier revision of this paragraph recorded that after the K-waiver
the server would not re-push, and left whether that was acceptable as the open
decision #5459).

**Telemetry-tag semantics, flagged not specified (SHOULD, Gate 6 sre):**
`yuzu.guardian_arm_pending`/`yuzu.guardian_arm_failed` (introduced here, wired in
PR-3) need their gauge-vs-counter semantics stated before PR-3 implements them, not
left to be inferred by analogy. **Label axis (governance pass-3 sre-2):** these tags and
every `GuardianIoExecutor` counter PR-3 exports carry a per-executor-INSTANCE label - the
state reader and the arm/disarm executor admit independently, each against its own
per-instance ceiling (`kMaxAliveIoWorkers` is per instance, not process-wide) - so a fleet
gauge never folds two instances' ceilings into one figure. R5.2's open question (b) above already implies
`arm_failed` must be a **re-statable gauge** (able to return to 0 on a late success),
but this row's own table placement sits next to the C1/D1-style rows in
`docs/spark-legacy-delta-registry.md`, whose tags are the OPPOSITE
pattern — monotonic per-sweep counters summed into a fleet gauge, `docs/
observability-conventions.md`'s own stated "monitor-only: neither `>0` nor
`increase()` is sound" shape. Copying that adjacent pattern by analogy would silently
break the safety argument this whole mechanism rests on (a cleared wedge
would never be reflected). PR-3 must specify these as gauges matching the age-tag
pattern (`observability-conventions.md`'s `emit_guardian_journal_age_tags`), not the
counter-rollup pattern, and should carry the same five fields this doc's own
risk-accept register uses elsewhere (`docs/spark-flip-gate.md`'s detection-signal /
operator-action / owner / milestone / revisit-condition shape) rather than a bare tag
name. The physical-orphan ceiling (R5.1) similarly has no named observability today —
a repeated ceiling hit (outstanding workers past `fn()` while quota is free: slow or
wedged completion callbacks, possibly all of one mechanism type, structurally different
from ordinary per-class quota pressure) should be independently alert-worthy, not
folded silently into the same signal as ordinary contention
(`IoFailure::CeilingExhausted` is the distinct outcome PR-1 gives it; PR-3 names the
tag).

**AS IMPLEMENTED (PR-3, 2026-09-13)** - three decisions this paragraph left open,
settled via Astra (codex opine) + Fable (advisor) review, both checked against
`origin/dev` code, then ruled by Dave (full history:
`~/.claude/plans/spark-rung9c-pr3-telemetry-KICKOFF-v2.md`):

1. **`yuzu.guardian_arm_pending`/`yuzu.guardian_arm_failed` are re-statable gauges off
   `GuardianArmAckLedger`'s CURRENT application** (`GuardianArmAckLedger::arm_stats()`,
   `GuardianEngine::arm_stats()`) - NOT `GuardianEngine::arm_failures_`, which is
   confirmed cumulative-forever and unsuitable (several `fetch_add` sites, never
   decrements, and counts causes beyond a currently-failed rule). Absence is gated on
   FOUR conditions, not one - governance fix, adversarial review CODEX-1/K1
   (`bb9c643d3`): `GuardianEngine::arm_stats()` originally gated only on
   `prefer_spark_`, which left `stopped_` and `spark_availability_ != Available`
   (Unwired/SparkFailed/SparkDisabled) emitting a false-present-healthy `{0,0}` pair.
   The corrected gate is `!prefer_spark_ || stopped_ || spark_availability_ !=
   Available`, layered on `GuardianArmAckLedger::arm_stats()`'s own `nullopt` when
   there is no current application at all - PR-2's `apply_rules()` calls
   `begin_*_application()` unconditionally regardless of `prefer_spark_`, so a legacy
   (non-spark) agent has a live, empty Application on every push - gating on the
   Application's existence alone would make every non-spark agent in the fleet emit
   `arm_pending=0`/`arm_failed=0`, read by a fleet consumer as "spark arming, healthy"
   on agents not running spark at all. **As implemented (rung 9c PR-5d, concern 2,
   arm-recovery)**: `arm_failed` now decrements in place within one application for
   exactly ONE case - a Wedged receipt whose exact (rule_id, generation) incarnation
   is later ADOPTED by the runtime (PR-5d's own concern 1) is detected by
   `drain_locked()`'s own recovery scan (`GuardianSparkRuntime::receipt_recovered()`)
   and its contribution is cleared; every OTHER non-Committed status (Failed,
   CongestionExpired, Withdrawn, Stopped) still only ever increments it within one
   application, exactly as before PR-5d (since #10874 a CongestionExpired
   failure also clears when the agent's own retry commits, see R5.3). It also still resets to 0 whenever
   `decide_retry()` returns `Reapply` on a generation that previously failed, which
   begins a FRESH application - that Reapply path is driven by the existing ~25s
   `full_sync` retry cadence and predates PR-5d. Recovery is scoped to THIS
   application's own bookkeeping only (`Application::failed_receipts`) - a durable,
   cross-application "last known outcome for every currently-desired rule" gauge
   remains 5e's own scope, not delivered here.
2. **The physical-orphan ceiling (R5.1) ships as a plain, monitor-only counter now**
   (`yuzu.guardian_io_arm_disarm_rejected_ceiling`, off
   `GuardianIoExecutor::Counters::rejected_ceiling`, summed across IO classes for the
   arm/disarm executor instance via `GuardianSparkRuntime::io_ceiling_rejections()`) -
   **not** the windowed "currently under repeated pressure" detector one reviewer
   proposed. Dave ruled against baking an unmeasured threshold (a candidate 2-hits/
   5-minute window was proposed and rejected) into shipped code before a later rung has
   real fleet data to size it; that detector is explicitly deferred to rung 9c PR-6.
3. **#3415** (`GuardianIoExecutor`'s general per-class fault-counter egress -
   `timed_out`/`rejected_capacity`/`rejected_key`/`launch_failures`/
   `worker_exceptions`/`abandoned`/`abandonment_cleanup_failures`/
   `completed_after_stop`/`completion_failures`) stays a **separate follow-up**
   ("PR-3a"), scheduled after PR-3 and before PR-5's fault-validation work - this PR's
   `rejected_ceiling` counter is one narrow, separately-motivated signal (R5.1's own
   ask), not the start of #3415's general wiring. #10874 later added per-class arm and
   disarm `rejected_capacity` egress; the other fields stay with #3415. See
   `docs/spark-legacy-delta-registry.md` row D10.

Fleet-side rollup: `server/core/src/guardian_arm_fleet_tags.hpp` (SUM of current
values, unlabelled, its own reporting/tag_rejected meta pair) and
`server/core/src/guardian_io_ceiling_fleet_tags.hpp` (SUM of a genuinely cumulative
counter - the ordinary monitor-only shape, correct for THIS signal specifically).
**Correction to this paragraph's own "C1/D1-style" shorthand above**: too broad -
`docs/spark-legacy-delta-registry.md` row C1 already documents `unsupported` as a
live, current-value gauge that can legally decrease, the SAME re-statable pattern PR-3
needs, not the thing to avoid. The pattern to avoid is specifically the counter-rollup
shape (monotonic per-sweep counters summed into a fleet gauge) - `rejected_ceiling`
above is correctly that shape; the arm-ledger pair above is correctly not.

**R5.4 - Audit and durability.** The "armed" audit record is still staged only on a
real, confirmed backend commit — never on acceptance alone, matching today's contract
exactly. What changes is timing, in three separate steps (corrected in the PR-1 doc
pass, 2026-09-08; an earlier version described a single heartbeat-bounded delay):
(1) STAGING is immediate on completion - the runtime's completion callback commits the
arm and stages the "armed" lifecycle record on the worker thread the moment the backend
call returns (`commit_new_generation_locked()`, `guardian_spark_runtime.cpp`),
asynchronously relative to `apply_rules()`'s own return; (2) ACKNOWLEDGMENT of the
generation is what the heartbeat-bounded drain governs (R5.3): at least one heartbeat
tick (~30 s) after acceptance and, for a completion queued behind the per-tick drain
cap, however many additional ticks the drain needs to reach it (not a flat one-tick
bound for every rule in a large push, only for one selected on its first tick);
(3) DURABLE persistence of the lifecycle journal stays at the engine layer on its
existing cadence. A refused (admission-rejected), withdrawn, queue-wait-expired, or
dispatched-and-timed-out arm produces no "armed" record at that time - silence on
failure is unchanged - but a SUBSEQUENT late success on a still-wanted rule does stage
its "armed" record when it commits under ruling 14(b): expiry silences the failure, not
the eventual success.

**R5.4 as implemented (rung 9c PR-2 Unit 6).** `journal_maintenance_tick()` is the
one heartbeat-cadence caller for BOTH (2) and (3) above - EXTENDED, not a second
method, since both were already "periodic maintenance under `mtx_`,
`prefer_spark_`-gated, firewalled." It runs its own persist step (3) BEFORE the
ledger's drain step (2) - an arbitrary, harmless ordering as far as either step's
OWN result is concerned (neither reads the other's) - but it has one consequence
for durability timing that this section's "three timings, not one" principle
already permits and should not be mistaken for a bug: staging (1) lands on the
detached worker's own schedule, independent of the tick loop, including possibly
exactly between one tick's persist (3) and its drain (2) - so the very tick whose
drain step FIRST observes a receipt as Committed may already have run ITS OWN
persist attempt against a `pending_journal_` that still predated the staging.
Durable persistence of that record is therefore not guaranteed within the SAME
tick that resolves the ack - only within the next one, on the engine's existing
cadence, exactly as this section already promises. No data is lost under ordinary
operation (each tick's persist re-snapshots `pending_journal_` fresh, and `persist()`
erases only what it durably wrote), only delayed by up to one additional tick beyond
ack-observation - a delay this section's own multi-tick tolerance for a large
outstanding batch already covers, and one the test suite accounts for directly
(`SparkReconcileFixture::apply()`'s settle loop runs one extra
`journal_maintenance_tick()` after observing ack settlement, specifically for this
reason). **Correction (rung 9c PR-4)**: this stamp previously read "no data is ever
lost" - an overstatement. The one exception is sustained persist failure:
`stage_pending_locked()` (`guardian_spark_runtime.cpp:2419-2434`) caps staging at
`kMaxPendingJournalRecords` and drops the OLDEST record once that ceiling is hit,
counted via `journal_stage_dropped_` (not silently) - a real, if narrow, durability
gap the original wording did not disclose.

**R5.5 - Shutdown.** `GuardianEngine::stop()` no longer parks under `mtx_` waiting on an
in-flight arm, since `apply_rules()` itself no longer blocks there either — a hung
backend call can no longer delay agent shutdown the way it can today. In-flight workers
finish on their own schedule after `stop()` returns; a late-arriving success is
disarmed rather than left live. Queued (not yet dispatched) work is dropped with a
counted total. The existing F3 hard-exit contract (`active_io_workers()`, orphan grace)
is unchanged — this design's non-waiting dispatch path is covered by the same
accounting the state-read and existing arm/disarm executors already use, and that
accounting is the PHYSICAL alive-worker count (R5.1, #4147):
`GuardianEngine::active_io_workers()` sums each
`GuardianIoExecutor::active_worker_count()`, released when the worker's payload is
destroyed in the trampoline (the latest self-observable point before OS-thread exit; the
uncounted tail after it and why no grace covers it are stated in R5.1), never the
early-releasing quota count, so a worker that has returned from `fn()` and is still
inside its completion callback holds the process open exactly as a worker still inside
the OS call does. `GuardianEngine::stop()` also retires the ack ledger (Unit 6,
`GuardianArmAckLedger::retire()`) - belt-and-suspenders, since `journal_maintenance_
tick()` already no-ops after `stopped_`, but it also stops watching receipts whose
claims `begin_stop()` is tearing down; `start_local()` opens a defensive application
at the already-loaded `policy_generation_` before its own boot re-arm walk, so a
receipt accepted during that walk is tracked too. `SparkReconcileFixture`
(`test_guardian_engine_spark_reconcile.cpp`) wires `start_local()` BEFORE
`wire_spark_engine()` by default (the reverse of production's `agent.cpp` order), so
`spark_availability_` is still `Unwired` during its boot walk and the walk never reaches
the spark path in that default; its `wire_first` flag (#5513) and `BootRig5513` select the
production order, and are the path that exercises a Spark boot arm.

**R5.5 as implemented (rung 9c PR-4; existing mechanics from PR-1/PR-2).**
`GuardianEngine::reconcile_rule_locked()` selects `GuardianSparkRuntime::attach_rule
(NonWaiting{}, ...)` (`guardian_engine.cpp:1910`); that overload
(`guardian_spark_runtime.cpp:1258`) never calls `wait_for_claim()`. The blocking
overload that does (`guardian_spark_runtime.cpp:1214`, via `wait_for_claim()` at
`:272`) still exists but has no production caller left - PR-2 removed the last one,
leaving only test code. This closes the specific hazard this section
originally described: `stop()` can no longer be delayed by a hung backend arm/OS
call. It does NOT make `stop()` prompt in general - overstating that was #4322's own
defect (see below). `GuardianEngine::stop()` (`guardian_engine.cpp:613`) and
`apply_rules()` (`:1001`) share `mtx_`, and `apply_rules()` still does real
synchronous work under that lock: a full_sync's KV sweep and
`spark_runtime_->detach_rules_except()` (`detach_all()` before #4415; `:1176`, scales with the rule count being torn down -
`detach_all()` itself, `guardian_spark_runtime.cpp:1647`, reserves and iterates
`rule_ids.size()`), the per-rule reconcile loop, and an unbounded lifecycle-journal
persist via `GuardianRollback`'s destructor on every exit. `apply_rules()` is not the
only holder that can delay `stop()` this way: the boot-time `start_local()` (`:453`) /
`wire_spark_engine()` (`:1996`) calls do their own synchronous work under the same
lock unconditionally. `journal_maintenance_tick()` (`:766`, every heartbeat tick) is a
fourth holder but a different shape - bounded per tick
(`kJournalPersistMaxBatchesPerTick`/`kAckDrainMaxPerTick`) and `prefer_spark_`-gated
(`:767`): it no-ops immediately after taking `mtx_` while `prefer_spark_` is `false`,
which is production's default today, so it is not currently a real contributor to
`stop()`'s wait the way the other three unconditionally are. `stop()` itself also
persists the journal unbounded, once before `begin_stop()` and once after
(`guardian_engine.cpp:639`/`:667`). `GuardianSparkRuntime::begin_stop()`
(`guardian_spark_runtime.cpp:2806-2849`) drops every Queued claim with a counted
total (`claims_dropped_at_stop_`), leaves Dispatching/Dispatched claims for their own
completion callback, and disarms a late-arriving success rather than leaving it live.
`GuardianEngine::stop()`'s `ack_ledger_->retire()` call is bookkeeping only (resets
what the ledger is watching), not resource cleanup - the disarm guarantee above is
what actually tears down a live claim. Two known callers of `begin_stop()` outside
`stop()`: `~GuardianSparkRuntime()` (`guardian_spark_runtime.cpp:92-97`) calls it too,
but its own comment argues this is a defensive idempotent no-op - no in-flight pass
can be running by the time the destructor runs, since a pass keeps the runtime alive
through the handler's captured `shared_ptr`. The other,
`rollback_spark_wiring_locked()` (`guardian_engine.cpp:2166`, single call
site at `:2048`, a boot-time wiring-failure path), resets `spark_runtime_` without
first waiting for `active_backend_op_workers()==0` - tracked as **#3811** (filed
during the #2233 governance sweep, confirmed OPEN 2026-09-14 via `gh issue view 3811`;
`docs/spark-flip-gate.md`'s own §3 row 3 already rules it does not gate the Spark
flip, unlike its sibling #3816).
**Detection signal: none today**, same as #3816's own entry notes for its gap -
`GuardianEngine::active_io_workers()` (`:2199`) sums via `if (spark_runtime_)`
(`:2214`), so any worker `active_backend_op_workers()` still counted at reset time
drops out of that sum the instant `spark_runtime_.reset()` runs, not when the worker
itself finishes - whether a worker can actually outlive the reset here is not
established either way by this note. Cited here, not re-investigated or re-fixed by
this PR. `#4322` (the stale
`begin_stop()` comment claiming `apply_rules()` could still park in a bounded backend
wait) is fixed in the same PR that adds this stamp.

**R5.6 - Legacy asymmetry.** Legacy acknowledges synchronously and unconditionally,
including a rule whose guard failed to start — that rule is silently stranded `Inert`,
logged but not held against the generation. Spark's acknowledgment holds on a genuine
refusal, and on a wedged key HOLDS it with identical pushes suppressed (never
acknowledged, #5459; the K=3 waiver this line used to describe is deleted) - a
congestion-expired or terminally admission-rejected rule holds it (ruling 14(a);
a congestion refusal that is still parked under #5168 is Pending, and holds it the same way). This is a
deliberate, documented delta (`docs/spark-legacy-delta-registry.md` row A3), not an
oversight to reconcile — spark's stricter acknowledgment is the point of this design,
and legacy's asymmetry pre-dates it and is out of scope to change here.

**R5.7 - Re-measurement methodology.** Window B (`T1 - T0`, the existing #3990
measurement) remains valid for direct comparison with prior runs, but it is a
log-to-log interval, not proof of `apply_rules()`'s actual return latency:
`apply_rules()` constructs a rollback guard whose destructor performs unbounded
lifecycle-journal persistence on scope exit, and that destructor runs *after* the T1
log line — so under this design, a smaller B does not by itself prove a faster actual
function return, since work can now be staged asynchronously before T1 while the
destructor's own persistence work still happens after it. Re-measurement must add a
second timestamp, T2, taken from the runtime's own arm-confirmation commit (a new log
line) — not from `SparkEngine`'s own "armed" log, which fires before the real OS call
completes and is not a valid proxy for it. The diagnostic script's completeness check
(confirming every expected arm actually happened) must also exclude a no-op re-push's
own log line from that count, since a no-op returns the same `rules_size()` figure
without a single real arm occurring.

**Rung 9c PR-6 item 1 — an establishment-signal channel now exists (Service first;
Registry and File followed under #4340), 2026-09-18.** R5.7 above still needs its own T2
arm-confirmation timestamp from the runtime, but the raw fact it would need to read from is
no longer entirely missing at the mechanism layer: `SparkEngine::subscription_establishment(id)`
is a pull query returning `armed_at` / an optional `established_at` (first Notification-coverage
report for the subscription's CURRENT incarnation, never re-stamped by a later recovery) /
the mechanism's current tri-state `SparkCoverage` (`None`/`Notification`/`Poll`). Wired
first for Service (both platforms: Linux sd-bus, Windows SCM); Registry and File followed
under #4340 (Windows only). A Service watch's `watch()` call returning success carries zero
information about establishment (its `NotifyServiceStatusChangeW`/`PropertiesChanged`
registration is what this channel actually observes), so it was the mechanism with the most
acute gap.
**Registry and File: implemented under #4340 (2026-09-20).** Both mechanisms
override `watch_incarnation()`/`set_established_sink()` the way Service does. They follow
Service's shape (seal the sink first in `start()`, mark coverage transitions under `mu_`, stage
in the sweep visit, dispatch in `run_off_lock()` with `mu_` released, established reports
before that pass's emits/faults) minus these differences: no `key_epoch` (the staged
incarnation is the identity check); no `Poll` state (Service only); no worker-death
invalidation (Service invalidates every key to `None` when its worker throws; the Registry
sweeper and the File worker survive an exception); a per-call try/catch plus an
`established_failed` counter around the sink (Service has no per-call catch, so a throwing
sink there reaches its `run()` catch); no Service-style `fired` guard on adoption (Registry
re-reports the watch's raw coverage, so an adoption landing between the OS signal and
`on_fire()` taking `mu_` can briefly report `Notification` for a watch that has already
fired, with `None` following); and File keeps a per-KEY incarnation over per-DIRECTORY
coverage.
One asymmetry the two do NOT share with each other, load-bearing for any consumer comparing
their `coverage` streams: Registry's `RegNotifyChangeKeyValue` is one-shot, so coverage
genuinely FLAPS `Notification -> None -> Notification` on every consumed Target-mode fire (a
real notify-then-rearm cycle, not a bug; Target mode means the watch sits on the requested key
itself, Ancestor mode means the key is absent so the watch sits on its nearest existing
ancestor until the key appears); a deletion fire ends at `None` (Target -> Ancestor, no
`Notification` until the key reappears). File's `ReadDirectoryChangesW` reissue is
synchronous on an ordinary fire, so its coverage stays `Notification` across it and only
drops on a genuine backend failure (a failed read completion, reissue or re-probe) or loss of
the watched (parent) directory; never on `unwatch()` or an orderly `stop()`, which are
deliberately unreported (see R4). A consumer that assumes the two mechanisms' `coverage`
streams mean the same thing is wrong without accounting for this.
**established_at is per-INCARNATION, not per-key, carried forward for R5.7's own
future use of this channel (and for any future detect-latency measurement built on it,
#4606):** a fire-triggered re-arm on the SAME incarnation (Registry's ordinary fire path
above) never re-stamps `established_at`, and `subscription_establishment()` is a pull query
that is not guaranteed to observe the transient `None` mid-flap — Registry's `None`
and the re-arm's `Notification` land on consecutive sweep passes when the re-arm
probe resolves promptly (the sweep drains the `None` marker before it commits the
re-arm, and the commit's own `Notification` marker is only picked up by the next
pass, never the same one), and may then be too close together for a pull query to
observe the transient `None`. A consumer that needs to observe "coverage was lost and
regained across a re-arm cycle" must install a mechanism-direct `set_established_sink()`
observer in its own harness — do not build that on polling `subscription_establishment()`
for the re-arm half. Do not build it on disarm+arm either: a disarm of the LAST subscriber
followed by an arm mints a fresh incarnation (a dedup arm onto an already-armed key shares
the existing one), and when a concurrent re-arm lands before the engine's `unwatch()` the
engine skips it and the mechanism ADOPTS the live watch under the new incarnation,
re-reporting its CURRENT coverage stamped `now()` — a re-baseline, not an observation of
loss and regain.
**Timestamp semantics:** `established_at` is the mechanism's commit time, EXCEPT adoption
and join reports (Registry adoption in `watch_incarnation()`; File join or coalesce onto an
already-established directory), which are stamped `now()` at the adoption or join, so a
first-wins `established_at` cannot predate its own incarnation's `armed_at`. For such a key the
stamp is later than the watch's original establishment by up to the watch's whole age (not by
one sweep pass), and arm-to-established reads about zero, because the stamp is taken during the
arm itself, whatever the real establishment latency was. A latency measurement must therefore
not use adopted or joined keys.
**Ordering:** within ONE dispatch pass the establishment reports are delivered before that
pass's own emits/faults. That is all it guarantees. A commit stages its synthetic Emit in the
same visit but re-marks its `Notification` after that visit's drain, so the `Notification` is
staged one pass AFTER the Emit; Registry's immediate emit from `on_fire()` is not covered
either. It is not a general "the report is visible before any event" guarantee.
**Ancestor mode:** the watch is on the nearest existing ancestor (the target is absent) and
WILL detect the target's appearance, yet `coverage` is `None` — a stable NON-loss. An absent
target's `established_at` therefore stays unset; a latency criterion must censor such
subscriptions, not read them as deaf.
**Latency caveat, carried forward for R5.7's own future use of this channel:**
`established_at` is stamped by the MECHANISM at the point it commits successful
notification coverage (adoption and join excepted, above), not at the moment
`report_established` is dispatched to a consumer. All three slow paths poll on a 50 ms
cadence (`kServicePollCadence`, `kRegSweepCadence`, `kFileSweepCadence`): each is a wait CAP
the mechanism's own wait clamps to whenever a probe is outstanding (Pending) — not a fixed
delay; a nudge (Registry, File) or a command or APC (Service) wakes it earlier. Dispatch of a
report is bounded the same way on all three mechanisms.
**Windows live-registration-retry blind spot, carried forward for R5.7's own
future use of this channel:** on a live-registration failure that occurs
AFTER a successful resolve (`NotifyServiceStatusChangeW` itself failing
post-`OpenServiceW`), Windows's `begin_probe`→`resolve_probe` retry loop has
no status-poll fallback — it only re-learns the service's real state from a
future successful Notify callback. Linux's equivalent failure
(`sd_bus_match_signal` post-`LoadUnit`) DOES fall back to `read_state()` via
its backstop reconcile. A service can flip Running↔Stopped **undetected** on
Windows during this narrow retry window; it cannot on Linux. This asymmetry
predates this channel (confirmed against the pre-PR base commit `7ff742f19`
— the fallback was already absent) — this channel only made the gap
OBSERVABLE (staging `SparkCoverage::None`, honestly, rather than leaving it
invisible). A future R5.7 consumer treating Windows's `None` in this
specific window as "confirmed absent" rather than "not yet re-confirmed"
would be wrong; do not conflate the two without a discriminating signal
Spark does not currently have (see also the `SparkCoverage::None` ambiguity
note for Registry/File, implemented under #4340 — Registry's `None` is very often a
genuine one-shot-notify-consumed flap rather than a Service-style "not yet
re-confirmed" gap; a consumer must not conflate the two without checking
which mechanism produced the report, per the asymmetry noted above).
**R4 (stale-after-stop), carried forward from the delivery plan's own residual list:**
after `SparkEngine::stop()`, `subscription_establishment(id)` keeps returning the
subscription's LAST-KNOWN values — stop() does not clear or invalidate them. A future
R5.7 consumer that cares whether the engine is still live checks `is_running()` itself
(the query's own doc comment, `spark_engine.hpp`, states this directly); do not read a
post-stop `established_at`/`coverage` pair as current live coverage.

**Consumer preconditions and known residuals (Registry and File, #4340).** (a) `coverage` is the
LAST DELIVERED value, not an authoritative live state. (b) It can go stale with no signal a
consumer can read. A dropped report (the sink threw; the production engine sink takes only the
engine lock and cannot realistically throw) is not detectable by a consumer at all:
`subscription_health()` reads `armed_.faulted`, which only a Fault report sets (a mechanism's
Fault callback, or the engine's own pre-start replay failure), so
once a deleted target's re-arm has resolved to the ancestor the watch is Healthy, `inert` is
false, and the cache can still read `Notification` if the `None` report was dropped (the
Registry test that characterises exactly this drops every `None` and deletes the target). A
Registry sweeper or File worker in persistent failure also leaves a stale `Notification`,
unflagged until it flips `inert` after `kSweeperInertAfterFailures` / `kFileWorkerInertAfterFailures`
(3 for either, the latter added by #4658 — see (g)) consecutive failed passes. Checking
`!stats_by_type()[type].inert` alongside `subscription_health() == Healthy` narrows the Registry
sweeper-failure and File worker-failure cases, and only once the flag has flipped for either; it
does not cover a dropped report. `subscription_establishment()` itself reports
`coverage = None` while the type's mechanism `stats().inert` is true; `established_at` is left
untouched. Since #8985 the same overlay applies to the Service mechanisms while they read inert for a
dead worker thread, a lost system bus (Linux) or a stalled pass, and to the File mechanism while its worker
reads stalled, so `None` there can also sit over a watch that
is still established (a stall is a measured interval, not proof of a deadlock). That overlay is a conservative snapshot, not a coherent one: `inert` is read beside the
cached value, so `None` can coexist with a newer staged `Notification`, and a stale `Notification`
can be read once `inert` has cleared. It leaves two windows open. Before the flip, at the default
50 ms sweep cadence, Registry retries back off 50 ms then 100 ms and `inert` flips on the third
consecutive failed pass, so a stale `Notification` can be read for that long plus the pass
durations. After recovery, `inert` clears on the first good pass but each sweep pass visits a
bounded subset of watches, so a cached value can stay stale until its watch is next visited. The
first reader closes both with a counter rule (decided 2026-09-21): it snapshots the mechanism's
debug counters (`sweep_pass_failed` and `established_failed` for Registry, `pass_failed` and
`established_failed` for File — `pass_failed` is the complete File failure detector per (g)
below; `established_failed` alone misses an alternating failure/success pattern that never flips
`inert`) and `stats().inert` before arming, requires `inert` to be false, and re-reads them when the
measurement ends (any movement, or `inert`, invalidates the sample, recorded as a per-attempt
reliability failure and never silently excluded); it uses fresh keys
in isolated directories (no adopted or joined keys, no writes to a File watch's directory during
an episode); it censors Ancestor-mode subscriptions; it reads only while `is_running()`; and it
runs in-process, because the counters are `_for_test` accessors that exist on Windows only
(`nullopt` elsewhere). Log lines are diagnostic only, never the closure. (c) `Notification`
means the mechanism holds the
watch and issued the read (Registry: the key exists and the notify is armed; File: the parent
directory handle is watched, even when the file itself is absent). It is a probe result, NOT an
end-to-end detection guarantee. A standalone probe that opens the directory as File does measured
its handle-based watch on 2026-09-21 (Windows 11 Pro 25H2 build 26200.9457, local NTFS, three
runs per case, 30 s windows). A rename or move of the watched directory gives no completion: the
read follows the directory object, writes under the new path are detected, and writes under a
recreated original path are not. `RemoveDirectory` gives an immediate failed completion
(`ERROR_ACCESS_DENIED`, `STATUS_DELETE_PENDING`), which is the mechanism's `!ok` branch. A rename
of the PARENT is refused while the watch handle is open. A change to the watched directory itself
is not reported. On an SMB share (Samba 4.23.10 in a container, not a Windows file server; the
silent-drop case was not measured), a hung server fails the read after about 64 s
(`STATUS_IO_TIMEOUT`, one run) and a gone server fails it at once
(`STATUS_CONNECTION_DISCONNECTED`, one run). A server-side rename of the watched directory gives
no completion in 30 s, and a server-side delete gives only the child's REMOVED record, no failed
completion in 30 s. After a failed completion the old handle stays dead until reopened. The real
File mechanism was not run against a rename when that probe was written: its outcome was
inferred from these results and `process_completion_locked`. Since #5719 item 5 (2026-11-14) it
has been run on local NTFS, and it now detects a rename or move of the watched directory by
sampling (see the 2026-11-14 entry in the history above), and since #7877 F2 also through a
watch on the watched directory's parent (and on the parent of an ancestor shelter), where that
parent can be watched; that does not cover a share, a filesystem that gives no file id, an
ancestor shelter whose parent cannot be watched (only re-confirmed about every 300 s) or, at
interval 0, a directory whose parent cannot be watched, where a rename or delete can still leave coverage at
`Notification` while the target path is unwatched. #4676 tracks the resolution and
is NOT closed by this change. Until it is, a reader must treat File `Notification` as
unconfirmed for a target that could be renamed on those filesystems, and a post-establishment
write to the original path is only a point-in-time liveness check. Raw transcripts: `docs/spark-rebuild-baselines/raw/4659-file-rename-probe.txt`. (d)
`coverage == None` with `established_at` unset
means never confirmed (an absent target, a pending arm or a failed arm; NOT necessarily deaf).
With `established_at` set it means one of: the Registry one-shot flap (brief, on the order of
one re-arm); a Registry target that has since been deleted (Target -> Ancestor: the watch now
sits on the nearest existing ancestor and will detect the key's reappearance, which restores
`Notification`; a stable `None`, not a deaf watch); or a genuine loss (a failed read completion,
reissue or re-probe on File; a failed re-arm on Registry). The discriminators that exist are
`subscription_health() == Faulted`, the age of `armed_at` (which bounds how long the
subscription has existed; there is no last-transition timestamp, so telling a brief flap from a
stable `None` means sampling `coverage` over time), and `nullopt` from
`subscription_establishment()`, which means an unknown or already-disarmed subscription id (not
an engine `stop()`: after `stop()` the query keeps returning last-known values, see R4 above).
(e) The first
production consumer, the detect-latency measurement tracked in #4606 (precondition list: #4659), must
re-derive the stale-cache severity and cover these residuals itself: the check in (b) narrows only
the Registry and File worker-failure cases, so there is no complete guard to copy. (f) There is no
operator surface: a dropped report is counted in the `established_failed` debug counter (a test
seam) and logged once (the first drop only). (g) File now has (b)'s narrowing (#4658): its
worker counts each failed pass (test-visible only), backs off (doubling from `sweep_cadence`, 30 s
cap), logs at failures 1, 2, 4, 8, ... and flips `inert` after three consecutive failed passes,
clearing on the next success. Two residuals remain: a real directory notification during an
episode still runs a (failing) pass, so the pass rate is bounded by the kernel's notification rate
rather than the backoff; and a single poison obligation fails the whole pass, starving the others
until it clears (same as Registry). A third, the Guardian re-reconcile gap, was tracked as open
and is now FIXED (#4685, see (g)(1) below). The list below sets out the fix, the contract a
consumer of `inert` needs and two further recorded limits.

**R5.7 (g), continued: the File worker-failure contract (#4658).**

1. **FIXED (#4685).** While File is runtime-inert, a Guardian reconcile (a full-sync policy push,
   for example) used to build its capability set from the UNION `inert` bit
   (`GuardianEngine::reconcile_rule_locked()`), so `classify()` placed every File rule it touched
   `Unsupported` for the whole episode. That branch (`RulePlacement::Unsupported`) also DETACHES a
   rule already armed through Spark and withdraws its legacy guard, and a full sync tears both
   backends down first (`stop_all_guards_locked()` and `spark_runtime_->detach_all()` in
   `apply_rules()`; since #4415 the spark half detaches only the rules the push omits), so live File rules were disarmed for the episode and clearing `inert` notified
   no consumer - they stayed disarmed (enforced by neither backend, recorded in
   `unsupported_rules_`) until the next reconcile or an agent restart. The fix adds an additive
   `boot_inert` field to `SparkMechanismStats` (see (2) below) and moves Guardian's capability
   filter onto `!boot_inert` instead of `!inert`: a mechanism mid a transient runtime-degraded
   episode now stays in the capability set, so it Arms (not Unsupported) and the runtime's own
   `subscription_establishment()` overlay (already reading the union `inert`, untouched by this
   fix) reports `coverage == None` for the episode's duration and recovers on the mechanism's next
   successful pass with no push or restart needed. A Registry sweeper flip has the same shape and
   the same fix (predates #4658, R5.7 (b)). The flip-gate risk-accept register entry
   (`docs/spark-flip-gate.md` section 5) is closed, not deleted.
2. `inert` is a polled bit, not an event. Read it through `stats_by_type()`: it is not latched,
   nothing announces a flip or a clear, and a heartbeat only sees an episode it happens to sample.
   `SparkMechanismStats` now DOES tell a boot-time inert (`start()` could not bind its OS facility,
   so every `watch()` is refused) apart from a runtime one (watches are accepted but cannot be
   served properly until a pass succeeds; while the Registry sweeper is failing, each already armed
   watch can report at most one further change until a sweep pass re-arms it) - told apart via the
   additive `boot_inert` field (#4685), which is
   TRUE only for the boot-time case. `inert` itself is unchanged: still the polled union both
   `emit_spark_heartbeat_tags` (the CSV) and `subscription_establishment()`'s coverage overlay read,
   since either kind of gap means "not currently serviceable" for their purposes; only Guardian's
   own capability filter narrows to `!boot_inert`.
   Since #8985 the Service mechanisms add runtime causes to that union, each with its
   own field (`worker_dead`, `backend_down` on Linux only, `stalled`); none sets `boot_inert`. `stalled` is an
   active-interval measurement (one pass of the poll or SCM thread past 180 s), not proof of a deadlock.
   Since #8985 Stage 2 the File worker adds `stalled` too (one pass of its thread, its tail, or a wait of
   that thread for the mechanism's lock, past the same 180 s); it is the third, derived cause beside
   `boot_inert_` and `degraded_` and has no writer in the pass-outcome code, so a recovery pass neither sets
   nor clears it. `worker_dead` and `backend_down` stay false for File.
3. File and Registry differ:
   - Retry wake. File's wake IS its retry: an open episode always has a retry scheduled, at the
     backoff deadline or at once if that deadline has already passed, so an otherwise idle worker
     still retries. Registry waits out its backoff, then re-derives its next wake from the
     obligations then due (`next_wake_locked()`, whose idle ceiling is one hour).
   - Deadline stamp. File stamps the deadline in `note_pass_outcome_locked()`, before the pass's
     off-lock tail (the log line and `FilePassWork` destruction), so it can already be stale when
     the wait is computed; `wait_timeout_locked()` treats a passed deadline as retry-due-now.
     Registry starts its backoff wait after its tail (since #4704 the same tail as File's: the
     pass-outcome line, then `SweepWork` destruction).
   - Completion passes. A File pass run for a real IOCP completion counts toward the three
     failures and is never throttled or absorbed; a successful one ends the episode.
   - Clearing `degraded_`. File clears it on the first successful pass with no equivalent of
     Registry's `if (core_)` check (Registry clears it only while its thread pool exists). The
     File worker is the only writer of `degraded_` while it runs (`boot_inert_` is written only
     by `start()`, #4685), so a recovery pass cannot clear a boot-time `boot_inert_`.
4. Latency and limits, at the default 50 ms cadence:
   - `inert` flips after three consecutive failed passes, about 150 ms of backoff (50 ms, then
     100 ms) after the first failure, and clears at the next successful pass. After the cause is
     removed a quiet directory waits for the current backoff deadline, up to the 30 s cap; a real
     notification in any watched directory runs a pass at once.
   - A `watch()`/`unwatch()` control wake is absorbed until the deadline, but `watch()` does its
     work inline: a directory that resolves within `kFileCallerWaitBudget` (50 ms) has its
     directory read armed before `watch()` returns. What waits for a pass is that watch's
     establishment report and its health and Fault edges, a probe that outlives the budget, and a
     Deferred watch.
   - The `worker pass failed (consecutive #1)` and `recovered` lines are logged on every episode;
     the 1, 2, 4, 8 gate bounds only an unbroken one, so intermittent failure while directories
     churn is not rate-limited across episodes (#4686).
   - Only an exception that ESCAPES a pass counts: a throwing emit or fault sink is caught inside
     the pass, counted in `emit_failed`/`fault_failed`, and does not count toward the three.
   - Known limit: a retry pass that finds nothing due counts as a SUCCESS (it clears the failure
     count, the backoff and `inert`) even when the cause persists, for example when an admission
     attempt escalated past the deadline, or an unrelated real completion succeeds between
     failures. An alternating failure/success pattern therefore never flips `inert`. Movement of
     `pass_failed`, not `inert`, is the complete failure detector, and the #4606 harness must
     read it.
   - Known limit: a blocked or slow log sink delays the agent's log lines and, past the queue
     bound, loses them; it does not stall the mechanism's own worker thread (read from the code,
     not measured on the File worker or the Registry sweeper). Since #4666 PR-2 the
     agent's default spdlog logger is an asynchronous hand-off (`LogHandoff`,
     `agents/core/src/log_handoff.cpp`: one `spdlog::async_logger` with `overrun_oldest`, a queue
     of `kLogQueueCapacity` = 8192 messages and one writer thread; `main.cpp` installs it before
     the agent is run). The spark translation units are compiled into the agent core library and
     log through that default logger, so a `spdlog::` call there formats the line, queues it and
     returns without waiting for sink I/O or for queue space (`flush_on(warn)` flushes on the
     writer thread). What a blocked sink does stall is the writer thread, and so the agent's log
     output, and the log teardown at shutdown, which is bounded by `kLogTeardownGrace` (2 s) and
     ends in `hard_exit(5)`. Nothing in the shipped agent reads the stall or discard counters
     (`StallObservableSink`, `overrun_total()`). Since #4704 the two mechanisms share one shape
     for their pass-outcome lines (`pass failed`, `failing persistently`, `pass recovered`): each
     is written OFF `mu_`, after the pass's bookkeeping has released the lock (File:
     `log_pass_outcome()` in `spark_file.cpp`; Registry: its own `PassOutcome` /
     `log_pass_outcome()` in `spark_registry.cpp`). Before #4704 those three Registry lines ran
     while `mu_` was held, so with a synchronous logger a stalled sink there would also have
     stalled every other `mu_` caller (`arm()`, `disarm()`, `apply_test_controls()`); the fix
     mirrored File's shape, not a shared async primitive (ruled 2026-09-24). Registry's per-key
     `warn` lines (`fail_backend_locked()`, `resolve_probe_locked()`, `park_lost_locked()`) are
     still written under `mu_` and are tracked as #4999 (amended post-filing to correct a stale
     citation and add `publish_locked()`'s own two sites, 5 total); File's analogous per-key sites
     (e.g. `defer_backend_retry_locked()`/`fail_backend_locked()` reached from
     `watch_incarnation()`) are tracked as #5002. With the hand-off in place those lines cost
     formatting and a queue push under the lock, not sink I/O. Both issues were still open on
     2026-11-29; whether their per-site change is still wanted is to be re-checked on them.
5. The `pass_failed`, `pass_failures_consecutive` and `pass_backoff_ms` counters are readable only
   through the test seam (`file_debug_counters_for_test`, Windows only). The operator-visible
   signals are the log lines `spark_file: worker pass failed (consecutive #N) - retrying in M ms`,
   `spark_file: worker failing persistently - file sparks reported inert until a pass succeeds`
   and `spark_file: worker pass recovered after N failure(s)`, and the exclusion of `file` from
   `yuzu.spark_mechs`. The fleet series STILL cannot tell a boot-time inert from a runtime one even
   after #4685: `boot_inert` is agent-local only (Guardian's own in-process capability filter),
   never serialised onto the wire or into the heartbeat - this fix does not give fleet telemetry a
   way to distinguish startup refusal from runtime degradation (#8987; see the
   #2084 status note under Inert-mechanism distinguishability). A per-OS, per-mechanism alert is
   an F14 precondition: it needs a `for:` hold of at least two heartbeats so a self-clearing
   episode does not fire it, a paging alert wants at least 10 minutes, tuned on fleet data, and it
   compares `_reporting` with the one mechanism's series, not the sum over mechanisms (see
   `docs/user-manual/metrics.md`). **Shipped for Windows File and Registry (#2084):**
   `YuzuSparkFileMechanismInert` and `YuzuSparkRegistryMechanismInert` (group
   `yuzu-fleet-spark-mechanism`), each against its one series with `for: 10m`. Against the
   requirement above: they are severity warning, not paging; their threshold and hold are not
   tuned on fleet data; and they cover neither Service nor another operating system (the Service
   mechanism gained its own Windows and Linux rules on 2026-12-14, #8988, see the entry at the top;
   macOS has no mechanism). Owner
   ruling (Dave, 2026-11-29): the untuned threshold, window and hold and the missing Service,
   Linux and macOS alerts are tracked in one ordinary follow-up issue (#8988),
   which does not block the flip. Their
   limits are in `docs/user-manual/guaranteed-state.md` ("Diagnosing an inert File worker or
   Registry sweeper (Windows)"). Issue #2084 also asked for the comparison to apply only while
   `yuzu_fleet_spark_unsupported{os,mechanism}` is above zero. That condition is not
   implemented: rules are classified unsupported only when an agent has `prefer_spark` enabled,
   which no production agent does, so a rule carrying the condition could not fire; and a
   runtime-degraded File worker or Registry sweeper lands no rule there (#4685), so the
   condition would hide those episodes. **Owner ruling (Dave, 2026-11-28):** the warning severity
   and leaving that condition out are accepted as satisfying this flip precondition for the
   per-mechanism alert. The ruling was conditional on a live firing, run the same day: it
   succeeded for the File alert, and the Registry alert reached pending only (what it covered is
   in the runbook section named above). The ruling covers this alert precondition only.
   **Owner ruling (Dave, 2026-11-29):** the liveness remainder of #2084, a dead or wedged Spark
   worker that is not reported (#8985), still blocks the `prefer_spark` flip:
   it must be resolved or explicitly accepted before the flip.
   **Status (2026-12-02, #8985, Service mechanisms on Linux and Windows).** The Service mechanism now leaves
   `yuzu.spark_mechs` while its worker thread is dead (the Linux poll thread, the Windows SCM thread;
   until the agent restarts), its system bus is lost and no reconnect has yet passed (Linux only: the
   reopen connected, the bus answered the bus-level owner probe with an owner for systemd1 and the re-arm
   pass saw no transport failure), or one pass has run past 180 s. A bus with no systemd1 owner, at the
   worker's first check or later, is the same bus-lost cause (the ruling of 2026-12-03 as revised on
   2026-12-04, see the entries at the top): the mechanism is not boot-inert, so Guardian does not
   reclassify its rules Unsupported. `YuzuSparkServiceMechanismInertWindows` and
   `YuzuSparkServiceMechanismInertLinux` read the Service series (#8988); the Linux rule also counts
   every agent with no systemd system bus. A brief single-agent episode can be missed by one-minute
   sampling, a flapping worker or bus restarts the hold on each healthy sample, and the alert hold
   applies to the fleet deficit, not to one endpoint.
   Accepted limits: a worker that wedges while parked in its idle wait is not detected;
   the wire carries no cause, so the fleet series cannot tell dead from stalled from bus-lost
   (#8987); a dead Service worker is log-only for Guardian (the rule stays supported while `watch()`
   refuses, and where a refused arm lands is a flip-time check); on Windows (and, unverified, macOS) a
   pass in flight across a long suspend can read stalled on wake, because the steady clock is taken to count
   sleep there (an owner premise, not measured), and on Linux a non-suspend pause past the deadline can do the same; forced native thread termination is not proven covered. This change does not resolve the
   remainder for any other mechanism.
   **Status (2026-12-04, #8985 Stage 2, the File mechanism on Windows).** The File mechanism now leaves
   `yuzu.spark_mechs` while one pass of its worker thread, the pass's tail after it releases the lock, or a
   wait of that thread for the mechanism's lock has lasted longer than 180 s. A stalled worker is inert but
   not boot-inert, so Guardian still treats it as armable (a rule is not reclassified Unsupported); if the
   mechanism's lock is held across the stalled interval, by the worker's own pass or by a caller thread
   the worker is waiting on, `watch()` waits for the lock rather than failing, neither refused nor
   completed until the lock is released.
   At the Guardian layer (dormant while `prefer_spark_` is false) a lock-held stall is not seen as a
   refused arm: the engine's arm is the non-waiting attach, so the backend call runs on a detached
   runtime worker, and a claim unresolved after `backend_op_deadline` (5 s by default) is abandoned
   as Wedged on the next heartbeat maintenance tick (counted as a failed resolution, the generation
   held and not acknowledged, identical re-pushes Suppressed for a bounded number of decisions; a
   forced Reapply does not unstick it). The claim is released only when the blocked worker returns,
   a late success being adopted and a late failure re-armed on the next push, and the blocked worker
   holds the engine's per-type mechanism-operations mutex (`spark_engine.cpp`), so other File arms
   and disarms queue behind it. This is read from the code and comments and was not measured with a
   stalled worker.
   The state clears by itself when the pass ends, and the worker then logs one warning-level line, unless the agent is stopping (`spark_file: worker ran
   one pass for N ms (stall deadline M ms): the file mechanism read inert from the deadline until the pass
   ended`). Nothing is logged at onset, so a stall that never ends shows only as `file` missing with no
   start error and no `worker pass failed` lines; only an agent restart clears it, and a stop waits for the
   stuck worker with no bound of its own, so that stop is ended by the 20 s `ShutdownDeadlineGuard` (exit
   code 4), not completed cleanly. `YuzuSparkFileMechanismInert`
   reads the deficit of the `file` series whatever the cause, so it can fire for a stall after its 10
   minute hold with no rule change. The File worker has no death path to report: it leaves its loop only
   when stopped. A listed `file` means the mechanism registered, bound its OS facility at start and is not
   in a failed-pass episode, and its worker has not been seen inside one pass longer than 180 s; it is not
   proof the worker is serving. Two known cases read as listed although the worker is not making progress:
   a worker deaf in its idle wait (owner ruling 67) and a worker whose passes keep completing but starve
   an obligation (the pulse measures an interval, not progress, so repeated passes just under the deadline,
   or a storm of short passes, never read stalled; spark_worker_pulse.hpp states this). Accepted limits
   (owner rulings): a worker that dies or wedges while parked in its idle wait
   is not detected, nor is a hung operating system call on the detached probe, verify or re-arm lanes; the
   wire carries no cause (#8987); on Windows a pass in flight across a long suspend can read stalled on
   wake, because the steady clock is taken to count sleep there; forced native thread termination is not
   proven covered. The Registry sweeper still has no hang detection, so the liveness remainder is not
   resolved for it.

**R5.7 as implemented (rung 9c PR-6 item 2, 2026-09-19)**: the re-measurement this section
calls for is built and run. T2 is a new runtime-side log line at the LAST statement of
`GuardianSparkRuntime::commit_new_generation_locked()` - never
`subscription_establishment()` (that channel still has zero production callers) and never
`SparkEngine`'s own "armed" log (fires before the OS watch call even runs, exactly as this
section already says not to use it). Membership across repeated `#3990` diagnostic full_syncs
is decided by an explicit APPLICATION FENCE, not by timestamp order: `detach_all()` stamps a
monotonic `detach_epoch_` (bumped first, before any of its own mutation) and logs it in a new
`Guardian spark: detach_all complete (epoch=, incarnation_floor=, ...)` line as its LAST
statement; every T2 line then carries that epoch, so a stale in-flight commit from a PREVIOUS
full_sync (which can land between the new `full_sync cleared` line (now `full_sync removed N prior rule(s) absent from the push`, logged only when a row was removed) and `detach_all()` (`detach_rules_except()` since #4415, same body and same log line), since
both run under `registry_mu_`, not the engine's own `mtx_`) is rejected by epoch identity
rather than by an insufficient timestamp check - a real gap an Astra adversarial review found
in this item's own first design round, before implementation. `--spark-disable` never
constructs `spark_runtime_` at all (`wire_spark_engine()`'s `spark_disabled_by_config` branch
returns before that point) - legacy needs no fence in the first place, since its arms are
synchronous on the same thread as T0/T1. Result: Phase B (baseline re-deploy) reached a
pre-registered PASS on the current NonWaiting attach model; Phase B2 (bare rule-create,
`#3990`'s own literal shape) is FAIL-RELIABILITY - a genuine spark arm failure on repeat 3
(`applied=61, failed=1`, one rule) was initially misclassified as an instrument-invalid void by
a driver bug (`/adversarial-review` found and fixed same-session; see the run doc's own
"Correction" note under its Phase B2 section) and, once corrected, breaks the reliability gate
outright regardless of the separate 2/3 floor miss. Full detail: `docs/spark-rebuild-baselines/
3990-fullsync-blackout-run.md`'s own "R5.7 T2 re-run results" section; `docs/spark-flip-gate.md`'s
`#3990` entry for the flip-gate framing.

## 7.7b split — pre-cutover hardening (settled 2026-07-18)

7.7b was first planned as one PR folding the #2237 send-path items and #2238 test
seams into the flip. Three independent reviews — Sol/Codex (opine), Claude
(adjudication, every claim verified against code), and Fable (advisor) — converged on:
**the flip is unsafe in one PR; split into an inert-hardening PR-1 and a thin-cutover
PR-2, with the `prefer_spark` flip as the last commit either way.** Every finding below
was verified against the worktree at `origin/dev` (b09cdd19).

**"Inert" is placement-inert, not behaviour-inert.** PR-1 changes *no* detection or
enforcement *placement* (`prefer_spark` stays false), but it is not a no-op: the shared
builder refactors the live legacy emit path (`guardian_engine.cpp:500`), the
`apply_rules` firewall changes live per-push failure semantics (`guardian_engine.cpp:326`),
and the telemetry ships new heartbeat tags every beat. State this in the PR so a gate
reviews it as a live-path change, not a rubber-stamp of a false "inert" premise.

### The cutover-blocking finding (Fable M1): `guard.unhealthy` re-emission flood

The read-failure path calls `unhealthy()` **unconditionally** on every `!read.known`
(`guardian_rule_eval.cpp:63/111/132`) — there is **no into-unknown edge guard**; only
*recovery* is edge-forced (`pack()`'s `recovered` bit). `build_entries` then pushes a
**fresh-`event_id`** health entry on every `Unhealthy` (`GuardianSparkRuntime::build_entries`, `guardian_spark_runtime.cpp`).
An unhealthy rule stays in `pending_initial` (`:357`), which the priority lane re-sweeps
every ~5 s (`ConvergenceScheduler::Config::priority_poll_ms`, default 5000 - the
`guardian_convergence_scheduler.hpp:60` line-ref this paragraph originally cited has
since drifted; cite the symbol, not a line number, for exactly this reason). Net: one
mundane unreadable target (ACL-denied file, missing hive path) emits **~17 k
`guard.unhealthy`/day/rule/agent**, each its own server-side insert transaction. Legacy
has no health stream, so this traffic class switches on **at the flip** — a self-inflicted
fleet ingest DoS. **The `guardian_rule_eval.cpp:15` comment "edge-triggered
guard.unhealthy" is false.** Fix (send-path, flag-gated inert → PR-1, flip unsafe
without it): transition-edge health emission (emit on the false→true unknown edge + a
slow periodic refresh only) + evict never-Known rules from the 5 s priority lane to
their normal lane cadence.

**SUPERSEDED 2026-08-18 (F11, #2298) - the fix above has since shipped, in two parts,
and the ~17k/day figure is the PRE-fix number.** Transition-edge emission shipped first
(`b30e93cfd`, 2026-07-20, "edge-guard into-unknown to stop unhealthy-event flood") -
this alone removed the per-sweep flood this paragraph describes; every committed
repeat-Unknown became silent (edge-only, `unhealthy_suppressed_`) rather than a
fresh-`event_id` re-emission on every ~5s sweep. F5 (PR #3005, merged 2026-08-11) then
*added back* a deliberate, bounded, nonzero steady state on top of edge-only silence:
`errored_refresh_ms` (default 300s) re-emits a stale-but-still-errored rule so a
lost/coalesced edge cannot leave the server's view stale forever, and
`pending_demote_sweeps`/`pending_demote_ms` evict a never-Known rule off the 5s
priority lane onto its normal type-lane cadence - exactly the mechanism this
paragraph's "Fix" bullet called for. **F5 did not reduce the ~17k/day figure - edge
emission already had, to zero steady-state wire traffic; F5 set the new nonzero
ceiling on top of that silence, by design (a lost-edge backstop, not free).** The
measured ceiling (fake-clock Catch2 cases at production Config defaults,
`tests/unit/test_guardian_spark_runtime.cpp`, "F11 flood: ..." - see
`docs/spark-rebuild-baselines/f11-flood-measurement-run.md` for the full derivation and
a live-rig confirmation): **1 edge + 288 refreshes/day/rule/agent** on a 60s-cadence
lane (service/registry - refresh recurs exactly every `errored_refresh_ms`, first
landing at t=300s post-edge), **1 edge + 180 refreshes/day/rule/agent** on the 600s
file lane, accounting for the scheduler's default +/-20% jitter (every post-demotion
sweep refreshes, since even the jitter-minimum 480s spacing already exceeds the 300s
floor; 144/day is the exact-no-jitter figure, 180/day is the true production ceiling
- corrected 2026-08-18 after an adversarial review caught the original doc's false
"jitter never shortens a sweep" claim). Both corrected figures are roughly 60-95x
below the pre-fix ~17k/day this paragraph documents.

**M1's fix covers the health (Unknown) stream only.** This paragraph's flood analysis and
fix scope never mention the Known/drift path - `guardian_emit_decider.hpp`'s `decide_emit`
has no equivalent terminal-state dedup on the Drift branch, so a persistently-drifted rule
still re-emits `drift.detected` on every convergence sweep (no fix landed for it here).
Tracked as delta-registry row D3 and issue #3388 (F12, #3386) - ruled 2026-08-23 (interim
fix: a sweep-cadence-aware debounce default), fix drafted but not yet merged; see D3's
own Ruling cell for the current state.

**Landed (PARTIAL) 2026-07-20, commit `b30e93cf`:** the **transition-edge emission** + a
**counted, sparse-heartbeat suppression signal** (`yuzu.guardian_unhealthy_suppressed`) shipped.

**Landed (F5, #2298):** (a) the **slow periodic refresh** - `GuardianSparkRuntime::Config::
errored_refresh_ms` (default 300 000 ms; 0 disables) re-emits `guard.unhealthy` for a still-
errored rule at that cadence, carrying the CURRENT read-error detail (not the stale first-
episode string), counted on its own `yuzu.guardian_unhealthy_refreshed` heartbeat tag - so a
lost/coalesced edge can no longer leave the server's errored view stale forever
(unhappy-path UP-1/2/4/11 closed); and (b) the **priority-lane eviction** -
`pending_demote_sweeps`/`pending_demote_ms` (defaults 12 sweeps / 120 000 ms) demote a
still-pending-initial rule off the 5 s priority lane to its normal type-lane cadence
(service/registry ~60 s, file ~600 s) once EITHER threshold is crossed on a
Convergence-reason Unknown READ (committed or outbox-rejected; the elapsed-time arm is
checked on every Unknown pass regardless of reason or enqueue outcome - #2992), counted
on `yuzu.guardian_priority_demoted` - closing the *read* flood (UP-6) the edge-only fix
left open. Demotion is per-rule, not per-key (a key with a
mixed demoted/non-demoted pending set still pays the read cost via its non-demoted sibling);
the demoted rule keeps converging (and keeps re-arming errored_refresh_ms) at the slower
cadence, so (a) backstops (b)'s resulting wire staleness. Both land in
`guardian_spark_runtime.{hpp,cpp}` only - zero scheduler code change (the scheduler's
existing type-lane sweeps already re-drive a demoted key's `evaluate_key`).

**Update 2026-11-24 (#5718): the 5 s priority lane also serves keys owed a forced verdict.**
The statements above that the lane serves pending-initial rules only describe the lane before
this change. `ConvergenceScheduler::sweep_pending_initial` now works the union of
`keys_with_pending_initial()` and `keys_with_forced_verdict()` (keys holding a rule that a
census resync marked and whose verdict has not been sent yet), each key once, so a key that is
in both is evaluated once. A forced pass that the outbox rejects defers its request and the key
leaves the forced list, so a full outbox costs one read per request, not one per sweep. Each key
has its own firewall: one key whose pass throws is counted in `yuzu.guardian_sweep_exceptions`
and skipped for that sweep, and the keys behind it are still served (before, one throwing key
ended the whole sweep). The forced keys are read one after another before the lane's other
checks (subscription revalidation, retained-disarm and parked-arm redrives), so a large resync
delays those checks by the total time of the reads (read from the code, not measured).

Still OPEN and still gating the `prefer_spark` flip (folded into #2298 gate 6):
(c) **DONE (F6).** The **server-side rollup/consumer** for the suppression/refresh/demotion
tags now exists two ways: an unlabelled fleet-sum gauge family (`yuzu_fleet_guardian_unhealthy_
suppressed`/`_refreshed`/`_priority_demoted`, `guardian_health_fleet_tags.hpp`, mirroring the
guardian-journal pattern), and `/status.errored_rules` / `/status/{agent_id}.errored_rules` are
now real, derived from the `guardian_agent_rule_status` census (the same no-TTL current-state
view the dashboard reads) rather than the former hardcoded placeholder `0`. `compliant_rules`/
`drifted_rules` remain placeholder `0` - full status ingest (`action=="status"`) is a separate,
later rung. **(d) the four-artefact egress for
`arm_race_unwatch_failures_total` AND `disarm_unwatch_failures_total` (#2270)** - both heartbeat
tags ship and both keys are registered in `spark_fleet_tags.hpp`, but no rollup consumes either,
there is no `docs/user-manual/metrics.md` row and no alert rule, and no REST route or dashboard
renders raw `status_tags` - so an orphaned OS watch is not fleet-detectable and is not per-device
queryable either; the value reaches the server and is read by nothing. Same class as (c) and same
reason it matters: the residual either counter reports is a leaked watch in the agent's sole
detection primitive, and reclamation is mechanism-dependent, not simply OS-dependent - a File
watch (Windows-only mechanism) is never reclaimed short of a process restart, so for that
mechanism the cost is permanent and cumulative rather than self-healing; a Service watch (Linux or
Windows) is reclaimed the next time `stop()` runs; a Registry watch (Windows-only mechanism)
cannot fail this way at all. The census edge-record still depends
on the sole production `attach_rule` hardcoding `emit_compliant_edge=true` - do NOT sever that.

### PR-1 hardening items (commit order 1→2→3→4→7→5→6→9→8)

1. **Shared drift-event builder.** Extract `apply_drift_to_event`; legacy build at
   `guardian_engine.cpp:500`, spark at `guardian_spark_send.cpp:43` — extract, not just
   a cross-check test (a cross-check leaves two drifting impls).
2. **OutboxEntry guard_type/rule_name for Health/Lifecycle** (empty today,
   `guardian_spark_send.cpp:76`).
3. **attach_rule + live `apply_rules` exception firewall (Fable M3 — harder than #2237
   item 2).** `index_->add()` runs *before* `rollback.fn` is assigned
   (`guardian_spark_runtime.cpp:108` vs `:129`); a **throwing** `arm()` leaves a ghost
   `by_rule_` entry → the next sibling attach's `keys_.at(key)` throws `out_of_range`
   (`:143`) through the un-firewalled `apply_rules`. And `SparkKeyRuleIndex::add`'s
   emplace-throw (`spark_key_rule_index.hpp:92`) leaves an *empty set* → a false 0→1
   edge on the next add → double-arm → **untracked live subscription leak on a success
   path**. Requires a strong-guarantee/noexcept `SparkKeyRuleIndex::add` + fault
   injection of a throwing `arm()`; wrapping callers is not enough.
4. **Drain-without-lock.** `GuardianSparkRuntime::drain()` holds `outbox_mu_`
   (`:441`) across `send_guardian_outbox_entry`'s synchronous gRPC `Write()`
   (`agent.cpp:2700`); the stall cascade is `Write` → `outbox_mu_` → `evaluate_key`
   commit under `registry_mu_` → `apply_rules` under engine `mtx_` → heartbeat/status.
   Restructure to peek/copy → unlock → send → conditional-remove by `event_id` alone
   (globally unique per enqueue — `agent_id`+boot-nonce+`rule_id`+ms+seq — so it pins the
   exact sent node with no separate generation check; as implemented, `pop_front_if`).
   Sub-contracts: `drain_once()` is public/off-thread-callable → keep a drain-in-progress
   guard; the lifecycle log has no index (`guardian_outbox.hpp:294`) → conditional-remove
   needs a front-`event_id` check; a coalesce during the unlocked send replaces the node
   with a new `event_id` (`:151`) → remove-by-`event_id` handles it, write the test.
   **Drain order fix (M6):** send lifecycle *before* compliance (currently `:443-444`
   sends compliance first) so a rule's "armed" audit entry never arrives after its first
   drift event.
5. **Two-count executor + physical-orphan ceiling (Fable M4).** Before rung 9c PR-1 the
   inflight counters freed only when the worker payload was destroyed inside the thread
   trampoline (`~TicketCore`, `guardian_io_executor.hpp`), so `kMaxProcessIoWorkers=10` was a
   real physical bound; that is still true for `run()` workers, but `submit()` (R5.1) frees
   its quota slot at `fn()` return, so the physical bound on an instance is now
   `kMaxAliveIoWorkers=20` (the alive-worker ceiling below), not the quota sum. Freeing the *logical* admission slot on the run() deadline
   requires a **separate physical-orphan ceiling strictly > sum(quotas)** (else 10 wedged
   orphans re-create the exact cross-class starvation R3 eliminated) + same-key
   single-flight retained until orphan exit + an exactly-once logical-vs-physical
   decrement handshake (a double-decrement inflates quota). Pin the ceiling **value** in
   the PR description (R3's own lesson).
6. **F3 KV marker** (R4): best-effort marker persisted before `hard_exit()`, read/reported/
   cleared next boot.
7. **Lifecycle-audit durability.** `GuardianLifecycleLog` is in-memory, reject-new+count-
   on-full, never-evict (`guardian_outbox.hpp:263`), and the send drops on `Write()==true`
   (queued ≠ acked) → at-most-once + capacity-lossy + crash-lossy = **not audit-grade**.
   Compliance drift stays documented best-effort telemetry; **lifecycle
   (`guard.armed/disarmed/errored`) becomes durable**: a retention-bounded journal +
   replay on boot **and every reconnect**, leaning on the server's existing `event_id`
   idempotency (PK rollback at `guaranteed_state_store.cpp:670` absorbs replay dups;
   boot-nonce'd `event_id`s). Delete-on-`Write()==true` alone re-inherits the hole — the
   entry leaves the journal only after replay-safe confirmation. **Substrate: reuse
   `KvStore`/`kv_store.db`** (already open, WAL, Guardian writes rules there) — not a new
   file. Constraints: `get()` truncates at NUL (`kv_store.cpp:178`) → payload is JSON not
   raw proto; no txn API, each `set()` is a commit+fsync → a 500-rule `full_sync` = ~1000
   fsyncs → **batch/persist-per-push, not per-entry**; do **not** journal inside
   `enqueue_lifecycle_locked` (under `registry_mu_`+`outbox_mu_`) or it recreates the
   coupling item 4 removes — journal at the engine layer under `mtx_`.
8. **Test seams + TSan** (#2238): the re-arm-throw degrade fault hook, the prefer_spark
   thread-start introspection, and a concurrent start-drain-then-stop TSan test with the
   real `this`-capturing send callback.
9. **R4 telemetry as a producer+consumer contract**, not just agent tags: each field
   needs an agent writer + `agent_registry.cpp:1323` server parser + family-clear +
   reset-handling + bounded labels + current-vs-cumulative semantics + a writer/reader
   cross-pin test; both outbox domains reported separately; the F3 marker included. The
   `SparkFailed`-prevalence alert ships here reporting the inactive posture, and needs a
   **paired `reporting`-drop condition** (a correlated crash-loop manifests as
   `yuzu_fleet_spark_reporting` dropping, not `failed` rising, because a fast loop dies
   before heartbeating).

Also folded into PR-1: the **R2 `unsupported` terminal state + rung-8 telemetry +
reconcile-test rewrites**. Verified flag-gated inert — the whole Arm/Unsupported branch
is under `if (prefer_spark_ && Available)` (`guardian_engine.cpp:845`; the legacy
fallthrough it replaces is `:882-885`) and the reconcile tests already construct
`prefer_spark=true` (`test_guardian_engine_spark_reconcile.cpp:160`). Moving it here
pulls the largest piece of unspecified new semantics off the flip PR.

### PR-2 (thin cutover)

`prefer_spark = !cfg_.spark_disable` (`agent.cpp:~579`, R1) as the **final commit**; the
**intentional-delta registry** (R2 consequence 2 — pulled forward from rung 10 because
7.7b changes the behaviour parity classifies; **shipped ahead of the flip, F12/#3386:
`docs/spark-legacy-delta-registry.md`**); **production-order cached-KV
restart/upgrade tests** (the current fixture runs `start_local()` before
`wire_spark_engine()`, the reverse of production `agent.cpp:962` vs `990`, with an empty
KV — it masks the rehydration path); parity + resource + **3-OS/gateway** evidence
(Linux File/Service/inert-systemd; Windows File/Registry/Service + shared-watcher
refcount; macOS all-unsupported + `--spark-disable` legacy-restore; slow/stalled-`Write`;
long pre-connect/outage; reconnect-during-drain; a server-side reconnect-storm
events/sec ingest figure); and the **grep-enumerated stale-prose sweep** (`"legacy
IGuard"`/`"unaffected"`/`"remediated"` — false after the flip at `guardian_engine.cpp:264`,
`agent.cpp:934-984`, `guaranteed-state.md:344`).

### Two decisions settled 2026-07-18

- **M2 — one-legged recovery.** `event_state_from_type` maps `guard.unhealthy`→errored
  but `guard.healthy`→`nullptr` (`guaranteed_state_store.cpp:64-67`); recovery clears
  `errored` only via a paired *compliance* event, which works solely because the prod
  attach hardcodes `emit_compliant_edge=true` (`guardian_engine.cpp:861`). **Ruled:** add
  a **cross-pin test** in PR-1 that fails if any attach uses `edge=false`; the real
  server-side `guard.healthy` census mapping lands with the health surface at **rung 4**.
- **Flap detector** (design-mandated, §Kill-switch / F3 notes): **deferred to rung 11**
  alongside the `SparkFailed`-prevalence alert (both server-side fleet-signal work),
  recorded here so the deferral is explicit rather than silent.

## Consumer architecture

Guardian becomes a SparkEngine client. The seam:

- **One queued consumer.** `GuardianEngine` calls `register_consumer(name,
  handler, queue_cap)` (`SparkEngine::register_consumer`'s declaration) once at
  startup, and `arm(consumer, SparkSpec)` (`SparkEngine::arm`'s declaration) once
  per enabled rule — replacing the per-rule guard
  construction in `start_guard_for_rule_locked()`. Arming is deduped by
  `spark_key`, so two rules watching the same unit/key share one watcher.
- **Guardian keeps its meaning layer.** Everything that made a guard *Guardian's*
  — assertion evaluation, `GuardDrift`, event-debounce/`collapsed_count`,
  compliant-edge suppression, and `emit_guard_event` → `GuaranteedStateEvent`
  (event-id minting, `event_type` mapping) — moves out of the per-guard classes
  into the **consumer handler**, operating on `SparkEvent`s. The `IGuard`
  classes' pure decision logic (`service_classify_edge`, `systemd_decide_emit`,
  the File hash-compare, the Registry value-compare) is lifted verbatim; only the
  detection plumbing underneath it is replaced.
- **Event payloads.** Service `SparkEvent`s carry `ServiceSparkData{ServiceRunState}`
  (`spark.hpp:189/199`) — the consumer reads run-state directly. File and Registry
  events are `std::monostate`; the handler re-reads the on-box state (file hash,
  registry value) to evaluate assertions.
- **Fault channel.** `SparkFaultFn` reports (a watcher that armed then went deaf —
  bus/SCM collapse) map to the existing `guard.unhealthy` event type
  (`event_state_from_type` → census state `errored`) and to the per-rule health
  field (§Health surface). The fault callback must be **non-blocking and must
  never call Guardian's meaning layer inline** on the mechanism thread (see
  §Enforce path, #2014 corollary) — it enqueues to the consumer like any event.

### spark_key → rule index and shared-watcher lifetime

Dedup-by-`spark_key` creates a structural difference from today's one-guard-per-rule
model that the meaning layer must absorb. A `SparkEvent` carries only its `key`
(`spark.hpp:202`) — no `SubscriptionId` or rule_id reaches the handler — and N
rules with different assertions may share one watcher. The consumer therefore owns
a **`spark_key → {rule_id…}` index**, populated at `arm()` and consulted on every
event/fault delivery to resolve which assertion(s) to evaluate and which rule's
remediation to run. Shared watchers are **refcounted**: disarm/redeploy of one
rule decrements; the underlying `disarm()` fires only at zero, so disarming rule A
never blinds rule B on the same unit. (Register-of-record for UP-11 / happy-path
Issue 2.)

### Re-arm and initial-evaluation contract

Today's continuity on restart comes from each `IGuard` doing an **explicit initial
evaluate at arm time** — `guard_file.cpp` `eval_now()`, `guard_registry.cpp`
`reconcile()` — so a rule that drifted while the agent was offline is caught (and,
if enforce, remediated) the instant the guard starts, with no external trigger.
The mechanisms do **not** uniformly reproduce this, and the two failure modes are
opposite:

- **File / Registry are edge-only.** `spark_registry.cpp:197` states outright a
  registry spark "fires on a CHANGE, so there is no initial emit"; the File
  mechanism only emits from an actual `ReadDirectoryChangesW` completion. Without
  intervention a pre-existing offline drift is **invisible and unremediated until
  the next on-box change** — a silent regression from today. (happy-path Issue 1.)
- **Service re-emits initial state on every arm** (`spark.hpp:186-188`). A
  `start_local()` re-arm therefore re-fires the current run-state as a fresh edge,
  risking a **duplicate GuardDrift and a re-enforce storm on every restart**.
  (architect S1.)

Resolution — the consumer owns an explicit re-arm contract, not the mechanism.
For **every** rule, at arm time the handler runs a **synthetic initial evaluate**:
re-read on-box state (file hash / registry value; for Service the arm-time seed
event `spark.hpp:186-188` supplies it) and run the full assertion → enforce path.
The `__guardian__` cache is consulted **only** to suppress a duplicate *event
emission* / reset `collapsed_count` — it does **not** short-circuit the assertion
evaluation. This keeps Service identical to File/Registry: a rule whose cached
terminal state was itself a persistent unremediated drift (a prior enforce failed,
or the rule is observe-mode) is **still re-evaluated and re-enforced** on restart,
never silently suppressed because "the state matches the cache" (architect Gate-8).
The synthetic initial evaluate is **per-rule and unconditional** — when rule B arms
onto an already-armed shared watcher the mechanism `arm()` is a dedup no-op, but the
consumer still runs B's initial evaluate, so B's offline drift is never missed
(the engine holds the watcher refcount via `sub_keys_`/`armed_`; the consumer's
`spark_key→rule` index drives the per-rule evaluate).

**Cache-read failure is fail-closed-per-rule.** If the `__guardian__` cache is
unreadable, format-skewed, or a rule's `arm()` returns a typed rejection mid-loop,
that rule is marked `errored` (surfaced on the health surface) and re-arm continues
with the next rule — never a silent skip that leaves the rule armed-but-unevaluated,
never a whole-startup abort (UP-4). `start_local()` re-arms sparks from the same
`__guardian__` KV cache; a cross-format round-trip test gates the cutover. The
"identical continuity" property is a property of this contract, verified as a
rung-2 parity assertion — not assumed from the mechanism's edge behavior.

## Enforce path (ADR-0021 Decision 3 amendment)

**Update 2026-12-13: the built design differs from the text below.** Enforce does not
run on the queued-consumer thread and there is no enforce lane. Each evaluation of an
enforce Registry or Service rule hands a signal to `GuardianFixCoordinator`, which
holds the retry policy and writes on its own detached fixer threads (one per watched
key, 64, plus one shared overflow thread for the keys beyond that), with no class
quota and no executor deadline, so a blocking write does not block detection or the
consumer thread; it holds its own fixer thread. A signal is derived
from a live re-read, not from the queued edge: a dropped edge is picked up by the next
convergence sweep. See `guardian_fix_coordinator.hpp` and delta registry B1. The text
below is kept as the decision history.

**Once the rung-3 enforce cutover lands, all Guardian enforce runs on the queued-consumer thread, not inline** (rung 2 is observe-only — see §Kill-switch for what enforces during the rung-2 window).

Today, service remediation (`StartServiceW`/`ControlService` on Windows; systemd
is observe-only today) runs synchronously on the guard's own per-unit watch
thread — a blocking SCM/systemd call is milliseconds-class, and it only blocks
*that unit's* detection. On the shared mechanism a blocking call on the watcher
thread would stall detection for **every** unit that mechanism multiplexes — the
exact hazard tracked by **#2014** (a blocking inline consumer wedges the Windows
IOCP worker's reap loop, refusing all new file watches fleet-wide).

Decision: Guardian enforce is a **queued** consumer. The mechanism watcher emits
the edge; the Guardian consumer thread performs remediation. This resolves #2014
by policy — **no blocking inline consumers on any mechanism**, and the emit-enqueue
and `SparkFaultFn` paths are non-blocking and never re-enter the meaning layer on
a watcher thread. Latency class is unchanged or *better*: today's Windows enforce
already blocks its own detection thread under an enforce storm, whereas the queued
path keeps detection flowing while remediation drains separately. Resilience
(`ResilienceStrategy::decide`), enforce-gating, and the ACCESS_DENIED query-only
fallback are preserved in the consumer.

**Enforce is never *silently* dropped.** The queued tier drops **oldest** on
overflow (`kDefaultQueueCap=1024`) — for the *observe* stream that is acceptable
lossy telemetry, but a silently-dropped **enforce** edge is a skipped remediation,
a compliance regression versus today's never-drop per-unit thread. Guardian
separates a **bounded enforce lane** from the observe lane with a precise overflow
contract (not literally unbounded, which would risk agent-RSS OOM under an enforce
storm — the storm today's per-unit thread survives): on enforce-lane pressure the
affected rule flips to `errored` and emits a queue-drop fault (§Health) — a **loud,
operator-visible** degradation, never a silent oldest-drop. So an enforce edge is
either delivered or converted to a visible `errored`, never discarded unseen.
(UP-3, sre F1, security-guardian, unhappy-path Gate-8.)

**Per-`spark_key` FIFO delivery + bounded coalesce (enforce correctness, not
telemetry).** Edges for one `spark_key` are delivered to the consumer in FIFO
order; a burst is **coalesced to the latest terminal state per key**, never
reordered. This is load-bearing for Service: `service_classify_edge` depends on
running→stopped→running ordering, and a reordered stop-then-start under queue
pressure could re-enforce a stale run-state (the dequeue re-gate below re-checks
local deployment/enforce-arm state, not *edge recency*). Coalesce-to-latest also gives the enforce
lane something to collapse against under a storm, bounding growth. (UP-12.)

**Enforce is re-gated at dequeue, not enqueue.** An edge can sit queued while the
rule is undeployed, its Baseline un-pushed, or its scope revoked. The agent
consumer re-checks the gate **at dequeue** against an **in-memory snapshot of the
deployed-rule set** (rule_id → `enabled`/`enforcement_mode`) that the consumer
maintains, refreshed write-through on every `GuaranteedStatePush` (the push write
and the dequeue read are synchronized under the consumer's `mtx_` — the discipline
`apply_rules` already uses — but the lock is read → copy the enforce decision →
**released before** the blocking SCM/systemd call, never held across it, or a slow
remediation would head-of-line-block the very disarm push meant to stop it; the
resulting sub-ms read-to-enforce TOCTOU is the same residual window as approval
withdrawal below). **This is an
in-memory read, never a per-edge SQLite hit:** the `__guardian__` KvStore is the
durable backing for the snapshot (persisted **before** the in-memory update — the
same persist-before-arm order `apply_rules` uses, so a crash rebuilds from the
persisted set, never a stale snapshot; read once at start/re-arm for restart continuity),
never queried per dequeued edge — a synchronous DB read on the enforce-dequeue path
would, under an enforce storm, let `__guardian__` lock/disk latency throttle the
consumer and inflate `queued_dropped_total`, converting an *authorized* enforce into
a spurious "loud degradation" (sre, UP-6). A stale queued edge for a rule the
snapshot no longer shows as deployed-and-enforce-armed is dropped, never enforced.
If the snapshot cannot be built at start/re-arm (corrupt/format-skewed `__guardian__`),
the affected rule fails **closed** — marked `errored`, never enforced off a stale or
absent snapshot, never silently skipped (UP-4, mirroring the arm-time posture above).

The server-side gates — `deployed_member_rule_ids()` (deployed snapshot),
`dangerous_enforce_in_spec`, and the Decision-9 digest-bound approval — are validated
**at push time on the server** (all three symbols are server-only; `agents/` links
none of them), and their result is what the pushed rule set encodes. **Approval
withdrawn *after* the last push** reaches the agent only via a fresh
`GuaranteedStatePush` that disarms the rule (server-mediated) — the pushed
`GuaranteedStateRule` carries no approval digest (its integrity fields are
`enforcement_mode` + a *deferred* `signature` only), so the agent **cannot** re-check
post-push approval-withdrawal at dequeue without a new proto field. **Trigger
contract (LOAD-BEARING, rung 3):** because `Push` is a human-gated step distinct from
`Write` (Baseline model), withdrawal is NOT auto-propagated — the enforce-cutover rung
MUST make approval-withdrawal *enqueue* a disarm push that **reconciles the agent's
armed set + snapshot** — today only a `full_sync` reconciles (it calls
`stop_all_guards_locked()` then re-arms); a *delta* `enabled=false` currently
persists the rule but `apply_rules`→`start_guard_for_rule_locked` re-arms it
unconditionally (no `enabled()` gate on the delta path), so the `enabled=false`
route needs a **new per-rule teardown-on-delta in `apply_rules`** at this rung.
Either way it must not merely re-gate
future dequeues (a rule with a live watcher but no queued edge would otherwise enforce
on its next drift). Until that lands, the residual window (a de-authorized rule keeps
enforcing until the next push/reconcile) is the **same window today's per-rule
`IGuard` already has** — not a Stage-2 regression — but unbounded absent the
disarm-on-withdrawal contract. The permanent close (an on-agent, dequeue-time approval
check) needs the deferred approval-digest proto field, tracked as a Guardian-wide
follow-up issue; adding it now is **out of scope for Stage 2** — the wire stays
byte-compatible (§Scope). (security-guardian, architect, compliance, unhappy-path
UP-1/2/13.)

**ADR-0021 Decision 3 wording** described the inline tier as the home of Guardian
enforce with a "µs-bounded" guarantee. As shipped (spark.hpp header, owner
decision 2026-07-06, #1938) the tier is **median-µs, not hard-bounded**, and
Stage-2 enforce is **not** an inline occupant. The amendment restates the inline
tier as **reserved for future genuinely-µs enforce**, admitted only behind the
narrow enforce-capability handler signature (no dispatcher, no plugin host — a
plugin call is a compile error, per Decision 3) *and* watchdog-histogram evidence
that a given enforce action stays inside budget. Registry write-back is the
plausible first candidate; it is **not** promoted in Stage 2.

Pre-Stage-3 dependency, **UPDATED 2026-09-13**: File's `watch()` blocking for its OS-call
duration under the ops lock is now closed (PR-B2, landed). Service's SCM open/notify running
head-of-line on its worker is now PARTIALLY closed (**PR-B3, merged 2026-09-12 as PR #4302**,
`OpenServiceW` isolated onto a probe-only lane; `NotifyServiceStatusChangeW`'s registration
stays on the mechanism thread by Win32 thread-affinity requirement, an accepted residual)
(`mech_ops_mu_by_type_`'s member comment, corrected in PR-B1; the earlier
"entirely UNCHARACTERISED" wording is superseded for all three mechanisms now, whose
establishment latencies are measured in
`docs/spark-rebuild-baselines/stage2-watch-establish-latency.md`, including the PR-B3 addendum's
end-to-end Service figures - ~65ms arm-to-first-observed-state, dominated by
`kServicePollCadence`, not OS call cost); #2011's per-mechanism-type lock (rung 0) removes only
*cross-mechanism* coupling. Gate rung 3 satisfied - PR-B3 landed 2026-09-12 (the measured
ceiling this paragraph asked for now exists for all three mechanisms). (architect S4.)

**#2233 item 3 (landed)** bounds the wall-clock a *caller* of `GuardianSparkRuntime`
waits for one File/Registry/Service arm/disarm - a dedicated `GuardianIoExecutor`
instance runs the actual backend call off `registry_mu_`, bounded by
`Config::backend_op_deadline` (5s default) - up to 2x that on a same-key redeploy
of an already-armed rule (the prior generation's disarm and the new arm run
sequentially, each individually bounded, not concurrently). `GuardianEngine::apply_rules()` and
`GuardianEngine::stop()` no longer wedge on a hung watch; a hung watch degrades to
one rule left un-armed and retried, while every other rule and shutdown proceed.
This does **not** restructure `mech_ops_mu_by_type_` itself: a hung SCM/Registry
call inside `backend_->arm()` can still block a sibling arm/disarm of the SAME
mechanism type at the `SparkEngine` layer until this caller's own deadline elapses.
The Pre-Stage-3 dependency above is otherwise unchanged by this landing.

**#3816 (landed)**: item 3's bounded-wait deadline left a residual - a backend arm
that succeeds just after its caller gives up can mint a live subscription nothing
tracks. `GuardianIoExecutor::run()` now delivers every result `fn()` returns
normally exactly once, to either the caller's return value or an
`on_abandoned(T&&)` callback (a thrown `fn()`/`WorkerThrew` has no `T` to
deliver and correctly reaches neither), so
`GuardianSparkRuntime`'s arm consumer can disarm a late success instead of leaking
it; the state reader needs no callback (a late read is wasted work, nothing
escapes). See `docs/spark-flip-gate.md` §3 row 3.

**#2012/#3840 PR-B1 (landed, Registry only)**: the Registry mechanism's `watch()` now
reserves under its own lock, runs the key open / notify / nearest-ancestor walk on a
detached F3-counted worker, waits at most `kRegCallerWaitBudget` (50 ms) on the
control path and otherwise publishes the probe to the mechanism's own sweeper thread;
`unwatch()` hands the blocking callback drain to a detached worker and returns in
microseconds. The per-type lock hold for Registry is therefore bounded by that budget,
which also removes the #4181 same-type reentrant disarm deadlock on the Registry path
(the issue stays open pending File/Service confirmation - both now confirmed clean, see
the PR-B3 entry below, but #4181 itself closes at merge, not here). Costs recorded in
`docs/spark-legacy-delta-registry.md` D12: a consumed Target-mode notification is two
emit submissions (immediate + synthetic on re-arm commit), an establishment that misses
the 50 ms health grace produces a Faulted/Recovered pair, and an Ancestor->Target
appearance is emitted at commit rather than inline. File (PR-B2) and Service (PR-B3)
remain the open half of this dependency.

**#2012/#3840 PR-B2 (landed, File added)**: the File mechanism's `watch()` now follows
the same shape as Registry above - reserves under its own lock, runs the discovery
probe (target open / nearest-ancestor walk) on a detached F3-counted worker, waits at
most `kFileCallerWaitBudget` (50 ms) on the control path and otherwise publishes the
probe to the mechanism's own IOCP-driven sweeper. `unwatch()` was already O(1) (no
blocking callback drain to hand off, unlike Registry). The #4181 same-type reentrant
disarm deadlock is closed on the File path; Service (PR-B3, below - merged 2026-09-12,
closing #4181 itself) was the last piece needed. Costs mirror Registry's: a consumed target completion
is covered by a synthetic resync fire rather than redelivering the lost notification, a
shared ancestor's fan-out uses whole-batch retry (never per-key debt, Dave's decision #4),
and an Ancestor->Target appearance is emitted via the same commit-time resync path.

**#2012/#3840 PR-B3 (merged 2026-09-12 as PR #4302, Service added, closes the series)**: Service's
`watch()`/`unwatch()` needed no restructuring - unlike Registry and File, they were
already O(1) queue pushes before this series (confirmed by direct code read and by
`spark_mechanism.hpp`'s own mechanism-contract comment; #3840's issue text, originally
wrong about this, has been corrected in place). The actual gap: `OpenServiceW`
establishment ran head-of-line on Service's single dedicated mechanism thread, delaying
every *other* watched service's establishment, retries, and APC dispatch while one was
in flight - a stall on that shared worker thread, not on the engine-wide per-type lock
Registry/File had. PR-B3 isolates `OpenServiceW` onto a probe-only `SparkDetachedLane`,
mirroring Registry's probe half. **Deliberately no drain-lane twin**: the design
rationale was that Service's teardown (`CloseServiceHandle` + a zero-timeout
`SleepEx(0,TRUE)` APC pump) doesn't have Registry's documented cross-thread
reclamation-ownership problem - the thing a drain lane would exist to isolate.

**Corrected 2026-09-13**: an earlier version of this paragraph overstated that
rationale as "is not a blocking call." The real disclosure (governance review,
round 3) is more cautious: `CloseServiceHandle` is the same LRPC transport as
`OpenServiceW` and is UNVERIFIED either way - no evidence found that it cannot
itself hang under the same wedged-SCM condition #3840 exists to fix.
`CloseServiceHandle` and `NotifyServiceStatusChangeW`'s registration both stay on the
mechanism thread regardless (the latter by Win32 thread-affinity requirement, not a
shortcut; the former by this design decision).

The #4181 same-type reentrant disarm deadlock does not apply to Service at all - and
this argument no longer rests on the retracted "not a blocking call" claim above: its
`unwatch()` releases `mu_` before teardown runs, so the disarmer is never blocked
holding the per-type lock waiting on a callback the way the deadlock's diagram
requires (confirmed by direct code read; only Registry ever had that shape, contrary
to this design's own earlier assumption that Registry and Service shared the hazard).
This holds independently of whether `CloseServiceHandle` itself can hang - a
dedicated subprocess-boundary T6-analogue regression test was added anyway, as
insurance. End-to-end establishment latency (arm to
first observed state) measures ~65ms on real hardware, dominated by
`kServicePollCadence` (50ms) rather than OS call cost - see
`docs/spark-rebuild-baselines/stage2-watch-establish-latency.md`'s PR-B3 addendum.

## Health / status surface — the #1939 checklist

Per ADR-1005 (headless platform) a new capability lands on REST **and** MCP, or
records an exception. The spark/guard health signal lands on both, carries the A4
error envelope and A2/A3 discovery metadata (enumerable via `/api/v1/openapi.json`
and MCP `tools/list`), and enforces RBAC + audit at the API layer — not a
dashboard fragment. This section ticks every #1939 item.

### Fleet metrics (agent heartbeat → Prometheus)
- **`arm_race_unwatch_failures_total` / `disarm_unwatch_failures_total` (#2270 — agent
  side SHIPPED, fleet rollup DEFERRED):** two counters, both counting mechanism
  `unwatch()` calls that THREW, where the throw is contained rather than propagated —
  `arm_race_unwatch_failures_` during `arm_impl`'s consumer-race teardown
  (`teardown_arm_race`), `disarm_unwatch_failures_` during `disarm()`. Emitted as the
  sparse heartbeat tags `yuzu.spark_arm_race_unwatch_failures` and
  `yuzu.spark_disarm_unwatch_failures`. **Scope is in the names and is deliberately not
  fleet-wide:** the two together cover `teardown_arm_race` and `disarm()` only.
  `unregister_consumer()`'s unwatch site is not a peer of these two — it still
  propagates UNCONTAINED, and the consequence is worse than an uncounted orphaned
  watch: escaping a void function there permanently strands the consumer's dispatch
  thread (tracked as #2814). Two zeros do not mean "no orphaned watches", and say
  nothing about #2814 at all. The `{os}` rollup, the `docs/user-manual/metrics.md`
  row and an alert rule are **deferred to the
  `prefer_spark` flip** on the same grounds as `retiring`/`retiring_cap`
  (`spark_fleet_tags.hpp`): with `prefer_spark_` false nothing arms, so the gauges
  would be structurally absent fleet-wide and unfalsifiable. Tracked as item (d) of the
  flip gate above.
- **Agent:** emit `SparkEngineStats` as `yuzu.spark_*` heartbeat `status_tags`.
  `SparkEngineStats` (`spark_engine.hpp`, the `SparkEngineStats` struct) carries `armed_faulted`,
  `watch_faults_total`, `mech_watch_rejected_total`, `mech_quarantined_total`,
  `mech_slow_op_total` (the #2011 counters already exist in the struct, not yet
  emitted) **plus** `queued_dropped_total`, `consumer_errors_total`, and the
  inline-watchdog fields — the queue-drop/consumer-error counters are load-bearing
  for the never-drop-enforce guarantee and must be surfaced, not just the mech
  counters (sre F1). **Add `mech_unsupported_total{os,mechanism}` (new — not in
  `SparkEngineStats` yet):** a platform-rejected rule never arms, so none of the
  fault/watch counters count it; this dedicated counter backs the `unsupported`-state
  never-silent guarantee at rungs 2–3 (§Platform-rejection) and gives the denominator
  to distinguish "no rules of this type deployed" from "rules deployed, rejected by
  platform" (sre, consistency, happy-path). **Shape (rung-1, sre):** the agent
  exports flat key→value heartbeat tags (`kNetTag*`-style scalars), and every sibling
  `SparkEngineStats` counter is a flat scalar summed across mechanisms — so the
  `{os,mechanism}` breakdown is realized as **separate per-type scalar counters**
  (file / registry / service), not a single labelled series. **Corrected as built
  (rung 1):** these are emitted **SPARSELY — omitted when 0, never pre-seeded** (an
  earlier draft of this bullet said "pre-seeded to 0", which contradicted this same
  doc's §Server and the `yuzu_fleet_net_*` precedent). The server clears each gauge
  family per sweep, so an absent series means "no agent reported it", never a
  fabricated 0 — the absent-not-zero rule in `docs/observability-conventions.md`.
  Sparse emit also keeps a quiescent agent's heartbeat at two tags rather than ~15.
  Also emit `yuzu.spark_enforce_active` (rung 2, the detect-only-vs-enforcing signal,
  §Kill-switch).

  > **RUNG-2 TELEMETRY CONTRACT — read this before touching the counters (#2083).**
  > The obvious rung-2 move — "counter-type the `yuzu_fleet_spark_*` sums so `increase()`
  > works" — is **UNIMPLEMENTABLE**, and an earlier draft of this doc and of
  > `docs/prometheus/yuzu-alerts.yml` both said to do it. A fleet **SUM over a churning
  > agent population is not a valid counter**: it DECREASES whenever an agent ages out of
  > the staleness window or restarts (its cumulative counters reset to 0), Prometheus reads
  > any decrease in a counter as a RESET, and `increase()` then manufactures a false spike
  > out of an agent merely going away. `clear_gauge_family()` makes it worse — series go
  > absent and reappear.
  >
  > The correct design: the **agent keeps shipping the cumulative absolute value**
  > (idempotent under a duplicated or lost heartbeat — an agent-side delta is NOT: a
  > duplicate double-counts and a loss is gone forever), and the **server** holds
  > last-seen-per-agent and does `counter.inc(max(0, new − old))` with reset detection
  > (`new < old → inc(new)`). Server state is ~10k × 11 × 8B ≈ 1 MB. That single change
  > also fixes the **`absent == 0` reader contract**, which today forecloses change-gated
  > emit and forces every agent to re-ship unchanged counters on every heartbeat
  > (~68 B → ~556 B at rung 2; ~16 GB/day fleet-wide at 10k agents). Same root, both ends.

  **Rung-1 task:** introduce `kSparkTag*` tag-key constants
  (none exist yet) and pin them with a `static_assert` in a new `test_spark_*`
  test, mirroring the `kNetTag*` pin precedent (`test_network_perf_model.cpp`) —
  this doc does not reuse the net pin's own location. Omit the
  tags entirely when the kill-switch is set, so fleet rollups reflect genuine state
  (the `--dex-disable` posture).
- **Server:** mirror the net-gauge block in `AgentHealthStore::recompute_metrics`
  (`agent_registry.cpp:1290`) into `yuzu_fleet_spark_*` gauges. Use the
  `clear_gauge_family` → repopulate idiom (`:1300`) so an unreported metric goes
  **absent, not fake-zero**. Carry an **`os` label** (Registry and File are
  **Windows-only** — non-Windows `make_*_mechanism()` returns `nullptr`; Service is
  Windows-SCM **+** Linux-systemd, the only two-platform mechanism; **macOS has zero
  working mechanisms today** — so an unlabelled aggregate
  conflates "healthy, nothing armed on this OS" with "mechanism never connected",
  `docs/observability-conventions.md`) and a `yuzu_fleet_spark_reporting`
  denominator gauge mirroring `yuzu_fleet_net_reporting`. The `yuzu_fleet_spark_*`
  family includes `yuzu_fleet_spark_unsupported` (from the per-type
  `mech_unsupported_total`) and `yuzu_fleet_spark_enforce_active` (the rung-2
  detect-only-vs-enforcing signal, §Kill-switch). (sre F2.)
- **Alerts (#2011 + sre F1):** `mech_watch_rejected_total` rate > 0
  (denial-of-detection), `mech_quarantined_total > 0` (page-worthy, should stay 0),
  `mech_slow_op_total` rate (stalled watcher), an `armed_faulted` gauge, and a
  `queued_dropped_total` rate > 0 on the Guardian consumer (dropped enforce = a
  silent compliance failure). The last two ship with rung 1/3, not deferred to the
  per-rule surface. Alert expressions **must preserve the `os` label** (never
  `sum without(os)`) — a cross-OS aggregate is meaningless when a mechanism is
  single-platform, mirroring the gauge rationale above (sre).

### Per-rule health (the REST + MCP surface)
- **Ingest:** implement the `action == "status"` branch in
  `ingest_guardian_response` (`server/core/src/guardian_ingest.cpp:146`, currently
  a debug-and-drop TODO). Parse `GuaranteedStateStatus`, persist the per-rule
  `GuaranteedStateRuleStatus.guard_healthy` (proto field 8 — **defined today,
  never ingested**) plus fault counts.
- **Trust boundary (LOAD-BEARING).** Agent-reported `guard_healthy` is a **claim,
  not ground truth** — a skewed or hostile agent can self-report healthy while its
  Guardian is dead, hiding a dark endpoint (#1685 lesson). The authoritative "is
  this agent actually enforcing" signal stays **server-side report freshness**
  (heartbeat/receipt-time liveness, never agent `collected_at`); per-rule health
  goes **absent, not fake-healthy** when reports stop. Corroborate self-reported
  health against the agent-granularity mechanism-liveness tags (§Fleet metrics) —
  e.g. an agent reporting all-healthy while its Service mechanism reports inert or
  `armed_faulted` — not against per-rule event silence (a steady compliant rule is
  legitimately silent, per the mechanism-level liveness rule above).
- **Presume-dead-until-proven-live — liveness is a property of the MECHANISM, not
  the rule.** A watch that armed and then went silently deaf (bus/SCM collapse with
  no failing op) may never fire a `SparkFaultFn`. Detection is therefore **presumed
  dead absent positive mechanism liveness**: each mechanism proves liveness at the
  *connection/registration* level (sd-bus connection alive + match registered; SCM
  handle alive; IOCP port serviced), and when a mechanism's liveness lapses **all
  rules it carries** flip to `errored`. Liveness is explicitly **not** keyed on
  per-rule event cadence — a steady-state compliant File/Registry rule that nothing
  ever changes produces no events and has no periodic self-check, so a rule-cadence
  staleness bound would false-trip healthy quiescence to `errored` (independently
  flagged by both happy-path and unhappy-path at Gate-8). Likewise the trust-boundary
  corroboration (below) reads *mechanism* liveness + report freshness, not rule
  silence. (UP-5, UP-8, security-guardian — the single mitigation covering the
  widest silent-failure blast radius.)
- **Storage:** extend `guardian_agent_rule_status` (`guaranteed_state_store`) with
  a health/fault dimension beyond the current 3-way `compliant|drifted|errored`
  verdict, under the same older-event-can't-regress-newer guard as the verdict
  upsert; migration default = **unknown, never healthy**; write via `RETURNING`
  (avoid the `sqlite3_changes()`-after-`step()` hazard, #1033); the column inherits
  the parent table's retention policy (state one line, per the data-store-change
  requirement). **PG-migration interaction:** `GuaranteedStateStore` is SQLite
  today *and* on the Postgres ladder (`docs/postgres-migration-ladder.md`, "ALL
  existing server stores migrate", ADR-0006 Update 2026-06-22). Land the column in
  the store's PG-target schema, or coordinate with that store's PG author so the
  health dimension is carried across the cutover rather than stranded. (architect
  S2, UP-9, consistency, compliance.)
- **REST:** fill the zero-stub fleet + per-agent status routes
  (`rest_api_v1.cpp:7313` `/guaranteed-state/status`, `:7328`
  `/status/{agent_id}` — both hardcode zeros with a "lands in Guardian PR 4"
  note). The working `/device-compliance` route (`:7346`, scoped-perm +
  fail-closed `guardian.device.view` audit via `emit_behavioral_audit`) is the
  template — reuse its A4 envelope + audit posture.
- **MCP:** add a `get_guardian_status` tool alongside `get_guardian_schemas`
  (`mcp_server.cpp:352` def table, `:760` security `{GuaranteedState, Read}`,
  `:2922` dispatch), honoring the tier-check-before-RBAC ordering, kill-switch
  coverage (`--mcp-disable`/`--mcp-read-only`), **and audit coverage of the status
  read** — via the MCP audit path (`try_persist_audit`, **set-and-proceed**), NOT
  REST's fail-closed `emit_behavioral_audit`/503; the failure posture is deliberately
  per-surface (CLAUDE.md: REST fail-closed 503, MCP set-and-proceed), so the MCP tool
  must not copy REST's fail-closed branch — that `docs/mcp-server.md` requires,
  with `JObj`/`JArr` output. **Align with the UCE workstream's planned full MCP SSE
  streaming — this is a request/response status read, not a new streaming surface;
  live health streams ride the UCE stream when it lands, not a parallel channel
  built here.**

### Platform-rejection surfacing
**Any rule whose mechanism is unavailable on the host** — not just Service. Per the
corrected os-matrix (§Fleet metrics): Registry and File rules reject on **Linux and
macOS** (both Windows-only), Service rules reject on **macOS / Linux-without-libsystemd**,
and **every** mechanism rejects on **macOS**. In each case the factory returns
`nullptr` and `arm()` returns a typed `std::expected` rejection. Such a rule surfaces
as a **distinct terminal state — `unsupported`, NOT reason-tagged `errored`** (one
status token, not two): `errored` already means "failed to arm/evaluate" and feeds
the page-worthy `mech_quarantined`/`armed_faulted` alerts, whereas a cross-platform
Baseline reaching a host that structurally lacks the mechanism is a *routine,
expected* condition — tagging it `errored` would light up health alerts for benign
cross-platform deploys (architect S3, cross-platform, reversing the earlier draft's
recommendation). **Discriminator (not string-matching):** `unsupported` vs `errored`
is decided by *whether a mechanism is registered for the rule's type on this host* (a
pre-arm capability check), never by pattern-matching the `arm()` rejection string —
`arm()` returns an untyped `std::expected<…, std::string>`, so the consumer must not
parse the message to classify the terminal state. Likewise a
`mech_watch_rejected` (watch-cap) rule surfaces per-rule `errored`, not only a
fleet-rate alert (UP-14). **Sequencing (UP-6):** the terminal *state* is reached at
**rung 2** — arming begins there and rung 2 ships the platform-rejection state
(§ladder) — and is operator-visible from rung 2 via the **rung-1 fleet gauge**
`mech_unsupported_total{os,mechanism}` (§Fleet metrics) — deliberately NOT
`armed_faulted`/`errored`, which the paragraph above keeps the `unsupported` state
out of. The **per-rule REST + MCP status surface** that makes each rule's state
individually queryable lands at **rung 4** (§ladder); through rungs 2–3 the "never a
silent never-evaluate" guarantee is carried by the fleet metrics, not per-rule
REST/MCP — i.e. **fleet-loud but per-rule-silent**: an operator sees the aggregate
count ("N unsupported on macOS") but cannot identify *which* rule on *which* device
until the per-rule surface lands at rung 4 (unhappy-path). **Vocabulary wiring
(rung-4 task):** `unsupported` is a *new* terminal
token — a new string *value* in the existing `status` field, not a new proto field
(byte-compat holds). Until the status vocabulary is extended (the
`guaranteed_state.proto` status comment, the `guaranteed_state_store` vocab, the
OpenAPI enum, the MCP output schema, the ingest parser branch, and a fold-guard
test), the REST route folds any unrecognized state
to `pending` (`rest_api_v1.cpp:7555-7563`), so `unsupported` would surface
indistinguishably from a genuinely-unreported rule. Wire the token in the same rung
that fills the surface.

### Inert-mechanism distinguishability
A mechanism whose bus/SCM connection never opened at `start()` (non-systemd host,
container without a system bus) is today indistinguishable from "no Service sparks
configured." A mechanism-up gauge (or an `inert` reason on the fault channel)
distinguishes them; **owned by rung 1** (observe-only), not left open. (sre F3.)

> **SHIPPED IN RUNG 1 — the 2026-07-12 deferral below was WRONG and is withdrawn.**
> The rung-1 governance re-run (2026-07-13) had three agents independently reach the
> same conclusion — cross-platform, sre (which explicitly *rebutted* the deferral), and
> Gate-4 consistency. The deferral rested on "inert liveness needs arming to carry
> signal." It does not: **inertness is known at `start()`**, no arming required, and all
> three mechanisms already log it there. Worse, deferring it shipped a live
> misreport — `Dockerfile.agent` installs `libsystemd0` but a container has **no system
> bus**, so *every containerised Linux agent* advertised a `service` capability whose
> every `watch()` would be refused: "looks healthy, can detect nothing".
>
> Rung 1 therefore ships an `inert` bit on `SparkMechanismStats`, set at `start()` by
> each mechanism (File and Registry can also raise it at runtime, R5.7 (b), and the Service mechanisms and, for a stalled pass, the File worker for their runtime causes, #8985), and
> **excludes inert mechanisms from the `yuzu.spark_mechs` capability
> CSV** — so `yuzu_fleet_spark_mechanisms{os,mechanism}` now counts only mechanisms that
> are registered and not reported inert (listed is not proof the worker is serving, see the 2026-12-04 Stage 2 status above). Inert mechanisms still report their counters;
> inertness suppresses the capability *claim*, not the telemetry.
>
> Deferred to rung 2 under #2084 when this note was written (current status below): the
> **armed-but-deaf** liveness signal (a
> watcher that died after arming) and `mech_unsupported_total` (an arm-rejection counter
> — nothing arms at rung 1, so it is structurally 0). Those really do need arming.
>
> **Status (#2084).** `mech_unsupported_total` shipped in F7 as a live gauge of rules
> currently classified unsupported (`yuzu_fleet_spark_unsupported`), not as a counter of arm
> rejections, so #2084's requirement for a counter at the arm-rejection path is NOT met; that
> remainder moved to a follow-up issue (#8986). The
> `yuzu_fleet_spark_armed_faulted` gauge ships; its alert is still commented out. Liveness is
> partial: Service worker death was not reported through `inert`; that remainder moved to a
> follow-up issue (#8985), and for the Service mechanisms a dead worker thread, a lost system bus
> (Linux) and a pass past 180 s are now reported through `inert` (R5.7 (g)(5)), and so is a File worker
> stalled inside a pass past 180 s (#8985 Stage 2, `spark_file.cpp`); a File worker parked in its idle wait,
> the detached File lanes, a File worker whose passes keep completing but starve an obligation (the pulse
> measures an interval, not progress) and the whole Registry sweeper are not covered by that. Owner ruling (Dave, 2026-11-29): this liveness remainder, a
> dead or wedged Spark worker that is not reported, still blocks the `prefer_spark` flip and
> must be resolved or explicitly accepted before it. The fleet series also cannot tell an
> unsupported mechanism from one that failed to register, failed at start or is degraded at
> runtime: all are left off `yuzu.spark_mechs`. Owner ruling (Dave, 2026-11-29): that gap does
> NOT block the flip and is tracked as its own issue (#8987). For the File
> and Registry fleet alerts see R5.7 (g)(5).

### Not-running distinguishability (rung 1)
A spark-capable agent reports exactly one of four postures, and each is distinguishable
on the wire: **RUNNING** (`spark_running=1` + capability CSV), **FAILED** (`=0`, no
`spark_disabled` key — enabled, but boot-time instantiation threw), **DISABLED** (`=0`
plus `spark_disabled=1`), and **ABSENT** (no `yuzu.spark_*` key at all — a pre-rung-1
agent, or a dead one). Rolled up as `yuzu_fleet_spark_{reporting,failed,disabled}{os}`.

As first built, the FAILED path emitted *nothing*, making it byte-identical to DISABLED
and to ABSENT — so a fleet where spark failed to boot on 30% of endpoints was
**unobservable**, which defeats rung 1's entire stated purpose ("prove the engine runs
and reports at rest"). The DEX sibling already had this right, emitting
`dex_observer_armed=0` when enabled-but-deaf rather than going quiet. Alert on `failed`;
never on `disabled`, which is an operator decision. (Gate-4 consistency + UP-10.)

### Audit-on-arm
The arming path (Guardian's `apply_rules` / `start_local` calling
`arm(Service, …)`) emits an audit event at the Guardian layer, matching the
existing Guardian audit convention (verb + evidence-continuity mapping). Because
arming first runs for real at **rung 2**, audit-on-arm ships **at rung 2**, not
rung 4 — otherwise rungs 2–3 arm and enforce in production with no audit trail, a
control gap in the exact window enforcement first moves (compliance BLOCKING,
UP-13). Enforce-action audit verbs are lifted verbatim into the consumer and
covered by the evidence-continuity gate, not just arm.

## Kill-switch

`--spark-disable` / `YUZU_AGENT_SPARK_DISABLE`, mirroring `--dex-disable`
(`agent.hpp:56`, `agents/core/src/main.cpp:199`): a `Config` bool, CLI flag with
`envname`, read **at construction — boot-time only**. Like `--dex-disable` it is a
deploy-time opt-out requiring a restart to take effect; a live change is
**ignored-with-audit**, never a partial-path teardown (UP-1, sre F5 — the earlier
draft's "config-pushable, not a redeploy" phrasing overstated this and is
corrected). During the cutover window (rungs 2–4) both detection paths are compiled
in and the flag selects **exactly one** at instantiation.

The "never both drive enforcement at once" property (which the Decision-11
amendment leans on) requires the flag to be the single source of truth at **both
the instantiation site and the `start_local`/`apply_rules` arm sites**, plus a
central mutual-exclusion keyed on rule_id/unit so no unit is ever watched by both
an `IGuard` and a spark (invariant test: no unit appears in both `guards_` and the
spark arm set). (UP-2, security-guardian LOW-4.) The final rung deletes the legacy
guards and the switch becomes a hard on/off for spark detection.

*Rung numbers in the paragraph below (not this one, nor the rung 2-4 cutover-window
paragraph above it) predate the implementation ladder's later resequencing: "rung 2"
there is impl-rung-7 (the `prefer_spark` flip, rung 7.7); "rung 3"/"rung 5" are the
P3 enforce cutover / P5 legacy deletion in the post-flip programme. Current gate
state: `docs/spark-flip-gate.md`.*

**Update 2026-12-13:** the built Spark path writes for Windows Registry and Service
enforce rules (see §Enforce path), so the detect-only window described below does not
apply to them. `--spark-fix-disable` stops those writes without selecting the legacy
path. The paragraph below is kept as the decision history.

`--spark-disable` default posture: **observe rung (2)** defaults to the spark path
(safe, detection-only); the **enforce and deletion rungs (3, 5)** default to the
legacy path until burn-in, so a first-customer fleet is not switched onto new
enforcement by default (enterprise-readiness). The default is recorded explicitly
in each rung's PR. **What enforces during the rung-2 default window:** with the
spark path selected in observe-only mode and the legacy `IGuard` not instantiated,
Guardian at rung 2 **detects but does not enforce** (spark enforce arrives at
rung 3). An operator who needs continued enforcement during rung-2 burn-in flips to
`--spark-disable`, selecting the legacy path (which still enforces). This is a
deliberate, greenfield-acceptable detect-only burn-in window, not an accidental
enforcement gap. **This window MUST be operator-visible, not doc-only (UP-7,
compliance, enterprise-readiness):** the agent emits a boot log naming the active
detection path and its enforcement posture — at rung 1 the legacy `IGuard` path
still enforces (no consumer yet) so it simply names the active path, and from
rung 2's spark-observe-only default it WARNs that enforcement is suppressed (e.g.
"Guardian: spark path OBSERVE-ONLY — enforcement suppressed for spark-managed rules;
--spark-disable restores the enforcing legacy path"). Rung 2 also emits a distinct fleet signal
(`yuzu_fleet_spark_enforce_active` gauge / heartbeat tag) separating "configured
enforce, actually enforcing" from "configured enforce, downgraded to observe" — the
same "loud, never silent" bar the enforce-lane drop already holds (§Enforce path).
A rung-2 build also ships a `changelog.d` fragment + `docs/user-manual/guaranteed-state.md`
upgrade note for this enforcement-posture default change (not deferred to rung 5).

## Dependencies & issue dispositions

- **#2011 (HARD gate, rung 0) — LANDED (lock half).** The engine-wide
  `mech_ops_mu_` (introduced by #1994's M2 fix) is downgraded to per-mechanism-type
  `mech_ops_mu_by_type_` (`std::map<SparkType, std::mutex>`), so a slow `watch()`
  on one mechanism can no longer block arm/disarm on another. Cross-mechanism
  coupling is closed; the residual same-type stall (an unbounded `watch()` still
  blocks its own type's queue) is the walk-off-`mu_` follow-up, landed for Registry
  in PR-B1 (#2012/#3840, bounded at 50 ms on the control path) and File in PR-B2
  (same shape). **Service (PR-B3) never actually had this same-type-lock stall** -
  its `watch()`/`unwatch()` were already O(1) queue pushes before this series; its
  real, structurally different gap (`OpenServiceW` head-of-line on Service's own
  worker thread, not the per-type lock) is addressed by PR-B3 (merged 2026-09-12 as
  PR #4302) - see the PR-B3 entry above for the full correction. The observability half of #2011 (per-type
  `SparkEngineStats` emission + alerts) is DEFERRED to rung 1, where SparkEngine
  is first instantiated.
- **#2014 (BLOCKING-before-Stage-2):** resolved by the no-blocking-inline-consumer
  policy + never-drop enforce lane (§Enforce). Whether to *additionally* decouple
  the Windows file mechanism's emit-delivery from its completion-reap loop
  (option (b)) is recommended as rung-3 defence-in-depth given the fault path also
  rides the reap thread (UP-7) — decide at the enforce-cutover rung.
- **#1938:** closed by the Decision 3 wording amendment (median-µs, inline
  reserved). GitHub issue closed post-merge.
- **#1929** (fault severity tiering + Linux Subscribe-degrade signal) informs the
  health surface's fault mapping. **Deferred (tracked, not Stage-2 blockers):**
  #1933 (Registry re-arm retry timer), #1936 (fault-flap debounce unification),
  #2015 (promote hardcoded timing/cap constants to `Config`).

## Parity, §24, and gates (ADR-0021 Decision 11 amendment)

ADR-0021 Decision 11 specified a long-lived integration branch merged to `dev`
atomically after parity + resource + evidence gates. Stage 1 merged to `dev`
directly (unwired, so no interleave risk), de-facto departing from that posture.
Stage 2 is where old and new detection first coexist on a running agent.

**Amendment: incremental per-consumer cutover on `dev`, behind the kill-switch,
with the three gates applied per rung.** The kill-switch guarantees old and new
never *both drive enforcement* on one agent at once (the flag picks one — the
mutual-exclusion invariant above makes this airtight), which is the property
Decision 11's "never ship interleaved" protected. Because Yuzu is still greenfield
(no customer mid-fleet), this trade is safe now; it is **not** asserted as the
posture once a pilot customer is deployed — from the first customer, protocol and
cutover changes must support rolling upgrade. The wire protocol staying unchanged
(§Scope) keeps a mixed-version fleet safe across the multi-week ladder. **Each rung
runs the full 8-gate `/governance` pipeline** (not an abbreviated review); each
rung's report is retained as change-management evidence (SOC 2 Workstream F) by
posting it as a **GitHub PR review (`gh pr review`) on that rung's PR** — a durable
artifact mapping onto Workstream F's "PR review records" category, never a bare git
commit hash (which can orphan, as this doc's own prior `bbe55cc9` did).

**A PR can orphan too — the rule above is necessary but not sufficient.** Rung 1 proved
it. PR #2082 carried a complete governance review and GitHub reported it **MERGED** — but
its base was `fix/2011-spark-mech-ops-per-type`, a sibling branch that had *itself* merged
to `dev` the day before. GitHub did not retarget it, so the merge (and the code, and the
review) landed on a dangling ref and **never reached `dev`**. The rule was satisfied and
the evidence orphaned anyway, because it never checked where the PR's *base* pointed. An
auditor tracing "what review authorised the code running in production" would have found
nothing that resolves to `dev`.

Two corrections, both binding from rung 2 on:

1. **Every rung PR bases directly on `dev`.** Never on a sibling feature/fix branch, even
   one still open — that branch may merge to `dev` first and silently strand the second
   merge off-trunk. If a rung genuinely must stack, it is rebased onto `dev` and
   re-targeted *before* merge, not after.
2. **A PR is valid Workstream-F evidence only once its merge commit is reachable from
   `dev`** — verified with `git merge-base --is-ancestor <merge-sha> origin/dev`, **not**
   by trusting the GitHub "Merged" badge, which was true for #2082 the entire time.

Gates, applied at the marked rungs:
- **Parity:** Guardian §24 invariants verbatim — `Push` seed stays Guardian-only,
  the `__guard__` load-time + dispatch-time dual intercept both remain,
  `dangerous_enforce_in_spec` stays the single enforce-safety chokepoint (extend,
  never fork — a Linux service-enforce path must extend
  `dangerous_enforce_service_stop`), the enforced set stays sourced from
  `BaselineStore::deployed_member_rule_ids()` (deployed snapshot, not live
  members), and Guardian wire payloads stay gateway-safe (no raw proto bytes in
  the `map<string,string>` the Erlang gateway re-encodes). Event-stream
  equivalence on scripted scenarios uses tolerance bands **only for observe/debounce
  noise**; enforce-class and dangerous-drift `event_type`s require **zero-tolerance
  exact match** — a tolerance band would let a real enforce divergence pass (UP-10).
- **Resource:** detection threads drop O(rules) → O(mechanisms) (the Windows File mechanism
  additionally does O(watched directories) periodic identity-verification work since #5719 item 5,
  one short-lived thread per directory per interval, so its steady-state cost is not O(mechanisms); the
  Windows Registry mechanism does the same per watched key every interval when ENABLED, which is off by default,
  floor 5 s, one short-lived detached worker per verification); idle CPU,
  wakeups/sec, **real OS thread count** (not the `watcher_units` gauge, which is a
  pool count, not `ps -T`, architect N1), and RSS old-vs-new via `/test` perf. This
  headline win is established at **rung 2** (Guardian becomes the consumer,
  replacing per-rule threads), so the resource gate runs at rung 2, not only 3/5
  (sre F4).
- **Evidence continuity:** capture an explicit **audit-verb + metric-label
  snapshot** before rung 3 and diff against it, so SOC 2 evidence automation drift
  is provably absent, not asserted absent (compliance). Verbs/labels preserved or
  explicitly remapped.

## Implementation PR ladder

Each rung is an independently-governed PR on `dev`, run through the full
`/governance` pipeline.

0. **#2011 gate — LANDED (lock half).** Per-mechanism-type `mech_ops_mu_by_type_`.
   Pure engine-internal refactor; acceptance tests: a blocking `watch()` on
   mechanism A does not delay `unwatch()` on mechanism B (cross-type decoupling),
   and a blocking `watch()` DOES still serialise a second arm of the same type
   (per-type control). Observability half (per-type stats + alerts) deferred to
   rung 1.
1. **Instantiate + observe — LANDED.** SparkEngine constructed in `agent.cpp` behind
   `--spark-disable`; `yuzu.spark_*` heartbeat tags (queue-drop/consumer-error +
   per-type mech counters) + `yuzu_fleet_spark_*` os-labelled gauges + reporting
   denominator + the capability signal `yuzu_fleet_spark_mechanisms{os,mechanism}` +
   a reviewed alert group shipped **commented out**, and the boot log naming the active
   detection path (legacy `IGuard` still enforcing at rung 1). No consumer yet;
   proves the engine runs and reports at rest. Guards against a boot exception (thread
   exhaustion) by degrading to no-spark.

   **Shipped beyond the original rung-1 scope**, both added by the rung-1 governance
   rounds — the ladder must not be read as still deferring them:
   - **The `inert` bit** (§Inert-mechanism distinguishability). A mechanism that started
     but could not bind its OS facility is excluded from the capability CSV (File and
     Registry can also raise it at runtime, R5.7 (b)). The earlier
     deferral to rung 2 was WITHDRAWN: inertness is known at `start()`, needs no arming,
     and deferring it shipped a live misreport on every containerised Linux agent
     (`libsystemd0` is installed, but a container has no system bus).
   - **The four-posture wire contract** (§Not-running distinguishability): RUNNING /
     FAILED / DISABLED / ABSENT, rolled up as
     `yuzu_fleet_spark_{reporting,failed,disabled}{os}`. Without it a fleet-wide spark
     boot failure was invisible — a failed agent emitted nothing, identical to a
     deliberate opt-out.

   **Deferred to rung 2 under #2084 at the time:** the ARMED-BUT-DEAF liveness signal (a
   watcher that dies after arming) and `mech_unsupported_total{os,mechanism}` — both need
   arming to carry signal. Current status is in the #2084 note under §Inert-mechanism
   distinguishability: the Service worker-death liveness remainder and the arm-rejection counter
   moved to follow-up issues (#8985, #8986). The alert group is enabled at rung 2 (#2083), and NOT by
   "counter-typing the fleet sums" — see §Fleet metrics for why that does not work.
2. **Guardian detection consumer** — the queued consumer + arm-per-rule (with the
   `spark_key→rule` index, refcounted shared watchers, and the re-arm/initial-eval
   contract), detection only (observe mode), behind the switch, both paths compiled
   in. **Ships audit-on-arm, platform-rejection state, the mutual-exclusion
   invariant, the `yuzu_fleet_spark_enforce_active` enforce-suppressed signal, and a
   `changelog.d` fragment + `guaranteed-state.md` upgrade note for the rung-2
   enforcement-posture default change** (detect-only by default; `--spark-disable`
   keeps the enforcing legacy path). Gates: event-stream equivalence parity + the resource gate.

   **Rung 2 is delivered as an inner ladder of its own** - the surface is too large
   for one governed PR, and ADR-0021 Decision 11 (as amended) requires the parity,
   resource, and evidence-continuity gates **per rung**, not once at the end. This
   inner ladder was previously recorded only in commit messages and a local plan
   file, which is what caused PR #2224's Gate-1 scoping error (the range was written
   against a memory-recalled merge-base and inner rungs 2-6 went in ungoverned).
   It is written down here so a gate can be scoped against it.

   Inner rungs 1-7 **merged as PR #2224** (~45 files), all pure/against-fakes
   agent-internal code with no production call site - the subsystem is compiled but
   unreachable (`wire_spark_engine()` has zero callers):
   - **1.** Tri-state + snapshot reshape of `guardian_rule_eval` (`ReadResult<Snapshot>`
     → `EvalOutcome{Silent|Emit|Unhealthy}`; Unknown never mutates the emit-decider).
   - **2.** `guardian_outbox` (header-only, pure): FIFO drain, retain-on-failure,
     coalescing domains, generation purge, cap ⇒ reject-new-key backpressure.
   - **3.** `GuardianSparkRuntime` core against fakes: registry mutex, per-rule
     generations, per-key eval mutex, one `evaluate_key` for all paths, detach-safe
     `shared_ptr` capture. TSan + ASan detached-handler checkpoint.
   - **4.** Convergence scheduler: per-type lanes, jitter, size+mtime precheck before
     re-hash, byte budget, non-droppable pending-initial priority.
   - **5.** Platform `StateReaders` (file handle-scoped #807 hashers, registry
     `RegOpenKeyExW`, service SCM/sd-bus, absent→Stopped), **plus F3** - the
     bounded/cancellable I/O executor (spawn-per-read detached workers, per-class
     deadlines, keyed single-flight, the executor's `active_worker_count()` - surfaced to
     the engine as `active_io_workers()` - for the orphan-exit count).
   - **6.** `enabled()` fix (own commit, a legacy behaviour change): a disabled rule
     in `apply_rules` no longer arms, and an already-armed rule pushed disabled is
     stopped.
   - **7.** `GuardianEngine` integration: `reconcile_rule_locked()` as the sole
     arm/disarm chokepoint, `wire_spark_engine()` as a rollback-on-failure transaction,
     the `SparkAvailability` state, decl-order/stop-order prep, and the F3 orphan-exit
     enforcement (`hard_exit()` when an I/O worker outlives the grace).

   Remaining inner rungs (this program):
   - **9a.** This decision record + the inner ladder + the gates-per-rung note.
     Docs-only; precedes 7.7 because 7.7's shape depends on R1-R4. **(this change.)**
   - **7.7a.** Lifecycle-only wiring. Reorder boot to **construct → register
     mechanisms → `SparkEngine::start()` → `wire_spark_engine()` → `start_local()`**
     (the header requires wiring before `start_local()`, and the capability set
     `reconcile` reads is only correct after `start()`; whether `arm()` before
     `start()` is safe per mechanism must be **pinned, not discovered**). Extend the
     boot latch across object publication and wiring; prove every early-return and
     concurrent-`stop()` path; exercise wiring rollback. `prefer_spark` hardcoded
     `false` - **zero placement behaviour change.** Ships R4's 7.7a log set.
     Qualifies shutdown and the F3 hard-exit path, **including its interaction with
     `Restart=always`** (see below).
   - **7.7b — SPLIT into two governed PRs (settled 2026-07-18, §7.7b split below).**
     Three reviewers (Sol/Codex, Claude, Fable) found the send/placement path is not
     yet safe to make live in one PR. The flip is the **last commit** either way.

     **PR-1 is itself landed as two governed PRs (decided 2026-07-18) so each is
     reviewable as one unit and item 9's counters land before their consumers:**
     - **PR-1a** = the send/exception/drain cluster: items 1 (shared drift builder),
       2 (guard_type/rule_name), 3 (exception firewall), 4 (drain-without-lock), plus
       their two Sol/Fable hardening folds and this governance round. Behaviourally
       inert (`prefer_spark` false), but item 3's `apply_rules` firewall is a **live
       legacy-path** crash-prevention fix (see the changelog fragment).
     - **PR-1b** = items 5 (two-count executor + orphan ceiling), 6 (F3 marker),
       7 (KV lifecycle journal), 9 (R4 telemetry + the heartbeat wiring for the
       PR-1a counters), 8 (test seams), **M1 (the transition-edge health-emission
       fix)**, and the R2 `unsupported` terminal state.
     - **FLIP GATE — ELEVEN items gate PR-2**, each detailed in the bullets below: M1,
       item 9's heartbeat wiring, #2270, the lifecycle-audit journal, #2797, #2818,
       #2819, #2813, #2839, and two residues that own no issue, (a) and (b). **The
       `prefer_spark` flip must not ship while any is open.** The first four land in
       PR-1b except #2270, which ships as its own PR against `dev` ahead of it. M1 in
       particular is a fleet ingest-DoS if the flip precedes it, so it is not enough
       that it is "in PR-1" — it is specifically in PR-1b, after PR-1a.
     - **#2797 gates PR-2 as well, and is the only gate whose headline defect is
       already live pre-flip.** `apply_rules` discards
       `reconcile_rule_locked`'s bool
       (`guardian_engine.cpp:634`; the surrounding catch counts a THROW only), so a
       RETURNED arm failure leaves `reconcile_failures` at 0, the generation
       advances, the server stops re-pushing, and the rule stays persisted-but-
       unarmed. The flip raises the rate rather than creating the defect: a returned
       failure is the ordinary spark-backend arm error, whereas a legacy guard arm
       rarely throws (#2278). #2797 is the reconcile-side half split out of #2270 -
       #2270 itself closes only the strong-guarantee half, so closing #2270 does not
       discharge this gate.
     - **#2818 gated PR-2 too, now FIXED (PR-2d).** At the time this was written, the engine tore down a whole spark key
       (`SparkEngine::drop_key_locked`) while `GuardianSparkRuntime` arms one shared
       subscription per key on the 0->1 edge (`attach_rule`'s `index_->add` edge, `guardian_spark_runtime.cpp`),
       and nothing tells the consumer its subscription died: Guardian goes on
       believing it holds a live subscription, `backend_->disarm(sub)` is a no-op,
       and nothing is enforced for any rule on that key. It is an ENFORCEMENT gap,
       not a false-assurance one - `GuardianEngine::get_status()` is fail-closed
       (`guardian_engine.cpp:684-686`, every rule reported errored), so the
       originating findings' "get_status reports N rules armed" premise is false at
       this tip and is corrected in #2818. Dormant while `prefer_spark` is false
       because legacy `IGuard` is the live detection path - the flip is what makes
       it a live enforcement hole. #2797 removes the `apply_rules` self-heal that
       otherwise bounds it, so the two gates compound and neither alone closes the
       exposure.
     - **#2819 gates PR-2 as well — same dormancy test as #2818, applied
       consistently.** An earlier revision of this block dismissed it as "a
       shutdown-availability defect ... does not gate the flip". That was wrong:
       availability-vs-enforcement is not the criterion this list uses, dormancy is,
       and #2819 satisfies it. #2819 reaches a blocking `unwatch()`
       by TWO routes — `arm_impl`'s `teardown_arm_race`, and the ordinary withdraw
       path through `SparkEngine::disarm` — and both are dormant, for the same
       reason. `attach_rule` runs only at `guardian_engine.cpp:1153`, inside
       `try_spark = prefer_spark_ && spark_availability_ == SparkAvailability::Available`
       (`guardian_engine.cpp:1139`), and Guardian is the sole registered consumer
       (`guardian_engine.cpp:1244` is the only PRODUCTION `register_consumer`
       caller). `detach_rule` itself IS reached pre-flip — three of its five sites
       (`:1095`, `:1124`, `:1182`) sit outside the `try_spark` block, which spans
       `:1140-1179` — but it reaches `backend_->disarm` only when
       `index_->remove_rule` returns a key (`detach_rule_locked`, `guardian_spark_runtime.cpp`),
       and pre-flip nothing was ever attached, so `keys_` is empty. Both routes are
       therefore dormant TRANSITIVELY, on the absence of a prior arm, and the wedge
       is created by the flip exactly as #2818's hole is. Its terminal outcome is a
       stalled agent shutdown whose F3 backstop is structurally unreachable, on a
       trigger that correlates fleet-wide during an OTA wave. #2819 also carries a
       related `service_win.cpp` instance that is live TODAY and needs no spark
       involvement — see its Related section.
     - **#2813 gates PR-2 on the same dormancy profile**, and is listed here rather
       than left silent. Its sink is NOT #2819's, which is a lock wedge: #2813's
       residue is a live OS watch whose `armed_` entry is gone, so its firings are
       silently dropped.
     - **#2839 gates PR-2 on the same dormancy profile.** A throwing
       `push_retiring()` (`spark_file.cpp:331-336`) frees a `DirWatch` with a live,
       uncompleted kernel I/O — not merely a leak — and separately leaves
       `dirs_[dirkey]` half-erased (key present, `unique_ptr` null/moved-from,
       since `dirs_.erase(di)` never runs after the throw). `SparkEngine::stop()`'s
       later, unrelated `cancel(*w)` sweep (`spark_file.cpp:241-246`) dereferences
       that null pointer with no check — #2270's containment is what makes this
       survivable-but-silent rather than an immediate crash near the OOM event,
       deferring and decontextualizing the eventual failure. File-mechanism-only
       (Windows), OOM-triggered. First found by round-4's own `xp-1`/`UP-1`
       (`governance.d/2270-arm-window-round4.4c0PeP.jsonl`, pass 1); the
       stop()-time null-deref consequence specifically was surfaced later, by
       this branch's own final `/governance` run's Gate 4 unhappy-path pass, and
       Gate 5 chaos-injector then synthesized two test scenarios for it — do
       NOT cite those scenarios as `CH-1`/`CH-2`, which are already distinct,
       unrelated finding_ids in the round-4 ledger file (the stranded
       consumer-dispatch-thread finding and the stop()-does-not-drain finding,
       both deferred to #2814/#2815).
     - **Two residues gate PR-2 and own no issue**, recorded here because a gate list
       that enumerates only issue-backed items reads as complete when it is not.
       (a) CLOSED by `5858844c` (`SparkEngine::disarm`'s in-lock teardown made
       allocation-free) and `444c2458` (disarm's trailing `unwatch()` contained and
       counted, matching `teardown_arm_race`) — the allocating prologue this residue
       used to describe no longer allocates. Ledger `CH8-2`/`UP8-1` were adjudged
       discharged on the merits by security-guardian after the fix (pass-10 evidence
       row owed); `UP-4` deduped separately. A narrower residual remains, different in
       kind: two ops between the (now allocation-free) bookkeeping and the
       contained `unwatch()` still propagate uncontained — `disarm()`'s two
       `std::lock_guard` constructions ahead of the released-`mu_` unwatch call,
       `ops(mech_ops_mu_by_type_.at(unwatch_type))` and `lk(mu_)` (mutex
       acquisition can raise `std::system_error`). The `.at(unwatch_type)` call
       inside the first does NOT: the map is populated in lockstep with
       `mechanisms_` at registration and frozen after `start()`, so the lookup
       key is always present (`disarm()`'s declaration comment; implemented at
       `SparkEngine::register_mechanism`'s lock-first `try_emplace` block). By
       this point `disarm`'s OWN bookkeeping (`armed_`/`sub_keys_`) is already
       committed, so a throw here does not desync the engine's own state the way
       the old defect did — the consequence is narrower: the `unwatch()` is never
       attempted, so neither counter increments and the OS watch is never even
       asked to release. `teardown_arm_race` documents the same residual on its
       own declaration; `disarm`'s declaration now does too. (b) The `{os}` fleet
       rollup, the `metrics.md` row and the alert rule for BOTH
       `arm_race_unwatch_failures` and `disarm_unwatch_failures` —
       `spark_fleet_tags.hpp:82` defers all three to this flip IN CODE, so the flip
       makes an agent-side resource leak measurable at the endpoint and invisible at
       the fleet. Ledger `arch8-2`.

     - **PR-1 (inert hardening, `prefer_spark` stays false — zero change to
       detection/enforcement *placement*).** The shared drift-event builder;
       OutboxEntry guard_type/rule_name for Health/Lifecycle; attach_rule + live
       `apply_rules` exception firewall (strong-guarantee `SparkKeyRuleIndex::add`);
       **drain-without-lock** (transport outside `outbox_mu_`); the two-count executor
       + a **physical-orphan ceiling strictly > sum(quotas)**; the F3 KV marker;
       **lifecycle-audit durability** (KV-backed journal, replay on boot+reconnect);
       the **transition-edge health-emission fix** (see §7.7b split M1 — the flip is a
       fleet ingest-DoS without it); the `unsupported` terminal state (R2) + rung-8
       telemetry + reconcile-test rewrites (flag-gated inert, so they land here not on
       the flip); R4 telemetry producers+consumers + the `SparkFailed`-prevalence
       alert, all reporting the *inactive* posture; the #2238 test seams + TSan.
     - **PR-2 (thin cutover).** `prefer_spark = !cfg_.spark_disable`; the
       intentional-delta registry (R2 consequence 2, pulled forward from rung 10 since
       7.7b changes the behaviour it classifies; **shipped ahead of the flip, F12/#3386:
       `docs/spark-legacy-delta-registry.md`**); production-order cached-KV
       restart/upgrade tests; parity + resource + **3-OS/gateway** evidence; the
       grep-enumerated stale-prose sweep; the flip as the **final commit**. **This is
       where detection moves to spark and legacy enforcement stops** (until rung 3).
   - **8.** `mech_unsupported_total` + `yuzu_fleet_spark_unsupported` - **folded into
     7.7b PR-1** per R2 (unsupported must be loud the moment a rule can land on spark);
     current-gauge vs cumulative-counter split per §7.7b split.
     **Landed (F7, #2298),** together with R2's terminal-state code and the
     `yuzu.guardian_backend` heartbeat tag (#2240 item 1 - the server-side flap/dark-
     device detector, #2240 item 2, remains open); the server-side reader of the tag (the fleet gauge
     and the per-device field) has since landed under #2240.
   - **10.** Parity + durability + integration matrix. Semantic ports land **before**
     7.7b where possible; live/equivalence after. Carries the **intentional-delta
     registry** (R2 consequence 2, **shipped ahead of schedule, F12/#3386:
     `docs/spark-legacy-delta-registry.md`**) so zero-tolerance parity survives the legacy-no-op
     vs `unsupported` difference.
   - **11.** The `yuzu-fleet-spark` alert group (#2083) enabled + promtool CI lint,
     including the `SparkFailed`-prevalence alert (R1 correlated-outage note).
   - **12.** Dissolved into 7.7b per R1. Residue only: boot WARN, `enforce_active`
     gauge, `changelog.d` fragment, `guaranteed-state.md` upgrade note.
   - **9b.** The full as-built rewrite of this §Rung-2 decision record and the ladder
     against the shipped 7.7a/7.7b/10 code, folding R3's resolved mechanism and R2's
     `unsupported`-vocab reconciliation. Docs-only; lands after 7.7b.
   - **9c.** §Async-arm acknowledgment (R5) - decouples Guardian's rearm window from
     OS-watch confirmation. Independent of 9b; sequenced after PR-2c (#3848) and before
     the `prefer_spark` flip (PR-5), lands dormant. Own PR ladder, PR-0 (this docs
     change) through PR-6 - see `docs/spark-flip-gate.md` for the ladder slot between
     PR-2d and the flip. **Ordering inside the ladder (ruling 14(c), 2026-09-08):** PR-0 ->
     PR-1 -> [the #2012/#3840 same-type-serialization fix, pulled forward from the post-flip
     mechanism-hardening package and landing as three PRs sharing one primitive (PR-A/#4190,
     PR-B1 Registry, PR-B2 File, PR-B3 Service - not the two originally planned; see the
     corrected PR-B3 entry above)] -> PR-2 -> PR-3 -> PR-4 -> PR-5 ->
     PR-6 -> flip. **Interim cost between PR-1 and PR-5, stated (governance pass-3
     ar-8 / up-2):** with PR-1's claim queue and no deadline yet, a re-push onto a wedged key
     queues behind the abandoned head and waits the full `backend_op_deadline` under the
     engine's `mtx_` on every 25 s re-apply, where the base code fail-fasted through the
     executor's `AlreadyRunning`; PR-5's wedge mechanism restores an immediate refusal. Accepted
     while dormant; it re-derives HIGH at the flip (or any `prefer_spark` knob PR) and is
     a named PR-5 acceptance criterion in `docs/spark-flip-gate.md` §3a.

   **F3 × `Restart=always` (must be answered in 7.7a).** `deploy/systemd/yuzu-agent.service`
   sets `Restart=always` + `RestartSec=10` and **no `StartLimitIntervalSec`/`StartLimitBurst`**,
   so systemd's default burst limit (5 restarts / 10s) can never trip when restarts are
   spaced ≥10s apart. The F3 `hard_exit()` fires when an I/O worker is wedged past the
   grace. Against a *permanently* wedged target (dead NFS mount, hung SCM call) this is a
   10-second crash loop: exit → restart → arm the same rule → wedge → exit. Windows SCM
   recovery policy is the equivalent.

   **This is a security finding, not only an ops one.** Anyone who can wedge a read on a
   watched target inside a Baseline's scope (a black-holed NFS/SMB mount, a hung SCM or
   registry call) gets a **whole-agent** denial-of-service primitive: the crash loop downs
   every plugin, the heartbeat, and every other rule, not just the offending one.

   So the two candidate answers are **not** equivalent, and 7.7a must not treat them as an
   implementer coin-flip:
   - **Primary: degrade-and-skip-that-rule.** A wedged read isolates to its own rule and
     the agent keeps running everything else. This bounds the blast radius to one rule and
     is the required default. (It is the same "free the admission slot on deadline"
     property R3's intra-class note pins - the two findings share one mechanism.)
   - **`hard_exit()` is reserved for a genuinely uncancellable orphan** (a worker that
     cannot be cancelled and would otherwise run through static teardown - F3's original
     purpose), never as the routine answer to a wedged target. Bound it with a per-boot
     F3-trip cap.
   - **Belt-and-braces backstop:** add `StartLimitIntervalSec`/`StartLimitBurst` to the
     unit so any regression that still loops enters `failed` (paged) instead of restarting
     forever, and pair it with a **server-side flap detector** (repeated short-lived
     sessions from one agent) - a fast crash loop may exit before the heartbeat rail is
     even wired, so the agent cannot always self-report, and the F3 KV marker (R4) can go
     unreported.

   The F3 trip should page - a wedged read in the kernel is not routine.
3. **Enforce cutover** — Service/Registry remediation on the consumer thread;
   never-drop enforce lane; dequeue-time re-gate; the withdrawal disarm-push trigger
   contract (reconcile the armed set — `full_sync` today, or a new per-rule
   teardown-on-delta in `apply_rules`; §Enforce path); #2014 policy enforced;
   resilience preserved; Service-arm-latency ceiling met. Parity (zero-tolerance for
   enforce event types) + resource + evidence-continuity gates.
4. **Health surface** — `action == "status"` ingest, `guard_healthy` persistence
   (unknown-default, PG-ladder-coordinated), REST status stubs filled,
   `get_guardian_status` MCP tool (audited via the MCP set-and-proceed path, not REST
   fail-closed — §Health/MCP), presume-dead liveness,
   trust-boundary corroboration, **and the `unsupported` status-token wiring** (proto
   comment, store vocab, OpenAPI enum, MCP output schema, ingest parser, fold-guard
   test — §Platform-rejection). Doc: rewrite the `docs/user-manual/guaranteed-state.md`
   "the `/status` endpoint returns placeholder zeros — do not consume" caveat, and add
   `unsupported` to the published status vocab in `docs/user-manual/rest-api.md` +
   `guaranteed-state.md`, now that it is live (enterprise-readiness, docs-writer).
5. **Legacy deletion** — remove `guard_service.cpp` / `guard_systemd.cpp` /
   `guard_registry.cpp` / `guard_file.cpp` and the `guards_` map; the switch
   becomes hard on/off. Ships a `changelog.d` **"Breaking"** fragment (the flag
   changes from a routing selector to a hard kill-switch) + final resource-gate
   evidence.

## Doc / CLAUDE.md follow-ups

- Add a Guardian-spark routed-concern pointer to CLAUDE.md → ADR-0021 + this doc.
  Stage 1 code is in-tree, unconsumed, with no pointer today (docs-writer SHOULD).
  Deferred to **rung 1** (when SparkEngine is first instantiated in `agent.cpp`,
  the natural trigger) because CLAUDE.md is already over its own 40k-char budget
  (42,991) — trim it in the same rung before adding the row.
- `docs/user-manual/mcp.md` carries a pre-existing gap (missing `get_guardian_schemas`);
  rung 4 documents `get_guardian_status` and closes both.
- **Rung 1:** document `--spark-disable` / `YUZU_AGENT_SPARK_DISABLE` (the per-rung
  default table + the boot-restart requirement) in `docs/user-manual/guaranteed-state.md`
  — a CLI flag is `--help`-discoverable but the posture/defaults are customer-facing
  (enterprise-readiness).
- **Rung 2:** add an interim caveat to `docs/user-manual/guaranteed-state.md` — a
  cross-platform Baseline against an unsupported mechanism (macOS; Linux-without-libsystemd
  for Service; any non-Windows host for File/Registry) shows `pending` through rung 3;
  disambiguate from a non-reporting agent via the fleet gauge / audit-on-arm trail,
  not device liveness (enterprise-readiness).
- **Rung 4:** add `unsupported` to the published status vocab in
  `docs/user-manual/rest-api.md` (`/status`, `/status/{agent_id}`, `/device-compliance`
  `guards[].status`) and `docs/user-manual/guaranteed-state.md`, alongside the
  placeholder-zeros caveat rewrite already noted in the ladder (docs-writer).

## Verification

- Rung acceptance tests as listed; full agent suite green on Linux, Windows
  (DGRHP), **and macOS/Darwin** after each rung. The Darwin suite is mandatory
  (`docs/darwin-compat.md`) because Stage 2 adds macOS-specific behaviour — the
  no-mechanism `unsupported` path (§Platform-rejection — all three mechanisms are
  absent on macOS, so File/Registry/Service rules all reject there) and the
  `--spark-disable` selection — so a macOS-only regression in exactly that path must
  not pass the per-rung gate.
- Parity: Guardian §24 invariant tests pass unchanged; scripted-scenario event
  streams within tolerance (zero-tolerance for enforce types). The
  re-arm/initial-eval contract is a rung-2 parity assertion (offline-drift-caught,
  no restart re-enforce storm).
- Resource: `/test` perf shows the O(rules)→O(mechanisms) real-OS-thread drop at
  rung 2 (resident watch threads; the Windows File mechanism's periodic per-directory
  verification threads since #5719 item 5 are extra and are not O(mechanisms); the Windows Registry
  mechanism's per-key verification workers are extra in the same way, but only when the operator
  enables it: off by default, floor 5 s).
- Health surface: `yuzu_fleet_spark_*` os-labelled gauges visible in UAT
  `recompute_metrics`; REST `/guaranteed-state/status[/{agent_id}]` and the
  `get_guardian_status` MCP tool return real per-rule health; a
  `service-status-change` rule (and, being Windows-only, a File/Registry rule) on
  macOS surfaces as `unsupported`, not silent; a killed system bus flips its rules to
  `errored` within the liveness bound.
