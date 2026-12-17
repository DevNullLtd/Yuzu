# Spark flip gate - `prefer_spark` cutover readiness (ADR-0021 rung 7.7)

This is the canonical, committed record of what gates flipping `prefer_spark` true
(`agents/core/src/agent.cpp:835`). It supersedes #2298 (closed 2026-08-11 with stale
checkboxes, not backfilled) and retires the local-only plan file that stranded these
criteria outside the repo - #3438's exact complaint. Do not maintain a parallel
local plan once this doc exists; update this file instead.

**A structural warning up front, discovered while writing this doc**: #2233 (the
rung-7.7 activation-readiness checklist this document's §2 tracks) was
auto-closed on 2026-09-02 by the repo's `close-linked-issues` workflow because
PR #3821's body said "closes #2233" - but PR #3821 only completed item 3 of the
issue's 10-item checklist. Items 1, 4, 5, 6, 7, 8, 9, 10 were still literally
unchecked `[ ]` in the issue body at time of writing. This is the identical
failure mode #2298 suffered and that this gate doc exists to stop repeating,
now reproduced by automation on its successor issue. §3 below tracks the real
state from the checklist content, not the issue's `CLOSED` state.

**Resolved (Dave, 2026-09-02):** #2233 is replaced, not reopened. Its genuinely
open items were re-filed fresh as **#3847** (items 1/4/6 - items 1 and 6 DONE via
#3884, merged 2026-09-03; item 4 DONE via #3961, merged 2026-09-04T15:20:25Z -
**#3847 itself is now CLOSED**, its residuals tracked at #3953/#3966, see §3 row 4)
and **#3848** (item 9) - every one of §3's 10 rows below carries its
actual disposition. #2233 itself stays closed; recorded on #3438. The underlying
automation gap (a checklist issue auto-closing on a partial-scope PR) is tracked
separately as **#3849**.

## 1. Status header

| | |
|---|---|
| Gate state | **OPEN** - 1 of 9 flip-green criteria evidenced |
| Shipped posture today | `prefer_spark=false`: legacy `IGuard` is the sole live *detection/enforcement* path. Spark itself is **not** dormant - `SparkEngine` is constructed and runs observe-only from boot (`agent.cpp:1207/1225-1226`, logging "instantiated OBSERVE-ONLY"), attempting to register all three mechanisms (`:1222-1224`), though registration is platform-gated and silently no-ops off-platform (`spark_mechanism.hpp:25-31`): all three succeed on Windows, only Service succeeds on Linux-with-libsystemd, and none succeed on macOS or Linux without libsystemd. A Guardian consumer (`guardian-spark`) **is** registered with `SparkEngine` at every boot that instantiates it (not under `--spark-disable`, §6, nor after a boot-time construction failure), independent of `prefer_spark_` (`guardian_engine.cpp:1406`) - what's actually absent is any *armed* rule: `reconcile_rule_locked`'s `try_spark = prefer_spark_ && spark_availability_ == Available` gate (`guardian_engine.cpp:1244`) is always false in production, so the registered consumer's handler is never invoked. This is the fact that determines today's blast radius if `prefer_spark_` were ever flipped outside the documented process: the consumer plumbing is already live, so such a flip would take effect immediately with no additional wiring step in the way - not a safety margin. (Three pre-existing code sites - `agent.cpp:1194/1226`, `:3935-3936` - still say "no consumer at rung 1" in comments/log text; that's now stale relative to the corrected claim above, tracked as a separate doc/code drift, not fixed in this PR.) Nothing in this doc describes current production *enforcement* behavior - it is a readiness gate for a future flip (this document's own top-level PR-5, the flip PR itself - genuinely still not yet written as of this update. **Disambiguation (PR #4529 review round, 2026-09-18): this is NOT the same "PR-5" as §3a's async-arm-acknowledgment track's own internal fault-wiring sub-ladder**, which as of this update has 4 of its 5 pieces merged (5a-5d) and 5e open as PR #4529 - see §3a for that ladder's real status. This row's "not yet written" claim is about the flip PR itself, unaffected by §3a's progress). |
| Evidence commit | _(placeholder - filled by PR-6, the evidence closeout PR)_ |
| Sign-off | _(blank - filled by PR-6 once every §2 criterion is green **AND** every §3 row not at a terminal disposition (RULED closed / DONE with no residual / Moved to P3 / Fixed) is itself resolved or explicitly risk-accepted - §2 alone is not the whole gate. Row 4 (#3847) is now fully DONE (items 1/6 via #3884, item 4 via #3961) - superseded by its own residuals, **#3953** and **#3966**, both RESOLVED via `fix/3953-3966-outbox-hardening`, **merged as PR #3982** (`1e7a5346c`, 2026-09-05T18:09:10Z; verified 2026-09-06 via `gh pr view 3982`, not carried forward stale); five of #3953's six items fixed directly, item 5 filed separately as #3972 - **not** risk-accepted at the time, see §5's entry for why. Row 3's #3816 residual is now DONE via **PR-2e** (`fix/3816-guardian-io-executor-abandonment-signal`, merged to `dev` ahead of PR #3982) - #3831, row 3's other residual, was already DONE via #3884. **#3972 is implemented by the bounded symmetric cross-lane launch hold (H = 1 s, N = 64) in PR #5776, awaiting merge and flip-time soak** (merge SHA/date: fill post-merge, as the precedent cells do; **#3980 implemented by the same PR**, loop-tail orphan probe); its server-side residual is **#5690** (the same-second census tie), already C-1 residual (c) in §5, which still gates. As of this PR the remaining gating items are #5690, the flip-time soak and the engine-level TSan run (#5766), each named in §5, plus two of the three PR-2d follow-up items recorded in §5's own register - the three sre observability gaps and the `yuzu.guardian_backend` server-side-reader gap (compliance-officer); the third, `guard.errored` census recognition (PR-2d follow-up C-1), is RESOLVED by the fix for #5667 (mapping and tests verified by the `[pg][guaranteed_state_store][census]` test case "guard.errored maps to the errored census state (C-1)" in `tests/unit/server/test_guaranteed_state_store.cpp`; residuals (a)-(d) recorded in the C-1 bullet of section 5, #5674/#5675/#5676/#5690, also gate), **plus two #4045 items recorded in §3a and §5: the fleet-visible baseline-persist signal (F14 precondition; #5605) and the real-File-mechanism run the operator required before merge (DONE 2026-10-08, passed: in-process harness, section 3a)** (the third #4045 item, the `stop()` deadline wall, #5604, is addressed by the stop busy budget (bounded in the measured cases; see the limits below); its slow-I/O residual, an fsync stall and, on Windows, SQLite's own file-I/O retries outside the busy handler, is a flip-gate item recorded in section 5; its journal-loss route needs, before the flip, either a fleet signal for journal records lost at stop or explicit risk acceptance by the F14 sign-off owner, section 5) - row 9 (#3848/#2818) is fully DONE, both merged (PR-2c merged; PR-2d merged as **PR #4075**, `2026-09-07T13:41:24Z`, closing #2818 the same run - **corrected round, 2026-09-07, superseding this cell's own earlier "not yet pushed" wording**, verified live via `gh pr view 4075`/`gh issue view 2818`; see §3a) - checked here, not folded into a 10th criterion. **Non-gating but tracked** (pre-existing production defects unrelated to `prefer_spark`, named here so none exits this ledger by omission, per compliance-officer's Gate 6 finding): **#4020** (P0, `AuthManager` has no AuthDB fallback on a cache miss) and **#4021** (P0/security, Guardian's baseline-on-arm rebaselining silently reclassifies a still-drifted no-`expected` rule as compliant on any unrelated fleet mutation) - both found during this PR's own criterion-5 evidence-gathering (see §2 criterion 5). **#4252** (task, `guardian_enforced_on_platform()`/`StateRollup::total()` double-count a Linux Service rule's real status row against its `notimpl` bucket at BOTH `guardian_routes.cpp:421-423` and `:1699-1703` - not just the first site - live today via legacy, RULED non-gating - see §8's tenth-round paragraph) has a different provenance: split out of **#4044** in the tenth round below, not from criterion-5 work. **#4044 itself: RULED (2026-09-10).** Deliberate - (a), see §8's ruling paragraph. **Still open, not risk-accepted-away** - its own action item, the `guaranteed-state.md:15` doc edit, is deferred to PR-5 per the pre-existing Scope note (also now a named §7 checklist item, not just recorded here) rather than applied in this doc-only PR; its double-counting risk is CONFIRMED (not dormant) and now tracked independently as #4252, not gating #4044's own resolution. **Also gating, added with the #4472 fix and now narrowed:** the post-K late-failure recovery decision, #5459, is RESOLVED by option D (§3a; the ruling record is there). What still gates the flip from it is not an item of the §2 criteria or of the §3 table; it is the accepted-cost rows in §3a that carry a measurement or test precondition: AC-1 (the unbounded hold and the server's re-push rate; its endpoint journal-eviction measurement, FU-1 / #5504, is ruled MET with stated limits), AC-9 to AC-14 (the safety valve and the known limits), and the rows added by the option D governance run, AC-15 to AC-17, AC-18's flip preconditions (a) to (e) (#5718, #5719; (b) is implemented by #5719's rebuild-reason line and counters, whose Spark-path counts stay zero until the flip; see the preconditions beside AC-18 in §3a for the line and for which counters can move earlier), with FU-10 and FU-11 (each now covered by a named test, `[5459fu10]` and `[5459fu11]`, which pin only what AC-16 and the §3a follow-up entries record them asserting; the journal-eviction measurement FU-1 was ruled MET with stated limits on 2026-12-13, see AC-1; everything those fake-mechanism tests do not exercise stays unmeasured and still gates) and FU-15 (#5549) and FU-16 (#5550) (a flip precondition), and FU-17 (#5551) (a test gap)_ |
| This PR | PR-1 of 7: PR-1 (this doc) → **PR-2a (#2233 items 1/6/7 → #3847's original 1/6 slice + #2993; + #3831 batch) - DONE, merged as #3884, 2026-09-03** → **#2233 item 4, #3847 narrowed to this alone - DONE, merged as #3961, 2026-09-04T15:20:25Z - fixed the drain worker's stalled-sink hazard: `drain_bounded()`'s injected `send` now runs on a detached `GuardianOutboxSendExecutor` (guardian_outbox_send_executor.hpp) - one single-flight instance per lane (lifecycle, compliance/health) - instead of the worker's own joined thread, so a stalled sink no longer wedges journal maintenance or the next drain tick; covered by the orphan-exit contract (`GuardianEngine::active_io_workers()`), same as the existing state-reader/arm-disarm executors** → **PR-2c (fault-injection seams + item-9 TSan rerun, #3848) - DONE for #2815/#2833/#2839, merged to `dev`** → **PR-2d (the #2818 fix, `fix/2818-subscription-death-notification`) - DONE, see §5** → **PR-4 (promtool CH-2/CH-5-PROM) - DONE, merged as #3858, 2026-09-02T13:00:49Z** → **PR-2e (#3816's design PR) - `GuardianIoExecutor` abandonment-signal API, shared by `GuardianSparkRuntime` + `GuardianStateReader` - DONE, merged to `dev`** (filed 2026-09-01, predating this doc, missing from this doc's first draft and added only after a PR review caught the omission; see §3 row 3 for the fix itself) → **#3953/#3966's fix - DONE, merged as PR #3982 (`1e7a5346c`, 2026-09-05T18:09:10Z) - closes row 4's residuals, item 5 filed separately as #3972** → **#3972 + #3980's fix - bounded symmetric cross-lane launch hold + loop-tail orphan-stall probe + `yuzu.guardian_send_order_hold_releases` heartbeat tag - implemented in PR #5776, awaiting merge and flip-time soak (merge SHA/date: fill post-merge, do not mark DONE before then); addresses row 4's item 5 and the #3980 filing, residual #5690 stays open** → PR-5 (the flip) → PR-6 (evidence closeout). Sequencing note for §8: PR-4 landed independently of #3816 (neither blocked the other), so Rig A/B provisioning (which follows PR-2a/PR-2c per §8) was never delayed by #3816. PR-3 (#2233 item 8) was dropped before this doc was written - item 8 moved to the P3 lane (§3 row 8). PR-2b (item 5) is dropped by this doc (§3 row 5). |
| Re-verified against | `origin/dev @ bd387afec` (2026-09-02); the kickoff plan's citations were pinned to `880900f1e1` - every file:line citation below was re-checked against the newer HEAD, not copied blind. Drift is called out inline where found. |
| Last full re-verification | 2026-09-02, this PR, against `origin/dev @ e333b6cb2` post-rebase (no cited file changed between `bd387afec` and `e333b6cb2` - checked directly). Two later fix rounds (same date) added content re-verified against the same base: #3816 itself (§3 row 3, citing `guardian_spark_runtime.cpp:379-389`, `guardian_io_executor.hpp:376-388`, and `guardian_state_reader.cpp:59-71`), plus independent review nits folded into the same rounds (the "Shipped posture" rewrite citing `agent.cpp:1207/1222-1226`, `guardian_engine.cpp:1244/1406`, `spark_mechanism.hpp:25-31`; the §6 em-dash fix at `agent.cpp:1196`; the §5 "unbounded" addition at `spark_engine.hpp:540-543`). A third round, this PR's own PR-4-merged update, re-based this branch on `origin/dev` post-#3857-merge and re-verified its new citations (`tests/prometheus/yuzu-guardian-journal-extracted.test.yml`'s CH-2a/b/c and CH-5-PROM cases 1-6, `docs/prometheus/yuzu-alerts.yml`'s `TelemetryDark` rule expression) directly against `origin/dev` at that later point, not against `e333b6cb2`. A future reader should treat any citation as unverified past this point until re-run; there is no automated staleness check on this doc. A fourth round, this PR's own item-4 fix, re-based this branch on `origin/dev` post-#3884-merge (`c7febf76a`) and re-verified §3 rows 1/6/7 and row 3's #3831 sub-clause against #3884's actual merged content (`gh pr view 3884`, merge commit `282c3b58a`) rather than the peer-session summary that first reported it - directly, not by re-derivation from the earlier citations above. A fifth round, this PR's own governance fix-up (two BLOCKING concurrency defects found independently by two Gate 2/3 reviewers in the fix's first draft, both fixed; a new direct-coverage test file added), re-based this branch a SECOND time onto `origin/dev` at `e2f745606` (an unrelated ccache/CI PR, #3917, had merged in between) and re-verified every row-4 file:line citation against the post-fix-round tree directly. A sixth round, a fresh doc-only follow-up PR after #3961 merged (`acd83bd48`, 2026-09-04), fixed row 4's stale "awaiting merge" status, its `wrapped_send()` line-number drift (`:389`→`:408`), a self-contradiction where the row still stated a residual count the same PR's own synthesis doc claimed had been dropped, updated the §1 Sign-off row to point at #3953 and #3966 (superseding row 4/#3847 as the gating items, item 4 now DONE), and folded #3966 (a post-merge external adversarial review's admission-race finding, not fixed by anything in this branch) into row 4's own body text as well. This round went through its OWN governance (Gate 2 security-guardian+docs-writer, Gate 4 happy-path+unhappy-path+consistency-auditor, Gate 6 compliance-officer+sre+enterprise-readiness) after an earlier ungoverned push of the same PR was caught and corrected; that review found and fixed three more instances of the identical staleness class in locations the first pass missed - §1's "This PR" ladder row (still framed item 4 as in-flight), a §0 intro-paragraph clause with the same problem, and an overstated "same bounded-by-join reasoning" claim about #3966 relative to the row's other, dormancy-bounded residuals - plus a #3966/#3953 scope-conflation defect the first commit introduced and a markdown bold-span break caught before commit via a bold-marker-count check. Verified directly against `origin/dev @ acd83bd48` - the merge commit itself, not a peer-session summary. **Separately, PR-2e** (a later, distinct PR on branch `fix/3816-guardian-io-executor-abandonment-signal`, built off `origin/dev @ 6d40b3993`) re-verified and fixed row 3's stale `#3816` citations (`guardian_spark_runtime.cpp:379-389` had drifted to `:487-506` pre-fix; row 3's `guardian_io_executor.hpp:376-388`/`:386`/`:387` citations were rewritten to describe the post-fix code, which no longer has that structure) and shipped the fix those citations were tracking - see row 3's own closing paragraph. **Separately, PR-2c** (this PR, #3848, branch `test/3848-spark-fault-injection-matrix`) added §5's #2815/#2818/#2833/#2839 register in three rounds: an initial pass (`6dec4c379`) against the tree at that time; a correction (`792eab501`) after adversarial review (Kimi+Codex) found stale #2839 Windows-evidence wording; and this round (`1fcd82499` + this edit), after governance Gate 4 (consistency-auditor) found the §1 status ladder had fallen out of sync with §5's own PR-2d escalation, and Gate 6 (compliance-officer) found the #2839 entry's "4/4 stable" Windows-hardware sentence had narrowed in scope without being reworded, once two later commits (`1a2855e43`, `0cdd6bb2a`) added further Windows-only production code after it was written - closed with a second real DGRHP hardware round covering both, see the #2839 entry above. **Separately again, this doc-only follow-up** (branch `docs/spark-flip-gate-ch5-findings`, built off `origin/dev @ 57ec64433`, 2026-09-05): records the DGRHP exploratory CH-5-UAT pass (§4, §8) and its two production-defect findings, re-verified directly against this same base - `spark_registry.cpp`'s watcher-callback path and `guardian_spark_runtime.cpp`'s `build_entries()` for the event_id-timestamp semantics (§4), `agent.cpp:2269/:2643` for the Heartbeat deadline claim and its subsequent retraction via a live bounded repro on the DGRHP rig itself (not a citation-only check), and `spark_mechanism.hpp:25-31` for the BigColin platform-blocker citation (§8). Not a numbered PR-1..PR-6 slot - this is evidence toward the CH-5-UAT driver step in §4's own PR-sequence paragraph, which sits outside that ladder. **A seventh round, this same doc-only PR's own `/governance` pass** (Gate 2 security-guardian+docs-writer, a discretionary Gate 3 `authdb` review given the section's falsifiable AuthManager/AuthDB claims): corrected an already-wrong-once root-cause claim's remaining incompleteness (the "not against Postgres" framing omitted the post-password `is_active` check; filed **#4020** for a distinct, more serious cold-cache gap it surfaced), replaced an unresolved "arm-on-spark not independently confirmed" hedge with direct log evidence (`agent.log`'s `detection backend = spark` line, same restart, same second, verified against `agent.cpp`'s own comment that it shares the heartbeat tag's derivation function), connected the baseline-on-arm observation to the already-filed `#3990` and filed **#4021** for the compounding gap, corrected a wrong constant attribution for the ~5-minute periodic cadence (`kGuardianFileLaneCadenceMs`, not `errored_refresh_ms` - the latter structurally cannot re-fire on a persisting divergence), fixed a "twice" vs "three times" self-contradiction, and fixed a cross-reference claiming content was "recorded in §4/§8 below" that was never actually added there. Verified directly against `origin/dev @ a7b47ebda` (fetched and merged fresh into this branch before the review started). **An eighth round, Gate 4 of the same `/governance` pass** (happy-path+unhappy-path+consistency-auditor): found the dashboard-edge claim (`guardian_routes.cpp`'s `render_events_fragment`, `guardian_ui.cpp`'s `.et-drift_detected` class) was source-traced but never actually observed - fixed by fetching `GET /fragments/guardian/events` live against DGRHP and citing the real rendered response; found the "three times, in ONE arm window" header still contradicted the "two arm windows" summary after the seventh round's own fix (the header, not the summary, was wrong); found PR #3982 was cited as "not yet merged" in three places (§1 rows, §3 row 4) when `gh pr view 3982` shows it merged 2026-09-05T18:09:10Z as `1e7a5346c`, predating even the eighth round's own base; found a §3-vs-§4 cross-reference misattribution for the #3989 retraction; and found #4021 (but not #4020, judged out of this doc's own spark/guardian tracking scope) needed a §5 cross-reference next to the existing #3990 entry it compounds with. Verified directly against `origin/dev @ a7b47ebda`, same base as the seventh round - no new upstream commits landed during Gate 2-4's run. **A ninth round, a separate live Linux Service-type drift session on Rig B/BigColin** (branch re-based onto `origin/dev @ c926a171d`, 44 commits ahead of the eighth round's base by this point - the branch had gone stale again in the interim): added the sudoers-grant/Baseline-deploy/`guard.compliant` content in §8, re-verified directly against this new base - `guardian_engine.cpp`'s `attach_rule`/`emit_compliant_edge` call, `guardian_routes.cpp`'s "not deployed" badge and baseline create/deploy fragment routes, `docs/user-manual/guaranteed-state.md`'s Linux service compliant-edge limitation, `docs/os-capability-matrix.md`'s Linux service enforcement-deferred note. This round's own `/governance` pass (Gate 2/3 security-guardian+docs-writer+architect, Gate 4 happy-path+unhappy-path+consistency-auditor) found and fixed: an overclaim ("no error anywhere" - the dashboard actually shows a badge), an unfiled ADR-1005 gap (cross-referenced to the existing duplicate **#3266** instead of filing new), the `guard.compliant`-on-Linux discrepancy (filed **#4044**), a closing-summary overclaim implying dashboard-confirmation parity between DGRHP's and Rig B's evidence when DGRHP's own text disclaims catching its own rule's event, a citation-fidelity nit (a truncated quote), and this ledger row's own staleness (no ninth-round entry existed until this sentence). **Separately, PR-2d** (this PR, branch `fix/2818-subscription-death-notification`, built off `origin/dev` after both PR-2c/#3985 and #3982 had merged) fixed #2818 itself - see the #2818 entry above for the full shape - and updated this row's own §1 Sign-off/"This PR" ladder lines and Owner/Milestone/Revisit-trigger fields to reflect that all four issues in this register row are now resolved. Verified directly against the tree at that branch point, not a peer-session summary. **A tenth round, this PR** (branch `docs/4044-linux-compliant-edge-doc`, built off `origin/dev @ cf34e345a`): rules #4044 as (a) - deliberate - with fresh direct-code citations (`guardian_emit_decider.hpp`'s doc comment, `guardian_rule_eval.cpp:165-167`'s `eval_service` comment, and the introducing commit `97ece94d0`'s own message), independently confirming D4 in `docs/spark-legacy-delta-registry.md` rather than superseding it. Re-verified the Scope note immediately above still applies and left `guaranteed-state.md` untouched per it. Confirmed the Gate 6 `sre` double-counting finding in code (`guardian_push_builder.cpp:87`, `guardian_routes.cpp:260-261/398-424`) rather than treating it as still-dormant, and split it out as **#4252**. Verified directly against `origin/dev @ cf34e345a` - the merge commit itself. **An eleventh round, rung 9c PR-6 item 2** (branch `feat/3990-r57-t2-remeasure`, R5.7 T2 re-measurement, 2026-09-19): added this file's `#3990` R5.7 §5 sub-entry and the WAITING-attach-model qualifier on the `clean-v2` entry above it. Went through a genuine, independently-dispatched (not self-reviewed) full `/governance` pass on the whole branch diff - Gate 2 security-guardian+docs-writer, Gate 3 cpp-expert+cpp-safety+quality-engineer, Gate 4 happy-path+unhappy-path+consistency-auditor, Gate 6 compliance-officer+sre+enterprise-readiness, 11 agents total - which found and fixed one BLOCKING defect in the R5.7 measurement driver itself (a fence-violation classification bug in `sweep_incomplete()`, independently re-discovered by three of the eleven agents after two EARLIER self-review passes had incorrectly recorded it as fixed - see that finding's own superseded ledger rows), plus three more real correctness gaps in the same driver (a concurrent-writer content-blind race, a `run_id` second-granularity collision, a missing tail-truncation guard on the post-run reclassification sweep) and one exception-message truncation gap that kept the sensitive half of an SSH error string instead of discarding it. The one finding against this file (a margin→threshold fix in the new R5.7 §5 entry) is applied in this same commit; no pre-existing content was touched. Verified directly against `origin/dev @ 98b8bbe98` (this branch's own merge base at governance time). **A twelfth round, still this same branch**, covers three further rounds the eleventh round's own entry never recorded (consistency-auditor Gate-4 finding, PR #4614 full-mandatory-set review, 2026-09-19). Round-2 (`b81b29448`, Gate 8 re-review of the eleventh round's own fix) closed a second SSH-exception leak site `ssh_ps()`'s first fix had missed, a fixture-coverage gap in F22 (single-row-only, closed with a mixed-batch Case D), and a dropped residual-risk comment. Round-3 (`5fd6e3f33`, a further Gate 8 pass) fixed a self-contradiction in this entry's OWN eleventh-round text (the "no finding touched this file's own content directly" clause, corrected above) and narrowed an older changelog fragment's now-false "fixed via X" claim. Then PR #4614 (this branch's own push, `a1b6cbf94`..`4bea81a43`, 8 commits) responded to an external bot review ("Doomgoose") plus six further internal scoped-governance rounds (unhappy-path, docs-writer, cpp-safety+quality-engineer, then a full mandatory-set pass: security-guardian, cpp-expert, happy-path, consistency-auditor, compliance-officer, sre, enterprise-readiness) that together found and fixed: two real correctness gaps in the cohort-fetch fix itself (ever-succeeded vs. last-attempt fetch tracking; a single tainted rule voiding a whole cohort's genuine evidence, inverted from this file's own asymmetric-cost doctrine); a false-assurance gap in the new race test's own docstring (claimed protection against an in-lock-reordering regression no runtime test can detect - proven by a reproduced mutant passing 3000/3000 runs under a real TSan build); a missing RAII join guard and an under-specified error check on that same test; a literally-false persisted evidence label; a BLOCKING Resource Ledger policy-floor omission; and the governance-ledger completeness gap this very twelfth-round entry is itself evidence of correcting. No file:line citation in rows 1-11 above was touched by any twelfth-round finding - they all landed in `fullsync_blackout_diag.py`, `test_guardian_spark_runtime.cpp`, changelog fragments, and the governance ledger itself, not in this doc. Verified directly against the branch's own commit history. Not yet pushed as of this entry - 8 commits ahead of `origin/feat/3990-r57-t2-remeasure`. |

## 2. Flip-green criteria (1)–(9)

All start unchecked. Each gets its evidence link recorded here by PR-6.

- [ ] **1. Full `/test`, including previous-release upgrade, with `prefer_spark` active post-upgrade.**
- [ ] **2. TSan/ASan clean** - the item-9 focused rerun (§3 row 9) plus PR-2c's per-issue
      fault-injection scenario matrix (§5). **Both halves BUILT in PR-2c (#3848)**; the
      checkbox stays open until PR-6 records the run against the flip tree.
      **EVIDENCE SOURCE IS A LOCAL TSan BUILD, and must be stated as such wherever this
      criterion is signed off.** The new checkpoint is tagged `[tsan-heavy]`, which
      `tests/meson.build` filters out whenever `b_sanitize == none` - so it runs on NO PR
      and NO push CI leg - and the nightly TSan job runs against `main`, not `dev`. There
      is therefore no CI artefact for this criterion and there will not be one before the
      flip: whoever signs it off must run
      `meson setup build-linux-tsan -Db_sanitize=thread` themselves and paste the output,
      not link a workflow. The ASan half has the same shape with one extra step - the
      stock `x64-linux` vcpkg tree cannot run ASan at all (abseil poisons unused
      flat_hash_map slots at protobuf static-init time and trips a spurious
      `use-after-poison` before any test runs), so it needs the `x64-linux-asan` triplet
      built first; `triplets/x64-linux-asan.cmake`'s own header documents this.
- [ ] **3. 3-OS matrix**, written concretely: per-OS `yuzu.guardian_backend` heartbeat tag +
      `spark_running`/`spark_disabled` posture-key evidence captured (the tag is also visible as
      `yuzu_fleet_guardian_backend{os,backend}` and the per-device `guardian_backend` field, #2240), for:
      - Linux - Service mechanism on spark; File/Registry unsupported (left unregistered, per
        `agent.cpp`'s per-mechanism factory pattern).
      - Windows - all three mechanisms armed (File/Registry/Service).
      - macOS - all-unsupported, agent healthy (this is a tested pass state, not a skip).

      Evidence source, re-verified current: the backend-derivation log block is
      `agents/core/src/agent.cpp:1260–1286` (the `switch (avail)` over
      `GuardianEngine::SparkAvailability`, deriving the log line from the same function the
      `yuzu.guardian_backend` heartbeat tag uses - F7's anti-drift fix). `spark_failed_os`
      is computed at `server/core/src/agent_registry.cpp:2124` (incremented) /
      `:2296` (rolled up per-OS); its map is declared at `:1799`. (The kickoff plan cited a
      single line, `:1799` - that's the declaration; the actual per-event increment and
      rollup happen later in the same file, at `:2124`/`:2296` already cited just above -
      added here for precision.)
- [ ] **4. Gateway path evidence** - spark detection/heartbeat data surviving a gateway-proxied
      agent, not just direct-connect.
- [x] **5. UAT smoke**: arm on spark → induced drift → dashboard edge; `--spark-disable` rollback
      drill restores legacy enforcement (procedure in §6); journal gauges live (two
      `GET /metrics` reads against Rig B, 2026-09-06, ~15 min apart: `_pages` advanced
      124 → 154, confirming genuine progression, not just a non-zero snapshot;
      `_sent_labels`/`_batch_count`/`_batches_written` stayed flat between the two reads,
      consistent with their own metric descriptions - activity-triggered, not continuously
      incrementing - so only `_pages`'s progression is cited as proof of "live"; distinct
      from §4's CH-5-PROM alerting-rule logic); `/status`
      reports real `errored_rules` (this is PR #3175's fix - confirmed shipped, see "#2298
      sub-item confirmation" below). **The rollback-drill half was DONE 2026-09-04/05 (Rig B on
      BigColin, §6, §8)** - `--spark-disable` restart confirmed to restore legacy enforcement in
      ~8.6s, with a subsequent 14-hour clean run showing zero spark-state leak. **The
      arm-on-spark → induced-drift → dashboard-edge half is now ALSO DONE (2026-09-06, DGRHP,
      Windows, `file-change` mechanism)** - root-caused and fixed the two blockers the prior
      attempt left open, then attempted the full path three times across two arm windows (a
      second data point on Linux/`service-status-change` followed the same day, Rig B/BigColin -
      see §8's later update for that half): the
      first (corroborating-only - its `Emit` fired but was lost to an outbox stall before
      reaching the server, so it doesn't close the loop on its own) in the first window; the
      second and third (no restart between them) in the second window, each closing the full
      arm-to-dashboard loop:
      - **Root cause of the prior blocker, not just a retry** (corrected 2026-09-06: an
        earlier draft of this section attributed the stale login to `AuthDB`'s seed-once
        bootstrap making cfg edits inert; a peer session ("Rig Test", reviewing this PR
        before push) traced the opposite on the same build, and re-reading the source
        confirms that reading): `main.cpp` calls `auth_mgr.load_config(cfg_path)`
        unconditionally on every boot, populating `AuthManager`'s in-memory `users_` map
        straight from the cfg file's `username:role:salt_hex:hash_hex` line -
        `verify_password()`/`authenticate()` (`auth.cpp`) check the PASSWORD against *that*
        map, not against Postgres. So a cfg edit + a full server restart genuinely does
        reset a stale login, no `auth.users` touch needed - **but only for an admin row that
        already exists and is active; this recipe does NOT generalize to every account** (see
        the fenced scope below and #4020). That said, "not against Postgres" is
        narrower than it may read: both functions still make a live `auth_db_->get_user()`
        call AFTER the password check to confirm the account is still active
        (`auth.cpp` - "verify user is still active in DB (could have been soft-deleted)"),
        so a deactivated (not merely stale-password) admin row would still fail login with
        the identical generic 401 even after a correct cfg edit - only the credential check
        itself, not the whole login decision, bypasses Postgres. (Filed **#4020** for a
        related, more serious gap this review surfaced: `authenticate()`/`verify_password()`
        have no AuthDB fallback on a `users_` cache miss at all, so a dashboard-created user
        - never in the cfg file - can't log in after a fresh process restart; out of scope
        for this doc-only PR.) `AuthDB::seed_admin_if_empty()` is a separate, one-time
        Postgres bootstrap (seeds `auth.users` only when empty, for role/MFA lookups) and
        plays no part in either check above. The actual blocker in this session was the
        `/login` request shape below; a `DELETE FROM auth.users` + restart done along the
        way was not the fix and is not needed to reset this rig's admin login - a cfg edit
        + restart suffices. Separately, `/login` takes
        `application/x-www-form-urlencoded` (`extract_form_value`), not JSON - the wrong
        content-type alone produces the same generic 401 as a bad password, which is what
        actually cost the time here. The prior attempt's broken agent log capture (bare WMI
        `Win32_Process.Create`, no redirect) is fixed for good by launching with
        `yuzu-agent.exe`'s own `--log-file` flag - redirect-independent, survives any future
        WMI-launched restart.
      - **Live repro across two arm windows (no restart between the second and third edit)**:
        armed rule `dgrhp-drift-test-file` (`file-hash-equals` on
        `C:\rigA\drift-test.txt`, spark type `file-change`) confirmed armed via
        `/api/v1/guaranteed-state/rules` (armed at 2026-09-06T10:21:05Z, per the
        `guard.armed`/`guard.compliant` pair at that timestamp in the events log - the file's
        content at that instant became the new baseline `expected_value`. Whether that
        auto-rebaselining is correct for a rule with no explicit configured `expected`
        value is itself an open question this session didn't resolve - and a governance
        review of this doc found it compounds with an already-known trigger, **#3990**'s
        fleet-wide `full_sync` re-arm: any UNRELATED rule mutation anywhere in the fleet can
        silently reclassify a genuinely-still-drifted no-`expected` rule as compliant,
        with no remediation having happened. Filed **#4021** to track the fix; not
        addressed in this doc-only PR; #4021 later persisted the legacy capture, and #4045
        persists the Spark capture (the runtime stages it and the engine writes it), so the
        `prefer_spark` half of this laundering path is closed for a healthy store, with the
        residuals enumerated in AC-10 and in the design doc's section 24. DGRHP is one of
        this workstream's designated `prefer_spark` test rigs (§6 step 1's own procedure
        opens with "confirm ... agent running with `prefer_spark` active, spark armed"
        before any of this applies - the
        "Shipped posture today" row above is about the production default, not these rigs),
        and this is now directly confirmed rather than inferred from the `RIGA-DEBUG` log
        prefix alone (a locally-patched debug line, not present in this repo's source tree,
        so not by itself proof of which code path it instruments): the SAME agent restart
        that re-armed the rule at 10:21:05Z also logged, in the SAME second,
        `Guardian: spark path WIRED (prefer_spark=true); detection backend = spark` -
        `agent.cpp`'s own comment states this line is derived from the identical function
        (`guardian_backend_from_state`) the `yuzu.guardian_backend` heartbeat tag uses, "so
        this log and the tag can never drift apart" - so it is not merely circumstantial.
        This also closes a governance-review concern that the legacy Windows file guard
        (`guard_file.cpp`, `ReadDirectoryChangesW`) is itself event-driven, so an `Emit`
        firing "in the same second" cannot by itself discriminate spark from legacy - this
        log line can, and does. This confirmation is boot-scoped (it proves the backend at
        the 10:21:05Z restart, not independently re-checked at each later edit) - but
        `prefer_spark_` is set once at `GuardianEngine` construction and never reassigned
        anywhere in this codebase (no live-reload/toggle call site exists, confirmed by
        grep), and no further agent or server restart happened before the third edit, so the
        boot-time confirmation holds for the whole window. Separately, `reconcile_rule_locked`
        is the sole per-rule arm/disarm chokepoint enforcing mutual exclusion between the
        legacy and spark paths, and errors an arm failure rather than silently falling back
        (CLAUDE.md's routed-concerns spark row; not re-derived from this doc's own text),
        which rules out "backend is spark but this specific rule fell back to legacy
        anyway." First induced edit (2026-09-06T10:18:19Z, before the
        10:21:05Z re-arm above) fired an agent-side `Emit` in the SAME SECOND (`agent.log`),
        confirming the IOCP path fires immediately - but the resulting entry never reached
        the server (see the outbox finding below), so it doesn't count as a demonstration on
        its own. After restarting the agent and confirming a clean 0-pending outbox, a SECOND
        induced edit (2026-09-06T10:25:37Z) fired `Emit` in the same second again, and a
        `drift.detected` event carrying that same detection timestamp was visible via
        `GET /api/v1/guaranteed-state/events?rule_id=dgrhp-drift-test-file` when checked
        roughly 8 minutes later - `{"event_type":"drift.detected","detected_value":
        "80517dbd...","expected_value":"5584d13c...","timestamp":"2026-09-06T10:25:37Z"}`, a
        real hash mismatch, not a coincidental compliant re-arm (server-side ingest latency
        was not separately measured). A THIRD induced edit (2026-09-06T10:52:02Z), with NO
        agent or server restart since the second edit, produced a fresh `Emit` in the agent
        log at the same second (`11:52:02.118` local, PID `31856` - the same event-driven
        worker PID as the second edit, distinct from the periodic re-verification loop's PID
        `15844` seen re-flagging the still-unremediated second divergence every ~5 minutes in
        between - the convergence scheduler's file lane, `kGuardianFileLaneCadenceMs`
        [10-minute default, halved locally on this rig for this testing only, per §8's own
        note] - NOT `errored_refresh_ms`, which only re-fires on an Unhealthy/read-error
        state and structurally cannot be what's re-flagging a persisting compliant-vs-drifted
        divergence) and a NEW `drift.detected` event at `2026-09-06T10:52:02Z` - confirmed via
        REST within seconds this time. Its `detected_value` was the empty-file SHA-256
        (`e3b0c442...`), not the marker text's hash - the write raced the eval (PowerShell's
        `Out-File` truncates before it writes content, and the IOCP callback fired on the
        truncate), a real but benign timing artifact of the test method, not the mechanism -
        the divergence was still real and still detected. **Caveat this session didn't rule
        out**: if `ReadDirectoryChangesW`/the IOCP layer coalesces the truncate and the
        content write into a single notification rather than firing on the truncate alone,
        the persisted event's `e3b0c442...` value could be a permanent, misleading record of
        a state the file was never actually left in (post-write content never separately
        evaluated until the next periodic tick) - not re-investigated here since it doesn't
        change this criterion's own conclusion (a real divergence was detected end-to-end
        either way), but worth flagging for anyone citing this specific event later.
        **Dashboard-edge evidence,
        actually observed, not just source-traced** (a governance review caught that the
        first draft of this paragraph asserted the render path from source alone -
        `GuardianRoutes::render_events_fragment` in `guardian_routes.cpp` calling the same
        `GuaranteedStateStore::query_events()` the REST handler reads, and `guardian_ui.cpp`'s
        `.et-drift_detected` CSS class for the `drift.detected` type - without ever actually
        fetching the page; that source trace still stands, but it's plausibility, not
        observation, and the checklist item literally says "dashboard edge"): a live,
        authenticated `GET /fragments/guardian/events?type=drift.detected` against DGRHP
        (2026-09-06T12:10:12Z, after this paragraph's own review) returned real rendered
        rows, e.g. `<div class="event-item">...<span class="event-type
        et-drift_detected">drift.detected</span>...<strong>riga-reg-0800</strong> on
        <strong>ba901a98-...</strong></div>` - confirming the render mechanism live. The
        specific rows returned were from a different (registry-type, `riga-reg-*`) rule
        family, not `dgrhp-drift-test-file` itself - the fragment has no `rule_id`/`agent_id`
        filter and returns only the most recent 20 fleet-wide, and this rig had a large
        burst of other rules' drift events between this criterion's own edits and the later
        fetch. The mechanism is now directly observed; this specific rule's own row was not
        re-captured before being pushed out of the top-20 window.
      - **Retires an open campaign question, not just closes the checklist item**: the
        "one-shot registry/file watch" observation from the prior CH-5-UAT exploratory
        campaign (a second divergence in the same arm-window going undetected - not itself
        folded into this doc's own §3/§4/§8 before now, only into that campaign's own session
        record) was flagged there as possibly an artifact of outbox congestion rather than a
        real mechanism limit, never cleanly isolated. This
        session produced a SECOND and a THIRD distinct divergence inside the same arm-window
        (the third with no restart at all since the second, and a confirmed-healthy 0-pending
        outbox throughout), and both were detected immediately - the one-shot theory does not
        hold under clean conditions for the `file-change` mechanism; downgrade it from
        "unresolved" to "disproven as a general defect for file-change, was congestion-shaped."
        The original observation was on a registry-type rule, not re-tested here (Registry
        mechanism is also Windows-only File/Registry-class, same watcher family) - scoping the
        retraction to what was actually re-tested rather than the whole family. Not re-opening
        it as an issue.
      - **Also reproduces, live, a related-but-separate existing finding - not new, no issue
        filed**: after the server restart done during the login-fix sequence above (the
        `DELETE FROM auth.users` + restart step; agent process itself untouched at that
        point), the outbox `pending` count
        climbed from 787 to 1088 over several minutes and never drained, mirroring the
        `#2049`-shaped "Subscribe doesn't reliably reconnect after a server-only restart"
        symptom this workstream already has open threads on (§3 row 4's #3953/#3966 family;
        §4's retracted #3989 causal chain). The FIRST induced edit's `Emit` was almost certainly
        lost into this exact stall (its entry never surfaced server-side); the agent restart
        that unblocked the SECOND edit is the same documented workaround, not a new fix.
        Recorded here as corroborating evidence for the existing tracked gap, not filed
        separately.
- [ ] **6. Legacy-vs-spark parity capture**, any diff fully explained by
      `docs/spark-legacy-delta-registry.md`.
- [ ] **7. Resource evidence** vs `docs/spark-rebuild-baselines/`.
- [ ] **8. External gates green**: #2340 CH-2 + CH-5-PROM (promtool) - **done**, PR-4 merged as
      **#3858** (2026-09-02T13:00:49Z), still needs CH-5-UAT (UAT rig, Rig A - §8) before this
      criterion is fully green. CH-11 does **not** gate this criterion (ruled 2026-09-01 - see
      §4).
- [ ] **9. Rung-3-implementation-ready sign-off** + the enforcement-gap budget recorded. Already
      ruled 2026-08-23: the flip's enforcement gap (§3 row 2) is temporary with no fixed
      remediation budget attached - stated here, not re-litigated. (This ruling is recorded
      only in the delivery-plan draft this doc supersedes, not restated in any other committed
      doc - the substance is inlined here rather than cited by a bare decision label, to avoid
      colliding with `docs/spark-legacy-delta-registry.md`'s own differently-scoped decision
      labels of the same shape.)

## 3. #2233 item table

Re-pulled live (`gh issue view 2233 --json body`) on 2026-09-02, not transcribed blind from
the kickoff plan. The issue is `CLOSED` (auto-closed by PR #3821's "closes #2233", see the
warning at the top of this doc) but its checklist body is the source of truth here, and 8 of
10 items are still unchecked in that body. Every citation below was re-grepped against
`origin/dev @ bd387afec` - several of the issue's own citations have drifted (the file has
grown substantially, largely from PR #3821's rework); drift is called out per row.

| # | Item | State | Evidence (re-verified 2026-09-02) |
|---|---|---|---|
| 1 | Boot ordering | **DONE - both halves of the issue's bar now tested** | `guardian_->start_local()` runs at `agent.cpp:1292`, after `wire_spark_engine()` (call at `:1254`) and after `SparkEngine` construction (`:1207`) + `start()` (`:1225`) - ordering confirmed correct. #3884 (merged 2026-09-03, `282c3b58a`) added two tests in `test_guardian_engine_spark_reconcile.cpp`: `"PRODUCTION boot order: wire_spark_engine before start_local"` (`:1431`) proves the behavioral half - the issue's own bar verbatim, "test a non-empty cached KV policy armed during pre-network startup" - in the real production call order; `"source tripwire: Agent::run() calls guardian start_local() before opening the Subscribe stream (#2233 item 1, the pre-network property)"` (`:1558`) closes the half the behavioral test cannot reach (there is no Agent-level mocked-gRPC test harness): it asserts, by reading `agent.cpp`'s own source text, that `guardian_->start_local()` appears before `stub->Subscribe(&sub_ctx)` - a textual ordering guarantee, not a runtime one, but one that fails loudly if a future edit reorders them. Line numbers verified against THIS PR's own tree (this PR's own edits to the same file - the item-4 death-test rewrite and a comment fix, both in §3 row 4's scope - net to the same line count as #3884's original `282c3b58a`, so the citations happen to match both, but that is this tree's state, not a claim about `282c3b58a` in isolation), not from #3884's own PR description alone. |
| 2 | Enforcement posture | **RULED, closed** | Dave, 2026-08-28 (issue comment): hard flip, no enforcement preservation, no operator warning required, no `spark_enforce_active` signal required. |
| 3 | Arm/disarm liveness | **DONE - the liveness wedge, the #3831 residual, and #3816 are all fixed (#3816 by PR-2e, merged to `dev`)** | PR #3821, merged 2026-09-02. Routes File/Registry/Service arm/disarm off `registry_mu_` onto `GuardianIoExecutor`; fixes a `policy_generation_` undercount via a new 3-state `ReconcileOutcome`. A scoped Gate-8 re-review on the PR itself found and fixed 2 more guard-arming gaps of the same shape; one more (`arming_rollback`) deferred as **#3831** (title: "attach_rule's arming_rollback is armed after its own protected mutation"). **Fixed in code by #3884** (merged 2026-09-03, `282c3b58a`): `arming_rollback` is now promoted to function scope (`guardian_spark_runtime.cpp:225`, `.committed = true` at `:503`) - the same idiom PR #3821 already used for the other three guards it fixed, mirroring `prior_disarm_rollback` - relying on C++ stack-unwind ordering as the safety argument. Verified directly against `origin/dev @ 282c3b58a`, not from #3884's own PR description alone. **Tracking gap, not a code gap**: `gh issue view 3831` still reports **OPEN** as of this PR's re-verification - #3884's body lists #3831 among what it addressed but did not use a closing keyword, and nothing has closed it since; a future PR or a manual close should reconcile this, but the fix itself is confirmed shipped. *(Pre-PR-2e history, kept for context only - every claim in this paragraph through "flagged here so the full set is visible rather than #3816 alone" below describes code PR-2e has since removed; see the "#3816 fixed by PR-2e" paragraph at the end of this cell for the current state.)* A second, distinct residual was #3816 (filed OPEN - "GuardianIoExecutor has no abandonment-signal API - a late-succeeding arm/read ... can leak a live subscription/handle"; this row narrows that title-level framing - see below): a backend arm that succeeds just after its caller has timed out and abandoned it could leak a live subscription. `attach_rule`'s generation-based self-check (formerly `guardian_spark_runtime.cpp:379-389` pre-PR-2e; that self-check no longer exists on this tree, see below) narrowed this to a rare scheduling race on the caller's bounded-timeout path, but the code's own comment stated plainly "this is NOT airtight." A second, distinct trigger for the same leak was found later (`FortitudeEtc`, #3816 comment, 2026-09-02, during the #3831-batch Gate 8 review): `GuardianIoExecutor::run()`'s post-launch `cv.wait_until` wait (`guardian_io_executor.hpp:376-388`) sits outside `run()`'s own try/catch (which covers only admission/launch, `:294-372`); if that lock construction throws (a rare `std::mutex::lock()` failure, not a timeout - derived SHOULD/MEDIUM, E5 rare/near-E6), the caller-side exception can unwind before the erase that would make `still_wanted` return false, so the same leak can fire without any caller timeout at all. Neither trigger is fixed today. `submit_disarm_off_lock` (the disarm side) and `GuardianStateReader` (state reads) have no equivalent self-check at all - but their late-completion cost is narrower than a leak: a disarm or a state read that lands late simply completes with no caller left to consume it (`GuardianStateReader`'s blocking read helpers return by value with their OS handles - `FdGuard`/`HandleGuard`/`RegKeyGuard`/etc. - scoped as function-locals that close before return, per `guardian_state_reader.cpp:59-71`'s own comment: "the reader opens and closes within one call; nothing escapes") - wasted work, not a leaked handle. This narrows #3816's own title ("arm/read ... can leak a live subscription/handle") to arm-only; the issue's body agrees with this row, only the title is broader. The abandonment-signal API gap is shared by all three call sites; only the arm case actually leaks. Different defect class from #3831 (a mutation-ordering bug in the rollback path) - not subsumed by it or by anything else in this row. **Detection signal: none today** - `GuardianIoExecutor::Stats.counters[..].timed_out` (incremented at `guardian_io_executor.hpp:386`, one line before the discard-comment return at `:387`) and `GuardianSparkRuntime::backend_op_timeouts()` are both read only by unit tests, never wired to a heartbeat tag, log line, or metric; a real occurrence would be invisible fleet-side. #3816's own filed text states it "should gate the `prefer_spark_` flip (F14)", per the governance disposition that raised it (`ent-1`, `governance.d/2233-arm-disarm-liveness-M.4BNt5t.jsonl`); no ruling exists overriding that, so this doc treats it as **gating PR-5 only** (not PR-4, which is independent - see §1). A fully airtight fix needs `GuardianIoExecutor` extended with an abandonment-signal API shared by both `GuardianSparkRuntime` and `GuardianStateReader` - a design change, not a line-count fix, so it does not fit PR-2a's mechanical batch alongside #3831/#3847; no PR slot is assigned yet (§1). PR-5 cannot proceed until #3816 is either fixed or explicitly risk-accepted by a future ruling - it is deliberately NOT added to §5's risk-accept register here, since #3816's own text asks not to "silently ride along unaddressed." **Siblings, not ruled on here**: #2233 item 3's governance run (`governance.d/2233-arm-disarm-liveness-M.4BNt5t.jsonl`) produced seven open follow-up issues in total - #3816 and #3831 (both discussed above) plus five more, all confirmed OPEN: #3810 (backend-op-deadline config override, self-described as "dormant today ... becomes live at the F14 flip" - not a self-declared gate), #3811 (`rollback_spark_wiring_locked()` doesn't wait for `active_backend_op_workers()==0`, shares #3816's orphaned-worker shape, its own text corrects an earlier "fully dormant" assumption since `wire_spark_engine()`'s wiring/rollback path runs at boot lifecycle-only - but does not itself claim to gate the flip), #3812/#3813/#3814 (status-visibility and counter-precision gaps, no gating language found in any of the three). Of the seven, only #3816 self-declares flip-gating; whether any of the other five (#3831 is DONE in code, per above) should is not this row's call - flagged here so the full set is visible rather than #3816 alone. **#3816 fixed by PR-2e** (branch `fix/3816-guardian-io-executor-abandonment-signal`, merged to `dev`): `GuardianIoExecutor::run()` now delivers every result `fn()` returns normally exactly once - either to the caller's return value, or (if the caller already decided Timeout/Stopped) to a new `on_abandoned(T&&)` callback (a thrown `fn()`/`WorkerThrew` has no `T` to deliver and correctly reaches neither destination), both decisions serialized on the SAME wait-side lock (constructed once, held across `spawn_detached`, reused for `cv.wait_until` - no lock is ever constructed after launch). `attach_rule`'s old `still_wanted` self-check against `arming_keys_` (the "NOT airtight" mitigation this row previously described) is removed entirely - the executor itself now owns the decision, closing both triggers named above: the caller-timeout race (trigger 1) is closed architecturally by the exactly-once contract, and the wait-path exception (trigger 2, `FortitudeEtc`'s finding) no longer has a catchable post-launch failure to speak of - a `std::mutex::lock()` failure on the wait-side lock now happens strictly pre-launch and folds into the existing `IoFailure::LaunchFailed` (no new enumerator; `set_throw_before_wait_lock_for_test` is the regression seam, closing `#saf3821-5`). `attach_rule`'s `on_abandoned` disarms a late-succeeding arm and counts it separately (`GuardianSparkRuntime::backend_op_late_arms()`, #3813's distinction kept at the source); `submit_disarm_off_lock` and `GuardianStateReader` are unchanged (a late disarm/read still costs nothing to discard, per this row's own earlier analysis). Mutation-verified: the rewritten regression test (`test_guardian_spark_runtime.cpp`, formerly "C1/c1") asserts `FakeBackend`'s exact armed/disarmed id vectors match, not just balanced counts, and goes red when the `on_abandoned` wiring is removed. **Detection signal: still none today** - the new `Counters::abandoned` (executor) and `backend_op_late_arms_` (runtime) counters exist and are test-asserted, but neither is wired to a heartbeat tag; #3415 (OPEN) already owns that egress and should point at these new counters rather than a new issue being filed. Deliberately does not overlap #2818's engine-level "subscription death" gap (a related but separable defect the sibling `#3848` fault-injection work owns) - #3816's fix touches only the executor/runtime abandonment contract, not `SparkEngine`'s whole-key teardown. |
| 4 | Stalled sink cannot freeze the runtime | **DONE - PR #3961, merged 2026-09-04T15:20:25Z (`acd83bd48`); #3953/#3966 residuals RESOLVED - merged as PR #3982 (`1e7a5346c`, 2026-09-05T18:09:10Z) - item 5 implemented in PR #5776 (#3972; awaiting merge and flip-time soak; merge SHA/date: fill post-merge)** | Confirmed the hazard exactly as the previous re-verification narrowed it: `drain_mu_` (`guardian_spark_runtime.cpp:1353`, `lock_guard` held for the whole `drain_bounded()` call) has one production caller chain, `GuardianOutboxDrainWorker::drain_bounded()`, and the worker thread was wedged for the duration of a stalled `send()` with nothing else progressing until it unwedged. #3847's own acceptance bar is explicit that dropping `drain_mu_` around `send()` is NOT sufficient (a no-op with one production caller - the worker thread is still inside `Write()` either way); it requires "the drain worker's next tick proceeds while a prior send is artificially stalled." Fixed by detaching the call: a new `GuardianOutboxSendExecutor` (`agents/core/src/guardian_outbox_send_executor.hpp`, new file) runs `send` on a single-flight detached worker (mirroring `guardian_io_executor.hpp`'s spawn-per-attempt shape, NOT its `run()` - `run()` discards a late result on timeout, which is correct for an idempotent read and wrong for a send: a discarded `Sent` would drop the entry without ever retrying it). `GuardianOutboxDrainWorker::wrapped_send()` (`guardian_outbox_drain_worker.hpp:408`) bounds the worker's own wait to `kGuardianSendOfferWait` (200ms) and retains the head if the real send hasn't finished by then, letting journal maintenance and the next tick proceed; the send itself keeps running detached until it completes. Single-flight by construction (one gRPC stream write in flight at a time), keyed on `OutboxEntry::event_id` (the existing wire-idempotency key) so a generation-supersede purge mid-send is detected rather than misapplied. Covered by the orphan-exit contract already established for the state-reader and arm/disarm executors: `active_send_workers()` (`guardian_outbox_drain_worker.hpp:380`) sums into `GuardianEngine::active_io_workers()` (`guardian_engine.cpp:1551`), so `send`'s capture of `AgentImpl` state stays safe under `hard_exit.hpp`'s existing grace-then-kill contract exactly as it did before, just via a different mechanism (previously: synchronous join; now: the orphan-exit sum). **Not fixed**: `stream_write_mu_` contention (`agent.cpp`) - a detached send still holds that mutex for the stall's duration, so another sender sharing the same stream (a response, a DEX signal) still blocks on it; this narrows the drain WORKER's own availability, not the shared stream's. The send path remains unreachable in production today (`prefer_spark_` is false at rung 7.7a), so this is pre-flip hardening, not a live-traffic fix. Tests: `test_guardian_outbox_drain_worker.cpp` gained two new cases proving journal maintenance keeps advancing and the send stays single-flight while artificially stalled (CV-gated, not a real network stall), plus a strengthened CH-1 proving `stop()` now decouples from an 800ms send entirely (previously only asserted a bound that happened to be looser than the send). The existing role-marker test and the `test_guardian_engine_spark_reconcile.cpp` mtx_-abort death test both needed updating: `send` no longer runs on the thread `stop()` joins, so `on_guardian_joined_thread()` correctly now reads false inside it - the death test's hostile call was moved to a directly-spawned thread wearing the same marker, since it no longer has a live vehicle through `send`. **Governance found and fixed FOUR BLOCKING concurrency defects across four review rounds before this PR was pushed** - BLOCKING and SHOULD findings are recorded here in full rather than only the final clean state, since that is what a future flip-readiness auditor needs (LOW/INFO residuals are NOT all repeated here - `governance.d/3847-outbox-send-executor.rGvKq2.jsonl` is the complete ledger; its deferred LOW/INFO residuals are consolidated and tracked at #3953, acceptance criteria: each resolved or explicitly risk-accepted before the F14 flip - see #3953 itself for the current count, not a number restated here; a later adversarial-review pass's own findings are in `governance.d/3847-adversarial-review-synthesis.md`): **(1)** `launch()` wrote its bookkeeping (`in_flight`/`done`) AFTER `spawn_detached()` instead of before, so a fast-completing send could have its published `done=true` clobbered back to `false` by the launcher's own write, silently wedging that one entry forever (cpp-expert, empirically reproduced ~1-in-1000 in a standalone harness). **(2)** `offer()`'s mismatch branch (the head changed under a stalled send - an ORDINARY coalesce/withdrawal, not a rare race) never reclaimed the slot once the orphaned worker finished, so `in_flight` stayed permanently true against an `event_id` that could never recur again - wedging the ENTIRE outbox for the life of the process, not just one entry (security-guardian and cpp-safety, independently). **(3)** A single shared `GuardianOutboxSendExecutor` instance served BOTH the lifecycle log and the compliance/health log (`drain_bounded()` calls `drain_log_unlocked` once per log, `guardian_spark_runtime.cpp:1442/1454`) - a merely-slow-but-succeeding lifecycle send made the compliance call hit the SAME executor's mismatch-orphan branch and return Retain WITHOUT the compliance send ever being invoked, silently starving an entire Guardian audit lane for as long as lifecycle stayed busy (unhappy-path finding UP-1; security-guardian separately flagged this as I1 audit-control-failure, not merely I5 availability). Fixed by giving each lane its OWN executor instance (`lifecycle_send_exec_` / `compliance_send_exec_`, `guardian_outbox_drain_worker.hpp:442-443`), routed by `OutboxEntry::domain` (`:409-410`). **(4)** Round (1)'s own fix placed the `in_flight_event_id` string-copy bookkeeping one statement BEFORE the try/catch meant to guard allocation failures, so a `bad_alloc` on that specific copy reopened defect (1)'s wedge class (cpp-safety, re-review). All four fixed and independently re-confirmed by follow-up governance passes; direct regression coverage added in `tests/unit/test_guardian_outbox_send_executor.cpp` (defect 2, mutation-verified RED) and `tests/unit/test_guardian_outbox_drain_worker.cpp`'s `"item 4 regression: a stalled lifecycle send does not starve compliance delivery"` test (defect 3, mutation-verified RED against the pre-fix single-executor code - a first draft of that test used a bounded 400ms stall and passed on BOTH pre- and post-fix code, since a bounded stall only DELAYS compliance rather than skipping it; the test had to stall lifecycle indefinitely to actually discriminate the two designs). **Two SHOULD-level optimizations were built, wired, and deliberately REVERTED**: waking a parked `offer()` call early on `stop()` (would have shaved up to `kGuardianSendOfferWait` off shutdown latency) and a completion-waker firing the drain worker's cadence on every finished send - each broke a different pre-existing, load-bearing timing test in this file (a `stop()`-join durability-ordering test; a refill-rearm-without-external-wake test) when tried; both were reverted rather than redesigning either pre-existing test under this PR's time budget. The second revert leaves a real cadence regression versus pre-fix behavior, not merely a missed optimization (sre finding): pre-fix, a 300ms send blocked the loop inline and the next tick started as soon as it returned; post-fix, a send that runs longer than `kGuardianSendOfferWait` (200ms) but still succeeds hits `offer()`'s Retain path and isn't re-checked until the next enqueue or the periodic backstop (`kDefaultPeriodicBoundMs`, 5s in production) - e.g. a 300ms send waits out roughly 16x its own duration before the next check, up to roughly 25x for a send finishing just past the 200ms threshold, shrinking toward 1x as it approaches the 5s backstop. Both trade-offs are left as documented notes on `GuardianOutboxSendExecutor::offer()`'s `wait_until` call and `stop()`. **Open, deliberately not fixed here** (sre, Gate 6): no heartbeat tag/counter/log exists for "a send has been stalled for N seconds" - a loud pre-fix hang traded for a silent post-fix slow-drain with no operator-visible signal once this ships live; tracked at #3953, recommended before the F14 flip, the same way row 3 tracks #3816's "Detection signal: none today." A TOCTOU fix landed in a later commit on this same branch closed a related admission-race defect inside `GuardianOutboxSendExecutor::launch()` (adversarial-review finding, `governance.d/3847-adversarial-review-synthesis.md`) and found a structurally identical, deeper residual one call frame out in `GuardianOutboxDrainWorker::stop()`'s own non-atomic shutdown sequencing - also tracked at #3953, not fixed in this row. **Post-merge**: an independent `/pr-review` adversarial pass (Kimi K2.7 + Codex, fully dynamic, dedicated 200k/30k-round race harnesses) found a THIRD, related admission-race that all prior review rounds on this row - including the PR's own author-run adversarial pass - missed: `launch()`'s `AliveTicket` (the sole source `active_worker_count()` reports) is armed in a second, independent lock acquisition released and re-acquired after the `stopping`-recheck block the TOCTOU fix added, so `stop()` can return with `stopping=true` already set while `active_worker_count()` still transiently reads 0, even though admission is already committed - deviates from `GuardianIoExecutor`'s own precedent of arming its ticket inside the single admission lock. Non-blocking today because `GuardianOutboxDrainWorker::stop()`'s unconditional `thread_.join()` plus `GuardianEngine`'s shared mutex between `stop()` and `active_io_workers()` means no caller can observe the gap - a DIFFERENT, more durable safety argument than the rest of this row's residuals, most of which are bounded only by `prefer_spark_=false` and stop being safe the moment F14 flips it: this one is a property of the call graph, independent of that flag (sre, Gate 6 re-review). Filed **#3966** with the fix already spelled out (arm the ticket inside the existing lock); tracked as a sibling to #3953, not yet folded into it. **Resolved**: `fix/3953-3966-outbox-hardening` (PR #3982) arms `AliveTicket` inside the same admission lock (closing #3966), closes both lane executors before publishing `sig_->stopping` (closing #3953 item 6, the structurally identical residual one call frame out), adds an internal wait-clamp so a stalled send is re-checked within ~200ms instead of riding out the periodic backstop (item 3), counts+logs orphan exceptions and send stalls with both surfaced on the heartbeat (items 1+2), and asserts the Lifecycle-vs-Compliance/Health domain split (item 4). Item 5 (cross-lane wire reordering) is filed separately as #3972 rather than folded in here, since its watertight fix (merge-drain by global sequence) is real follow-on work, not a same-PR fix. A second governance run on PR #3982 itself (Gate 8 re-review of its own fix round) also filed **#3980**: a deeper, unbounded stall-undercounting case on a lane whose log empties while its orphan is still in flight - needs new API surface, deliberately out of scope for #3982 - implemented in PR #5776, awaiting merge and flip-time soak (loop-tail orphan probe; compliance lane only, lifecycle cannot reach the state). **Update, PR #5776:** #3972's watertight merge-drain was not built; the closure is instead a bounded symmetric seq-ordered launch hold in `GuardianOutboxDrainWorker::wrapped_send()` (guarantee, limits and bound stated at `GuardianSparkRuntime::drain_bounded()`), and the server-side same-second tie stays open as #5690. #3980's fix also bounds item 3's wait-clamp: a send whose stall is counted adds no clamp (`compute_wait_clamp()` in `guardian_outbox_drain_worker.cpp`). |
| 5 | Firewall both teardown scope guards, make them noncopyable | **DONE - confirmed via commit archaeology; PR-2b is dropped from the delivery plan** | The issue cites two copyable guards with implicitly-noexcept destructors at `guardian_engine.cpp:66–79` / `guardian_spark_runtime.cpp:31–44`. `git show 25f73e231` (2026-07-18, part of **PR #2283**, "Guardian spark PR-1a: send-path + exception-safety + drain hardening, items 1-4", merged 2026-07-18 - a full 6 weeks before #3821) deletes the identical `struct ScopeExit { std::function<void()> fn; bool committed{false}; ~ScopeExit() { if (!committed && fn) fn(); } };` from each of `guardian_engine.cpp` (old hunk `@@ -64,20 +65,11 @@`, struct at old lines ~67-79, matching the issue's `66-79` citation almost exactly) and `guardian_spark_runtime.cpp` (old hunk `@@ -28,21 +29,6 @@`, struct within old lines 28-48, containing the issue's `31-44` citation) - copyable, implicitly-noexcept destructor invoking a throwing `std::function`, the exact shape item 5 describes, at the exact lines item 5 cites. The commit's own body states it explicitly: "B3: the two Guardian ScopeExit guards are replaced by one terminate-safe GuardianRollback (guardian_scope_guard.*): its dtor swallows a cleanup throw (which would std::terminate the agent mid-unwind) and counts it." `GuardianRollback` (`agents/core/src/guardian_scope_guard.hpp`) is noncopyable (copy/assign deleted) and its destructor never propagates (`try { fn(); } catch (...) { count + best-effort log }`) - now used 3× in `guardian_engine.cpp` (lines 242, 623, 1384) and 6× in `guardian_spark_runtime.cpp` (lines 216, 265, 288, 321, 424, 547) - counted by direct `grep -nE '^\s*GuardianRollback [a-z_]+;'`, cross-checked by two independent governance reviewers. Confirmed as part of **PR #2283** (`gh pr view 2283 --json mergeCommit` + `git merge-base --is-ancestor 25f73e231 <that commit>` both check out), merged 2026-07-18 - one day after #2233's creation timestamp (2026-07-17), and a full 6 weeks before #3821. Because the issue's own citations match the pre-fix code exactly, item 5's text was accurate at the time it was written and simply never updated once PR #2283 landed - not a case of speculative or drifted citations. **PR-2b in the delivery plan (item 5, "teardown-path-specific, merges immediately before item 9 runs") had no remaining work and is dropped** - confirmed by the operator 2026-09-02, recorded on #3438; the delivery plan's Lane A now runs PR-1 → PR-2a → PR-2c directly. No successor tracking issue needed. |
| 6 | Hard agent-side file-hash maximum | **DONE - scope grew to a server-side reject, single-sourced** | #3884 (merged 2026-09-03, `282c3b58a`) landed a new shared header, `common/include/yuzu/guardian_file_hash_limits.hpp` (`kMaxFileHashBytes = 1073741824` / 1 GiB), consumed on BOTH sides: the agent clamps at `guardian_engine.cpp:1057` and `guardian_spark_bridge.hpp:295` (the legacy/spark paths this row originally flagged as unclamped), and the server now REJECTS an over-ceiling authored value at authoring time in `guardian_rule_spec.cpp:152/161`, with the ceiling also published into the JSON schema (`guardian_schema_registry.cpp:177`) - a `static_assert` at `guardian_rule_spec.cpp:25` pins a human-readable error string to the same constant so the two cannot drift textually either. One accepted residual, ruled by Dave 2026-09-02 (ledger commit `5ae6e05db`): a `file-hash-equals` rule authored ABOVE 1 GiB *before* this PR shows a false `<oversize>` drift on upgrade, since the new server-side reject cannot retroactively catch an already-stored rule - mitigated via `docs/user-manual/upgrading.md`'s Version Compatibility table (pointing at `GET /api/v1/guaranteed-state/rules` to find affected rows), not a startup-time enumeration. Verified directly against `origin/dev @ 282c3b58a`, not from #3884's own PR description alone. |
| 7 | Backpressure-drop surfacing (=#2993) | **DONE** | The lifecycle-log outbox capacity default is 4096 (`guardian_spark_runtime.hpp:170`, `outbox_capacity{4096}`; issue didn't cite a line). #3884 (merged 2026-09-03, `282c3b58a`) wired `outbox_backpressure_drops()` into fleet visibility: a new `uint64_t` counter field + accessor, no longer test-only-consumed. (Same PR also closed #2233 item 7, the sibling lifecycle-audit-log backpressure counter, `lifecycle_backpressure_log_fires_` - a separate counter for a separate log, not this row's own #2993 scope, but landed alongside it in the same batch.) Verified directly against `origin/dev @ 282c3b58a`, not from #3884's own PR description alone. |
| 8 | Multi-rule mixed-capability selection | **Moved to P3 lane** | Ruled 2026-09-02: the issue's own text says "harmless while spark cannot enforce ... must be enforced before spark gains enforcement" - item 2's no-enforcement-at-flip ruling removes the pre-flip premise. Now a P3 (enforce-cutover) prerequisite, not flip-gating. (This is what dropped PR-3, ~2-4 days, off the flip's critical path before this doc was even drafted.) |
| 9 | Focused TSan + shutdown/fault-injection | **Test BUILT in PR-2c (#3848); rerun still owed by PR-6** | The issue cites a single "instantaneous fake backend" TSan test at `test_guardian_spark_runtime.cpp:598–643`. The file has grown to 3551 lines and that range no longer holds a TSan test. There are now **three** TSan-checkpoint test cases (`grep TEST_CASE.*tsan`): `:1530` ("concurrent attach/detach/evaluate/drain do not race"), `:3061` ("concurrent pagers + a drainer do not race"), `:3293` ("concurrent persist + page + prune + drain do not race, QE-1"). None of the three arms `FakeBackend`'s `hang_next_arm`/`hang_next_disarm` gate (added for item 3's own fix, confirmed present and used at `:1744` onward across 10 distinct deterministic single-scenario `TEST_CASE`s) - so the issue's core finding still holds under the current code: concurrency is proven race-free only against an instantaneous fake, not against a backend that can actually block. This is the literal scope #2224's approval was conditioned on. Tracked fresh as **#3848** (PR-2c scope). PR-2c builds the deterministic per-issue scenario seams first (§5), then this rerun executes against that tree. **PR-2c status:** the missing test now exists - `"concurrent attach/detach/evaluate/drain do not race when the backend and the send callback BLOCK (TSan checkpoint, #3848)"`, tagged `[spark][runtime][liveness][tsan][tsan-heavy]`, which parks `FakeBackend`'s arm, its disarm AND the drain send callback via a `BlockingGate` built as an epoch/pulse extension of the very `hang_next_arm`/`hang_next_disarm` idiom this row names as unused by the other three. It reconciles every subscription id handed out against every id released, and requires the executor's `rejected_key`/`rejected_capacity` to be zero (via a new `GuardianSparkRuntime::io_executor_stats_for_test()`) so that reconciliation is a proof rather than a likelihood. **What it can and cannot show, stated because the framing changed under review:** `attach_rule`'s worker already self-disarms a late arm success via its `still_wanted` re-check, so a leaked subscription is NOT reachable on this tree - the census is a NO-REGRESSION check on that contract, not a leak detector. Verified by mutation: removing that self-disarm fails the census (27 live subscriptions against 6 armed keys). **This row does NOT close on PR-2c** - the criterion is the RERUN against the flip tree, and §2 criterion 2 records that its evidence can only ever be a local TSan build. |
| 10 | Doc drift | **Fixed in this PR** | `docs/spark-stage2-guardian-consumer-design.md` - the issue cited line 500; the actual current line (file has grown) was 949, still reading "observe rung (2) defaults to the spark path", stale against the re-sequenced ladder (this is impl-rung-7 in current terminology). Corrected as part of this PR - see the diff on that file. |

## 3a. Async-arm acknowledgment track (R5, rung 9c)

**Not one of #2233's 10 items above, and not part of this doc's own PR-1 → PR-2a..e →
PR-4 → PR-5 (flip) → PR-6 (evidence closeout) numbering** - a separate body of work,
recorded here because it occupies the same calendar slot this doc's own ladder tracks:
**after PR-2c/PR-2d and before PR-5 (the flip)**. Both are now DONE: PR-2c (row 9
above, #3848 merged), and PR-2d - `fix/2818-subscription-death-notification` merged as
**PR #4075** (`2026-09-07T13:41:24Z`), closing #2818 the same moment (**corrected
governance round, 2026-09-07: verified live via `gh issue view 2818` / `gh pr list`**
- the prior wording in this row, written a few hours after PR #4075 actually merged,
had not caught up and stated PR-2d as still unpushed; the Sign-off cell above carried
the identical staleness and is now corrected too, same round). This track's own
sequencing precondition ("after PR-2c/PR-2d") is therefore satisfied. Full design: `docs/spark-stage2-guardian-consumer-design.md`
§Async-arm acknowledgment (R5); intentional-delta row:
`docs/spark-legacy-delta-registry.md` A3.

Decouples `GuardianEngine::apply_rules()`'s rearm window from OS-watch confirmation -
closes the ~55 ms spark-vs-legacy gap the #3990 diagnostic measured (spark 127-140 ms
vs legacy 70-86 ms on a 62-rule cohort). Lands dormant behind `prefer_spark_=false`,
same posture as every PR tracked elsewhere in this doc. Its own ladder is **PR-0**
(this docs change) through **PR-6** (a Service-mechanism positive-initial-readiness
signal) - reviewed across seven rounds: six against the (uncommitted) plan document
(Astra/Codex ×4, Fable ×multiple, Kimi K3 ×2), then a seventh, an adversarial review
of the committed PR-0 transcription itself (this file included), 2026-09-07 -
**corrected round, 2026-09-07**: an earlier version of this sentence read as if all
seven reviewed one thing, contradicting its own round-7 parenthetical. None of the
seven review rounds is a `/governance` run - this repo's own `/governance` pipeline
runs separately, per-PR as the ladder lands, same as every other row in this
document. This PR-0 commit's own `/governance` pass ran 2026-09-07 (10 agents across
Gates 2/3/4/6, Gate 5 skipped) against the round-7-fixed transcription, before push -
no BLOCKING findings; ~25 non-blocking findings folded in directly, plus one genuine
open design question (R5.2's "expired"-vs-K-bound ambiguity) surfaced and left
unresolved for PR-1/PR-2, not silently picked.

**Why it doesn't gate on #2233 or appear in the row-3/row-9 evidence above**: this
track's own PR-5 (fault wiring) and PR-6 (the Service signal) are themselves ruled
(Dave, 2026-09-07) as prerequisites of *this document's* PR-5 (the `prefer_spark`
flip) — a ruling from this design's own review history, not yet transcribed as a
numbered decision inside the committed R5 section itself (R5 carries no numbered
decisions at all today; do not cite "decision 8" against R5 until one is added) -
both must land before the flip proceeds, the same way #3816/#3831 (row 3) and
#2818/#3848 (row 9) do. Do not read "not tracked by #2233" as "not gating" - it gates
on the same criterion (§2) through a different, newer document, not through #2233's
checklist.

**Ladder insertion (ruling 14(c), 2026-09-08, revised 2026-09-11):** the #2012/#3840
same-type-serialization fix lands between this track's PR-1 and PR-2, no longer in the
post-flip package - as **three** PRs sharing one shared primitive (PR-A/#4190), not the two
originally planned: PR-B1 (Registry, merged), PR-B2 (File, merged), **PR-B3 (Service, merged
2026-09-12, PR #4302) - the series is now fully complete**, closing #2012/#3840/#4181. See the
corrected #2012 row in §5's register for the full per-mechanism status, including the
correction that Service never actually had the hazard this row originally described, and the
re-verification (ruling 16, 2026-09-12) that unblocked this track's own PR-2.

**Ladder status, updated 2026-09-18** (this track's OWN PR-0 through PR-6, not to be
confused with the 7.7b-split's own "PR-2 (thin cutover)" a few sections up in this same
doc - two different PRs share the name; see "Why it doesn't gate on #2233" above):
**PR-0 (done, #4130)
→ PR-1 (done, #4224, 2026-09-10) → [#2012/#3840 series, done, see above] → PR-2 (done,
#4318, 2026-09-13) → PR-3 (telemetry, **done, #4329, merged 2026-09-14T08:06:02Z,
`5d470322b`**; arm_pending/arm_failed re-statable gauges + the io-ceiling monitor-only
counter, PR-3a/#3415 split out separately) → PR-4 (**done, this PR** - audit + R5.5's
remaining shutdown decoupling + legacy-note. #4322 fixed: `guardian_spark_runtime.cpp`'s
`begin_stop()` comment no longer describes `apply_rules()` as capable of parking in a
bounded backend wait - PR-2 removed the only production caller of that (see the R5.5
stamp below). R5.5's own "as implemented" stamp added to
`docs/spark-stage2-guardian-consumer-design.md` (its ack-ledger-retirement half already
shipped in PR-2 Unit 6 - the `retire()` call at `guardian_engine.cpp:650` carries that
label). **Ruled, not left open**: `stop()`
(`guardian_engine.cpp:613`) taking `mtx_` unconditionally before calling `begin_stop()`
is correct as-is - `persist_lifecycle_journal_locked`, `ack_ledger_->retire()`, and
`stop_all_guards_locked()` all need it, and PR-2 already removed the one thing that
could make that hold backend-arm-bounded (a hung device/OS call); what remains under
the lock is synchronous, rule-count-scaled local work - `apply_rules()`'s full_sync KV
sweep + `detach_rules_except()` (`detach_all()` before #4415) + per-rule reconcile loop + unbounded journal persist on scope
exit, and unconditionally the boot-time `start_local()`/`wire_spark_engine()` calls -
plus `journal_maintenance_tick()`'s own periodic drain+persist when `prefer_spark_` is
true (it no-ops immediately under the lock otherwise, which is production's default
today) - none of which this design was ever meant to make instant.
Also corrected R5.4's own "as implemented" stamp: "no data is ever lost" was an
overclaim - `stage_pending_locked()` drops the oldest staged record past
`kMaxPendingJournalRecords` under sustained persist failure, counted via
`journal_stage_dropped_` - see the design doc for the fix. **#3811** (already filed
during the #2233 item 3 governance sweep, re-surfaced while investigating this PR -
`rollback_spark_wiring_locked()` resets `spark_runtime_` without waiting for
`active_backend_op_workers()==0`) - this doc's own §3 row 3 already rules it
non-flip-gating; cited in the R5.5 stamp, not re-investigated or fixed here) →
PR-5 (fault/K-bound logic, a 5-PR sub-ladder 5a-5e, **ALL FIVE MERGED** - 5a
#4359 (up-101/cs-103), 5b #4381
(up-3/up-4/ch-1/up-5, see status paragraph below), 5c #4417 (up-2, see status
paragraph below), 5d #4485 (late-result adoption by current desired state,
R5.3's arm-recovery telemetry mechanism - see
`docs/spark-stage2-guardian-consumer-design.md`'s "as implemented (rung 9c
PR-5d)" stamp), 5e **#4529, merged 2026-09-18T13:18:55Z (`869ea6a29d14`)**
(K=3 wedge waiver / decision 1 closeout (waiver since replaced by #5459), plus #4279's
disposition below - see that doc's "as implemented (rung 9c PR-5e)" stamp) -
see acceptance criteria below) → **PR-6 item 1 (Service positive-establishment
signal) - IMPLEMENTED, MERGED as PR #4586 (`01a4e7f87`, 2026-09-18)** (branch
`feat/spark-9c-pr6-item1-establishment-signal`, off `origin/dev @ 7ff742f19`):
`SparkIncarnation`/`SparkCoverage`/`SubscriptionEstablishment` (`spark.hpp`),
the additive `ISparkMechanism::watch_incarnation()`/`set_established_sink()`
seam, both Service mechanisms (Linux sd-bus, Windows SCM) wired to report
tri-state coverage at every real transition, and
`SparkEngine::subscription_establishment(id)` as the pull query. Full E1-E15
+ M1-M6 test matrix, E2/E4/E13/E14/E15/M1/M6 genuinely mutation-verified
(break the fix, confirm red, restore, confirm green) - **M6 twice**: an
initial baseline-snapshot design was itself caught as still partly vacuous
before it ever ran on real hardware (two independent race/window hazards a
subsequent review turned up), replaced with a bounded-count oracle, and
mutation-verified clean on DGRHP with zero flake across 5 baseline / 3
mutated / 3 restored repeated runs. Full DGRHP Windows/MSVC verification is
DONE, not a remaining step: `[spark]` is 718/718 test cases (15774
assertions) clean at HEAD, run repeatedly across this branch's fix history.
A two-phase adversarial review (Kimi K3 + Codex Sol, both dynamic/compiled)
found and this branch fixed 6 issues before this status was written - 2
HIGH (the Windows M4a/M4b test bugs above, and M6's own vacuous oracle, both
described above), 1 MEDIUM (a Windows-only fired-one-shot race in the
coalesce/adoption branch, `w->fired ? SparkCoverage::None : w->coverage` at
the Add-drain adoption site - NOT independently unit-tested, no test seam
currently forces the specific cross-watch APC timing; flagged as a residual
test gap), 3 LOW (a docs R4 caveat, a changelog naming convention, a
diagnostic-message reuse detail) - all fixed, see this branch's commit
history from `afbdaf0bd` onward for the exact diffs and reasoning. A
further governance run on this branch (`7ff742f19..d20aa5020`) found and
fixed two more coupled defects in commit `e5eb7dc8a` - PR-6 item 1's own
UP-1(A), an exception-safety `.at()`-throw window in the new per-key
incarnation/epoch bookkeeping, and PR-6 item 1's own UP-1(B), a
pre-existing zombie-mechanism admission gate that let a dead
Service-mechanism worker thread keep silently accepting `arm()` calls and
returning success forever - both adjudicated LOW today (capped by
`prefer_spark_` staying false in production, the sole gate on every path
to this code) but MEDIUM (A) / HIGH (B) post-flip if ever left unfixed at
that point; full adjudication in
`governance.d/4340-spark-9c-pr6-item1-establishment-signal.MwM5ht.jsonl`.
**Item
2 (a re-run of the #3990 diagnostic's methodology against the full landed
ladder, using this channel's real per-key timestamp) is a SEPARATE,
not-yet-started piece of work, depends on item 1 landing first** - do not
read "PR-6 item 1 implemented" as "PR-6 done".** PR-2 settled
§R5.3's previously-open "resolved" definition: resolved = backend `arm()` success AND
Guardian's own generation-commit, not OS-watch establishment -
`docs/spark-stage2-guardian-consumer-design.md` §R5.2-R5.4 updated to describe the
mechanism as implemented, not just designed. R5.5 now carries its own "as implemented"
stamp (PR-4) alongside R5.2-R5.4's.
**Sequencing note, not yet ruled**: since #3990's diagnostic and the CH-5-UAT
evidence campaign (§4) both measure a latency this ladder is still actively changing,
whether either should start before PR-3 through PR-6 land, or wait for the full ladder,
is an open scheduling question - not answered by this doc today.

**Rung 9c PR-5 acceptance criteria (governance pass-3, independent fan-out on PR-1, 2026-09-09).**
Three unhappy-path findings on PR-1 derive HIGH on their own facts and are capped to LOW only by
exposure E5+E6: `prefer_spark_` is a `const bool` set solely by `GuardianEngine`'s defaulted
constructor at the one production site (`agent.cpp`), with no CLI/env/config/build route, and
every cited line sits downstream of `try_spark = prefer_spark_ && Available`
(`guardian_engine.cpp`). **That cap lapses at the flip PR or any `prefer_spark` knob PR**, where
each re-derives HIGH (E0 via the 25 s `full_sync` timer). PR-5 must close every one before the
flip, with a red-first test each:
- **up-2, wedged-key re-apply cost** (`GuardianSparkRuntime::attach_rule`, the claim path and
  `wait_for_claim`): a re-push onto a wedged key queues behind the abandoned head and waits the
  full `backend_op_deadline` under engine `mtx_` on every re-apply; the base code fail-fasted via
  the executor's `AlreadyRunning`. Criterion: a wedged key refuses a new claim immediately.
- **up-2 status (rung 9c PR-5c, #4221): CLOSED.** Closed via three pieces: a dispatching-window
  race fix (`reclassify_dispatching_race_locked()`, both reachable call sites) preventing a
  claim's terminal classification from being silently overwritten by a stale value when a
  caller-side timeout raced `dispatch_arm_off_lock()`'s own admission decision; `ReceiptStatus::
  Expired` split into `CongestionExpired` (timed out merely queued - ordinary backpressure) and
  `Wedged` (timed out while dispatching/dispatched); and the actual closure, `AttachCoreState::
  Reobserved` - an identical (rule_id, spec) retry onto an already-`Wedged` key now re-observes
  the existing head's receipt directly (no new claim, no index mutation, deliberately, to avoid
  a ghost index-refcount leak), while a genuinely different claimant onto the same wedged key is
  refused IMMEDIATELY (`kSparkKeyWedged`) instead of queuing behind the doomed claim and waiting
  out `backend_op_deadline`. This PR's own full 8-gate `/governance` run found and closed one
  BLOCKING residual, independently confirmed via adjudication: **UP-1** - `attach_core()` tore
  down a retargeted rule's own prior working arm unconditionally before checking whether the new
  target key was wedged-by-someone-else, so a retarget refused onto a wedged key left the
  retargeting rule with zero live arms and no automatic recovery. Round 1 (`7c13ab269`) hoisted
  the different-rule_id refusal check to run before `detach_rule_locked()`, but was insufficient
  alone - the production caller, `GuardianEngine::reconcile_rule_locked()`, ran an unconditional
  defensive cleanup on ANY `attach_rule` failure and tore the just-preserved arm back down one
  call downstream; round 2 (`41a67dbc1`) closed it by threading a `prior_state_preserved` bit
  through the failure result so the caller only cleans up when there is genuinely something to
  clean up. A third Gate 8 re-review round (8 agents) on round 2's fix found no further blocking
  residuals. Two small non-blocking follow-ups were identified and deliberately NOT fixed here,
  tracked as #4416: the blocking (non-`NonWaiting`) `attach_rule` overload (what the `#3990`
  §5 entry below calls "the WAITING attach model") still discards the
  preservation signal, currently harmless since it has zero production callers today; and two
  pre-existing raw-API-level tests could usefully assert `prior_state_preserved`'s value directly
  for extra regression-locking. Separately, #4415 tracks the pre-existing (not introduced by this
  PR) full-ruleset teardown-storm architecture this governance run's unhappy-path review
  surfaced, confirmed a modest net improvement here rather than a regression. (Update: the
  PR that fixes #4415 skips a healthy, unchanged rule on a re-push instead of tearing it down;
  see AC-18.)
- **up-3, direct compensating-disarm fallback** (`on_arm_complete`'s `run_compensating_disarm`):
  on a non-timeout executor refusal the disarm runs direct on the worker, holding no quota;
  wedged direct calls accumulate alive workers to the per-instance ceiling and the instance
  refuses everything until restart. Criterion: the fallback is bounded (deadline) and counted,
  and a ceiling hit is surfaced (PR-3 gauge).
- **up-4, double allocation fault leaving an outcome-bearing Dispatched head**
  (`on_arm_complete` step (3) and its catch): PR-1 pops a terminal head in the catch
  (governance pass-3 sg-3/ar-4/cs-5 fold); criterion: a deadline sweep also clears any head a
  double fault still leaves, so no key wedges until restart.
- **ch-1, step-(3) publish allocation seam**: PR-1 added fault point 3 (`set_drain_fault_point_for_test(3)`,
  post-verdict and pre-pop), which sits UPSTREAM of the fill-in allocation ch-1 named; that seam is still
  absent. Criterion: PR-5 adds the fill-in-allocation seam and exercises the step-(3)
  publish-allocation fault through it as a named red-first test (the pass-3 chaos-injector design
  called this scenario "CH-3"; that label lives in no committed artefact, so the criterion names the
  fault, not the label).
- **up-5, retained-disarm-no-redrive under sequential teardown** (`GuardianSparkRuntime::detach_all`,
  `submit_disarm_off_lock`): `detach_all()` submits each rule's disarm sequentially and bounded; when
  the class quota is still held by workers draining from earlier calls in the same sweep, a later
  disarm is admission-refused and RETAINED (`disarm_retained_`, no redrive timer in PR-1) rather than
  dropped - by design, but with no time-based redrive. Chaos-injector's ch-202 (governance pass-5/6
  ledger) reproduced this live under load (`disarms.load()` 57/200 and 120/200 of a 200-key
  `detach_all()`, both far below the 5 s deadline-timeout count). Post-flip consequence: a retained
  disarm leaves the real backend subscription armed indefinitely - `armed_key_count()` and
  `rule_count()` both correctly read 0 (the confirmed state IS torn down), so nothing operator-visible
  distinguishes "torn down and disarmed" from "torn down and the disarm is stuck" until the next
  same-key attach or `begin_stop()` (which drops it, counted) redrives it. **Missing telemetry
  (PR-3 gap)**: no gauge exposes `disarm_retained()`'s current (non-monotonic) count on the fleet
  heartbeat, so an operator has no signal that a torn-down key still has a live watch. Criterion:
  PR-5 either adds a bounded redrive (a periodic sweep or a convergence-lane trigger) or PR-3 exposes
  `disarm_retained()` as a fleet-visible gauge so the gap is at least observable; either closes before
  the flip. Test-side note: `tests/unit/test_guardian_spark_runtime.cpp`'s 200-key `detach_all` test
  (governance qe-303) now asserts `disarms + disarm_retained() == 200` rather than the false invariant
  `disarms == 200` this row's chaos reproduction disproved.
- **#5168 flip preconditions (congestion parking; spark path only, dormant until the flip)**: a
  congestion refusal at arm dispatch now parks the arm and redrives it instead of failing it (see
  `docs/spark-stage2-guardian-consumer-design.md` R5.2 amendment). Criteria for the flip: (1) a
  measured Service `watch()` p99 below the 5 s claim deadline (a large surplus of slow arms can
  still end congestion-expired); (2) the parked-arm signals exported as heartbeat tags -
  `claim_drain_failures`, `claim_index_release_failures()` (from #4354; counts release attempts,
  not claims) and the retained-tombstone count `retained_tombstones()` (added by the
  #4605/#5322/#5323 fix) are now exported (tag `yuzu.guardian_<same name>`, fleet gauge
  `yuzu_fleet_guardian_<same name>`, sparse, fleet SUM), but `arms_parked_total`, `arm_redrives`,
  `compensation_reservation_refused` and the current parked depth (`arms_parked()`) remain runtime
  accessors only and are still owed, so
  `arm_pending > 0` cannot yet be told apart from ordinary in-flight arms; (3) a decision on the
  deferred faster redrive/expiry cadence (expiry lands between the deadline
  and the deadline plus one heartbeat interval (30 s by default), and the redrive sweep is a ~5 s
  last resort); (4) Windows and macOS runs of the #5168 tests, which have only been run on Linux.
  A Linux TSan and ASan/UBSan pass of the #5168 tests was clean; the two PR-2 Unit 4 thread-leak
  tests (`test_guardian_spark_runtime.cpp`) report identically at merge base 3cf42e3e9, so they are
  not from this change.
- **up-3/up-4/ch-1/up-5 status (rung 9c PR-5b, #4221)**: up-3 fixed via a runtime-owned
  compensating-disarm reservation reserved per claim BEFORE its arm dispatches (not routed through
  `GuardianIoExecutor`'s own admission - it has no compensation-priority `IoClass` and rejects
  everything once `Stopped`, which would have broken the Stopped-still-triggers-fallback
  requirement R5.5 depends on); sized 1:1 with the executor's own per-class quotas. up-4 fixed for
  the CONFIRMED real shape (a `Queued`, withdrawn/abandoned head with no outcome, left behind by
  the same double-fault recovery paths, reachable via a genuine allocation failure) via a new
  `expire_overdue_claims()` terminal-recovery pass; the kickoff's literal Dispatched-terminal-head
  variant was investigated and NOT implemented in this PR - a first attempt (reaping any
  `Dispatched`+outcome-bearing head) regressed a real, already-tested scenario (a caller-timeout-
  abandoned claim whose async `arm()` is still genuinely in flight; `compensation_finished`
  defaults true and does not by itself distinguish the two cases). **Correction (Fable re-review,
  2026-09-14): a safe signal is NOT structurally impossible** - a dedicated `completion_finished`
  fact (distinct from `compensation_finished`), written only by the true completion callback and
  reset at the `Queued`->`Dispatching` re-drive chokepoint, would distinguish them; it simply
  wasn't built in this PR. Separately, the literal double-fault residue this variant targets was
  independently confirmed unreachable on the current call graph (every path that could produce it
  routes through a `noexcept`-only inner catch before the pop) by three independent passes (Astra,
  Fable, and this implementation attempt) - so the risk of leaving it unbuilt is assessed as near
  nil in practice. Tracked as **#4366** (P2, defense-in-depth), not flip-gating.
  ch-1's fill-in-allocation seam added (both the ordinary and firewall-loop occurrences). up-5's
  redrive is now wired onto the convergence lane's priority loop (elapsed-time-gated, its own
  firewalled sweep); **this row's own "Missing telemetry" wording above is now WRONG** -
  `disarm_retained()` is no longer "current (non-monotonic)" but a real lifecycle count
  (an RAII `RetainedGuard` per claim, released on the claim's own successful completion or any other
  terminal removal - see the governance-hardening note below for the RAII rename) - the fleet-gauge
  alternative this row offered was itself retracted on issue #4221's own comment thread as
  insufficient (a monotonic counter cannot answer "is anything stuck right now"), so the bounded
  redrive is the only closure this criterion accepts. `redrive_retained_disarms()` walks `claims_`
  directly (never `keys_`), reaching a retained disarm even behind a torn-down key - closes the
  #4221 follow-up comment (`ar-402`) that had worried a convergence-lane trigger might enumerate the
  wrong registry and miss that case.
- **Governance hardening round (full 8-gate `/governance` pass, this run, 2026-09-14)**: this PR's
  own pre-push governance found ONE genuine BLOCKING item - cpp-safety's Gate 3 adjudication declined
  the RAII-impossibility exception for both up-3's compensating-disarm reservation pool and up-5's
  retained-disarm lifecycle count, which up to that point were plain bool-guarded manual
  acquire/release pairs (`compensation_reserved`/`retained_counted`). No live leak was found on any
  traced path, including every throw path, but the manual pairing was ruled a policy-floor contract
  violation regardless (CLAUDE.md standing rule 2's non-RAII-cleanup-in-new-C++ floor) since a
  stack-scoped guard was wrongly assumed impossible - the real fix is a move-only guard owned by the
  already-long-lived `KeyClaim` object, not a stack frame. Fixed by wrapping both in dedicated RAII
  types (`CompensationPermit`, `RetainedGuard`, `guardian_spark_runtime.hpp`) backed by
  `std::atomic` counters so the destructor is safe to run off-lock - a structural backstop against a
  future forgotten release call, not just a currently-correct one. Bundled into the same fix: the
  independently-confirmed (security-guardian, cpp-expert, cpp-safety) `noexcept`-on-a-throwing-body
  defect in `synthesize_fallback_outcome_locked` (dropped `noexcept`, added fault-injection point 9
  matching its own now-genuinely-functional catch path), and `fail_all_claims_locked` now also
  releases a compensation permit defensively (consistency-auditor finding, provably a no-op today,
  kept for future-caller safety). Two new isolated `[spark]` test cases pin the RAII types' own
  engage/move/release contract directly; a third (Gate 8 re-review follow-up, quality-engineer and
  cpp-safety independently converging on the same gap) drives fault point 9 through a genuine
  double-fault scenario and was red-first-validated - the noexcept bug was temporarily
  reintroduced, confirmed the new test crashes with `terminate called after throwing std::bad_alloc`,
  then reverted. Full agent suite (3034/3035 cases, 1 platform-skipped, 126244 assertions) and
  targeted `[spark]` suite (588/588, 14012 assertions) both green after all three fix commits;
  Gate 8 re-review (11 agents across the re-run Gate 2/3/4/6 set) found zero new BLOCKING findings
  and confirmed the RAII-floor finding CLOSED (cpp-safety's own authoritative ruling).
- **NEW (added 2026-09-13, sre finding on the #2012/#3840 doc-sweep)**: #4279's lane-cap-overshoot
  observation (`SparkDetachedLane`'s shared admission primitive, `max_active=9 > cap=8` on a real
  storm-load test, 1-in-~10 hardware runs, root cause undetermined) has no PR-5 acceptance
  criterion binding its resolution to the point where it would actually matter - the K-bound
  logic PR-5 implements is exactly what this residual could interact with under sustained
  same-type load. Criterion: PR-5 either resolves #4279 directly or explicitly re-assesses it
  against the landed K-bound logic and records the outcome here, rather than leaving it to drift
  as an unrelated open issue.
- **FIX in PR #5337, merged (relates to #4354; added 2026-09-14, discovered during rung 9c PR-5a's own
  cs-103 tombstone-reachability investigation)**: #4354, `publish_arm_verdicts_locked`'s ordinary
  (non-firewall) pop loop used to pop every claim in `finished` on outcome presence and fifo-front
  identity alone, without checking whether that claim's index release had succeeded. The one release
  attempt for a withdrawn sibling happened earlier, exactly once, in `on_arm_complete`'s "claims that
  were withdrawn/abandoned while their siblings adopted" loop; nothing retried it. A failure there
  left a permanent ghost `SparkKeyRuleIndex` entry with no `claims_[key]` residue at all - unlike
  up-2/up-101's tombstones, no existing sweep could find it. The ghost blocked `keys_[key]`'s own
  erasure (even after the last real rule on that key was properly detached, `detach_rule_locked`'s
  `index_->remove_rule` kept reporting "siblings remain"), leaking the real backend subscription,
  and a LATER, unrelated rule attaching to the same key silently inherited that stale subscription
  via the "reuse existing shared watcher" path, with no new `arm()` call. Production reachability was
  the same as every other criterion in this list: `release_claim_index_locked`'s real `erase_rule`
  call is internally noexcept/allocation-free, so the defect was reachable only via the
  `set_index_remove_fault_for_test` seam, not live. Fix: the ordinary pop loop, the firewall branch
  and the two double-fault recovery pops (`finalize_arm_compensation` and `on_arm_complete`) now all
  go through `release_or_retain_tombstone_locked`, which retries the release and, on failure, keeps
  the claim as a withdrawn `Queued` tombstone instead of popping it; the same-call sweep
  (`try_dispatch_head_locked` calling `sweep_terminal_queued_locked`) retries the release
  immediately. Regression coverage: the Catch2 cases whose names start "#4354:" in
  `tests/unit/test_guardian_spark_runtime.cpp`, at least one per fix site. This criterion is
  satisfied: PR #5337 merged to `dev` on 2026-10-04. The retained-tombstone gaps it left are the
  next bullets (#5322 and #5323, both fixed by the #4605/#5322/#5323 fix recorded there).
- **RESOLVED by the #4605/#5322/#5323 fix on branch `fix/4605-5322-claim-tombstone-state` (the PR that
  closes #5322) (was a NEW flip criterion; added 2026-10-03, Dave's ruling; found while
  planning the #4354 fix; the problem text below is as recorded then, the fix is at the end of this
  bullet)**:
  #5322, a retained withdrawn tombstone can be re-dispatched, or can strand a clean follower
  behind it. One mechanism with two faces, so one fix. Construction (existing test seams only):
  `fill_pool`; park an arm ra on a key; arm `set_index_remove_fault_for_test`; detach ra (Case 0 in
  `withdraw_rule_after_wedge_sweep_locked` retains it because its release fails); re-arm the
  one-shot seam. (1) Redispatch: attach rb on the same key, so `try_dispatch_head_locked` sweeps,
  the release fails again, and it flips the tombstone `Queued` to `Dispatching`;
  `dispatch_arm_off_lock` has no withdrawn/outcome guard. With the pool still exhausted,
  `park_congested_arm_locked` refuses the dirty claim and `fail_all_claims_locked` stamps the CLEAN
  follower rb `AdmissionRejected` (a #5168 regression); with the pool freed first, a withdrawn spec
  is armed and then compensated. (2) Strand: with a clean follower rb queued behind ra BEFORE ra's
  detach (and no later attach), ra stays `Queued` + withdrawn + outcome-bearing + `arm_parked`; `parked_arm_entry_valid_locked`,
  `adopt_undriven_arm_head_locked`, `park_congested_arm_locked`, `reap_stranded_claims_locked` and
  `expire_overdue_claims` each refuse or skip it, so rb waits for a same-key attach, its own
  deadline, or `begin_stop`. Not reachable in production today (`erase_rule` is noexcept; the failure path is exercised only
  through `set_index_remove_fault_for_test`). #4354's fix does not change the trigger (a second
  release failure at the same-key sweep) but adds three producers of a retained tombstone (the
  ordinary publish pop and both recovery pops; the firewall branch already retained), where those
  paths previously left a ghost mapping; under a persistent failure each producer feeds the redispatch cycle, so
  this criterion's fix must cover them. Further scenarios recorded from read-only analysis (not
  executed; each needs a counted or sticky failure seam that does not exist today, because with
  the one-shot seam every producer's tombstone is swept within the same lock hold): a late
  successful release of a retained tombstone that is the last mapping on its key does not queue
  the disarm, leaving the key's watch armed with an empty index; a retained tombstone plus a
  last-on-key detach reaches `detach_sweep_left_residue_` (a synchronous backend disarm under
  `registry_mu_`); `redrive_parked_arms` adopts and redispatches a retained `Queued` head without
  sweeping; with no later same-key event a retained tombstone lasts until `begin_stop` (no depth
  cap at enqueue; `reap_stranded_claims_locked` needs no outcome and `expire_overdue_claims` skips
  terminal claims). Fix direction as recorded: a
  guard in `try_dispatch_head_locked`, sweep-before-adopt in `adopt_undriven_arm_head_locked`, and a
  periodic retry of outcome-bearing `Queued` tombstones in `reap_stranded_claims_locked` (a guard
  alone converts the redispatch into the strand). Criterion: resolved, or explicitly re-assessed
  and recorded here, before the flip - the E5+E6 exposure cap that
  bounds it lapses at the flip (see the rung 9c PR-5 acceptance criteria preamble above).
  **What the fix does** (`guardian_spark_runtime.{hpp,cpp}`; coverage: the Catch2 cases whose names
  start "#5322:" in `tests/unit/test_guardian_spark_runtime.cpp`):
  - INV-1, a dead `Queued` claim is never selected for dispatch: `try_dispatch_head_locked` returns
    nothing for a head that is withdrawn, waiter-abandoned, outcome-bearing or carries a commit
    exception (`is_dead_claim`). The `dispatch_arm_off_lock` entry guard is narrower on purpose
    (withdrawn or commit-exception only, so a waiter-abandoned claim that carries an outcome still
    reaches `reclassify_dispatching_race_locked` and late adoption): it hands the claim back to
    `Queued`, or, once the runtime is stopping, drops it the way `begin_stop` drops a `Queued` claim.
  - Sweep-before-adopt: `adopt_undriven_arm_head_locked` (called from `redrive_parked_arms`, among
    others) sweeps terminal heads first, so a tombstone whose release now succeeds is popped and the
    follower it exposes is the head that gets adopted.
  - One reaper: `reap_stranded_claims_locked` pops terminal `Queued` heads with one `erase_rule`
    attempt per terminal tombstone per heartbeat pass, then refills the follower it exposes
    (the refill is queued before the head is flipped to `Dispatching`; if that push throws, the head is
    parked instead). The pass that SYNTHESIZES the outcome of a withdrawn or waiter-abandoned head
    that has none makes at most two attempts: `synthesize_fallback_outcome_locked` attempts a release
    only on its not-committed branch, then the reaper releases again (the second is a no-op if the
    first succeeded). Other same-key events add their own attempts: an attach's head drive,
    sweep-before-adopt, an abandonment, a publish pop, a detach's sweep. A release that keeps failing
    logs a rate-limited warning naming the first affected key (every 64th consecutive pass in which a
    release failed). A successful synthesis wakes blocking waiters at once (`claim_cv_`), even when
    the release that follows it fails and nothing is reaped.
  - The attach join: `attach_core` routes on `keys_.contains(key)`; an attach on a key that already
    has a committed watcher (live, an orphan with no rules, or a committed head not yet published)
    JOINS it whatever the claims fifo holds, instead of queuing behind a residue and being refilled
    onto the committed key where it would collide at the `keys_.emplace`.
  - The Lost guard: after `on_subscription_lost` detaches the key's rules it erases `keys_[key]` if it
    still holds the dead subscription id (a rule-less orphan would otherwise be joined by the next
    attach).
  - The orphan-key pass (`disarm_orphan_keys_locked`, run from `expire_overdue_claims` under
    `registry_mu_`, skipped once stopping): a `keys_` entry whose index refcount is 0 and whose claims
    entry is absent or empty gets a durable Disarm claim queued in the same critical section that
    erases it (submitted off-lock afterwards), with one warning line per orphan naming the key. An
    inline-type key (no io class) is left alone: it never carries claims or ghost mappings and its
    refcount reaches 0 only inside `detach_rule_locked`, which tears it down synchronously (a throw
    from the backend disarm is swallowed and counted, and `keys_` is still erased, though the
    engine subscription may then remain live and unowned). Limits: it
    runs once per heartbeat pass, so an idle orphan watcher can live until the next pass; a key whose
    ghost mapping is still held has a nonzero refcount and is not an orphan yet.
  - Trade D2 (decided by the maintainer during the #5322 work): a clean follower queued behind a
    STUCK owner tombstone is no longer stamped
    `AdmissionRejected` by a redispatch of the tombstone; it waits, and if the release never
    succeeds it expires `CongestionExpired` at its own deadline. A waiter-abandoned head with no
    outcome is no longer redispatched by a same-key attach; the reaper synthesises its outcome,
    releases and pops it on the next heartbeat pass.
  - Observability: new runtime accessors `retained_tombstones()` (live gauge),
    `tombstones_released_by_reaper()`, `orphan_disarms_started()` and
    `dead_watchers_erased_on_lost()`. Their heartbeat export was not done by this fix: the accessors'
    own header comments formerly assigned it to "the #5168 tags PR" (a closed issue); it was tracked
    in #5404 and is now done, as heartbeat tags `yuzu.guardian_retained_tombstones`,
    `yuzu.guardian_tombstones_released_by_reaper`, `yuzu.guardian_orphan_disarms_started` and
    `yuzu.guardian_dead_watchers_erased_on_lost` (see the pre-flip rows below). A test-only
    `invariant_violations_for_test()` checks the registry's cross-structure invariants and has no
    production caller.
  - A retained owner tombstone that holds an orphan key's last mapping can still reach
    `detach_rule_locked`'s residue branch; the live `assert` there is gone and the counted
    (`detach_sweep_left_residue()`), logged fallback is the accepted outcome (the same fix as the
    #4605 bullet below).
  - **Known residuals of this fix** (factual limits, all dormant while `prefer_spark_` is false;
    `expire_overdue_claims()` is reached only after the engine's `prefer_spark_` gate):
    - The retained-tombstone shapes the reaper and the sweeps recover arise in production code only
      when `erase_rule` fails, and it is noexcept; today only the index-release test seam
      (`set_index_remove_fault_for_test`) produces one. The #4605 commit-time ownership filter is the
      part of this fix that production code can reach.
    - S1 last-attach-wins and the adjacent stale-adoption case (see the #4605 bullet below): a
      recorded follow-up, tracked in #5401.
    - The `dispatch_arm_off_lock` entry-guard hand-back (a withdrawn or commit-exception claim handed
      back to `Queued`) does not drive the clean follower behind it: the follower waits for the next
      sweep that reaches the key (`redrive_parked_arms`' sweep-before-adopt on the ~5 s convergence
      lane, or the reaper on the ~30 s heartbeat) and ends `CongestionExpired` if its own claim
      deadline passes first. Tracked in #5402.
    - The orphan pass runs on the ~30 s heartbeat, inside `expire_overdue_claims()` (called from the
      ack-ledger drain under the engine's lock), after the reaper in one `registry_mu_` critical
      section; it is not on the ~5 s convergence lane. Rationale: it shares the reaper's locks and
      pass. Revisit at the flip.
    - A `Lost` for a subscription id arriving after the orphan pass has already erased `keys_[key]`
      and queued its Disarm returns at the staleness guard, so that Disarm still runs a backend
      disarm of an already-dead id. This relies on `SparkEngine::disarm()` being id-idempotent and
      ids never being recycled, which the file itself calls "not a documented contract".
    - `begin_stop()` between the orphan pass's unlock and `submit_disarm_off_lock` drops the Queued
      Disarm claim (the key is already erased from `keys_`), so that watcher is not disarmed by this
      runtime; the drop is counted in `claims_dropped_at_stop_`, the same accepted shutdown behaviour
      as any retained Disarm dropped at stop.
    - An orphan Disarm whose backend disarm never returns stays at its key's head and queues any
      later same-key arm behind it: `submit()` has no deadline and neither the overdue scan nor the
      reaper touches a Disarm claim. This is observation only by design: a hung orphan Disarm is NOT
      released, popped or force-cancelled, because that would re-create the teardown-before-rearm
      hazard. Its age is exported (`yuzu.guardian_disarm_pending_age_seconds`, fleet MAX gauge
      `yuzu_fleet_guardian_disarm_pending_age_seconds_max`) together with a once-latched count of
      Disarms pending past a fixed 30 s initial threshold
      (`yuzu.guardian_disarm_deadline_elapsed`; the value is a policy choice, not a measured
      bound). Blast radius, in order: the key, then the class quota (only while an admitted call is
      running; a retained Queued Disarm holds only its key), then the mechanism-type lock. Recovery
      is an agent restart, which clears the stuck call but not necessarily its cause; if the stuck
      mechanism is the cause, restart with `--spark-disable`, a boot-time setting that takes effect
      only at the next start. The gauge does not cover a compensating teardown
      (its own gauge is `yuzu_fleet_guardian_compensation_pending_age_seconds_max`),
      `direct_disarm_fallback`, the synchronous residue fallback in `detach_rule_locked` (a hang
      there stalls expiry and the age scan for all keys; documented, not fixed), or inline-type
      teardown. The F3 orphan-drain grace (`kOrphanDrainGrace`, 3 s) is not a Disarm bound, and the
      20 s `kShutdownDeadlineGrace` belongs to `ShutdownDeadlineGuard`, not to Disarm.
      Tracked in #5403.
    - A throw out of `expire_overdue_claims()` (it is not noexcept) is caught by the engine's
      maintenance firewall, counted in `ack_maint_exceptions_`, exposed as
      `GuardianEngine::ack_maint_exceptions()` and exported as `yuzu.guardian_ack_maint_exceptions`
      (sparse fleet SUM gauge `yuzu_fleet_guardian_ack_maint_exceptions`); test coverage is at the
      plumbing level only, since no test seam can provoke the counter. The firewall skips
      the rest of that tick's ack drain, including the reaper and the orphan pass when the throw
      precedes them (for example a throw from the overdue abandon loop); a throw that recurs every
      tick repeats the skip.
    - The reaper's refill dispatch loop (after the lock) shares the file-wide exposure to a throw
      from `dispatch_arm_off_lock` (a `std::lock_guard` failure, which the code calls not reachable
      in practice): a refill already flipped to `Dispatching` would be left without a worker.
  - **Pre-flip rows added by this fix** (all join the #5168 export criterion above, which names the
    same heartbeat-tag surface):
    - (P1) Export the runtime counters `orphan_disarms_started`, `dead_watchers_erased_on_lost`,
      `tombstones_released_by_reaper`, `claim_index_release_failures` and `claim_drain_failures`, and
      the `retained_tombstones()` gauge, as heartbeat tags. `retained_tombstones()` is an O(claims)
      scan under `registry_mu_` (like `arms_parked()`): read it at the heartbeat cadence only, never
      per event. Steady-state expectation: every counter is 0. A nonzero `orphan_disarms_started`
      means a ->0 index edge was dropped without a Disarm; a nonzero `tombstones_released_by_reaper`
      records a release that failed earlier and was recovered. Also export the four detach and stop
      counters `detach_sweep_left_residue()`, `detach_claim_failures()`,
      `detach_post_commit_failures()` and `claims_dropped_at_stop()`: this fix removed the live
      assert on the last-on-key sweep and made the residue fallback an accepted, counted outcome,
      and `detach_post_commit_failures()` also counts a swallowed inline-type backend disarm throw
      (a nonzero value means inspect: that engine subscription may remain live and unowned).
      The residue fallback increments both `detach_sweep_left_residue()` and
      `detach_claim_failures()`. Steady-state expectation for the first three is 0 outside a
      failing index release; `claims_dropped_at_stop()` counts shutdown drops only.
      **Delivered:** all ten are exported as `yuzu.guardian_<same name>` heartbeat tags (sparse; the
      gauge `yuzu_fleet_guardian_<same name>`, fleet SUM). **Evidence limits:** four of the ten
      must not be cited as detection evidence at the flip. `claim_index_release_failures`,
      `tombstones_released_by_reaper` and `retained_tombstones` cannot move in production: the
      index release they describe uses `erase_rule` and `owns`, both `noexcept`, so the only throw
      source in the guarded path is the test seam, and they are defence-in-depth containment,
      expected permanently 0. `claims_dropped_at_stop` increments only during shutdown and resets
      on restart, so it is rarely observable on the fleet. A zero on any of the four says nothing
      about the fault it was named for.
    - (P2) Export `ack_maint_exceptions_` (it has no accessor yet). **Delivered:** the accessor
      `GuardianEngine::ack_maint_exceptions()` exists and the counter is exported as
      `yuzu.guardian_ack_maint_exceptions` / `yuzu_fleet_guardian_ack_maint_exceptions` (with P1,
      eleven tag and gauge pairs in all).
    - (P3) Add an oldest-pending-Disarm age gauge, so a hung orphan Disarm is visible (#5403).
      **Delivered:** `yuzu.guardian_disarm_pending_age_seconds` / fleet MAX
      `yuzu_fleet_guardian_disarm_pending_age_seconds_max`, plus the deadline count
      `yuzu.guardian_disarm_deadline_elapsed`; #4472 adds the compensation-teardown age
      (`yuzu.guardian_compensation_pending_age_seconds`) and deadline count
      (`yuzu.guardian_compensation_deadline_elapsed`).
    - (P4) The heartbeat-tag export work is tracked in #5404 (the accessors' header comments formerly
      named "the #5168 tags PR", a closed issue). **Delivered** (see P1 and P2).
- **FIXED by the #4605/#5322/#5323 fix on branch `fix/4605-5322-claim-tombstone-state` (the PR that
  closes #5323) (was RECORDED, not flip-gating unless Dave rules otherwise; added
  2026-10-03)**: #5323,
  `abandon_claim_locked`'s `Queued` branch erased the claim from the fifo after a failed index
  release, leaving a ghost mapping (the #4354 defect class on a different path). It now goes
  through `release_or_retain_tombstone_locked`: a failed release keeps the abandoned claim in its
  fifo as a withdrawn tombstone, which the next sweep or the heartbeat reaper (previous bullet)
  pops. Accounting: `backend_op_timeouts` is incremented once, at the abandonment; the reaper's
  later retries are counted in `claim_index_release_failures`, never in `backend_op_timeouts`.
  Coverage: the Catch2 case "#5323: an abandoned Queued claim whose index release fails is retained
  and the key still disarms". Dormant for the same reason as the rest of this section (the failure
  is reachable only through the index-release test seam).
- **FIXED by the #4605/#5322/#5323 fix on branch `fix/4605-5322-claim-tombstone-state` (#4605; a
  precondition named by the issue's own acceptance criteria)**:
  `index_held` is a claim's own belief that it holds the rule's one `(rule_id -> key, generation)`
  index mapping. A wedge adoption (`index_->add` moving the mapping to the adopted key) could move
  that mapping while a same-rule claim on another key kept `index_held` set, and the drain's `live`
  filter trusted the flag, so that claim could commit after the rule was withdrawn, with no index
  entry behind it (the issue's six-step sequence). Fix (S2, ownership wins): the drain commits a
  claim only if `SparkKeyRuleIndex::owns(key, rule_id, generation)` agrees; a claim that does not
  own its mapping releases as a no-op that clears `index_held` and succeeds (before the failure
  seam, so a stale generation is never retained as a tombstone) and is staged `Withdrawn`; its late
  subscription is disarmed unless a live sibling adopts it. A rule already committed in `rules_`
  still blocks wedge adoption; otherwise an eligible wedge reacquires ownership and a pending claim
  for the same rule on another key is compensated at its completion. This is NOT the issue's own
  suggestion (refuse the adoption when another key owns the mapping): refusing would leave the rule
  on the key it had before the re-observation rather than on the re-observed one. The same fix deletes two
  live `assert`s in the detach path (`withdraw_rule_after_wedge_sweep_locked`, reached through
  `detach_rule_locked`): the residue branch's `assert(eit->second.fifo.empty())` (the branch is reachable; the
  counted, logged fallback stays) and the end-of-function `assert(disarm_key.has_value() ==
  last_on_key)`. The second one aborted the agent when the last-on-key sweep released the detaching
  rule's own owner tombstone, because `remove_rule` then returns nullopt for a key whose last rule is
  going; the teardown is now gated on `last_on_key`, not on `remove_rule`'s return (pinned by the two
  Catch2 cases named "#5322: ... tears the key down without aborting"). Coverage: the Catch2 cases whose names start "#4605:". Recorded as a
  FOLLOW-UP decision, not done here: S1 last-attach-wins (a re-observation would withdraw a
  same-rule pending claim on another key, which means rewriting the "re-observation touches no
  index state" contract) and the adjacent already-committed-B / stale-adoption case (an adoption
  refused with `wedge_adopt_stale_refused` after another key committed). #4472 is NOT fixed by this
  fix: its Reobserved branch re-observes the same claim and does not touch the index. #4472 itself
  is fixed separately, by the #4472 fix (a claim whose compensating
  disarm is outstanding is never acknowledged, so the generation is held and the server's re-push
  re-arms the rule after the teardown; since #5459 that hold also suppresses the identical
  re-pushes, see the #5459 bullet below).
- **up-101 and cs-103 status (rung 9c PR-5a, #4221) - not previously listed as their
  own bullets in this section, added here for completeness.** up-101 (a same-rule
  re-attach behind a surviving tombstone leaking a watcher, `guardian_spark_
  runtime.cpp`/`spark_key_rule_index.hpp`): closed by making index release
  incarnation-aware (`index_->erase_rule(claim.rule_id, claim.generation)` -
  a stale, retried release now checks the generation before it can ever clobber a
  newer owner's mapping). cs-103 (the drain's refill and detach-path-sweep
  branches unexercised): closed with direct branch coverage for both (the
  refill-inside-catch admission-refusal arm, and a throwing last detach inside a
  Lost notification). Both closed by PR #4359, full governance pass, zero open
  BLOCKING findings on this PR at merge.
- **K=3 wedge waiver / decision 1 status (rung 9c PR-5e, #4221): implemented,
  MERGED as PR #4529 (`869ea6a29`, 2026-09-18), then REPLACED by #5459 (option D,
  the operator ruling of 2026-10-06; see the #5459 bullet below).** The waiver (acknowledge a wedged
  generation after three identical re-applies) is deleted: a wedge now holds the
  generation and has identical re-pushes suppressed. The mechanism as it stands is in
  `docs/spark-stage2-guardian-consumer-design.md`'s "R5.3 as implemented ... as
  amended by #5459" stamp, not restated here. PR-5e was the LAST in the 5a-5e
  sub-ladder and carried `Closes #4221`; #4221 is CLOSED (2026-09-18).
- **#4279 disposition (rung 9c PR-5e, per this row's own criterion above):
  ASSESSED against the landed K-bound logic, not resolved, remains open (the K-bound
  logic assessed here was deleted by #5459, which does not change the conclusion: the
  mechanisms were already unrelated).** The
  lane-cap-overshoot observation (`SparkDetachedLane`'s shared admission
  primitive, `max_active=9 > cap=8`, 1-in-~10 real-hardware storm-load runs,
  root cause undetermined) and K-bound are DIFFERENT mechanisms with a narrow,
  analyzed interaction, not a shared cause: K-bound counts established
  IDENTICAL applications (a policy-generation-retry concept), never lane
  occupancy, elapsed time, or retry observations - it cannot explain or fix a
  concurrency-admission overshoot in a completely separate primitive. The
  diagnostic test samples `probe_workers_active` (a diagnostic count reading
  `SparkDetachedLane::active_workers()`) at a point where admission increments
  the counter before a rejected reservation's rollback - a source-supported
  POSSIBLE explanation for the sampled overshoot, not a confirmed root cause;
  distinguishing a sampling artifact from a genuine concurrency-admission defect
  needs the real Windows/MSVC storm scenario repeated on DGRHP hardware, not
  BigColin. K-bound's only real interaction with #4279's scenario: sustained
  same-type load may delay arming or produce non-Wedged congestion/admission
  failures, and those stay non-waivable (and, since #5459, non-suppressible) exactly as
  R5.3's "a held generation is not a generation-wide liveness bound" requires (the
  original wording was "K is not a generation-wide liveness bound") - K-bound did not widen
  #4279's exposure in any way. No code fix landed in this PR for #4279; it
  stays open, P2, tracked independently.
- **F14 precondition (added 2026-09-18, PR #4529 review finding) - the drain-time
  linearization of the K-eligibility read: RESOLVED by #5459 (option D); the gap no
  longer exists.** The finding was that `can_advance()` read only the eligibility
  membership `drain_locked()` computed at its last tick, so a worker completion landing
  between that read and `persist_generation_locked()` was not observed until the next
  tick; that was resource-safe but produced the acknowledged-but-unarmed state one tick
  earlier. Under option D no eligibility observation authorizes an acknowledgment at
  all (the waiver is deleted; `can_advance()` is the conservative branch only, see the
  design doc's "R5.3 as implemented ... as amended by #5459"), so there is no
  linearization point to race: a completion after `decide_retry()`'s live read can cost
  one extra suppressed push, never a false advancement (and a late success adopted
  between the last drain and the next push reads `Recovered` for a RETAINED entry (one in
  `failed_receipts`), which `decide_retry()` treats as outstanding work: Suppress, not a
  teardown of the rule that just armed; a wedge still in `pending` is the accepted limit AC-15). Criterion (kept, restated for
  the new design): before the flip, executed evidence rather than a re-reading of this
  reasoning for (1) a compensating wedge is retained in `failed_receipts` by BOTH drain
  loops and keeps suppressing identical pushes until its teardown pops the claim; (2) no
  acknowledgment while a wedge or a compensating disarm is outstanding, at runtime plus
  ledger level and at engine level (including the staging-gap guard, the
  `CompensationOwedMark` scope guard, on both the normal and the exception path);
  (3) the compensation-teardown observation (age and once-latched deadline count);
  (4) the safety valve's bound and its resets. Re-run the `[4472]` and `[5459]` tests (one run, `[5459],[4472]`; a wildcard in the tag filter matches no tag and runs no tests)
  against whatever the runtime's shape is at flip time.
- **F14 precondition (#5459, added with the #4472 fix): the post-K late-failure
  recovery gap. RESOLVED by option D (the operator ruling of 2026-10-06), with its costs recorded
  below.** The gap: a rule K-waived while its arm was genuinely hung, whose late result
  then failed or was not adopted, had no engine recovery owner, because the
  acknowledgment had already stopped the server's re-push (the acknowledged-but-unarmed
  state). Option D removes the waiver, so the agent HOLDS the generation while a wedge
  is outstanding and suppresses the identical re-pushes (no teardown, the Application
  survives); when the wedged claim pops without recovery the next push is a Reapply and
  the rule re-arms. Resolved for the three sub-classes (a hung arm that later refuses or
  throws; a late success that cannot be adopted; a failure between an eligibility drain
  and the generation persist, which no longer exists). This is a design conclusion from
  the code, not a finding-closure or merge-readiness claim: the executed evidence is the
  `[5459]` and `[4472]` tests (run as `[5459],[4472]`) and the governance run, neither of which is recorded in this row. The
  accepted costs are AC-1 (the hold is unbounded and the server keeps re-pushing) and
  AC-9 to AC-17 (the safety valve, the known limits and the flip-time documentation sweep).
  The operator-facing note is the
  hold paragraph in `docs/user-manual/guaranteed-state.md`.
- **F14 precondition (#4045 governance, added 2026-10-07): a fleet-visible persist-failure
  signal (gauge + alert + pin test), splitting permanent loss from retryable failures.
  DISPOSITION (#5605): the signal is SHIPPED; the begin-of-stop sentinel and the
  journal-record loss at stop are covered by the recorded risk acceptance in section 5.**
  What shipped: two agent heartbeat tags beside the existing cumulative
  `yuzu.guardian_baseline_persist_failures` (kept apart from it: that tag stays the
  monitor-only cumulative signal) - `yuzu.guardian_baseline_unpersisted` (a CURRENT backlog:
  captures staged and not yet written, present only on a `prefer_spark` agent with a
  published persister, a present 0 meaning "no capture waiting at this persister" and never
  "Spark is healthy") and `yuzu.guardian_baseline_rebaselined_at_boot` (sparse; rules whose
  boot re-arm seed lookup found no persisted baseline; live on every agent today, legacy path
  included, and NOT proof that a capture was lost) - rolled up by the server into three
  fleet gauges (`yuzu_fleet_guardian_baseline_unpersisted`, `_rebaselined_at_boot`,
  `_persist_failures`) plus the coverage and rejection gauges
  (`yuzu_fleet_guardian_baseline_reporting`, `_tag_rejected`), one warning alert
  (`YuzuGuardianBaselineUnpersisted`, group `yuzu-fleet-spark-rung1`), a pin test
  (`tests/unit/server/test_guardian_baseline_fleet_tags.cpp`) and promtool cases
  (`tests/prometheus/yuzu-alerts.test.yml`). The operator runbook is "Fleet monitoring of
  baseline persistence" in `docs/user-manual/guaranteed-state.md`. Not covered, by design:
  a legacy-path persist failure is still logged and not counted (so an absent or zero reading
  is not evidence that baselines persisted); the agent-side `baseline_persist_refusals` count
  stays DIAGNOSTIC-ONLY (no tag, no gauge); a stop ended by the agent's own shutdown watchdog
  (exit code 4) is still logged nowhere. The alert is dormant in production until
  `prefer_spark` is enabled (the gauge is absent fleet-wide before that), so it is shown to
  fire only by the promtool cases today.
  **Flip-evidence checklist row (#5605; a canary, before the flip):** on a `prefer_spark`
  canary, (1) `yuzu_fleet_guardian_baseline_reporting` is above 0, (2)
  `yuzu_fleet_guardian_baseline_tag_rejected` is 0, and (3) a forced store fault on that
  canary makes `YuzuGuardianBaselineUnpersisted` fire and then clear once the fault is lifted
  (allow the 15-minute `for:` to elapse, and up to about 5 minutes for the `[5m]` window to
  run out after the backlog drains). The alert keeps the `> 0` shape on purpose (a ruled
  decision); a series of one-scrape backlogs from different agents can hold it above 0, and
  a promtool case documents that limit.
  **Flip-time refresh item (#5605; part of the same checklist row):** at the flip, (4)
  refresh every statement that says Spark or `prefer_spark` is off, or that the gauge is
  absent, in every released agent today. List them with
  `git grep -n -i "released agent" -- docs/ server/core/src/ agents/core/ | grep -i -E
  'baseline|spark|guardian'` and
  `git grep -n "prefer_spark.*off" -- docs/ server/core/src/ agents/core/ | grep -i -E
  'baseline|spark|guardian'`. The hits are a superset (they include other Spark families
  that the flip also refreshes); the files this change owns are: the HELP
  strings in `server/core/src/guardian_baseline_fleet_tags.hpp`,
  `docs/user-manual/metrics.md`, `docs/user-manual/guaranteed-state.md`,
  `docs/user-manual/upgrading.md`, `docs/user-manual/server-admin.md` (the exit-code-4
  paragraph), `docs/yuzu-guardian-design-v1.1.md` (section 24),
  `docs/spark-legacy-delta-registry.md` (its "#4045 prose" entry), the alert comment and
  description in `docs/prometheus/yuzu-alerts.yml`, and the runbook "Fleet monitoring of
  baseline persistence". The agent side has two comments that state the flag is off or
  defaults to false: `agents/core/src/guardian_baseline_heartbeat.hpp` (the unpersisted tag
  is "dormant (prefer_spark off ...)") and `agents/core/include/yuzu/agent/guardian_engine.hpp`
  ("prefer_spark_ defaults false" and "live in every released agent today"); the switch
  itself is the hardcoded `/*prefer_spark=*/false` in `agents/core/src/agent.cpp`. To tell
  which agents are on the Spark path, use the
  `yuzu.guardian_backend` tag (`guardian_backend` on `GET /api/v1/devices`) and the `path=`
  field of the `Guardian: full_sync rebuilt` log line.
  Alert-at-scale revisit (recorded risk, owner Dave): the rule is `sum by (job)
  (max_over_time(...[5m])) > 0` for 15 minutes, a sum of current counts that stays above 0
  while ANY agent has a slow or failing store, so on a large fleet one flapping endpoint can
  keep it firing and an operator may silence the group. The 15-minute `for:` and the 5-minute
  window were set from reasoning, not from fleet data: **revisit trigger: re-tune the
  threshold and window against fleet data at the F14 flip.**
  As found (2026-10-07): `yuzu.guardian_baseline_persist_failures` was a per-agent heartbeat
  status tag only, with no server table row, gauge, alert rule or pin test; it covers the
  Spark path only and its aggregate is cumulative since boot and mixes retryable failures with
  permanent losses. A server gauge was a deliberate non-goal of the #4045 change itself.
  Tracking issue: #5605 (a stop ended by the shutdown watchdog cannot be traced at stop time:
  the #5604 decision, section 5; #5605 owned the begin-of-stop sentinel, now covered by the
  section 5 risk acceptance).
- **Real-File-mechanism run for #4045: DONE 2026-10-08 (in-process, not a `yuzu-agent.exe`
  restart); PASSED.** The operator required one manual `prefer_spark` run on the Windows test
  box of a baseline-on-arm `file-hash-equals` rule through the real File mechanism before this
  change merges (not as a CI gate). *What ran:* a throwaway Catch2 harness, built only on the
  Windows test box (weecolin, Windows 10.0.26100.2605, MSVC 14.44.35207, release build) and not
  committed, against branch commit `6c2453541968f43823f62d2eb2d1b8883e0c8abd`. It drove a real
  `SparkEngine` with `make_file_mechanism` as `agent.cpp` does, a real `KvStore` and
  `GuardianEngine(kv, id, /*prefer_spark=*/true)`, in production order (`wire_spark_engine`,
  then `start_local`). "Restart" there means `stop()`, destroy the engines and the `KvStore`,
  then open a new `KvStore` on the same database file with new engines. *Results (every check
  passed; nothing was laundered):* the baseline was captured on arm (compliant event with the
  expected hash equal to the sha256 of the original content, 4-5 ms after dispatch); the
  `baseline:<rule_id>` record appeared in the agent KV 10-13 ms after the capture with that
  hash and the fingerprint `file-hash-equals|<path as given>`; after the file changed, drift
  was reported against the ORIGINAL hash 1 ms after the write; a `full_sync` re-push of the same
  rule kept the record and reported drift against the original hash with no compliant event;
  after a restart (file changed while running, and file changed while the engine was down) drift
  was reported against the original hash about 7 ms after boot with no compliant event; with
  the drain worker parked, a capture followed by an immediate `stop()` had no record before
  `stop()` and the record afterwards (`stop()` took 2 ms), so the stop flush is what wrote it;
  a negative control that deleted the record before the restart re-baselined to the drifted
  content and emitted compliant, which is exactly the laundering the persistence prevents.
  A clean `stop()` took 1-2 ms in every case. *Real mechanism versus the Linux fake:* change
  notification arrives within 1-2 ms and a truncating write (two raw events) produced a single
  drift with the final content; the record stores the path string exactly as given, so
  forward-slash and upper-cased spellings of one file get separate fingerprints; with an
  exclusive-lock write the verdict was drift with detected value `<unreadable>` and the expected
  hash of the original (no compliant verdict), and the content after the lock was released was
  not re-reported in the 10 s watched; the file-drift debounce is about 10 to 12 minutes by
  default (600000 ms plus up to 20% jitter, #3388), so a second drift on a still-drifted rule is
  folded unless the rule sets `event_debounce_ms` (the arm-time drift on a re-push or restart is
  not affected, because a new generation starts with fresh state). *What this does not cover:*
  a real `yuzu-agent.exe` restart through the service wrapper, a file on a network or
  non-NTFS volume, and macOS. The evidence is kept outside the repository (the harness source,
  the build tail and the full run output); this entry is the record. The tracking issue for the
  debounce note is #5608 (a decision issue).
- **Decision record: #5459, option D (operator ruling, 2026-10-06).** *What was ruled:* the
  operator (Dave Rae) chose option D in a terminal chat with the coordinating Claude Code
  session; his words, verbatim: "Go with D, have Astra review the suppress condition". The
  ruling was not posted as an issue comment at the time. Option D deletes the K=3 wedge
  waiver and moves its predicate from the acknowledge gate (`can_advance()`) to the retry
  gate (`decide_retry()`), so a wedge holds the generation and its identical re-pushes are
  suppressed. It replaces `docs/spark-stage2-guardian-consumer-design.md` R5.3 decision 1
  (the rung 9c PR-5e K-bound, PR #4529) and accepts that recovery after a late failure
  depends on the next server re-push. *Options considered (letters as the coordinating
  session used them; A, B and C were presented first on 2026-10-06, D was added
  afterwards):* A, accept the acknowledged-but-unarmed
  state with a risk-register entry (not really available: governance treats a derived HIGH
  as fixed or the change withdrawn); B, a small "re-open the generation" fix (evaluated; a
  source-read opinion judged it not safe without a recovery lifecycle); C, an engine-owned
  tick-driven recovery obligation per waived rule, with a planning estimate of 620 to 1,100
  production lines plus roughly 1,000 to 2,000 test lines (about one to two engineering
  weeks), rejected for the freeze on size and risk, not because it is unsound; D, chosen on
  schedule grounds knowing the design-C opinion preferred C. Also rejected: a revocable
  acknowledgment hybrid (needs a server protocol change) and a bounded hold then waive
  (reintroduces #5459). *Not ruled on by the operator at that time:* the safety-valve value
  of 10 and the compensation-aware extension came from the design-D review; counting a
  `Recovered` late success as outstanding work came from the Fable review of the
  implementation plan and was approved by the operator in the implementing session. *Reviewer
  dispositions (source-read opinions, no code run, no governance run):* the design-C opinion
  recommended C with the flip held through the freeze, and called D the smaller
  implementation change with an explicitly accepted endpoint-wide disruption cost, not low
  operational risk; the design-D opinion called D a credible freeze-sized fix with two
  qualifications (compensation-aware suppression needs a small runtime classification change,
  and a forced full re-apply still carries the baseline-recapture risk). Both qualifications
  are in the implementation (`CompensationPending`; the safety valve and AC-9/AC-10). *Sources
  and numbering:* the verbatim words, the options, the reviews and the numbering caveat
  (the coordinating session's own local ruling numbers are not a committed authority)
  are in `docs/reviews/5459-optionD-decision-record/README.md`.
- **F14 precondition (added 2026-09-18, PR #4529 review finding) - the
  `reapply_count` cross-rule funding consequence: OBSOLETE, the mechanism is
  deleted.** The finding was that a rule's own wedge could be K-waived on its very first
  observation if an unrelated sibling's ordinary, now-cleared failure had funded the
  shared per-application-sequence counter. #5459 deleted `Application::reapply_count`,
  `kReapplyWaiverThreshold` and the carry-forward in the former `begin_application()`, so there is
  no counter to fund and nothing to accept or fix; the question is moot rather than
  accepted. (The governance record for the original finding is
  `governance.d/4221-spark-9c-pr5e-kbound-closeout.JdLKyl.jsonl`, unchanged.)
- **ACCEPTED COSTS of the #4472 fix and of #5459 option D (design consequences, not
  defects; non-blocking today because `prefer_spark_=false`).** Every figure below is
  an estimate from reading the code, not a measurement, unless it is marked **Measured
  (#5504)**.
  - (AC-1) **A wedge, or a compensating teardown, that never returns holds the whole
    generation, UNBOUNDED, and the server keeps re-pushing.** Before #5459 a K-waiver
    ended the re-push churn after three identical re-applies for a hung arm (roughly 75
    to 90 s at one re-apply per 25 to 30 s; an estimate), and the #4472 fix had already
    removed that bound for a compensating claim. Option D removes it for both, on purpose:
    acknowledging a generation while an arm is hung is what stranded rules (#5459). Now
    the hold ends only when: (a) the claim pops, that is the hung call returns (a late
    success is adopted and acknowledged; a late failure, or a late success that is not
    adopted, ends the claim, the latter once the compensating teardown has finished); (b) a
    full push (`full_sync=true`) DROPS or EXCLUDES the wedged rule, so the fresh
    application no longer carries the wedged claim (subject to the same-type condition
    below); (c) the wedged rule's own spec is
    edited so that its key changes (`spark_key()` encodes the spark type and the watch target:
    the path, the service name, or the registry hive and key; the edited
    rule attaches to a different key and is not matched to the hung claim; the replaced
    claim's candidacy is withdrawn, so a late success on it is torn down, not adopted,
    while the old rule stays omitted; also subject to the same-type condition below); or
    (d) the agent restarts and the target is no longer hung (against a dead target the
    boot re-arm is held again). A never-returning arm holds the generation forever unless
    one of those happens (intended).
    **Same-type condition on (b) and (c).** `arm_impl()` holds the call lock of the rule's
    mechanism type (`mech_ops_mu_by_type_.at(spec.type)`) across `watch_guarded()`, and
    `unwatch()` takes the same lock, so while the hung call is inside a mechanism call every
    other arm or disarm of that `SparkType` queues behind it (AC-16). The lock holder can be
    ANY hung same-type watch, unwatch or compensating teardown, including one that the wedge
    being exited was itself only queued behind; it need not be the wedged rule's own call. In
    the application an exit opens, any OTHER rule of the same type, and the re-keyed rule itself under (c) when
    the edit leaves its type unchanged, therefore queues behind the hung call and expires
    (an arm that was dispatched and blocks on the lock reads as a Wedged outcome; one parked
    past the class quota as `CongestionExpired`, which is never suppressed, AC-3). That failure
    keeps `can_advance()` false on its own, so the new application is acknowledged only when it
    holds no other arm of that type, or the hung call has already left the mechanism; otherwise
    the generation stays held until the hung call returns or the agent restarts. Rules of other
    types are unaffected. Exposure by type, read from the code: the lock is per `SparkType`
    and is taken for every registered mechanism, but the shipped File and Registry `watch()`
    calls are bounded by a 50 ms caller budget on probe lanes (`kFileCallerWaitBudget`,
    `kRegCallerWaitBudget`; #2012/#3840 PR-B1/PR-B2) and Service `watch()`/`unwatch()` are queue
    pushes (PR-B3), so this document does not establish which real mechanism call can hang
    inside the lock; the condition applies whenever one does. A hung call that is not inside the
    mechanism call holds no type lock, and the condition does not apply to it.
    **What does NOT end it:** a new generation, a different `full_sync` kind, or a content
    change that leaves the wedged rule's rule id and spec unchanged. `decide_retry()`
    answers Reapply for each and a fresh Application opens, but `attach_core()` finds the
    retained wedge at the head of the key (same rule id, same spec) and RE-OBSERVES it,
    returning the same hung claim; the rule is counted failed again, `can_advance()` stays
    false, and the new generation is held with a fresh `kWedgeSuppressMaxDecisions`
    budget.
    **Operator route.** The server's automatic heartbeat re-push is a full push
    (`server.cpp`, `build_agent_push(..., /*full_sync=*/true, ...)`); the dashboard
    Baseline Re-deploy (`GuardianRoutes::deploy_baseline`) bumps the generation and sends `push_fn_("", true)` to the agents connected to the server that handles it; REST `POST /api/v1/guaranteed-state/push` and MCP
    `push_guardian_rules` DEFAULT to `full_sync=false` and take an optional `scope`
    that can target one agent. Both defaults still carry the agent's full OS/scope-filtered
    deployed rule set (`build_agent_push` only sets the flag), so the default is not
    itself dangerous; the omission hazard (AC-11) is a push that omits a still-desired
    rule. A `full_sync=false` push is ADDITIVE on the agent (`apply_rules()` tears down
    only inside `if (push.full_sync())`), so a rule removed from the Baseline stays armed
    or wedged there. A full push that changes nothing for the agent has the same
    generation and content as the automatic re-push and is suppressed like it, so route
    (b) needs the rule's pushed content to change first. Ordering matters: the push is built
    from `deployed_member_rule_ids()` (the member set snapshotted at the last Re-deploy,
    `guardian_routes.cpp` `deploy_baseline`; `baseline_members_drifted` compares membership
    only) and then filtered per agent by `build_agent_push` on the LIVE row (`enabled`,
    `os_target`, `scope_expr`). So DISABLING the rule, or narrowing its scope or OS target,
    flows with the next automatic re-push (a rule update bumps the policy generation), while
    removing a MEMBER from the Baseline is staged until a Re-deploy, a full push that needs `GuaranteedState:Push` and goes to the agents connected to the server that handles it. REST push refuses a service-scoped token
    (`deny_fleet_wide_service_scoped`) and an interactive session must clear the MFA
    step-up check (`step_up_fn`, which skips API-token principals); MCP `push_guardian_rules`
    applies the same service-scoped refusal and its tier gate. The `scope` parameter is a scope
    expression (`docs/user-manual/scope-engine.md`, section 2, for example
    `hostname == "web-prod-01"`).
    **Cost to others:** any full push re-applies every in-scope agent that has
    no suppress-eligible hold (a rule that is changed, not yet healthy, or whose key is faulted
    or wedged is torn down and re-armed, with the AC-9/AC-10 baseline-recapture and AC-16
    same-type effects; a healthy, unchanged rule is skipped, AC-18), because `decide_retry()` answers Reapply for every push except
    an identical retry of an open application whose unresolved work is still Pending,
    Committed or an outstanding wedge; this is true of a full push sent for any reason, and
    the Re-deploy sends one to every agent connected to the server that handles it and also publishes every other staged member edit on
    that Baseline, because it snapshots the current member set (`deploy_baseline`). Taking the
    rule out of the push also stops enforcing it: disabling it stops it
    everywhere it is deployed, narrowing scope or OS target stops it on the agents that drop
    out, and removing it from the Baseline stops it on every agent the Baseline delivers it
    to. **State after an exit:** the hung call keeps its key (the FIFO head) and, while it is
    inside a mechanism call, the same-type mechanism serialisation (AC-16), until it returns
    or the agent restarts. While the old rule stays omitted a late success is torn down, not
    adopted; re-adding the same rule and spec re-observes the same hung claim (`attach_core()`
    restores its candidacy, #4508), re-wedges at once, and a late success is then ADOPTED; a
    DIFFERENT rule id on that key is refused (`kSparkKeyWedged`, "spark key wedged") and
    becomes an ordinary arm failure. After a successful exit (the same-type condition above
    permitting) the acknowledged generation catches up and `arm_failed` returns to 0; if the
    condition blocks it, neither happens. A delta push (AC-11) that omits the rule does
    not end the hold: since #5547 the ledger carries the omitted rule's unresolved outcome into the new
    application, so the generation stays held until a full push or a push naming the rule replaces it. Per held agent:
    the server re-pushes at most once per 25 s (the reconcile gate's `min_interval`), which at
    the default 30 s heartbeat is one push per heartbeat, 2880 pushes per day (the push
    interval is `ceil(25 s / heartbeat) x heartbeat`, so a 25 s heartbeat gives at most about
    3456 per day and other intervals scale; a heartbeat that arrives just under 25 s after
    the last push is rate limited and that push waits for the next heartbeat; a replica that sheds under load lengthens the cadence further); each admitted push reads the policy generation fresh (one Postgres read), plus up to two point reads (the agent's tag map and property map) per DISTINCT scope
    expression a rule names, with the rule list and the deployed member rule ids loaded once per generation per replica and reused for up to 60 s (#5513), writes one `guaranteed_state.reconcile` audit row (a synchronous
    `AuditStore::log` insert on the heartbeat-ingestion path), kept for the default audit
    retention of 365 days, and logs one `spdlog::info` line ("Guardian: reconciled agent
    ...") in the server's heartbeat reconcile callback. The server applies no per-agent backoff while the
    agent's generation is unchanged and #5459 adds none, so the push rate stays at that
    25 s minimum for as long as the hold lasts. The exposure is a fleet-correlated hold: N
    held agents give about N/30 reconciles per second, so 10,000 held agents give about 333
    pushes/s, about 333 fresh generation reads/s and about 333 audit rows/s (about 28.8
    million rows/day), if every push is admitted; a replica admits against its own budget, which at an estimated (not measured) 3 to 8 ms per push is about 60 to 170 pushes/s at the
    defaults, so a hold this large is shed in part on one replica and the figures above are a ceiling. Per held agent that is 2880 rows/day, about 1.05 million rows per
    year (2880 x 365) at the default 365-day retention. Audit retention interaction: audit
    rows expire at the rate they were written, and `AuditStore`'s hourly pass deletes at
    most `kMaxAuditDeletesPerPass` (25,000) rows, 6.9 rows/s, while N held agents write N/30
    rows/s, so a held cohort of more than about 208 agents (N/30 > 6.9) held for a retention
    window outruns one pass per hour. The reaper then re-arms after `kAuditBacklogRearmSec`
    (5 s) while the cap binds, a ceiling of about 5,000 rows/s (25,000 per 5 s, a bound, not
    a measurement), above the 333 rows/s of 10,000 held agents, so the table stays bounded;
    `yuzu_server_audit_retention_cap_reached_total` moves during those runs. The shipped
    `YuzuAuditRetentionCapBinding` (warning, `for: 30m`, `increase(...[10m]) > 0`) fires only
    if the cap binds in every 10-minute slice for 30 minutes, which a drain at or near that
    ceiling does not do (arithmetic from the constants; unmeasured on a held fleet), so
    this alert is not the signal for a held cohort. Operator runbook:
    `docs/user-manual/audit-log.md` "Capacity". Agent side, what changed is who pays: a SUPPRESSED push returns at
    the retry gate (`apply_rules()` returns before `begin_*_application()`, before any
    teardown or re-arm), so the per-rule kv puts, lifecycle journal records and
    compliant-edge events of a re-arm are not produced. In a pure retained-wedge hold only
    the safety valve's forced Reapply (one push in eleven, about every 330 s at the 30 s
    heartbeat) applies the push. Before #4415 it paid the full
    teardown and re-arm of every rule, which at R=100 rules is R kv puts, about 2R lifecycle journal
    records and R compliant-edge events (unmeasured at the time; baseline counts are in flip precondition (c)); since #4415 a healthy, unchanged rule
    pays none of that (AC-18), and those figures describe only the rules that are rebuilt.
    **Measured (#5504).** Comment 7668725452 on #5504 summarises the measurement; the eviction
    result with 1 or 9 rules rebuilt, the storm batch count, the comparator lock wait and the extra
    Reapplies of the paced run are from the same runs' raw data and are not in that comment. Linux parts ran at
    `59ad385e39`, the Windows rig at `be2eba2017` and `f557ffe3f6`. Raw logs, scratch tests and the
    rig patch are held by the author and are not in the repository.

    **Measured (#5504): agent cost per push at the tested R** (Linux, fake mechanisms, `-O0`
    build, one box, author-reported, R = 10, 100, 500). A suppressed push and a Reapply that
    skips every rule wrote 0 lifecycle journal records and sent 0 events (the skipping
    Reapply writes one KV row, the policy generation). Each rebuilt rule cost 1 watch, 1
    unwatch, 2 journal records and 3 events. KV rows did not scale that way: about 3, 3 and 5
    per all-rebuilt Reapply at R = 10, 100 and 500, which supersedes the "R kv puts" estimate
    above; the 3 events per rebuilt rule include lifecycle records. The engine lock's hold time was not measured;
    as a proxy, a second thread's longest wait for it during one push was at most about 4.3 ms
    for a suppressed push, 32 ms for a Reapply that skips every rule and 135 ms for a
    Reapply that rebuilds every rule (all at R = 500). Those are the wedge-hold cells, not upper
    bounds: the ordinary-failure comparator at R = 500 waited up to 673 ms. Lifecycle backpressure drops were 0
    with delivery on; with delivery off and every rule rebuilt in a fast loop, one run's total over
    thousands of pushes was 5,111 to 163,895 (R = 10 to 500, not a per-push figure). Outbox backpressure drops were not recorded separately. A
    compensation hold was measured only in process on these fakes (same cadence and
    per-push counts as a wedge hold, records and events identical, journal batch grouping
    varying run to run); a real-bus compensation hold is not producible on
    the Linux Service mechanism.

    **Measured (#5504): extra Reapplies and a loaded host.** "10 suppressed then one Reapply" is the
    base cadence only. On fakes a retained disarm caused further Reapplies (15 of 180 fast-loop
    cycles, 7 of 167 paced, and one run of 26 consecutive). On a Windows rig with the real Registry
    mechanism and 12 busy-loop processes, arms failed in 6 of 90 all-rebuilt pushes at N = 250 and
    23 of 90 at N = 500 (one box, one load level). Some runs ended with rules unarmed; after the load stopped, 60 s
    with no push did not clear it and the next push did. The path-verify chain was off throughout. Without the load none failed on the fixed build (`f557ffe3f6`). Accepted risk, not a
    flip precondition (owner ruling 2026-12-12): see the §5 entry.

    **Measured (#5504): server and Postgres** (real server and one agent, private Postgres,
    no gateway, R = 10 and 100, one box, author-reported, 3 held and 3 baseline runs per R, a debug `-O0` build, rules with an empty scope (so no
    per-scope Postgres read is counted), 33 pushes
    per held window; two validity checks were changed and one run re-scored; the
    hold was one hung Service arm, an injected stall in `watch()`, NOT a compensation
    hold). Pushes arrived every 30.0 s (30.02 to 30.55) as 10 suppressed then one Reapply,
    none shed. Per push over the no-hold baseline: about 1.1 audit rows (result `success`;
    the raw counts read as 1.0 per push plus about 3 rows from setting up the hold; the action name
    was not captured), 1.0
    `command_execution` row and about 6 transactions, with no per-rule status or event
    rows. The estimates above count only the audit row, not the `command_execution` row. Admission-to-exit reconcile time averaged 14 to 24 ms at R = 10 and 32 to 37 ms
    at R = 100; that includes the send and the rule-set load wait, which the admission budget does not charge, so it
    does not confirm or replace the 3 to 8 ms estimate above. Postgres reads per push,
    R = 500 on the server, a scale run, the audit reaper under this load and a compressed
    cadence were not measured.

    **Measured (#5504): endpoint journal eviction during a held period.** With every rule
    skip-eligible (fakes), 3,300 pushes evicted nothing. Eviction DID occur on the fakes
    when every rule was rebuilt on each Reapply: at R = 500, one push every 4.5 s (one run), the
    first eviction came after 2 h 07 m 48 s (183 Reapplies, 31 of them extra; byte cap; all 163 batches evicted by the end of the run were
    `evicted_sent_unacked`, which means a send label existed, not that receipt was
    proven). In fast loops with delivery off, or with replay labelling behind, batches were
    evicted with no send evidence (283 of 301 in one R = 100 run with delivery on). Fast loops also
    evicted at R = 10 and 100, and **eviction did not need a full rebuild**: with only 1 or 9 rules
    rebuilt per Reapply (fast loops, R = 100 and 500) the batch-count cap was reached after about 1,000 Reapplies
    (about 10,970 pushes, which at a 30 s heartbeat is arithmetically about 3.8 days of continuous
    hold). A retained-disarm storm on the fakes (induced by an injected sleep in the fake `watch()`/`unwatch()`) wrote up to 642 batches in about 3.8 minutes, near
    the roughly 670 at which the byte cap fired at R = 500. On the real server and agent the journal held 2 to 3
    batches after 33 held pushes at R = 10 and 100, a window of about 16 minutes with few rebuilds,
    so it says nothing about eviction over a long hold. On a Windows Registry rig
    (R up to 500, short runs) eviction was not measured. The 7-day age cap was not
    exercised. Extrapolated, not measured: about 14 hours to the first eviction at a 30 s
    heartbeat for R = 500 with every rule rebuilt. That is likely optimistic: real records are larger
    than the harness's and extra Reapplies are ignored.


    If the push also holds a healthy rule of the hung call's mechanism type, the forced Reapply used to
    withdraw it and every later push was a Reapply (AC-16, AC-12); since #4415 it is skipped
    like any healthy rule (`[5459fu10]`, on a fake mechanism). The lifecycle journal on the
    endpoint keeps evidence within `kMaxJournalBatches`=1000 / 32 MiB / 7 days and evicts
    the oldest first (the evictions are counted:
    `yuzu.guardian_journal_evicted_sent_unacked`,
    `yuzu.guardian_journal_evicted_no_send_evidence` and
    `yuzu.guardian_journal_evicted_unclassified`), so sustained forced-Reapply churn
    could evict earlier `guard.armed` / `guard.disarmed` records before delivery: **a
    measurement of journal eviction during a held period (FU-1) is a flip precondition,
    ruled MET with stated limits (owner ruling 2026-12-13; see the Measured (#5504) journal
    paragraph above):** eviction did occur on fake mechanisms, with every rule rebuilt on each
    Reapply and also with only 1 or 9 rebuilt; a long hold on a real agent and the 7-day age cap were not measured. Trip
    signal: `yuzu.guardian_generation` lag (necessary for a held wedge since a wedge is never
    acknowledged, but not wedge-specific: an ordinary refusal, a congestion expiry or a
    latched apply failure also holds the generation, so corroborate with
    `yuzu.guardian_arm_failed`/`arm_pending`, the compensation tags and the agent log) or the compensation age gauge above a chosen threshold
    (no alert rule ships). Existing server signals to watch:
    `yuzu_server_guardian_reconciles_total{result="sent"}` (plus `result="sent_remote"` on a multi-replica deployment, where a replica pushes through the route directory),
    `yuzu_server_guardian_pushes_dispatched_total{reason="reconcile"}`, and repeated
    `guaranteed_state.reconcile` audit rows for one `agent_id`. Recovery without a restart is
    one of the exits above (the full-push and re-key exits subject to the same-type condition); an agent restart also ends the hold (with `--spark-disable`
    if the stuck mechanism is the cause), but against a permanently dead target the new
    arm is held again. A server-side
    back-off (FU-13, tracked on #5504 as a design-input comment; it would cut the push, Postgres and audit cost but delay the re-arm
    after a late failure by up to its interval, and would not remove the pre-throttle
    generation read) is deliberately NOT part of #5459; a later server change should
    reset it on policy changes. Decided 2026-12-12 (comment 7649828800 on #5504): accept the cost
    for the flip, with #5612 as the post-flip mitigation; revisit before the first production rule
    rollout, or at the first agent re-sent every 25 s for over an hour.
  - (AC-2) **OBSOLETE (kept so the AC numbers other rows cite still resolve).** It
    recorded that `begin_application` inherited and saturated `reapply_count` during a
    hold, so a later fresh hung arm was K-waived at its first drain. `reapply_count` is
    deleted by #5459, so a hold cannot spend any retry budget.
  - (AC-3) Many hung compensations do not scale the hold (one application, one gate)
    but they exhaust the class quota (File 4, Registry 3, Service 3): admission for
    that class is refused, its arms park and expire `CongestionExpired` (never a
    suppressible wedge, so each such push is a Reapply), and the whole class is dark
    until a slot is released.
  - (AC-4) **OBSOLETE (kept so the AC numbers other rows cite still resolve; FU-3 below
    is the test seam it motivated).** It recorded a residual window in which a
    compensating claim still read K-eligible between the arm call returning and
    `on_arm_complete`'s first lock, which a waiver could then have acted on. There is
    no waiver, and both outstanding classifications (hung, compensation pending) only
    suppress and never acknowledge, so a misread across that window changes nothing
    observable.
  - (AC-5) A same-rule re-push that is NOT suppressed (a forced or mixed-failure
    Reapply, since #5459) can return Reobserved on a compensating head, leaving
    the rule unarmed for about 25 to 30 s after the claim is popped (an estimate); a
    DIFFERENT rule sharing the key is refused with `kSparkKeyWedged` ("spark key wedged"), which misattributes
    the cause in `wedged_refusals_`.
  - (AC-6) Absence is not healthy: a blocked heartbeat thread gets the agent
    stale-evicted, so the MAX age gauge reads absent exactly when the agent is stuck.
  - (AC-7) A server restart loses the in-memory per-agent reconcile claims (the
    `GuardianReconcileGate` claim map), so every held agent reconciles on its first
    heartbeat after the restart, subject to the per-replica reconcile admission budget
    (a reconcile the replica declines to admit is shed and retried on the agent's next
    heartbeat).
  - (AC-8) A forged value up to 1e9 owns a MAX gauge, and one agent can skew an
    unlabelled fleet SUM; nothing consumes these gauges today. An EMPTY tag value is
    skipped before parsing and is not counted in `yuzu_fleet_guardian_health_tag_rejected`; accepted
    (the agent never emits an empty value).
  - (AC-9) **The safety valve forces a full Reapply about every 330 s of a pure retained-wedge hold.**
    After `kWedgeSuppressMaxDecisions` (10) suppressed pushes `decide_retry()` returns one
    Reapply (a decision-count bound, one count per push). The push interval is
    `ceil(25 s / heartbeat) x heartbeat`, so the 330 s figure is the 30 s default heartbeat
    (eleven pushes); a 25 s heartbeat gives about 275 s (later if jitter delays a push to the
    next heartbeat) and other intervals scale. That
    cadence holds only while every counted failure is a retained wedge: if the push also
    holds a healthy rule of the hung call's mechanism type that the push changes, or
    that is otherwise not skip-eligible (AC-18), only the first forced Reapply
    is on it and every later push is a Reapply (AC-16). The Reapply re-arms every
    rule in the push that is not healthy and unchanged (AC-18; before #4415, every rule)
    but does NOT unstick the wedged claim (an identical re-observation
    returns the existing claim), so it buys nothing against a genuinely hung arm; it only
    bounds the dependence on the suppress classification (it is not a recovery guarantee
    against a classifier that misidentifies a dead claim). The counter resets in
    `begin_full_application()`, `begin_delta_application()` and `retire()` (a delta replacement restarts it too, #5547).
    Because it re-arms each rule that is not skipped, the forced
    Reapply (a) can recapture a Spark-first `FileHashEquals` baseline that was lost,
    never written or overwritten (#4045, AC-10: such a rule is rebuilt, since its pushed
    baseline hash is empty or differs from the live one) and (b) while a same-type mechanism call
    is hung, can withdraw a same-type sibling that it rebuilds, after which every later push is a
    Reapply (AC-16). If the budget is already spent when a retained wedge's late success
    is adopted, the next identical push is a forced Reapply that skips the just-armed rule
    (no teardown) and acknowledges the held generation inline (`[5459valve]`); before #4415
    it tore that rule down and re-armed it, and never acknowledged on that push.
  - (AC-10) **#4045 baseline relaunder, narrow.** Persisted baselines are re-seeded on
    every arm (`guardian_engine.cpp`, the arm-time re-seed), `apply_rules` writes the
    staged, not-yet-persisted Spark captures within its pass budget before it tears down
    or re-arms anything (a leftover is handed to the new arm from memory and the worker
    writes it next), and a capture an in-flight evaluation stages after that write is
    seeded from the runtime's staging at attach (`attach_core`, under the same
    `registry_mu_` hold as the prior generation's detach, with the persister's seed fence
    ordering a worker write against the engine's KV seed read). A forced Reapply can
    therefore still recapture a Spark-first-captured `FileHashEquals` baseline only in
    the remaining cases below (the known cases; the same eight are listed in the user
    manual and design s24): (1) a crash came before the capture landed (the crash
    window, which includes captures an `apply_rules` pass left for the worker); (2) a
    shutdown lost waiting captures (it usually makes two or three stop calls, and the limits here
    are per call: what one call fails to write, leaves over its wall, is cut short on or cannot
    stage is lost only if no later call saves it, while a flush skipped as late stays skipped),
    in one of five ways: its single allowed write failed (a
    failing local KV store; error-logged and added to
    `yuzu.guardian_baseline_persist_failures`, a count that dies with the exiting process,
    and can be tried again only by the later stop calls of the same shutdown), or its one second of wall
    between writes ran out before every capture was
    written (a slow store, or more than roughly 2,000 to 3,000 waiting captures on a
    healthy one; logged, not counted), or the flush was skipped because it could not
    start within 18 s of the start of the first stop call, on a shutdown with slow-store evidence at that point: an
    earlier shutdown step that ran slow, taking at least 750 ms (the 1 s stop busy budget
    minus a 250 ms measurement slack), or the latest persist pass that recorded a result (it attempted a write, or found nothing staged), if its failed write took that
    long and ended during that shutdown (a step that failed quickly is not such a sign, and a
    slow failure with an earlier start does not skip; logged, not counted), or an allocation
    or lock failure cut the flush, or the staging of captures the agent could not note,
    short (logged; any count dies with the process), or the 20 s shutdown watchdog ended
    the process while the stop was still running (`hard_exit(4)`: the flush and the later
    shutdown steps are cut, a Windows service is restarted by the SCM, and no log line is
    written anywhere, so exit code 4 is the only evidence). A capture whose write is
    merely failing during normal operation is NOT lost to a re-arm, because the new arm
    inherits the waiting capture from memory; (3) an allocation failure while staging a
    capture: the baseline stays live (a later change is still drift against it) and
    staging is retried at every later evaluation, at a re-push, at a withdrawal and again
    at each stop call of a shutdown before that call's flush, so this is a window only until a retry
    succeeds; a crash or hard kill in it loses the capture (case 1), a shutdown in which no
    stop call stages and saves it loses it (logged), and a re-push in it (a delta push, which retries
    twice, or a full_sync, which used to withdraw every rule first and retry once; since #4415
    it withdraws only the rules the push omits, and a rule it keeps and rebuilds goes through
    the same attach path as a delta push) recaptures
    only if every retry also fails, in which case the new arm captures whatever the file
    then holds (counted, once per failed attempt); the same happens when a retry succeeds
    but the copy of the staged hash back fails, where the saved record keeps the original
    hash while the live arm is judged against the fresh capture until its next re-arm; (4) the
    rule's path re-authored while the first capture was still unwritten (counted), and an
    A to B to A re-authoring re-baselines A even with a healthy store, the same as
    legacy; (5) the arm-time read of the record failed and
    the write-time re-check read failed again, so the guard wrote the fresh capture
    anyway: two failed reads suffice, a transient read fault is enough, not only a
    sustained outage; (6) the refused window: the arm-time read of the record failed
    while a valid record existed, so the live rule is judged against freshly captured
    content (possibly already drifted) and reports compliant until its next re-arm or
    restart (an identical re-push is such a re-arm: the baseline the push carries is empty or
    differs from the live one, so the rule is rebuilt, never skipped, AC-18); the record stays intact (the overwrite guard refuses the write), and the
    refusal is counted by an agent-side diagnostic accessor only; (7) a record found
    malformed (bad JSON, an unknown schema number, an invalid hash) is discarded at arm
    and overwritten at persist, which predates #4045 (#4021) and applies to both paths;
    (8) a record persisted for a rule later removed stays dormant and re-seeds the rule
    if it returns on the same path. The tag covers the Spark path only and is per-agent:
    see the F14 precondition on a fleet-visible signal.
  - (AC-11) **An operator delta push (`full_sync=false`) during a hold** changes the push
    identity (and the following full_sync push changes it back), so each is a Reapply and
    the suppression budget restarts. **A delta push that OMITS a still-unresolved rule no longer
    drops that rule's retry obligation (#5547, FU-12).** Before #5547 it replaced the sole
    application wholesale (`GuardianArmAckLedger::begin_application`), so the fresh application
    could satisfy `can_advance()` and acknowledge while the omitted wedged claim had no owning
    application. Now `begin_delta_application()` carries into the new application every
    unresolved per-rule outcome of a rule the delta does not name (a pending receipt, a retained
    wedge, a drained failure, a synchronous failure, each with its boot-origin tag), so
    `can_advance()` stays false and the generation is not acknowledged on that push. A rule the
    delta names is covered by the new application and is not carried; a full_sync carries no
    per-rule outcome (it re-arms its named rules and detaches the rest).
    What this does and does not do:
    (1) It holds the generation. A carried pending arm stays counted in `arm_pending`, and a
    carried wedge or drained failure in `arm_failed` (Spark path only); a carried synchronous
    failure (`sync_failed_ids`) and the application-wide latch hold the generation but are
    counted in neither (`arm_stats()` reads `pending.size()` and `resolved_failed` only). It does not re-attempt the omitted
    rule (a repeat of the delta processes only the rules it names). A carried failure forces
    a Reapply before the wedge loop, so a co-held genuine wedge is not Suppressed (the same as
    any ordinary failure, AC-12).
    (2) The heartbeat reconcile re-pushes a full_sync only while the agent reports a generation
    behind the server's (`guardian_reconcile_flow.hpp`). REST `POST /api/v1/guaranteed-state/push`
    and MCP `push_guardian_rules` do not bump the generation (`server.cpp`: the comments in the
    push lambda around "do not bump the generation" and "Read (never bump)"), so a delta applied
    at the generation the agent already holds is not followed by an automatic full_sync, and the
    hold lasts until an operator sends a full_sync or the generation moves. Baseline deploy and
    delete of a DEPLOYED Baseline DO bump it and push a full_sync to the agents connected to the server that handles it (`guardian_routes.cpp`,
    the `bump_policy_generation()` calls followed by `push_fn_("", true)`); a deploy retries the hold (a wedged rule stays held until its hung call returns, or another exit in AC-1 applies: a full push that drops it, an edit that changes its watch target, or an agent restart, each with the conditions stated in AC-1), but a delete is not a repair: it withdraws every Guard no other deployed Baseline
    delivers, so the hold on such a rule ends because the rule is no longer pushed. A delta-only hold is
    therefore not self-repairing, and its visibility is limited: on the Spark path an arm
    failure or wedge shows in `arm_failed`, but a carried synchronous failure is not counted
    there and `prefer_spark_=false` emits no arm pair, so the signals at the default are the
    reported generation not advancing (only while a pushed generation is newer than the held
    one) and the agent log line of the original failure. The `apply_rules ok` line of a later
    delta counts only that push's failures (`failed=`), not the carried hold.
    (3) The inherited latch is LIVE at `prefer_spark_=false`: the application-wide latch raised by a
    failure with no rule id (a full_sync's rule-key sweep, key delete or teardown failure, a
    put_rule failure, an unwind) is carried as `inherited_latch` into every later application and
    is discharged only at the tail of a full_sync whose synchronous phases all succeeded. Before
    #5547 the next operator delta forgot it and the generation was acknowledged. The discharge
    shows a clean synchronous tail: withdrawals were issued and queued, which, for a Spark-attached rule, is not the
    same as its backend `disarm()` having completed (the ledger does not track Disarm claims).
    (4) The suppress budget restarts at 0 on every replacement, delta or full (as it did before
    #5547), so with a carried hold alternating deltas and full pushes give no per-wedge
    elapsed-time bound.
    (5) The carried set is bounded by the distinct rule ids pushed since the last full_sync (a
    cardinality bound, not a work or memory cap: each replacement copies it under the engine lock).
    (6) Option A for AC-15 (decided 2026-10-22): a wedge that was adopted or settled before the
    agent retained it is carried as an ordinary failure, so the false entry persists until a full_sync
    or a push naming the rule (see AC-15); `arm_failed` can read a sustained 1 across omitting
    deltas for a rule that has since armed (where before it reset on every replacement), and a
    heartbeat full_sync re-push that names the rule drops the entry at the cost of one Reapply.
    (7) Duplicate rule ids in one push are rejected before anything is replaced (the server
    cannot emit one: `guaranteed_state_rules.rule_id` is the primary key and pushes are built
    from the deployed set; the check is defensive against hand-built pushes).
    The exposure is not claimed to be impossible on any production route: the REST handler, the
    MCP `push_guardian_rules` tool and the `guardian_push_fn_` fan-out build each push from the
    deployed set, so the default flag is not itself proven to omit a rule.
    A `full_sync=false` push is also additive on the agent: a rule removed from the
    Baseline stays armed or wedged until a full push. Follow-up FU-12 (#5547). The engine
    case `(CH-7, #5547)` now pins the carried behaviour for an arm re-observed by an identical
    full_sync and left pending by a delta that omits it (the generation is not acknowledged, the
    arm stays counted, a late refusal is recorded and the next full_sync repairs it).
  - (AC-12) **A push mixing a wedge with any non-wedge failure** (a congestion expiry, a
    refusal) is a Reapply every time: the suppression applies only when every unresolved
    item is an outstanding wedge (or a Pending/Committed sibling). Each such Reapply still
    re-attempts the failing rule, but since #4415 it no longer tears down and re-arms the
    healthy, unchanged rules beside it (AC-18); `decide_retry()` itself is unchanged.
  - (AC-13) **Recovery needs a live connection and a generation-tracking server.** The
    maintenance tick runs on the per-connection heartbeat thread, and the retry owner is
    the server's `full_sync` re-push. Agent restart gap: the boot Application opens at the
    loaded acknowledged generation with an empty `content_id`. A failed boot re-arm is
    resolved (#5513): the agent reports generation 0 (except while backing off between failed
    catch-ups, when it reports its real generation) with the sparse companion tag
    `yuzu.guardian_boot_rearm_unresolved` until a push applies cleanly, so the server's
    existing reconcile catches it up, and the persisted generation is never rewritten. A
    full push that omits or disables the failed rule clears the flag too, because it is a clean
    application. A delta that omits the failed rule does not (#5547), except when the boot
    application could not be opened (see the residual below): the boot failure is recorded
    against its rule, tagged boot-origin, and carried, so the flag and the reported 0 stay; a
    delta that names the rule clears it only when it arms the rule cleanly and nothing else is
    still unresolved or inherited (AC-11, FU-12). The evidence is the `[5513]`
    and `[boot_rearm]` tests in `test_guardian_engine.cpp`,
    `test_guardian_engine_spark_reconcile.cpp` (its `wire_first` fixture flag and
    `BootRig5513` run the production boot order) and `test_guardian_journal_heartbeat.cpp`,
    plus the server case in `test_heartbeat_ingestion.cpp`. The `[5513]` tests passed on
    Linux (also under a TSan build, which exercises no cross-thread interleaving of the new
    state, because the new tests drive the engine from a single thread, parked
    fake-mechanism workers aside), Windows (MSVC) and macOS, and the mutation
    checks were run when the tests were written. Detection today has three routes and no
    per-agent metric: the agent log WARN (`N cached rule(s) failed to re-arm at boot`),
    repeated `guaranteed_state.reconcile` audit rows reading `generation 0 -> N` for one
    agent id, and the fleet-wide `yuzu_server_guardian_reconciles_total{result="sent"}`
    rate (plus `result="sent_remote"` on a multi-replica deployment). Fleet-wide detection of the tag and the alert decision are #5558. A persistently
    failing rule is re-pushed with an agent-side back-off (after each failed catch-up the
    agent reports its real generation for the next 1, 2, 4, 8, then 10 heartbeats before
    reporting 0 again; about 60 s, 90 s, 150 s, 270 s, then 330 s apart at the default 30 s
    heartbeat, and the cadence scales with the interval only for intervals of about 12.5 s
    or more, because the server's own 25 s per-agent limit dominates shorter ones: a claim
    younger than 25 s is kept even while the agent reports its real generation, so a
    report of 0 inside that window is rate limited), one audit row per push. The loop is closed for catch-ups that reach the apply_rules tail
    with the persisted generation equal to the server's current generation. Only a full_sync
    catch-up counts toward the back-off, and only a full_sync updates the holdoff (#5547): the
    server's catch-up is always a full_sync, whereas a delta that omits the failed rule now
    carries the boot failure and so is unclean (except when the boot application could not be
    opened, see the residual below), and counting it would let a stream of
    unrelated operator deltas keep extending the holdoff. It is NOT
    closed for: an agent whose persisted generation is behind the server's (or is 0), which
    keeps being re-pushed at the server's 25 s limit because the held-back report is still
    below the server's generation; a push that returns before the tail (a persistent KV
    write failure on rule persist, a begin-application throw, the invalid-rule-id reject, a duplicate rule id),
    which earns no holdoff; and repeats suppressed under prefer_spark=true (an accepted
    Spark arm still pending, or a wedge outstanding), which do not extend it. These are the
    pre-existing held-generation retry, unchanged; a generic server-side per-agent back-off
    for it is a follow-up, and #5504 stays the
    Spark flip cost measurement, not the owner of this back-off. Residuals: a legacy guard that returns false at arm
    (`ReconcileOutcome::Inert`) is the boot-path
    analogue of #2797's `apply_rules` defect and is not covered, a server whose current
    generation is 0 does not push, and the catch-up applies only where a legacy guard
    actually arms (Windows; Linux with libsystemd and a reachable system bus, Service
    rules only; macOS legacy guards are stubs, so it does not apply there). The
    Spark-path parts (a boot arm that fails late or is drained as a failure, and the latch
    on the boot application) are dormant while `prefer_spark_` is false (the one exception is the fallback latch that
    `note_boot_rearm_failure_locked` takes when recording the failure against its rule itself
    throws, which the legacy boot loop can also reach) and are covered by those tests alone. Since #5547 the synchronous boot failure is recorded against its rule
    (boot-origin) rather than as the application-wide latch, and the tick's late-failure set
    also fires for a boot-origin entry carried into a later application; an
    `apply_rules` throw after `begin_*_application()` and before the tail is latched on
    unwind by a guard (it no longer leaves the new application unlatched for the tick's
    clear). One residual remains: a boot `begin_full_application()` throw (an allocation
    failure) leaves no boot application, so late boot receipts are not tracked (the Spark-only
    part, dormant while `prefer_spark_` is false) and a synchronous boot failure loses its rule
    identity. The synchronous flag is still set and reports 0, but with no identity to carry,
    the first later clean push, even an unrelated delta, clears it while the rule stays
    unarmed. This is known and unfixed, and its synchronous variant is LIVE at
    `prefer_spark_=false`, not dormant (it needs a boot re-arm failure as well, so the
    legacy-path exposure is limited to where a legacy guard actually arms, see above). An acknowledgment persisted by the old waiver is not revoked.
  - (AC-14) **Content identity (#5512).** Before the #4415 PR, a re-observation of a wedged
    claim matched `rule_id` and spec only (the content-identity bug): a wedged rule edited
    without changing its spec (its expected value, for example) was re-observed, not rebuilt,
    so a late success armed the content the claim was created with, not the edit, and the
    generation was acknowledged on it (`can_advance()` does not compare content). Since that
    PR a re-observation also requires identical content (an immutable content id kept on the
    claim, plus the pushed expected hash); changed content over the rule's own wedge queues as a
    follower behind the wedge, replacing the rule's older claim, and the late success commits the
    follower's content (`[4415prA]` runtime cases, on a fake backend; none uses a real Windows
    mechanism). One desired incarnation per rule on a key: a push of the old content while the
    new-content follower is queued re-observes the wedge and withdraws the follower. The watch
    target that re-keys a rule is the path (File), the service name (Service) or the hive and
    key (Registry), per `spark_key()`; a registry rule's value name and expected value are not
    part of that target and do not re-key it, which is why a content change over a wedge reaches
    this path rather than a new key.
  - (AC-15) **A wedge that is adopted or settles before the agent has retained it costs one
    avoidable Reapply (accepted by the operator; follow-up FU-14, #5548).**
    `drain_locked()` retains a wedge in `failed_receipts` only if it still reads
    wedge-eligible or compensation-pending at the drain. Two shapes differ. (1) A wedge in the
    Dispatching window (`expire_overdue_claims()` can stamp `Wedged` before the dispatch
    settles) is counted in `resolved_failed` at the drain but NOT retained, so the next
    identical push finds `resolved_failed != failed_receipts.size()` and is a Reapply.
    (2) A wedge not yet drained (its first drain has not run, or it lies beyond the per-tick
    bound `kAckDrainMaxPerTick`) stays in `pending`, NOT counted in `resolved_failed`; the
    pending loop of `decide_retry()` treats it as outstanding while it still reads
    wedge-eligible or compensation-pending, and answers Reapply once it has been adopted or
    has settled (a settled `Wedged` receipt that is no longer outstanding). Either way
    the Reapply used to be a teardown and re-arm of a rule that has just armed; since #4415
    that rule is committed, healthy and unchanged, so the Reapply skips it (AC-18, shown for
    the valve-spent shape by `[5459valve]`). Safe direction: the new application re-observes
    the true state (a committed, healthy skipped rule registers no receipt, so nothing is left
    pending and the push can acknowledge the held generation inline; an identical in-flight arm
    that is re-observed registers its existing claim's receipt and stays pending). The
    suppression statements for `Recovered`/`WedgeEligible` apply to RETAINED entries only.
    **#5547 widens the consequence (option A, decided 2026-10-22; the classification is
    unchanged and the runtime is untouched).** A wedge that settles or is adopted before its
    first drain is counted but not retained, so its failure is recorded by rule id in
    `failed_ids` (the receipt is discarded) and is carried into the application a delta that
    omits the rule opens. Such an entry cannot be recovered by the recovery scan (it only
    sees `failed_receipts`), so a rule that has in fact armed stays counted as failed and holds
    the generation until a full_sync or a push naming the rule replaces it; before #5547 an
    omitting delta forgot it and the cost was one avoidable Reapply. A heartbeat full_sync
    re-push names the rule, drops the entry and costs that one Reapply, as before; the cost is
    worse only for repeated omitting deltas at a held generation. FU-14 (#5548) remains the
    follow-up that would retain such entries.
  - (AC-16) **A forced Reapply during a hung same-type mechanism call can withdraw a
    same-type sibling that it rebuilds; since #4415 it no longer withdraws a healthy,
    unchanged one (AC-18).** `SparkEngine` serialises `watch()`/`unwatch()` per mechanism type
    (`mech_ops_mu_by_type_`); while one call of a type is hung, the Disarm of an armed rule of
    that type queues behind it, so its detection is logically off at once and its re-arm may
    expire as `CongestionExpired` (the AC-12 class). Not new: before #5459 every Reapply did
    the same, and before #4415 every Reapply withdrew every rule in the push, so a healthy
    same-type sibling was always hit. Before #4415, **option D did not bound this to every 330 s
    when the pushed set held a healthy same-type sibling; it only delayed the onset**: the first
    forced Reapply (about 330 s into the hold at the 30 s default heartbeat) withdrew the
    sibling; its re-arm queued behind the hung call and expired `CongestionExpired`, a
    counted failure that is not a retained wedge (in production the re-arm claim's 5 s
    backend deadline passes well before the next push, a code-read), after which
    `resolved_failed != failed_receipts.size()` and `decide_retry()` answered Reapply on every
    later push (AC-12). Since #4415 the sibling is skipped, so that sequence does not start for
    it. **What remains:** a same-type sibling the push CHANGES, or that is not skip-eligible
    (in an Unknown episode, on a faulted key (reported, or found so by the backend health
    check), with a baseline hash that differs from the live one, or with an empty baseline
    seed), is still rebuilt, and its disarm
    and re-arm queue behind the hung call exactly as above; and a truly stuck key still gets its
    Reapply at the valve. Its severity depends on `prefer_spark_` staying off in production (it
    defaults to `false` and no production code passes `true`; a code-read condition, not an
    executed one). **Flip
    precondition:** the journal-eviction measurement (FU-1) executed (ruled MET with stated
    limits, owner ruling 2026-12-13, see AC-1), with the two tests
    below passing; the same-type sibling test (FU-10) and the late-subscription test (FU-11)
    now exist, in `tests/unit/test_guardian_engine_spark_reconcile.cpp`, on a fake
    mechanism with a synthetic clock. `[5459fu10]` ("#5459 FU-10 (AC-16): ...") was rewritten
    for #4415. It hangs one of two same-type (Service) `watch()` calls and, with the valve
    budget spent, asserts that the next identical push is a real Reapply (the detach epoch
    moves by one) that leaves the other, healthy rule alone: the armed-rule count stays 1,
    its key has no pending disarm and no queued re-arm, the only backend worker is the hung
    call, no `unwatch()` completes and no further `watch()` starts across a bounded number of
    maintenance ticks, and aging the synthetic clock expires no claim; the application counts
    the wedge as its one failure (it counted two before #4415); the generation stays
    unacknowledged in memory and on disk while the hang lasts; the next identical push is a
    Suppress again (before #4415 it was a Reapply); and once the hang is released the late
    success alone acknowledges the generation with both rules live and no replacement arm.
    `[5459fu11]` is described under FU-11 in §3a. Neither test uses a real Service mechanism, a
    real clock, or measures a push rate. The same lock is why exits (b) and (c) of AC-1
    carry the same-type condition: the new application's own same-type arms queue behind the
    hung call exactly as a forced Reapply's re-arms do.
  - (AC-17) **Flip-time documentation sweep (a flip precondition; follow-up FU-15, #5549).** Several statements in the operator pages are true only while `prefer_spark` is
    off, and once Spark enforcement is live they would conceal that it is. The flip PR must
    sweep them and add its own `docs/user-manual/upgrading.md` "Behaviour change" entry, which
    must carry the AC-18 loss set. The sweep also covers the time-bound sentence in
    `guaranteed-state.md` ("What a full push does on the agent"), which says the Spark path is
    not enabled in production today.
    Known sites (quoted text, checked to exist when this row was written): in
    `upgrading.md`'s claim-lifecycle telemetry entry, "No agent enables the Spark path
    today", "Nothing about Guard detection or enforcement changes" (line-wrapped in the file
    between "Nothing about" and "Guard detection", so a single-line grep for the whole phrase
    finds nothing; grep for "Guard detection or enforcement changes") and "No alert rule
    ships with them", plus its "dormant in steady state until the Spark path is enabled"; in
    `guaranteed-state.md`, the `yuzu.guardian_backend` paragraph's "every reporting device
    reads `legacy`, since `prefer_spark` is not yet enabled anywhere in production" (and the
    same statement in `metrics.md`'s "`legacy` is every reporting agent" bullet, the
    `kGuardianBackendHelp` HELP constant and the `mcp.md` rows for `list_agents` and
    `get_agent_details`), the
    "dormant until Guardian enforces through SparkEngine" labels on the wedged-rule hold note
    and the congestion-parking note, and known limit (1) of the hold note, "no current
    production route emits such a push" (retired by #5547, which rewrote limit (1) of the hold
    note; the same "no current production route emits an omitting delta" claim in AC-11 above
    and twice in `docs/spark-stage2-guardian-consumer-design.md` is retired too, so these are
    no longer sweep sites); "(no alert rule ships)" in AC-1 and "No
    alert rule ships with this gauge" on the two `_pending_age_seconds_max` rows of the
    fleet-gauge table in `metrics.md` (restate as an explicit gap, with FU-6, rather than
    leaving a statement that reads as a design choice). Further sites, found by the final
    review pass: in `upgrading.md`'s SparkEngine health telemetry entry, "observe-only at this
    rung" and "nothing about Guard detection or enforcement changes" (line-wrapped between
    "nothing about" and "Guard detection"), and "Independent of the dormant spark path above"
    (a different entry, further up the page); in `guaranteed-state.md`, "currently inert in
    production" (the "Reconnect replay traffic" section), "inert today" (the Registry and Windows
    Service detection paragraphs) and the rung 1 statement that the health counters "are all
    0, because nothing is armed"; and in `metrics.md`, the rows ending "Monitor-only; no alert
    rule ships" (eleven at the time of writing, beyond the two `_pending_age_seconds_max` rows
    above) and the other rows that call a gauge inert or dormant. Added with #5719: the
    statements that the full_sync rebuild line (`Guardian: full_sync rebuilt N rule(s) ...`)
    prints `path=legacy ... rebuilt 0` while `prefer_spark_` is false, and that the key-health
    failure counters are zero in practice there (`health_probe_failures` because the attach path is not
    reached; the two sweep counters because the sweep, which does run on production full pushes
    that carry rules, runs over an empty key registry), in `guaranteed-state.md`'s "What a full
    push does on the agent" paragraph and its "Reading the rebuild line (#5719)" subsection, in
    `upgrading.md`'s "Behaviour change: Guardian full_sync agent log lines and in-place `rule:`
    rows (#4415)" entry (the "Second new line on every applied full push (#5719)" bullet), in this
    document's flip precondition (b) beside AC-18 ("while it is false the line prints
    `path=legacy` and `rebuilt 0`"), and in the code comments of `guardian_rebuild_tally.hpp`
    (contract item (g)) and of the three counter accessors in `guardian_spark_runtime.hpp`. Each
    must be reversed at the flip. These are a family, not a
    closed list: at the flip run something like
    `git grep -nE "prefer_spark|not yet enabled|dormant|inert|no alert rule ships" -- docs/user-manual`
    (about a hundred lines match today, most unrelated) and judge each hit. Re-grep for each
    phrase at the flip; a statement not in this list that depends on `prefer_spark=false` is
    also in scope.
  - (AC-18) **A re-push skips a healthy, unchanged rule (#4415); what that costs.** Not a flip
    precondition on its own: it changes what AC-9, AC-10, AC-12, AC-15 and AC-16 describe, which
    were written for a Reapply that tore down and re-armed every rule in the push. The skip is
    inside the per-rule chokepoint (`reconcile_rule_locked` -> `attach_rule` -> `attach_core`,
    `reuse_existing_locked`), so a full_sync and a delta push take the same decision. Like the
    rest of this section it applies on the Spark path, which production does not enable
    (`prefer_spark_` is false); the `rule:` row change below runs on both paths. A rule is
    skipped only if ALL hold: it is attached, committed and active; its key and spec are
    unchanged; its key holds no claim (the one exception is the same rule's own identical,
    still-in-flight arm, which is re-observed instead of withdrawn and requeued); its content
    id (kind, name, debounce, expected value and the other fields that change what it enforces)
    is equal; it is not in an Unknown episode; its key is not faulted or dead, meaning neither
    the recorded bit nor the backend's own health for the key's subscription, asked at decision
    time with the registry lock released, says so (a `Faulted` event can be lost to a full
    queued channel or arrive before the key is recorded, so the skip never relies on delivery
    alone, and an unreadable health is not healthy); the index still owns it; and, for
    `FileHashEquals`, the pushed (post-seed) hash is non-empty and equals the live effective
    baseline. Any term false rebuilds the rule as
    before. A committed, healthy skipped rule gets no new incarnation, no lifecycle record, no
    receipt and no `guard.armed` re-emit (an identical in-flight arm that is re-observed
    registers its existing claim's receipt and stays pending, and is named separately in the
    full_sync line); the detach epoch still moves on every full_sync. A full_sync now
    detaches only the rules the push omits (`detach_rules_except`; the global wedge-candidate
    sweep and the unconditional epoch bump are unchanged) plus any kept rule whose key is
    faulted or dead (the recorded bit, set first from the backend's own health; a health that
    cannot be read counts as unhealthy), so that a shared faulted or dead key is rebuilt rather
    than rejoined by each of its rules. The health read costs one registry lock and one
    lock-only backend lookup per re-pushed rule, plus, on a full_sync, one lock and one lookup
    per armed key for the pre-detach health refresh; microseconds each (an estimate, not
    measured).
    The persisted `rule:` rows follow the same shape: a full_sync deletes only the rows the
    push omits, and an unchanged row is not rewritten (a row that cannot be read, or that
    differs, is written); every existing hold on a failed scan or delete is unchanged. Accepted
    losses (operator decision, 2026-10-12): (1) an identical re-push no longer re-emits
    `guard.compliant` for a skipped rule, so it no longer repairs a lost recovery event by
    accident, and server-state loss (a Postgres restore, an outbox drop) no longer self-heals by
    re-push; an explicit census resync mechanism is a flip precondition, and its mechanism is
    the operator push flag `emit_verdicts` (#5718: `GuaranteedStatePush` field 4, set only by the
    REST and MCP push twins; an Armed skip marks a healthy, unchanged, committed rule and its
    next evaluation pass sends one fresh stamped `guard.compliant` or `drift.detected`; see
    precondition (d) for what it does not cover) (since
    #5674 PR1 the census write is in the event transaction under a savepoint, and since #5690
    PR2a-1 a Redelivered event repairs a census write that failed (the event is stored with
    pending evidence), though it still does not repair a row the re-push loss left stale; and `guard.errored` is now a census state, #5667
    residual (a), so more stale census rows can exist than when this loss was first written); (2) it no longer restarts the `pending_initial` demotion clock; (3) a crash after
    the absent-row sweep and before the per-rule rewrites leaves the previous rows for carried
    rules, i.e. OLD content, including a rule the push disabled or changed, until the next push
    (a restart then re-arms those); this window is live on the legacy path too; (4) a faulted or dead shared
    key is repaired by a full_sync only, not by an identical delta push, which rebuilds each
    rule on it individually and so rejoins the same watcher; (5) if an earlier rule's KV persist fails
    mid-push, apply_rules returns early (generation held, failure latched), and a kept rule
    that this push would have disabled or changed keeps enforcing its OLD content until the
    retry, because the carried-rule teardown and rebuild have not run for it yet. That
    over-enforces rather than under-enforces, and the Spark path is dormant while `prefer_spark_`
    is false; (6) added by the governance round and ratified by the operator on 2026-10-12 after an
    architect review (accepted, with a per-mechanism deaf-watch test as flip precondition (e)): a watch that the backend reports Healthy but that is deaf
    without ever calling `fault()` (a watched directory deleted and recreated, a stale OS
    handle) is no longer healed by an identical re-push, which before #4415 rebuilt it as a
    side effect; it is found only by the convergence lanes, so its staleness is bounded by the
    lane cadence (service and registry 60 s, file 600 s) and by nothing the push does, and a
    mechanism must call `fault()` for a deaf watch, per the mechanism contract
    (`spark_mechanism.hpp`); (7) an identical arm that sits behind a retained, queued disarm is
    re-observed rather than driven, so it waits at worst about 5 s (`redrive_retained_disarms`);
    the 10 s bound the engine case `(CH-5)` pins is the `release_hang` bound, and it pins that
    the arm is driven, not that the redrive is what drives it. The keep-set (`push_ids`) is now built
    before the first rule is persisted
    rather than inside the rule loop; the baseline (`45f727420`) already inserted into the same
    `std::set` after `begin_application()` with no catch, so this moves that existing exposure
    earlier in the push and adds no new class (a throw after publication is now latched on
    unwind, #5547; the set is built before publication in its own try, as the push id set). The full_sync log line is emitted once per push that reaches the end of its
    rule loop and is best-effort under allocation failure; a push that returns early on a
    persist failure emits none. A skipped rule whose identical arm is still in flight is named
    in a separate `pending_reused` list on that line, not in the preserved list, because it has
    not confirmed: `fullsync_blackout_diag.py` keeps waiting for its own `arm committed` line
    and functional event instead of counting it as accounted for. Not changed: `decide_retry()`
    and the valve,
    so a forced Reapply still happens at the valve cadence and still rebuilds every rule that
    fails a term above, including a stuck key's own rule. The server's re-push cadence (#5612)
    and the delta-omission obligation loss (#5547, AC-11; addressed by #5547 itself, not by this change) are untouched. Evidence is the
    `[4415prA]` tests (`test_guardian_spark_reapply_skip_engine.cpp`,
    `test_guardian_spark_reapply_skip_runtime.cpp`) and the rewritten `[5459fu10]`,
    `[5459fu11]`, `[5459valve]`, `[5459kv]`, on fake mechanisms. TSan and ASan/UBSan ran clean
    on the test code at `5111621cd` (Linux debug; `[4415prA]` under TSan 8 runs per case,
    `[guardian]` and `[spark]` once). The three later test commits add only host-conditional
    waits, host-conditional expected counts and one SKIP, equal to the earlier expectations on
    Linux, and add no thread or owned resource. A first TSan re-run found a test-exit race (a
    detached worker committing after the case ended); the test Rig now waits for the worker count
    to reach zero. Windows (MSVC, weecolin) built and ran `[4415prA]` 64/64, `[guardian]` 723 and
    `[spark]` 1131 green at `a34d19103` (and the first two at `490c773fa`). The pre-existing
    `FileGuard rename*` flake (#5508) also fires there: alone, baseline `f7a000fc3` failed 10 of
    52 runs (2/20, 5/12, 3/20) and the PR-A branch 8 of 46 (0/20, 2/6, 6/20); the test includes
    only `guard_file.hpp` and uses none of the code this change touches, so the two rates are
    read as the same flake. macOS (Apple Clang, mini-colin, arm64) built and ran `[4415prA]` 64
    cases (63 pass, 1 skipped on a host with no system bus), `[guardian]`, `[spark]` and the
    10-shard agent suite all green at `a34d19103`; its first run found one more host-dependent
    test (CH-5), fixed.
    **Flip preconditions beside AC-18** (none of (a), (d) and (e) is closed; (b) is implemented and was observed only on rig-flipped agents, with the limits stated in it; (c) is measured, with its residuals stated in it): (a) enable the `yuzu-fleet-spark`
    `armed_faulted > 0` alert (its group in `docs/prometheus/yuzu-alerts.yml` is commented out);
    (b) a bounded rebuild-reason INFO log (the unhappy-path SRE-1 finding: with the skip, an
    operator cannot tell from the agent log why a given rule was or was not rebuilt), as
    implemented by #5719 (items 1 and 4). Owner ruling (Dave, 2026-11-08): one aggregate line per
    full_sync satisfies (b); `first_attach` and `content_changed` are count-only, so (b) does not
    give a per-rule reason for those two buckets. It is ONE bounded aggregate line per full_sync,
    not one line per rule. The line starts
    `Guardian: full_sync rebuilt N rule(s) (rebuild attempted): path=legacy|spark` and continues
    with a count for each of eleven reasons, `first_attach=A` first (it is a single physical line;
    the full shape is in `agents/core/include/yuzu/agent/guardian_rebuild_tally.hpp`, and the
    operator-facing token table is "Reading the rebuild line (#5719)" in
    `docs/user-manual/guaranteed-state.md`). It lists rule ids for `key_busy` and for the
    unhealthy groups (`faulted_key`, `dead_key`, `health_unknown`, `subscription_replaced`,
    `unknown_episode`, `baseline_empty`, `baseline_differs`, `other`), each list following its
    count only when the count is above zero, all sharing one cap of 64 ids and 2048 bytes, with
    `more=M` counting the ids not listed; `first_attach` and `content_changed` are counts only.
    No skip counter is exported. Three in-process counters on the Spark runtime
    (`health_probe_failures`, `sweep_snapshot_failures`, `sweep_health_query_failures`) count the
    previously silent catches around the key-health probe and sweep; nothing in this tree reads
    them outside the tests, so they are not on the heartbeat and not on `/metrics`. The line is
    logged on every production full push that reaches the end of its rule loop (a rejected push,
    or one the retry gate suppresses as an identical retry, logs neither this line nor the
    preserved one, so a missing line for one push is not by itself evidence of a fault; the
    first flipped-rig run saw one such silent push; the second run reproduced a silent push of the same shape and
    attributed it to the retry gate, using a temporary rig-only log line at the suppression
    return: two identical pushes seconds after a deploy logged neither line, and the same push
    about 50 s later, once the application had been acknowledged, did) but is inactive there:
    the counts it reports come only
    from the Spark attach path, which is reached only while `prefer_spark_` is true: while it is false the line
    prints `path=legacy` and `rebuilt 0`, and `rebuilt 0` on `path=legacy` does not mean nothing
    was rebuilt (every carried rule that has a legacy guard is still stopped and re-armed on each full push).
    `health_probe_failures` lives on the attach path and so is zero in production; the two sweep
    counters belong to the key-health sweep, which also runs from the scoped detach on every
    production full push that carries rules, over a key registry that is empty while
    `prefer_spark_` is false, so `sweep_health_query_failures` is zero because there is no key to
    query and `sweep_snapshot_failures` is zero in practice because the empty-registry snapshot
    allocates nothing. The
    convergence scheduler's poll backstop (the other sweep caller) starts only under
    `prefer_spark_`. (b) is covered by unit tests on Linux, on fake mechanisms; the emitted text
    is pinned by the golden fixture `tests/unit/fixtures/spark/rebuild_line.json` and by a
    captured-log test that the line is logged exactly once. That captured-log test SKIPs where
    its in-band probe line is not captured, so that protection is Linux-only until the macOS and
    Windows runs. The new cases have run on Linux debug, and `[5719]` and `[4415prA]` have also run
    clean under TSan and under ASan/UBSan, including the retarget label change in
    `reuse_existing_locked`, `SparkKeyRuleIndex::mapped_to_other_key` and the key-qualified
    forced-reason override in `GuardianEngine` (Linux debug, on the branch after dev was merged, with the
    code and tests of `057a272ed5`: TSan once, ASan/UBSan three times for `[5719]` and once for
    `[4415prA]`, no sanitizer report; the run record was not retained, so this is the author's own
    report; an earlier ASan run of the new retarget SECTION failed, which we attribute to a race in the
    test's own premise assertion (the file arm completes on a mechanism thread after `settle()`), now a
    bounded wait).
    Windows (MSVC) and macOS (Apple Clang) runs of them are outstanding. The Armed return that attach_rule makes
    after it re-inspects its claim (the case in which the claim settled before attach_rule
    re-inspected it) carries a rebuild reason, and the io-class forced-resume SECTION of the R2
    case in `test_guardian_spark_reapply_skip_runtime.cpp` forces it through a test-only resume hook
    (`set_attach_resume_hook_for_test`) and asserts `Armed` and the reason. Rig observation (a local, never-committed change set `prefer_spark` true in an agent built for the run;
    builds 98751a8e9f, bef3833969 and 9ab8d55c09, never the key-qualified forced-cause fix, which is
    covered by unit tests only; the raw logs were not retained, so this is the author's own report and
    cannot be re-checked from the repository; one Linux box and one Windows box, so not a fleet). On
    Linux, three flipped agents beside one unflipped control, 356 full pushes each with a retarget
    every sixth, logged `other=0` and 60 `first_attach` tokens per agent (the occupied-key retarget
    label fixed in this PR); the same box produced `faulted_key` (a dropped system bus), `key_busy` and
    `unknown_episode` (a stalled bus). On Windows, `baseline_empty` and `baseline_differs` (a missing
    watched file, and a rule re-authored with another `expected_hash`). Not seen on either OS:
    `content_changed`, `dead_key`, `health_unknown` and `subscription_replaced`; the last three need a
    broken engine invariant, a backend that throws, or a race, so they are covered by unit tests only.
    The three failure counters were read from a rig-only probe line printed after each rebuild line
    (the third Linux round and both Windows runs; the earlier Linux rounds had no such line) and were
    zero on every one of those lines (they count a backend throw or an allocation failure, which no rig
    input produced). Soaks: Linux 30 minutes, resident memory peaked at 128.8 MB at about 12 minutes
    and stayed near 123 MB for the last 13 (about +20 KB/min late; the unflipped control +16 KB/min),
    file descriptors 27 to 29 and flat (the two extra are the Echo plugin's database files, also present
    in the control). Windows 20 minutes: handles rose by about 40 in the first 8 minutes then stayed
    flat, working set 123 MB at the start and 136 MB at the end, still rising slightly, against 61 to
    62 MB and 494 to 497 handles for the unflipped control on the same box (the control's rule load is
    not recorded), so the flipped agent used about twice the control's memory there. Neither soak
    rules out a slow leak (Linux: under about 20 KB/min; Windows: a few MB over 20 minutes). This is evidence for the line, not a flip-safety proof. (c) MEASURED, release build (base `45f727420` against branch tip
    `3f8dd8d0d`, uncommitted throwaway harness; counts are exact, wall times are not): Linux
    (shared box; the cells that waited for a 1-minute load of 8 or less recorded it, the box
    never went below about 4) S0, S5 and S3s at R up to 5000 and S1d up to R=1000 with fake
    mechanisms, and the real Linux Service mechanism up to R=400; weecolin S0, S5 and S3s up to
    R=5000 with fake mechanisms, the real SCM Service and File mechanisms (S0, S5 and S3m up to
    R=1000; S1d and S3s at R=400) and the real Registry mechanism (S0f and S1d up to R=1000).
    A skipped re-push makes zero watch and unwatch calls and leaves no rule un-armed. With the
    real Registry mechanism this holds once the initial real arms of the 400 to 1000 rules
    complete (the first few pushes); the baseline never converged there. Shared faulted key (50
    percent of the rules on one key, fault injected once on a fake mechanism that is healthy again
    after the rebuild, 30 identical pushes, R=100/500/1000; a key that keeps faulting after its
    rebuild was not measured): the
    branch rebuilds the key once on the first push (2 backend calls) and makes 0 backend calls
    on pushes 2 to 30, while the baseline tears everything down every push (1,002 calls per
    push at R=1000). The engine `mtx_`, seen as the longest wait of a contending
    `rule_count()` call during a push (an upper-bound proxy; the probe perturbs timing): 543 ms
    to 10 ms at R=1000 and 2,565 ms to 50 ms at R=5000 (S0). The health probe, isolated by a
    throwaway tree that skips only the per-rule backend call: +0.1 to +0.5 microseconds per
    skipped rule, indistinguishable from zero at R=1000 (per-rep standard deviation 0.5 to
    1.4 microseconds); the per-key sweep stays enabled in both. The Linux fake cells ran at
    1-minute load 13 to 58 (median 30), so only their counts, not their wall times, carry weight.
    Every figure is the Spark path driven through the in-process harness with `prefer_spark=true`;
    production does not enable it. There is no mechanism on macOS
    to measure (the File, Registry and Service factories return nothing there). Not done: a
    run on a quiet box, and the real Linux Service mechanism above R=400 (D-Bus match-rule
    limit); (d) an explicit census resync mechanism for
    server-state loss (loss (1)): implemented by #5718 as the operator push flag `emit_verdicts`
    (REST `POST /api/v1/guaranteed-state/push`, MCP `push_guardian_rules`; inactive in production
    while `prefer_spark` is off; runbook: "Resyncing the compliance census" in
    `docs/user-manual/guaranteed-state.md`). Residuals, each stated plainly: there is no agent-side
    counter or heartbeat tag for a forced verdict, and the only agent-side evidence is the log line
    `Guardian: census resync requested (marked=N, ...)`; the server has no feedback channel, so a
    flagged push to an agent that is unreachable at push time is never resynced, and one to an
    agent on the legacy path looks the same as a success; nothing lists the agents that were
    missed; on the legacy path the flag is ignored, and on legacy Linux the systemd Service guard re-emits
    drift but never `guard.compliant`, so a compliant Linux Service rule cannot be resynced there
    (legacy File and Registry guards do not arm off Windows; legacy compliant re-emission on Windows
    is a code-read claim, not measured); a full outbox defers a forced verdict to the rule's normal
    convergence pass after one priority-lane attempt per request; the cost is about one event per
    marked rule per in-scope agent per resync, an estimate and not a measurement. Status:
    implemented, not rig-verified in committed evidence. A one-off local rig run of the flag was
    performed on 2026-11-24 in a private network namespace with `prefer_spark` flipped locally and
    never committed; its transcript is not committed evidence, this document does not rely on it,
    and no CI leg exercises the flag end to end. Residuals added by the #5718 governance round:
    (i) a verdict lost on the server is lost for good: agents send compliance verdicts through an
    in-memory outbox with no acknowledgement from the server, the forced-verdict request clears
    when the verdict is accepted into that local outbox, and an ingest that times out on the
    server's 500 ms database-pool wait, or a census projection that fails, is never re-sent
    (the verify step, a per-rule `updated_at` check, finds it; no alert reliably fires on it, and `YuzuGuardianIngestErrors`, which needs `increase(...[15m]) > 0` held for 15 minutes, is marginal for a short burst);
    (ii) the push fan-out is unpaced: one request loop dispatches to every in-scope agent with no
    delay, the agent answers a protective `__guard__` command at once so no stagger can be asked
    of it, and each agent's events are stored one database transaction per event on its own
    stream thread against a shared pool of 16 by default; the runbook gives batch advice
    (about 1,000 agents per push, an estimate) in place of a mechanism; (iii) one push can be
    delivered up to 3 times to a gateway-connected agent (the server's gateway forward retries
    with the same command id and the agent does not duplicate-check Guardian commands), and each
    delivery can re-send up to a burst, although deliveries that overlap an in-flight pass on the
    agent coalesce; (iv) every dispatched target uses one dispatch position, so a very large
    push can end waiting scheduled-run retries; (v) the priority sweep evaluates every key that
    owes a first or a forced verdict one after another on the priority thread, with no per-sweep
    cap, before it runs the subscription revalidation and the disarm and arm redrives, so the
    sum of those reads delays those backstops; and the per-key firewall that sweep has (a key
    whose pass throws is counted and skipped) does not exist in the per-type convergence sweep
    (`ConvergenceScheduler::sweep_lane`), where a throw abandons the keys behind it until the
    next sweep. Both are dormant while `prefer_spark` is false. Owner status of (i) to (v): the owner (Dave) accepted the seven findings the run ledger records against them (sec-4, sec-5, sre-1, UP-1, csf-1, UP-4, UP-104) on 2026-11-26 as documented limits of the Spark flag path, and chose this register, not an issue, as their tracker. Revisit trigger: each of (i) to (v) must be settled (fixed, or accepted again on fresh evidence) before `prefer_spark` is first switched on for any agent, that is, at the flip decision recorded in the Sign-off row; owner until then: Dave. No alert and no sweep-duration or sweep-backlog signal exists for (v): the nearest signal, `yuzu_fleet_guardian_sweep_exceptions`, counts throws (the priority sweep counts each throwing key), not time spent or keys waiting, so a long priority sweep delaying the revalidation and redrive backstops is visible nowhere. Follow-ups, not yet done: a pacing design for
    the fan-out, a heartbeat tag reporting how many agents are capable of honouring the flag
    (`agents_capable`), and a signal for a store-wide KV fault at boot (the unreadable-at-boot
    count covers only a failed read of one rule's record in a walk that listed the rules).
    Done in this change: on the two operator push routes (REST push and MCP
    `push_guardian_rules`), a push that passes the scope and store checks writes an `attempted`
    audit row immediately before its first send, and a push refused for a bad scope or a
    degraded store writes only a `denied` row; Baseline deploy and delete still write only their
    outcome rows, and an `attempted` row for them is a follow-up. Precondition (e) is a per-mechanism deaf-watch test (watched directory
    deleted and recreated, stale handle) proving each shipped mechanism calls `fault()` (loss (6);
    #5719); (e) is tracked in #5719, and its tests are #5719 item 5 (not every mechanism is covered: the Windows Service mechanism is uncovered; status below); (b) is implemented by #5719 PR-A (inactive in production; observed only on rig-flipped agents, see precondition (b)).
    **(e) status, #5719 item 5 (per-mechanism deaf-watch cases, one File-mechanism fix and its fault paths, and one Registry-mechanism fix; (e) stays OPEN, and not every mechanism is covered).**
    **Pre-flip requirements at a glance (File fix, #5719 item 5).** This list only points at the detail below; none of
    it is done. Before any `prefer_spark` flip:
    - #7874: resource-exhaustion and network open errors (see #7874) no longer count toward the undecided-result
      streak.
    - #7875: a lost path whose cancelled read never drains gets a deadline-driven recovery, or the owner re-accepts
      the residual (it is also in section 5).
    - #7876: a runtime off switch exists for the Spark File AND Registry mechanisms (the issue now covers both; the
      cost and audit statement of item (2) of the File list below applies to the Registry verification of #7836
      by reference, but the Registry verification is OFF by default with a boot-time opt-in, see the REG-15-I2
      paragraph below, and #7876 still owes the runtime switch for it and the File half). The Registry re-open cost is
      unmeasured at 50, 200 and 500 watched keys (the sweeper's own CPU, a different quantity, is recorded in the
      #10013 record).
    - REG-15-I2: decide the Registry path verification interval per estate (`--spark-registry-path-verify-interval`,
      0 where the watched keys carry auditing SACLs; the default is 0, off) before enabling it anywhere. With the
      default, flipping leaves the Registry parent-rename deaf watch (#7836 loss 6) open; enabling it is an estate
      decision.
    - Ancestor event chain (#7877 R3 PR-A). It is dormant through TWO independent layers: no Registry spark
      watch is armed while `prefer_spark_` is false, AND the factory interval is 0, which keeps the chain off.
      PR-B is the interval-default change (it flips the Registry verification default); it removes ONLY the
      interval layer, and flipping `prefer_spark_` is a separate sign-off decision. RESIDUAL (pre-existing, not caused
      by the chain): after a hive reload alone a root-sheltered Registry watch is recovered by the sampled verification
      only. With interval 0 there is none, so such a watch stays deaf, reading as healthy with coverage none, until the
      next change among the names directly under the HKU root (the next profile hive load or unload on that machine);
      with a positive interval the deaf window is bounded by the interval (at least 5 s) plus the sweep wake, the probe
      latency and the lane-refusal backoff. FOLLOW-UP: a bounded post-reload recheck for root-sheltered watches (a
      design decision, experiment E2, one more audited open per Ancestor commit): #9650; it is a named
      PR-B precondition. Before the chain is
      relied on the following are owed and unmeasured or unbuilt: the handle, thread and pool cost of many watches at
      depth; the sibling-churn wake rate under a shared writable ancestor; the Security-log events per chain open on an
      audited subtree; the end-to-end latency and the rename-loop throughput; the sweeper cost at 50, 200 and 500
      watches (the CPU figure is partly measured, see the #10013 record in section 5); an export of the chain counters (partial, starved, install failed, lines held off), which is #7658;
      the runtime off switch (#7876), since the chain has no switch of its own and interval 0 plus a restart also
      removes the sampled check; the `docs/user-manual/server-admin.md` paragraph for `YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL` (find it by the variable
      name), which PR-B updates: it must carry the chain cost sentence, and its statement that enabling the check re-opens every
      watched key every interval (an open per key per interval) is false once the chain is on, because the chain adds opens at
      every event verification and fire; the post-reload residual below (a decision, with experiment E2); the agent shard F split (#9657; a named PR-B precondition: F is one shard with a 240 s timeout, and the rule is to split it when a typical passing run exceeds 120 s, or before PR-B adds cases. The figures, each with its case count, live only in the Shard F paragraph of `docs/ci-architecture.md`; by those figures the trigger has already fired on the only CI sample, and the split is owed before PR-B. Six cases were added after that CI sample's head (the Windows case W10h and five model cases: the wide-unit separator case, the cut-rules case, two `chain_cause_text` cases and scenario 21), so F is 105 cases and none of those six is in a CI sample;
      see the Shard F paragraph); and a Windows ASan run (#9021) plus an Application Verifier run. They catch different
      things: Windows ASan catches callback use-after-free and index or path overruns; Application Verifier (the
      Handles, Locks and Threadpool layers) catches double close, invalid handles and wait-object lifetime; the
      twenty-cycle handle pin in the tests catches only leaks. The nightly Windows ASan leg runs `--suite agent`
      after merge on the same self-hosted pool. The scratch-hive cases ran for real on the PR CI leg (run 47676308782), so they probably
      run there too, but no nightly log has been read to confirm it; until one is, the owed run is ASan WITH the privileged cases (a rig run). The measurements above have pass or fail thresholds in the delivery
      plan: no quota failure at 5,000 watches, thread growth below one per 64 waits plus the pool's four, paged pool
      below 1 KiB per watch at depth 8 (handles and threads), and no event verification queued beyond one floor at
      500 dependents and 10 changes per second (sibling churn). The sampled check backstops a PERSISTENT change
      only: a rename away and back through a gap in the chain, and a link re-pointed away and back, are noticed by
      neither path.
    - PR-B preconditions of the chain row, recorded by the final-range governance run (each decider is the owner; a name here is a
      precondition, not a claim that anything is done). (a) Scheduling, #9651: event verifications can pre-empt or starve the periodic
      check (they share the 4-slot verification lane and one admission backoff, and while the lane is full row 3 restamps `due_at`
      to now + 50 ms, so the sweeper wakes about 20 times a second). Before PR-B relies on the sentence that the sampled check
      backstops a persistent change, each of the four outcomes of #9651 is decided, measured under #9603, or accepted in this
      register. (b) The ADR-0021 amendment (#9658: handles and kernel registrations grow with watches times (K-1) ancestors, the pool
      waits are two per watch and the waiter threads about one per 64 waits, and neither depends on the path depth) and the dated PR-B
      ADR note on the default flip. (c) #9650 (the post-reload recheck of root-sheltered watches, already a precondition above) and
      #9657 (the shard F split and the hive-case skip rate); #9652 (the repair is single-shot) and #9653 (the pool-callback lock
      policy) are of lower priority. The other tracking issues of the chain row are #9603 (the measurements), #9654 (test gaps) and #9655
      (the Linux model's fidelity). (d) The #7658 counter export is a NAMED PR-B precondition, not only "owed before relied on":
      it must carry the chain counters (partial, starved, install failed, lines held off) and the verify-lane counters
      `verify_workers_active` and `verify_admission_rejected`, because today a partial chain is invisible to the fleet. Note that an exported
      `chain_debt_starved` reads 0 for a watch whose launches the lane keeps refusing (residual (5) of the register below), so the refusal
      counters `chain_verify_refused` and `verify_admission_rejected` must be exported and read alongside it. (e) REG-15-I2
      (owner ruling 2026-11-16: the default is off because Security-log eviction cannot be undone) was reasoned on one open per key
      per interval. Owner Ruling 36 (2026-11-24, #7877 comment 7129473622, cited as Owner Ruling 36 in #9604) scheduled the 60 s flip once
      the chain exists and says it does not authorize the `prefer_spark` flip; it did not re-rule the cost. The chain makes the cost
      churn-driven, up to one event verification per watch per 5 seconds whatever the interval, so REG-15-I2 must be RE-RULED by the
      owner before PR-B flips the default to 60 s. (f) The server-admin paragraph
      (above). (g) The PR-B `docs/user-manual/upgrading.md` entry (D8c, acceptance criterion 3 of #9604) carries the hold-off line: the per-watch
      warnings repeat at most once an hour per watch and kind, which matters to SIEM rules keyed on repeated agent log lines.
      (h) Questionnaire and data-governance text: the agent log carries watched key paths (a per-user key shows its SID) and the
      Security-log volume must be measured (#9603 P7) before that text is written. (i) Deciders and reopen rules: the owner decides
      pass or fail of each measurement, as for File item 48, and records it on #9603. The four thresholds of the delivery plan, and what
      a failure reopens (the author's inference, not an owner ruling; #9603 records that D16 accepted the per-watch fan-out design on
      the condition that the figures which would force the shared-trie design are recorded, and that, if a threshold was crossed, the
      design question reopens before PR-B): a quota failure at 5,000 watches reopens the per-watch fan-out design (the shared-trie alternative); thread
      growth above one waiter thread per 64 waits plus the pool's four reopens the two-waits-per-watch design; paged pool above 1 KiB per
      watch at depth 8 (handles and threads) reopens the per-watch handle fan-out; an event verification queued beyond one floor at 500
      dependents and 10 changes per second (sibling churn) reopens the per-watch staging of event verifications. Owed measurements that
      have no bound in this tree: the Security-log events per chain open and per event verification (no bound recorded: owner decision);
      the end-to-end latency and the rename-loop throughput (no bound recorded: owner decision; the throughput is recorded and never
      enforced); the `stop()` duration at scale (#9603 probe UP-13; no bound recorded: owner decision); the sweeper cost at 50, 200 and 500 watches (the delivery plan's acceptance as #9603 quotes it: CPU below 1 percent of one
      core at 500 idle watches, `mu_` held below 5 ms per pass at p99; the CPU figure was measured at 200, 257, 300 and 500 watches on one rig
      for the #10013 fix, author-reported, see that record in section 5; 50 watches and the `mu_` hold per pass are not measured); and the lane-pinned scenario, a verification lane full of chain
      verifications with the sweeper waking at 20 Hz (#9651, outcome 3: no bound recorded: owner decision). (j) Residuals (1) to (5) of the
      register below are carried while dormant on the author's judgment alone: each must be fixed, or accepted by the owner on record,
      before PR-B. (k) Two further trackers: #9023 (applying the held R2 closure edits to this document; acceptance criterion 5 of #9604, which blocks
      the flip: applied, or explicitly deferred by the owner, before PR-B opens) and #9021 (the R2 measurement and CI evidence debt,
      including the Windows ASan run of the compound Registry cases; #9604 does not name it, and its body does not mention Application
      Verifier).
    - Chain arm budget against the health grace (to be measured under #9603). The chain arm budget (100 ms,
      `kRegChainTraversalBudget`) exceeds the 50 ms health grace (`kRegHealthGrace`, `kRegCallerWaitBudget`), so an establishment, re-arm
      or retry on a deep, audited or antivirus-slowed path can raise the "registry watch establishment pending past grace" Fault edge,
      which clears at the commit (a healthy and faulted flap, not a stuck fault). The cases that run a slow arm set a long `health_grace`
      (30 s) to keep that edge out of the assertion. A design option, not taken: arm the target first and the chain second.
    - Known gaps of the chain's tests (R3 PR-A): most older Registry cases run with the chain OFF (counted by grep in the A-6c
      evidence; the chain is on whenever an interval is set); a lane-full repair case, an everything-refused-then-recovery case and a
      case where the log hook and the failed-result hook both throw were not built (the first two are covered in
      substance by the refused-verification, struck-verification and starvation cases; the third cannot be forced
      with the existing seams); a registry path with a leading or doubled separator is refused at that cut (`denied`, ERROR_INVALID_NAME, before the open; the model pins the cut rules), while a trailing separator is not refused and arms the watched key's own prefix as a redundant node (measured on one rig for the plain registry open on HKCU, author-reported: Windows itself refuses a LEADING backslash, error 161 `ERROR_BAD_PATHNAME`, and accepts a doubled and a trailing separator and the empty string, so the doubled-separator refusal is the repository's stricter rule and not an OS error; what the notification registration does with a trailing separator was not measured); and the Linux
      model does not model the pull-forward arithmetic, the unnamed-episode gate, the unnamed-watch strike gate, the
      one-component early return, the row 7 install on a strike or an excuse, the starvation observation, the room test of the verification lane (active workers against the constant `kRegVerifyLaneCap`, in `chain_due_locked` in `spark_registry.cpp`; the model has no room test at all),
      `chain_enabled` and `want_chain_locked`, `chain_wake_locked`, or the `claim_warn` and `unclaim_warn` arithmetic (the Windows cases do; #9655). The scratch-hive case W20b (a hive force-unloaded while event verifications are parked) used to run with the
      sampled check off (86400 s) and assert that the watches return; in 5 of 60 isolated rig runs (and 2 of 40 in an instrumented loop) one watch stayed at
      coverage none with no fault, because after a hive reload alone a root-sheltered watch is recovered by the
      sampled verification only (the cases that came back earlier were rescued by the load's signal or by an owed
      event verification). W20b now runs at a 1 s interval like W20a and asserts the sampled recovery; see the
      residual below.
    - File default (#7877 item 48): decide File's default (opt-in like Registry) or obtain the audit owner's sign-off;
      a runtime off switch (#7876) alone does not stop the check being on by default at the flip.
    - The pre-flip measurement of Security-log behaviour (#7877 item 39) covers watched DIRECTORIES (File: default ON,
      every 5 s, and a UNC path means a periodic NTLM sign-in) as well as Registry keys; neither is measured.
    - #7877: the umbrella of the remaining verification residuals is triaged, File and Registry. The Registry items
      are item 31 (R1: with the opt-in check enabled, a parent renamed away and its path re-created is now detected at
      the next verification sample, by comparing the held handle's name with the one recorded at commit and the fresh
      open's name with the held one; a rename away and back inside one interval stays an ACCEPTED residual, Dave, no
      independent adjudicator (R3 PR-A's ancestor event chain notices it only through an ancestor it holds a live
      notification on, see the chain row below; it is not a closure); the name reported through HKCR, a per-user key appearing over a held machine key and a
      link re-point were measured on the 2026-11-26 rig, the last two now pinned by committed cases) and two more accepted residuals found by the #7836 governance
      review: item 32 (an undecided verification keeps the old handle and so misses a rename it saw until the next
      verification that decides) and item 33 (an Ancestor-mode watch is never verified, so a later rename of its
      shelter ancestor, including one re-committed in Ancestor mode after a verdict, is missed); item 34 (a Fired
      from a write in the renamed tree during the Faulted window, adjudicated LOW) is a fourth, noted in the residual
      list. Items 35 to 40 (a probe lane of its own for the Registry verification, the admission backoff reset after
      a refused verification, a transient false fault on a delete-and-recreate, no signal for a check that cannot
      decide, the alert and cost measurement, and the missing tests) need code or tests and are triaged here, not
      accepted. Items 43 to 48 are also triaged here: 43 (the Registry `admission_attempts` ratchet: a refused
      verification launch increments it and only a commit resets it), 44 (a File verification launch failure is
      invisible to `verify_starved`), 45 (a File `stop()` with a hung verification is not counted as quarantined), 46
      (the Registry armed-plus-Deferred state after a Lost verdict), 47 (the Registry flag's bad-value fatal exit
      and its untested wiring) and 48 (the File default decision above). Items 41 and 42 are pre-existing test-helper lifetime items (the `FileProbeGate` and
      `ServiceProbeGate` hooks capture `this`; a `[&]` `probe_hook` in the "allocation failure after a probe
      launches" case).
    - #7901: a CI leg installs `dbus-daemon` and sets `YUZU_REQUIRE_SPARK_DBUS_TESTS`, so the Linux Service case runs.
    - Also below: export of the File debug counters (#7658; the Registry `verify_lost` and `verify_undecided` counters
      and the R1 counters `verify_name_lost`, `verify_name_undecided`, `commit_name_recorded`, `commit_name_missing`,
      `verify_dup_failed`, `commit_capture_retry` and the `warns_claimed_*` counters are test-only too and should be exported alongside them, a
      recommendation: #7658 does not yet say so; `verify_name_undecided` and `commit_name_missing` are the ONLY
      discriminators between a blind Registry watch and a healthy one besides the per-watch agent-log warns, so they must
      be exported before the flip), the audit, EDR and SMB sign-in check of item (2), and the Gate 5 flip-time scenarios of
      item (4).
    **Flip-blocking under the owner threat model (Dave, 2026-11-16, also posted on #7877).** A local administrator who
    defeats a Registry guard IS in the Guardian threat model, so a deaf watch that reads Healthy is a security-control
    failure (I1) at the flip, not only a lost wakeup (I3). Before any `prefer_spark` flip each of these needs code, a
    measurement, or a fresh explicit owner decision recorded against it:
    - #7877 item 31: a Registry parent renamed and the original path recreated within one verification interval left
      the watch Healthy and deaf. R1 detects it at the sampling bound with both compares (the held handle's name
      against the name recorded at commit, through a `DuplicateHandle` of the held `HKEY`, and the fresh open's name
      against the held one), only while the opt-in check is enabled (the default stays off; the chain that notices the away-and-back case is dormant until PR-B, see the chain row above). The case where
      the parent is renamed away and back inside one interval is not noticed by the sampled check; the ancestor event
      chain (R3 PR-A) notices it only through an ancestor it holds a live notification on (it needs a positive
      interval and can be partial).
    - #7877 items 32 and 33: an undecided Registry verification keeps the old handle, and an Ancestor-mode Registry
      watch is never verified.
    - The File residual "renamed away and back between two samples" (the same class as item 31): not noticed.
    - #7877 item 48: decide File's default (opt-in like Registry) or obtain the audit owner's sign-off.
    - #7877 item 39: the Security-log measurement, for watched directories as well as Registry keys.
    - #7876: the runtime off switch for the File and Registry mechanisms.
    - The other E6 (dormancy) rows of this PR's ledger: every dormancy-based E6 is withdrawn at the flip PR and
      governance re-runs; the band at the flip is the one with E6 removed (UP-1, REG-01, REG-02, REG-04 and REG-15-I2
      derive HIGH there). `prefer_spark_` is the literal `false` at `agents/core/src/agent.cpp:959-960`, pinned by
      `tests/test_guardian_emit_stamp_lexical.py`; editing that literal is the forcing function.
    The opt-in Registry flag's own residual (an estate that enables it keeps the audit-eviction hazard, I2/E4,
    unmeasured) is an owner-accepted residual deferred to item 39 and #7876, which is why "decide the interval per
    estate" stays on the list above.
    *Provenance of the figures below.* Anything marked "author-reported" is the author's own report from the Windows
    rig (weecolin, MSVC), made before the governance round: the logs were not retained and it was not re-measured.
    Anything marked "governance-round" was produced on the same rig by the committed cases and the scripted loops and
    mutations named, on the source tree whose git tree hash is given with the figures; those run logs are
    author-reported too: held in the author's scratch area, not committed to the repository, and not reproducible from
    it. No figure here is a macOS or CI result; the only sanitizer result is the MSVC AddressSanitizer one of fix
    round 8, on the Windows rig.
    The commits after `6f10e561f6` (the last wording fixes from the round-9 re-review and the governance ledger rows)
    change comments, documentation and the ledger only, and were not run on the rig. The rig-run bytes are those of
    `9ae268a80b` (`spark_file.cpp` md5 `809af7a9e2e01387e80db677fd5f883b`, `spark_mechanism.hpp`
    `f74eeae461ece34dc0f3f99a0c95d035`, `test_spark_mechanism.cpp`
    `9a68a170a1805af64909cb33c5e11723`); `spark_file.cpp` and `spark_mechanism.hpp` now differ from those md5s by
    comment lines only (checked with a diff that ignores comment lines), and the test file is byte-identical.
    The oracle is the literal one in (e): within a bound the mechanism calls `fault()`. A watch that only drops
    its coverage, or only stops delivering, is a red case, not a pass; delivery after the object is repaired is a
    secondary check. The File cases LATCH on the Collector's Faulted event (the delivery of that `fault()` call)
    rather than polling `engine.stats().armed_faulted == 1`, because that level returns to 0 at recovery and was
    briefly 1 only; the oracle's meaning is unchanged. All cases are in `tests/unit/test_spark_mechanism.cpp`; the
    item-5 cases are the ones whose titles end "(#5719 item 5...)", tagged `[5719]` (the `[5719]` tag is shared with
    the #5719 PR-A cases in other files, so a `[5719]` run's case count mixes the two).
    *Covered.* Linux Service: one case, a private `dbus-daemon` the test spawns on a per-process salted socket and a
    child process (hidden `[.][5719-service-child]`, selected by exact name) whose `DBUS_SYSTEM_BUS_ADDRESS` points
    at it; the parent kills the daemon and the child reaches `armed_faulted == 1`. It SKIPs where `dbus-daemon` is
    not installed or the socket path is too long, unless `YUZU_REQUIRE_SPARK_DBUS_TESTS` is set (then it FAILs);
    no CI leg sets that variable yet (tracked in #7901), so in CI a missing daemon is a silent skip. Windows File, 25
    cases: a parent directory held pending-delete by a second handle; a failed ancestor re-arm plus a failing
    re-probe; the parent directory renamed away; replaced by a different directory at the same path; reached
    through a junction whose target is renamed; renamed away and back between two verifications (not a fault); an
    idle healthy watch verified repeatedly; no Fired event between Faulted and Recovered while a writer changes the
    renamed directory (a low-power check); and the fault paths of the verification itself: one or two undecidable
    results never fault and a decided one resets the run, undecidable forever faults after 3 in a row and recovers,
    a network path that stops answering takes the same streak and is never counted as a decided loss (one case run for
    three error values),
    a DENY-ACL replacement the agent may not open (the real-world twin; the case switches the process's
    SeBackupPrivilege and SeRestorePrivilege off for its duration, because the identity check opens with backup
    semantics, which bypass a directory DACL while either privilege is enabled; both are present but typically
    disabled in an elevated token, so the guard switches both off and checks the result),
    a lost path whose cancelled read never drains (a hook-held completion) is counted once
    and recovers when it does, `stop()` while that completion is held back is prompt (model-limited: the case swallows
    the completion with a
    test hook, so by `stop()` no read is outstanding and the 2 s drain wait and the quarantine path are never reached;
    it does NOT model a read the OS never completes, which is a Gate 5 flip-time chaos scenario, a never-completing
    cancelled read including `stop()`, not run), the test-control completion stash cannot outlive its watch (four cases:
    a completion handed back and then unwatched is dropped and counted by `stash_dropped`; one handed back and then
    followed by `stop()` with a second watch's read outstanding completes within the bound and quarantines nothing,
    a contract pin that cannot go red on the old code by itself; a release after `stop()` replays nothing, delivers
    no event and drops nothing; and the hook swallows at most eight completions, processes the ninth normally, and
    after a release each replayed watch's Fired count equals that of the unswallowed ninth watch), an OK completion
    queued on the stale read when the path is found
    lost is drained and never fired, a throw while the lost path's read drains still ends in one Recovered, a throw
    on the OK completion of a lost path whose old handle can no longer be read (the unwind's OK-completion arm, its
    reissue-failure sub-branch) still ends in one Recovered with the slow-establishment count
    unchanged, the retry window is not counted as a slow establishment, repeated losses with no decided verify between
    them back off while a decided verify between two losses is not a flap (two cases), and a saturated verification
    lane (10 watches, 4 pinned workers) serves the least recently verified first, counts the starved ones once and never
    refuses.
    *Registry: the parent-key rename case is now a normal case (#7836).* The case for the parent of the watched key
    renamed (`RegRenameKey`) was a hidden known gap tagged `[.][known-gap-5719]`; it is now an ordinary
    `[spark][mechanism][windows][5719]` case and `[known-gap-5719]` lists no case. It is the same class as the legacy
    guard's disclosed residual (`guard_registry.cpp` lines 25-32 describe a rename of the watched KEY; this case renames
    the key's PARENT), and the legacy guard was not run on this case, so no parity claim is made either way.
    *The Registry fix.* When the verification is enabled (it is OFF by default, see the REG-15-I2 paragraph below), an idle,
    healthy Registry watch in Target mode is verified every configured interval (floor 5 s, `kRegistryPathVerifyFloor`; a
    sampled check, not continuous): the sweeper stages it as a Deferred probe (`RegWatch::verify_probe`)
    that runs on the existing probe lane, F3-counted, with no new long-lived thread but one short-lived detached worker per
    watched key per check; the probe re-opens the registered PATH with
    `KEY_NOTIFY` and arms a throw-away notify on that fresh handle. If the path resolves to no key (the probe falls
    back to Ancestor mode: the parent was renamed away, or the key deleted before its notification was consumed), the
    live handle is following a renamed tree and is deaf to the path: the watch is faulted with the reason `registry watch
    key renamed or replaced`, owes a synthetic fire (`needs_resync`, the observation gap), and re-opens the path on the
    ordinary backend retry (30 s in production, doubling on repeated failure to a 300 s cap; the retry's commit clears the
    fault, in Ancestor mode while the path is still absent, in Target mode once it exists again). If the path still
    resolves to a key the result is discarded and the live handle stays. A verification that could not decide (open
    refused, notify refused, the probe threw) is counted (`verify_undecided`, a debug counter; the File counterpart is
    `verify_unverifiable`, and the Registry mechanism has no launch-refusal counter of its own, only the shared
    `probe_admission_rejected` / `probe_launch_failed`, which also count arm and re-arm refusals) and leaves the watch
    healthy and unfaulted, with no streak. Detection takes at most one interval plus a sweep wake plus the probe's own
    latency, plus the admission backoff (50 ms doubling to 30 s) on each verification launch the probe lane refused, so
    it is about one interval (5 s at the floor) only while the lane admits every verification: a refused launch increments the
    watch's admission attempts and only a commit resets them, so with more than 16 watches verifying together the
    bound is not the interval (the tests shorten the interval; the figure is a bound from the design, not a measurement). A fire that lands while a verification is outstanding consumes the live notification, so that probe is
    committed as the watch's re-arm (`resolve_probe_locked` checks `armed`), with the ordinary re-arm grace restarted
    from the fire; a refused or failed verification LAUNCH (lane cap, launch failure) does not mark the watch's coverage
    None, because its notify is still live.
    **The Registry verification is OFF by default (REG-15-I2, owner ruling 2026-11-16, Dave).** Each verification opens
    the watched key by path, and on a key that carries an auditing SACL that open can write a Security-log event, so an
    open per key per interval can push older events out of the Security log: irreversible and unmeasured. So
    `make_registry_mechanism(f3_counter, path_verify)` seeds the interval at ZERO (off; the default lives in the factory,
    so a test calling the factory with no second value observes the FACTORY default: that the flag reaches the factory is
    pinned lexically by `tests/test_registry_verify_default_wiring_lexical.py`, not behaviourally), and the agent passes
    `clamp_registry_path_verify(spark_registry_path_verify_interval_s)` (0 stays 0, 1 to 4 becomes 5 s, `n` >= 5 becomes
    `n` s, ceiling 86400). The operator opts in at boot with `--spark-registry-path-verify-interval SECONDS` or
    `YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL` (a negative or above-ceiling value is refused at startup, from either
    source). It is boot-time only: changing it needs an agent restart, and a runtime switch is still owed (#7876, which
    also owes the File mechanism a setting; File is NOT changed by this). The flag exists on every OS and is ignored where
    there is no Registry mechanism. A Windows service reaches the value only through `main.cpp`'s parse and
    `--install-service` records no flag, so a machine-wide environment variable is the route; persistence of a value across
    a service restart and an upgrade is NOT verified. **Consequence: with the default, #7836's rename detection does not
    run**: a Registry watch whose parent key is renamed away is silently deaf again, as before the fix, until an operator
    opts in. The #7836 acceptance criterion 4 (an operator knob exists) is now met, boot-time only; criterion 1 (the rename
    is detected) holds only when the check is enabled. The tests count open attempts per key through a probe hook (zero
    over a 6.5 s hold with the default, fenced by a sweeper pass counter so a stalled box cannot end the hold early, and
    bounded by window over interval when enabled); Security-log behaviour (event 4656
    counts, eviction) is NOT observed or asserted by any test, and no SACL is set in them. At boot the agent logs ONE line
    on every OS with the effective state (`Registry path verification: off (default)`, or `every N ms (opt-in; floor
    5000 ms)`, with `(Windows only; ignored)` on Linux and macOS when a non-zero value is configured).
    **What the default does NOT cover (REG-15-I2 residuals, none closed):** the flag governs only the periodic
    verification opens; the failure-driven retry opens (30 s doubling to a 300 s cap, after a failed establishment or a
    verdict) are unchanged by it and can write failure-audit events on an audited key; an estate that opts in carries the
    full hazard, which is unmeasured; the File twin is unmitigated (ON by default, see the File default item above);
    the cost at 50, 200 and 500 keys is unmeasured (the sweeper's own CPU, a different quantity, is in the #10013
    record); the runtime off switch is still owed (#7876); and the persistence of
    the value across a Windows service restart is not verified. **A bad value is fatal at boot, on every OS** (tracked as
    #7877 item 47): a malformed or out-of-range `--spark-registry-path-verify-interval` or
    `YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL` refuses to start even where the flag is ignored, and `--spark-disable`
    does not bypass the validation. On a Windows service that shows as Service Control Manager error 1053 with nothing in
    the agent log. A trailing `#` comment on the environment line is fatal too, because a systemd `EnvironmentFile` does
    not strip comments and the whole text becomes the value.
    **Open residuals of the Registry fix** (none is claimed as covered; the item 32 and item 33 clauses below are ACCEPTED
    residuals, owner Dave, no independent adjudicator, tracked in #7877). **Item 31 (R1, #7877):** a parent renamed away
    and a key re-created at the original path is detected at the next verification sample, only while the opt-in check is
    enabled (see the dated R1 paragraph in the Runs record below): the held handle's canonical name
    (`NtQueryKey(KeyNameInformation)` on a duplicate taken under the pass lock) is compared with the name recorded at
    commit, and the fresh open's name with the held one. The first compare runs only for a watch whose commit recorded
    a name, and a deny-ACE re-creation that makes the fresh open fail is caught by it and stays a visible fault. A name past
    the stack buffer (4096 bytes including the 4-byte header, so one call covers names up to about 4092 bytes, 2046
    UTF-16 units; a deep path of 255-character components is longer) is read through a one-time heap retry up to 64
    KiB, and one past that cap is a proven mismatch against a recorded name; a commit is accepted only when a second by-path read
    of the name agrees with the first (both fixed in the governance fix round, below, and no longer residuals). What R1
    does not close is stated in the clauses below (the rename away and back inside one interval; the HKCR and link
    sub-cases were measured on the rig, see below). An undecided verification keeps the old handle, so a
    rename the probe saw but could not conclude on (its ancestor walk failed) is missed until the next verification that
    decides; an Ancestor-mode watch is never verified, so after a verdict re-commits the watch in Ancestor mode a later
    rename of its shelter ancestor is missed (and an Ancestor-mode watch whose shelter ancestor is renamed is not
    verified in general); a rename away and back inside one interval is not noticed by the sampled check (the ancestor event chain, R3 PR-A,
    notices it only through an ancestor it holds a live notification on);
    a key deleted and re-created around a verification (an installer) can fault a healthy watch with the same reason
    text and leave it without coverage until the retry, about 30 s, the synthetic fire covering the gap;
    a persistent access-denied on the verification open leaves the watch unverified with no fault and no streak (unlike
    File), except where the held handle's name shows the key moved (item 31 above); HKCR is a merged view, so a
    user-hive key that appears later changes what the path resolves to, and a registry link re-pointed to another target
    does the same (the verification open follows links; both are sub-cases of the item 31 class): the second compare
    catches both (measured, below). `NtQueryKey(KeyNameInformation)` on a handle opened through HKCR was MEASURED on the
    2026-11-26 rig to report the underlying key's canonical name (`\REGISTRY\USER\<SID>_Classes\...` for `.txt`,
    `Directory`, `CLSID`, `*`, `AppID`, `Interface`, `TypeLib`, `Installer` and `MIME`; `\REGISTRY\MACHINE\SOFTWARE\Classes\Licenses`
    for `Licenses`), not an HKCR spelling. Also measured on the rig on 2026-11-26 (build 26100, probe plus Catch2
    cases, committed afterwards as the HKCR and link cases of the 2026-11-26 paragraph below): with a watch holding a machine class
    key, a per-user class key appearing over it leaves the held name and the held notify unchanged (the notify does not
    fire) while a fresh open names the per-user `_Classes` key; a registry link re-pointed from one target to another
    does the same (held handle on the old target, fresh open on the new one, no notify). Through the real mechanism each
    gave one fault, `registry watch path re-pointed to another key`, and the retry recovered onto the new key, so both
    are detected by the second compare only (the first compare sees no move). A per-user key deleted while held answers
    `0xC000017C` on the held name and fires the notify, so it settles without a fault. Not measured: a non-administrator
    or CI-runner token (the `[7877]` cases passed under an elevated token and under two deny-only-Administrators
    tokens, the HKCR and link probes under the elevated and one standard-style token); every
    watch commits at about the same time at startup, so N watches launch their verifications together against the
    16-slot probe lane (no fairness queue like File's; a refused launch is retried on the admission backoff and does not
    demote coverage); a verification that hangs pins one probe-lane slot and that watch stays unverified, and because the
    Registry verification shares that one 16-slot lane with every Registry arm and re-arm (File has a separate verification
    lane), 16 hung verifications stall every arm and re-arm, including Guardian registry-rule re-arming after a fire,
    until they return (a residual, not a measured event); and a write in the renamed (ghost) tree during the Faulted
    window can still deliver one `Fired` for the registered key (an accepted residual, #7877 item 34, adjudicated LOW
    by a governance review agent that did not write the change; see #7877 item 34; the emission is pre-existing, this change only bounds the window): it
    costs one idempotent evaluation that re-reads live state, ends at the retry, and the File mechanism suppresses
    it (the "no Fired event between Faulted and Recovered" case above is a File case). Cost and audit: one
    detached worker launch, one `RegOpenKeyExW`, one `RegNotifyChangeKeyValue`, one event and two or three handle
    closes per watched key per interval, plus (R1) one `DuplicateHandle` and one `NtQueryKey` per held and per fresh key,
    and an object-access audit event on a key that carries an auditing SACL. Measured by a peer on ONE key whose SACL
    audits all access for Everyone (author-reported, one box, see the 2026-11-25 R1 note below): 1 audit event per check
    with Registry auditing alone; with Handle Manipulation also on, 6 per check (4 for the by-path open, 2 for the
    duplicate); 1,440 versus 8,640 events a day per key at 60 s and 17,280 versus 103,680 at 5 s. There is no positive
    control for the Handle Manipulation zeros, and real fleet SACLs, N keys, and fleet-synchronised bursts are not
    measured. With the check ON, every establishment, re-arm and retry of a non-root Target watch (not a
    verification) whose first name read succeeds also opens the key by path a second time (the commit-capture
    confirmation added in the governance fix rounds): one more event with Registry auditing alone and four more with Handle Manipulation also on, per commit.
    That figure is DERIVED from the by-path-open measurement above, not measured for the confirming open itself. With
    the check OFF (the default; the interval is fixed at launch of each probe) the confirming read does not run: the
    name work is one `NtQueryKey` per establishment or re-arm on the handle the probe already holds (a peer measured no
    audit event for a name query), with no second open, no duplicate and no warning. A verification that the probe lane
    refused (admission) and that is retried takes a new duplicate for the retry, two more events with Handle
    Manipulation on; a verification that a fire converted into the re-arm is not retried as a verification but as an
    ordinary re-arm (a commit with the confirming read, no duplicate). Fire-rate worst case (DERIVED from the code, not
    measured): with the check on, the confirming open runs on every fire-driven re-arm, so the audit cost on a key that
    fires scales with how often the key fires, not with the interval; no rate bound is enforced on re-arms,
    commits or confirming opens (the sweeper resumes without sleeping within a wake's rotation, #10013, and the admission backoff applies only to a
    refused launch or an unconfirmed commit, never to an accepted one), so the rate is a throughput limited by the time one establishment takes, not a bound, and no measurement of it exists yet;
    an earlier derivation of about 20 commits a second per watch from the 50 ms sweep cadence is withdrawn. Each commit
    still costs one by-path open and one for the confirming read (each is one event with Registry auditing alone, four
    with Handle Manipulation on). Episodes can repeat (DERIVED from the code, not measured): the per-watch warns are once per
    episode, not once per watch for ever, so an environment that alternates read outcomes can start a new episode and
    log again; since #8848 (R3 PR-A) each kind of warn has a per-watch hold-off of one hour, so the rate is at most one line of a kind per watch per hour.
    The "one name read per establishment" statement of the check-off case holds for names that fit one call (up to
    about 4092 bytes, 2046 UTF-16 units; a longer name takes the heap retry: two calls). The cost statement of item (2)
    below and #7876 (now titled for the File and Registry mechanisms) apply to the Registry verification by reference, which the owner accepted; the operator levers until the
    runtime switch exists are the boot-time Registry interval (0 = off, the default) and `--spark-disable`, a boot-time
    flag that restarts the agent and switches off all three spark mechanisms. (Before R1) A Registry delete-and-recreate case was not added: the existing RF-6 case (#4340) already covers
    that transition, with a coverage oracle rather than a `fault()` oracle; R1 adds the delete-and-recreate name-verdict cases, see the Runs record. *Windows Service: NOT covered*, by owner
    ruling: deleting a Windows service needs administrator rights. macOS has no File, Registry or Service
    mechanism, so there is nothing to test there.
    **R1 residual register (added by the 2026-11-26 governance Gate 7 fix round).** Every decision below is Dave, no
    independent adjudicator, 2026-11-26 (governance Gate 7 decision); none is a covered claim. Each entry says whether R1
    introduces or inherits the residual, whether an administrator can force it, and what closes it. All of them apply
    only while the opt-in check is enabled, and Spark Registry is not the live detector (`prefer_spark_` is false).
    - **UP-1, a persistent forced "undecided" (INHERITED from #7836, #7877 item 32; made visible, not closed, by R1).** An
      undecided verification keeps the old handle. An administrator can FORCE it to persist: a registry link re-pointed,
      or an HKCR key shadowed, onto a target that denies only `KEY_NOTIFY` to the agent leaves the fresh open refused
      while the held name does not move (the primary compare then has nothing to fault on), and Guardian's own
      `KEY_QUERY_VALUE` read still succeeds on the decoy. The same blindness follows from an unreadable name, a failed
      `DuplicateHandle` and handle-table exhaustion (measured in the Gate 7 probe: `DuplicateHandle` fails fast with
      `ERROR_NO_SYSTEM_RESOURCES` and succeeds again once a handle is freed). R1 only makes it observable: a per-watch
      warn in the agent log once per blind episode, and the test-only counters `verify_name_undecided` and
      `commit_name_missing`. A name whose length an administrator changes between the helper's two reads (the
      overflow retry) also answers undecided (`0xE0000002`): the same forcing class, the same residual. Closed by R2
      item 32 (an undecided result becomes a visible fault after 3 results). Pinned by the case titled "an unreadable
      held name hides a rename until a verification can read it".
    - **UP-3, a deterministic verification phase (INHERITED from the #7836 sampling design; newly relevant under R1's
      name compare; NOT closed).** A verification is due at `commit time + interval`, with no jitter. An administrator
      who can observe one sample (a SACL audit event, or the interval as a boot setting) can swap in a decoy just after it
      and revert just before the next, a window of about one interval. Not closed; a +-25% jitter is deferred to a
      follow-up (R3 or its own issue).
    - **Rename away and back inside one interval (EXISTING, #7836; the File mechanism has the same class).** The held
      name is back at its commit-time value, so nothing differs. Not closed for the sampled check; the ancestor event chain
      (R3 PR-A) notices it only through an ancestor it holds a live notification on. The case "a parent renamed away and back inside one interval is not
      noticed, a documented residual" pins the sampled check alone (it runs with the chain off).
    - **A watch that never records a name (R3 PR-A, the unnamed-watch strike).** After an ancestor signal, an event
      verification of a watch whose commit recorded no name strikes instead of reading Same (the primary compare is off,
      so a persistent rename could otherwise settle as unchanged). The bound is ONE strike ladder per unnamed episode
      (three strikes, a fault, the backend retry); after it a decided verification of the still-unnamed watch settles
      normally, so the original gap, an unobserved persistent rename of an unnamed watch, remains until a commit
      records a name. The periodic verification of such a watch is unchanged. A watch whose fresh name read always fails is outside this bound: it repeats the ordinary strike, fault and retry ladder every few intervals, as before the rule (item 32).
    - **A transient chain degrade (R3 PR-A, the prompt repair).** When a re-arm replaces a complete chain with a partial
      one for a transient cause, the periodic repair is pulled forward to about one floor, ONCE. A first-commit partial
      chain gets no pull (it waits for its first periodic verification, up to the interval), and a cause that persists
      after the one repair waits the full interval again.
    - **Residuals of the chain found by the final-range review and the review rounds after it ((1) to (4) by the final-range run, (5) by a later review round) (R3 PR-A; none closed; each is dormant while `prefer_spark_` is false AND
      the factory path-verification interval is 0, so no shipped agent can reach it).**
      (1) No backoff on the periodic re-arm of a partial chain (g4-up-3). A watch whose chain stays partial, or that is in Ancestor
      mode, re-arms its chain at every periodic verification. For a permanent cause (`denied`, `vanished`, `notify_failed`) that
      re-opens up to K-1 ancestors every interval (fewer when a refused cut, an exhausted pass or the budget stops the arm early), for the life of the watch, with failure audits on an audited key; for a transient
      cause (`budget` on a slow hive) every periodic verification re-arms, which loads the 4-slot lane and can starve event
      verifications (row 3 restamps `due_at` to now + 50 ms, so the sweeper wakes at about 20 Hz). Trigger: a partial chain on an
      audited or slow path, with many such watches. Carried while dormant (author judgment: both layers keep it off, and the rate is bounded by
      the interval and the lane's four slots); owner ruling pending. Tracker: #9651 (outcomes 2 and 3 cover the lane half: the
      shared 4-slot lane and admission backoff, and the full-lane restamp wake; a comment of 2026-12-07 adds the periodic re-arm backoff as
      a proposed fifth outcome).
      (2) The unnamed-watch strike counts any signal (g4-up-4). The strike of an event verification of a watch that recorded no key name
      does not look at what changed: three signals at least one floor apart fault the watch with no rename, once per unnamed episode. A standard
      user's own sibling churn under `HKU\<SID>` can do it, after about three floors (15 s), costing a Faulted edge, a 30 s deaf
      retry and a resync. Carried while dormant for the same two reasons (author judgment), and because the ladder is bounded to one per unnamed
      episode; owner ruling pending. Tracker: #9718.
      (3) A re-arm commit of an Ancestor-mode watch can report `complete` falsely (g4-up-5). The commit opens the shelter, then arms the
      chain by path, then reads names: a rename landing between the shelter open and the chain open leaves the shelter on the moved
      tree and the nodes on the new tree, with the cause `complete`. The next periodic verification catches it (an Ancestor-mode watch
      re-walks its path at every check since #7877 item 33), but the chain adds a false completeness claim for up to one interval. Carried while
      dormant for the same two reasons (author judgment); owner ruling pending. Tracker: #9719.
      (4) `stop()` closes handles one at a time with no bound (g4-up-6). Each watch can now hold up to 63 more handles, and a close
      stalled by a long hive operation (an open stalled up to 1.3 s in an earlier measurement; the close was not measured) could push a
      service stop past the service-control timeout and the stop watchdog (#3737). Carried while dormant for the same two reasons (author judgment);
      owner ruling pending. Tracker: #9603 (its probe UP-13 measures `stop()` wall time at 50, 200 and 500 watches, each at depth 8 and at depth 63).
      (5) The starvation line cannot see a persistent launch refusal (g8f-sre-1, g8f-up-1). The seventh per-watch warning latches only
      from Idle visits: the watch must be Idle with its chain debt due at two visits at least three floors (15 s at the 5 s floor)
      apart, with no launch between them (the verification lane had no room, or the sweeper did not reach the watch in time). A
      launch the lane declines parks the watch Deferred on the 50 ms to 30 s admission back-off, and a Deferred watch returns to Idle
      only through Pending, which ends the episode, so a persistent launch refusal never produces the line, and neither does a chain-on
      interval of 15 s or less under a lane that stays saturated (15 s is the sure-miss bound; a slightly longer interval can also miss,
      depending on timing: at 60 s the line fires only if the watch stays Idle and due for 15 s). They are visible only through the
      counters `chain_verify_refused` and `verify_admission_rejected`, which are test-only until #7658, and an exported
      `chain_debt_starved` would read 0 for them. There is one design option, and the SRE reviewer's verdict is to make no change now,
      to the option or to the behaviour as it is: the option helps only a watch whose launch is eventually admitted (such a watch
      bounces Idle, refused, launched, Idle, so its wait accumulates), and it would mean narrowing the single clear
      `if (w.probe != Idle)` that runs before the switch (to an Idle-only or admitted-launch-only condition) and amending chain pin 15
      (the clear sites). A refusal that persists forever never returns the watch to Idle, so for that case it would also need the latch
      evaluated outside the Idle arm, which is a design change. The option concerns the periodic verification only: an EVENT
      verification's refusal is unaffected, because launching an event verification clears the episode in the reconcile step. Even with the
      option the line would fire only after a refusal loop ENDS, on the first Idle visit; a loop that never ends stays invisible.
      The cost of dropping the clear on Pending is that the false fire returns after a periodic verification that stays in flight
      for more than 15 s (the case the clear on Pending was added to fix). Carried while dormant on the same two grounds (author
      judgment); owner ruling pending. Tracker: #9651 (its comment of 2026-12-07, point 3, records this
      residual and the option).
    - **One false fault, self-healing (INTRODUCED by R1).** A link created at the parent after the parent was renamed, and
      a case-only rename of an ancestor, each leave the path resolving to the same key but the exact name compare sees a
      different spelling: one fault, healed at the retry (the case-only class is pinned with an injected name; whether
      `RegRenameKey` accepts a case-only rename was not measured).
    - **FIXED in R1, no longer residuals:** (1) a held name past the single-call stack buffer (about 4092 bytes of
      name; a deep path of 255-character components) used to overflow into "undecided", so an administrator could hide a
      rename for as long as he liked; the query now retries into a heap buffer up to 64 KiB, and a name past that cap is
      a proven mismatch against a recorded one (sec-F1). (2) A rename landing between a probe's open and its first name read used to record the MOVED name as
      the committed name; a commit is now accepted only when a second by-path read agrees with the first, otherwise it is
      retried on the admission backoff, never faulted (sec-F2). What remains of (2) is a flip between those two
      back-to-back reads, which the next verification catches. (3) A verification that a concurrent fire converted into
      the re-arm used to be committed as it stood (it ran no confirming read, so the commit-capture race applied to it,
      and the fire is attacker-causable by a value write); the second fix round retries it at once as an ordinary re-arm,
      which gets the confirming read (Gate 8, sec G8-1). Each of (2) and (3) applies while the check is on: with it off
      no second read is made.
    - **Not measured (kept open):** Windows builds before 26100 (X1: `NtQueryKey` on a `KEY_NOTIFY`-only duplicate was
      measured only on build 26100); a real non-administrator account; the CI runner's own token; a profile unload against
      the mechanism (a standalone probe saw every held handle answer `0xC0000425`, `probes/unload-run5.local.out`,
      2026-11-24, author-reported). The full `[7877]` set under LocalSystem was run in the FINAL RIG RUN below (37 pass,
      the two HKCR cases skipped by design, one box, author-reported).
    - **Measured in the Gate 7 round (`r1-rig-gate7`, standalone probe, elevated, author-reported, one box, below-normal
      priority, scratch hives only; the mechanism's own lock is not modelled):** `DuplicateHandle` is NOT blocked by a
      long hive operation (a 276 MB hive under repeated `RegSaveKeyExW`: median 0.5 us, max 37 us, none over 1 ms, while
      `NtQueryKey` and `RegOpenKeyExW` in the same window stalled up to 1.3 s; the claim that the duplicate under the pass
      lock cannot block on a hung hive was an inference and is now measured for a hive-level save, not for the held key's
      own hive being loaded or unloaded, nor with Handle Manipulation auditing on). A held DUPLICATE pins the hive against
      an unload exactly like the original (`RegUnLoadKey` refused while only the duplicate is open); a forced unload makes
      the duplicate answer `0xC0000425` and signals its notify. A forced `RegRestoreKey` over a held key signals the notify
      and the held handle answers `0xC0000425`, so it is a fire plus a lost-hive verdict; a non-forced restore changes
      nothing. `RegReplaceKey` leaves kernel-locked files on the box (8 KB, harmless) until a reboot.
    *The File fix.* An idle File watch re-opens its directory path every `path_verify_interval` (5 s in production;
    a sampled check, not continuous) on a detached worker and compares the directory identity (volume serial plus
    `FileIdInfo` file id) with the identity its own handle was opened on. A different identity, or a path that names
    nothing, faults the watch with the reason `file watch parent directory renamed or replaced`, cancels the stale
    read, and hands the watch to the ordinary retry once the cancelled read's completion has been consumed (on the
    ordinary drain route the first backend retry, 30 s in production, doubling on repeated failure to a 300 s cap; if a
    pass throws while the lost path drains, recovery uses the 50 ms admission backoff instead, still bounded by the 30 s
    admission cap). A check that could not decide (open refused, no id, worker threw) is counted; 3 such
    results in a row also fault the watch (`file watch parent directory unverifiable`). That streak counts every
    open error other than not-found (handle or memory exhaustion, `BAD_NETPATH`, `NETNAME_DELETED`, a DACL tightened
    in place, a verification worker that threw), and it is not time-bounded: results separated by refused launches or
    a long quiet stretch still add up. The 3rd undecided result lands about 10 s after the first one (two further 5 s
    samples), and a watch whose handle may still have been working is then cancelled and dropped, and is retried on the
    same route as above (30 s first retry, backing off to the 300 s cap on repeated failure). Excluding
    resource-exhaustion errors from the streak is tracked in #7874. The shapes this
    cost statement covers are a herd of N watches that go blind together for up to 300 s under handle or memory pressure
    (review id UP-G8-3), and an SMB blip longer than the streak whose cancelled read then does not drain (the
    never-draining case below). A directory that stays unverifiable but openable will re-fault about every (3 intervals
    plus the retry). The retry is damped: it doubles 30 s, 60, 120, 240, then the 300 s cap across repeated
    losses with no decided (Same) check between them and no failed re-establishment or shelter commit in between
    (counted in `path_lost_flaps`; the counter is 0 at the first loss and 1 at the second, so it counts repeats); a
    genuine rename after any Same, or a first loss, restarts at 30 s. It adds no fault edge and changes no verdict.
    The damping covers the loop loss, drain, re-establishment commit, loss with no decided Same between. Three routes
    restart the run (the next loss is treated as a first loss, 30 s), and all three only under-damp: (i) the
    re-establishment itself fails first (the failure overwrites the fault reason before the eventual commit); (ii) the
    retry finds the target absent and commits Ancestor shelter mode (health is cleared there, so the later
    reappearance commit finds it clear); and (iii) an unwind recovery of the drain (a completion hook throw or an
    allocation failure, on either the failed-completion arm or the OK-completion arm's failed reissue) recovers on the
    50 ms admission backoff instead and skips the seeded retry (above). A replace loop faster than the verify interval
    is blind for up to 300 s per cycle by design: the Faulted state stays reported and one resync `Fired` per key on
    re-establishment covers the net state, but a change made and reverted inside the blind window is missed. A lost
    path whose cancelled read has not drained after 30 s is counted (`path_lost_stuck`) and warned once; there is no
    escalation.
    **Open residuals of the File fix** (none is claimed as covered): detection is sampled, so a watch can be deaf
    for up to one interval and then stays Faulted until the retry; a rename away and back between two samples is not
    noticed (flip-blocking under the owner threat model, see the at-a-glance list); an ancestor shelter whose own parent is renamed away is not verified, and whether a rename of an
    ancestor of the watched directory moves the handle at all is unmeasured (the 2026-09-21 probe recorded that a
    parent rename is refused while the handle is open); a watch whose directory gives no usable file id is never
    verified (author-reported: on a FAT32 volume no verification ran and the rename went undetected; ReFS, SMB,
    OneDrive and other filesystems were not tested); a verification that hangs pins one of 4 verification slots, that
    watch stays unverified, and 4 hung verifications disable verification for every other watch; a due watch waits
    for a free slot and is admitted least-recently-verified first (a queue, not a refusal); a wait of at least 3
    intervals is counted (`verify_starved`) and warned once per episode, per watch (the warn is unthrottled and logged
    under the pass lock, so a pinned lane or a post-resume queue can emit one warn per queued watch in a pass; the
    episode flag clears only at a decided Same or a commit, so an episode that ends Unverifiable does not re-arm the
    warn or the count until the next Same or commit; `verify_starved` is a debug counter that is not exported, tracked
    with #7658 below, and there is no standing "starved now" gauge); `verify_refused` is expected to stay 0 (it is
    a tripwire that admission and the lane agree); least-recently-first turns starvation into lag, it does not remove
    it, and the hung verification of a watch is not itself flagged; a launch failure
    is retried after 50 ms (counted in `verify_launch_failed`, which counts only launches that were attempted); the
    stuck-drain wait has no deadline-driven recovery, only the observation, so a lost path whose cancelled read never
    drains stays Faulted with the sweep re-cancelling at 20 Hz (observe-only, accepted by owner ruling as a documented
    residual, #5719 PR-B review id UP-1; tracked in #7875); one not-found sample faults the
    watch with no hysteresis, and an atomic directory swap that spans a sample can leave a healthy watch Faulted for
    about 35 s (review id UP-4); a hung verification costs a standing 20 Hz sweep for as long as it is outstanding, and
    a `CreateFileW` parked in a verification at agent stop races the F3 hard exit (review id UP-7); a network path that
    stops answering (`BAD_NETPATH`, `NETNAME_DELETED`, `BAD_NET_NAME`) is treated like any undecided result: the 3rd
    consecutive undecided result faults the watch, about 10 to 15 s when the open returns promptly and longer if the
    open hangs (unmeasured), and a hung open pins a slot, is not a result, and shows only as `verify_starved` on the
    watches queued behind it; after a resume or network drop every watch falls due together, admission is capped at 4
    concurrent workers and served least-recently-verified first, a queue and not a thread burst (review id UP-8); a
    cancelled read on a dead SMB handle that never drains is the never-draining-read residual above (review id UP-1);
    a false "same" on a filesystem that reuses directory ids (exFAT or FAT class) is possible and unmeasured
    (review id UP-9); renaming the parent of N watched directories gives N Faulted edges, N warns (one per Lost) and N
    infos (one per drain), and N probes that all retry at the same instant against the probe lane (review id UP-10); a watched path reached through a
    junction or symlink whose target is renamed away and later restored outside the link's parent is not seen to return,
    because the shelter sits under the link's parent (the watch reads Recovered with coverage None); the mapping of a
    not-found error at the file-identity stage of a verification, which must stay undecidable rather than lost, has no
    test, and neither has a forced not-found error at the open mapping to lost; and every re-fault cycle
    delivers one resync `Fired` event per key when the watch is re-established. The File deaf-watch verification
    residuals above (review ids UP-4, UP-7, UP-9 and UP-10) and the further ones carried in the governance ledger are
    tracked together in #7877. In words, the further ones are: the fixed 50 ms retry of a refused verification launch;
    no tripwire that the unwatch discard list always has reserved capacity; one mutation that only a debug assert
    catches, which release builds compile out; the OK-completion case's fixed 150 ms notification allowance (it has
    since run 50 of 50 under a busy-loop load, but it is still a fixed allowance); no case that pins the three routes on
    which the damping restarts; the per-watch, unthrottled starvation warn logged under the pass lock; and the damping
    that under-applies on those three routes. The OK-completion arm's reissue-failure guard was once on this list; a
    case now covers it.
    **Before any flip (File), not done here:** (1) the verification-failure signals (`verify_unverifiable`,
    `verify_refused`, `verify_launch_failed`, `path_lost_stuck`, `verify_starved`, `path_lost_flaps`, and the
    debug-only `sweep_passes`) are debug counters visible only to tests; of these only `verify_unverifiable` (one warn
    per run of undecided results), `path_lost_stuck` (one warn per episode) and `verify_starved` (one warn per
    episode) have a log line, and `verify_refused`, `verify_launch_failed` and `path_lost_flaps` have none (a flap shows
    in the drain's info line). They must be exported before any flip,
    tracked with #7658 (the Spark counter-export follow-up; #7658 now also tracks these File debug counters, a
    comment saying so was posted). (2) The check opens every watched directory every 5 s and runs on a short-lived
    thread per directory: it can raise object-access audit events (4656 class, a handle request; 4663 only if an audited
    access operation follows; unmeasured) on a directory that carries an auditing SACL, adds EDR noise and thread churn,
    has no cap on the number of directories, and its cost was
    measured only up to 200 directories (author-reported, below). A rule path on a network share (a UNC path) makes it
    a periodic SMB session that authenticates as the machine account (an NTLM sign-in, by review; not measured), once
    per directory every 5 s, so audit and EDR owners must expect that sign-in and share traffic as well as local handle
    requests. The pre-flip measurement of Security-log behaviour (#7877 item 39) must therefore cover these watched
    directories (File: ON by default, every 5 s) as well as the Registry keys. What is and is not known
    about the cost: the only measurement is a non-committed probe at a 1 s interval over 30 s at 200 watched directories
    (3864 verifications, about 129 per second, which is a throughput ceiling and not a budget); no committed document
    carries a "share of a core" figure and none should be quoted from a review; above roughly 600 directories at the
    5 s interval the lag between samples stops being 5 s and becomes the directory count divided by that throughput
    (4 verification slots, the sweep polling at 20 Hz); and the idle wake rate, about 2N/5 per second for N directories, is
    unmeasured. There is no knob to turn it off: the sole rollback
    lever is `--spark-disable` (section 6), which is boot-time and restart-required and persists across restarts only
    on Linux (#3973). A runtime off switch is required before a flip and this verification does not add one: it is an
    agent flag with 0 meaning off, for the Spark File mechanism as a whole and not only this verification, and
    `--spark-disable` stays the sole current lever (tracked in #7876). (3) The cost model in
    precondition (c) predates this verification: the File
    measurements there were taken before it existed and do not include its cost.
    (4) Gate 5 flip-time chaos scenarios, none run here: a cancelled read that never completes (a blackholed SMB share
    or a filter driver), including `stop()` with it outstanding; a `CreateFileW` hung inside a verification at `stop()`
    or `unwatch()` while all 4 verification slots are pinned; a handle or memory-pressure herd of watches going blind
    together; an in-place DENY ACL applied to a live watch's directory; a pinned verification lane with N healthy
    watches (expected: the starvation signal and no refusal churn); and, added in fix round 5 from the round 4 review
    (words only, no label ids): a replace loop faster than the verify interval (the blind fraction approaches 300 s per
    cycle, Faulted is reported, one resync `Fired` per recovery); a rename-away-then-recreate loop that is absent at the
    30 s retry (not damped: the shelter route); a pinned lane with 1,000 and with 10,000 healthy watches (the warn
    count, the time the pass lock is held, and `verify_refused` staying 0); a resume or clock-jump burst with all
    watches due (no spin, a bounded `sweep_passes`); a completion hook throw during the drain combined with flapping
    (the 50 ms route); a saturated lane plus a late genuine rename (it is classified as a flap); a recommit during a
    hung verification; and the dead-share latency to the 3rd undecided result under queue lag (longer than 10 to
    15 s). Added after the full governance pass (all not run; whether to run each is an owner decision, and #7877
    lists them): the least-recently-verified queue monopolised by watches on dead shares (a watch that never decides
    keeps the oldest verification stamp and so sorts first, and four of them can pin all four slots); an unpinned scale
    ramp from 200 to 10,000 watched directories to find the verification throughput ceiling and the time the pass lock
    is held; a dead read whose directory identity still compares equal after an SMB server restart (verification
    cannot see it); the 256-entry list of cancelled watches filling with never-draining reads and refusing every File
    arm, local ones included; closing a handle on a dead SMB handle while the pass lock is held (the drain branch does
    this, against the off-lock rule followed elsewhere); a watched path reached through a junction whose target is
    renamed away and later restored, with its shelter; and the compound of a hung verification, `stop()`, a
    never-draining read and the hard exit of the process (the stop should finish in under 7 s with exit code 3 and no
    crash dump). (5) Two test gaps: the DENY-ACL case has not been measured
    under the Windows CI runner's own token (the CI leg's account is NOT LocalSystem and its token is unmeasured; see
    `docs/ci-architecture.md`), so a red first CI run there would mean the case itself does not hold under that
    identity (a broken leg), not that the mechanism regressed; and
    `verify_launch_failed` has no test (`verify_refused` is only asserted to stay 0 under a saturated lane). (6) Shard B
    timing: the five round 4 File cases add roughly 10 to 15 s to the Windows agent shard that holds them (an estimate
    from the single-case run times, not a shard measurement); no post-change shard B timing exists, so measure it on
    the first Windows CI run.
    **Runs.** Author-reported (pre-governance, logs not retained): the cancelled read's completion was consumed in
    the same millisecond as detection in the one run whose log was read; the identity read was stable across
    repeated opens on the NTFS temp volume (about 5300 verifications, none unverifiable) and the four File identity
    cases passed on a subst drive over that volume (one run each); the idle cost of a throw-away probe (not committed)
    at a 1 s interval over 30 s was about 0.9 s more process CPU at 50 watched directories (1450 verifications) and
    about 0.95 s more at 200 (3864 verifications), with run-to-run noise about 0.3 s, so an order-of-magnitude
    figure, not a budget; five mutations of the first version, four caught and "restrict the drain branch to aborts"
    not caught.
    Fix round 4, rig bytes: `spark_file.cpp` and `spark_mechanism.hpp` as committed in `aef43b21ac` (the round 4
    production commit, whole-repo tree `6c43d2fbd956f9864542a2e58841cc1de6ca4a80`) and `test_spark_mechanism.cpp` as
    committed in `133cd5c27f` (the round 4 test commit, whole-repo tree `99ca6f47bb3308af325d023b338a5a1c2b63dbcf`). The
    rig tree was a tar of the tracked files of the working tree at `aa16689bef` with those three files copied over, and
    only those three files were md5-compared with the committed files (equal); the tree hashes name the whole repository
    at those commits and were not themselves checked on the rig. The docs commit that follows changes no source, so the
    rig bytes are the round 4 production and test commits and nothing else; figures from earlier rounds are superseded.
    Linux debug: `[mechanism]` 62 cases (3526 assertions), `[5719]` 43 cases (1262 assertions) and `[4415prA]` 105
    cases (3544 assertions) all green (the File mechanism is Windows-only, so the new cases do not run there; only the
    `spark_mechanism.hpp` counter fields compile there). Windows (MSVC, weecolin, debug-type build without debug info):
    `[mechanism]` 187 cases (5629 assertions), `[5719]` 62 cases (2052 assertions) and `[4415prA]` 105 cases (3544
    assertions) all green, the parked Registry case excluded from all three and red (1 case, 2 assertions) when run
    explicitly by tag (its absence from `--list-tests` for the three agent shard specs and the reference spec of
    `tests/meson.build` was checked in round 2 and not re-run); each of the 20 File cases 20 of 20 green in a loop; and
    each of the throw-while-draining, renamed-away, replaced-directory, junction, OK-completion-drain (the case with a
    fixed 150 ms notification allowance), retry-window, network-error, the two damping and the saturated-lane cases also
    50 of 50 green while one busy-loop process per logical core kept the box saturated. The saturated-lane case's
    not-spinning bound (100 sweep passes in 500 ms) was set from one measurement of 16 passes on the rig.
    Twenty-two mutations of that tree (up to 3 runs of each of the 20 File cases per mutation, stopping at a case's
    first red run, so "red" below means red on its first run and an unlisted case was green 3 of 3): M1 to M12 are
    those of the earlier rounds, re-run on the new bytes, and M1 to M11 were each caught by at least one case (the
    idle-watch wake clause removed: 17 cases red; every verification treated as lost: 13; existence compared instead of
    identity: only the replaced-directory case; the drain branch restricted to aborts: only the OK-completion case;
    detection routed through the generic backend failure: 12; streak 1: 4; streak never: 3; stuck-drain observation
    never firing: 2; stale grace fix reverted: the retry-window case and the consecutive-loss damping case; streak not
    reset on a decided result: the one-or-two case; unwind failed-arm grace guard removed: only the throw-while-draining
    case). M12, removing the guard on the unwind OK-completion arm's reissue-failure sub-branch, was again NOT caught
    (untested guard, no seam). The ten new mutations were each caught by the intended case: no seed from `lost_flaps`
    into `backend_attempts` (consecutive-loss case only), the flap rule without the decided-verify gate and a decided
    verify that never sets the flag (each: the decided-verify case only), `lost_flaps` reset at commit again
    (consecutive-loss case only), admission in map order, admission ignoring free slots, the starvation check deleted,
    and the lane wake clause dropped (each: the saturated-lane case only), network errors that leave the streak
    untouched (network case only) and streak 4 (the stays-undecidable case and the network case). The mutated sources
    were restored and the rig tree rebuilt from the unmutated source after each. The set of cases is not a proof that
    no other deaf path exists in any mechanism.
    Fix round 5 (round 4 Gate 8 low items), rig bytes: commit `23b1d42fbb` (comments and one log format string in
    `spark_file.cpp`, whole-repo tree `2627bceb120084a6f5e0bdcde919c8df8e78770d`) and commit `6b0365a74d` (two test
    flake fixes and comments in `test_spark_mechanism.cpp`, whole-repo tree `c1087c75393cccfc6748167fb5e8fa09879e3749`;
    `spark_mechanism.hpp` is unchanged since `aef43b21ac`). The rig tree was `git archive` of `6b0365a74d` (the docs
    commit that follows changes no source), and the md5 of the three source files on the rig equalled the md5 of the
    committed files (`spark_file.cpp` `258ebab4b6707ba0748203c80e9dab8e`, `spark_mechanism.hpp`
    `81d44cb03545293a6e7f76db72a32099`, `test_spark_mechanism.cpp` `4652ff04bdae21ab559ae710d8b1a04e`); the tree hashes
    name the whole repository and were not themselves checked on the rig. The production commit of this round changes
    comments and one log format string ("repeat losses" for "consecutive losses" in the drain info line) and nothing
    else (checked by listing every non-comment changed line of the diff), so the earlier full table of 22 mutations
    was run on the round 4 production bytes and is not re-run in full; only the subset below was re-run on the new
    bytes. Linux debug: `[mechanism]` 62 cases (3526 assertions), `[5719]` 43 (1262) and `[4415prA]` 105 (3544) green.
    Windows (weecolin): `[mechanism]` 187 cases (5631 assertions), `[5719]` 62 (2053) and `[4415prA]` 105 (3544)
    green (the assertion totals moved by one or two against round 4 because some cases count assertions per
    iteration), the parked Registry case red when run by tag (1 case, 16 assertions, 2 failed) and still counted once
    among the hidden cases. The four changed or flake-prone cases (network error, the two damping cases, the
    saturated lane) each ran 20 of 20 green normally and 50 of 50 green with one busy-loop process per logical core;
    in addition the saturated-lane case and the first damping case each ran 200 of 200 green normally, the window of
    the two flakes fixed this round (the flakes are race windows, so a clean run is evidence of absence only up to
    that count). Eleven mutations were re-run on the new test bytes (up to 3 runs of each of the 20 File cases,
    stopping at a case's first red run): admission in map order, admission ignoring free slots, the starvation check
    deleted and the lane wake clause dropped (each: the saturated-lane case only); no seed from `lost_flaps` into
    `backend_attempts` and `lost_flaps` reset at commit (each: the first damping case only, which now uses an exact
    count of three failing verifications); the flap rule without the decided-verify gate and a decided verify that
    never sets the flag (each: the decided-verify case only); network errors that leave the streak untouched (network
    case only); streak 4 (the stays-undecidable case and the network case); all ten caught as in round 4. M12 (the
    guard on the unwind OK-completion arm's reissue-failure sub-branch) was again NOT caught (untested guard, no
    seam). The mutated source was restored and the rig tree rebuilt after each (the restored md5 equalled the
    committed one).
    Fix round 6 (the follow-up issues named in the comments, and the scratch-tree constructor), rig bytes: commit
    `21d351f448` (whole-repo tree `0ef77039ca14cadf3c2cb096f561e8da80da1ac5`), which changes `test_spark_mechanism.cpp`
    only (the `DeafWatchTree` constructor now removes a partially created scratch tree and rethrows; the throw path
    itself has no seam and was not exercised) on top of `1ac4735c2f`, which changes one comment line in
    `spark_file.cpp` (a placeholder token replaced by #7874) and nothing else. The rig tree was a tar of the tracked
    files of the working tree at that commit, and the md5 of the three source files on the rig equalled the md5 of the
    committed files (`spark_file.cpp` `d31bdf4a50103f2e6afea0bd38309264`, `spark_mechanism.hpp`
    `81d44cb03545293a6e7f76db72a32099` unchanged, `test_spark_mechanism.cpp` `d4be52b15d86c188e027e3f6fb557ca3`); the
    tree hash names the whole repository and was not itself checked on the rig. The two commits that follow (this
    documentation change and the ledger rows) change no source. Linux debug: `[mechanism]` 62 cases (3526
    assertions), `[5719]` 43 (1262) and `[4415prA]` 105 (3544) green. Windows (weecolin): `[mechanism]` 187 cases (5630
    assertions), `[5719]` 62 (2052) and `[4415prA]` 105 (3544) green (the assertion totals of rounds 4 to 6 differ by one or two
    because some cases count assertions per iteration), the parked Registry case red when run by tag (1
    case, 16 assertions, 2 failed) and still counted once among the hidden cases; the `File spark (real mechanism): *`
    pattern (49 cases, a superset of the 20 File cases of the earlier rounds) ran 20 of 20 green in a loop. The
    mutation table was not re-run (no production code line changed). No agent re-review covered this round; the
    confirmation is the rig run and the diff check alone.
    Fix round 7 (the OK-completion arm's reissue-failure guard, mutation M12), rig bytes: no production change; the one
    new case is in commit `d7b59efcc1` (whole-repo tree `b5dce0b1de00bb7be5ac6a6129fc4e2e10b23ea9`), which adds a case
    and three fields to `OkDrainState` in `test_spark_mechanism.cpp` and nothing else. The rig tree was a tar of the
    tracked files at `b46d17d999` with the working copy of that one test file copied over (the same bytes as
    `d7b59efcc1`), and the md5 of the three source files on the rig equalled the md5 of the committed files at that
    commit (`spark_file.cpp` `d31bdf4a50103f2e6afea0bd38309264` and `spark_mechanism.hpp`
    `81d44cb03545293a6e7f76db72a32099`, both unchanged; `test_spark_mechanism.cpp` `7c3497518f46f74e6042c6141ab62f7a`);
    the tree hash names the whole repository and was not itself checked on the rig. The commit `040cbe21aa` that follows
    changes three comment lines of the same test file (its md5 is `e017b27ae03c611cc96acb109e06b525`; it was compiled on
    Linux, not run on the rig) and this documentation change changes no source. **M12 is now caught.** The new case,
    "a throw on the OK completion of a lost path whose old handle can no longer be read still ends in one Recovered and
    a verified watch", needs no new seam: the OK-drain case's construction leaves an `ok` completion on the stale read
    while the owner is held in a pass whose sweep then finds the path lost; `completion_hook` removes the renamed
    directory and throws; the unwind's OK arm reissues `ReadDirectoryChangesW` on the old handle, which the OS refuses
    (measured on the rig: FALSE with ERROR_ACCESS_DENIED for a handle whose directory was removed), so the reissue-failure
    sub-branch and its grace guard run. It asserts `probe_launch_failed` rose and `path_lost_drained_ok` stayed 0 (the
    sub-branch ran, not the drain), the first Faulted detail is the loss reason, `slow_op_total` is unchanged across the
    episode (the discriminating check: the detail line reads only the first Faulted event and cannot see an overwrite),
    and that the watch recovers, fires after repair and stays verified. It uses a 300 ms admission seed so a sweep
    falls inside the retry wait. Model limits, stated in the case: the `ok` completion completed before the cancel (that
    CancelIoEx ever completes a read `ok` is not shown), removing the directory is the only reissue-failure cause
    exercised, and the 150 ms is a notification allowance that fails loudly on a counter rather than passing
    vacuously. The reissue-SUCCESS sub-branch of the same arm (which converges through the sweep's re-cancel) is still
    exercised by no case. Windows (weecolin, MSVC, debug-type build without debug info): the new case 20 of 20 green
    normally and 50 of 50 green with one busy-loop process per logical core; `[mechanism]` 188 cases (5675 assertions),
    `[5719]` 63 (2098) and `[4415prA]` 105 (3544) green, the parked Registry case red when run by tag (1 case, 16
    assertions, 2 failed). Linux debug: `[mechanism]` 62 cases (3526 assertions), `[5719]` 43 (1262) and `[4415prA]` 105
    (3544) green. Mutations on the rig bytes, each built from the restored source and restored afterwards (the restored
    md5 equalled the committed one): M12 (the guard line deleted at the OK arm) was built twice, and in both builds the
    new case was red on its first run while the other three lost-path cases run (the throw-while-draining, the
    OK-completion-drain and the retry-window cases) were green 3 of 3; a third build ran the new case three times, red
    3 of 3, every time on the single check `slow_op_total` (1 against 0). M11 (the same guard on the failed-completion arm) was
    built twice and in both the throw-while-draining case was red on its first run and the new case and the other two
    were green 3 of 3. Not re-run this round: the other 20 File cases' loops, the full 22-mutation table, and the
    `File spark (real mechanism): *` pattern loop (it now matches 50 cases). No agent re-review covered this round.
    Fix round 8 (the full governance pass: the test-control stash lifetime cure and the docs batch), rig bytes:
    production commit `09c038ac7b` (`spark_file.cpp` and `spark_mechanism.hpp`, whole-repo tree
    `8da8920b551afc5b955fc300281c044031f79411`) and test commit `be187fea47` (`test_spark_mechanism.cpp`, whole-repo tree
    `ba729196cc244e10262ee13991cf2b50405006c1`); the documentation commit that follows changes no source. The rig tree
    was a `git archive` of `e850a0f387` with the three working-copy files copied over (the same bytes as the commits), and
    the md5 of the three source files on the rig equalled the md5 of the committed files (`spark_file.cpp`
    `c3a5f2c8db2a1bc741225e5350a522ca`, `spark_mechanism.hpp` `13856b76c0c7655aa8d2160e3e75fb00`,
    `test_spark_mechanism.cpp` `3ff6db952e1f181cc6818ad21dab48c0`); the tree hashes name the whole repository and were not
    themselves checked on the rig. **What changed.** The File mechanism's test seam (`completion_suppress_hook` and
    `release_suppressed_completions`) kept a swallowed completion as a raw `DirWatch` pointer and a release posted it back
    through the IOCP carrying that pointer, so a release followed by an unwatch freed the watch while the packet was
    queued; a release followed by `stop()` could let the reap charge the queued packet to another watch's cancelled read.
    The stash now names a watch by a never-reused id and posts nothing; `run()` builds the handed-back completion from
    that state when the watch is still armed and drops it when not; `stop()` clears the stash. The seam is test-only
    (nothing under `agents/` calls `set_file_test_controls_for_test`), so no shipped path could reach the defect. The
    header comments now state the real rules (including that the hook is consulted only while fewer than 8 completions
    are stashed, so a ninth is not swallowed) and the banner states the File mechanism's own 5 s verification sampling.
    **The defect was reproduced.** Three new cases (24 item-5 File cases now, 21 before; the "20 File cases" of fix rounds
    4 to 6 above were the count at those rounds). MSVC AddressSanitizer build (debugoptimized, `/fsanitize=address /MD`,
    string and vector annotations disabled, `halt_on_error=1`) of the production bytes before the stash cure
    (`e850a0f387`) plus the new test file: the unwatch case reports a heap-use-after-free, WRITE of size 1, at
    `spark_file.cpp:3871` in `run()`, freed from `unwatch()` via `SparkEngine::disarm`; the stop case and the
    ninth-swallow case are green there. The stop
    case cannot go red on the old code by itself, because the kernel's write into freed memory is invisible to ASan; it
    pins the contract. On the cured bytes all three are green under ASan, and the whole ASan run reported nothing:
    `[mechanism]` 191 cases (5744 assertions), `[5719]` 66 (2165) and `[4415prA]` 105 (3544) green, the parked Registry case
    red when run by tag (1 case, 16 assertions, 2 failed) and the `File spark (real mechanism): *` pattern (53 cases) green
    3 of 3. Normal build (the weecolin debug-type build without debug info): `[mechanism]` 191 cases (5746 assertions),
    `[5719]` 66 (2166) and `[4415prA]` 105 (3544) green, the parked Registry case red by tag (1 case, 16 assertions, 2
    failed), the `File spark (real mechanism): *` pattern 3 of 3 green (53 cases), each new case 20 of 20 green, and 50 of
    50 green with one busy-loop process per logical core (16). Mutations of the cured source, each built from the
    restored source and restored afterwards (the restored md5 equalled the committed one): `run()` never builds a
    handed-back completion: caught by the ninth-swallow case and by the held-completion-recovers case (the replay oracle
    in each), while the unwatch and stop cases stayed green, since they pin the absence of a fault and not a replay; the
    lookup ignoring the id (it returns the first armed watch): caught only by the ninth-swallow case; the unwatch case
    stayed green because an aborted completion misdelivered to a healthy watch is harmless to it, so the id check itself is
    pinned by the ninth-swallow case alone. Reverting the whole cure (the ASan run above) is caught by the unwatch case.
    Linux debug: `[mechanism]` 62 cases (3526 assertions), `[5719]` 43 (1262) and `[4415prA]` 105 (3544) green, unchanged
    (the file change is Windows-only; the header change is comments). Not run: the flip-time chaos scenarios named in item
    (4), any Linux sanitizer on the File mechanism (it is Windows-only), and a TSan run. No agent re-review covered this
    round; the confirmation is the rig runs, the ASan reproduction and the diff check.
    Fix round 9 (a default-leg observer for the stash cure, a stricter replay lookup, tighter stash tests), rig bytes:
    production commit `b2344dc3c8` (`spark_file.cpp` and `spark_mechanism.hpp`, whole-repo tree
    `f0684df16195fec657e58f8ee077f5ba9fc6d66e`) and test commit `9ae268a80b` (`test_spark_mechanism.cpp`, whole-repo tree
    `f11ddf4ffcd3c3e158d16551894f7f0d953bcf6a`); the documentation commit that follows changes no source. The rig tree
    was a `git archive` of `b2344dc3c8` with the test file copied over (the same bytes as the commits), and the md5 of
    the three source files on the rig equalled the md5 of the committed files (`spark_file.cpp`
    `809af7a9e2e01387e80db677fd5f883b`, `spark_mechanism.hpp` `f74eeae461ece34dc0f3f99a0c95d035`,
    `test_spark_mechanism.cpp` `9a68a170a1805af64909cb33c5e11723`); the tree hashes name the whole repository and were not
    themselves checked on the rig. **What changed.** A new debug counter, `stash_dropped`, counts a handed-back stash
    entry that `run()` drops instead of replaying. The replay lookup now returns a watch only when its id matches, it is
    not being removed and it has no read outstanding (the state a swallowed completion leaves); anything else is dropped
    and counted. **Which leg observes what.** The unwatch case asserts `stash_dropped == 1`, so every Windows leg sees the
    drop arm run; a heap-use-after-free report for a dereference of the freed watch exists only on the windows-asan
    nightly leg (main only). The stop case is a contract pin, not an observer: the premature-reap half of the old defect
    (a reap that ended while another watch's read was pending) has no test observer, because a kernel write into freed
    memory is invisible to ASan and no counter or stat shows that no watch is `io_pending` when the reap ends; its
    closure rests on the cure (a release posts nothing) and on code reading. A fourth case (25 item-5 File cases now, 24
    before) pins that a release after `stop()` is harmless (no crash, no event, nothing dropped, nothing quarantined;
    that the stash was cleared is not directly observable). The ninth-swallow case now states "replayed once" against a
    control, the unswallowed ninth watch, because one change yields two Fired events per completion on the rig, not one;
    its post-release check on the
    hook's call count was trivially true and was removed. Test-only wording and ordering fixes: the park guard is declared
    after the engine, the new waits are scaled for the slow legs, the unwatch case takes its liveness baseline after a
    settle, and the comment on the backup-privilege guard no longer claims the privileges are enabled in an elevated
    token. **Runs.** Normal build (the weecolin debug-type build without debug info): `[mechanism]` 192 cases (5760
    assertions), `[5719]` 67 (2184) and `[4415prA]` 105 (3544) green, the parked Registry case red by tag (1 case, 16
    assertions, 2 failed), the `File spark (real mechanism): *` pattern 3 of 3 green (54 cases), each of the four stash
    cases 20 of 20 green, and 50 of 50 green with one busy-loop process per logical core (16). MSVC AddressSanitizer
    build of the same bytes (`/fsanitize=address /MD`, annotations disabled, `halt_on_error=1`): the four stash cases,
    `[mechanism]` 192 cases (5762 assertions), `[5719]` 67 (2184), `[4415prA]` 105 (3544) green, the parked case red by
    tag, the File pattern (54 cases) green 3 of 3, no AddressSanitizer report in any run. Linux debug: `[mechanism]` 62
    cases (3526 assertions), `[5719]` 43 (1262) and `[4415prA]` 105 (3544) green, unchanged. **Mutations** (each built
    from the restored source and restored afterwards; the restored md5 equalled the committed one): removing the
    `stash_dropped` increment turns the unwatch case red in the NORMAL build, on its first run, at the
    `stash_dropped == 1` requirement, while the other stash cases and the two lost-path stash cases stayed green 3 of 3
    (the default-leg observer is real). Reverting the lookup to id-only (dropping the removing and `io_pending`
    predicates) turned NO case red (3 of 3 green on every stash and lost-path case): the two extra predicates have no
    test observer, and the existing seams do not reach a stash entry whose watch is removing or re-armed, so they are
    hardening by construction, not a tested guard. **The old bytes in a non-ASan build.** The production bytes before
    the stash cure (`e850a0f387`) with the first stash test file (`be187fea47`, whose unwatch case reproduced the
    heap-use-after-free under ASan in fix round 8) in the NORMAL build: the unwatch, stop and ninth-swallow cases each
    passed 5 of 5. So without the sanitizer the old defect is silent in these cases, which is why the counter assertion
    (on the old bytes there is
    no drop to count: the entry's watch is dereferenced) and the windows-asan leg are the observers. That the counter
    assertion would turn red on the old design is by construction (the old design has no drop arm), not a measured
    mutation: the old bytes cannot compile against a test that reads `stash_dropped`. Not run: the retired-watch and
    re-armed-watch arms of the lookup (no existing seam reaches them), any TSan run, and the flip-time chaos
    scenarios. **Corrections to the commit bodies (which are immutable).** The note in the `b2344dc3c8` commit
    body (only that one; the `9ae268a80b` body does not carry it) that a stash push "cannot throw within the reserved
    capacity" holds only while `replay_` is empty: a second release could push `replay_` past its reserve of 8, and
    that allocation would happen on the test thread, under the lock, never on the worker. The statement in the
    `9ae268a80b` commit message that nothing re-arms a swallowed watch in place (a resync builds a new watch with a new
    id) is unverified for
    its resync part: the cpp-safety code reading of round 9 found that every site that sets `io_pending = true`
    needs a consumed completion or a probe commit. The stricter lookup's removing and `io_pending` predicates are
    by-construction hardening with no test observer (a mutation to id-only keeps every case green). A second entry
    for the same watch id (swallow, re-arm, swallow again) is legitimately dropped after the first replay re-arms
    the watch, so a test that asserts an exact `stash_dropped` count must allow for it. Deferred to #7877: the
    ninth-swallow oracle reads once after a fixed 500 ms sleep (it should poll with `eventually` and the slow-leg
    scale factor), the release-after-stop case is a labelled contract pin, and an optional true mutation run of the
    counter assertion. No agent re-review covered the rig-run round; the round-9 re-review by cpp-safety,
    security-guardian and quality-engineer found no blocking finding, and the wording and ledger commits after
    `6f10e561f6` were not re-reviewed.
    **Registry rename fix (#7836), rig bytes and runs.** Rig bytes: `spark_registry.cpp` and `spark_mechanism.hpp` as committed
    in `d6e800fa53` (the production commit, whole-repo tree `c1895aa3948c56eb0e1cbdc43424d5632a6ae247`; md5
    `914e7ec8c79d9b59edb61d2b3d77b6d9` and `ededdb067f5044c63e1621d3a9c9bf7b`) and `test_spark_mechanism.cpp` as committed in
    `0a8a02a1a6` (the test commit, whole-repo tree `d3b08942f9195f9011f8d46e2c67691440f0d696`; md5
    `c7307d76df93371c0b9649f942e1ed06`). The commits after `0a8a02a1a6` and before the governance fixes below changed documentation and one changelog
    fragment only (no ledger file) and were not run on the rig. All of this is author-reported on the weecolin Windows rig (logs not committed, the scripts are not in
    the tree) and was not part of a CI run. **Phase 0 measurements** (ctypes against an HKCU scratch tree): `NtQueryKey`
    with `KeyNameInformation` succeeds on a `KEY_NOTIFY`-only handle; after `RegRenameKey` of the PARENT of a held handle
    the held handle's name is the NEW name and a fresh open of the original path returns `ERROR_FILE_NOT_FOUND`; with the
    original path re-created, a fresh open's name is the ORIGINAL path while the held handle's is still the renamed one;
    a held handle whose key was deleted returns `STATUS_KEY_DELETED` (0xC000017C) and no name; `DuplicateHandle` of an
    `HKEY` works, the duplicate's name tracks the rename, and closing the duplicate does not cancel the original's
    notify. Consequence: a name compare between the stored name of the fresh handle and a later fresh handle is blind to
    rename-plus-recreate (both are the path's own name), so it was not implemented; only the HELD handle's name differs,
    and reading it needs a duplicate made under the pass lock (the never-launched job would close it there too), a design
    change that is not made: the residual is accepted and tracked in #7877 item 31. **Runs.** Normal build (the weecolin debug-type build without debug info):
    `[mechanism]` 198 cases (5850 assertions), `[5719]` 73 (2271) and `[4415prA]` 105 (3544) green (before the change 192, 67,
    105, with the parked case excluded: the parked case moved into the normal count and five cases were added);
    `[known-gap-5719]` matches no case; the `Registry spark (real mechanism): *` pattern 30 cases (749 assertions) green
    and the `File spark (real mechanism): *` pattern 54 cases green once; each of the six Registry cases of this change
    20 of 20 green, and 50 of 50 green with one busy-loop process per logical core (16). MSVC AddressSanitizer build of
    the same bytes (`/fsanitize=address /MD`, annotations disabled, `halt_on_error=1`): the Registry pattern 3 times
    (30 cases each), `[mechanism]` 198, `[5719]` 73, `[4415prA]` 105 and the File pattern (54) green, no AddressSanitizer
    report in any run. Linux debug: `[mechanism]` 62 cases (3526 assertions), `[5719]` 43 (1262) and `[4415prA]` 105 (3544) green,
    unchanged. **Mutations** (each built from the restored source and run 3 times per Registry case; the restored md5
    equalled the committed one): dropping the `next_wake_locked` clause turned all six cases red (the sweeper sleeps to
    its 1 h ceiling and no verification runs); treating an Ancestor result as healthy turned the rename case and the
    undecidable case red; treating a not-ok result as lost turned the undecidable case red; dropping `&& w.armed` in
    `resolve_probe_locked` turned the fire case red; dropping the `defer_admission_locked` guard turned the lane-cap case
    red; dropping `needs_resync` on loss turned the rename case red at the synthetic-fire check taken before the repair;
    and dropping the grace restart in `on_fire` turned the fire case red at the check that a parked re-arm is reported
    faulted. All seven mutations were caught. Not run: any TSan run, the 50, 200 and 500 key cost measurements (no
    figure is quoted anywhere), the flip-time chaos scenarios, and the object-access audit behaviour on a key with a
    SACL.
    **2026-11-25, R1 (#7877 item 31): dated note; the record above is unchanged.** The held-handle name compare described
    above as not made is implemented by R1 (the held handle's name, read from a duplicate, against the name recorded at
    commit, and the fresh open's name against the held one; the fault reasons are `registry watch key moved from its
    path`, `registry watch path re-pointed to another key` and `registry watch hive unloaded`). The bytes, md5s, counts
    and runs recorded in this record are the #7836 bytes and stand; they were not re-run for R1. R1 does not close the
    family: a rename away and back inside one interval remains (as R1 left it; R3 PR-A's chain is the later partial answer), and the HKCR merged view and a link re-point were
    later measured and are detected (see the open residuals above and the R1 rig run paragraphs below), and the
    check stays off by default (the interval-default change is PR-B). Measurements taken for R1 on 2026-11-25 on the
    weecolin rig (build 26100, elevated, peer-run and spot-checked, author-reported like the rest of this record, not
    a CI run, scripts not in the tree): three runs of 33 checks each, 33 passed, 0 failed, re-measured the three
    `DuplicateHandle` facts above (works on a `KEY_NOTIFY`-only `HKEY`; the duplicate's name tracks a rename of the
    PARENT; closing the duplicate does not cancel the original's notify) and found that closing the original while a
    duplicate is alive defers the notify's rundown until the duplicate, the last handle, closes. `DuplicateHandle`
    p99 was 0.4 to 0.9 us over 500 keys and `NtQueryKey(KeyNameInformation)` p50 1.6 to 1.9 us (cost on a healthy hive,
    P/Invoke overhead included; the claim that taking the duplicate under the pass lock cannot block on a hung hive was
    an inference from the object model when this paragraph was written, and was measured later, see the Gate 7 round).
    Audit, on a key whose SACL audits all access for Everyone (success and failure), two runs of 34 checks each, 34
    passed: the duplicate adds no audit events under the Registry subcategory alone; if an operator also enables the
    Handle Manipulation subcategory, each verification adds one 4690 and one 4658 for the duplicate (2 events), the
    audited by-path open itself gains 3 events (4 in total instead of 1; the Registry-only single-event figure is from
    an earlier peer run), and the new `NtQueryKey` calls add none. That is 1,440 events a day per key at a 60 s interval
    (17,280 at 5 s) with Registry auditing alone, and 8,640 (103,680 at 5 s) with Handle Manipulation also on; a
    narrower SACL yields fewer. There is no independent positive control for the Handle Manipulation subcategory, so its
    zeros mean zero observed. Not measured in these runs: establishment and re-arm latency through the real probe job,
    the name `NtQueryKey` reports through HKCR (measured on 2026-11-26, recorded in the paragraph "2026-11-26, R1: ASan,
    a 50-repeat run, the HKCR and link cases and a token check" below) or a registry link, a profile unload against the
    mechanism, and the real (narrower) SACLs of a fleet.
    **2026-11-25 (later), R1 (#7877 item 31): first Windows rig run of the item 31 code and tests, which was RED, and the
    green runs after the test-side fixes; every rig figure here is author-reported, one box (weecolin, build 26100), not a
    CI run, raw logs local only (evidence directory `~/.claude/plans/spark-7877-evidence/`: `r1-rig`,
    `r1-rig-asan`, `r1-rig-probes`, `r1-rig-race`, `r1-rig-committed`, `r1-rig-gate7`).** The item 31 code compiles on MSVC.
    The FIRST run, at `c36e78a6b3`, was red: `[7877]` 12 of 15 cases passed and 3 failed in all 20 repeat runs (430 of 433
    assertions; `[spark][mechanism][windows]` 156 of 159), because of three test-side defects, fixed in `141aee7bd6` (no
    production change). After that fix: `[7877]` 15 of 15 cases pass (445 assertions) at `141aee7bd6`, 20 of 20 repeat runs;
    at `fa246079f9` and `d2c1dea0ba` (the same C++ bytes) the 22 `[7877]` cases pass (650 assertions), 20 of 20 repeat
    runs, and `[spark][mechanism][windows]` passes (166 cases, 3096 assertions). An earlier statement here that
    `[spark][mechanism][windows]` passed 159 of 159 twice is NOT RETAINED: no log of it is in the evidence set (the 166 case,
    3096 assertion run is). The deny-ACE case ran (it did not skip) and passed. Red proof: with only the primary compare
    neutralised, 5 of the 15 cases go red (the deny-ACE case sees no fault at all); with the whole name verdict
    neutralised, 9 of 15 go red.
    HKCR: `NtQueryKey` on a key opened through HKCR reports the underlying canonical name (`\REGISTRY\USER\<SID>_Classes\...`
    for `.txt`, `Directory`, `CLSID`, `*`, `AppID`, `Interface`, `TypeLib`, `Installer` and `MIME`;
    `\REGISTRY\MACHINE\SOFTWARE\Classes\Licenses` for `Licenses`), so the HKCR name reporting is now measured (the
    evidence for it is dated 2026-11-26). The per-user-over-machine and link re-point cases, not driven in the first run,
    were driven in the paragraphs that follow the root-key finding.
    **Root-key watch (a finding, PRE-EXISTING, not caused or changed by R1):** `RegOpenKeyExW` on `HKCU`, `HKLM`, `HKCR` or
    `HKU` with an empty or NULL subkey returns the predefined pseudo-handle itself, and `NtQueryKey` on it answers
    `0xC0000008` (`STATUS_INVALID_HANDLE`). A root-key (empty subkey) watch driven through the raw mechanism with
    verification on never reaches the verdict: the first verification's own notify registration signals the live
    notify (a second `RegNotifyChangeKeyValue` on the shared predefined handle signals the first event, and
    `RegCloseKey` signals the new one), so the watch re-arms about every 31 ms with a synthetic fire each time, and
    `verify_launched` stays at 1. It is not reachable through the engine (`spark_engine.cpp` refuses an empty key), and
    R1 only guarantees that no duplicate handle is staged for it. Options, not decided: (a) leave it, as the engine
    refuses the key; (b) have the mechanism refuse an empty subkey at `watch()`, so the engine and the mechanism agree;
    (c) support a root-key watch properly (for example by not verifying it, or by opening a real handle for it).
    Environment note: the shared `vcpkg_installed` on the rig was stale (sqlite3 3.52.0 against the pinned 3.54.1), so the
    run used a private manifest install.
    **2026-11-26, R1: ASan, a 50-repeat run, the HKCR and link cases and a token check; author-reported, one box (weecolin
    rig, build 26100), not a CI run, raw logs local only (`r1-rig-asan`, `r1-rig-probes`).** The MSVC AddressSanitizer build of the agent test
    binary (`-fsanitize=address`, `debugoptimized`) ran the 15 `[7877]` cases 50 times, one run at a time: 50 of 50
    passed (445 assertions each), 13 to 14 s a run, no AddressSanitizer report. The tree built had the two C++ sources
    of the R1 tip; the documentation-only commits that followed did not change it. Three more plain-build runs were
    green and two 20-run plain loops were 20 of 20 each. HKCR and link cases: held handle and fresh open were
    measured to report different names when a per-user class key appears over a held machine key (held machine, fresh
    per-user `_Classes`, the held notify not signalled) and when a registry link is re-pointed (held old target,
    fresh new target, not signalled); through the real mechanism each gave one `registry watch path re-pointed to
    another key` fault, recovery onto the new key and no flap, using scratch Catch2 cases (committed afterwards, see the
    2026-11-26 paragraph below). A
    per-user key deleted while held answered `0xC000017C` and fired the notify, so the watch settled with no fault.
    The delete race was then driven through the real mechanism with parked-worker scratch cases (20 of 20
    runs, no flake; committed afterwards as the four delete-race cases of the 2026-11-26 paragraph below). When the delete's own fire is consumed before the verification result is judged, which is the
    natural order, the real `0xC000017C` is returned but the result is committed as the re-arm and the name verdict is
    never reached, so `verify_name_undecided` stays 0 and the watch converges; the undecided-by-name row is reached only
    when the sweeper judges the result first (forced with a sweep hook: counter 0 to 1, no fault, converges). An
    unforced run of 1500 delete and re-create rounds at a 1 ms interval never reached it. Two side findings, both
    outside the R1 verdicts: with the sweeper first and the key deleted before the probe's open, a plain delete with no
    re-create faults the watch with `registry watch key renamed or replaced` (the existing path-level row, the item 37
    class in #8188), recovers at the retry once the key exists, and gives no fault in the natural order; and a delete
    that lands between the held and fresh name queries commits with no recorded name, which logs the one-time
    `no canonical name could be recorded` warning with status `0xc000017c` and heals at the next re-arm.
    Token check: all 15 cases passed, none skipped, under an elevated token and under `runas /trustlevel:0x20000`
    tokens (Administrators deny-only, one also at Medium integrity); the `[7877]` cases touch only HKCU and the test
    code has no privilege guard. A scheduled task with `RunLevel Limited` did not give a filtered token on this rig, a
    genuine UAC-filtered token could not be started, the rig has no CI runner so the runner's own token was not
    observed, and no non-administrator account was created. Not measured: a real non-administrator account, the
    runner token, and the profile unload cycle.
    **2026-11-26, R1: the HKCR, link and delete-race cases are committed; author-reported, one box (weecolin rig, build 26100),
    not a CI run, raw logs local only (`r1-rig-race`, `r1-rig-committed`).** The scratch cases of the two paragraphs above are now committed, as seven Windows
    cases (22 `[7877]` cases in all, 650 assertions): a per-user HKCR class key appearing over a held machine key (with a
    negative control first) and one deleted while held, a registry link re-pointed (titles end `(#7877 item 31, HKCR)` and
    `(#7877 item 31, link)`), and the delete race, driven with the verification worker parked before its held-name query,
    in the natural and in the sweeper-first order, each with a plain delete and with a delete and re-create (titles end
    `(#7877 item 31, delete race)`). The measured results above stand and are asserted: one `registry watch path
    re-pointed to another key` fault, recovery onto the new key (per-user `_Classes` name, or the link's second target),
    a write there fires, no flap; a deleted per-user key settles with no fault and the committed name goes back to the
    machine key; the real `0xC000017C` is read on the worker (a test-held handle on the same key object), the natural order
    leaves `verify_name_undecided` at 0 and the sweeper-first order takes it from 0 to 1, neither faults, both converge.
    The sweeper-first window is 4 ms inside the sweeper's 5 ms pass, so the driver repeats the whole scenario up to five
    times if a slow box loses it; in the 21 runs below it was reached at the first attempt every time. NOT committed, on
    purpose: the plain delete with the worker parked before its open (it faults `registry watch key renamed or replaced`,
    the item 37 class in #8188) and the unforced delete-and-recreate loop. The HKCR cases need a machine class key, so they
    probe `HKLM\SOFTWARE\Classes` once and SKIP with the reason when the token cannot write it; the link and delete-race
    cases use HKCU only and every case removes its salted `yuzu_test_name_*` keys on a failure too (the link by handle first).
    Rig runs (tests commit `fa246079f9`; plain build, `-j4`, below-normal priority, one process at a time, cross-session
    lock held): elevated token, all 22 pass, none skipped, 650 assertions, and 20 further sequential runs 20 of 20 (25 to 26
    s a run, 551 s wall with 2 s between runs); `[spark][mechanism][windows]` 166 of 166 (3096 assertions); under `runas
    /trustlevel:0x20000` (Administrators deny-only, High integrity, `SeChangeNotifyPrivilege` only) 20 pass, 598
    assertions, and the two HKCR cases SKIP with the stated reason while the link and the four delete-race cases pass. Red
    proof (a temporary edit on the rig, reverted, tree clean, rebuilt): with the fresh-versus-held compare neutralised
    (row 4 never returns) 4 of the 22 go red, the HKCR-appears case, the link case and the two older cases that pin that
    compare (the injected name, and the watch that recorded no name); the other 18 stay green. No `yuzu_test_*` key
    remained under `HKCU\Software`, `HKCU\Software\Classes` or `HKLM\SOFTWARE\Classes` afterwards. Still not measured: a
    real non-administrator account and the CI runner's own token (the second run above is a deny-only-Administrators
    token), and ASan on the new cases.
    **2026-11-26, R1 governance fix round (Gate 7); the code and tests changed AFTER every rig figure above, so read the
    rig figures above as figures for the bytes at `d2c1dea0ba` only. The bytes of this round and of the later rounds
    were built and run at the final tip `187a56bc75`, recorded in the FINAL RIG RUN paragraph below.** Findings
    addressed: the held name past the single-call stack buffer of about 4092 bytes (sec-F1: a heap retry
    up to 64 KiB, a held name past the cap against a recorded commit-time name is a proven move, a fresh name past the cap
    against a readable held name is a re-point; the helper's own malformed-length answer is now a distinct local sentinel
    so the kernel's `0xC0000023` stays real); the commit-capture race (sec-F2: a commit-capable result is accepted only
    when a second by-path read of the name agrees with the first, otherwise it is retried on the 50 ms-doubling admission
    backoff, never faulted; new test-only counter `commit_capture_retry`); blind-watch visibility (sre-F1: the two
    mechanism-wide one-shot warns became per-watch warns, one per blind episode, re-armed by a commit that records a name,
    by a verification that decides, and by a working duplicate; the missing-name warn is staged only while the check is
    on; the flag is claimed at log time and handed back if the log call throws). Decisions of the same round (Dave, no
    independent adjudicator, 2026-11-26): UP-1 is NOT fixed in R1 and is recorded as an inherited residual closed by R2 item
    32; UP-3 is recorded and jitter is deferred; the commit-capture race IS fixed in R1. Tests: 10 further Windows `[7877]`
    cases (32 in all: the deep real name, the cap branch, the commit race in an accessible and a deny-ACE variant, the
    process handle count, two warn cases, and three residual pins), every precondition skip now fails instead of skipping
    when `YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS` is set (a CI Windows leg with that flag set will FAIL the HKCR pair if its
    token cannot write `HKLM\SOFTWARE\Classes`, and the link and deny-ACE cases if it cannot create a link or set a DACL).
    **2026-11-26, R1 governance SECOND fix round (Gate 8); the code and tests changed AFTER the Gate 7 round above. These
    bytes were built and run at the final tip `187a56bc75`, recorded in the FINAL RIG RUN paragraph below.** Findings
    addressed: the confirming read
    and its deferral now run only while the check is on (the interval is read when each probe is launched, a
    verification never runs it, and a verification whose duplicate failed is still a verification); the name capture
    on the already-open handle stays unconditional, so the default agent pays one `NtQueryKey` per establishment or
    re-arm and nothing else; a verification converted into the re-arm by a fire is no longer committed (sec G8-1, retried
    at once as an ordinary re-arm that confirms, the grace of its obligation restarting at the retry decision); a watch
    that recorded no name is announced at its first verification (sec G8-2); a deferred commit has its own
    once-per-episode warn (sre F3, from the second attempt on, the first being made inside `watch()` which logs nothing);
    the warn claim compares a per-watch serial as well as the address (sec G8-5); `process_handle_count` fails loudly.
    Residual, unchanged and still Dave's: UP-1 and UP-3 (Gate 7 decision, no independent adjudicator). The oscillating
    name length is added to the UP-1 vector list as the same forcing class, not a new decision. The test-only counters
    `warns_logged_*` were renamed `warns_claimed_*` (counted when the flag is claimed and the log call returned; the
    sink is not observed except in the two cases that capture the log) and `warns_claimed_commit_unconfirmed` was
    added. Tests: the establishment-site commit race (one-shot and permanent), the fire-converted verification (accessible
    and deny-ACE), the interval-0 case with a check-on positive control, the first-verification no-name warn, the warn
    text, two watches warning independently, and the handle-count case with a warm-up and a positive control.
    **2026-11-26, R1 governance THIRD fix round (Gate 8, delta); comment, log-text, test and documentation changes only,
    no behaviour change. These bytes were built and run at the final tip `187a56bc75`, recorded in the FINAL RIG RUN
    paragraph below.** The CommitUnconfirmed warn now says what is true during a deferral (no notification coverage, no
    rename-and-recreate check, the commit not accepted); `commit_capture_retry` is documented as counting both unconfirmed
    deferrals and fire-converted verification retries; the operator strings say the confirming second open applies to
    a non-root Target watch whose first name read succeeds; the fire-converted verification case now proves the retry
    made its confirming read (an odd fresh-side name-call delta of at least 3). Recorded as UNMEASURED at that time: (1) the
    sweeper-first delete-race window of 4 ms was measured only on an idle box, so a loaded runner can lose it more
    often than the rig did (the driver repeats the scenario up to five times and asserts nothing on a lost one); this
    stays unmeasured on a loaded runner (the final run's contention test below used 8 spinners on one box and did not
    measure the window); (2) the shard B budget, which the final rig run below measured once, standalone (resolved
    there by moving the cases to shard A).
    **2026-11-26, R1 FINAL RIG RUN at tip `187a56bc75`, the bytes of every governance fix round above; author-reported,
    one box (the weecolin rig, Windows build 26100, MSVC 19.44), raw logs local only (evidence directory
    `r1-rig-final`), not a CI run.** Build: clean on MSVC 19.44 (rc 0, no errors). Warnings, attributed to the files:
    `spark_mechanism.hpp` C4100 (pre-existing); `test_spark_mechanism.cpp` C4996 for `getenv` at four sites (three
    pre-existing and one new, from the `skip_or_fail_registry` helper); `main.cpp` C4996 and C4505 (not in this branch's
    diff); none from `spark_registry.cpp` or `agent.cpp`.
    Results. `[7877]` elevated: 39 of 39 pass, 1197 assertions, 40 s; 40 of 40 sequential repeats pass (each 39 cases
    and 1197 assertions). The previous tip `a0982195db` had 1 failure in 40 repeats, at the HKCR 'deleted settles onto
    the machine key' case; the root cause was never reproduced, so the test-side fix of this tip (waiting for the
    committed name instead of the engine's last coverage report) is a HYPOTHESIS, and no failure in 40 runs on this tip
    is consistent with it and does not prove it. `[spark][mechanism][windows]`: 183 cases, 3638 assertions, all pass,
    133 s. Elevated with `YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS=1`: 39 of 39. Under `runas /trustlevel:0x20000`
    (Administrators deny-only): 37 pass and 2 skip (the HKCR pair); with the env var the same token gives 37 pass and 2
    fail (the HKCR pair, with the stated reason), so the require guard is shown to bite. Under LocalSystem (a one-shot
    scheduled task): 37 pass and 2 skip (the HKCR pair, reason 'HKCU is the .DEFAULT hive under LocalSystem'), and the
    link case RAN and passed (1.77 s), so the changed link target has now run on Windows under that token.
    ASan (the MSVC AddressSanitizer build), `[7877]`: 20 of 20 pass, 0 AddressSanitizer reports, all 39 cases, this tip.
    Contention: 8 below-normal spinner processes, `[7877]` three times, 3 of 3 pass, no measurable slowdown (41 s each)
    on an 8-core, 16-thread box; a weak stress, not a loaded CI runner. Red proofs on the box (a temporary edit,
    reverted, rebuilt, and green again at 39 of 39, 1197 assertions): disabling the fire-converted verification retry
    reddens 3 cases (5 assertions: two delete-race cases, where `commit_capture_retry >= 1` read 0, and the
    fire-converted case in its accessible and deny-ACE variants); making `confirm_commit` ignore the interval reddens 1
    case (the interval-0 case, 2 assertions). Hygiene: the box worktree was clean at `187a56bc75` and no `yuzu_test_`
    key remained (one leaked by the session's own mid-run kill of an aborted earlier chain was deleted by hand).
    Shard B, measured once and standalone: the Windows shard B filter, taken from the meson introspection, was run alone
    (not through the meson test runner): 894 cases, 893 pass and 1 skip (the U7b log-file case, not a `[7877]` case),
    89222 assertions, 159 s wall against its 240 s timeout (66%). `[7877]` is 39 cases and 40.5 s of that, so shard B
    without it is about 118 s. `[7877]` therefore pushes shard B past the 50% (120 s) budget stated in
    `tests/meson.build` and `docs/testing/unit-test-conventions.md`. This is a standalone figure; CI runs the shards
    3-wide, so a CI wall time may differ and is not measured. Shard B budget, RESOLVED 2026-11-26 (Dave, governance Gate 7): the `[7877]` cases move to shard A (commit
    `689215c1bd`, tag `7877` added to `agent_shard_a_tags` in `tests/meson.build`). Post-move rig run at that commit
    (author-reported, one box: the weecolin rig, Windows build 26100, elevated, raw logs local only, not a CI run).
    The partition checker passes: 3 agent shards, 7429 cases, an exact partition (A 1015, B 855, C 5559), all 39
    `[7877]` cases in A and none in B or C. Each shard run alone: A 140 s (1015 cases; 58% of its 240 s timeout; over
    the 50% half-budget of 120 s; `[7877]` is 40.5 s of A's 139.7 s case sum, so A was about 99 s before), B 122 s
    (855 cases; 51% of 240 s, on the 120 s line; 118.5 s case sum, against 159 s with `[7877]`), C 353 s (5559
    cases; 74% of its 480 s timeout; over its 240 s half-budget as the known deliberate #7135 / #7177 exception, and
    longer than the roughly 222 s recorded in the `tests/meson.build` comments, which was not investigated). Run
    3-wide with `meson test --suite agent-shard`, twice: B 118.5 s, A 140.0 s, C 351.0 s (total wall 352 s) and B
    118.5 s, A 139.5 s, C 346.7 s (total wall 347 s), all passing, with no measurable slowdown from running 3-wide
    on this 16-thread box. So shard A is now over the half-budget and shard B is on the line; both are under
    `flake-retry.py`'s 80% mark (192 s). A dedicated shard for the `[7877]` cases is the follow-up (an issue is filed
    when the item 31 PR opens). The 3-wide figures are one box, not a CI runner pool.
    NOT run, or unmeasured at this tip (the meson-level concurrent 3-shard run was done later, at `689215c1bd`, above): the full agent suite on this tip; Windows builds
    before 26100 (X1); a real non-administrator account; the CI runner's own token; a profile unload against the
    mechanism. Two further records from the final delta reviews. (1) A CI runner that ran as LocalSystem would skip the
    two HKCR cases even with `YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS=1` (a premise mismatch, deliberately not routed
    through the require guard); today only #7637 prevents that runner configuration, and the two HKCR cases, and
    therefore the flake fix they carry, are not exercised under SYSTEM. (2) INFO: in the delete-race loop
    `rearm_committed` can still pass on a stray late commit of an earlier change; the window is narrow.
    **Governance review and the fixes after it (#7836).** A scoped `/governance` run (range `da67bf0371..5731eb0632`, ten
    governance agents; happy-path, compliance-officer and enterprise-readiness were omitted by the caller, and the chaos
    plan was written, not executed) was NOT a pass: it raised 43 findings (REG-01 to REG-43), four of them blocking-provisional
    (REG-01, REG-02, REG-03 and the test-side REG-07) and one owner-accepted row (REG-04). REG-01, REG-02 and REG-04 are
    ACCEPTED residuals (owner Dave, no independent adjudicator; deferred to #7877, see the residuals above; as of
    2026-11-25 REG-04, item 31, is detected at the sampling bound by R1 when the opt-in check is enabled, and its
    rename-away-and-back case remains, see the dated R1 note above); REG-03 is
    adjudicated separately. Four commits follow `5731eb0632`: a test commit (`96882cae88`, whole-repo tree `6086bb292f87b1e7633c3fdbd25590180704c618`; REG-07: the
    `ProbeGate` hook of the Registry cases now owns its state by value) and three documentation and comment commits (`9c04408b6a`, `1beb84467e`, `b330b7c60a`; no behaviour
    change: `git diff -U0` over `spark_registry.cpp` and `spark_mechanism.hpp` shows comment lines only). **Rig run of the final
    bytes** (author-reported, weecolin Windows rig, not a CI run; md5 `499383dc23c13432a92e2137bc6506a8` for
    `test_spark_mechanism.cpp`, `8b9507c896a2dbc9b5b48548a8b6a106` for `spark_registry.cpp`, `d5edb42d65297f641c0912fab06c2c72`
    for `spark_mechanism.hpp`; the figures of the Runs paragraph above are for the earlier bytes): `[mechanism]` 198 cases
    (5851 assertions), `[5719]` 73 (2271) and `[4415prA]` 105 (3544) green; `[known-gap-5719]` matches no case; the
    `Registry spark (real mechanism): *` pattern 30 cases (749 assertions) green; each of the six Registry cases of this change
    20 of 20 green, and 50 of 50 green with one busy-loop process per logical core (16); MSVC AddressSanitizer build of the
    same bytes (same flags as above): the Registry pattern 3 times and `[5719]` green, no AddressSanitizer report. The
    `ProbeGate` change is verified by code reading plus that AddressSanitizer run, not by a mutation (restoring a by-reference
    capture does not give a red test, because the destructor's bounded wait keeps the gate alive in every normal run). Not
    re-run for the final bytes: the File pattern, the seven mutations, the Linux build and suites. Commit `1beb84467e`
    then changed seven lines of comment in `spark_registry.cpp` (the Faulted-window residual; md5
    `08542dfb794b1b0072a3d157e8a11de6` at `1beb84467e`, recomputed with `git show 1beb84467e:agents/core/src/spark_registry.cpp | md5sum`)
    and no code line, so it was not re-run; the rig-run md5 `8b9507c8...` above is the `9c04408b6a` blob.
    `b330b7c60a` changed three more comment lines in `spark_registry.cpp` (md5 `c9a84156f7b9c2c517b37bed9f067f55` at
    `b330b7c60a`, recomputed with `git show b330b7c60a:agents/core/src/spark_registry.cpp | md5sum`): every change to
    `spark_registry.cpp` after `5731eb0632` is comment-only and was not re-run, and the rig-run bytes remain those of
    `9c04408b6a`. The commit after `b330b7c60a` changes documentation and comments only.
    **Registry verification default-off (REG-15-I2), rig bytes and runs.** Rig bytes (author-reported, weecolin Windows rig, not a
    CI run, logs not committed): the commits `f4df321a9e` (production; whole-repo tree `2c55212c7e10506ebb81f30150d1c808e02ba4ac`) and
    `1bdae636ab` (tests; tree `ca52b7b64fcd326dfd2111d3e22c5469f9515780`); md5 `5c6f1729417bc54093519b29c2f4a277` for
    `test_spark_mechanism.cpp`, `a3e352b2830c5ab3912dcf13eafd51e4` for `spark_registry.cpp`, `f9d4e44e897d1b749a13c2528f764141`
    for `spark_mechanism.hpp`, `ad55e31477b10f1a576c0ed1f134b862` for `agent.cpp`, `37136dc381f338541931c867f601fdd2` for `main.cpp`
    and `c9c95d473e9e5fdeb8db143195721176` for `agent.hpp`. Normal build: `[mechanism]` 201 cases (5910 assertions), `[5719]` 76 (2332) and `[4415prA]`
    105 (3544) green (before 198, 73, 105); `[known-gap-5719]` matches no case; the `Registry spark (real mechanism): *` pattern 32
    cases (795 assertions) and the `File spark (real mechanism): *` pattern 54 cases (1687) green once; each of the eight Registry
    cases 20 of 20 green, and 50 of 50 green with one busy-loop process per logical core (16). MSVC AddressSanitizer build of the same bytes
    (same flags as above): the Registry pattern 3 times (32 cases each), `[5719]` 76, `[mechanism]` 201 and the File pattern (54) green,
    no AddressSanitizer report in any run. Linux debug: `[mechanism]` 63 cases (3541 assertions), `[5719]` 44 (1276) and `[4415prA]`
    105 (3544) green; the full agent suite on Linux showed 1 to 3 failures that differed between two runs under load
    (the `[4415prA]` CH-7 case, a content-distribution fixture lookup) and pass when run alone (`[4415prA]` 105 cases, the content
    distribution cases 15), so they are load-dependent and not caused by this change, which touches neither. **Mutations** (each
    built from the restored source, 3 runs per case, restored md5 equal to the committed one): putting the compiled default back to
    5 s in the constructor turned the default-off case red 3 of 3 (the other cases stayed green, as they pass their own
    interval); removing the `count() > 0` guard at the sweeper's stage step turned the default-off case red 3 of 3 (it was not
    asserted that the wake guard in `next_wake_locked` alone prevents a spin: that guard was not mutated); not counting
    `verify_launched` turned the default-off case (its positive control) and the opt-in case red; ignoring the constructor's seed
    turned the opt-in case red 3 of 3; removing the clamp's floor turned the Linux clamp case red. The default-off case holds for 6.5 s on
    purpose: with a 1 s window the 5 s default mutation could not go red. Not observed or asserted by any of this: Security-log behaviour
    (event 4656 counts, eviction on a key with an auditing SACL); the tests count open attempts through the probe hook only. Not run: a Windows
    service restart with the value set (persistence on a service is NOT verified), any TSan run, any macOS build.
    **Registry verification, final batch (boot log, `path_verify_ms`, default-chain tripwire, stall fence), rig bytes and runs.** Rig bytes (author-reported, weecolin Windows rig, not a CI run, logs not committed): the commits `0f98b85990` (production and header; whole-repo tree `c5f1fc3b42864715975f4c0f9c039448b9376c61`), `81b458717e` (tests; tree `2a77fd740a0f1af11d5d13a9261c15f29bc4dff6`) and `c2e1751015` (test fix; tree `606f3fbb3f8a079b7309394ddf8ff277baadf504`); md5 `0a07e58cae3693a033d5e0fa0c918a3d` for `test_spark_mechanism.cpp`, `6d46ad00f87c955406619bfeb3458f5a` for `spark_registry.cpp`, `cf2a85f1cc0f998de47740aed90c8f0f` for `spark_mechanism.hpp`, `6970b75feaf01df01a8dc3f3a61274f7` for `agent.cpp`, `37136dc381f338541931c867f601fdd2` for `main.cpp` and `c9c95d473e9e5fdeb8db143195721176` for `agent.hpp`, identical in the normal and the AddressSanitizer trees. The first run of the default-off case with a sweeper-pass fence that waited for two passes after one nudge FAILED on the rig (with the verification off the sweeper has no deadline to wake for, so one nudge is one pass); `c2e1751015` nudges twice instead. Normal build: `[mechanism]` 202 cases (5919 assertions), `[5719]` 77 (2339) and `[4415prA]` 105 (3544) green (before 201, 76, 105); `[known-gap-5719]` matches no case; the `Registry spark (real mechanism): *` pattern 32 cases (800 assertions) and the `File spark (real mechanism): *` pattern 54 cases (1689) green once; each of the eight Registry cases 20 of 20 green, and 50 of 50 green with one busy-loop process per logical core (16). MSVC AddressSanitizer build of the same bytes (same flags as above): the Registry pattern 3 times (32 cases each), `[5719]` 77, `[mechanism]` 202 and the File pattern (54) green, no AddressSanitizer report in any run. Linux debug: `[mechanism]` 64 cases (3543 assertions), `[5719]` 45 (1278) and `[4415prA]` 105 (3544) green. **Mutations** (each built from the restored source, 3 runs per case, restored md5 equal to the committed one): putting the compiled default back to 5 s in the constructor turned the default-off case red 3 of 3 (the other cases stayed green); removing the `count() > 0` guard at the sweeper's stage step turned it red 3 of 3; changing the `Config` field default to 5 turned the new cross-platform `Config` case red (Linux build); changing `main.cpp`'s `->default_val(0)` to 5 turned the lexical tripwire red. Not observed or asserted: Security-log behaviour; not run: a Windows service restart with the value set, any TSan run, any macOS build. The Registry cases add about 15 s of serial time to agent shard B on Windows (unmeasured in CI).
- **Follow-ups (filed after #5497 merged: FU-1 is #5504; FU-2 to FU-5 are #5505; FU-6 and FU-7 are #5506; FU-8 and FU-9 are #5507).** (1) FU-1: measure the held-hold
  push rate and the endpoint journal eviction during a held period (a flip
  precondition, ruled MET with stated limits, owner ruling 2026-12-13, see AC-1). (2) FU-2: hang a full class quota of compensations, then
  re-push, and confirm releasing one slot restores admission in one pass. (3) FU-3: a
  pre-lock hook seam so the AC-4 window can be tested. **Not wanted as stated now that AC-4 is
  obsolete**: the window only mattered to the deleted waiver and a misread across it changes
  nothing observable; drop it unless a test of the eligible-vs-compensation-pending
  classification across that window is wanted for its own sake. (4) FU-4: measure the unarmed
  interval of a same-rule re-push on a compensating head (AC-5). (5) FU-5: server tag
  trust under a scrape during `recompute_metrics`, a restart herd of held agents,
  forged and malformed values, and mixed agent versions. (6) FU-6: commented alert
  templates for the two age gauges and the compensation count (needs fleet data; routes
  to `sre`). (7) FU-7: a count companion gauge for the MAX age gauges (agents holding), so
  "absent after a value" can be told apart from evicted, recovered or never held.
  (8) FU-8: a constexpr row-table refactor of the heartbeat emit blocks. (9) FU-9: a sparse
  fault-count heartbeat tag for the agent's Guardian emit groups (each group logs its
  first failure and every 100th, but ships no metric, so a persistent fault is visible
  only in the agent log). The same follow-up covers two related items. First, a per-group
  counter reset or recovery log on a clean tick: the per-group counters are never reset
  while the heartbeat loop runs (they restart only on reconnect), so after a group's first
  logged failure a returning transient fault stays silent until its 100th cumulative
  failure, which is up to about 50 minutes at a 30 s heartbeat (100 x 30 s; an estimate
  of the worst case, not a measurement). Second, cosmetic warn-text issues: the
  group message and the appended failure-count text read as two parenthesised phrases in
  a row, and the "was"/"were" wording differs between groups. No production code changes
  with this entry.
- **Follow-ups added by the #5459 option D governance run (FU-12 is #5547; FU-13 is tracked on #5504; FU-14 is #5548; FU-15 is #5549; FU-16 is #5550; FU-17 is #5551).** FU-10: a test of what a forced Reapply during a hung same-type mechanism call
  does to a healthy same-type sibling and of the outcome AC-16 states (a flip
  precondition). Covered by `[5459fu10]`, rewritten for #4415 (the sibling is now left alone
  instead of withdrawn); what it asserts is listed under AC-16, and the
  journal-eviction measurement (FU-1), which no test covers, was ruled MET with stated
  limits (owner ruling 2026-12-13, see AC-1). FU-11: a
  test that a subscription armed late (a wedged arm whose late
  success is adopted) stays live across the next identical push and the following
  acknowledgment (a flip precondition). Now covered by `[5459fu11]`, on a fake mechanism: with
  the valve budget unspent, an identical push between the adoption and the next maintenance
  tick is suppressed (the same application survives, no new `watch()`, no `unwatch()`, the
  subscription stays live); the following ticks acknowledge on the original subscription;
  and an identical push after the acknowledgment is a real Reapply (the detach epoch moves)
  that, since #4415, leaves the healthy rule alone: exactly one live subscription for the right
  key from the ORIGINAL `watch()` (one `watch()` call and no `unwatch()` in all), with the
  generation still acknowledged and durably stored (before #4415 it was torn down and
  re-armed, two `watch()` calls and one `unwatch()`). The valve-spent case of the same
  push is `[5459valve]`'s. Not measured on a real Service mechanism for this sequence (the held-hold and acknowledgment path); the skip itself was measured on real Service, File and Registry mechanisms, see flip precondition (c) under AC-18. FU-12 (#5547): the delta-omission obligation loss (AC-11), addressed by #5547: a partial
  push that omits a still-unresolved rule now has its unresolved outcome carried into the new
  application (see AC-11 for what that guarantees and does not, including the same-generation case
  the heartbeat reconcile does not retry). FU-13 (tracked on #5504, design input posted as a comment: https://github.com/DevNullLtd/Yuzu/issues/5504#issuecomment-6034180683; #5504's third acceptance criterion asked for the per-agent back-off decision, taken 2026-12-12: #5612 after the flip): an
  escalating server back-off for held agents (AC-1), reset on policy change, weighed
  against the delay it adds to the re-arm after a late failure. FU-14 (#5548): the AC-15
  avoidable Reapply (a wedge adopted or settled before the agent has retained it): retain such
  entries so that adoption costs no teardown. FU-15 (#5549): the AC-17 flip-time documentation sweep
  (a flip precondition): the flip PR sweeps the listed time-bound statements and adds its own
  `upgrading.md` "Behaviour change" entry. FU-16 (#5550; recorded in the governance
  ledger as a flip-gate precondition, finding SAFE-1): a test that races `decide_retry()` and
  `drain_locked()` against a real late completion or compensation pop, worth a ThreadSanitizer
  run. FU-17 (#5551; ledger findings QE-GAP-1 and the remainder of QE-GAP-2): a
  `stop()` test with an unreleased wedge, and a test of a persist failure at the
  Recovered-to-ack step itself (`[5459kv]` covers the persist failure only in part).

## 4. #2340 scenario contract

Canonical home for this contract as of this PR - a local (uncommitted) delivery-plan draft
(Sol draft + Fable corrections, 2026-08-31/09-01) is now superseded by this section and can be
discarded once this doc lands.

**Veto semantics (ruled 2026-09-01; recorded Dave, 2026-09-02, #2340 comment)**: CH-11 vetoes **alert-enablement only, not the flip**.
The flip gates on CH-2 + CH-5-PROM + CH-5-UAT only. CH-11, its 500-agent rig requirement, and
#2336 (per-agent attribution axis) move to the post-flip P11 lane (§7). This resolves the
ambiguity the delivery-plan draft flagged: Sol's original reading ("the flip may proceed only
after the veto scenarios pass," all three) would have transitively gated the flip on #2336 -
weeks of prerequisite work. The issue's own veto sentence is alert-scoped ("if any fails, the
alert group stays commented out and the counters stay monitor-only"), the rules file's own
REASON 2 already plans for loss alerts staying disabled post-flip pending #2336, and
`docs/guardian-c0-thread-reloc-design.md` item 7 singles out CH-5-UAT alone as "the flip's
genuine go/no-go." Against: the issue's own title/body do say "cutover gates" (plural,
unscoped) - genuine internal ambiguity in the source issue, not a clean misreading. This
doc's ruling stands regardless.

**CH-2 verdict (Dave, 2026-09-02, #2340 comment): fires-then-resolves.** The issue's literal wording
("assert zero alerts") reads as inverted against the rule's own design intent.
`YuzuGuardianJournalIntegrityGap`'s doc comment states: "No `for:` clause on purpose - the 90s
staleness window means an agent that reports a loss then dies is visible for less than one
`for:` period" - i.e. the rule is deliberately built to **fire** in exactly CH-2's scenario.
The strongest CH-2 test therefore asserts **both**: (a) the rule fires once while the loss
series is present (proving the no-`for:` design works - a future accidental `for:` addition
should turn this red), and (b) it resolves once the reporting agent goes stale, **while the
underlying loss stays unhealed**. That gap - healthy-looking alert state hiding an unhealed
loss - is the actual characterized defect CH-2 exists to demonstrate, not literal "zero
alerts, ever." This unblocked PR-4 (now merged, see §1/§4 below).

**CH-5-PROM vs CH-5-UAT - same scenario ID, two different documents, two different meanings.
Do not conflate them:**
- **CH-5-PROM** (this doc + PR-4): promtool synthetic time-series proving the currently-shipped
  metric-family set is absent for 7 days, and `YuzuGuardianJournalTelemetryDark` fires within 15
  minutes while nothing else does. **DONE - PR-4 merged as #3858** (2026-09-02T13:00:49Z):
  `tests/prometheus/yuzu-guardian-journal-extracted.test.yml` implements 6 CH-5-PROM cases. The
  actual 7-day-metric-family-absent scenario this bullet describes is case 2 ("reporting dark
  sustained for 7 days stays firing" - `_reporting` modeled present-at-zero for 168h alongside a
  healthy fleet, the rest of the metric-family set absent by omission). Cases 1 ("reporting dark with a
  healthy fleet") and 3 ("reporting dark with zero healthy agents stays quiet") are a related but
  distinct property - the exact `_reporting`-exclusion scoping this doc flagged, exercising the
  two halves of the `yuzu_fleet_guardian_journal_reporting == 0 and on()
  yuzu_fleet_agents_healthy > 0` guard directly. Together the three confirm the "metric-family
  set absent" case does not mis-fire on `_reporting`'s own steady-state 0 reading. Per-case
  discrimination (this doc's original PR-4 scoping note: "mutation-red evidence required, not
  whole-suite") was verified manually at authorship time per the test file's own header comment
  (`:45-58`), not automated in CI - a scope decision, not a gap. CH-2 is also DONE in the same
  PR: cases CH-2a/CH-2b implement the ruled fires-then-resolves verdict (§4 above), plus a CH-2c
  refinement (a never-healing loss fires only within its first 15 minutes, found via adversarial
  review) not anticipated when this doc was first written.
- **CH-5-UAT** (design-doc item 7, `docs/guardian-c0-thread-reloc-design.md`): a live UAT-rig
  load/timing gate holding the journal at its hard ceiling (2000 batches / 64 MiB - resolved
  2026-08-18, not reopened here), measuring live-event latency under KV contention, including a
  forced-blocking sanity stage (`headroom_blocked_seconds` has never fired outside unit tests -
  a 0 reading is ambiguous without this stage). **OPEN: no latency pass/fail threshold is defined
  anywhere** - no percentile, sample-size, or platform-matrix target exists in the design doc or
  any other committed source, despite this being "the flip's genuine go/no-go" per that doc's
  own item 7. Tracked as **#3850** (filed while writing this doc, still OPEN) - the exploratory
  pass below deliberately did not propose a threshold from a 12-30 sample run; this update does
  not resolve #3850.

  **Exploratory pass run (2026-09-04/05, DGRHP - Windows, not BigColin; see §8 for why),
  Sol (`gpt-5.6-sol`) + Fable reviewed, all findings independently re-verified against code
  before being recorded here.** Found the "hold at the hard ceiling" premise above is not
  mechanically achievable under sustained load: `prune_locked_` resets the journal fully to the
  soft cap (1000 batches) every single 120s pass regardless of delivery/sent-label status, so
  occupancy above 1000 can only exist transiently within a single 120s window - the hard ceiling
  (2000/64MiB) is a backstop for a "chronically-failing prune" per its own doc comment, not a
  load-reachable steady state. Reaching it needs a burst (>1000 net-new batches within one
  120s window) or a prune-fail injection; neither was attempted this pass. **The design doc's
  own item 7 wording ("holding the journal at its hard ceiling") needs the same correction** -
  flagged here, not yet fixed in that doc. The achievable organic/moderate-load regime found on
  this rig was ~550-750 batches (~24-27 batches/120s churn ceiling - more parallelism made
  things worse past ~24 lanes, likely a server-side per-client limit).

  A 30-sample stratified latency probe taken in that regime (churn-paused window, fresh agent
  restart, ms-precision via `event_id`'s embedded wall-clock - NOT `updated_at`, which truncates
  to whole seconds before reaching Postgres) measured **6.6-7.0s (mean 6837ms)**. Label this
  **detection-to-server-ingest latency, not stimulus-to-detection**: tracing the registry
  watcher path confirms `event_id`'s embedded timestamp is minted in
  `GuardianSparkRuntime::build_entries()` at evaluation-completion time (post OS-notification
  callback, pre-outbox-enqueue, on the consumer thread per ADR-0021's queued tier) - not the raw
  instant the underlying value changed. The figure most likely reflects the downstream
  outbox/transport/Postgres-write path rather than registry-notification lag, but that was never
  isolated by direct measurement. No pass/fail threshold is proposed from these samples; this
  feeds #3850, it does not resolve it.

  **Two real production defects surfaced, neither flip-blocking on its own but both worth
  folding into flip-readiness review**: (1) `GuardianOutbox` (4096-entry capacity) can stall
  completely when its drain worker's send target is dead - confirmed via a dedicated stall test
  (`pending_` climbed to 4096 and pinned there, `backpressure_drops()` climbed into the tens of
  thousands, and the backlog drained instantly the moment a live stream reopened - a
  head-of-line block, not a capacity fill from cumulative churn, which was separately ruled out).
  Commented on the existing **#2993** (no telemetry consumer for this counter) with this
  real-world reproduction. (2) The stall's root cause was initially attributed to the Heartbeat
  RPC having no client-side deadline (filed **#3989**), but a follow-up isolated repro
  **retracted that causal claim**: a clean server stop/restart detects the dead session and
  recovers within one heartbeat tick regardless of the missing deadline (still worth fixing as
  defensive hygiene, matching `Register`/`ReportInventory`'s convention - correction comment
  posted on #3989). **#2049** (`TryCancel()` not reliably unblocking a transport-stalled
  Subscribe read) is the likelier primary mechanism for the actual stall instead - now two
  independent occurrences on that issue, commented there. Separately, a single global
  `policy_generation` counter means ANY rule mutation anywhere triggers a fleet-wide `full_sync`
  teardown+rearm on every agent's next heartbeat - not only a persistently-failing rule as
  **#2278** originally scoped. Split out as its own sibling issue, **#3990**, since the two are
  different triggers (one-shot burst per mutation vs. a standing retry loop) sharing the same
  root counter - a follow-up on #2278 records the distinction and points there.

Both gate the flip independently; neither substitutes for the other.

**PR sequence for this track** (from the delivery plan): PR-1 (this doc, scenario contract) →
**PR-4 (promtool CH-2 + CH-5-PROM) - DONE, merged as #3858** → the CH-5-UAT driver (Rig A, §8,
still open, blocked on #3850's missing latency threshold) → cutover evidence record (compact
Markdown, hashed/artifact-ID raw data, not raw logs inline).

## 5. Risk-accept register

Every deferred defect below is recorded with a compensating control AND the fields Sol's
review required - detection signal, operator action, owner, milestone, revisit condition -
so "restart acceptable with no fleet" never stands alone as if it were a control by itself.
Where the source material (issues, the delivery plan) does not specify one of these fields,
that is stated explicitly rather than inferred or invented.

**Loaded-host Registry rebuild storm (retained disarm), #5504** (owner ruling 2026-12-12)
- Detection signal: expected to be `yuzu.guardian_arm_failed` non-zero with the generation not
  advancing; not observed on the measurement rig, which had no server.
- Operator action: reduce host load, then push again. Under load a re-push cleared only two mild
  cases; one run with 13 of 500 rules unarmed was not observed further.
- Compensating control: none built. `prefer_spark_` is false in production today; that control
  lapses at the flip this risk is accepted for.
- Owner: Dave (repository owner).
- Milestone: a retained-disarm follow-up issue, not yet filed.
- Revisit trigger: before the first production rule rollout.

**#2469 + #2278 + #2279** (drain death / retry churn / poison head - one package)
- Detection signal: staleness gauges (already live) going stale/alerting.
- Operator action: not specified in source beyond "restart acceptable with no production
  fleet" - read as "operator restarts the affected agent"; not confirmed as a documented
  runbook step.
- Compensating control: staleness gauges live; restart is acceptable **only** because there is
  no production fleet today. **Explicit: the fix must land before ANY production fleet, not
  deferred indefinitely.**
- Owner: not assigned in source material - needs an owner before hardening package 1 starts.
- Milestone: hardening package 1, immediately post-P3.
- Revisit trigger: before alert-enablement AND before any production fleet.
- **Related finding, not itself risk-accepted here (2026-09-04/05, DGRHP exploratory pass,
  §4/§8)**: a single global `policy_generation` counter makes ANY rule mutation fleet-wide
  trigger the same full-teardown/rebuild storm #2278 describes, not only a persistently-failing
  rule - filed as sibling issue **#3990**. Widens how often this package's #2278 half is
  actually exercised in practice; worth re-weighing this row's milestone/priority once #3990 is
  triaged, not assumed unchanged. **A second, distinct compounding finding (2026-09-06,
  criterion 5's own governance review, see §2)**: because a no-`expected`-value hash rule
  captures the CURRENT target content as its baseline on every arm, and `#3990`'s `full_sync`
  re-arms every rule unconditionally on any unrelated mutation (on the Spark path, since #4415, a healthy
  unchanged rule is skipped, AC-18), a genuinely-still-drifted such
  rule can be silently reclassified as compliant with no remediation having happened - filed
  as **#4021**, also not risk-accepted here. See the new **#3990** entry immediately below for
  the ruling-13 diagnostic this package's own milestone re-weighing should be read alongside.

**#3990** (fleet-wide `full_sync` storm on any rule mutation - legacy-vs-spark blackout
diagnostic, ruling-13 on #3850)
- Detection signal: not specified in source; `yuzu_server_guardian_pushes_dispatched_total`
  rate and agent `full_sync=true` log frequency are the closest existing signals, neither
  purpose-built for this.
- Operator action: not specified in source; not established by this diagnostic either - no
  system-side effect was found for a mitigation to target.
- Compensating control: this diagnostic (`docs/spark-rebuild-baselines/
  3990-fullsync-blackout-run.md`), run 2026-09-06/07 on DGRHP, re-run 2026-09-07, clean re-run
  same day. **Corrected THREE times on review before landing here** - first a fabricated
  "pile-up effect" claim (retracted: every `full_sync` actually confirmed to run completed in
  8.3s or less, most under 100ms at the clean cohort; the real cause of the low first-attempt
  sample count was an agent `--log-file` flush-lag interacting with the driver's polling
  timeout), then an overclaimed "reached the pre-registered floor / within margin" framing on
  the first 2026-09-07 re-run (an external review found the driver computed `functional_valid`
  but never gated its sample count on it - confirmed by reading the code; formal outcome
  corrected to INCONCLUSIVE/INVALID BY COHORT DESIGN). **Current, accurate state: a genuine
  pre-registered PASS.** Both defects behind the INCONCLUSIVE outcome were fixed at the source
  (the `functional_valid` wiring, and 5 of 20 service-watch cohort targets swapped for services
  confirmed live and stable, replacing ones confirmed permanently or intermittently Stopped on
  the rig) and the diagnostic re-run clean. Every one of the 16 counted repeats (5+3 legacy,
  5+3 spark) independently satisfies `failed=0` AND functional-validity - the full
  pre-registered rule, not a partial check. Numeric result: Phase B legacy median 70.0ms vs
  spark 127.0ms (threshold 1070.0ms); Phase B2 legacy 86.0ms vs spark 140.0ms (threshold
  1086.0ms) - both within the predeclared non-inferiority margin. Full detail, all three
  corrections, and the raw per-repeat data for every round (`fullsync-blackout-results.jsonl`,
  the clean pass under `label="clean-v2"`) are in the run doc, not restated here. **This
  `clean-v2` PASS was measured on the WAITING attach model** (`origin/dev@65f2938156a19`,
  pre-rung-9c-PR-2) and stands unedited as its own record for that build.
- **R5.7 T2 re-measurement (2026-09-19, rung 9c PR-6 item 2), a SEPARATE, LATER pass under the
  CURRENT NonWaiting attach model** - `origin/dev@f0f07d4d8`-merged branch
  `feat/3990-r57-t2-remeasure`. `clean-v2`'s own Window-B measurand no longer brackets spark's
  arm completion under NonWaiting (T1 no longer waits for every arm), so this round adds an
  epoch-fenced runtime-commit measurand (C = T2_last - T0, `docs/spark-stage2-guardian-consumer-
  design.md` §R5.7) as the headline instead. **Phase B (baseline re-deploy trigger): PASS** -
  legacy C median 74.0ms vs spark 98.0ms (threshold 1074.0ms), 5/5 valid both backends, zero voids
  either side. **Phase B2 (bare rule-create trigger, #3990's own literal shape): FAIL-RELIABILITY** -
  legacy 3/3 valid (C median 66.0ms); spark reached only 2/3 valid across its full 10-attempt
  budget, and one of the remaining 8 attempts (repeat 3) recorded a genuine arm failure
  (`applied=61, failed=1`, one rule, `blackout-file-03`) that this round's own
  `/adversarial-review` (Kimi K3 + Codex Sol, both independently) found had been misclassified
  as an instrument-invalid void by a driver bug (a collection-stage void reason was checked
  before the T1-reported `failed>0` check) - fixed same-session, the committed row's
  classification corrected, and the phase's true verdict is FAIL-RELIABILITY, not the
  INCONCLUSIVE first reported. That arm failure is itself unroot-caused (the rig was
  unreachable by the time the misclassification was found, so the underlying `agent.log`
  error line for `blackout-file-03` could not be pulled) - an open product-level finding,
  filed as [#4607](https://github.com/Tr3kkR/Yuzu/issues/4607), not
  dismissed as instrumentation. Full detail, hypothesis resolution, and raw per-repeat data
  (same `fullsync-blackout-results.jsonl`, `label="t2-v1"`) are in the run doc's own "R5.7 T2
  re-run results" section, not restated here. **Do not read this entry's PASS as reopening or
  superseding the `clean-v2` entry above - they measure different builds under different
  attach models**, and #3990's own Phase B2 shape now has a genuine, unroot-caused reliability
  failure under the current model, not merely a floor miss - a re-run needs the underlying
  arm-failure finding investigated first, not just repeated.
- Owner: not assigned in source material.
- Milestone: not specified. Nothing found by this diagnostic changes this row's own
  #2278/#2469/#2279 package - the two are not shown to be related.
- Revisit trigger: before the PR-5 flip head re-run (CH-5-UAT's own driver, once its threshold
  work lands) - this diagnostic's pass is on one rig, one cohort, two trigger shapes, not fleet
  scale; before this diagnostic's "accepted-neutral" citation is relied upon for a flip decision.
- The pre-registered pass above is mixed evidence for #3990's §5 "accepted-neutral" citation:
  Phase B PASS argues for it, but Phase B2's corrected FAIL-RELIABILITY - a genuine,
  unroot-caused spark arm failure on #3990's own literal reproduction shape, not merely a floor
  miss - argues against treating this diagnostic as settled. Whether "accepted-neutral" still
  holds, and how to word the citation given both results, is Dave's call to make, not a
  conclusion reached by this entry.

**#2815 + #2818 + #2833 + #2839** (teardown UAF-class; #2797's legacy half and #2012/#2011
tracked separately below)
- Detection signal: not specified in source for a production occurrence - the compensating
  control here is chiefly *pre-flip verification* (below), not fleet-side detection. A
  production occurrence would most plausibly surface as an unexplained agent crash/restart
  with no dedicated telemetry pointing at these specifically today.
- Operator action: not specified in source.
- Compensating control: item 9's literal TSan rerun **plus** a per-issue deterministic
  fault-injection scenario matrix (PR-2c, real engineering, not "run TSan and see").
  **THE MATRIX HAS NOW RUN (PR-2c, #3848), AND ALL FOUR WERE CONFIRMED.** None was ruled
  out; the risk acceptance recorded above is superseded per-issue below. TSan turned out
  to be secondary for all four, not only #2818: every one was demonstrated by a
  deterministic seam, and none needed a race to be caught.
- **#2815 - CONFIRMED and FIXED in PR-2c.** The engine had FOUR call sites that resolve a
  raw mechanism pointer under `mu_`, release `mu_`, then call into the mechanism
  (`disarm`, `teardown_arm_race`, `unregister_consumer`, and the live arm path in
  `arm_impl` - the fourth was missed by the original analysis and found in review).
  `stop()` waited on none of them and neither did `~SparkEngine`, so the engine could be
  freed under a parked caller. Demonstrated, not argued: a plain debug build SIGSEGVs, and
  ASan names it `heap-use-after-free ... in SparkEngine::disarm` at the
  `mech_ops_mu_by_type_.at()` dereference. Fixed with a function-scoped lease armed as the
  last statement of the same `mu_` block that resolves the mechanism; `stop()` waits
  BOUNDED and proceeds on expiry (counting a new `teardown_join_timeouts_total`),
  `~SparkEngine` waits UNBOUNDED - the unbounded one is what actually closes the UAF. Note
  the shipped agent was never exposed: F3's `OrphanExitGuard` `hard_exit()`s before
  `~Agent` while any Guardian I/O worker is live. Any other embedder, and every test, was.
- **#2818 - CONFIRMED and FIXED in PR-2d** (`fix/2818-subscription-death-notification`,
  branched off `origin/dev` after PR-2c/#3985 and #3982 had both merged). A second
  consumer that dedups onto a key whose watch is still in flight was handed a success id;
  when that watch failed, `drop_key_locked` erased every subscription on the key and told
  nobody - the engine-level and Guardian-level PIN tests from PR-2c (`test_spark_
  mechanism.cpp`, `test_guardian_engine_spark_reconcile.cpp`) both flip from asserting the
  gap to asserting the fix in this PR.
  - **Fix shape: push, plus a poll backstop.** `SparkEvent` gained `SparkEventKind{Fired,
    Lost, Faulted, Recovered}` plus a per-recipient `subscription_id` and a `detail`
    string. `drop_key_locked`'s sole call site (`arm_impl`'s failed-watch teardown) now
    snapshots every live subscriber before erasing the key and delivers a `Lost` event
    through the SAME Inline/Queued dispatch channel `deliver()` already uses for an
    ordinary fire - no new registration surface, and a defensive `mech->unwatch(key)`
    (verified a safe no-op on all three real mechanisms for a never/partially-registered
    key) closes the orphan-reclamation gap the original issue also named.
    `report_fault`'s existing B1 health-toggle edge got the same treatment
    (`Faulted`/`Recovered`), closing the milder "armed but not watching, and the
    consumer is never told" gap in the same PR, per Dave's scope call (2026-09-06) to
    fold both into one PR rather than split a PR-2e.
  - On the Guardian side: `GuardianSparkRuntime::on_subscription_lost` detaches every
    rule on the dead key as `"errored"` (guardian_outbox.hpp's existing lifecycle
    vocabulary, not `"disarmed"` - the rule didn't withdraw, its enforcement broke),
    staleness-guarded against `PerKey::subscription` so a fresh re-arm racing the async
    notification wins. **No self-heal in this PR** (Dave's call: smaller, safer diff, no
    new blocking-retry policy). **Recovery path, corrected (governance Gate 4
    unhappy-path UP-4 - an earlier version of this row overclaimed "the next
    server-issued PushRules")**: a subscription death is local to the agent and never
    changes the server's policy generation, so `server.cpp`'s heartbeat reconcile gate
    (which re-pushes only when the server's generation has moved past what the agent
    last reported) is NOT triggered by this event on its own. An errored rule recovers
    only via an UNRELATED rule/policy edit bumping the server generation, or an agent
    restart (whose boot re-arm calls `reconcile_rule_locked` unconditionally) - absent
    either, it can sit un-enforced for the deployment's lifetime with no proactive
    operator signal beyond the "errored" audit entry itself and, since #5667, the errored
    census state. Tracked as a pre-PR-5
    hardening candidate (see the risk-accept register addendum below). **Scope residual
    (Gate 5 chaos-injector CH-7):** `Lost` is structurally reachable only from
    `drop_key_locked`'s sole call site - a brand-new key's FIRST watch failing. A
    previously-healthy, already-armed watch that later dies completely (not merely
    faults) has no `Lost` path today; it surfaces only via a sustained `Faulted` if the
    mechanism itself calls `report_fault`, or not at all. Deliberate scope per #2818's
    own text, not a defect - recorded here as an undocumented-until-now residual rather
    than left implicit.
    `on_subscription_faulted` mirrors this for the
    health-toggle edge without touching `keys_`/`rules_` (the key is still armed).
  - **Poll backstop, folded into the same PR** (Dave's call): a full Queued consumer
    channel drops entries under backpressure (`queued_dropped_total`), so a push-only fix
    leaves a residual, probabilistic version of the same silent-death failure. A new
    `ISparkBackend::subscription_health()` (non-pure, default `Healthy` - zero changes to
    any pre-existing test double) plus `GuardianSparkRuntime::revalidate_
    subscriptions()` are wired into `ConvergenceScheduler`'s existing ~5s priority lane
    (no new thread) and report/detach a `Dead` subscription exactly as a delivered `Lost`
    would, whether or not one was ever actually delivered. As shipped it acted on `Dead` only,
    and a missed `Faulted`/`Recovered` toggle was health-reporting-only. Since #4415 that no
    longer holds: a re-push skip must not rest on an event that can be lost, so the same sweep
    also refreshes the runtime's recorded faulted bit from `Faulted`/`Healthy`, and the skip
    asks the backend for the key's health at decision time (AC-18).
  - **Verification**: full `[spark]` suite (plain, TSan `[tsan]`+`[tsan-heavy]`, and real
    ASan against the `x64-linux-asan` instrumented triplet - the stock `x64-linux` tree
    reproduces exactly the phantom protobuf-static-init `use-after-poison` §2 criterion 2
    already documents) all clean, with one exception stated plainly: `test_guardian_
    engine_spark_reconcile.cpp` has a pre-existing, ASan-only flake affecting roughly
    18-29 assertions per run, confirmed present on completely unmodified `origin/dev`
    too. A dedicated re-verification pass (run separately, after this branch had merged
    a further-advanced `origin/dev`) root-caused it precisely: `spark_spec_from_rule()`'s
    Service-type `service_name` param lookup (`guardian_spark_bridge.hpp:146-150`)
    intermittently reads back empty under ASan only (10/10 clean on a plain build, ~1/3
    failure under ASan), reproduces identically on an untouched sibling test, and never
    triggers an actual `ERROR: AddressSanitizer` report across dozens of runs - a
    logic-level race ASan's overhead makes more likely to surface, not memory corruption
    ASan itself would catch. This PR's own new test in that file uses a bare `CHECK` (not
    `spin_until` - an earlier draft of this fix speculatively wrapped it in
    `spin_until`, which only turned a fast flaky failure into a slow one without curing
    it, and was reverted once the real cause was found) and flakes at exactly the same
    rate as its siblings, for the same reason - not a new correctness defect introduced
    by this PR. Filed as **#4067**; not fixed here, out of PR-2d's scope. The `arm_impl`
    alloc-budget test's failed-watch-path literal
    (`test_spark_alloc_budget.cpp`) was re-measured, not guessed, per that file's own
    methodology: 2 -> 6, the four new allocations named in its own updated comment.
  - **Re-verification round (governance Gate 3, cpp-safety): this "Verification"
    paragraph was written before a real BLOCKING finding, and describes the pre-fix
    tree.** cpp-safety found `report_fault()`'s new `deliver()` call reachable from
    `start()`'s pre-start-replay loop while that loop's own `mech_ops_mu_by_type_`
    guard was still held - a self-deadlock class this PR's own audit had covered for
    `arm_impl`'s Lost-delivery path but missed on this pre-existing call site. Fixed by
    scoping the lock to just the staleness-check + `watch_guarded()` call. Confirmed
    empirically, not just by lock-order reasoning: a new regression test genuinely
    hung (killed by a 12s timeout, zero output) with the fix reverted, and passed
    clean with it restored. The full `[spark]` suite (plain/TSan/ASan) was re-run
    against the corrected tree above and remains clean under the same terms.
  - **`PR-2d was NOT gated on PR-2e (#3816) landing`** (already merged as PR #3979
    before this PR started) - confirmed correct in hindsight: #3816 supplied an
    executor-level caller-abandonment signal, #2818 needed an engine-level
    consumer-death notification. Different primitives, different layers, no ordering
    constraint materialized.
- **#2833 - CONFIRMED but DOMINATED; accepted by documentation, no code change.** The
  unwatch-failure counters do increment during shutdown **on the `dirs_`/direct-unwatch
  path** — the ancestor-teardown path (`arm_ancestor()`/`release_ancestor()`'s own
  zombie-drain/throw-containment, #2839 follow-up) has no counter at all: those
  `catch(...)` blocks have no `SparkEngine` frame above them to report a failure to
  (governance Gate 8 cross-platform finding). A `bad_alloc` there is silently dropped
  regardless of shutdown state, not just during it — a narrower, Windows-only,
  ancestor-path-only gap than this row's original scope, disclosed rather than fixed
  here (see the code comment at `arm_ancestor()`'s zombie-drain block).

  On the `dirs_`/direct-unwatch path the counters DO increment, but nothing carries
  them off the box: the agent's heartbeat composer emits NOTHING once `stop_requested_` is set
  (`agent.cpp:2582` / `:3311`) — independently of whichever order the two shutdown
  paths' spark-stop and heartbeat-join calls happen to interleave in, since
  `emit_spark_heartbeat_tags()`'s own `!running` early-return suppresses it too. A
  `spark_heartbeat.hpp` change would be inert on the wire; the gate
  that would have to move is the agent's, and it is deliberate (STOPPED is not FAILED - a
  cleanly-stopping agent must not page on-call). **Operator consequence, and the reason
  this is written down rather than closed silently: shutdown-window increments are
  journal-only (`spdlog::error` at each increment site), never heartbeat-visible, so a
  zero reading for `yuzu.spark_arm_race_unwatch_failures` or
  `yuzu.spark_disarm_unwatch_failures` during a shutdown is NOT evidence that nothing was
  orphaned.** Pinned in PR-2c and disclosed on both counters and on
  `emit_spark_heartbeat_tags` itself.

  **Considered and deferred (governance Gate 6 sre finding O2, PR-2c):** a
  persist-and-report-next-boot alternative — write these counters (plus the new
  `teardown_join_timeouts_total`, #2815) to `kv_` at Guardian stop, the same store
  `GuardianLifecycleJournal` already borrows, and surface them as a
  `yuzu.spark_last_shutdown_*` tag on the FIRST post-restart heartbeat. This would give
  fleet-scale visibility into a recurring dirty-shutdown pattern one boot later, without
  touching the live-shutdown STOPPED-not-FAILED gate at all. Not implemented in PR-2c —
  recorded here as a real, deliberately-not-yet-taken option so "journal-only forever" is
  a decision PR-5's sign-off can revisit, not an unexamined default. Today, absent this,
  the local rotating log file (`main.cpp`'s `rotating_file_sink_mt`) is the only egress
  for these counters, forever, unless a customer's own log-shipping tails it.
- **#2839 - CONFIRMED and FIXED in PR-2c; Windows evidence CAPTURED (corrected 2026-09-04;
  further corrected 2026-09-05/06: ASan-infeasibility claim retracted and real Windows ASan
  evidence verified clean in isolated repro on `dev` HEAD - the CI dispatch itself timed out,
  #4018).** `push_retiring` took the owning `unique_ptr` by
  value and pushed before
  allocating, so a `bad_alloc` destroyed a `DirWatch` whose `ReadDirectoryChangesW` was
  still outstanding. Review found three further gaps beyond the original reorder: the
  gauge-crossing log runs after the transfer and can itself throw, `release_ancestor` is a
  second call site with the identical pattern, and all THREE `stop()` cancel loops
  dereferenced their `unique_ptr` unguarded. All four fixed, with a
  `set_file_retire_fault_hook_for_test` seam to aim the allocation failure. **Verified on
  real Windows hardware (DGRHP, commit `95ca9f8e2`)**: the committed test's own
  discriminating power was checked on real MSVC-compiled code first - an earlier version
  had zero discriminating power (its "still not wedged" follow-up watch collided with the
  first watch's directory key and silently repaired the pre-fix corruption before `stop()`'s
  cancel loop ever ran, so it passed identically whether the fix was present or reverted) -
  then corrected (a genuine sibling directory) and re-verified: a real SIGSEGV
  (`0xC0000005 STATUS_ACCESS_VIOLATION`, in `mech->stop()`) pre-fix, a real clean pass
  post-fix, 4/4 stable.

  **A second Windows-hardware round (DGRHP, 2026-09-05, commit `0cdd6bb2a`) covers the two
  fixes that landed AFTER `95ca9f8e2`**: the zombie-`DirWatch`-reattachment guard in
  `watch()`/`arm_ancestor()` (`1a2855e43`, security-guardian Gate 2) and the
  `release_ancestor()` exception-containment fix (folded into `0cdd6bb2a`, cpp-expert Gate
  3) — both landed with only compile-clean/structural verification on Linux at the time,
  which compliance-officer's Gate 6 review correctly flagged as a stale evidence-scope gap
  (the earlier "4/4 stable" sentence above described `95ca9f8e2` only, not these two later
  commits). Closed the same way as the first round: `spark_file.cpp` reverted to the
  pre-`1a2855e43` parent (`1123ce320f`) with the rest of the tree at HEAD, so the fix's own
  regression tests are the discriminator, not a wholesale old checkout. RED (reverted): the
  `watch()`/`dirs_` test fails at `stats().retiring == 1` (actual 0, the zombie silently
  reattaches); the `arm_ancestor()`/`ancestors_` test fails the same way AND
  `CHECK_NOTHROW(mech->unwatch("k2"))` throws `bad_alloc` uncontained (the
  `release_ancestor()` gap). GREEN (HEAD, `0cdd6bb2a`): both 13/13 and 15/15 assertions
  clean. Each state run twice (8 runs total), zero variance, no crash, no flake — the same
  wedge-idiom determinism the first DGRHP round established (an earlier, un-wedged version
  of these two tests had raced non-deterministically against the mechanism's own worker
  thread, per quality-engineer's Gate 3 finding, independently confirmed 11/11 times on
  this same hardware before the wedge-idiom rewrite). Worktree left at
  `C:/Users/<user>/yuzu-3848-zombie` for reuse.

  **Correction (2026-09-05): the INFEASIBLE claim below is false - retracted.** It was written
  from a one-off scratch build's 1266 `LNK2038` link failures and concluded MSVC ASan could not
  be made to work at all under this toolchain. That conclusion does not hold: a working,
  coverage-limited Windows ASan CI leg has existed and run green since 2026-07-08
  (`.github/workflows/nightly.yml`'s `windows-asan` job). It reuses the standard,
  non-instrumented `x64-windows` vcpkg triplet and passes `-D_DISABLE_STRING_ANNOTATION
  -D_DISABLE_VECTOR_ANNOTATION` - the documented MSVC workaround for exactly the LNK2038 class
  the scratch build hit - and its own header comment records: "spiked 2026-07-08 on DGRHP: full
  agent suite green, zero ASan reports, both with and without this flag pair changing anything
  except making the link succeed." This leg DOES catch heap/stack-buffer-overflow and
  use-after-free - the exact class `#2839`'s defect is (a `DirWatch` UAF while Windows still
  owns an outstanding `ReadDirectoryChangesW`) - so `#2839`'s own test
  (`tests/unit/test_spark_mechanism.cpp`, inside the `_WIN32` section) is already part of
  `yuzu_agent_tests`, the exact binary this job builds and runs, and needed no new wiring. It
  does NOT catch STL container-overflow, because the annotation-disable flags turn that
  checking off globally, not just for the vendored deps - that gap is `#2016`'s separate,
  correctly-deferred, from-source-instrumented-triplet project, and is irrelevant to `#2839`'s
  UAF-class defect. Root cause of the scratch build's failure confirmed directly (its worktree
  was still on disk at `C:/Users/<user>/yuzu-2839-asan-check`, `build-windows-asan-addr`): its
  meson configure log shows `b_sanitize=address` set but **no** `cpp_args` entry at all - the
  `-D_DISABLE_STRING_ANNOTATION -D_DISABLE_VECTOR_ANNOTATION` workaround was simply never
  passed - and its compile log's 1268 `LNK2038` lines (close to, though not identical to, the
  retracted claim's cited 1266 - both are exact counts, not a rounding artifact, and the
  2-line gap is unexplained)
  are all `mismatch detected for 'annotate_string'/'annotate_vector': value '0' doesn't match
  value '1'` - exactly the container-annotation mismatch those flags exist to suppress. Not "a
  different build config" as speculated originally: the one thing that would have fixed it was
  omitted. The recipe's own nightly history independently confirms it links and passes on
  `main`; the real run recorded immediately below confirms it also passes on `dev` HEAD in
  isolation from CI. The CI dispatch's own 240s timeout is a separate, unresolved finding
  recorded below - not attributed here to the recipe itself. Original (retracted) text,
  kept for the record:

  > MSVC `/fsanitize=address` was separately confirmed INFEASIBLE under this repo's current
  > toolchain (a real, general finding, not specific to this PR): an ASan-instrumented build
  > compiles clean but fails to LINK, 1266 `LNK2038` mismatches, because vcpkg's binary-cache
  > grpc/protobuf/abseil aren't ASan-instrumented and no triplet rebuilds them with matching
  > instrumentation - a substantial, separate, not-yet-scoped prerequisite if Windows ASan is
  > ever wanted. So the evidence above is real MSVC-compiled, real-kernel-I/O red/green
  > verification, genuinely NOT ASan proof, described honestly as such.

  **Real Windows ASan evidence for #2839 (2026-09-05/06) - clean pass on `dev` HEAD, after
  a CI-only timeout that does not reproduce in isolation.** The commits, run URL, timings and
  SHAs below are a 2026-09-05/06 point-in-time snapshot - re-verify against current CI history
  before relying on them if reading this much later. Dispatched `nightly.yml` via `workflow_dispatch`
  against `origin/dev`
  HEAD (`1e7a5346c70a3b6d85f6c1924a6fb4858ebb4265`, at/after the required `8355d4cb2b8`):
  <https://github.com/Tr3kkR/Yuzu/actions/runs/33997171977>. This is the **first-ever
  `windows-asan` execution against `dev`**: checking `nightly.yml`'s full run history (143 runs
  via the GitHub API, not just the most recent page) shows only three runs ever targeted `dev` -
  two on 2026-05-15, both before the `windows-asan` job existed (added 2026-07-08, confirmed
  absent from those two runs' job lists) - and this dispatch. So the established "green since
  2026-07-08" history is entirely against `main` (currently `88f9397d355ef18794da3f7d8c7ca1b47ded8742`,
  confirmed still green on the very next regularly-scheduled nightly, 2026-09-06T06:22Z) - it
  proves the disable-macro recipe links and runs clean on `main`'s code, not that `dev`'s
  current, larger HEAD passes under it.

  The job's `Test` step **timed out at 240.16s** (meson's 240s ceiling for this suite, chosen
  per `tests/meson.build`'s own comment on the `agent` suite's `timeout:` (line number drifts;
  search for "is ~8x headroom") as ~8x the plain, non-ASan-instrumented,
  `[tsan-heavy]`-excluded baseline of ~28s - but that 8x is headroom over the PLAIN baseline,
  not the ASan-instrumented one; the DGRHP reruns below put a clean ASan run at ~135-139s on
  dedicated, uncontended hardware, so the real headroom this ceiling gives an ASan run is only
  ~1.7-1.8x even there, not 8x - and the one data point actually observed on the shared,
  contended Wee Tam pool is this same run, which didn't finish inside it at all)
  with `Ok: 0, Fail: 0, Timeout: 1`, so this run gives
  **no** pass/fail signal for `#2839`'s own tests specifically. Downloaded the complete,
  non-truncated `meson-testlog-windows-asan` artifact (`testlog.txt` - meson's own
  `--print-errorlogs` dump shows only the last 100 lines in GitHub's log view; the full artifact
  has the same content, confirming it isn't a truncation artifact) to check whether this is a
  genuine stall or a suite that now legitimately runs past 240s. Correlating the binary's own
  spdlog timestamps against the step's GHA-UTC timestamps (first app log line `23:55:35.988`
  local against the step's `22:55:35.858Z` launch - a clean +1h offset, i.e. the runner's local
  clock, not a divergent one) puts the last captured line
  (`KvStore opened: ...yuzu_test_page-..._367`) at UTC `22:58:34.049`, then **~61.9 seconds of
  complete silence** before the forced kill at `22:59:35.962`. That line is from the `PageRig`
  fixture (`test_guardian_spark_runtime.cpp:412-413`; verified absent from `main` via
  `git show origin/main:tests/unit/test_guardian_spark_runtime.cpp` - the file doesn't exist
  there at all, so this is `dev`-only code, added for item 7 PR-Ag C5 Guardian-outbox-paging).
  This build's Catch2 defaults to `--order rand` (confirmed via `--help`, not assumed) - test
  execution order is reshuffled every run from a fresh seed, so which specific `TEST_CASE` was
  executing could not be identified from CI's log alone; the order-matched repro below pins it
  down: `_366` and `_367` are the two store-opening `PageRig`-fixture `TEST_CASE`s in that
  stretch of the run order (`test_guardian_spark_runtime.cpp`; five silent, non-store-opening
  tests run between them, so "consecutive" means consecutive stores, not consecutive tests) -
  `"page_into_window prunes an expired batch before replaying (boot barrier)"` (line 3534) at
  `_366`, then `"concurrent persist + page + prune + drain do not race (TSan checkpoint,
  QE-1)"` (line 3864, tagged `[tsan][tsan-heavy]`) at `_367`, the last thing CI's log shows.
  Going completely silent for over a minute looked like a stall rather than ordinary slowness,
  but resolving contention-vs-code needed an isolated repro away from the shared, 4-runner-per-box
  Wee Tam pool - including, since order is seed-dependent, one attempt using the SAME seed CI's
  own run printed, so as to run under CI's own order rather than a merely different random one.

  **Isolated repro on dedicated hardware (2026-09-06, DGRHP)**, same commit and recipe as the
  CI job (`--buildtype=debugoptimized -Db_sanitize=address -Dcpp_args="-D_DISABLE_STRING_ANNOTATION
  -D_DISABLE_VECTOR_ANNOTATION"`, `x64-windows` triplet, `ASAN_OPTIONS=halt_on_error=1`),
  `yuzu_agent_tests.exe` run directly with a 20-minute cap instead of meson's 240s one (running
  an ASan-instrumented binary directly, outside `meson test`'s wrapper, needs the MSVC toolchain's
  `bin\Hostx64\x64` dir on `PATH` for `clang_rt.asan_dynamic-x86_64.dll`, in addition to the
  usual `agents\core` DLL-dependency dir).
  First pass, default `--order rand` (a fresh, different seed from CI's): completed cleanly in
  ~139s, exit code 0 - a real result, but a weaker one on its own, since a different random
  shuffle could simply have avoided whatever CI's specific order hit. Second and third passes
  both used `--rng-seed 1414877821` (the exact seed CI's own run printed, `testlog.txt` line 12,
  confirmed echoed back correctly: "Randomness seeded to: 1414877821"), which - per Catch2's
  order mechanism below - means both ran under CI's own order, not just CI's seed value. Second
  pass: also completed cleanly, exit code 0, ~136s (this pass's own output capture was lossy -
  a PowerShell `Register-ObjectEvent`/`BeginOutputReadLine` async stdout capture raced its own
  writer and lost most lines - so only the exit code and a handful of surviving lines are from
  this run specifically). Third pass, same seed again,
  this time with a synchronous `*>` redirect to get a complete, correctly-ordered capture: **also
  completed cleanly, ~135s, exit code 0** ("All tests passed (52387 assertions in 2636 test
  cases)") - and this complete capture is what lets the order match be checked directly rather
  than assumed.
  Verified Catch2 v3.13.0's `--order rand` mechanism from its own source
  (`src/catch2/internal/catch_test_case_registry_impl.cpp` + `catch_test_case_info_hasher.cpp`,
  tag `v3.13.0`): it computes an FNV-1a hash of each test's `name` + `className` + tags XORed
  with the seed, then sorts by that hash - registration order and cross-TU link order play no
  role except as an exact-hash-collision tie-break - so an identical set of registered tests
  (same commit, same recipe here) plus an identical seed should deterministically produce an
  identical order. Confirmed this empirically too, not just by trusting the mechanism: diffed
  this third pass's complete `KvStore opened: ...` sequence against CI's `testlog.txt`,
  normalizing away the per-process PID and the SYSTEM-vs-`daver` temp-dir username. **All 242 of
  CI's opens match, in the same order, with the same fixture-type-and-counter value at every
  position** - not a sample, the full set. Both start identically too: `SparkEngine stopped` x2,
  the same `Trigger 'does-not-exist' not found` warning, then `KvStore opened` for
  `guardian_reconcile` at global counter `_1`. **This is the same test order as CI's run, not
  merely the same seed value.**

  Past CI's last logged event is where the two runs diverge. CI went silent for the ~61.9s
  described above and was killed at the 240s timeout. DGRHP's order-matched third pass shows
  what ran in that exact window, and got through all of it in ~136ms with no delay: the `_367`
  test itself - `"concurrent persist + page + prune + drain do not race (TSan checkpoint,
  QE-1)"` - is the most obvious candidate on its own description alone (a multi-threaded
  concurrency stress test, explicitly a TSan checkpoint, running on a box shared 4-ways with
  other CI jobs competing for the same CPUs is a plausible place for contention to bite even
  though it finished instantly here). After it, before the next KvStore opens at `_369` at
  `12:18:32.399` (~136ms after `_367` at `12:18:32.263`), the log shows a trigger
  register/unregister, a `disk_actions` plugin load, a `SparkEngine` file-watch arm/fault/recover/
  stop cycle, a `sync: software_licensing` HMAC-persist warning, a skipped `http_client`
  descriptor test (DLL not present in this build), and a `TriggerEngine` start/stop - lower on
  suspicion than the concurrency test but not ruled out, since which of these actually stalled on
  Wee Tam cannot be determined from CI's log, which recorded nothing after `_367`. The whole
  suite finished clean roughly 12s after `_367` (`_367` at `12:18:32.263`, last KvStore `_417` at
  `12:18:44.326`; total wall time for the full 2636-case run was ~135s end to end). This narrows
  CI's silent window to a named `TEST_CASE` and a short, named list of what follows it, rather
  than leaving it at an unidentified "position 367."

  **Conclusion: running the SAME test order as CI's own run, on dedicated hardware, sails
  straight through the exact point CI stalled at, with no slowdown. This does NOT resolve #4018
  - it stays open, and neither it nor #4019 blocks #2839** (see the closing summary below for
  the full statement of that). This is materially
  stronger than "a different random order also passed" - it rules out the possibility that
  DGRHP's clean runs just got lucky with an order that happened to avoid whatever CI's order hit,
  since this run used CI's own order and still didn't hit anything. It does not identify what
  Wee Tam-specific factor caused the 240s timeout (contention from the shared 4-runner pool is
  the leading candidate given CLAUDE.md's documented always-shared-box architecture - both
  self-hosted CI pools run 4 runner agents as one shared OS identity on one box - and the
  concurrency-stress-test candidate named above, but it wasn't directly observed - no process
  inventory was captured on Wee Tam at the time), and a single clean pass under CI's order
  cannot rule out a rare intermittent race independent of environment; this dispatch is also the
  FIRST-EVER `windows-asan` execution against `dev` (established above), so there is no
  recurrence-rate data yet to say whether this was a one-off or something that fails on some
  fraction of future `dev` runs. But three clean runs on
  the same commit and recipe - one under a different random order, two under CI's own seed and
  therefore CI's own order (the third of the three confirmed by a complete capture matching all
  242 of CI's opens) - is strong evidence against a reliably-reproducing, order-dependent
  code-level hang, and is the practical limit of what an isolated repro without Wee Tam's own
  process-level telemetry can establish.

  The same dispatch's Linux `sanitize-asan` and `sanitize-tsan` legs also failed, but this is a
  separate finding, not corroboration of the above: both failed in the SAME two files
  (`test_guardian_engine_spark_reconcile.cpp`, `test_subprocess_runner.cpp`; not
  `test_guardian_spark_runtime.cpp`/`PageRig`) with the SAME assertion lines under both
  independent sanitizers - a deterministic signature, not sanitizer flakiness - but neither
  file is `[tsan-heavy]`-tagged and `ci.yml`'s plain (non-sanitizer) build was green at this
  exact commit, so these are real but narrower in scope: something specific to running under
  sanitizer instrumentation (e.g. `test_subprocess_runner.cpp`'s `run_bounded_subprocess` case
  got `termination_reason == 4` where `exited (0)` was expected - a spawned child behaving
  differently, or being killed, under instrumentation). A deterministic cross-sanitizer failure
  is at least as consistent with a genuine defect the plain build's coverage happens to miss as
  with instrumentation-only fragility - #4019 does not presume which, and root
  causing it is exactly what that issue is for. Not a `dev` merge regression and not
  the same failure as today's `main` nightly's unrelated Linux ASan failure (a `server`-binary
  test, different file, different exit code). Filed as **#4019**, separate from `#2839`
  and from the Windows finding above (filed as **#4018**). (A concurrent, unrelated macOS runner-inventory drift,
  `#2301`, also surfaced while checking CI history and is noted only to rule it out - it does
  not touch Wee Tam or Big Tam.)

  `#2839`'s specific tests now pass clean under real Windows ASan on `dev` HEAD (three DGRHP
  isolated runs above, two under CI's own seed/order, one confirmed by a complete 242-open
  capture match). The "genuinely NOT ASan proof" caveat from the original claim no longer
  applies. What caused the specific CI timeout
  remains unidentified but narrowed to a named `TEST_CASE` - `"concurrent persist + page + prune
  + drain do not race (TSan checkpoint, QE-1)"`, the test whose `KvStore` open was CI's last
  logged line - and a short, named list of what runs immediately after it (leading theory for
  the environment factor: Wee Tam pool contention, not directly observed) - filed as **#4018**,
  as is the separate Linux sanitizer-environment finding whose own root cause (genuine defect
  vs. instrumentation artifact) is undetermined (**#4019**) - neither is a `#2839` blocker, and
  neither is resolved by anything in this entry: this dispatch is the first-ever `windows-asan`
  run against `dev`, so recurrence rate is unknown, and this ASan coverage - real, but limited
  to heap/stack-overflow and UAF, not STL container-overflow, and not yet demonstrated to run to
  completion in CI against `dev` even once (it has run green against `main` since 2026-07-08,
  per the retraction above) - is not a complete safety net against future Windows-specific
  defects in this code.
- Owner: not assigned in source material.
- Milestone: PR-2c DONE for #2815 / #2833 / #2839; **PR-2d DONE for #2818**.
- Revisit trigger: fired, and resolved. All four of this row's issues are now fixed or
  accepted-by-documentation.

**PR-2d follow-up hardening (governance Gates 3/4/5/6, filed 2026-09-06)** - findings from
PR-2d's own review, none blocking (all SHOULD; most are OOM/backpressure-only, dormant-
until-flip, or bounded by the ~5s poll backstop - QE-2 below is the one exception, a
test-coverage-only gap), tracked here rather than re-litigated as new #2815-class entries
since they're hardening ON TOP OF an already-correct #2818 fix, not a defect in it:
- **#4051** (P1) - the dedup-race window named in `revalidate_subscriptions()`'s own doc
  comment: a Lost notification can be discarded as stale by `on_subscription_lost`'s
  staleness guard if it's processed before the sibling arm's own commit lands, stranding
  a dead subscription for up to the poll backstop's ~5s cadence instead of catching it
  instantly. Needs a new pre-commit test seam to reproduce deterministically - real but
  small design work, not rushed into PR-2d.
- **#4052** (P2) - `revalidate_subscriptions()`'s sweep has no per-key throw isolation
  (`firewalled_sweep` aborts the WHOLE pass on one key's throw) and a `bad_alloc` mid-
  detach can strand a `keys_` row with no self-heal path. Both require allocation
  failure to trigger.
- **#4053** (P2) - `guardian_outbox`'s `enqueue_all` all-or-nothing semantics can drop an
  entire multi-rule Health batch under backpressure, with larger fan-out (more rules
  sharing a key) making total loss MORE likely exactly when blast radius is biggest.
- **QE-2 (quality-engineer Gate 3), non-gating, tracked here rather than filed standalone** -
  `on_subscription_faulted`'s `OutboxEntry` content (`rule_id`, `generation`, `healthy`,
  `detail`) has no direct Guardian-layer test; only the engine-level Faulted/Recovered
  delivery is covered. Health-only path, no state-machine risk, bounded blast radius -
  a genuine but small coverage gap, worth closing alongside any future work that already
  touches `guardian_spark_runtime.cpp` rather than its own PR.
- **C-1 (PR-2d follow-up; RESOLVED 2026-10-11 by #5667, kept for history).** Folded here
  rather than filed standalone (consistency-auditor, dormant-until-flip, PRE-PR-5 GATING).
  `server/core/src/guaranteed_state_store.cpp`'s `event_state_from_type` did not recognize
  the new `guard.errored` wire event (it fell through to "no census change", identically to
  the pre-existing `armed`/`disarmed` events). A rule detached as errored kept showing its
  LAST PRIOR compliance verdict (e.g. "compliant") on the dashboard/REST census even though
  it was no longer armed or evaluated - a real, customer-visible staleness gap once
  `prefer_spark_` flips, though inert today. It was not filed as its own issue
  (chaos-injector's recommendation): it lands squarely on the Guardian routed-concern row
  (`security-guardian` + `docs-writer` trigger on any `guaranteed_state*` change)
  regardless of when it was picked up, and belongs with this doc's own pre-PR-5 checklist
  rather than a freestanding ticket that could drift out of sync with it. It had to be
  resolved (or explicitly re-risk-accepted) before the PR-6 sign-off, so it was added to
  this doc's own gating surface, not merely noted.
  **Resolution (#5667):** `event_state_from_type` now maps `guard.errored` to the census
  state "errored" (one added line in the map, alongside `remediation.failed` and
  `guard.unhealthy`); this specific gap no longer needs a risk-accept; the residuals at the end of this bullet
  do. Deliberately unchanged:
  `guard.disarmed`, `guard.armed` and `guard.healthy` still produce no census change;
  `rule_activity`'s `unhealthy` 7-day column, which counts `event_type = 'guard.unhealthy'`
  only, so a `guard.errored`-sourced errored row shows in the census but adds nothing to
  that column; and the events-feed chip class (`event_type_class`), which still renders
  `guard.errored` as generic. `guard.errored` remains dormant until `prefer_spark` ships.
  RESOLVED means the state mapping and its tests are done; it is not "DONE with no
  residual". Residuals to resolve or risk-accept before PR-6 sign-off (the Sign-off row's gate; the
  "pre-PR-5" tags elsewhere in this section are the original tag, kept for history): (a) on the single-event
  ingest path a Redelivered event repairs a census write that failed (#5690 PR2a-1: the event is
  stored with pending evidence) and otherwise returns before the census write, so mixed-version
  redelivery of an event that was projected never repairs a census row; since #5674 PR1 the census write is in the event transaction under a
  savepoint, a failed write keeps the event and is counted on
  `yuzu_server_guardian_census_proj_failures_total` (so a transient Postgres failure still leaves a detached rule showing its last verdict, now visibly), and a deleted rule's census rows are removed with it; (b)
  recovery after a spark re-arm is by code reading only, with no agent-level detach,
  re-arm, compliant-edge test (#5676); (c) the census orders by a key limited to server receipt plus 300 s (#5690 PR2a-1;
  the text timestamp in `guardian_ingest.cpp` (`ts_to_iso8601`) still feeds the TEXT column only) with ties broken by the
  event INSERT's `ingest_seq`, and flags a refused, tied or unprovable ordering (`order_uncertain`), so clock skew or a same-instant tie across the
  lifecycle and compliance lanes is shown as uncertain and no longer silently leaves a false compliant
  (#5690; the agent now stamps milliseconds, and an agent that predates that stamps whole seconds; live today
  for guard.unhealthy; the agent-side hold, PR #5776, delays each overtake by up to
  H = 1 s and then permits up to N = 64, which does not change the tie rule); (d) closed by #5675: a decommission now removes the device's census rows
  and retires its pending census evidence (the event log and DEX observations stay until retention expires), so
  REST/MCP errored_rules and the dashboard no longer disagree after a decommission; a still-running agent re-creates its
  census at its next census-bearing event, so stop the agent first.
- **Journal-quarantine finding (enterprise-readiness Gate 6) - FOUND AND FIXED IN PR-2d
  ITSELF, not deferred.** `guardian_lifecycle_journal.cpp`'s replay-validation allowlist
  only recognized `"armed"`/`"disarmed"` - the exact same class of gap as C-1 above (C-1's census mapping is resolved by #5667, residuals open), but
  more severe: a `guard.errored` record surviving a crash/restart before it drained live
  would have been silently QUARANTINED as tampered, destroying the very audit record
  #2818 exists to produce, in the exact scenario (durability across a restart) it's meant
  to survive. Fixed by widening the allowlist to include `"errored"`, with a new
  regression test that empirically proved red (the record was genuinely quarantined,
  `records_paged==0`) before the fix and green after. Kept here as a record that this
  class of gap was checked and closed for `"errored"` specifically, not just C-1's
  narrower census-display symptom.
- **Observability gaps (sre Gate 6), PRE-PR-5 GATING, not fixed here** - three related
  findings, none new resource cost, all folded into this checklist rather than filed
  standalone since they're small additions to existing telemetry surfaces, not new
  designs: (1) the new `subscription_lost_total` stat joins the already-known-dark
  `SparkEngineStats` set - `spark_heartbeat.hpp` is untouched by this PR, so nothing
  polls it; **a future "just add the heartbeat tag" fix must also account for the poll
  backstop path**, which calls `on_subscription_lost` directly and never increments this
  counter at all, so a naive fix would under-report exactly the population the backstop
  exists to catch. (2) `revalidate_subscriptions()`'s own tick has no liveness/repair
  telemetry - no counter/log distinguishes "ticked, found nothing" from "ticked, repaired
  N" from "didn't tick" (the nearest signal, `ConvergenceScheduler`'s shared
  `sweep_exceptions_`, is shared across six call sites (the priority sweep counts each throwing key separately, #5718) and can't attribute a throw to
  this sweep specifically). (3) an errored rule has no age/duration gauge, breaking house
  convention (`GuardianJournalAgeStats`'s AGE-gauge pattern, flip item 6/#2364, is the
  established shape for "a single stuck instance is the fleet signal" and has no
  equivalent here) - so a rule stuck errored has no age signal; C-1's census mapping is resolved (#5667), so
  the errored state itself now shows on the `/guardian` overview and in the `errored_rules`
  counts, but item (3) stays open: there is still no age or duration gauge for an errored
  rule. A further gap, pre-flip and tracked in #5674 (sre-1): a census upsert failure was
  only a warn-level log line with no counter. Closed by #5674 PR1: it is now logged at error
  and counted on `yuzu_server_guardian_census_proj_failures_total`; no alert rule ships for the
  counter yet (tracked in #8951).
- **Dormant-claim verifiability (compliance-officer Gate 6), PRE-PR-5 GATING, cross-PR scope** -
  every "dormant while `prefer_spark_=false`" disposition in this row (and elsewhere in
  this doc) rests on a code-reading assertion, not an auditor-checkable per-deployment
  signal. The wire-level tag already exists (`kGuardianBackendTag`/`yuzu.guardian_backend`,
  correctly distinguishing legacy vs. spark enforcement per agent) and is ingested
  server-side into the per-agent `status_tags` map. **Signal now visible (#2240), unattested:** the server now reads
  it (`AgentHealthStore::recompute_metrics` rolls it up as `yuzu_fleet_guardian_backend{os,backend}`)
  and serves it per device as the nullable `guardian_backend` field on `GET /api/v1/devices[/{id}]`,
  `list_agents` and `get_agent_details` (the dashboard intentionally does not show it). The value is the
  agent's own report, not independent verification. No alert rule ships; every reporting agent reading
  `legacy` is the correct reading until `prefer_spark` is enabled. Not specific to #2818 (it was a general
  PR-5-readiness gap), so not filed as its own #2818-scoped issue; recorded here since several of
  this PR's own non-blocking dispositions depend on it.
- **Baseline-persist signal emitted but unread (#4045, F14 precondition): CLOSED by #5605.**
  This was the same shape as the `yuzu.guardian_backend` gap above:
  `yuzu.guardian_baseline_persist_failures` was emitted on the heartbeat (Spark path only,
  cumulative, mixing retryable failures with permanent losses) but no server code read it.
  The server now rolls up that tag and two new ones (`yuzu.guardian_baseline_unpersisted`, the
  current backlog, and `yuzu.guardian_baseline_rebaselined_at_boot`) into fleet gauges, with one
  warning alert, a pin test and promtool cases; the runbook is "Fleet monitoring of baseline
  persistence" in `docs/user-manual/guaranteed-state.md`, and the disposition is in section 3a
  (the F14 precondition on a fleet-visible persist-failure signal). Residuals that stay open:
  the refusal counter has no tag (diagnostic-only), a legacy-path persist failure is still not
  counted, and the alert's threshold and window are untuned (the revisit trigger is in section
  3a).
- **Real-File-mechanism run for #4045 (Q4): DONE 2026-10-08, PASSED (in-process harness).**
  The operator required one manual `prefer_spark` run on the Windows test box of a
  baseline-on-arm `file-hash-equals` rule through the real File mechanism before the change
  merges. It ran against branch commit `6c2453541968f43823f62d2eb2d1b8883e0c8abd` and passed
  every check; section 3a carries the full record, what it covers and what it does not
  (not a `yuzu-agent.exe` restart; single local NTFS file; default drift debounce of about
  10 to 12 minutes).
- **`GuardianEngine::stop()` has no remaining-deadline wall (#4045): addressed by the stop
  busy budget (#5604; bounded in the measured cases, see the limits below); the slow-I/O
  residual is a flip-gate item.** `stop()` shares the 20 s
  `kShutdownDeadlineGrace` (armed at `AgentImpl::stop()` entry, so it also covers the DEX,
  Spark engine and updater stops after it; `run()`'s exit teardown is under a second,
  independent guard) with every later shutdown step. #4045 took the stop mark before the
  engine mutex and skips its Stop pass when that pass would start late after a slow stage.
  What bounded the time was the SQLite busy timeout, 5 s per write, and `stop()` has several
  serial KV stages (journal flush 1, the worker join, the loss-ledger write, journal flush 2,
  the Stop pass), so against a store that stays busy the worst cases reached 21 to 29 s
  (earlier revisions, 3 and 5 staged captures; not re-run on the final #4045 code for the
  top row), past the grace. **#5604 (decision: option 2, a shorter busy budget, applied to the
  whole of `stop()` rather than the Stop pass alone)**: `KvStore` now installs a
  `sqlite3_busy_handler` that reads an atomic budget instead of `sqlite3_busy_timeout`, and
  `GuardianEngine::stop()` lowers that budget once, terminally, to `kKvStoreStopBusyTimeout`
  (1 s) before it waits for the engine mutex. Lowering is lock-free and also cuts a write
  that is already waiting (measured with a standalone probe against the vcpkg sqlite3 and
  in the KvStore unit test: a write started under 2000 ms, the budget lowered to 200 ms
  about 50 ms after the write began waiting, the write returned BUSY at about 200 ms;
  `sqlite3_busy_timeout` called from another thread blocks behind the connection mutex the
  waiting write holds and does not shorten it). Its consequences:
  `kBaselineStopLatestStart` is now 18 s (grace less the Stop pass's 1 s wall and one 1 s
  busy budget; it has no slack, and the retry-sleep overshoot lands on top), and
  `kBaselineStopTroubleThreshold` is 750 ms (the stop budget less a 250 ms measurement slack).
  The Stop pass is skipped only when it would start at or after 18 s from the start of the first
  stop call AND this shutdown has shown
  a slow store: an earlier stage of any stop call so far (the two journal flushes, the loss-ledger write; not the
  worker join, which is a thread join) that took at least the threshold, or the
  latest persist pass that recorded a result, if its failed write took at least the threshold and ended
  at or after the first call's stop mark.
  A slow failed worker write alone does not skip an early Stop pass (it used to: that
  discarded the capture of a store that had healed after the worker's write was cut; the
  regression test is `#5604 A1`, which fails against the code without the lateness gate).
  A `static_assert` requires seven stop budgets to fit in half the grace (a margin rule, not
  a derived bound; it does not count callers queued on `KvStore::mu_` behind the lowering).
  **Target (AC1)**, per stop call: at most seven stop budgets (7 s): six enumerated waits plus one budget
  of allowance for sleep overshoot and a queued caller. The six are journal flush 1, the
  loss-ledger write, journal flush 2, the Stop pass (its wall is checked only from the
  second tuple on, so it can make two writes, a slow success followed by a failing one,
  because the stop budget allows one failure) and an in-flight worker write. The
  enumeration (3 + 2 + 1) is not enforced by any code and assumes WAL, the mode `open()`
  always requests (in the rollback-journal fallback `del_keys`, `insert_if_absent` and
  `rename_key` can each cost two waits: 1.81 s measured against a 1.0 s budget; `set` and
  `clear` stay at one); the `static_assert` on seven stop budgets within half the 20 s
  grace is the enforced margin. The largest figure measured is 6.03 s on
  Linux (the real-write row B at its slowest alignment and the emulated row E; see the
  measured rows below), inside the seven-budget target with a 0.97 s margin. On a Docker
  agent service (stopped at 10 s) a 6 s contended stop leaves about 4 s for the DEX drain,
  the Spark consumer join, the updater and log teardown.
  **Cost per queued writer**: every other single-shot KV writer queued on `KvStore::mu_`
  when `stop()` runs adds about one budget, because each of `stop()`'s serial stages queues
  behind it. Measured on Linux, one run per point, with a journal record pending and a
  non-baseline worker write in flight: 9.0 s with 3 extra writers and 10.98 s with 5.
  Extrapolated, not run: about 20 s, the watchdog, at about 14 queued writers. At one extra
  writer the measurement is about 7.0 to 7.1 s in the latest quiet reruns, which meets the
  7 s target only to within sleep overshoot (cause likely, not isolated); earlier runs under
  heavy load gave 7.12 s and 8.14 s, so the target is not met under load at one extra
  writer. The allowance budget is spent twice if a Worker pass in
  flight makes two failed writes and a writer is also queued. A writer that loops costs
  more than one budget: in a standalone `KvStore` run of six serial 1 s stage writes, K
  other threads looping `set()` with a 50 ms pause took 8.7 to 9.8 s for K=1 and 20.8, 20.8
  and 23.8 s for K=3 over repeat runs, against 6.0 s with none; the cost is not linear in K
  because `std::mutex` is unfair, and K=3 passes the 20 s grace. A writer that
  loops with no pause at all can starve a `stop()` stage outright because `std::mutex` is
  not fair (with one such writer a stage was still unserved after more than 3 minutes, and
  the run was killed); no production caller that does this was identified. All of this
  predates #5604 and is not fixed here (a pre-existing residual of the store's single
  mutex); tracked as #5642.
  **Trace decision (AC2)**: a watchdog-cut flush stays untraceable at stop time (decided by
  the implementer; `hard_exit` forbids a log line, and a KV marker would fail on the same
  store. AC2 itself was an implementer decision, not a stakeholder one; it is now covered by
  the section 5 risk acceptance below); the
  evidence is exit code 4 plus the next boot's recapture lines. A recapture logs exactly
  like a first arm, so an operator should treat `file-hash-equals` rules without an authored
  `expected_hash` as possibly re-baselined after an exit-4 event. A begin-of-stop file
  sentinel was #5605's candidate design and is NOT built: #5605 shipped the fleet
  signal instead and the section 5 risk acceptance below covers the sentinel's absence.
  Measured under real SQLITE_BUSY (a second connection holding `BEGIN IMMEDIATE` through
  the whole stop), production values (5 s lowered to 1 s), Linux debug build, `stop()` entry
  to exit, with the busy handler of this change (count continuity, reset on entry to every
  `KvStore` call) and the lateness gate; one run per point, except row B (eight runs for
  each staged count) and row E (two runs): A, nothing pending, 3 or 5 staged captures,
  2.01 s; B, a journal record pending and the worker idle, 4.02 to 6.03 s over 16 runs
  (4.02 s seven times, 5.02 s six times, 6.03 s three times, with 3 and with 5 staged:
  which of the worker's own writes line up with the stop decides how many of the six waits
  occur, and a measurement with the handler before the final one showed the same spread);
  C, a worker baseline write
  in flight, 2.01 to 2.72 s across four alignments (the 2.01 s points include the worker's
  retry write in flight); D, a worker non-baseline write in flight (emulated by a KV write
  issued from the worker thread, 5 staged), 2.01 to 2.72 s; E, a journal record pending
  with that emulated write in flight, 5.33 to 6.03 s (the two runs at each alignment
  agreed within 3 ms). Rows A, C, D and E were measured again at the final handler:
  unchanged within 11 ms (the largest paired delta is 10.6 ms, at matched
  alignment; the row B runs printed as 4.02, 5.02 and 6.03 s span 4.016 to 4.020,
  5.021 to 5.029 and 6.024 to 6.029 s). Where
  the stall skipped the Stop pass on the code before the gate, rows C and E were shorter:
  C 1.71, 1.01 and 1.01 s at its first three alignments (its fourth, 2.01 s, and row D did
  not change), E 5.03, 4.74 and 4.33 s; row B took 4.02 s and 4.03 s there in one run each,
  inside its spread above. The gate costs one or two more stop budgets when the store is
  still locked (rows C and E). Linux only; the emulated rows are not the real sent-marker
  write. Raw: the harness output for the code before the gate and for the final handler,
  to be attached to the #5604 decision comment.
  **Trade-off (journal-record loss is an F14 precondition, accepted below)**: an external
  process that holds the kv store locked for 1 to 5 s at the shutdown instant now fails the
  stop-time writes that a 5 s budget would have survived.
  The cost is one recapture at the next boot of each affected baseline that no stop call saves (a file that drifted
  between a lost capture and that boot is accepted as the baseline), a stale (never
  corrupt) loss ledger, and, with `prefer_spark_` true, **lifecycle-journal audit records
  still pending after the last stop-time flush**: they are held only in memory and are
  destroyed with the process (a count only; not recoverable). Each loss logs a line, the
  journal one naming the pending count and the flush stage. Every user of the shared store
  runs at the 1 s budget once `stop()` has lowered it, not only plugins' `shutdown()`
  writes: plugin actions, the sync scheduler and the license scan too.
  **F14 precondition (journal loss): RISK ACCEPTED by Dave Rae, F14 sign-off owner (owner
  ruling 2026-10-23, Ruling 28 of the #5605 kickoff; sign-off ownership confirmed 2026-11-15),
  recorded in the acceptance comment on #5605 dated 2026-11-16 (https://github.com/DevNullLtd/Yuzu/issues/5605#issuecomment-6925253547). Scope: F14 only; this is not
  a SOC 2 exception. The owner is also the author of the change, so no independent approval
  is implied by this record.** The pending-journal ERROR line is agent-local only (the heartbeat has already
  stopped; no metric, no server row; absent if the watchdog cuts the stop; count and stage
  only, no rule ids). The fleet signal shipped by #5605 was NOT extended to journal records
  lost at stop. ACCEPTED for F14: (1) the begin-of-stop sentinel (the trace decision above:
  a watchdog-cut stop, exit code 4, stays untraceable at stop time) and (2) the loss of
  lifecycle-journal records still pending at stop. Compensating control, PARTIAL: the
  boot-scan tag `yuzu.guardian_baseline_rebaselined_at_boot` (gauge
  `yuzu_fleet_guardian_baseline_rebaselined_at_boot`) counts only a boot re-arm, of an enabled
  `file-hash-equals` rule with no authored hash, whose seed read found NO persisted record (an
  Absent read). It does NOT see:

  - (a) a fingerprint mismatch (a retarget), which also re-baselines. A Malformed record and a
    boot read error are no longer in this list: each is counted, once per rule per boot and
    disjointly from the Absent count and from each other, a Malformed record by the tag
    `yuzu.guardian_baseline_malformed_at_boot` (gauge
    `yuzu_fleet_guardian_baseline_malformed_at_boot`, #8019) and a read error on a rule's
    baseline record, for a rule whose row the same walk had read, by the tag
    `yuzu.guardian_baseline_unreadable_at_boot` (gauge
    `yuzu_fleet_guardian_baseline_unreadable_at_boot`, #5718). Both are boot walk only,
    per-boot counts that are not retained, and monitor-only. The unreadable tag does NOT count a
    store-wide fault (the walk lists the cached rules through a call that returns an empty list
    on an error, so it sees no rules and runs no lookup; follow-up, to be filed) or a read
    error on a later push re-arm. The read-error case is exercised
    by dropping the `kv_store` table through a second connection inside the re-arm fault hook
    (after the rule row is read, before the seed read) and recreating it in the seed-read hook.
    The persist-side "write anyway" on a read error of the pre-write re-check is still
    unsignalled; its decision is recorded in `docs/user-manual/guaranteed-state.md`
    ("The write-side re-check read error is not signalled");
  - (b) a retarget whose new capture was never written before a crash (the old record still
    reads Ok);
  - (c) a capture that was never staged while an older record under that rule id exists (for
    an earlier target, or malformed; with no record at all the next boot reads it as Absent and
    the boot-scan counts it);
  - (d) a malformed record that is overwritten at boot N, which reads Ok at boot N+1;
  - (e) a rule that was disabled at boot and enabled later, which is not counted at that boot
    (a later boot with an absent record would count it).

  The tag also says nothing about journal records. It cannot prove that a capture was lost or
  that the previous stop was an exit-4 (a never-captured target, a failed arm and a lost
  capture all read the same). On Linux and macOS no file mechanism arms, so such a rule reads
  Absent at every boot and the tag is non-zero on every boot there, so it is not a
  baseline-loss signal there and meaningful readings come from Windows agents only. The only
  stop-time trace is the agent-local ERROR lines added by PR #5645 (the #5604 stop busy
  budget), which a watchdog-cut stop does not write. **Revisit trigger: before the first
  production fleet or the first post-flip exit-4.** (The earlier wording, "Owner: to be
  assigned by the F14 sign-off", is superseded; the Sign-off row in section 1 is NOT edited
  here, it remains with its owner.)
  **Exposure split**: the baseline and lifecycle-journal benefits are Spark-gated and dormant
  while `prefer_spark_` is false. The KvStore handler, the 1 s stop budget, the stop-time
  loss-ledger write and the sync scheduler's, license scan's and plugin `shutdown()` writes at
  that budget are LIVE in released agents.
  **Residual (stands; a flip-gate item, to be tracked in #3756)**: the busy handler only bounds lock waits. An fsync or
  other slow-I/O stall inside a write is not a lock event and no handler runs, so a stalled
  disk still runs into the watchdog. On every platform SQLite's WAL-index retry sleeps run
  outside the handler, so the bound is per statement step, not per call: a busy wait that
  continues within one statement step shares one budget (measured on Linux with a
  peer process holding the WAL index in recovery, a contrived trigger: a write under a 1000
  ms budget returned after 1.74 s and 2.05 s in the first two phasings and after 1.06 to
  2.32 s over six more; phasing dependent, up to about 2.3 s measured, not a cap). On
  Windows SQLite's own
  file-I/O retries (`winRetryIoerr`, about 1.45 s per failing file operation, derived from
  the SQLite source and not measured here) add to that (five stages at two failing
  operations per statement would be about 19.6 s by that derivation). The DEX observer
  drain in `AgentImpl::stop()` and plugin `shutdown()` under the second guard stay
  unbounded by this change. A stop
  queued behind an `apply_rules` is not cut by the lowering for a Forced drain (up to two
  failures of 1 s: its 2 s wall ends it) or a hung `watch()` (pre-existing). The stage
  evidence is still sampled. Every `stop()` call runs the staging sweep and a Stop pass
  (changed by #5641; before it only the first call did). A later call is another chance, not a
  guarantee, for what an earlier one failed to write, did not reach before its wall ran out, or
  could not stage. A pass skipped as late is skipped again by every later call. Lateness is
  judged only when a pass starts: a later pass that would start 18 s or more after the first
  call's mark, on a shutdown with slow-store evidence at that point, is skipped whole, and one that starts
  earlier runs to its own budget (the same between-tuple budget and SQLite busy budget as the
  first). The sweep, lock waits, logging, slow successful writes and a stalled disk are not
  bounded, and the destructor's call arms no shutdown deadline of its own (under a Windows
  service, the 20 s wait for `service_main`, `kServiceMainDrainGrace`, counted from the SCM
  dispatcher's return, can still hard-exit the process).
  Supervisor stop timeouts are implicit and may be shorter than the 20 s grace (Docker
  agent services stop at 10 s, so exit code 4 never appears there; tracked as #5643). A remaining-deadline
  wall threaded through every stage was considered and not done.
  **Not done (diagnosability)**: no log line marks the moment the budget is lowered and no
  end-of-stop line reports per-stage timings. An operator therefore cannot see that the 1 s
  budget applied, how long each stage took, or a near miss (a stop that took 17 s). The
  per-write failure lines, the loss-ledger warning, the incomplete-flush line and the
  pending-journal line are the available evidence; the pending-journal line carries the
  count and the flush stage but no cause (a budget cut and any other write failure read
  the same). Deferred; related to #5605 and #3756.
  Decision and implementation: #5604.
- Owner: not assigned for any item above.
- Milestone: pre-PR-5 hardening package (#4051/#4052/#4053) + two remaining pre-PR-5 GATING items
  from the PR-2d follow-ups (the three sre observability gaps; the
  yuzu.guardian_backend server-side-reader gap, now visible via #2240), plus two items from #4045 (the fleet-visible
  baseline-persist signal (F14 precondition, section 3a; shipped by #5605, so no longer
  pending) and the missing remaining-deadline wall in `stop()`); the third PR-2d follow-up, guard.errored census
  recognition (C-1), is resolved by #5667 with residuals (a)-(d) carried in the C-1 bullet
  of section 5 (#5674/#5675/#5676; the two still-open PR-2d follow-ups have no issue numbers of their
  own, tracked here; residuals (a)-(d) also gate); those two #4045 items
  are tracked in #5605 (fleet signal: SHIPPED; section 3a) and #5604 (the `stop()`
  deadline; the decision closes with the stop busy budget, while the slow-I/O residual stays
  F14-gating, section 5, and the lifecycle-journal records lost at stop were a further F14
  precondition there, now recorded as an accepted risk, owner Dave, with its revisit trigger
  in section 5). The pre-merge
  real-File-mechanism run is DONE (2026-10-08, passed; section 3a).
- Revisit trigger: before PR-5's sign-off, everything above re-checked; #4051 specifically
  re-checked before any production fleet (dedup races become far more frequent under
  real load than in this PR's own governance testing).

**#2012 + #2011 + #3840** (+#2014, confirm at execution)
- Detection signal: **none today**, named explicitly in the source ruling - a stuck
  `arm_ancestor` walk (File, #2012) or a stuck `CreateThreadpoolWait`/`RegNotifyChangeKeyValue`
  (Registry) has no fleet-visible symptom until it starves the owning mechanism type's per-type
  arm/disarm queue. **Corrected 2026-09-11 for Service:** a stuck `OpenServiceW` has no
  fleet-visible symptom either, but it starves *sibling watches sharing Service's own worker
  thread*, not the per-type arm/disarm queue - see the Milestone entry below for the full
  correction (Service's `watch()`/`unwatch()` were never actually gated by the per-type lock).
- Operator action: none today (no detection signal to act on); would require a restart once
  discovered by other means (e.g. operator-reported unresponsiveness) - not a documented
  runbook step yet.
- Compensating control: the standing downgrade of this pair from a hard pre-Stage-2 gate to
  early-post-flip hardening, **with the gap recorded honestly** - the shutdown watchdog
  (#3737) bounds hang-**at-exit** only; it does **not** bound an unbounded stall **during
  normal operation**, which is #2012's actual hazard class (Sol opine, verified - confirmed
  untouched by PR #3821, a different layer: #3821 bounds Guardian's synchronous wait on
  SparkEngine, not the File mechanism's own internal unbounded walk under its own lock).
  **The basis for deferring is NOT "no regression vs. legacy" - direct code comparison shows
  the opposite for the File mechanism.** Legacy's own hang (`guard_file.cpp:96` launches the
  per-rule thread; the unbounded `fs::is_directory` walk itself is at `:288` and `:299`, inside
  that thread, with no shared lock) stalls exactly
  the one affected rule, permanently, but does not block any other rule. Under spark
  (`spark_engine.hpp:536-548`), the identical class of hang holds the File mechanism's
  per-type lock, stalling arm/disarm for **every** File-type rule for the hang's duration -
  and that duration is not meaningfully bounded either: the code's own comment calls it
  "unbounded" (`spark_engine.hpp:540-543`), the same class of hang as legacy's. The real
  difference is blast radius (one rule vs. every File-type rule), not duration - a broader
  blast radius than legacy's single-rule stall, held by a coarser per-type lock rather than
  legacy's per-rule isolation. The real basis for
  deferring is legacy-twin #2189 parity for the Service mechanism specifically (a macOS
  launchd whole-engine `mtx_` seizure, `stop_all_guards_locked`) plus the absence of any
  production fleet today - not a blanket "no regression" claim across all three mechanisms.
  #3840 (filed 2026-09-02, `spark_engine.hpp:536–548`) was originally described as the
  identical "walk-off-`mu_`" hazard shape for Registry's `TP_WAIT` / Service's Windows SCM
  query - **corrected below (2026-09-11): that was only ever true for Registry.**
- Owner: for the remaining #2011/#2014 piece, the mechanism-hardening package (File + Registry +
  Service together, one restructure, reviewed once) - no individual named in source; the pulled-forward
  #2012/#3840 piece is owned by its rung 9c kickoff (Milestone below).
- Milestone: **split by ruling 14(c) (2026-09-08), revised 2026-09-11** - the #2012/#3840
  same-type-serialization piece was pulled forward into rung 9c's own ladder, between its PR-1
  and PR-2. It landed as **three** PRs sharing one primitive, not the two originally planned:
  PR-A (#4190, shared `SparkDetachedLane` primitive), PR-B1 (Registry, #4225, merged), PR-B2
  (File, #4284, merged), **PR-B3 (Service, #4302, merged 2026-09-12 - corrected 2026-09-13,
  superseding the prior "in review, not yet merged" wording here)**. **Status per mechanism,
  corrected against the actual landed code, not the original plan:**
  - **File:** the per-type-lock stall this row originally described is closed (PR-B2). File's
    teardown does not block the way Registry's does, so PR-B2 built a probe-only lane, not a
    two-lane restructure.
  - **Registry:** the per-type-lock stall is closed (PR-B1) via a two-lane (`probe_lane_`/
    `drain_lane_`) restructure - Registry's teardown (`WaitForThreadpoolWaitCallbacks(...,
    TRUE)`) is a genuine blocking call, so isolating it too was warranted here specifically.
  - **Service:** **never actually had this hazard** - `watch()`/`unwatch()` were already O(1)
    queue pushes before this whole series (confirmed by direct code read and by
    `spark_mechanism.hpp`'s own mechanism-contract comment; #3840's Service bullet has been
    corrected in place, 2026-09-11, to reflect this). The real, structurally different gap:
    `OpenServiceW` ran head-of-line on Service's own single dedicated worker thread, stalling
    *sibling watches sharing that thread* - not the engine-wide per-type lock this row
    describes. PR-B3 isolates that specific call onto a probe-only lane. `NotifyServiceStatusChangeW`'s
    registration stays on the mechanism thread by design (Win32 thread-affinity requirement) -
    an accepted, explicitly-documented residual, not a gap PR-B3 claims to close.
  - **Service pre-flip follow-ups (governance review, PR-B3, consolidated here so they are
    not lost one hop away in a PR/issue instead of this gating register):** tracked in
    **#4218** - (a) the ~50-65 ms establishment-latency figure above is dominated by
    `kServicePollCadence`, not raw API cost, and the constants governing it
    (`kServiceProbeLaneCap=16`, `kServiceHealthGrace`, the admission-backoff pair) are copied
    from Registry's already-reviewed values, not measured against Service's own capacity -
    retune after a real synthetic-storm measurement before flip; (b) at >16 simultaneous
    Service watches (boot/reconnect), the admission backoff and health-grace windows can
    collide and produce a transient false-fault-then-recover flicker indistinguishable from a
    genuine SCM outage, with no fleet-visible counter to disambiguate the two causes (adjudged
    MEDIUM/non-blocking for PR-B3 itself, since the feature is dormant); (c) Service's
    `stats()` folds none of its new probe-lane counters (`probe_admission_rejected_`,
    `probe_backend_failed_`, `health_edges_`) into `SparkMechanismStats` at all - not even the
    coarse tier Registry/File already populate for the equivalent gap (tracked separately for
    those two at #4218/#4279) - so today Service has no operator-visible signal beyond a raw
    log line if any of the above occurs; (d) `teardown_watch()` never cancels an in-flight
    establishment probe, so a watch retired while `Pending` keeps its `probe_lane_` slot until
    the real `OpenServiceW` call returns - sustained watch/unwatch churn faster than the
    `retiring_` reap window, combined with backend latency exceeding it, can starve new
    admissions. **Corroborated empirically, not just theoretically**, by this same session's
    real-hardware verification: File's sibling mechanism, sharing the identical
    `SparkDetachedLane` admission primitive, was observed exceeding its configured lane cap by
    one under real storm load (`max_active=9 > kTestLaneCap=8`, 1-in-~10 real-hardware runs -
    see #4279's corresponding note) - raising this above "spec says it can't happen."; (e)
    **NEW, added to #4218 2026-09-12**: `CloseServiceHandle`'s own hang potential is disclosed
    but unverified, not yet measured or given a synthetic-storm test - same LRPC transport as
    `OpenServiceW`, governance found no evidence it cannot hang under a wedged SCM, and four
    routine paths call it with a live handle. This was previously mis-described elsewhere as
    "not a blocking call" (corrected in place, both here and in
    `docs/spark-stage2-guardian-consumer-design.md`, 2026-09-13) - split into its own item so it
    isn't silently read as settled.
  #2011 (lock granularity) and #2014 stay early post-flip in the named package, unaffected by
  the correction above.
- Revisit trigger: for the remaining #2011/#2014 piece, **escalate to flip-gating if a production
  fleet materializes before it lands**; the #2012/#3840 piece is already pre-flip by ruling 14(c).
  **Re-verification DONE, 2026-09-12 (superseding the prior "re-verify before treating PR-2 as
  unconditionally unblocked" open item above)**: ruling 14(c)'s own "sustained same-type stall
  holding a generation's acknowledgment indefinitely" framing was re-checked against Service's
  actual (corrected) stall shape - routed to Astra (opine) then Fable (advisor) for independent
  review, both concurred. Finding: the underlying concern (same-type contention causing genuine
  admission congestion, not just delay) is addressed for all three mechanisms, though not
  eliminated outright - the #4279 lane-cap-overshoot observation is a tracked, characterized
  residual. **Corrected 2026-09-13**: an earlier version of this cell leaned toward "most likely
  a transient admission-counter artifact" - the issue's own static read (a single atomic
  fetch-add-then-compare-then-rollback, no obvious TOCTOU) and Astra's independent derivation
  both point the same direction but neither confirms it; the issue's own words are the accurate
  ones - "root cause undetermined... not confirmed either way." Either way, not a reopening of the
  original hazard. **Ruling 16 (2026-09-12): rung 9c's PR-2 is unblocked** - also corrects
  ruling 14(c)'s own rationale, since the K-bound/wedge classification logic actually lives
  in PR-5, not PR-2, so the accepted cost this hold existed to protect against was never live at
  PR-2 in the first place. **PR-2 has since merged** (PR #4318, `a27ec4549baa`,
  2026-09-13T14:46:02Z) - see `docs/spark-legacy-delta-registry.md` row A3 for its "Verify at"
  update. #4181 (the related same-type reentrant-deadlock issue, T6) is CLOSED - verified against
  the landed code that Service's `watch()`/`unwatch()` release `mu_` before teardown runs, so the
  two-thread cycle that issue describes cannot occur for Service (independent of whether
  `CloseServiceHandle` itself can hang, a separate, disclosed, still-open uncertainty tracked at
  #4218).

**#2570 + #2578** (macOS spark-test flakes)
- Detection signal: CI red on the macOS leg for these two specific named tests.
- Operator action: not yet defined - building the "explicit rerun rule" the source calls for
  is itself part of the test-debt package's job, not something that exists today.
- Compensating control: narrowly scoped - **not** a blanket "don't chase to green." The design
  doc mandates the full agent suite green on Linux/Windows/macOS as a real cutover path
  (all-unsupported is a tested pass state, §2 criterion 3). Only these two named flakes get
  the (to-be-built) explicit rerun rule + tracking; the mandatory 3-OS-green gate stays in
  force for everything else.
- Owner: test-debt package - no individual named in source.
- Milestone: test-debt package post-flip, for these two specifically.
- Revisit trigger: N/A beyond the milestone above - these do not gate the flip or escalate.

**#3360 + #3392** (test gaps)
- Detection signal: N/A - coverage gaps, not a runtime hazard.
- Operator action: N/A.
- Compensating control: manual UAT rollback drill (§6) provides equivalent flip evidence for
  what automated coverage here would otherwise show.
- Owner / milestone: test-debt package post-flip.
- Revisit trigger: N/A.

**#3416** (+#3415, #3485, #3486)
- Detection signal: already shipped and live - per-OS `yuzu.guardian_backend` heartbeat tag +
  posture keys (`agent_registry.cpp:2124`/`:2296` computes `spark_failed_os`, confirmed in §2
  criterion 3); the tag is also rolled up as `yuzu_fleet_guardian_backend{os,backend}` (#2240).
- Operator action: N/A - already mitigated by the above.
- Compensating control: the shipped heartbeat/posture-key surface itself.
- Owner / milestone: P4 lane; recheck cost at P4 start.
- Revisit trigger: N/A - not currently expected to need escalation.

**#3972** (cross-lane wire reordering, #3953 item 5) - implemented in PR #5776, awaiting merge and flip-time soak (merge SHA/date: fill post-merge); residual #5690
- Detection signal: `yuzu.guardian_send_order_hold_releases` heartbeat tag /
  `yuzu_fleet_guardian_send_order_hold_releases` (monitor-only, sparse: absent until an agent
  reports a nonzero count; one increment per hold expiry (a bounded overtake permission; counted even if that call
  launches nothing), both lanes summed; no alert rule - the family's monitor-only reasons are in the `yuzu-guardian-journal`
  preamble of `docs/prometheus/yuzu-alerts.yml`).
- Operator action: a nonzero count means that, on at least one endpoint, a hold EXPIRED and the
  lane was permitted to overtake an older entry in the other lane, so events may have reached
  the stream out of enqueue order (a release is counted even if that call launches nothing).
  The audit trail is complete, but the data-integrity consequence is #5690: a later-launched
  sender overtaking an older one (`guard.errored` versus a delayed `guard.compliant`) reaches
  the server's census ordering out of stamp order, which the server now flags `order_uncertain`
  instead of silently keeping a false `compliant`. #5690 is open and gates the flip; the flag
  makes the outcome visible and is not a ruling that the gate is met. Correlate with
  `yuzu.guardian_send_stalls` / send exceptions on the same endpoint
  (`docs/user-manual/metrics.md`). The gauge is an unlabelled fleet sum and there is no
  operator surface for per-agent heartbeat tags yet (`docs/prometheus/yuzu-alerts.yml`
  prerequisite (a)); until one exists, search collected `agent.log` for `launch hold released`
  (logged once per lane per process by a per-lane `logged_release` latch; later releases are
  count-only); that first-release line is the per-endpoint evidence.
- Ruling (owner, 2026-10-12): the bounded symmetric hold is accepted as #3972's "or
  equivalent". It is weaker than the issue's first criterion (ordering matches enqueue order
  within a pass), which is NOT met; the gap is carried by #5690, which stays open, so #3972 is
  not closed on this rationale alone. Recorded in
  `governance.d/3972-3980-outbox-send-lanes.hGwmA3.jsonl` (finding
  `g8-owner-ruling-3972-or-equivalent`).
- Compensating control: the bounded symmetric seq-ordered launch hold in
  `GuardianOutboxDrainWorker::wrapped_send()` (H = 1 s, N = 64, the
  `GuardianMaintenanceConfig` knobs `cross_lane_order_hold` / `cross_lane_release_allowance`);
  the guarantee, what it does not give, and its bounds are stated once, in the comment at
  `GuardianSparkRuntime::drain_bounded()`. The earlier claim here that no consumer depends on
  strict cross-lane wire ordering is withdrawn: the server maps `guard.compliant` to
  `compliant` and `guard.errored`/`guard.unhealthy` to `errored`
  (`event_state_from_type()` in `guaranteed_state_store.cpp`) and, before #5690, kept a row on
  `EXCLUDED.updated_at >= stored` at one-second timestamp resolution, so an overtaking
  `errored` could leave a false compliant. #5690 (C-1 residual (c), above) replaced that with the
  `(key, ingest_seq)` ordering: a same-key pair of different verdicts is ordered by arrival and flagged
  `order_uncertain`, and the agent now stamps milliseconds. The agent-side hold (PR #5776) delays each
  overtake by up to H = 1 s and then permits up to N = 64 launches, with no time bound until the lane
  finds no blocker or empties; it does not change the tie rule.
- Known behaviour of the hold (verified against `wrapped_send()` and
  `GuardianSparkRuntime::try_page_batch`'s page-time stamp, not measured on a fleet):
  (i) a large lifecycle replay is stamped at page time, so it holds live compliance entries
  enqueued after it for up to about H and counts a release if the replay outlasts H, although
  nothing was reordered with respect to live events; (ii) a link outage longer than H with
  both lanes populated can count a release and burn allowance on Retain relaunches (each
  relaunch of the released head consumes one unit), so after reconnect a lane may overtake an
  older entry, bounded by the remaining allowance - the same #5690 residual class;
  (iii) throughput under a persistent jam: sends are single-flight per lane, so the released
  lane's rate is N / (H + N * t), about 32 per second at an illustrative t = 16 ms per send (assumed, not measured), not N / H, and
  every isolated compliance burst behind a jammed older head pays about H once.
- Not given by the hold (UP-13, UP-14; both accepted residuals carried by #5690, stated in the
  `GuardianSparkRuntime::drain_bounded()` NOT GIVEN list, characterised but not closed by this
  PR). UP-13: the hold gates LAUNCH, not the wire write. An older compliant send that launched
  but is stalled before it acquires `stream_write_mu_` (held by a third sender) can lose the
  mutex to a younger errored send released after H, so the errored reaches the wire first.
  UP-14: `enqueued_ns` is `system_clock`; a backward wall-clock step between an older compliant
  and a newer errored gives the errored an earlier timestamp, so the server keeps the compliant
  whatever the wire order (the (agent, rule) pair is flagged `order_uncertain` when the errored arrives
  second; in the other order the compliant applies, and the (agent, rule) pair is flagged only if one of the
  conditions in the Guardian guide's section 'When a verdict is flagged or does not move'
  holds), and the hold cannot touch it (server side). The agent now also
  stamps a `(boot_epoch, emit_seq)` pair at the point queue order is decided (legacy executor
  admission; the Spark outbox stamp). The server orders a retained verdict against a newer
  one by it between two events that both carry a pair, and that order depends on neither the
  wall clock nor arrival order outside the flagged recoveries (the merge gate below says which
  stage the server is at; a server on an earlier stage ignores the pair and keeps ordering by
  its census ordering key). Entries that
  carry no pair (journal-paged replays, DEX observations, and an agent whose boot epoch could
  not be claimed) are sent with the pair unset (0/0): two such events order by the census
  ordering key, and against a paired verdict the server holds them (item 1). Note on
  #5690's acceptance options (factual, not a ruling): a tie policy closes UP-13 but not UP-14
  (the server now flags a tied or mis-ordered pair rather than keeping it silently); a policy
  that ordered by receipt sequence alone would close UP-14 but worsen UP-13; only terminal
  precedence closes both. The server change below is none of these three: from PR B it
  orders by the pair, falls back to the census ordering key between two unpaired events, and
  uses arrival order only in the flagged recoveries (a re-base of a stale pair clock, and the
  transition of an unpaired event over a paired verdict once the hold has expired). The test
  `#3972 chaos: a third sender holding the stream write mutex ...`
  (hidden `[.chaos]`) characterises UP-13 and deliberately asserts no order.
- UP-14: the five conditions the SERVER change must meet. Actual order of delivery: the census
  ordering changes (#6830, #7151) merged first, the agent change (#7303) merged on 2026-11-08,
  and the server change follows as two pull requests, PR A then PR B. The server therefore
  ignored the pair between #7303 and PR A. PR A stores the pair, counts unpaired and rejected
  pairs and exposes the counts, but does not compare the pair: between PR A and PR B the
  verdict decision is the census ordering key alone. PR B adds the comparison, the hold and
  the recovery: from PR B the verdict of a census row is decided by the pair rules in the
  Guardian guide's section 'Boot epoch and event ordering' (operator reading: 'Running the
  pair regime'). Tracking unit: #5690. The one checkbox per item goes in the server pull
  requests' descriptions: item 5 on PR A, items 1 to 4 on PR B. PR B is the change that meets
  items 1 to 4: until it merges they are not met and the UP-14 residual stands as described
  above, and whether each is met is decided by the evidence in its description, not by this
  paragraph. The conditions:
  1. The comparator orders per (agent_id, rule_id) and compares the pair when both sides
     carry one. An unpaired event against a paired verdict is held (refused, flagged, counted)
     while the agent's pair clock is fresh, and applied by arrival, flagged, once the clock is
     stale (the pair-regime analogue of the census stale-mark recovery); two unpaired events
     order by the census ordering key. Tests: isolation between agents and
     rules (one agent's pair never affects another agent's rows), ordered to unordered to
     ordered transitions, and a test that rejects "an unset pair ranks lowest". The pair is
     agent-asserted and unauthenticated.
  2. A tested recovery path for a pair regression. A lost, corrupt or restored-older agent row
     that is below the server's retained epoch recovers without waiting for the clock to catch
     up; both the ordinary backward-clock case and the previously-fast-clock case are covered.
     While recovery is incomplete, stale census state is not silently shown as current (an
     observable uncertain or degraded state, or another tested mechanism). Delayed events
     carrying the former higher epoch cannot undo the recovery. The operator procedure names
     the affected agent, leaves other agents' state untouched, and is written in the operator
     manual.
  3. The pair is kept out of `stored_event_matches` (pair-independent duplicate equality is
     retained), so a journal replay (0/0) of an event already delivered is not counted as a
     collision (otherwise `YuzuGuardianEventsDropped` fires on benign replays), and a test
     shows a duplicate replay does not reapply an obsolete census transition.
  4. The rule for gap repairs (they draw a fresh pair at admission today) and for accepted
     unordered (0/0) events is stated with correctness outcomes and tests: a failed-claim 0/0
     event against an existing ordered verdict, and one from an agent whose instance lock was
     lost; the transition from unordered back to ordered; whether an accepted 0/0 clears or
     retains the stored ordering metadata, and how that metadata stays associated with the verdict it
     actually describes; and the timeline of a previously undelivered older replay (an error at
     timestamp 100 replayed as 0/0 after a backward clock step, after a newer live compliant
     verdict at timestamp 90), in both arrival orders and with subsequent live events; and two
     live senders sharing one agent_id, a lock holder stamping a pair while a process that
     was refused the data-directory lock (`instance_lock_not_held`) or whose epoch claim failed
     sends 0/0: the mixture must not make the comparator non-transitive (a verdict ranked above one
     that is in turn ranked above it; met as: no apply reversal within a regime, and the two
     transitions between regimes, which run in opposite directions, are each flagged: pair to key
     is fenced by the hold (a fresh pair clock) and applies by arrival once the clock is stale,
     while key to pair is not fenced by the clock or by arrival), the outcome is stated,
     and a test covers it. Two
     stamping senders on separate data directories under one fixed agent id (independent
     epochs) still order totally, but their events rank against each other by epochs that
     are unrelated across instances, and the count below cannot see them because both send a
     pair: for that case too the outcome is stated and a test covers it. The server also
     counts accepted events that carry no pair, per agent, and exposes the count (a metric or
     an API field), so an agent that runs unordered is visible fleet-wide (an agent whose first
     deliveries all fail the per-agent order step has no order row, so it is not counted
     until its next successful first delivery; the compensating signals are
     `yuzu_server_guardian_census_proj_failures_total` and
     `yuzu_server_guardian_census_pending_events`); the agent's own signal is one error-level
     log line.
     For every case above, tests show that stale state is not silently presented as the current
     verdict. When the available ordering information cannot establish freshness, the server
     exposes that uncertainty or obtains fresh state; census-ordering-key fallback, metadata retention,
     or documenting the selected result alone does not satisfy this criterion.
  5. The server change's hunk for fields 24 and 25 is the authority (the agreed split: the
     server change owns the fields). That comment must say boot_epoch is not guaranteed
     monotonic across restarts (lost row, clock-ahead pin, equal epoch, 2^62 ceiling) and
     must define UP-14; PR A carries it. This item is a compatibility and documentation
     criterion; it does not close items 1 to 4.
- Owner: Dave Rae (maintainer), for the UP-14 server change that must meet items 1 to 5.
  Receiving tracking unit: #5690. Both server pull requests are described as "Part of #5690"
  (no auto-close keyword) and link back here.
- Milestone: PR #5776.
- Revisit trigger: PR-5 (F14 flip) soak. During the first flip soak, inspect
  `send_order_hold_releases`, `send_stalls` and `send_exceptions` per endpoint on the pilot
  cohort (agent heartbeat tags / `agent.log`) and record the observed values here; the gauge
  itself is an unlabelled fleet sum. The agent-side hold itself is implemented and awaiting merge.
  Residual #5690 remains a pre-flip register item (C-1 residual (c)). The original `p3-up11-cross-lane-wire-reordering` ledger row's claim
  that drain()'s comment "already discloses this exact residual" was an overclaim (only the
  sequential/next-pass cases were named, not this same-pass mechanism); filing #3972 rather
  than a ledger `rejected` disposition was the deliberate correction, and the row is now
  superseded `fixed` (`governance.d/3847-outbox-send-executor.rGvKq2.jsonl`).

**#3980** (stall undercount on a lane whose log empties while its orphan is still in flight) - implemented in PR #5776, awaiting merge and flip-time soak (merge SHA/date: fill post-merge)
- Detection signal: `yuzu.guardian_send_stalls` / `yuzu_fleet_guardian_send_stalls` now also
  counts an orphan send on an emptied compliance lane, counted by the drain worker's per-cycle
  probe (`GuardianOutboxSendExecutor::probe_orphan()`).
- Operator action: as for any `send_stalls` increment (`docs/user-manual/metrics.md`).
- Compensating control: the loop-tail probe counts the stall at the threshold and reaps the
  slot once the send is done and the lane is empty, and the drain worker's wait-clamp is bounded
  (a counted stall adds no clamp; an orphan on an emptied lane waits once for its remaining
  time to the threshold). The lifecycle lane has no probe: on the production path its log never
  empties under an in-flight send (comment on `GuardianLifecycleLog`,
  `guardian_outbox.hpp`), voided only by the test-only `drain_once()`.
- Known behaviour: once a stall is counted, the loop no longer rechecks every 200 ms (by
  design, #3980: it returns the cadence to the periodic bound), so after a stalled send
  completes the lane backlog may resume only at the next wake, up to the periodic bound (5 s in
  production), where the code before #3980 rechecked every 200 ms while any send was in flight
  (`compute_wait_clamp()` in `guardian_outbox_drain_worker.cpp`).
- Owner: not assigned in source material.
- Milestone: PR #5776.
- Revisit trigger: PR-5 (F14 flip) soak, together with the #3972 entry above: record the
  observed `send_stalls` per endpoint on the pilot cohort. Implemented and awaiting merge.

**Shared-executor starvation class (ledger row `p3-audit-classification-note`,
`governance.d/3847-outbox-send-executor.rGvKq2.jsonl` line 23) - flip-time re-derivation
obligation.** That row records the pre-fix shared-executor defect (silently starving
compliance/health audit event delivery) as HIGH today (exposure E4) and says it should
re-derive at CRITICAL once the send path is live at the flip. Revisit trigger: PR-5 (the
flip) re-derives it and records the result here. The hold and probe in PR #5776 bound the class
(a lane blocked behind the other is released after a cumulative hold of H = 1 s, checked at each
launch attempt, for up to N = 64 launches; a further overtake needs a further H;
`GuardianSparkRuntime::drain_bounded()` comment) but do not remove the re-derivation
obligation. This is the pointer that was missing when `g6-ledger-row23-no-revisit-trigger`
was raised (`governance.d/3953-3966-outbox-hardening.T6I4sf.jsonl` line 15).

**Rollback lever for the hold and the spark path (status note; no new obligation, section 6's
standing ruling stands).** `prefer_spark_` is `const` and fixed at construction
(`guardian_engine.hpp`: "IMMUTABLE for object lifetime"), and `agent.cpp` constructs
`GuardianEngine` with the literal `false` (`guardian_ = std::make_unique<GuardianEngine>(kv_store_.get(),
cfg_.agent_id, /*prefer_spark=*/false, boot_epoch_claim.boot_epoch)`), so there is no runtime
switch for it. The rollback lever is the boot-time deploy opt-out `--spark-disable` /
`YUZU_AGENT_SPARK_DISABLE` (`agent.cpp`, the `if (cfg_.spark_disable)` branch ahead of the
SparkEngine construction: the SparkEngine is not instantiated and detection stays on the
legacy `IGuard` path),
the sole lever per section 6: restart-required, deploy-time, not server-pushable. It persists
across restarts only on Linux (`EnvironmentFile=`, #3851); Windows and macOS have no persistence
mechanism yet (#3973). There is no hold-only lever: the hold's H and N are compile-time defaults.
The open choices about the hold's post-flip diagnostics (heartbeat tags for the fail-open
counters, release-log rate) are tracked in #5767.

**Engine-level TSan run of the real `journaled_send` (flip-gate line; tracked in #5766).**
The production send path is `journaled_send` (`guardian_engine.cpp`, the send callback given to the
spark runtime), whose detached send workers wear `GuardianDetachedWorkerRole`
(`WorkerHostileMutex`'s second role). The #3972/#3980 tests drive the drain worker with a test
sink, so nothing yet runs the real `journaled_send` through that role marker under ThreadSanitizer
at engine level. That run is a flip-gate line, not a merge gate for #3972.

**#4665** (agent log lines print operator-authored rule ids and Spark keys as authored, #4606 / PR #4657)
- Detection signal: none - a forged physical line is indistinguishable from a real one in the agent
  log; the R5.7 driver keeps the first line per rule and its closed `expected_rule_ids()` set is the
  only filter.
- Operator action: run benchmarks with harness-generated rule ids only (the driver's closed set) and
  do not present an agent-only latency figure as criterion-10 evidence until #4665 is resolved.
- Compensating control: the server-authored `Guardian T_server` line (neutralised on the server) is
  the authoritative half of the join; no shipped consumer reads agent-log lines; the operator manual
  (`docs/user-manual/server-admin.md`, Upgrade Notes) states which lines print ids as authored.
- **CONFIRMED and FIXED, branch `feat/4665-log-injection-neutralisation` (starting `2ef5b8d3c`;
  not yet merged to `dev` as of this entry).** The fix went through three further rounds after
  its initial 10 commits (`2ef5b8d3c`..`ebb6600db`) landed: doc corrections (`a3388bf1a`), an
  `/adversarial-review` (Kimi + Codex) fix round (`1ecfa6899`) that found and closed a real,
  previously-unwrapped forgery sink in `guard_registry.cpp`'s registry assertion values
  (`cfg_.expected`/`detected`, CDX-01/K5), and a full `/governance` 8-gate run afterward that
  found and closed two more sibling-field misses (`guard_registry.cpp`'s `cfg_.value_type`,
  `guaranteed_state_store.cpp`'s `agent_id`) plus a server-side push-builder gap: a legacy
  non-conforming `rule_id` was excluded from `apply_rules()`'s validation reach but NOT from
  `guardian_push_builder.cpp::build_agent_push`, so a single such row could wedge whole-push
  delivery to every agent in its scope with no server-side signal — now filtered out at the
  builder (`yuzu_guardian_push_rule_excluded_total{reason="invalid_rule_id"}`), matching the
  existing depth-guard exclusion pattern. `common/include/yuzu/log_token.hpp`
  gained `log_key_token()` (a path/service-name/
  registry-key/free-text neutraliser for a `'...'`-quoted log fragment - preserves spaces and
  non-ASCII bytes, unlike the pre-existing `log_id_token()`) and `is_valid_rule_id()` (the shared
  REST/MCP/agent-ingest validation predicate: non-empty, `[A-Za-z0-9._-]+`, <= 256 bytes). Every raw
  rule_id/key/path/hive/service-name/unit-name print site across the Guardian/Spark subsystem is now
  wrapped - the legacy file, registry and service guards; `SparkEngine`; the Guardian engine's arm,
  baseline and rule-parsing messages; the Spark runtime's own watched-key lines; the server's
  Guardian push enforce-downgrade warning; and the event store's own error lines - closing every
  category the operator manual referenced by the Compensating control field above used to list as
  still printing raw (`docs/user-manual/server-admin.md`'s Upgrade Notes, updated in the same
  series). `GuardianEngine::apply_rules()` now pre-validates every `rule_id` in a push and rejects the WHOLE push on the first
  invalid id, rather than silently dropping just that one rule while still advancing the generation.
  REST `POST /api/v1/guaranteed-state/rules` and MCP `create_guardian_rule` now enforce
  `is_valid_rule_id()` at create (400/error + an audit row on reject, previously empty-only and
  REST didn't audit the reject at all), with real JSON-Schema `pattern`/`maxLength` constraints, not
  prose alone. A separate, more subtle vulnerability the same review surfaced was closed alongside
  it: the R5.7 driver's (`fullsync_blackout_diag.py`) six evidence regexes used unanchored
  `.search()`, so a forged benchmark line embedded inside an unrelated log statement's free-text
  field (no newline needed) could be extracted as real evidence - all anchored to `.match()` now. A
  new regression-net tripwire (`tests/test_guardian_spark_log_injection_tripwire.py`) fails the
  build on any future unwrapped `spdlog::` call in this subsystem; it found 7 real sites the manual
  sweep missed on its first run, now also fixed. Windows-only code verified on real MSVC 19.44. No
  stored-data migration needed (fresh-build-only fleet; confirmed no production fleet exists yet).
  **A fourth round followed PR #4979's collaborator adversarial review (fjarvis, Codex+Kimi-K3
  panel, 2026-09-25):** a real BLOCKING finding — the push-builder exclusion fix from the third
  round, combined with `full_sync`'s unconditional teardown-and-rebuild-from-the-push semantics,
  meant a previously-armed legacy non-conforming rule was silently and permanently DISARMED on the
  next `full_sync`, not "frozen at its last-applied state" as that round's own doc text claimed
  (Codex empirically observed `full_sync cleared N prior rule(s)` on this exact path). Operator
  decision (Dave, mid-review): accept this as a deliberate **hard cutover**, not a migration — no
  preserve-and-re-arm mechanism was built. `docs/user-manual/upgrading.md` and
  `docs/user-manual/guaranteed-state.md` rewritten to state the true disarm behaviour and its
  pre-upgrade detection query honestly, and `apply_rules()`'s full_sync sweep now logs the
  disarm-in-progress explicitly (`Guardian: full_sync is disarming N rule(s)...`) rather than
  silently. Two further non-blocking findings from the same review also fixed: `guardian_routes.cpp`'s
  `note_platform_matrix_stale` used the weaker `log_safe()` helper (control-bytes-only) on a
  `k=v`-shaped line, missing the same same-line field-forgery threat this whole issue exists to
  close — switched to `audit_token()` (folds space/`=`/`,` too); and `guardian_engine.cpp`'s "failed
  spark validation" diagnostic printed `rule.spark().type()` (and, via `assertion.error()`, three
  more operator-authored fields from `guardian_spark_bridge.hpp`'s own error strings) raw — now
  wrapped at the sink with one `log_key_token()` call covering all four producers.
- Owner: fixed ahead of PR-5 by the author of the #4665 fix series, not deferred to the PR-5 (F14
  flip) author as this entry originally assumed.
- Milestone: #4665 itself - fix landed on `feat/4665-log-injection-neutralisation`; merge to `dev`
  still pending as of this entry.
- Revisit trigger: fired, and resolved. Criterion-10 sign-off and the F14 flip are no longer blocked
  by this entry once the branch above merges.

**#4685** (Guardian: Unsupported rules not re-reconciled after a File/Registry episode, #4658)
- Detection signal: none dedicated. The fleet query and the agent log below are hints, not proof,
  and no alert ships on this condition (last bullet).
  - Fleet (aggregate: the gauges are server-side sums and cannot name a host). The query below
    returns a series while `yuzu_fleet_spark_unsupported` for the mechanism is above zero and
    that mechanism's `yuzu_fleet_spark_mechanisms` series equals `yuzu_fleet_spark_reporting`
    (same `os` and `instance`), that is, rules stay unsupported although every reporting agent
    counts the mechanism as functional again:

    ```promql
    yuzu_fleet_spark_unsupported{os="windows",mechanism="file"} > 0
      and on(os, instance)
    (yuzu_fleet_spark_reporting{os="windows"}
      - on(os, instance) yuzu_fleet_spark_mechanisms{os="windows",mechanism="file"} == 0)
    ```

    The Registry form is a separate query with `mechanism="registry"` in both selectors. Both
    were checked with promtool against synthetic series only (the rules, the test and a
    flipped-expectation negative control are committed under
    `docs/spark-rebuild-baselines/raw/4658-windows-evidence/promql/`). Unlike the mechanism-gap recipe in
    `docs/user-manual/metrics.md`, this query is deliberately silent when the mechanism series is
    absent (an absent mechanism is not functional, so there is nothing recovered to be stuck).
    Blind spot: the query needs the two counts to be EQUAL, so a single agent that lacks the mechanism (a permanently boot-inert
    agent, or an unrelated concurrent episode) silences it fleet-wide; silence proves nothing
    while any agent lacks the mechanism. Only a sustained hold is a hint: the gauges trail the
    agent by up to about 45 s (`docs/user-manual/guaranteed-state.md`, "Fleet lag").
  - Agent log. The line
    `Guardian: rule '<id>' classified unsupported (<type> has no mechanism on this host) ...`
    (`guardian_engine.cpp`, logged only on a new or changed classification), between
    `spark_file: worker failing persistently` and
    `spark_file: worker pass recovered after N failure(s)` (Registry:
    `spark_registry: sweeper failing persistently` and
    `spark_registry: sweeper pass recovered after N failure(s)`), shows a rule was classified
    during the episode; it does not show the rule is still unsupported afterwards. Two limits:
    an empty search proves nothing because the agent does not flush its log file after every line
    (#4608; made precise 2026-11-29, #2084: it sets `flush_on(warn)`, so a line at warn or above
    is flushed once the log writer thread has written it, while an info line is not flushed to a
    log file on its own, and the asynchronous hand-off discards the oldest queued line when its
    queue is full, `agents/core/src/log_handoff.cpp`), and
    the Guardian line and the `recovered` lines are logged at info level, so `--log-level warn`
    hides them (the `failing persistently` lines are error level).
  - Alerts. None ships on the query above: `docs/prometheus/yuzu-alerts.yml` deliberately has no
    `YuzuSparkUnsupported` rule. The per-mechanism alert that #2084 tracked as a flip
    precondition has shipped for Windows File and Registry (`YuzuSparkFileMechanismInert` and
    `YuzuSparkRegistryMechanismInert`, severity warning). Those two read the mechanism
    shortfall, not this stuck `unsupported` state. Owner ruling (Dave, 2026-11-28, conditional
    on a live firing, run the same day: it succeeded for the File alert, and the Registry alert
    reached pending only; what it covered is in `docs/user-manual/guaranteed-state.md`): their
    warning severity, and leaving out #2084's
    "while `yuzu_fleet_spark_unsupported` is above zero" condition, are accepted as satisfying
    that precondition. The ruling covers that alert precondition only. The alerts are not tuned
    on fleet data and cover neither Service nor another operating system. Owner ruling (Dave,
    2026-11-29): the liveness remainder of #2084, a dead or wedged Spark worker that is not
    reported (#8985), still blocks the flip; it must be resolved or
    explicitly accepted before the flip.
    An alert on the query above also wants the `for:` hold `docs/user-manual/metrics.md` gives
    for the mechanism series (at least two heartbeats, 60 s at the default 30 s heartbeat; a
    paging alert at least 10 minutes, tuned on fleet data).
- Operator action: none today (see the compensating control). Once Spark is live the gap does
  not announce itself: an Unsupported placement returns `ReconcileOutcome::Inert`, which by
  design does not hold `policy_generation` (`guardian_engine.cpp`, `apply_rules()`), so the
  agent reports itself converged and the server's heartbeat reconcile does not re-push
  (`agent_gen >= current`, `server.cpp`; see the recovery-path note in the
  `#2815 + #2818 + #2833 + #2839` entry above), and the Unsupported branch's own comment says
  `get_status()` is deliberately untouched; `get_status()` itself (`guardian_engine.cpp`) reports
  every stored rule as `errored` unconditionally, so it cannot tell this state from any other.
  After the mechanism has recovered, re-run the reconcile on the affected host, narrowest
  first: restart that agent (`start_local()` re-arms its cached rules through
  `reconcile_rule_locked`), or send the scoped push in `docs/user-manual/guaranteed-state.md`
  section 4 (`POST /api/v1/guaranteed-state/push` with a `scope` that selects only the affected
  hosts and `"full_sync": true`; requires `GuaranteedState:Push`). The fleet gauges cannot name a
  host and the agent log is the only per-host evidence, so an operator who cannot identify the
  affected hosts is left with the same push over a wider scope, at the cost below. Avoid the
  fleet-wide route (a
  Baseline deploy issues a `full_sync` to every agent connected to the server that handles it, `guardian_routes.cpp`): a `full_sync` reaches
  every in-scope agent: before #4415 it tore down and re-armed every rule there (R5.7 (g)(1);
  its cost is the #3990 blackout, `docs/spark-rebuild-baselines/3990-fullsync-blackout-run.md`,
  measured before #4415); since #4415 a rule that is healthy and unchanged is skipped (AC-18)
  and the rest are rebuilt. It also re-classifies any host still in an episode. No further runbook exists: R5.7 (g)(1) and the operator manual say
  only that the rules stay disarmed until the next reconcile or an agent restart.
- Compensating control: `prefer_spark_` is false in production, so the Unsupported placement
  cannot occur today. `agent.cpp` constructs `GuardianEngine` with the two-argument form, so
  `prefer_spark` takes its default `false` (`guardian_engine.hpp`), and
  `GuardianEngine::reconcile_rule_locked` classifies only when
  `try_spark = prefer_spark_ && spark_availability_ == Available`. The gap is disclosed in R5.7
  (g)(1) of `docs/spark-stage2-guardian-consumer-design.md` and in the operator manual. `inert`
  is reached about 150 ms of backoff after the first failure at the default cadence (R5.7 (g)(4)),
  so once Spark is live an episode does not need to be long to open the window.
- **CONFIRMED and FIXED, merged to `dev` via PR #5021 (`257bfb338`).**
  `SparkMechanismStats` gained an additive `boot_inert` field (declared after
  `inert` for designated-initializer order): TRUE only for the BOOT-TIME case (`start()` could not
  bind the mechanism's OS facility, every `watch()` refused), FALSE for a TRANSIENT
  runtime-degraded episode (Registry's sweeper / File's worker, three consecutive failed passes).
  `spark_file.cpp`/`spark_registry.cpp` split their single `inert_` atomic into `boot_inert_`
  (written only by `start()`) and `degraded_` (written only by the runtime worker/sweeper),
  deriving both `SparkMechanismStats` fields from one pair of local reads in `stats()`;
  `spark_service.cpp` (no runtime-inert concept) reports `.boot_inert` as the same atomic as
  `.inert`. `guardian_engine.cpp`'s `reconcile_rule_locked` now builds its capability set from
  `!ms.boot_inert` instead of `!ms.inert`, so a rule reconciled during a runtime-degraded episode
  Arms (the runtime reports it Committed, `subscription_establishment()` reports `coverage ==
  None` until the mechanism's next successful pass) instead of landing `Unsupported` - closing
  exactly the "nothing re-reconciles when `inert` clears" gap this entry's Detection
  signal/Operator action/Compensating control bullets above describe. The Unsupported branch's own
  log line now distinguishes the two remaining causes: `warn` for "registered but initialisation
  refused at start() (boot-inert)", the existing `info` for "no mechanism on this host at all" -
  `guardian_spark_bridge.hpp`'s `classify()` doc comment and `RulePlacement::Unsupported`'s own
  comment are rewritten to match (the pre-fix wording claimed the capability filter "mirrors the
  heartbeat's own inert-filtering exactly", which is now the defect this fix closes, not an
  accurate description). `boot_inert` stays agent-local only - it is never serialised onto the
  wire or into the heartbeat, so the fleet-level query and the promtool fixtures in this entry's
  Detection signal bullet remain accurate as a description of the REMAINING (boot-inert-only)
  case, and the per-mechanism alert this entry's Detection signal bullet once recorded as
  missing has since shipped for Windows File and Registry (#2084, see that bullet) - the #4685 fix itself adds
  no new telemetry. Registry parity for every test.
- Owner: fixed ahead of PR-5 by the author of the #4685 fix series, not deferred to the PR-5 (F14
  flip) author as this entry originally assumed.
- Milestone: #4685 itself - fixed and merged via PR #5021.
- Revisit trigger: fired, and resolved. Criterion-10 sign-off and the F14 flip are no longer
  blocked by this entry, now that PR #5021 has merged (note added 2026-11-29, #2084: the separate
  #2084 liveness blocker recorded above, under this entry's "Alerts" item, still applies). What changed: the pre-fix "capability set
  keys off the UNION `inert`" defect (Detection signal/Operator action/Compensating control above)
  is fixed by the additive `boot_inert` split described in the paragraph above - a runtime-degraded
  episode no longer strands a rule `Unsupported` with nothing to re-reconcile it on recovery. The
  severity the #4658 governance ledger recorded (`gap-a-guardian-no-rereconcile`, LOW while
  `prefer_spark_` is false, HIGH and blocking at the F14 flip) no longer applies now that this fix
  has landed, since the wrong outcome it described can no longer occur regardless of
  `prefer_spark_`.

**#4704** (File worker / Registry sweeper: a blocked log sink stalls the mechanism thread - on
Registry while holding `mu_`; found by #4658's governance run)
- Detection signal: none dedicated, before or after the fix. Before: a stalled sink on the
  Registry sweeper showed only as `arm()`/`disarm()` latency on the registry type (the
  `SparkEngine` per-type lock queued behind the mechanism's `mu_`), with `stats()` still live, so
  `yuzu.spark_mechs` and every counter read healthy. After (corrected 2026-11-29, #2084; this
  sentence said the sweeper's own loop and `stop()`'s join waited for the sink): since #4666
  PR-2 the agent logs through an asynchronous hand-off (`agents/core/src/log_handoff.cpp`,
  `overrun_oldest`), so a blocked sink does not by itself hold up the File worker's or Registry
  sweeper's loop, or `stop()`'s join of that thread. It holds up the log writer thread: lines
  arrive late and, once the queue is full, the oldest are discarded. No alert ships and the fleet
  series cannot see a sink stall on either mechanism; the agent log itself is what is stalled.
  Read from the code, not measured on these two mechanisms. The same correction applies to the
  "shared worker-loop stall" wording in the Revisit trigger bullet below.
- Operator action: none specific to Yuzu. Find and clear the sink stall (a reader-less stderr
  pipe under journald/Docker, a full or hung log volume, a stuck rotation). Corrected
  2026-11-29 (#2084; this bullet said a restart was bounded by the 20 s `ShutdownDeadlineGuard`
  ending in `hard_exit(4)`): if a sink is still blocked at shutdown, the log teardown gives up
  after 2 s (`kLogTeardownGrace`) and the process exits with code 5 (`kLogTeardownExitCode`,
  `agents/core/src/log_handoff.hpp`). The 20 s guard is not what bounds this path.
- Compensating control: `prefer_spark_` is false in production, so no rule is armed through
  Spark and the Registry sweeper serves no watches; its failure branch needs a pass to throw
  (allocation failure) with something due, which an observe-only engine with no watches never
  has. The pre-fix window in a shipped build was therefore effectively zero; at the F14 flip it
  would have opened at every runtime-inert episode, which is why this gated the flip.
- **CONFIRMED and FIXED, PR #5004 (branch `fix/spark-4704-registry-sweeper-log-off-lock`, merged
  `063885c9e`, 2026-09-27).** Ruled 2026-09-24 (Dave, on the issue): fix at minimum scope, mirroring
  File's shipped #4658 shape, not the shared-async-primitive option. `sweeper_main()` now
  captures a value `PassOutcome` (failure count, backoff ms, flipped-inert, recovered) under
  `mu_`, releases the lock on the branch's existing unlock, and writes the line through a
  static noexcept `log_pass_outcome()` - content, level and the 1/2/4/8 gate byte-identical to
  the lines it replaces. Verified red-then-green on DGRHP (MSVC 19.44): three new cases park the
  sweeper inside the sink on each of the three lines (`PfStallLogger`'s `on_hit` blocking on a
  test gate) and require `set_registry_test_controls_for_test()` - a bare `lock_guard(mu_)`
  taker - to complete while the sweeper is still parked (`hits() == 0` at that point, since the
  sink counts only after the parked call returns); moving `log_pass_outcome(po)` above
  either `lk.unlock()` makes the matching case(s) fail at the 2 s wait (red run recorded in the
  PR). The pre-existing sre6-1 case (`#2012 PR-B1`) still pins the counters, backoff and inert
  flip/clear. One deliberate consequence of the mirrored shape: a throwing log write on the
  sweeper now loses that line instead of terminating the agent (the lines sat outside the pass's
  catch before). Residual, not fixed here: Registry's per-key `warn` lines in
  `fail_backend_locked()`, `resolve_probe_locked()` and `park_lost_locked()` are still written
  under `mu_` (a different shape, outside the ruling) - #4999. R5.7 (g)(4), the operator manual's
  "Diagnosing an inert File worker or Registry sweeper" and section 7 above corrected from "the
  two mechanisms are not the same shape" to the shared shape.
- Owner: fixed ahead of PR-5 by the author of the #4704 fix, not deferred to the PR-5 (F14 flip)
  author.
- Milestone: #4704 itself; PR #5004.
- Revisit trigger: fired, and resolved for the three sweeper pass-outcome lines. **Not
  risk-accepted** - nothing here is accepted; the shared worker-loop stall stays a disclosed
  limit under R5.7 (g)(4), and the residual sites are #4999's to close. Severity as the #4658
  ledger recorded the runtime half (`UP-2b-blocked-sink-runtime-stall`): SHOULD for the #4658
  merge; HIGH and blocking at the F14 flip had it stayed open, per section 7's precondition.

**Pulled out entirely, not risk-accepted here**: #2797's legacy-branch half (ruled 2026-09-02 to be tracked outside this plan) - a live
defect in currently-shipping legacy `IGuard` code, unrelated to whether the flip happens.
Needs its own fix + timeline, tracked separately. Only #2797's spark-branch half (fixed by PR
#3821) was ever flip-relevant.

**#7875** (a File watch stays Faulted forever when a cancelled directory read never completes - review id UP-1)
- Detection signal: the `path_lost_stuck` debug counter and one warn after 30 s. The counter is not exported (#7658),
  so on a live agent the warn is the only signal.
- Operator action: none exists beyond restarting the agent or `--spark-disable`; the watch is observe-only and
  does not recover by itself. Not confirmed as a documented runbook step.
- Compensating control: Spark File is not live (`prefer_spark_` is false in production), so only rig-flipped agents can
  meet it. No escalation code is built.
- Owner: Dave (repository owner), who ruled it an accepted observe-only residual. The same person authored the commits, and
  no independent adjudicator reviewed the ruling.
- Milestone: not assigned.
- Revisit trigger: before any `prefer_spark` flip.

**#7877 items 31, 32 and 33 and the File away-and-back residual** (a Registry or File watch can read Healthy and
stay deaf after a rename; review ids REG-04, REG-01, REG-02)
- Detection signal: none for items 32 and 33 and the File residual. A watch that missed a rename reports Healthy; the
  Registry `verify_lost` and `verify_undecided` counters are test-only (#7658). Item 31 (R1, 2026-11-25) is detected
  at the sampling bound when the opt-in Registry check is enabled: the watch faults with `registry watch key moved from
  its path` (the held handle's name differs from the one recorded at commit), `registry watch path re-pointed to
  another key` (the fresh open names another key than the held one) or `registry watch hive unloaded`; the new name
  counters are test-only too (#7658). Since the governance fix round a watch whose check cannot decide also logs one
  per-watch warn per blind episode (agent log, key token and status only; it says the watch is not protected until a
  check decides). The residuals for item 31 are a parent renamed away and back inside one interval (not noticed by the sampled check; the R3 PR-A ancestor event chain notices it only through an ancestor it holds a live notification on), UP-1 (an
  administrator-forceable persistent undecided, inherited, closed by R2 item 32) and UP-3 (a deterministic verification
  phase, jitter deferred); see the R1 residual register above. The sub-cases of a per-user key appearing over a held
  machine key and a link re-point were driven on a rig (2026-11-26) and are detected by the fresh-versus-held compare; committed cases pin both (titles ending
  `(#7877 item 31, HKCR)` and `(#7877 item 31, link)`).
- Operator action: none exists beyond restarting the agent or `--spark-disable`. Not confirmed as a documented
  runbook step.
- Compensating control: Spark File and Registry are not live (`prefer_spark_` is false in production), so only
  rig-flipped agents can meet them. The legacy `IGuard` path stays the live detector.
- Owner: Dave (repository owner), who accepted these as documented residuals deferred to #7877 (item 31 for REG-04,
  item 32 for REG-01, item 33 for REG-02; R1 has since changed what item 31 leaves open, see the detection signal
  above; the UP-1 and UP-3 decisions are Dave, no independent adjudicator, 2026-11-26). The same person authored the commits and no independent adjudicator reviewed the acceptance. On 2026-11-16
  the owner ruled that a local administrator defeating a Registry guard is in the threat model, so each of these, and the File "renamed away and back between samples" residual, is an I1
  (security-control failure) at the flip and flip-blocking, not only I3.
- Milestone: not assigned.
- Revisit trigger: before any `prefer_spark` flip.

**The File verification default and the Security-log hazard** (the File twin of REG-15-I2; #7877 items 39 and 48,
#7876; review ids XP-P4, UP-MIT-4)
- Detection signal: none. The audit events are written to the host Security log; Yuzu does not count them.
- Operator action: none exists beyond `--spark-disable`; the runtime off switch is owed (#7876).
- Compensating control: not live (`prefer_spark_` is false). Disclosed in the flip-gate text above, not mitigated:
  File verifies every watched directory every 5 s by default.
- Owner: Dave. Owner ruling 2026-11-16: a pre-flip decision only, either File's default (opt-in like Registry) or the
  audit owner's sign-off. No independent adjudicator.
- Milestone: not assigned.
- Revisit trigger: before any `prefer_spark` flip.

**The opt-in Registry path verification flag** (the residual of the REG-15-I2 mitigation; #7877 item 39, #7876)
- Detection signal: none for the Security-log eviction itself (unmeasured); the boot log line states whether the
  verification is off or on and at what interval.
- Operator action: leave `--spark-registry-path-verify-interval` at its default of 0 where the watched keys carry
  auditing SACLs, and decide the interval per estate before enabling it anywhere.
- Compensating control: the verification is OFF by default, so the default configuration does not open watched keys
  periodically. An estate that opts in keeps the audit-eviction hazard (I2, E4; E4 is not a downgrade).
- Owner: Dave. Owner-accepted residual (2026-11-16), deferred to item 39 and #7876; no independent adjudicator; Gate
  7/8 did not pass on this row.
- Milestone: not assigned.
- Revisit trigger: before any `prefer_spark` flip.

**#10013** (Registry sweeper never sleeps above 256 watches; found by the #9603 Registry-half measurement)
- Detection signal: none dedicated. With 257 or more armed Registry watches the sweeper thread ran about 56,000
  passes a second, about 99.6 percent of one core, on an otherwise idle agent (author-reported, one Windows rig,
  build `b6c1622572`, N=500 idle at both the 5 s and 60 s verification intervals; the bisect put the edge between
  256 watches, normal, and 257, spinning). Pass rates, all author-reported on that rig and build: about 56,000
  passes a second at N=500 (3 runs of 120 s per cell), and 61,000 to 66,000 at N=257 and N=300 (the bisect, 2 runs
  of 30 s each; N=200, 250 and 256 ran about 10 passes a second). The sweeper's CPU is not exported on the heartbeat, and the Registry
  mechanism has no sweeper pass counter at all (its only pass debug counter is `sweep_pass_failed`; `sweep_passes`
  belongs to the File mechanism and is test-only, #7658), so the only signal was the process CPU of the agent.
- Operator action: none specific to Yuzu; not reachable while `prefer_spark_` is false. On the unfixed code the spin
  ends either with `--spark-disable` (a boot-time flag, so it needs an agent restart) or by reducing the armed
  Registry watches to 256 or fewer. A restart alone ends it only if the same watches are not re-armed: the same
  configuration arms them again and the sweeper spins again. Rolling back this fix itself is a binary revert:
  nothing is persisted.
- Compensating control: `prefer_spark_` is false in production, so no rule is armed through Spark and no Registry
  watch exists for the sweeper to serve; only a rig-flipped agent with more than 256 Registry watches could meet it.
- Owner rulings recorded nowhere else in the repository (no dated record exists for either, so no date is given for
  either): (1) the owner ruled that this change may land despite the Spark freeze. `spark_registry.cpp` is a Spark
  file, so this change is inside the freeze scope, and the exemption rests on that ruling alone. The date 2026-11-18
  belongs to the owner's narrowing of the freeze scope to Spark and Guardian files, not to this ruling. The freeze
  list itself is recorded in the owner's local notes only; no committed file states it. (2) The owner ruled the residual
  spins below held, not filed, until push time; they are now filed as #10094, #10095 and #10096 (see accepted gap (c)).
- **CONFIRMED and FIXED in this change (option B, ruled by Dave).** Cause: `sweep_locked()` stopped a pass
  after `kSweepMaxItems` (256) watches and set `nudged_` unconditionally, so the sweeper's next wait returned at once
  whether or not any watch was due. Fix: one wake earns one rotation. A truncated pass that made progress re-nudges
  only while the watch visits counted since the wake's first pass are fewer than the watches present; any other wake
  starts a new rotation, and a pass that processed no watch (its 5 ms budget was spent before the first visit) does
  not re-nudge. Above 256 watches, for a stable watch set, every watch is therefore visited at least once per wake, in
  at least `ceil(N/256)` back-to-back passes, and the sweeper then sleeps on `next_wake_locked()`. The pass loop wraps
  and the counter counts visits against the live watch count, not distinct watches, so a watch can be visited twice in
  one wake (at N=300 the second pass runs 256 visits, 212 of them repeats). The guarantee is for a stable set only: a
  watch erased between passes can end a rotation early (the count includes visits to watches since erased); the
  sweeper releases `mu_` around `run_off_lock` and `unwatch()` and the failed-establishment path erase under `mu_`.
  No owed work is lost: `next_wake_locked()` is recomputed after every rotation, and a Pending, Deferred or
  health-edge-owed watch returns a wake within a sweep cadence (an inserted watch starts Pending), so only an idle
  watch's gratuitous visit can be skipped (see the churn residual below). Below the cap each wake visits each watch
  once (unless the 5 ms budget truncates a pass), so the per-watch visit rate above 256 watches is not identical to
  the 256-watch case. No rate bound exists in either case (D12 row in
  `docs/spark-legacy-delta-registry.md`; the re-arm rate sentence in section 3a, which says the rate is a throughput
  limited by one establishment); that both stay true here is an argument from the 256-watch case plus the rig CPU
  and verification figures below, not a test (accepted gap (a)). Alternative considered and not taken: deleting the
  nudge, which measured 0.58 percent (5 s) and 0.06 percent (60 s) of a core at N=500 idle, 1.21 percent at N=500, 5 s,
  10 changes a second, and 0.26 percent at N=257 (author-reported, same rig and build as below), but lets a finished
  probe or an owed fault edge on an unvisited watch wait up to `ceil(N/256)` sweep cadences.
- Measurement status (author-reported, one Windows rig, `weecolin`; the library was built at `b6c1622572` with only
  the `spark_registry.cpp` hunk of this change applied; the evidence files are local to the author, not committed).
  Provenance (release builds; SHA-256 prefixes): the option B library `adb39022`, built from the unpatched rebuild
  `54f2946b` plus the one hunk, both at `b6c1622572`; the cells ran on 2026-12-08, 15:20 to 18:08 UTC, on the rig
  `weecolin`.
  Sweeper-thread CPU, percent of one core, mean of 3 runs of 120 s each:
  N=500, 5 s verification interval, idle: 0.60 (range 0.58 to 0.63; unpatched 99.6);
  N=500, 60 s, idle: 0.06 (unpatched 99.6);
  N=200, 5 s, idle: 0.167 (a same-build unpatched control 0.178, an earlier unpatched run 0.175), so N at or below
  256 is unchanged;
  N=300, 5 s, idle: 0.37; N=257, 5 s, idle: 0.29;
  N=500, 5 s, 10 changes a second: 1.44 (range 1.38 to 1.52), the only cell over the 1 percent bar. The owner ruled
  it not a blocker; it is tracked in #9651.
  Zero lost verifications in every cell. Per-pass CPU p99 was at most 0.51 ms in every cell; the `mu_` hold per pass
  was not measured as such, so the "`mu_` held below 5 ms at p99" clause of the #9603 acceptance is not claimed met.
  Two 600 s cells (N=200 and N=500) are single runs. Under 1 percent of a core at 500 idle watches at both
  intervals is met on this evidence. The four new cases (`[10013]`, `agent spark registry sweeper
  scale (#10013)`) have two rig runs, both author-reported, on the same rig, with the evidence local to the author and
  uncommitted. First, on 2026-12-09 (01:19 UTC): the first three cases passed in 3 of 3 runs, about 1.6 s each (1.62 to
  1.68 s) and about 5 s together (4.95 to 4.97 s wall), against the library and test executable built from `505a539b90`
  (library `ac606e95`, executable `c3cfdf39`; not the `adb39022` library above). That run used the test code of
  `505a539b90`, BEFORE the RAII change to the test's scratch-key owner and the `passes > pre` guard in the
  zero-progress case, before the quiet-window bound was raised from 2 to 10 passes, the meson timeout was set to 60 s
  and `is_parallel: false` was removed from the entry, and before the fourth case existed. Second, on 2026-12-10
  (the rig lock held 14:35:08Z to 14:44:03Z; release build): the merged tip `3eb0b9925a` (the merge with `origin/dev`
  compiled; incremental build 314 s, exit 0; test executable SHA-256 prefix `eeedad7c341d856d`, agent-core library
  `d625514cea226bcf`; the later rebuilds used to restore each variant produced a library with a different hash from
  the same source, link non-determinism) ran all four cases, and all four passed in 3 of 3 runs: 257 idle watches 1.63 s,
  the 256 control 1.63 to 1.64 s, the zero-progress case 1.67 to 1.68 s, one nudge at 500 watches 2.26 to 2.27 s; 7.3 s
  wall for the four (a fourth run with `--durations yes` gave 7.27 s, and the restored final rebuild 7.25 s). The
  Registry sweeper-scale entry is therefore measured, replacing the earlier "under 15 s" estimate: 7.3 s is about 12
  percent of its 60 s meson timeout, inside the 50 percent budget rule of `docs/testing/unit-test-conventions.md` (at
  the 6x I/O amplification that rule leaves headroom for, about 44 s, still under 60 s); it was measured on an otherwise
  idle rig, not a CI runner. The four cases compiled and ran on the rig at tip `3eb0b9925a`; they have still never run
  on a CI Windows leg. The run left no scratch key behind (4 `SparkB1_` keys before and 4 after, every run). A subset of
  the Registry mechanism cases (39 cases of `test_spark_mechanism.cpp`, selected by exact name; 898 assertions, 27 s)
  also passed on the fixed tip; the Registry cases that write `HKCU` keys outside the `SparkB1_` prefix, the case that
  changes a DACL on its scratch key and the `[r3chain]` cases were not run.
- Accepted gaps, recorded and not fixed here:
  (a) No test proves that a watch beyond position 256 is still served, or measures its harvest latency (the plan's
  tests 2 and 3; the owner ruled to skip them, and they pass on the unfixed code as well). The pacing claim above is
  therefore backed only by the 256-watch equivalence argument and the rig CPU and verification figures. The test
  is tracked as outcome 5 of #10096.
  (b) The "fails on unfixed code" property was OBSERVED on the rig on 2026-12-10 (author-reported, one rig, evidence
  local to the author and uncommitted) for the 257-watch case, the zero-progress case and the rotation-at-500 case:
  rebuilding the tip with the unfixed `spark_registry.cpp` (the `b6c1622572` file, identical to `origin/dev`'s), all
  three failed at their `stable_for` settle checks and the 256-watch control passed, as designed (28.5 s wall for the
  entry, not killed by the 60 s timeout). The earlier attempt on 2026-12-09 had been blocked because the unpatched
  library would not load against the test executable on the rig (0xC0000139). What stays reasoned is the mechanism
  (why each fails) and the unfixed pass rates in the quiet windows, which the run did not reach or record.
  (c) The residual spins and the other follow-ups named below are filed as issues (the owner had held them until
  push time): #10094 (the wake cost above 256 watches: UP-5, UP-6, UP-7, and the churn early end of AR-1 and
  UP-4), #10095 (the three older sweeper edge cases: UP-8, UP-10 and the Pending watch with no call past its health
  grace) and #10096 (test hygiene: UP-1, UP-2, UP-3, UP-11, AR-2, AR-5, AR-6, QE-GAP-A (the position-256 test of gap (a)), the surviving mutants and the
  meson timeout of BUILDCI-P4-1, whose timeout choice stays the owner's decision). Related, already filed: #9651
  (the Deferred wake rate and the churn cell) and #4229 (Registry exception-safety follow-ups).
  (d) Narrowed by a fourth case, added after the governance runs (re-reviewed once by governance agents; compiled and
  run on one Windows rig at tip `3eb0b9925a`, never on a CI Windows leg). The first three cases cannot tell a rotation
  that completes from a single pass only: a mutant that never continues a rotation (the body of the
  `processed > 0 && sweep_rotation_visited_ < watches_.size()` branch deleted) passes all three. The fourth case arms 500 watches, nudges the settled sweeper once through the
  test-control call and requires the passes it earns to be 2 to 4 (expected exactly 2: 256 visits, then 256 more, 512
  >= 500), then repeats with a second nudge; each nudge is measured once.
  OBSERVED on the rig on 2026-12-10 (author-reported, one rig, one run per mutant, evidence local to the author and
  uncommitted), case 4 kills two mutants, and only case 4 fails in each: the never-continues mutant (one pass per
  nudge, delta 1; case 4 failed in 2.28 s, the other three cases passed) and the mutant that never zeroes
  `sweep_rotation_visited_` in `sweeper_main()` (the count only grows at truncation sites and arming past 256 watches
  has already raised it, so the FIRST nudge is a single pass, delta 1; same result). The other kills below are
  reasoned from the code, NOT run: a continuation that sets `sweep_rotation_pending_` but not `nudged_` (the sweeper
  sleeps after pass 1, delta 1); and the removal of the `!sweep_rotation_pending_` guard in `sweeper_main()` (the count
  is zeroed on every wake, so the rotation never ends and the settle fails; the 257 case fails the same way). The
  `< watches_.size()` test removed (the sweeper never sleeps above 256 watches) is reasoned to be killed by the 257
  case and by this case's first settle; `processed > 0` removed is reasoned to be killed by the zero-progress case only
  (case 3), and to survive the 257 and 500 cases, whose passes always have visits.
  Still open, as honest residuals: the `<` to `<=` mutant is expected to SURVIVE (at N=500
  the count after pass 2 is 512 and `512 <= 500` is false, so it behaves like the original; the two differ only where
  the count lands exactly on the watch count, for example N=512, where the mutant runs one extra pass: a
  near-equivalent mutant, one wasted pass and no wrong result; killing it would need N=512 and an exact count that a
  stray wake defeats); a continuation threshold of `2 * watches_.size()` is not killed (four passes at N=500, which is
  the upper bound of the 2 to 4 range: an over-rotation, wasteful and not wrong); and the never-continues mutant plus
  one stray single-pass wake would pass (unlikely; it needs a stray wake in the window of each of the two nudges).
  A defect that suppresses exactly ONE nudge in the whole case (a hysteresis reset such as `visited_ > 2 * size`, or an
  alternating flag) gives delta 1 on that nudge and fails the case, because each nudge is measured once: the second
  nudge guards the shape where state sticks after one rotation. Known flake, LOW (adversarial review 2026-12-09,
  ledger row AR-2): a scheduler stall of more than 5 ms between the pass's `t_start` (`spark_registry.cpp`, about line
  4347) and its first visit makes correct code run one zero-progress pass (no continuation), so a nudge earns one
  pass, delta 1, and the case can false-red. A rerun clears it. A bounded retry was tried and REMOVED by owner decision
  (Dave, repository owner, this session): a retry lets a defect that suppresses exactly one nudge pass, which the
  quality review rated BLOCKING (ledger row QE-AR2-1), and the owner judged a rare rerun the lesser cost. The
  never-continues-plus-stray-wake residual is back to its original single-chance form. The flake was not observed in the
  3 rig runs of the fixed code on 2026-12-10, a sample too small to bound its rate. Mutants run on the rig: the
  never-continues mutant and the never-zeroes mutant only. NOT run, so still reasoned: the `<` to `<=` mutant, the
  `2 * watches_.size()` threshold, the never-continues mutant plus a stray wake, the `processed > 0` removal, the
  `< watches_.size()` removal, the guard removal and the `nudged_`-less continuation.
- Residuals, not fixed here: a pass whose budget is spent before its first visit while a watch is due still retries
  at once (a spin with starvation while the cause lasts, N-independent); a Pending watch with no call past its
  health grace keeps the wake in the past (whether a durable instance is reachable is not established); the
  verification start-up ramp (#8847); the Deferred wake rate and the churn cell over 1 percent (#9651).
  Known and not fixed here, found in governance (each is an option for a later change, not a decision; the owner has
  not ruled on any code cap):
  (#10013 UP-5) Per-pass reserve cost: every pass reserves its containers for `min(N, 256) + 1` visits whatever the
  rotation has left, which costs most when passes are slow; the reserves could be sized from the remaining rotation.
  (#10013 UP-6) Wake-rate multiplier: `on_fire` calls `nudge_locked()` unconditionally (after the fire is
  recorded and again after its probe launch), and each nudge on an idle sweeper starts a full rotation. Anyone with write access to a watched
  key can fire it, so the rate is not gated on the actor. A hot watched key firing about 500 times a second with
  N=500 is about 250,000 visits a second (500 x 500), about 50 percent of one core at the measured p99 of 0.51 ms
  per 256 visits (250,000 / 256 x 0.51 ms, about 0.5 s of CPU per second). Both the visit rate and the CPU figure are
  derived, not measured: the 0.51 ms is a p99 from idle cells, the callback and re-arm cost is excluded, and nudges
  that arrive while a rotation runs coalesce, so the real figure is lower or higher by an amount not measured. Same
  family as the churn cell (#9651); the exposure is dormant while `prefer_spark_` is false. Below 257 watches one
  wake already visited every watch once, so this fix does not add it.
  (#10013 UP-7) Wrap revisit waste: above 256 watches the pass loop wraps and repeats watches already visited in the
  wake (212 repeats at N=300); the second pass could be bounded by `N - sweep_rotation_visited_`.
  (#10013 AR-1) Churn: "every watch is visited at least once per wake" holds only for a stable watch set. The
  rotation counts visits against the live `watches_.size()`, and a watch erased between passes can end a rotation
  while a surviving watch is unvisited. Owed work is re-woken by `next_wake_locked()` (above), so only an idle
  watch's gratuitous visit can slip, and it is picked up at the next wake. Found by the external adversarial review
  (2026-12-09; two reviewers independently); the wording was corrected in the code comments, this record, the
  changelog fragment and the test header, and the code is unchanged. It supersedes the governance ledger's earlier
  UP-4 row, which judged an early-ending rotation INFO and left the claim unqualified. Tracked in #10094.
  (#10013 UP-8) Inherited: `sweep_cursor_` is assigned before the visit body, so a watch whose visit threw (the pass
  is retried) waits until the next rotation reaches it.
- Owner: Dave (repository owner), who ruled option B and is also the approver of this change. The commits were
  authored by Claude under the owner's git identity, and no independent adjudicator reviewed the ruling.
  Compensating review: the commits carry the owner's identity and the owner is also the approver, so author, owner
  and approver are one identity, and independent review of the pull request is the only compensating control.
- Milestone: #10013; the measurement belongs to #9603.
- Revisit trigger: before any `prefer_spark` flip (the #9603 Registry-half re-run on the fixed build is done, see
  the measurement status above); and when exporting sweeper passes per second, or its CPU, is wanted so that a spin
  can be detected fleet-side (#7658 does not cover a Registry sweeper pass counter).

## 6. `--spark-disable` rollback drill procedure

`--spark-disable` is the sole rollback lever (a standing ruling, not re-litigated here). It
is **boot-time, restart-required** - accepted with that limitation. **It does NOT fix #4252**
(the compliance-rollup double-count, §8/§1) - that defect is legacy-triggered, not
`prefer_spark`-dependent, so flipping this back does not correct a wrong fleet/by-baseline
`%compliant` figure caused by it; do not diagnose that symptom as a rollback failure. **Scope
note**: this
procedure is a UAT-drill spec, written against zero production fleet. It is single-agent
(one restart at a time) with no fleet-wide orchestration story - flipping this on N agents
during a real incident is N individual restarts, not covered here. Persistence across restarts
is the unit's `EnvironmentFile=-/etc/yuzu-agent/yuzu-agent.env` (#3851) - Linux/systemd
packages; Windows and macOS service configuration is outside this issue, tracked at #3973.
Treat this as the
drill procedure for evidence collection, not yet a production incident runbook. **Path note**:
deliberately `/etc/yuzu-agent/`, not the shared `/etc/yuzu/` - a co-installed `yuzu-server`
package re-asserts `/etc/yuzu` as `0750 yuzu:yuzu` on every install/upgrade, and that
different service account can unlink/replace a file inside it regardless of the file's own
mode; `/etc/yuzu-agent/` has no such collision.

1. Confirm current state: agent running with `prefer_spark` active, spark armed on at least one
   rule, drift/heartbeat evidence flowing (criterion 5's UAT smoke precondition).
2. Flip the flag - persist it, then restart.

   **On Rig B (the §8 drill rig, foreground)** - this is the drill path, run this on the
   shared box, not the systemd form below:
   ```bash
   YUZU_AGENT_SPARK_DISABLE=1 ./yuzu-agent ...
   ```

   **Production systemd form** (recorded here for the eventual incident runbook - do not run
   this against a shared or hands-off host):
   ```bash
   sudo mkdir -p -m 0750 /etc/yuzu-agent
   sudo touch /etc/yuzu-agent/yuzu-agent.env
   sudo chown root:root /etc/yuzu-agent/yuzu-agent.env
   sudo chmod 0600 /etc/yuzu-agent/yuzu-agent.env
   sudoedit /etc/yuzu-agent/yuzu-agent.env   # replace any existing content with exactly one line: YUZU_AGENT_SPARK_DISABLE=1
   sudo systemctl restart yuzu-agent
   ```
   Exactly one `YUZU_AGENT_SPARK_DISABLE=1` line - `sudoedit` opens existing content, so
   replace it rather than appending on a repeat drill run; no `export`, no shell syntax, no
   trailing inline comment (systemd's `EnvironmentFile=` parser does NOT strip a trailing
   `# ...` the way a shell would; the whole rest of the line becomes part of the value, which
   then fails CLI11 parsing at boot - see the recovery note below). An empty file (e.g. from
   `touch` with no `sudoedit` yet) behaves exactly like a missing one - both apply zero
   variables. Drop-in alternative: `sudo systemctl edit yuzu-agent` with `[Service]`
   `Environment=YUZU_AGENT_SPARK_DISABLE=1` (`EnvironmentFile=` overrides `Environment=` when
   both exist; an `ExecStart` override is unaffected, since the variable binds via
   `->envname`, and a CLI flag always wins over the environment). Roll-forward: remove the
   assignment and restart - not `=0` (works today, per CLI11's source, but the runbook
   shouldn't couple to that implementation detail). **Package-upgrade note**: an `.rpm`
   upgrade auto-restarts the unit (`%systemd_postun_with_restart`) and so picks up a pending
   env-file change on its own; a `.deb` upgrade only reloads the unit definition (`systemctl
   daemon-reload`) and does NOT restart the process - the env change stays pending until an
   explicit or otherwise-triggered restart. **Recovery from a malformed value**: a bad value
   (not a missing file - see above) fails CLI11 parsing at boot, and `Restart=always` +
   `StartLimitBurst=5`/`StartLimitIntervalSec=300` (top of this unit) will crash-loop the
   agent into `failed` state within ~50s. Fix or remove the offending line, then
   `sudo systemctl reset-failed yuzu-agent` before `restart` - a plain `restart` alone does
   NOT clear a `failed` state once the burst limit trips. The actual parse-error text is not
   in yuzu's own logs (it fires before yuzu logging initializes) - it's in
   `journalctl -u yuzu-agent`. Evidence it took - run the redirection inside the privileged
   shell, not the calling one:
   ```bash
   pid="$(systemctl show -p MainPID --value yuzu-agent)"
   sudo sh -c 'tr "\0" "\n" < "/proc/$1/environ" | grep -Fx "YUZU_AGENT_SPARK_DISABLE=1"' sh "$pid"
   ```
   (`systemctl show -p Environment` does not list `EnvironmentFile=`-sourced vars.) On Rig B
   (foreground, no systemd unit), substitute the shell's own PID for `MainPID`: `pid=$!`
   right after backgrounding the foreground command, or `pgrep -f yuzu-agent` if it's already
   running - `systemctl show` has no unit to query for a bare foreground process. The
   boot-time branch at `agent.cpp:1195–1197` short-circuits `SparkEngine` instantiation
   entirely when this is set - `spark_engine_` stays null, and the boot log records the
   literal string (note: an em dash, not a hyphen, at `agent.cpp:1196` - a plain-hyphen grep
   will not match it) `"SparkEngine: disabled by --spark-disable — not instantiated; Guardian
   detection path = legacy IGuard (enforcing)"`.
3. Confirm legacy enforcement resumed: the same-boot `wire_spark_engine()` call
   (`agent.cpp:1254`) records `SparkAvailability::SparkDisabled`, and the `SparkDisabled` case
   of the backend-derivation log switch (`:1269–1272`) reports `detection backend = legacy`
   regardless of `prefer_spark`'s compiled-in value - SparkDisabled always means legacy,
   unconditionally. Verify via the `yuzu.guardian_backend` heartbeat tag on the next beat (or the device's `guardian_backend` field, or `yuzu_fleet_guardian_backend{backend="legacy"}` after the next sweep). All three are the agent's own report: they corroborate but do not prove that enforcement resumed, and in a one-agent drill the fleet gauge cannot name the drilled agent, so the device field is the discriminating check.
4. Confirm no spark state leaks: both sub-checks follow directly from step 2's
   `spark_engine_` staying null - with no `SparkEngine` instance, there is nothing to hold an
   armed subscription and nothing to drain an outbox from, by construction, not by a separate
   runtime check. What IS an independent observable: `spark_running`/`spark_disabled` posture
   keys reflect the disabled state fleet-side.
5. Record the drill's timing (boot-to-legacy-enforcing latency) and any anomaly as this
   criterion's evidence (§2 criterion 5). **If legacy enforcement does NOT resume after the
   restart** (step 3's checks fail): this is not currently a documented failure path - escalate
   rather than retry silently, and treat it as a §5 risk-register candidate in its own right.

## 7. Post-flip programme order

**PR-5's own deliverable, before this programme starts**: `docs/user-manual/guaranteed-state.md:352`
already makes an operator-facing promise that spark's default posture is documented "ahead of
that flag flipping so a pilot's network monitoring is not surprised by it later; see Behaviour
changes (upgrading.md) for how you'll be told when that flag actually flips." PR-5 (the flip
itself) must close that loop: update `guaranteed-state.md`'s posture table, add the
`upgrading.md` Behaviour-changes entry, and add a `changelog.d` fragment - none of which are
named anywhere else in this doc's PR sequencing, and the promise is already live in a shipped
doc today, so it cannot be silently missed when PR-5 lands. **A second, separate deliverable,
added here so it isn't missed the same way (#4044's own resolution is recorded only in §1's
Sign-off cell and §8, neither of which this checklist otherwise references):** `guaranteed-
state.md:15`'s "Linux systemd service guard is still observe-only on the compliant edge" wording
must be edited in the SAME PR - scope it to the legacy guard and note spark's dormant parity fix
per #4044's RULED (a) - or PR-5 ships the flip while the doc still describes the pre-flip world
as current. **A third, conditional deliverable (enterprise-readiness, Gate 6):** if **#4252**
(the compliance-rollup double-count) is STILL OPEN when PR-5 ships, its `upgrading.md`
Behaviour-changes entry must also name #4252's operator-visible symptom - the fleet/by-baseline
`%compliant` figure over-counts `notimpl` for any Linux Service rule that already has a real
status row - and the workaround (the per-device drill-down is unaffected and stays accurate;
trust it over the aggregate for Linux Service until #4252 is fixed). Fleet-agnostic wording, not
pilot-only: any fleet with Linux Service rules and no prior drift history gets this as a FIRST
exposure at the flip, not a widening (§8's tenth-round paragraph). If #4252 is fixed before
PR-5 ships, this deliverable is moot and can be dropped. **A fourth deliverable (sre and chaos-injector, `/governance` on the #4606 benchmark
instrumentation), owned by the PR-5 author:** that change adds always-on `info`-level
`Guardian T_detect` / `Guardian T_wire` / `Guardian T_server` log lines. The server-side `T_server`
line and the agent's legacy drift-sink `T_wire` line are live today; `T_detect` and the Spark-outbox
`T_wire` line stay dormant until `prefer_spark`. They are benchmark diagnostics and have no kill
switch other than `--log-level`. The trigger is #4606 closing (the benchmark campaign concluding):
at that point, or no later than the PR-5 merge if that comes first, they must be retired or their
emission moved behind a bounded non-blocking hand-off; left unrecorded they ship into the flip as
permanent unconditional log volume. The retirement and the hand-off are tracked in #4666.

**A fifth deliverable (Gate 8 enterprise-readiness, #7877 R3 PR-A), owned by the PR-5 author:** when `prefer_spark_` flips, remove every hard-coded sentence saying the Registry spark is "not enabled in any shipped agent" (each is true today and false after the flip), in these files: the `--spark-registry-path-verify-interval` help text in `agents/core/src/main.cpp`; the effective-state boot line in `agents/core/src/agent.cpp` (inside the `_WIN32` block that logs it); the Registry paragraph of `deploy/config/yuzu-agent.env.example`; the Registry paragraph of `docs/user-manual/guaranteed-state.md` (around line 82, the sentence "not enabled in any shipped agent" in the chain's heading) AND the `--spark-registry-path-verify-interval` paragraph of the same file (around line 838, which says "No shipped agent arms a Registry spark watch today": a second sentence that is false after the flip); and the changelog fragment `changelog.d/7877-registry-ancestor-chain.security.md` (the fragment in the tree until release; after release the flip's own fragment states the new posture instead). The PR-B interval-default flip removes only the interval layer, so it does not remove these sentences: they stay true until `prefer_spark_` is true for some agent.

**Note (2026-11-29, #2084): the paragraph below is kept as written on 2026-09-20; its
present-tense statements that these lines are written synchronously, and that a blocked log sink
stalls the thread writing one, are superseded.** The agent's lines now go through the
asynchronous log hand-off (#4666 PR-2, `agents/core/src/log_handoff.cpp`, `overrun_oldest`) and
`T_server` through its own asynchronous logger (#4666 PR-4,
`server/core/src/guardian_ingest.cpp`). A blocked agent log sink now stalls log delivery and the
log teardown (2 s, exit code 5), not the writing thread. The status updates of 2026-09-25,
2026-09-28 and 2026-10-03 that follow the paragraph record the change.

**NEW precondition for the F14 flip (added 2026-09-20, #4606 Gate 8 adjudication): synchronous
benchmark log writes on the detection and delivery threads must be gone or non-blocking before
`prefer_spark` goes true.** The lines are written synchronously: `T_detect` on the Spark consumer
thread (Event passes) and on the convergence lane and priority threads, and the Spark-outbox `T_wire`
on the detached send worker of its lane. The Spark runtime's own log lines are also synchronous writes
made while holding `registry_mu_` (for example the arm-committed line at every arm commit, and the
late-arm, sweep-residue, #4508, lifecycle-capacity and subscription-lost lines). They predate #4606 and
are not benchmark lines, so the same non-blocking requirement applies to them as a bounded hand-off,
not as retirement: the arm-committed line is the #3990 driver's measured contract and must stay. (The
architect adjudication below covered the `T_*` lines; the runtime lines are recorded here as the same
requirement and were not separately adjudicated.) Once Spark is live, a blocked log sink stalls
whichever of those is writing. The Gate 8 review of #4606 traced consequences that include a full
consumer queue dropping `SparkEvent`s and delayed subscription recovery (read from the code, not
reproduced), and the convergence lanes have no queue, drop or detach containment, so a fix has to cover
them and not only the consumer and send worker. Criterion: before the flip, retire the benchmark lines
or move their emission behind a bounded non-blocking hand-off, and move the Spark runtime's own lines
above behind one too; the arm-committed line is never retired. A default-off runtime flag is not sufficient by itself,
because the write is still synchronous whenever the flag is on. On the live legacy path the same
exposure is not new for `T_wire` on the guard worker (other `info` lines are already written on it),
but per the adjudication `T_server` is, at thread level: for a guardian-only agent stream it is the
first per-event `info` line in the Subscribe handler (which already writes an `info` line when a
stream opens, and one when a command completes inside its read loop). The architect Gate 8 reviewer
adjudicated ACCEPT-WITH-PRECONDITION: the live legacy path and the dormant Spark path each derive
MEDIUM for the #4606 diff, and a flip PR still carrying synchronous writes derives HIGH and is
BLOCKING. This precondition is tracked in #4666.

**Status update (2026-09-25, Windows since measured — see the 2026-10-03 entry below): #4666
PR-1 and PR-2 have landed; the precondition above is substantially addressed, with one
residual gap flagged, not fully closed.** PR-1
(`agents/core/src/log_handoff.hpp/.cpp`, merged as #4970) built the bounded async log
hand-off primitive standalone, wired into nothing yet. PR-2 (`main.cpp`/`service_win.cpp`,
this doc's own #4666 references above) installs that primitive as the process's spdlog
default logger, so every bare `spdlog::` call anywhere in the process, including the
Spark runtime's own arm-committed/late-arm/sweep-residue lines and the `T_wire` line on
the legacy guard worker, now enqueues onto the bounded async queue and returns rather
than blocking on sink I/O, on Linux confirmed and Windows inferred (single spdlog
registry per process, measured directly on Linux via `tests/unit/test_log_handoff_multi_image.cpp`
and `tests/shell/test_spdlog_registry_identity.sh`). The two fixtures differ on Windows,
not agree: the shell probe has an explicit Windows leg that SKIPs outright, but the C++
fixture carries no platform gate and does run there — CI's `windows` job exercises the
same `--suite agent` binary — so its MI-1b topology verdict is written (Catch2 `WARN` +
a report file) on every Windows run; that output has simply not yet been pulled from a
CI log and reviewed to turn it into a confirmed finding, which is different from "no
Windows evidence exists." Absent that review, Windows single-registry status is still
only inferred from dynamic spdlog linkage, not confirmed **[Windows since measured — see
the 2026-10-03 entry below]**. See `docs/darwin-compat.md`'s
"spdlog registry identity across images" row for the macOS result, now measured: TWO
separate registries there, with
the exe-image swap load-bearing on the teardown side only (install-side logging already
reaches the async hand-off correctly regardless, since `LogHandoff::install()` is compiled
into the core library). This is the mechanism the precondition asked for: it comes from installing
one process-wide default logger, not from touching each call site individually. What PR-2
does NOT do, despite an earlier PR-1-era header comment predicting it would: it adds no
`drain_log_bounded()` pre-abort breadcrumb calls inside `guardian_engine.cpp` or
`guardian_spark_runtime.hpp` (grep-confirmed absent as of this update). On inspection
neither file has its own `hard_exit()` call site that would need one; the only production
`hard_exit()`s near Guardian/Spark teardown are `main.cpp`'s and `service_win.cpp`'s own
F3 orphan-exit checks, and those ARE wired with a breadcrumb. The still-future `T_server`
piece (server-side, PR-4 in the #4666 ladder) is untouched by either PR-1 or PR-2 and
remains separately tracked.

**Status update (2026-09-28): #4666 PR-4 adds a dedicated logger closing the `T_server` piece
named above — the precondition's server-side half is now addressed too, not only the agent
side. PR-4 is implemented and adversarially reviewed (Kimi + Codex, both PASS) and has since
merged to `origin/dev` (PR #5281, `f7a000fc3`).**
`server/core/src/guardian_ingest.{hpp,cpp}` gives the `T_server` line its own dedicated bounded
async logger (`spdlog::async_logger`, a private 1024-slot `spdlog::details::thread_pool`,
`overrun_oldest` — the same eviction policy PR-1/PR-2 use, sized down since this backs one
diagnostic line rather than the whole process's logging), installed once at boot
(`server/core/src/main.cpp`) over copies of the default logger's own sinks. This is a dedicated
per-line change, unlike PR-1/PR-2's global default-logger swap on the agent: the server's other
Guardian-ingest log lines on the same code path (idempotent-redelivery, event-collision/store-
error, oversized-`detail_json`/parse-failure, and the observation-only blast-radius/alert-router
warning pair) are unaffected and stay on the ordinary
synchronous default logger — only `T_server` itself, the one line the architect Gate 8 review
adjudicated ACCEPT-WITH-PRECONDITION over, moved. Deliberately much lighter than PR-1's
`LogHandoff`: no teardown watchdog — an ACCEPTED exposure, not an eliminated one (corrected by
adversarial review; an earlier draft of this entry overclaimed the bound). The server's
`main.cpp` does have hard-exit machinery (`on_signal_hard_exit`), but it is signal-driven, not
self-armed: the first `SIGINT`/`SIGTERM` takes the graceful `Server::stop()` path, so a sink
that stalls mid-drain leaves a wedged pool join bounded only by a *second* signal or the
deployment's external stop deadline (`TimeoutStopSec=210s` / `stop_grace_period: 210s`, both
shipped configs), not by "a plain SIGTERM" alone — no heartbeat/metrics surfacing either (out of
scope, matching PR-3's still-open agent-side equivalent). Construction/registration failure is
best-effort by design — logged via the default logger and the line is silently skipped, never
`EXIT_FAILURE`. Resource accounting: `docs/resource-ledgers/4666-t-server-async-logger.md`. With
this PR-4 update, all five lines the 2026-09-20 precondition named (`T_detect`, `T_wire` on both
paths, the Spark runtime's own arm-committed/late-arm/sweep-residue lines, and `T_server`) are
non-blocking — but this precondition does NOT close on that basis alone: the 2026-09-25 entry's
own residual, the unreviewed Windows MI-1b CI verdict on the agent-side registry-topology claim
(still only *inferred*, not *confirmed*, per that entry — see above) **[Windows since measured
— see the 2026-10-03 entry below]**, is untouched by this server-side-only PR and remains open
as of this entry. This precondition closes once that Windows review lands (or the residual is
otherwise explicitly discharged), in addition to PR-4 merging. The rest of
the #4666 ladder (PR-3's agent-side heartbeat/metrics surfacing, PR-5's blocked-sink chaos
driver/rig evidence, and PR-6/PR-7's `T_detect`/`T_wire`/`T_server` retirement once `gh issue
view 4606` is closed) is tracked in the `spark-4666-retire-synchronous-log-writes-DELIVERY-PLAN.md`
plan record, not in this section — none of those remaining PRs gate this precondition or the F14
flip on their own.

**Status update (2026-10-03): the 2026-09-25 entry's residual is now discharged — the Windows
MI-1b verdict has been measured, not merely inferred.** Run on real MSVC hardware (weecolin) at
`f7a000fc3`, the same commit PR-4 above merged at: all of MI-1, MI-1b(a), MI-1b(b), MI-3 pass,
and agree with each other and with `dumpbin` import-table evidence (all four images — the exe,
`yuzu_agent_core.dll`, `agent_actions.dll`, the test binary — resolve spdlog's registry-wide free
functions from one shared `spdlogd.dll`). **Windows has ONE shared registry, the same
shape as Linux, not the macOS two-registry shape.** Full evidence, exact commands, and WARN/report
text verbatim: `docs/spark-rebuild-baselines/4666-mi1b-windows-registry-verdict.md`. This closes
the last open residual named above and in the PR-4 entry: both halves of this precondition (the
agent-side registry-topology claim and PR-4's server-side `T_server` fix) are now satisfied, and
this precondition for the F14 flip is CLOSED. **This is a point-in-time attestation, not a
continuously-monitored control**: the measuring fixture's topology verdict is `WARN`-only (by
original design, not a defect of this measurement — see the fixture's own header comment), so a
future regression (a toolchain upgrade, a vcpkg spdlog baseline bump, or a `triplets/x64-windows.cmake`
static-linkage override added for spdlog) would not fail CI on its own; see the evidence file's
own "Scope and revisit triggers" section for what would need to change before this claim is
re-verified, and issue #5286 for giving the fixture its own enforcement.

**Precondition for criterion 10 sign-off and the F14 flip (added 2026-09-21, from the #4606
governance review of the rule-id neutralisation; SATISFIED 2026-09-24 by the #4665 fix landing on
`feat/4665-log-injection-neutralisation`, merge to `dev` still pending as of this entry): agent-side
`Guardian T_detect` and `T_wire` lines may be used as latency evidence only if either every
operator-authored identifier the agent logs is neutralised or rejected at one ingest chokepoint, or
the correlator takes its join set from the server-authored `T_server` line and drops any agent line
whose id is outside a benchmark-authored, charset-checked rule set.** Rule ids and Spark keys (which
embed an operator-authored path) were unvalidated, and many agent log lines still printed them as
authored, so a newline in an id let one forged physical line pose as a benchmark record; the R5.7
driver already reads agent-log lines. **#4665's own final scope turned out broader than this
paragraph originally named** - not just "the legacy file, registry and service guards ... SparkEngine;
the Guardian engine; nine Spark key sites in the runtime" (the Spark runtime's own rule-id lines
were already neutralised ahead of this, PR #4657), but every rule_id/key/path/hive/service-name/
unit-name print site across `guardian_engine.cpp`, `guardian_arm_ack.cpp`, `guardian_spark_bridge.hpp`,
`spark_engine.cpp`, `guardian_spark_runtime.cpp`, `spark_registry.cpp`, `spark_file.cpp`,
`spark_service.cpp`, `guard_file.cpp`, `guard_service.cpp`, `guard_systemd.cpp`, `guard_registry.cpp`
and `guardian_outbox_send_executor.hpp` on the agent, plus `guardian_push_builder.cpp` and
`guaranteed_state_store.cpp` on the server - closing the first branch of this precondition directly
(every operator-authored identifier is now neutralised at print time, and `rule_id` is additionally
rejected at REST/MCP create via `is_valid_rule_id()`). A separate, later-discovered vulnerability in
the SAME family was closed in the same series and was never part of this precondition's original
acceptance criteria: the R5.7 driver's own evidence regexes (`fullsync_blackout_diag.py`) were
unanchored (`.search()` not `.match()`), letting a forged benchmark line hide inside an unrelated log
statement's free-text field with no newline at all - now anchored. An agent-only latency figure may
now be presented as criterion-10 evidence; a regression-net tripwire
(`tests/test_guardian_spark_log_injection_tripwire.py`) guards against a future unwrapped call site
reopening the first branch. Tracked in #4665, which also covered the
documented-but-unenforced `rule_id` charset and pinning the arm-committed line's format for the
driver.

**NEW precondition for the F14 flip (added 2026-09-21, from the #4658 File worker governance run):
#4685 (Guardian rules classified Unsupported during a runtime-inert File or Registry episode are
not re-reconciled on recovery) is now SATISFIED - fixed and merged via PR #5021
(the additive `boot_inert` field, `guardian_engine.cpp`'s capability filter narrowed to
`!boot_inert`); see its section 5 entry, now closed. The
per-mechanism fleet alert tracked in #2084 was a precondition as well: it has shipped for Windows
File and Registry and, by owner ruling (Dave, 2026-11-28), satisfies that alert precondition only
(terms in the section 5 #4685 entry). Owner ruling (Dave, 2026-11-29): the liveness remainder of
#2084, a dead or wedged Spark worker that is not reported (#8985), remains a
precondition for the flip: resolved or explicitly accepted before it. The shipped alert
is an episode detector, not a stuck-state detector
(its `for:` hold means it normally does not see an episode shorter than the hold, and short
episodes are the ones that leave rules stuck), and this entry tracks no alert
on the section 5 query. #4704 (a blocked log sink stalled the Registry sweeper WHILE IT HELD
`mu_`, so `arm()`/`disarm()` on that mechanism stalled with it; File's equivalent lines were
already off-lock) is FIXED (PR #5004, merged `063885c9e`): both mechanisms now write their pass-outcome
lines off-lock, see the section 5 entry. What remains is the shared, disclosed limit of R5.7
(g)(4), corrected 2026-11-29 (#2084; this sentence said a stalled sink stalls the worker's own
loop, bounded only on shutdown, and that #4666's async log hand-off was still to be wired in):
#4666 PR-2 has wired that hand-off in as the process's default logger, so a blocked sink stalls
log delivery and the log teardown (2 s, exit code 5), not the worker's loop - plus the
residual per-key warn sites named in #4999 (Registry) and #5002 (File, untracked mirror,
filed post-#4704), both currently gated by the same `prefer_spark_=false` compensating
control. With the hand-off in place those lines cost formatting and a queue push under the
lock, not sink I/O; both issues were still open on 2026-11-29, and whether their per-site
change is still wanted is to be re-checked on them.**

Two fault-injection scenarios designed at that governance run are not yet run. Their tracking,
stated precisely: the slow or blocked log sink with Spark live (the drain worker once
`prefer_spark` gives it a live caller) is #4666's own acceptance criterion (its rig scenario:
stderr on a reader-less FIFO plus a rotation stall under a 500-rule `full_sync`); the same stall
on the live legacy path is recorded here (per `4606-g8-s19`) but is not yet an acceptance
criterion of any open issue; orphan attribution under outbox rejection or an agent crash between
enqueue and send is `4606-up6-compound-orphan-attribution`, linked to #4606 at pass 15 of
`governance.d/4606-criterion10-instrumentation.uvwyxL.jsonl` (the benchmark-side classifier
belongs to that campaign). The mechanism-worker case those two do not cover, the Registry sweeper
parked inside the sink on one of its own pass-outcome lines, is pinned by #4704's unit tests
(`[spark][mechanism][windows][logofflock]`, `tests/unit/test_spark_mechanism.cpp`), which prove a
`mu_` taker completes while the sweeper is parked. The related findings stay ledgered under
`4606-up1` through `4606-up6`, `4606-sre-no-removal-plan` and the Gate 8 findings `4606-g8-*`.

**Note (2026-11-29, #2084) on the paragraph above.** The sink stall it refers to was that of a
synchronous write; since #4666 PR-2 a blocked sink does not by itself stall the writing thread
(read from the code; not measured here for the legacy path or for the File and Registry
mechanism workers). On the first scenario: a #4666 comment dated 2026-09-28 reports that the
rig scenario was run and passed (Linux, Service rules only, with a local `prefer_spark` patch).
The results document that comment names is not on `dev`, so this note records the report and
does not verify it. #4666 was closed on 2026-10-27. No gate item is marked met by
this note.

1. **P3 - enforce cutover** (now includes #2233 item 8 as a prerequisite, ruled 2026-09-02 per
   §3 row 8). Runs
   immediately after the flip: the enforcement gap was accepted as temporary (§2 criterion 9) on the
   premise it stays temporary, and P11 has no fleet to observe yet.
2. **Hardening package 1** - #2469/#2278/#2279 (drain-death/retry-churn/poison-head), P11's own
   precondition, slots right after P3.
3. **P11 - alert chain** - #2335/#2336/#2337/#2339/#2083/#2389/#2390/#2415/#2416-runbook/#2417/
   #2418/#2338 + the CH-11 campaign + its 500-agent rig. #2336 (per-agent attribution) can start
   in parallel once P3 is staffed.
4. **P4 - health surface** - #3416 first (already has a compensating control, §5).
5. **Docs** (#2991/#3439/#2966/#3852) + test debt (the #3360/#3392/#2570/#2578 rows from §5).
6. **P5 - legacy deletion, LAST** - structural: `--spark-disable` boots legacy, so legacy code
   cannot be deleted before that lever is retired on its own separate timeline. Closes #2189 by
   deletion, not by fix.

Umbrellas #2299 ("PR-Ag lifecycle journal: perf + scale follow-ups"), #2300 ("... resilience +
test-coverage follow-ups"), #2453 ("Guardian journal: deferred findings from the #2299 O(work)
governance run"): several of §5's individually-named issues are plausibly their children, but
the umbrella numbers themselves are not cross-referenced from §5's rows. Close each umbrella as
its own children drain; do not treat §5 as already accounting for them by number.

## 8. Rig-assignment decision

Two dedicated parallel rigs on BigColin, run concurrently rather than serialized - verified
live capacity 2026-09-02: 16 cores, ~37 GB available RAM, 1.1 TB free disk (direct check, not
estimate).

| Rig | Purpose | Ports | Duration |
|---|---|---|---|
| **Rig A** | CH-5-UAT - holds the journal at the hard ceiling (2000 batches / 64 MiB) under KV-contention load | `8110` (HTTP) / `50061` (gRPC) | 4–7 days (long pole) |
| **Rig B** | UAT smoke (§2 criterion 5) + `--spark-disable` rollback drill (§6) | `8120` (HTTP) / `50071` (gRPC) | Shorter-lived |

Same port-pair shape as the existing dev-pair setup (`8090`/`8100`), just two more instances.
Each rig gets its own build dir, own local Postgres DB, own `kv_store.db`/journal path. Both
are well clear of the hands-off homeserver at `<homeserver>:8080`/`:50051`
(Tailscale-bound - **never touch**; `start-UAT.sh`-style scripts default to those ports and
have killed it before).

**Contamination risk (not yet mitigated)**: Rig A's 4-7 day measurement window is the flip's
primary latency evidence source (once #3850's threshold is defined), sharing BigColin with the
hands-off homeserver, the existing dev-pair, and ad hoc build/CI-style load from other
sessions on the same box. A noisy neighbor during the measurement window inflates exactly the
metric the gate depends on, and no isolation (cgroup/`nice`) or concurrent-load recording
alongside samples is planned. Record this as a real gap before Rig A runs, not just a rig
capacity concern.

**Setup timing**: this is prep work, not started by this PR - begins once PR-2a/PR-2c are
close to merging (PR-2b is dropped per §3 row 5, confirmed by the operator 2026-09-02), i.e.
when this rig-dependent evidence-collection phase is actually about to begin. The capacity
numbers above are a 2026-09-02 point-in-time reading; re-verify immediately before
provisioning rather than trusting this reading weeks later.

**UPDATE (2026-09-04/05): Rig A actually ran on DGRHP (Windows), not BigColin.** BigColin's
attempt hit a platform blocker: File/Registry spark mechanisms are dead on Linux
(`spark_mechanism.hpp:25-31` - only Service registers there without libsystemd-dependent
support), so a Linux rig cannot exercise the same mechanism mix this gate needs. Moved to
DGRHP after checking coordination with a peer session already using that box. Actual duration
was one overnight exploratory pass, not the 4-7 days estimated in the table above - the "hold
at the hard ceiling" premise doesn't work mechanically under sustained load (§4's exploratory
findings), so the long-duration plan the table describes was never the right shape for what's
actually achievable; see §4 for what was measured and found instead. Cadence constants
(`kGuardianFileLaneCadenceMs`, `errored_refresh_ms`) were halved **locally on DGRHP for this
testing only, never committed or pushed**, to make the achievable regime reachable in one
night rather than several days - a testing-only acceleration, not a claim about production
cadence, and not evidence toward criterion 7 (resource evidence) at the halved rate. **Rig
debt, worth purging before the next evidence-gathering session on this rig (SRE, Gate 6,
2026-09-06)**: DGRHP still carries these halved constants AND thousands of leftover
load-test rules that rearm on every agent boot, producing large unrelated `drift.detected`
bursts (a `riga-reg-*` registry-rule burst measurably interfered with criterion 5's own
dashboard-fragment fetch - see §2). Neither is committed/pushed and neither blocks this PR,
but a successor session inheriting this rig without knowing about them will get confusing
readings the same way this one did.

**UPDATE (2026-09-05): Rig B's rollback drill ran, on BigColin as originally planned - correcting
the "has not been run yet" note above (it was already run and recorded in the rig's own logs
before this doc's first draft; not caught until re-verified this pass).** `--spark-disable`
restart confirmed legacy enforcement resumed in ~8.6s (`T0`→boot-log confirmation), followed by a
clean 14-hour run with zero spark-state leak observed. UAT smoke's arm-on-spark →
induced-drift → dashboard-edge sequence was attempted on Rig B too but blocked (Linux: no
sudo-free service-state flip, no `file-change` mechanism at all) and moved to DGRHP.

**UPDATE (2026-09-06): the induced-drift half is now ALSO DONE, on DGRHP.** See §2 criterion 5
for the full evidence (root cause of the prior login/logging blockers, the three-edit repro, the
`drift.detected` REST events, and the one-shot-watch/#2049-adjacent findings that came out of it).
Criterion 5 is fully green. Linux (Rig B / BigColin) remains structurally unable to exercise
`file-change` at all - that platform gap is unchanged.

**UPDATE (2026-09-06, later): the previously-optional Linux Service-type drift data point is
now also DONE, on Rig B/BigColin.** Dave authorized the scoped `NOPASSWD` sudoers grant
(`docs/agent-privilege-model.md`'s sudoers-construction pattern, narrowed to `dgr ALL=(root)
NOPASSWD: /usr/bin/systemctl stop yuzu-drift-test-dummy.service, /usr/bin/systemctl start
yuzu-drift-test-dummy.service` - a scratch no-op unit created for this test only, never a real
system service) and ran it himself since the assistant has no passwordless sudo on that box. The
unit file lives at the standard `/etc/systemd/system/` path, root:root-owned via `install`; both
the sudoers entry and the scratch unit were left in place after the test, narrowly scoped to
that one unit only. **Risk-accept entry, per §5's own convention rather than a bare aside**:
this is root-privilege config living on BigColin, Dave's own multi-session dev/rig box (a
different machine, and a different sharing model, from CLAUDE.md's "Big Tam"/"Wee Tam" CI
runner pools - a citation error in an earlier draft of this paragraph, corrected here) - not
equivalent to a scratch dir on a single-user Windows box (§8's own precedent for "left behind"
state elsewhere in this file) precisely because BigColin runs multiple concurrent dev sessions
and rigs day to day. Owner: Dave - he authorized and ran the grant, named here explicitly rather
than left as "unassigned." Detection signal: none (no expiry, no periodic audit of
`/etc/sudoers.d/`). Revisit trigger: before this box's next CI-relevant provisioning change, or
on a fixed schedule if one doesn't come sooner. Not filed as a GitHub issue - config-cleanup
debt, not a code defect - but recorded here as genuinely open, not resolved by "narrowly
scoped."

**Real, non-obvious blocker found and fixed along the way**: a freshly-created Guardian rule
does not arm just because it exists in the store - per CLAUDE.md's own Guardian invariant, a
**Baseline** is the deployable unit, and enforcement gates on `deployed_member_rule_ids()` from
a baseline's `deployed_snapshot`, not the live rule set. The new rule (`rigb-drift-test-dummy-
service`) sat silently un-armed through TWO agent restarts (confirmed via `Guardian engine
started (cached_rules=3, ...)` / `network-connected (..., rules=3)` never reflecting the 4th
rule) with no error via the REST create response or the agent logs - the signal an operator
debugging this WOULD find is on the dashboard itself: the Guards list shows an explicit
"not deployed" badge per rule, and the guard detail page says "not in a deployed Baseline"
(`guardian_routes.cpp`) - this session went straight to the logs/REST and didn't check there
first, so "no error anywhere" (an earlier draft's framing) overstated it. Creating the rule via
`POST /api/v1/guaranteed-state/rules` alone was never going to work regardless; it needed a new
Baseline (`POST /fragments/guardian/baselines` - no clean JSON API exists for baseline
create/deploy, HTMX-form-only, a known gap tracked at **#3266**, this session corroborated it)
containing it, then an explicit `.../deploy` call. Rig B's agent build for this whole test:
`0.13.1+7666 (7c3c7d3fa)` (`yuzu-agent --version`) - same commit as DGRHP's build earlier in
this section. Once deployed: `SparkEngine: armed 'service|29:yuzu-drift-test-dummy.service'`
confirmed via agent log, and a `guard.armed`/`guard.compliant` pair via REST at
`2026-09-06T15:44:39Z`: `{"event_type":"guard.compliant","guard_type":"service",
"detected_value":"running","expected_value":"running"}`. **This `guard.compliant` emission
itself is worth flagging**: `docs/user-manual/guaranteed-state.md` documents the LEGACY Linux
systemd service guard as "still observe-only on the compliant edge - it detects and reports
drift but does not yet emit `guard.compliant` or feed the census, so a compliant Linux service
reads as 'pending' until that parity gap closes." This rule ran the SPARK path instead
(`guardian_engine.cpp`'s `attach_rule` call passes `emit_compliant_edge=true` unconditionally,
not platform-gated the way the legacy guard is) - so this may be live evidence that spark's
Linux Service mechanism closes that documented legacy parity gap, not a discrepancy. Filed as
**#4044** to track the reconciliation (either update `guaranteed-state.md` to scope the
limitation to the legacy guard specifically, or confirm this emission is unintended) - a Gate 6
`sre` review of this same round found a real, currently-dormant consequence either way:
`guardian_routes.cpp`'s fleet and by-baseline compliance rollups don't guard against
double-counting a Linux rule that has a real status row AND still reads as platform-unsupported,
unlike the per-device drill-down, which already does; folded into #4044 rather than filed
separately, and #4044 was said here to be flagged there as gating the `prefer_spark` flip (F14),
following #3816's precedent - not resolved in this doc-only PR. (That attribution was itself
inaccurate, not just later-superseded: #4044's own issue body never actually said this -
`gh issue view 4044` carries no "F14", "gating", or "#3816" text.) **Superseded by the tenth round's own ruling
below: this "dormant"/"F14-gating" framing was itself wrong on both counts** - the bug is
CONFIRMED (not dormant, live today via legacy) and RULED non-gating (split to #4252, tracked
in §1's Sign-off row the same way as #4020/#4021, not following #3816's precedent after all).
`sudo -n systemctl
stop` (same second: `2026-09-06T15:45:06Z` for both the command and the resulting `drift.detected`
event) produced `{"event_type":"drift.detected","guard_type":"service","detected_value":
"stopped","expected_value":"running"}` - confirmed via REST AND the live dashboard fragment
(`GET /fragments/guardian/events?type=drift.detected` rendered this exact rule/event at the top
of the list, `.et-drift_detected` class, no ambiguity with another rule family this time).
Service manually restored via the same granted `systemctl start`, within seconds of the stop
(not separately timestamped - low stakes for a scratch no-op unit, but noted as the one link in
this chain without its own citation, unlike every other step above). Not Guardian remediation -
Linux service enforcement remains deferred/observe-only per `docs/os-capability-matrix.md`;
this test exercised detection only. This closes the gate doc's own explicit "genuinely
optional... not attempted here" deferral for the `service-status-change` mechanism specifically
(Rig B) - confirmed via REST AND a live dashboard-fragment fetch of THIS rule's own event,
unlike DGRHP's `file-change` mechanism (§2 criterion 5), where the dashboard fetch confirmed the
render path/mechanism live but caught a different rule's event, not `dgrhp-drift-test-file`'s
own row (that one was already pushed out of the fragment's top-20 window by the time it was
fetched). Both mechanisms have live, event-driven detection evidence; only Rig B's is also
dashboard-confirmed for its own specific event. Outbox pending count was not explicitly checked
before/after this specific test (unlike the DGRHP repro, which confirmed a clean 0-pending
window each time) - the same-second stop-to-`drift.detected` correlation is itself strong
evidence nothing stalled here, but this session doesn't claim to have positively ruled it out
the way DGRHP's did. **Scope note on #4044's eventual resolution**: if it resolves as "spark
correctly closes the legacy gap," `guaranteed-state.md`'s Linux-parity wording should NOT be
updated on that finding alone - per Gate 6 `enterprise-readiness`, the capability doesn't exist
for any real deployment until `prefer_spark` actually flips to `true` in production (PR-5), so
update that doc when the flip ships, not before. **Written before the double-counting finding
just above was split into its own issue (#4252, see the tenth round below) - that split doesn't
change this note's own scope**: this note is about the `guaranteed-state.md:15` wording only,
and #4252 is a separate code defect with its own disposition, not a second thing this note needs
to say anything about.

**#4044 RULED (2026-09-10, doc-only investigation PR): (a) - deliberate, not a bug.** The
original commit introducing the flag (`97ece94d0`, "2b per-type rule evaluators") states
outright: "emit_compliant_edge defaults true, unifying the compliant census signal across
platforms (legacy systemd was silent); the flag lets a caller keep legacy-exact silence,
pinned in parity tests." Both branches are unit-tested (`test_guardian_emit_decider.cpp`,
`test_guardian_rule_eval.cpp`, `test_guardian_spark_runtime.cpp` all pin the `false`/"systemd
parity" case) - production's `attach_rule` call site deliberately chose `true`. No enforcement-
readiness coupling found: `guaranteed_state_store.cpp`'s `event_state_from_type` maps
`guard.compliant` to a plain per-(agent,rule) status value; nothing downstream infers
enforcement-liveness from it, and enforcement-readiness (the Linux polkit gate) is orthogonal
to compliant-edge detection. (This is a distinct mechanism from #4252's `notimpl` fold, below -
that one keys off PLATFORM enforceability, not event type, and only adds to a rollup total, it
never reclassifies a compliant status as enforcement-backed - so the two don't contradict each
other despite both touching "Linux Service" and "compliance status" in the same breath.) No
per-rule double-counting from the legacy/spark mutual-exclusion
angle either: `reconcile_rule_locked` already guarantees at most one backend armed per rule
(CLAUDE.md-level invariant), and the census is a status *map*, not a counter, so a repeat
compliant edge after a backend re-arm just overwrites the same row. This independently
corroborates D4 in `docs/spark-legacy-delta-registry.md` ("Compliant-edge emission is unified
across types (a spark-side legacy-parity fix)," already verified `b16e5836d`), not new
information, just a second confirmation with the ruling now attached.
**Per the Scope note directly above, `guaranteed-state.md`'s wording is intentionally left
unchanged by this PR** - the doc-only edit scoping the observe-only limitation to legacy and
noting spark's dormant parity fix is deferred to PR-5 (the flip itself), not applied here.
**The Gate 6 `sre` double-counting finding above is CONFIRMED, not just a dormant risk, and is
split out to its own issue, #4252** - `guardian_enforced_on_platform()`
(`guardian_push_builder.cpp:87`) blanket-treats every guard type as Windows-only, but Service
arms on Linux (legacy AND spark); `guardian_routes.cpp`'s fold loop double-counts at BOTH the
fleet rollup (`:421-423`) AND the by-baseline rollup (`:1699-1703`, same unguarded shape, not
just the first site) - each adds a Linux Service rule with a real status row to `notimpl` on top
of its real bucket, and `StateRollup::total()` (`:261`) sums both additively - a live,
pre-existing defect (legacy's Linux `drift.detected` already triggers it in production today, no
`prefer_spark` needed), not gated on #4044 or the flip. Filed separately rather than folded into
#4044 because it doesn't depend on #4044's resolution either way. **#4252 is RULED non-gating**
for the flip itself, moved from §1's "flagged as gating F14" framing (now superseded, see the
ninth-round paragraph's correction above) to the "Non-gating but tracked" list alongside
#4020/#4021 in §1's Sign-off row - it is a pre-existing production defect unrelated to
`prefer_spark` (same class as those two). **This ruling has a real limit, not a blanket "already
broken so it doesn't matter" argument**: it holds for any fleet whose Linux Service rules have
already drifted at least once under legacy, which already carries the double-count today. It is
weaker for a fleet with NO drift history - compliant reads "pending" under legacy per #4044's
own subject, so that fleet's Linux Service rules own no status row yet, and the double-count
never fires for it pre-flip. Post-flip, `emit_compliant_edge=true` unconditionally gives every
such rule a real status row on arm, so for that fleet specifically the flip is this bug's FIRST
exposure, not a widening of an existing one - and a pilot fleet, PR-5's most likely first
audience, is exactly the kind of fleet likely to have a short or empty drift history. Widening
severity is not the same as flip-gating on its own, and nothing about `prefer_spark` needs to be
true for this bug to be real and fixable today - but this doc's own "no reason PR-5 must wait on
it" is this PR's judgment, not a binding one: PR-5's OWN Gate 2/4/6 pass must independently
derive TRIGGER/IMPACT/EXPOSURE against the diff it actually ships (a compliance-count defect on
a timer-driven, no-actor-required path plausibly derives HIGH under CLAUDE.md standing rule 2,
independent of this paragraph's argument) rather than treat this ruling as pre-empting that
derivation. If #4252 is still unfixed when PR-5's own governance runs, that pass decides for
itself, on its own diff, whether it gates - this doc records today's non-gating judgment, not a
waiver against tomorrow's.
**#4044 itself stays open** (not closed by this PR): the ruling is made, but its own action item
- the `guaranteed-state.md:15` edit - is scheduled for PR-5 per the Scope note (now also a named
§7 checklist item, so it isn't missed the way #2298-era criteria have been before), so closing
now would lose that forward pointer.

## Also closed out by this PR

### F2 / #2237 verify-only close-out

Checked the journal-authoritative retirement shape - the design ruling that made the lifecycle
journal, not the legacy in-process compliant-edge re-fire, the sole replay authority for outbox
delivery - for full conformance (not assumed from "substantially landed"). (This ruling itself
is recorded only in the delivery-plan draft this doc supersedes, not restated in any other
committed doc; the substance is inlined here rather than cited by a bare decision label.)

- **Sent-label written only after `Sent` on a batch's last entry** - confirmed at
  `guardian_engine.cpp:1429–1432` (drifted from an earlier `:1408–1414` citation, same content):
  `if (r == SendResult::Sent && e.journal_last_in_batch && !e.journal_batch_key.empty() &&
  journal) journal->mark_batch_sent(e.journal_batch_key);`. **Conformant.**
- **Replay skips only sent-labelled batches** - confirmed at exactly
  `guardian_lifecycle_journal.cpp:1284–1285` (this citation did not drift), with a second,
  identical-shape check at `:1379–1380` for a different candidate set. **Conformant.**
- **Live-entry path (non-batched, no `journal_batch_key`) sent-label participation** - not
  previously checked; verified now. The wrapping comment at `guardian_engine.cpp:1420–1421`
  states explicitly: "Live / compliance / health entries carry no batch key → no-op." Confirmed
  by the guard condition above (`!e.journal_batch_key.empty()`) - a live entry's empty batch key
  means the `mark_batch_sent` branch never fires for it, by construction. This is deliberate, not
  an oversight: live entries were never part of the paged-batch journal in the first place, so
  they have no sent-label bookkeeping to conform to. **Conformant on this specific point.**
  **Stamp semantics themselves (how a live entry's `event_id`/timestamp are constructed vs. a
  replayed batch entry's, and whether the server dedups identically across both paths) were
  *not* examined this pass** - `guardian_spark_runtime.cpp`'s boot-nonce comment (~line 42,
  `make_boot_nonce()`) is the right starting point for that check, still open.

**Overall: F2/#2237's journal-authoritative sent-label write/skip/live-entry-participation shape is conformant**
for the three points checked above. Stamp-semantics equivalence is a separate, narrower claim
not yet examined and should not be read as covered by "conformant" here.

### #2298 sub-item confirmation

Checked, not assumed:

- **M1 sub-items 2/3** → **PR #3005** (merged 2026-08-11). Confirmed: implements 6b
  (errored-refresh backstop) and 6c (priority-lane demotion) - the two still-open items from
  #2298's "into-unknown flood" 3-part gate. PR's own text: "Closes #2298 items (a) and (b);
  item (c) (server-side rollup) remains open, tracked in the parent issue." **Confirmed closed.**
- **Sub-item 4 (suppressed rollup + real `/status.errored_rules`)** → **PR #3175** (merged
  2026-08-17). Confirmed: "M1 health-stream fleet gauge rollup; real
  `errored_rules`/`total_rules` on the guaranteed-state status routes (previously
  placeholder/approximate)." This is #2298 item (c), the piece #3005 left open. **Confirmed
  closed** - together, #3005 + #3175 close all of #2298's M1 checklist.
- **Item 5 (loss-table doc)** → **PR #2937** (merged 2026-08-10). Sol flagged this as the least
  self-evident of the three; looked closer. PR commits §25 of
  `docs/yuzu-guardian-design-v1.1.md` (loss-channel guarantee table) and the SOC2 data-inventory
  registration. **Confirmed closed for its stated scope**, but the PR's own body records 5
  items deliberately left open (not missed): two doc-truth disagreements between §25 and
  `docs/enterprise-readiness-soc2-first-customer.md:387`, a sign-off-status-not-in-repo gap, a
  consolidated risk-register residual, and the enterprise-readiness half of a pipeline-health
  signals gap. None of these block #2298's item 5 as scoped, but they are open follow-up debt;
  the §25 vs. SOC2-doc pair is now tracked as **#3852** and listed in the docs lane (§7).

### Item 10's doc-drift fix

Applied - see the accompanying diff to `docs/spark-stage2-guardian-consumer-design.md`. The
paragraph's rung 2/3/5 numbering is left as originally written (it's internally consistent
within that paragraph, and rewriting every occurrence risked introducing a new drift); a
single italic note now precedes it, mapping "rung 2" to impl-rung-7 and "rung 3"/"rung 5" to
P3/P5 in the current ladder, and pointing at this document for the live gate state.

### #4153 note (2026-09-08): two of row 9's three `[tsan-heavy]` checkpoints redesigned off SQLite

Dated addendum only - the row 9 / §5 evidence above (the local TSan build against real
`KvStore` I/O, the `1010s`/`never finished in 1200s` #4018 measurements, and the QE-1
discussion elsewhere in this document) describes what those tests WERE at the time it was
written and is left as historical record, not rewritten as if it had always used a fake store.

`test/4153-tsan-heavy-fake-store` (branch, not yet merged as of this note) introduces a
narrow `IJournalStore` interface (`kv_store.hpp`, implemented by `KvStore`) so
`GuardianLifecycleJournal` can be constructed against an in-memory `FakeJournalStore` test
double instead of a real on-disk `KvStore`. Two of the three `[tsan-heavy]` cases this row's
own text names - `"concurrent pagers + a drainer do not race (TSan checkpoint)"` and QE-1
`"concurrent persist + page + prune + drain do not race (TSan checkpoint, QE-1)"` - are
rewritten against that fake, with fixed per-thread iteration counts (a portable jthread-alike
- Apple Clang's libc++ lacks `std::jthread`/`std::stop_token`, so the tests use a hand-rolled
RAII thread + shared atomic-flag pair with the same join/cancel-on-unwind contract - and
`std::latch`-gated handshakes, plus bounded/stop-token-aware POLLING waits, not blocking
`std::atomic::wait`: an earlier attempt at a blocking wait/notify bridge was tried and
reverted, since `std::atomic<T>::wait(old)` re-blocks on a notify that doesn't change the
value) replacing the unbounded `while(!stop)` worker loops whose termination depended on the
main thread winning lock races against contended real SQLite access - the mechanism row 9's
own text and #2373/#2345/#4018 document as the cause of the CI stalls. One worker per test
remains a poll loop rather than a fixed iteration count -
the drainer loops `while (!<producers-done latch>.try_wait())` calling a bounded drain per
pass - because draining WHILE paging/pruning/persisting proceed is the concurrency property
these two tests are named for; a drainer that blocked until the latch released would remove
that overlap. This is not the retired pathology: every producer's work is finite, none of it
touches SQLite, and the loop's own progress never depends on winning a lock race (an
adversarial two-model review, 2026-09-08, converged on this after one reviewer initially
flagged the loop as a design contradiction). Both are retagged `[tsan]` and now run in every
build, not only sanitizer builds. The third case (`"...TSan checkpoint, #3848)"`, #3848's own liveness soak) is
UNCHANGED and remains the sole test still tagged `[tsan-heavy]` - row 9's characterisation of
it (SQLite-free, genuinely contention-dominated via a real backend deadline/watchdogs/releaser
pulse, a local-TSan-only signal) is still accurate and this note does not restate it.

This closes the test-infra half of #2373 (the CAUSE, not merely the symptom PR #4082's split
addressed) via #4153. It does not change anything about the PREFER_SPARK flip gate itself -
row 9's own criterion (a fresh rerun of the full TSan+shutdown+fault-injection matrix on the
flip tree) is still owed by PR-6, unaffected by which store backs these two checkpoints.
