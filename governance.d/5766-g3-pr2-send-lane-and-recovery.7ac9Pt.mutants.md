# Mutant table and sanitizer evidence - send-lane hold seams, send-stall seam and the recovery cases (#5766, #5676)

Range: `5bdd40510b..eb063ab6f7` (eleven commits on `g3pr2/impl`). Final tree: commit `eb063ab6f7327c260b1ef0ddf183133a17d39176`, tree `0b51cbe3a83ae280c4defdcf95dfa1150a44deea` (`git rev-parse HEAD^{tree}`).

This file makes the test-efficacy claims in the commit messages retrievable by a reviewer. Every figure comes from a retained result file named in the Provenance column; nothing is estimated. Where a statement is an inference rather than something a retained file shows, it is marked `[INFERRED]`.

## How the evidence was produced, and its limits

- Build: Linux, GCC, plain debug (`build-linux`, `-Dserver=disabled -Dbuild_tests=true`). The compiler minor version is not recorded in the retained mutant logs; plan section 16 records GCC 15.2 for the spike builds. No Windows, macOS, release or NDEBUG run of any mutant was made in this PR.
- Method: a mutant is a small patch applied to a production file (or, for `RB-1noguard`, also to the test), `tests/yuzu_agent_tests` is rebuilt, the named tag is run once, the patch is reverted and the tree checked clean. "Red" means the Catch2 session returned 42 (a failed assertion) or, where stated, the case timed out in a bounded spin.
- **Mutants were run BY TAG ONLY.** No mutant was run against a full shard (A to D). This is a departure from plan 4.7 recorded in plan 16.0 and 16.6. Consequently this file does NOT claim, for any row, that an existing test also kills the mutant: whether one does is unknown. Where a case is said to go red, that is the tagged cases only.
- Hit rate is red runs over runs. Every row is `1 run`. No mutant was repeated, so no hit rate other than 1 of 1 (or 0 of 1 for a survivor) is claimed.
- Mutants that need a "second attach of the same id" (RA-1, RB-2, RB-3, RB-4 and variants) key a process-global, mutex-guarded static on the distinctive `g3pr2-` rule-id prefix, so they cannot fire on any other case in the process. The test cases use `g3pr2-` ids for that reason.
- Retention: every artefact below is in the author's session scratchpad, which is NOT available to a reviewer unless the author shares it. The committed PR carries this table, not the logs. Every patch except the test half of `RB-1noguard` was re-checked with `git apply --check` against the final tree while writing this file and applies cleanly (the `RB-1noguard` patch and its test part carry a context comment that was reworded after the run; the `RB-1` production half applies).

Provenance keys. `S` = `/tmp/claude-1000/-home-dgr-Yuzu/f71d8f13-168a-4043-a19f-82121a484d62/scratchpad/impl` (a session scratchpad).
- HOOKS = `S/hooks/mutants/` (`SUMMARY.md`, `<ID>.patch`, `<ID>.run.log`, `<ID>.summary.log`, `<ID>.build.log`; runner `S/hooks/tools/run_mutant.sh`)
- E1S1 = `S/e1s1/mutants/` (`README.md`, `<ID>.diff`, `<ID>-plain.log`; runner `run-mutant.sh`)
- LAB = `S/layerab/mutants/` (`README.txt`, `<ID>.patch`, `<ID>.result`, `<ID>-<tags>.log`; runners `S/layerab/mut.sh`, `runall.sh`)
- CMB = `S/combined/` (`SM-1-guard-ne-zero.patch`, `SM-1-result.log`) and CMB-FS = `S/combined/fs/` (`M1` to `M6` `.patch`, `.build.log`, `.run.log`; runner `run.sh`, patch generator `mut.py`)

### The run trees are not the final tree

The mutants were run in four scratch worktrees before the commits were assembled on `g3pr2/impl`. What differs from the final tree, and what does not:

- HA, CE, FW ran on branch `g3pr2/hooks` (HA at `3e42002b5e`, CE at `c23a18bbe6`, FW at `1416e31542`). Its production files equal the final tree's except one comment line in `guardian_engine.hpp` (`git diff g3pr2/hooks HEAD -- agents` shows only that). The H1 to H4 and C1 to C4 case text equals the final tree's, except that the final H3 has an extra section (`armed: a lost sample KEEPS ...`, added by `bffa685c28`) and line numbers shift. **The F cases in that tree drove the compliance lane only and the two setter-contract cases did not exist**; in the final tree F1, F2 and the F2 control run over both lanes (a `GENERATE`). So FW-1 to FW-4 were NOT re-run against the final F text. The final-tree lifecycle-lane coverage is evidenced by M4, M5 and M6, which were run on a later tree.
- E1 and S1 ran on `g3pr2/e1s1` (base `5bdd40510b`, E1 uncommitted at run time with the same test text per `E1S1/README.md`; S1-V1 at tree `3f8fe69a65cd188d5ce10b6867d9460d61de4825`).
- RA and RB ran on `g3pr2/layerab` (`f41ae91c1b`). The Layer A and Layer B test files at that commit are byte-identical to the final tree's (`git diff g3pr2/layerab HEAD` is empty for both). The mutants were run on the working tree BEFORE the comment above the step-3 guard was reworded, so the run logs' line numbers from `:4901` onward in the reapply-skip file are three lower than the final tree's.
- SM-1 ran on a tree at about `fb842caddc` (the log is stamped 13:12 UTC; commit `fb842caddc` is 13:13 UTC). M1 to M6 ran at 13:45 UTC on this worktree's working tree, before the commits were stamped (13:49 UTC). The tree hash at run time was not recorded; the assertion text and line numbers in the M logs match the final tree exactly at every cited location, so the case text is the final text [INFERRED from that match].
- **Line numbers.** The tables give FINAL-tree numbers, mapped from each log's number by content (a diff of the run tree against HEAD) and checked with `git grep -n`. Several commit messages cite the run tree's number (for example `fb842caddc` cites `:3802` for the setter-contract red, `5446c4d38f` cites `:4901` for the RB-1 guard): the final-tree numbers are `:3818` and `:4904`. The commit messages are not amended.

Final-tree case locations (`tests/unit/`): drain worker file H1 `:3031`, H2 `:3077`, H3 `:3138`, H4 `:3215`, C1 `:3261`, C2 `:3294`, C3 `:3317`, C4 `:3346`, S1 `:4861`; reconcile file F1 `:3727`, F2 `:3761`, F2 control `:3788`, F2 setter contract (zero and negative) `:3804`, F2 setter contract (timing setter) `:3823`, E1 `:13425`; runtime file Layer A `:735`; reapply-skip file Layer B `:4977`, `:5022`, `:5063`.

## Table 1 - Hook A, the hold-read fault seam (`[5766h1]` to `[5766seamcontract]`)

Command: `tools/mutate.py apply <ID>`; `ninja -C build-linux tests/yuzu_agent_tests`; `./tests/yuzu_agent_tests "[5766]"` (at that tree the tag selected H1 to H4: 4 cases, 95 assertions green unmutated); revert. Production file `agents/core/src/guardian_outbox_drain_worker.cpp` (line numbers in the "What it changes" column are the final tree's). Provenance HOOKS (`SUMMARY.md` and `<ID>.summary.log`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| HA-1 | `blocked = false` becomes `blocked = true` in the arm-1 (blocker read) catch (`:370`) | H1, both sections: `:3046` `o.last == Sent` reads 1 == 0 with `denials` 100, also `:3050`, `:3056`, `:3069`, `:3073` (5 assertions) | 1 run | yes: hand-fed, no drain thread | HOOKS HA-1 |
| HA-2 | deletes the `blocker_read_faults` increment in the arm-1 catch (`:373`) | H1 `:3048`, `:3057`, `:3071`: fault counter reads 0 == 1 (3 assertions) | 1 run | yes | HOOKS HA-2 |
| HA-3 | removes the seam call at arm 1 (`:359`) | H1 `:3046` to `:3073`: Sent 1 == 0, pending 1 != 0, counter 0 (10 assertions) | 1 run | yes | HOOKS HA-3 |
| HA-4 | moves the arm-1 seam call above its `try` | H1: an unexpected exception escapes `wrapped_send_for_test` (2 reports; Catch2 attributes it to the last assertion run, the `~HoldRig` cleanup CHECK at `:2181`) | 1 run | yes | HOOKS HA-4 |
| HA-5 | empties the arm-2 (epoch check on an armed hold) catch body, which does `h.held_since.reset(); h.allowance = 0;` (`:415`) | H2 `:3094` to `:3096`, `:3103`, `:3120`, `:3121` (6 assertions) | 1 run | yes | HOOKS HA-5 |
| HA-6 | removes the seam call at arm 2 (`:408`) | H2, the HA-5 lines plus `:3097` and `:3122` (`hold_read_fault_pending() == 0`; 8 assertions) | 1 run | yes | HOOKS HA-6 |
| HA-7 | replaces the arm-3 `try`/`catch` with a bare block (`:458` to `:465`) | H3 `:3158` `CHECK_NOTHROW` (unexpected exception), `:3159`, `:3160`, `:3165`, `:3170` (5 assertions) | 1 run | yes | HOOKS HA-7 |
| HA-8 | removes the seam call at arm 3 (`:459`) | H3 `:3161` pending 3 != 0, `:3164` to `:3166`, `:3170` (5 assertions) | 1 run | yes | HOOKS HA-8 |
| HA-9 | the helper consumes whatever point is armed and ignores `point` (`exchange(0) != 0` throws, `:313` to `:319`) | H4 `:3228`, `:3229`, `:3234`, `:3235`, `:3246`; also H2 and H3, because it fires at arm 1 first (13 assertions, 3 cases) | 1 run | yes | HOOKS HA-9 |
| HA-EQ | deletes `blocked = false` in the arm-1 catch (`:370`) | NONE. **EQUIVALENT**: the seam fires as the first statement of the try, before either read, so `blocked` is still false when the catch runs; 95 assertions all green | 1 run | n/a | HOOKS HA-EQ-blocked-false |

Survivors: none other than the equivalent HA-EQ. HA-1 shows the equivalence is one-sided: setting it `true` is a defect, deleting the reset is not.

## Table 2 - Hook A, cross-lane allowance and release accounting (`[5766c1]` to `[5766c4]`)

Command as Table 1, tag `[5766]` (8 cases, 173 assertions green unmutated: H1 to H4 and C1 to C4). Provenance HOOKS (`SUMMARY.md`, `<ID>.summary.log`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| CE-1 | `permitted = true;` in the release branch becomes `permitted = h.allowance > 0;` (`:427`) | C1, the `N = 0` branch only: `:3277`, `:3278`, `:3283` to `:3285` (5 assertions). The `N = 1` and `N = 2` branches stay green: allowance 0 behaves as 1 | 1 run | yes: hand-fed | HOOKS CE-1 |
| CE-2 | deletes the allowance decrement `--h.allowance` (`:473` to `:474`) | C1 (`N = 1`, third call launches) `:3282`, `:3283`, `:3285`; and C4 `:3378` to `:3380` (6 assertions) | 1 run | yes | HOOKS CE-2 |
| CE-3 | counts the release only after a launch (a `released_now` flag, the `releases` increment moved after the offer, `:425`) | C3 only, the prior-denial branch: `:3343` `releases == 1` reads 0 (1 assertion) | 1 run | yes | HOOKS CE-3 |
| CE-4 | moves the decrement block to after `std::rethrow_exception` (`:473` to `:477`) | C4 (allowance one): `:3378` `l-8` throws instead of returning Retain, `:3379`, `:3380` `denials` 1 == 2 (3 assertions) | 1 run | C4 has a 5-attempt retry for a launching offer that returns Retain on a slow box, so the red is by construction on the attempt where the launching offer threw; the retained log does not record which attempt | HOOKS CE-4 |

Survivors: none in this family. Two earlier plan expectations were wrong (plan 16.2): CE-4 is also killed by an older allowance-two two-throw script, because both throwing offers were launching offers; the committed C4 (allowance one) does not depend on throw timing, which is why it is kept, together with its "precondition not observed" failure message. C2 (non-positive hold) shares C1's mutants and is NOT an independent kill (stated in the case and in `d1c60de370`).

## Table 3 - Hook B and the two engine forwards (`[5766f1]`, `[5766f2]`, `[5766f2ctl]`)

Command as Table 1, tag `[5766]` (11 cases, 206 assertions green unmutated at `1416e31542`). These rows ran on the compliance-lane-only F cases (see "The run trees are not the final tree"). Production files `guardian_engine.cpp`, `guardian_outbox_send_executor.hpp`. Provenance HOOKS.

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| FW-1 | blanks the `send_orphan_exceptions` forward in `journal_stats()` (assigns 0; `guardian_engine.cpp:2039`) | F1 `:3757` forward CHECK reads 0 == 1; the worker-level REQUIRE at `:3756` stays green (1 assertion) | 1 run | yes: reads a counter after the orphan is reclaimed | HOOKS FW-1 |
| FW-2 | deletes `++orphan_exceptions_discarded` in the executor (`guardian_outbox_send_executor.hpp:609`) | F1 `:3756` the worker-level REQUIRE reads 0 == 1 (1 assertion). The REQUIRE precedes the forward CHECK, so the forward assertion is not reached | 1 run | yes | HOOKS FW-2 |
| FW-3 | removes the `if (test_send_stall_threshold_.count() > 0)` wiring in `wire_spark_engine` (`guardian_engine.cpp:4286`) | F2 `:3777` `remaining_to_stall <= 300 ms` reads 4800 ms, AND the F2 control `:3801` `> 5000 ms` reads 4800 ms; each red on its own (2 assertions). The `<= 300 ms` bound is a plain assertion that already kills it, so the 60 s control is a second, scheduling-proof kill rather than the only one | 1 run | yes: both are one-sided bounds a scheduler cannot turn green on the mutated tree | HOOKS FW-3 |
| FW-4 | blanks the `send_stalls` forward (assigns 0; `guardian_engine.cpp:2041`) | F2 `:3785` forward CHECK reads 0 == 1 (1 assertion) | 1 run | yes | HOOKS FW-4 |

Survivors: none.

## Table 4 - mutants run on the combined tree (the setter contract and the later F and H3 cases)

Provenance CMB (SM-1) and CMB-FS (M1 to M6). Commands: SM-1: the tag was not recorded in the retained result log; the log holds the two failing locations only (its tail, with the summary lines, was not retained). M1, M2, M3: `build-linux/tests/yuzu_agent_tests "[5766h3]"`; M4, M6: `"[5766f2]"`; M5: `"[5766f1]"` (`CMB-FS/run.sh`). Builds: `nice -n 19 ionice -c3 ninja -j3 tests/yuzu_agent_tests`; the mutation is applied by `mut.py` (the match count must be exactly one) and reverted with `git checkout -- agents/core/src`; the script ends with a rebuild and a `git status --short` (empty, `CMB-FS/final-rebuild.log`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| SM-1 | the engine seam's guard `test_send_stall_threshold_.count() > 0` becomes `!= 0` (`guardian_engine.cpp:4286`) | the F2 setter-contract case, zero and negative (`:3804`): `:3818` `remaining_to_stall > 1 s` and `:3820` `send_stalls == 0` (the -1 ms branch hands -1 ms to the executor, so every in-flight send is stalled at once and `remaining_to_stall` reads 0). The pre-existing F2 cases CANNOT reach it: `SendForwardRig` filters its own `stall_threshold` argument to positive values, so the engine's `> 0` guard is never exercised through it (the case comment says so) | 1 run | yes: a sign test on a value installed at wiring | CMB `SM-1-guard-ne-zero.patch`, `SM-1-result.log` (only the two failure headers are retained, not their expansions) |
| M1 | clears `h.held_since` in the arm-3 (first-denial epoch sample) catch (`guardian_outbox_drain_worker.cpp:461`) | H3 new section `armed: a lost sample KEEPS the previous episode's still-true value`: `:3210` `denials == 2` reads 3 == 2 (1 of 48 assertions) | 1 run | yes: hand-fed | CMB-FS `M1.patch`, `M1.run.log` |
| M2 | sets `h.epoch_at_hold = 0` in the arm-3 catch (`:461`) | the same H3 section, same assertion `:3210`, 3 == 2 (1 of 48) | 1 run | yes | CMB-FS `M2.patch`, `M2.run.log` |
| M3 | moves `h.held_since = steady_clock::now()` to AFTER the arm-3 `try`/`catch` (`:457`) | NONE: **SURVIVES, and is EQUIVALENT**: all 48 assertions pass. The clock is set in both orders and only its sampling instant differs. Fable's fresh review predicted this mutant would be killed; that prediction was wrong | 1 run | n/a | CMB-FS `M3.patch`, `M3.run.log` |
| M4 | builds the lifecycle executor with the default threshold, `lifecycle_send_exec_()` instead of `lifecycle_send_exec_(maintenance.send_stall_threshold)` (`guardian_outbox_drain_worker.cpp:107`) | the F2 control `:3801` `remaining_to_stall > 5000 ms` reads 4800 ms and F2 `:3777` `<= 300 ms` reads 4800 ms; 2 of 4 cases, 2 of 74 assertions. This is the lifecycle-lane section of the `GENERATE` | 1 run | yes | CMB-FS `M4.patch`, `M4.run.log` |
| M5 | drops the lifecycle term from `send_orphan_exception_count()` (`guardian_outbox_drain_worker.hpp:505`) | F1, lifecycle section: `:3756` `REQUIRE(send_orphan_exception_count() == 1)` reads 0 == 1 (1 of 26 assertions) | 1 run | yes | CMB-FS `M5.patch`, `M5.run.log` |
| M6 | drops the lifecycle term from `send_stall_count()` (`guardian_outbox_drain_worker.hpp:510`) | F2, lifecycle section: `:3781` the `spin_until` REQUIRE reads false, the stall never counts (1 of 73 assertions) | 1 run | the red is a bounded spin timing out, so its direction is deterministic and its wall time is the spin bound | CMB-FS `M6.patch`, `M6.run.log` |

The `[5766f2setter]` second case (the timing setter cannot reset the stall threshold, in both call orders) has no retained mutant of its own: no mutation of `set_drain_worker_timing_for_test` was run. Its claim is argued in the case comment, not evidenced here.

## Table 5 - E1 (the production `journaled_send` wrapper) and S1 (stop() against the orphan probe)

Command: `run-mutant.sh <patch> <ID> build-linux "<tag>"` (apply, `ninja -j2 tests/yuzu_agent_tests`, one run of the tag, `git apply -R`, status). Provenance E1S1.

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| EN-1 | `if (false && r == SendResult::Sent && ...)` around `journal->mark_batch_sent(...)` (`guardian_engine.cpp:4272`) | E1 (`[5766e1]`) EFFECT check `:13546` `sent_labels_written >= labels_before + 1` reads 0 >= 1; the ENTRY and MARKER checks pass (11 of 12 assertions) | 1 run | yes: E1 waits for the stamped Send, then for the executor to go idle, before reading the counter | E1S1 `EN-1.diff`, `EN-1-plain.log` |
| EN-2 (plain debug) | removes `const GuardianDetachedWorkerRole role;` from the send executor's worker (`guardian_outbox_send_executor.hpp:802`) | E1 MARKER check `:13548` `marker_on_stamped_sent == 1` reads 0 == 1 (11 of 12 assertions). With EN-2 applied the existing `[death]` tests stayed green in plain debug in the spike (they cover the `GuardianIoExecutor` marker, not the send executor's), so E1's MARKER assertion is the only test shown to catch it; no full-suite run was made against EN-2 | 1 run | yes | E1S1 `EN-2.diff`, `EN-2-plain.log` |
| EN-2 (release, and release with `-Db_ndebug=true`) | the same removal | **NOT RUN in this PR.** The prototype E1 case in the spike (plan 16.2, scratchpad `spike2/`) killed it in `-O3` and in `-O3` with `-DNDEBUG` (marker `0 == 1`; the repo's `buildtype=release` defines no NDEBUG, `b_ndebug=false`). That evidence is of the prototype, not of the committed case. The marker is read inside the callback, so it is unconditional (plan 16.3 item 2) | n/a | n/a | plan sections 16.2 and 16.3 only; no retained file for the committed case |
| S1 | none: no mutation applies. S1 (`[5766s1]`, tagged `[tsan-heavy]`) is a race test that asserts liveness and sanitizer-cleanliness and claims to detect no specific defect | n/a | n/a | n/a | E1S1 `README.md` |
| S1-V1 | guard check, NOT a defect mutant: the traffic thread's loop becomes `while (false && !quit.load(...))` | S1 goes red on its FIRST iteration at the pre-race anti-vacuity REQUIRE (`:4806`, traffic must have produced at least 3 ops, lifecycle deliveries and an extra `offer()` beyond the startup baseline), after its 10 s spin; the iteration returned in 10.204 s against the 60 s bound (7 of 8 assertions pass). Per the commit message the plan-as-written guard (`lifecycle_invocations >= 1`) passed with the traffic thread dead, which is why the baseline form is used; that statement is from `eb063ab6f7`'s message, not from a retained log | 1 run | yes | E1S1 `S1-V1-traffic-thread-dead.diff`, `S1-V1-plain.log` |

## Table 6 - Layer A and Layer B (#5676, recovery after a lost subscription)

Command: `mut.sh <ID> <patch> "<tags>"`: `git apply`, `ninja -j2 tests/yuzu_agent_tests`, `timeout 300 build-linux/tests/yuzu_agent_tests "<tags>"`, `git apply -R`, `git status --short`. RA-1 ran with `[5676a]`; every RB row with `[5676b],[5676bdrift],[5676bsuppress]` (3 cases). Provenance LAB. Reds that arrive by a bounded `spin_until` are timeouts of 10 s to 20 s (the scale is 1 in a plain build), so their wall time is the bound; their direction is deterministic. Line numbers are the final tree's (the run logs read three lower from `:4901`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| RA-1 | `attach_core` sets `last_compliant = true` on a second attach of the same `g3pr2-` id (`guardian_spark_runtime.cpp:3243`) | Layer A `[5676a]` at step 4: `test_guardian_spark_runtime.cpp:792` `REQUIRE(fresh.size() == 1)` reads 0 == 1 (1 of 11 assertions); step 1 stays green | 1 run | yes: hand-driven synchronous evaluation | LAB `RA-1.patch`, `RA-1.result`, `RA-1-5676a.log` |
| RB-1 | `on_subscription_lost` reports `errored` but does NOT detach or erase the rule (`guardian_spark_runtime.cpp:4334`) | two of the three Layer B cases, 3 assertions: `[5676bdrift]` and both generator branches of `[5676b]`, all at the step-3 guard `reapply_skip_engine.cpp:4904` `REQUIRE(spark_armed_rule_count() == 0)` after the 10 s spin. `[5676bsuppress]` does not reach that guard and stays green | 1 run | yes (a timeout whose direction is fixed) | LAB `RB-1.patch`, `RB-1.result`, `RB-1-5676b,5676bdrift,5676bsuppress.log` |
| RB-1noguard | RB-1 together with removal of that step-3 guard from the test (`RB-1noguard-testpart.patch`) | NONE: all 3 cases pass (148 assertions). So the step-3 guard is the ONLY discriminator for RB-1: a full-sync push runs `detach_all` first, so an un-erased rule is torn down and rebuilt (log: `full_sync rebuilt`), not skipped, and `wait_armed(1)` passes at once. This is the evidence that corrects the plan's earlier "the re-push would be an Armed skip" (plan 16.3 item 1). The case comment states it | 1 run | n/a | LAB `RB-1noguard.patch`, `RB-1noguard.result`, `RB-1noguard-5676b,5676bdrift,5676bsuppress.log` |
| RB-2 | the second reconcile of the id returns `Inert` before the attach (`guardian_engine.cpp`, `reconcile_rule_locked` at the `attach_rule` call, `:3963`) | all 3 cases, 4 assertions: `[5676bdrift]` `:5036` `REQUIRE(r.wait_armed(1))` (after the 15 s default wait); `[5676b]` both branches `:5003` `REQUIRE(r.wait_armed(1))`; `[5676bsuppress]` `:5114` the final 20 s compliant-count wait | 1 run | yes (timeouts) | LAB `RB-2.patch`, `RB-2.result`, `RB-2-5676b,5676bdrift,5676bsuppress.log` |
| RB-3 | the RA-1 patch exercised through the engine: a re-armed rule inherits `last_compliant = true` (byte-identical to `RA-1.patch`) | `[5676b]` both branches `:5005` the 20 s `compliant_events == pre_count + 1` wait; `[5676bsuppress]` `:5114` (3 assertions, 2 cases). **SURVIVES in `[5676bdrift]`** (passes, as predicted): a drift verdict is not gated on the rule's previous compliance, so a mutant that only stales the evaluation state cannot fail it. That case exists for the non-compliant payload and the re-arm ordering, and its comment says so | 1 run | yes (timeouts) | LAB `RB-3.patch`, `RB-3.result`, `RB-3-5676b,5676bdrift,5676bsuppress.log` |
| RB-4 | the second `commit_new_generation_locked` of the id seeds no `pending_initial` entry and sets no waker (`guardian_spark_runtime.cpp:2071` and `:2075`) | all 3 cases, 4 assertions: `[5676b]` both branches `:5005`; `[5676bsuppress]` `:5114`; `[5676bdrift]` `:5041` the 20 s drift-verdict wait. Red by timeout (20 s); this does NOT show that the 600 s File-lane sweep never arrives | 1 run | yes (timeouts) | LAB `RB-4.patch`, `RB-4.result`, `RB-4-5676b,5676bdrift,5676bsuppress.log` |
| RB-4s | RB-4 with only the seed removed and the waker kept (`:2071`) | the same 4 assertions as RB-4 (all 3 cases): the seed alone is a discriminator | 1 run | yes (timeouts) | LAB `RB-4s.patch`, `RB-4s.result`, `RB-4s-...log` |
| RB-4w | RB-4 with only the waker removed and the seed kept (`:2075`) | NONE: **SURVIVES** (3 cases, 151 assertions, all pass), as predicted. The 5 s priority poll still finds the rule. The retained log records no timing; the spike (plan 16.2) recorded 5 to 6 s instead of about 0.1 s, which was not re-measured here | 1 run | n/a | LAB `RB-4w.patch`, `RB-4w.result`, `RB-4w-...log` |
| RB-5 | the engine's attach passes `emit_compliant_edge=false` (`guardian_engine.cpp:3966`) | all 3 cases, 4 assertions, **at bring-up and not at a recovery assertion**: `[5676b]` both branches and `[5676bdrift]` fail at `REQUIRE(r.wait_compliant({rid}))` at `:4880` inside `drive_rule_to_lost`, `[5676bsuppress]` at `:5082` after 15 s. Recorded as red BEFORE the assertions this mutant was aimed at, never as "killed by" them. It shows the bring-up compliant edge is required, not that the recovery edge is | 1 run | yes (timeouts) | LAB `RB-5.patch`, `RB-5.result`, `RB-5-5676b,5676bdrift,5676bsuppress.log` |

Survivors in this table: RB-3 in `[5676bdrift]` (expected, reason above), RB-4w (expected: the seed alone carries the recovery within the priority poll; the waker only makes it prompt) and RB-1noguard (a deliberate probe whose point is that the guard is the sole discriminator). Layer A has exactly one retained mutant (RA-1); no other mutation of Layer A was run.

## Table 7 - sanitizer loops retained (context, not mutant evidence)

Run on EARLIER trees, not the final one: the combined-tree loops finished at 10:59 UTC, before `fb842caddc` (13:13 UTC, the two setter-contract cases) and `bffa685c28` (13:49 UTC, the H3 arm-3 section and the both-lane F cases). Per plan 17.1 the owner ruled that the sanitizer re-run of the setter-contract cases is left to the pre-merge `windows-asan` dispatch. Sanitizer options: `halt_on_error=1`; the compile commands of the two build directories carry the matching `-fsanitize=` flag on all 791 entries each (checked while writing this file, in the build directories as they stand now).

| Build | Set | Runs | Result | Provenance |
|---|---|---|---|---|
| TSan (`-Db_sanitize=thread`), combined tree | `[5766]` (13 cases, 328 assertions) and `[5676]` (4 cases, 169 assertions) | 10 each | 20 of 20 pass, no report | CMB `tsan-[5766]-N.log`, `tsan-[5676]-N.log` |
| ASan+UBSan (`-Db_sanitize=address,undefined`), combined tree | the same two tags | 10 each | 20 of 20 pass, no report | CMB `asan-[5766]-N.log`, `asan-[5676]-N.log` |
| TSan and ASan+UBSan, combined tree | `[drain]~[.]` (113 cases, 2441 assertions) | 1 each | both pass | CMB `tsan-drain.log`, `asan-drain.log` |
| TSan, combined tree | `meson test "agent tsan-heavy checkpoints"` (the `[tsan-heavy]` cases, including S1) | 1 | Ok 1, Fail 0 | CMB `tsan-heavy.log` |
| TSan and ASan+UBSan, `g3pr2/layerab` | `[5676]` (4 cases, 169 assertions) | 10 each | 20 of 20 pass, 18 to 19 s each | `S/layerab/flake-summary.log` |
| TSan and ASan+UBSan, `g3pr2/hooks` | `[5766]` (11 cases, 206 assertions) and `[drain]~[.]` | 10 and 1 | 20 of 20 pass; `[drain]` 2319 assertions in 111 cases passes | `S/hooks/tsan-5766-N.log`, `asan-5766-N.log`, `tsan-drain.log`, `asan-drain.log` |

## Not covered

- **Windows and macOS execution of any new case or mutant.** Not run. The S1 watchdog's `hard_exit` path on Windows (the windows-asan lane) was not exercised.
- **EN-2 in a release or NDEBUG build, against the committed E1 case.** Not run in this PR; only the spike prototype was (Table 5).
- **Full-shard mutant runs.** No mutant was run against shards A to D, so no "also killed by existing test X" is claimed anywhere (plan 4.7 and 16.0).
- **FW-1 to FW-4 against the final both-lane F text.** They ran on the compliance-only F cases; M4, M5 and M6 cover the lifecycle lane on the final text.
- **The 600 s File-lane sweep.** RB-4 and RB-4s go red at a 20 s bound; whether a self-heal arrives on the 600 s cadence is not tested. No issue tracks "a local Lost does not self-heal until a later push or restart" (plan 16.4; lexical search is not proof of absence).
- **Sanitizer re-run of the setter-contract cases and the FS (M1 to M6 related) cases, and of the H3 arm-3 section and both-lane F cases.** Deferred to the pre-merge `windows-asan` dispatch by the owner's ruling (plan 17.1); the dispatch needs its own typed go. The two `[5766f2setter]` cases were run in the plain build only.
- **No mutant of the timing setter's independence** (the second `[5766f2setter]` case) and **no mutant of Layer A beyond RA-1.**
- **The CE-4 survival scenario** (the launching offer returns Retain and the throw arrives on a later offer) was never observed in any run.
- **No `remaining_to_stall > 0 ms` bound in F2, deliberately (review item N2).** After the 200 ms offer wait on a loaded or sanitizer box a crossed-but-uncounted threshold could read a `remaining_to_stall` of 0, which would be a spurious red on a correct tree. The F2 `<= 300 ms` bound is one-sided for that reason, and the long-threshold control (60 s, `> 5000 ms`) is the scheduling-proof kill for a missing wiring `if`.
- **`/test` (the pre-push pipeline)** and the Astra pass on the real hooks were not run as part of this evidence.

## Appendix - the exact edits

The retained patches live in a session scratchpad a reviewer cannot read, so the edits are reproduced here from them (changed lines only, each hunk shown without its run-tree line numbers; `-` is the production or test text removed, `+` the text added). The patches were generated by `git diff` on the run trees and pass `git apply --check` against the final tree, except the test part of `RB-1noguard` (see the retention note). The file is the one the `#` line names. A moved block (HA-4, CE-4, M3) shows as the same lines removed and added; read the order of the `-` and `+` lines against the Table 1 to 4 descriptions.

**HA-1**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-            blocked = false;
+            blocked = true;
```

**HA-2**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-            h.blocker_read_faults.fetch_add(1, std::memory_order_relaxed);
```

**HA-3**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-            hold_read_fault_here_for_test(1);
```

**HA-4**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
+        hold_read_fault_here_for_test(1);
-            hold_read_fault_here_for_test(1);
```

**HA-5**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-                h.held_since.reset();
-                h.allowance = 0;
```

**HA-6**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-                hold_read_fault_here_for_test(2);
```

**HA-7**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-            try {
+            {
-            } catch (...) {
-                // epoch_at_hold keeps the previous episode's value: if the lane has emptied
-                // since that sample, the next check's epoch comparison differs and clears the
-                // clock (fails toward clearing); otherwise the stale value is still the true one.
```

**HA-8**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-                hold_read_fault_here_for_test(3);
```

**HA-9**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-    // The plain load keeps the unset path to one relaxed load (no locked read-modify-write).
-    if (hold_read_fault_point_for_test_.load(std::memory_order_relaxed) != point)
-        return;
-    int expected = point;
-    if (hold_read_fault_point_for_test_.compare_exchange_strong(expected, 0, std::memory_order_relaxed))
+    (void)point;
+    if (hold_read_fault_point_for_test_.exchange(0, std::memory_order_relaxed) != 0)
```

**HA-EQ**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-            blocked = false;
```

**CE-1**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-                permitted = true;
+                permitted = h.allowance > 0;
```

**CE-2**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-    if (trace.launched && blocked && h.allowance > 0)
-        --h.allowance;
```

**CE-3**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
+    bool released_now = false;
@@
-                h.releases.fetch_add(1, std::memory_order_relaxed);
+                released_now = true;
@@
+    if (released_now && trace.launched)
+        h.releases.fetch_add(1, std::memory_order_relaxed);
```

**CE-4**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-    // An overtake consumed one unit; a launch with no blocker consumes none.
-    if (trace.launched && blocked && h.allowance > 0)
-        --h.allowance;
+    // An overtake consumed one unit; a launch with no blocker consumes none.
+    if (trace.launched && blocked && h.allowance > 0)
+        --h.allowance;
```

**FW-1**
```diff
# agents/core/src/guardian_engine.cpp
@@
-    s.send_orphan_exceptions =
-        spark_drain_worker_ ? spark_drain_worker_->send_orphan_exception_count() : 0;
+    s.send_orphan_exceptions = 0;
```

**FW-2**
```diff
# agents/core/src/guardian_outbox_send_executor.hpp
@@
-            ++state_->orphan_exceptions_discarded;
```

**FW-3**
```diff
# agents/core/src/guardian_engine.cpp
@@
-        if (test_send_stall_threshold_.count() > 0)
-            maint.send_stall_threshold = test_send_stall_threshold_;
```

**FW-4**
```diff
# agents/core/src/guardian_engine.cpp
@@
-    s.send_stalls = spark_drain_worker_ ? spark_drain_worker_->send_stall_count() : 0;
+    s.send_stalls = 0;
```

**SM-1**
```diff
# agents/core/src/guardian_engine.cpp
@@
-        if (test_send_stall_threshold_.count() > 0)
+        if (test_send_stall_threshold_.count() != 0)
```

**M1**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
+                h.held_since.reset();
```

**M2**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
+                h.epoch_at_hold = 0;
```

**M3**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-            h.held_since = std::chrono::steady_clock::now();
@@
+            h.held_since = std::chrono::steady_clock::now();
```

**M4**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@
-      lifecycle_send_exec_(maintenance.send_stall_threshold),
+      lifecycle_send_exec_(),
```

**M5**
```diff
# agents/core/src/guardian_outbox_drain_worker.hpp
@@
-        return lifecycle_send_exec_.orphan_exception_count() + compliance_send_exec_.orphan_exception_count();
+        return compliance_send_exec_.orphan_exception_count();
```

**M6**
```diff
# agents/core/src/guardian_outbox_drain_worker.hpp
@@
-        return lifecycle_send_exec_.send_stall_count() + compliance_send_exec_.send_stall_count();
+        return compliance_send_exec_.send_stall_count();
```

**EN-1**
```diff
# agents/core/src/guardian_engine.cpp
@@
-            if (r == SendResult::Sent && e.journal_last_in_batch && !e.journal_batch_key.empty() &&
+            if (false && r == SendResult::Sent && e.journal_last_in_batch && !e.journal_batch_key.empty() &&
```

**EN-2**
```diff
# agents/core/src/guardian_outbox_send_executor.hpp
@@
-                const GuardianDetachedWorkerRole role;
+                /* EN-2 MUTANT: role marker removed */
```

**S1-V1**
```diff
# tests/unit/test_guardian_outbox_drain_worker.cpp
@@
-        while (!quit.load(std::memory_order_acquire)) {
+        while (false && !quit.load(std::memory_order_acquire)) {
```

**RA-1 and RB-3 (one patch)**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen; // G3 MUTANT RA-1/RB-3
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          if (!g3_seen.insert(rule_id).second)
+              rg->eval.emit.last_compliant = true; // a re-armed rule inherits "already compliant"
+      } }
```

**RB-1**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@
-        for (const auto& rid : rule_ids)
-            (void)detach_rule_locked(rid, "errored");
+        for (const auto& rid : rule_ids) { // G3 MUTANT RB-1: report errored, do NOT detach/erase
+            const auto g3_rit = rules_.find(rid);
+            if (g3_rit != rules_.end())
+                (void)enqueue_lifecycle_locked(rid, g3_rit->second->generation, "errored",
+                                               guard_type_for(g3_rit->second->assertion.kind),
+                                               g3_rit->second->assertion.rule_name);
+        }
```

**RB-1noguard (test part, in addition to RB-1)**
```diff
# tests/unit/test_guardian_spark_reapply_skip_engine.cpp
@@
-    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 0; }, 10s));
```

**RB-2**
```diff
# agents/core/src/guardian_engine.cpp
@@
+            { static std::mutex g3_mu; static std::set<std::string> g3_seen; // G3 MUTANT RB-2
+              if (rule.rule_id().rfind("g3pr2-", 0) == 0) {
+                  std::lock_guard<std::mutex> g3_lk{g3_mu};
+                  if (!g3_seen.insert(rule.rule_id()).second)
+                      return ReconcileOutcome::Inert; // the second reconcile of this id never reaches the attach
+              } }
```

**RB-4**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@
+    bool g3_skip = false; // G3 MUTANT RB-4: second commit of a distinctive id seeds nothing
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen;
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          g3_skip = !g3_seen.insert(rule_id).second;
+      } }
-    pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
+    if (!g3_skip)
+        pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
-    waker = pending_initial_waker_;
+    if (!g3_skip)
+        waker = pending_initial_waker_;
```

**RB-4s**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@
+    bool g3_skip = false; // G3 MUTANT RB-4s: second commit of a distinctive id: SEED removed, WAKER kept
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen;
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          g3_skip = !g3_seen.insert(rule_id).second;
+      } }
-    pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
+    if (!g3_skip)
+        pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
```

**RB-4w**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@
+    bool g3_skip = false; // G3 MUTANT RB-4w: second commit of a distinctive id: SEED kept, WAKER removed
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen;
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          g3_skip = !g3_seen.insert(rule_id).second;
+      } }
-    waker = pending_initial_waker_;
+    if (!g3_skip)
+        waker = pending_initial_waker_;
```

**RB-5**
```diff
# agents/core/src/guardian_engine.cpp
@@
-                /*emit_compliant_edge=*/true,
+                /*emit_compliant_edge=*/false, // G3 MUTANT RB-5
```
