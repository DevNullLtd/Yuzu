# Mutant table and sanitizer evidence - receipt-read seam and its cases (#5550, #5551)

Range: `d2c7e6dc59..9581de63db`. This file makes the test-efficacy claims in the commit messages retrievable by a reviewer (the raw logs lived in a session scratchpad). Every figure below comes from the retained result files named in the Provenance column; nothing is estimated. A mutant is applied as a small patch to the production or ledger source, the affected targets are rebuilt, the named cases are run, the patch is reverted and the tree is checked clean (a restore check recorded the files restored to their original content after the post-fix sweep).

"Red" means the named case fails (exit code 42 from the Catch2 session, or the 30 s bounded-call expiry for the one hang). "Existing" means a test that was already in the tree before this series. Hit rate is red runs over runs; a single run is shown as `1 run` (the cases without threads are deterministic by construction, which is why one run is the measurement).

Provenance keys (all under the session scratchpad, `.../scratchpad/`):
- SHARD = `g3pr1-mutants/results.tsv` (each mutant against the four ordinary shards A to D, before the new cases of that mutant's family existed)
- G1 / G2 = `g3pr1-mutants/g1_*_run.log`, `g2_*_run.log` (the #5551 cases)
- C3 = `g3pr1-c3/` (ledger cases: `[5550carry]`, `[5550middrain]`, `[5550seam]`, at the commit that added them)
- T2L = `g3pr1-t2l/results.txt` (the ledger race case)
- E1 = `g3pr1-e1/chain.out` (the engine seam case)
- T2E = `g3pr1-t2e/results.txt` (the engine race case, old and redesigned)
- FIX = `g3pr1-fixrun/results.txt` (the post-fix sweep at `7a442eb425`)
- FINAL = `g3pr1-final/` (sanitizer and load runs)

## Table 1 - #5551: stop() with a retained, unreleased wedge, and a persist failure at Recovered-to-ack

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| S1 | removes the call that starts the runtime's stop sequence in `GuardianEngine::stop()` | `[5551stop]` (a REQUIRE); also existing test of the clean-stop staging path (shard C) | 1 run | yes (single thread) | G1 S1; SHARD S1 |
| S2 | deletes `ack_ledger_->retire()` in `stop()` | `[5551stop]` only (two CHECKs); green on all four ordinary shards | 1 run | yes | G1 S2; SHARD S2 (green) |
| S3 | deletes `stopped_ = true` | `[5551stop]`; also existing sticky-stop test (SIGABRT, shard C) | 1 run | yes | G1 S3; SHARD S3 |
| S4 | removes the `stopped_` test from `journal_maintenance_tick` | NONE (survives; green on all four shards and on `[5551stop]`) | 1 run | yes | G1 S4 (all tests passed); SHARD S4 (green) |
| S5 | removes the `stopped_` refusal in the push path | `[5551stop]` (the refused push); also existing sticky-stop test (shard C) | 1 run | yes | G1 S5; SHARD S5 |
| S6 | drops `!stopping_` from the condition that lets a late wedge be adopted | `[5551stop]` only (a REQUIRE); green on all four shards | 1 run | yes | G1 S6; SHARD S6 (green) |
| S7a | maps the stopped-push exit code 3 to 2, in general | `[5551stop]` only; green on all four shards | 1 run | yes | G1 S7a; SHARD S7a (green) |
| S7b | the same mapping only for the "engine stopped" error | `[5551stop]` (the shard sweep showed one unrelated red, an unrelated subprocess test, green on rerun) | 1 run | yes | G1 S7b; SHARD S7b and S7b@rerun |
| P1 | publishes `policy_generation_` before the persist is tried | `[5551persist]`, `[5551persist2]`, `[5551persistlog]` (3 of 3 fail); also an existing reuse test (shard A) | 1 run | yes | G2 P1; SHARD P1 |
| P2 | a failed persist latches the failure in the ack ledger | `[5551persist]` (1 of 3 fails); also an existing persist test (shard C) | 1 run | yes | G2 P2; SHARD P2 |
| P3 | skips the `resolved_failed` decrement in the ledger | all three persist cases fail (3 REQUIREs); also existing ledger cases (shard A) | 1 run | yes | G2 P3; SHARD P3 |
| P4 | deletes the tick's persist-failure warning | `[5551persistlog]` only (the logged count is 0, not 1); the shard sweep saw one unrelated red (an OTA lifecycle test), green on rerun | 1 run | yes (SKIP-conditional: needs the log capture to reach the library, Linux) | G2 P4; SHARD P4 and P4@rerun |

Survivor: S4 (planned). The comment in `[5551stop]` says the case does not pin the tick's `stopped_` guard; the guard is pinned for the push path only (S5).

## Table 2 - #5550: the receipt-read seam, the ledger cases and the engine cases

Mutant definitions are in words; the patches are `g3pr1-mutants/*.patch` and `g3pr1-c3/*.patch`.

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| M1' | recovery scan in the ack ledger reads `receipt_recovered`, then `receipt_status_wedge_aware` separately, instead of one combined read (the faithful pre-fix split) | `[5550seam]` S1 (reported site Recovered); `[5550engineseam]`; `[5550engine]` (redesigned); `[5550race]`. Green on all four ordinary shards | `[5550seam]` 20/20; `[5550engineseam]` 20/20; `[5550engine]` 20/20 (the first cut: 9/20); `[5550race]` 20/20; post-fix sweep: 1 run red in `[5550seam]` | seam cases and `[5550engine]`: deterministic by the hook handshake; `[5550race]`: statistical in design, 20/20 measured | C3 M1p_20.summary; E1; T2E v2 and old; T2L; SHARD M1p (green); FIX |
| M3' | the same split inside `decide_retry` | `[5550seam]` S2 (the run reports site Recovered); `[5550engine]` (redesigned); `[5550race]`. NOT `[5550engineseam]` (the tick never reaches `decide_retry`: 0 of 5 red) | `[5550seam]` 20/20; `[5550engine]` 20/20 (first cut: 0/20); `[5550race]` 20/20; `[5550engineseam]` 0/5; post-fix: 1 run red | seam and engine: deterministic by handshake | C3 M3p_20.summary; T2E; T2L; E1; SHARD M3p (green); FIX |
| SP1 | the pending loop in `drain_locked` reads `receipt_status` first, then the wedge-aware read | `[5550seam]` S5 (the run reports site Status). Survives `[5550engine]` and `[5550race]` and `[5550engineseam]` | `[5550seam]` 20/20; `[5550engine]` 0/20; `[5550race]` 0/20; `[5550engineseam]` 0/5; post-fix: 1 run red | `[5550seam]`: deterministic | C3 SP1_20.summary; T2E; T2L; E1; SHARD SP1 (green); FIX |
| M2 | the pending loop in `drain_locked` makes two wedge-aware calls in a row and mixes their fields | none: the documented EQUIVALENT mutant (the commit message of `363452f05f` records the exact two-call patch as staying green) | n/a | n/a | C3 M2_run (all passed); SHARD M2 (green) |
| K-M1 | the recovery scan classifies through `receipt_wedge_k_eligible` instead of the combined accessor | `[5550engine]` (redesigned) and `[5550seam]` and existing ledger and runtime cases (shard A) | `[5550engine]` 20/20 (first cut: 3/20) | engine: deterministic by handshake | T2E; C3 K-M1_run; SHARD K-M1 |
| K-M2 | the pending loop reads `receipt_status`, then `receipt_wedge_k_eligible` | existing ledger and runtime cases (shard A); `[5550seam]` S5 (single run). Survives `[5550engine]` | `[5550engine]` 0/20 | n/a | T2E; C3 K-M2_run; SHARD K-M2. The pure variant that calls `receipt_wedge_k_eligible()` first was NOT run |
| M4 | `decide_retry` replaces the per-receipt scan of retained failed receipts with 'any retained receipt is an outstanding wedge' | existing ledger cases (shard A); `[5550carry]` and `[5550seam]` (2 of 3 cases red) | 1 run | yes | SHARD M4; C3 M4_run |
| C1 | `begin_delta_application` drops the carried failed receipt | `[5550carry]` and `[5550middrain]` (2 of 3 cases red) and existing carry cases (shard A) | 1 run | yes | C3 C1_run; SHARD C1 |
| C2 | the recovery scan does not insert the id into `failed_ids` | `[5550carry]` and `[5550seam]` (2 of 3 cases red), `[5550race]` (T2L), existing cases (shard A) | `[5550race]` 20/20; others 1 run | carry and seam deterministic | T2L; C3 C2_run; SHARD C2 |
| C3 | the suppress budget is not restarted on replacement | `[5550race]`; existing budget cases (shard A). Green in `[5550carry]`/`[5550middrain]`/`[5550seam]` | `[5550race]` 20/20 | statistical by design, 20/20 measured | T2L; C3 C3_run (green); SHARD C3 |
| R1 | the completion worker drops `registry_mu_` between adoption and the pop (adoption visible before the pop) | `[5550race]` only | `[5550race]` 6/20; `[5550engine]` 0/20 | STATISTICAL | T2L R1; T2E; SHARD R1 (green) |
| R2 | sets `compensation_finished` before the pop, in the same `registry_mu_` section | none: EQUIVALENT in effect (both writes sit in one critical section) | `[5550race]` 0/20; `[5550engine]` 0/20 | n/a | T2L R2; T2E; SHARD R2 (green) |

## Table 3 - the seam itself (production hook placement)

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| H1 | runs the hook while `registry_mu_` is still held | `[5550seam]` S1 by the 30 s bounded-call expiry (the hook calls `rule_count()` and self-deadlocks; the process ends with exit 3 and a named message, so this is a hang kill, not an assertion); `[5550engineseam]` red | `[5550seam]` 1 run; `[5550engineseam]` 2/2 | yes | C3 H1_run; E1 |
| H2 | removes the hook call at the RecoveryStatus site | `[5550seam]`; `[5550engineseam]` | `[5550seam]` 1 run; `[5550engineseam]` 5/5 | yes | C3 H2_run; E1 |
| H2b | removes the hook call at the Recovered site | before the contract case: green in `[5550carry]`, `[5550middrain]`, `[5550seam]`, red only combined with M1'; after: `[5550seamcontract]` | post-fix: 1 run red | yes | C3 H2b_run, H2b+M1p_run; FIX |
| H2c | removes the hook call at the StatusWedgeAware site | `[5550seam]` S5 | 1 run | yes | C3 H2c_run |
| H2d | removes the hook call at the Status site | before the contract case: green, red only combined with SP1; after: `[5550seamcontract]` | post-fix: 1 run red | yes | C3 H2d_run, H2d+SP1_run; FIX |
| H3 | in the recovery-status accessor the hook runs before the receipt is read (the lock is re-taken and the read happens after the hook) | `[5550seam]` (1 of 3 cases red); `[5550engineseam]` | `[5550engineseam]` 20/20; `[5550seam]` 1 run | yes | C3 H3_run; E1 |
| H3b | in both the wedge-aware and the recovery-status accessors the hook is taken and run BEFORE the read (the read is taken after the hook, in a second lock acquisition) | `[5550seam]` (1 of 3 cases red) | 1 run (8 assertions) | yes | C3 H3b_run |
| NEWS1 (wrong-site) | a `receipt_status` call inserted between arming and the operation in `[5550seam]` S1, so the hook is consumed at the wrong site | `[5550seam]` S1 on the site assertion | post-fix: 1 run red | yes | FIX |
| STUB | the late success never lands in `[5550race]` (a stub backend) | `[5550race]` fails at the first stalled iteration, naming scenario, iteration and cause | post-fix: 1 run, 20 s (the `7a442eb425` message states it was about 700 s before); the `9581de63db` message states about 10 s in total | yes | FIX; commit messages |

## Table 4 - sanitizer, load and starvation runs

| Build | Set | Runs | Result | Provenance |
|---|---|---|---|---|
| TSan (`-Db_sanitize=thread`, flag confirmed in the compile command), at `7a442eb425` | `[5550],[5551]` (11 cases, 2060 assertions) | 20 | 20/20 exit 0, no sanitizer report | FINAL runs/tsan-a |
| TSan, at `7a442eb425` | `[5550seamcontract]` | 20 | 20/20 | FINAL runs/tsan-b |
| TSan, at `7a442eb425` | `[5550engine],[5550race]` | 20 | 20/20 | FINAL runs/tsan-c |
| TSan under `stress-ng --cpu 4 --vm 2 --vm-bytes 30% --hdd 1`, `taskset -c 0-3`, at `7a442eb425` | `[5550],[5551]` | 20 | 20/20; per run 0.745 s to 1.081 s (unloaded 0.4 s) | FINAL runs/tsan-loaded |
| ASan+UBSan (`-Db_sanitize=address,undefined`, `-fno-sanitize=null,alignment`, flags confirmed in the compile command), at `7a442eb425` | `[5550],[5551]` | 20 | 20/20, no sanitizer report | FINAL runs/asan-a |
| ASan+UBSan, at `7a442eb425` | `[5550seamcontract]` | 20 | 20/20 | FINAL runs/asan-b |
| ASan+UBSan, at `7a442eb425` | `[5550engine],[5550race]` | 20 | 20/20 | FINAL runs/asan-c |
| plain debug, shard A (1086 cases, 3 hardware skips: power_health, peripherals, printing), one copy, unloaded | shard A | 1 | exit 0, 63.3 s | FINAL ch1 |
| plain, shard A, four copies at once, `taskset -c 0-1`, with `stress-ng` (4 cpu, 2 vm at 30%, 1 hdd) | shard A | 4 | all four exit 0; 64.4 s to 64.9 s each; no exit 3, no `SQLITE_BUSY` | FINAL ch1 |
| plain, shard A, four copies at once, `taskset -c 0-1`, no stress (supplementary) | shard A | 4 | all exit 0; 63.3 s to 63.8 s | FINAL ch1 |
| plain, shard A, four copies, `stress-ng` pinned to the same cores 0-1 (`--cpu 8 --vm 2 --hdd 1`) (supplementary, the harsh run) | shard A | 4 | all exit 0; 89.7 s to 91.2 s each; slowest new case 0.457 s | FINAL ch1 |
| earlier TSan and ASan builds, before the redesigned engine case (the ASan+UBSan instrumentation flags of this build were NOT confirmed from the retained logs: finding `g3-cs-6`, closed by the FINAL runs above) | `[5550],[5551]` x10 (10 cases at that commit); `[5550engine]` x20 | 10 and 20 per sanitizer | all exit 0 | `g3pr1-san2/` (ts, te, as, ae) |
| plain, `[5550],[5551]` 4-wide, during the fix round that became `7a442eb425` (the result files are timestamped 10:44 and the commit 10:49; the build used is not provably identical to the commit) | `[5550],[5551]` | 50 | 50/50 pass (2060 assertions in 11 cases) | `g3pr1-fixrun/r*.rc` (50 exit codes, all 0); commit message of `7a442eb425` |
| plain debug, at `2e442abeac` (the header throw-limits comment, the seam-contract row comment, and the first stall's reason carried into later `[5550race]` sections), the final tree of that commit | `[5550],[5551]` 4-wide x50; `[5550seamcontract]` x20; shard A once; `[5550race]` against the STUB mutant (the late success never lands, applied to the test file only, restored and sha256-checked) | 50; 20; 1; 1 | 50/50 pass (2065 assertions in 11 cases); 20/20 pass (217 assertions each); shard A 1086 cases, 1083 passed, 3 skipped (the same hardware skips), 99871 assertions, 63.2 s, exit 0; shard partition check OK (4 agent shards, 8254 cases); STUB: exit 42 in 11 s, the first section reports `(a)/Drain iteration 0: land_timed_out not_landed` and the later sections repeat it after `an earlier section stalled:`. No TSan, ASan+UBSan or load run was repeated at this commit | `g3pr1-fixrun/mutate.py` (STUB); this session's scratchpad `c1runs/`, `c1_A.log`, `c1_stub_run.log` |

The measured shard A and sanitizer runs are at `7a442eb425`. For `9581de63db` the retained figures are the commit message's own: `[5550],[5551]` x50 (4 wide) and `[5550seamcontract]` x50 pass, shard A green with the same 3 skips, shard partition check OK, and the mutant sweep above. No TSan, ASan+UBSan or load run was repeated on `9581de63db`.

## Not run

- `/test` (the pre-push pipeline), at any commit of the series.
- Windows and macOS builds and runs of any case. Several clauses are SKIP-conditional off Linux (`[5551persist2]` needs a system bus, `[5551persistlog]` needs the log capture to reach the agent library, #3355).
- The 16-wide x200 run of #5550 AC-3. What was run: 4-wide x50 plain, and the sanitizer sets above.
- The `K-M2` pure variant that calls `receipt_wedge_k_eligible()` first.
- Sanitizer and load runs on `9581de63db` (see above).
- The mutant "reads `resolved_failed` without the runtime re-read" named in the issue (unmodelled).
- A hook that throws under the engine's `mtx_` (pinned at the runtime level only; documented as unsupported under the engine).
