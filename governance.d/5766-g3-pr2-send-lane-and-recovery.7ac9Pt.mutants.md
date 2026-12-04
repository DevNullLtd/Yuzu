# Mutant table and sanitizer evidence - send-lane hold seams, send-stall seam and the recovery cases (#5766, #5676)

**Current code tip (updated 2026-12-03, after the external adversarial review): `fba9d8b5e4`, tree `05c245c5c11b985a23ad025fd5656ab6df7387cb`** (`git rev-parse fba9d8b5e4^{tree}`; the tree also holds this fragment). The branch is 28 commits ahead of `5bdd40510b` once the commit that carries this version is made. The paragraph below describes the file as first written, when the tip was `ad8ca5b093`; read "the code tip" in it, and in every older section, as `ad8ca5b093`, the tree those runs were made on. Since `ad8ca5b093` the code changed in four commits, all in test files and none in production (`git diff --stat ad8ca5b093 fba9d8b5e4 -- agents` is empty): `23f17f5d99` (the Layer B sink-order check, the 30 s watch-entry wait and the S1 comment), `e194a630a1` (the new `[5676census]` case), `052aa1f6ce` (the Layer B header comment, four lines) and `fba9d8b5e4` (three comments, line-neutral). The evidence commits since then are `3f9eed71d3`, `1e297da73b`, `6073b17c0b`, `e0c231a313`, `dbd2455a03` (whitespace only) and the commit that carries this version. The code-only identity is `git diff ad8ca5b093 fba9d8b5e4 -- agents tests`. **Every code line number in this file, other than inside a quoted run-log line, is for `fba9d8b5e4`**: the numbers in the reapply-skip file and the S1 numbers in the drain-worker file were re-derived for it by content (`git show ad8ca5b093:<file> | sed -n <n>p`, then `grep -n` at the tip); the numbers in the other test and production files did not move. Tables 1 to 6 and the older loop, chaos and shard sections were made on trees up to `ad8ca5b093` and were NOT re-run against the four later code commits except where the section "External adversarial review and its fixes (2026-12-03)" says so.

Range: `5bdd40510b..ad8ca5b093`, the code under evidence: 18 commits on `g3pr2/impl` when this version was written, 15 of them code commits and 3 evidence commits (`d7987a6a55`, `d90a0a6f97`, `67e0d9f01b`). Branch order, oldest first: the ten reviewed hook, setter, E1, F, H, C and Layer A and B commits `777cfcacad` to `5446c4d38f`; the governance-round-1 fix `89bed02d19`; S1 `2c8215a0c1`; the fix `5620d34ec8`; evidence `d7987a6a55`; evidence `d90a0a6f97`; the fix `24dfab4236`; evidence `67e0d9f01b`; the fix `ad8ca5b093`. **The code tip, the last code commit, is `ad8ca5b093ee2f3b6f03b2cca2b58b05bf7fc7f4`, tree `5e7786f8446442d657f314fd70270e3b6f9d88af`** (`git rev-parse ad8ca5b093^{tree}`). That tree also contains this fragment as committed at `67e0d9f01b`, so the code-only identity is `git diff 5620d34ec8 ad8ca5b093 -- agents tests`, which is two comment-only commits (`24dfab4236`, `ad8ca5b093`). Every code line number in this file was for `ad8ca5b093` when that version was written (the current basis is in the paragraph above). Earlier versions of this file named `eb063ab6f7` with tree `0b51cbe3`, then `5620d34ec8` with tree `2d8361d4466d83548fc70766b68ffa0c9f6f9ddb`, then `24dfab4236`; none describes the final code. The commit that carries this version is evidence only and changes nothing outside `governance.d/`.

This file makes the test-efficacy claims in the commit messages retrievable by a reviewer. **Every result figure here is author-attested:** it comes from a result file the author's own runs produced and kept, named in the Provenance column, and no reviewer, CI job or second party re-ran it; the files themselves are not in the repository (see Retention). Where a statement is an inference rather than something a retained file shows, it is marked `[INFERRED]`. **Commit messages that cite scratchpad paths, scratch worktree names or the "11 of 11" style figures (the S1 commit, `fb842caddc`, `5446c4d38f` and others) are superseded by this file where they differ from it**; the commits are not amended.

**Replaying a mutant by tag.** Use `[5766]~[tsan-heavy]`, not `[5766]`: `[5766]` also selects S1, which is `[tsan-heavy]` and whose watchdog ends the whole test process on a hang (`hard_exit(3)`), so a mutant that wedges the drain worker would end the run instead of reporting red. At `ad8ca5b093` `[5766]~[tsan-heavy]` was 14 cases (309 assertions in a plain build) and `[5676]` was 4 cases (169 assertions); at the current tip `[5766]~[tsan-heavy]` is still 14 cases (309) and `[5676]` is 5 cases (215 assertions: Layer A, and four Layer B cases, `[5676b]` with its `GENERATE`, `[5676bdrift]`, `[5676bsuppress]` and `[5676census]`). **STALE since `d85408d4f4`; see "Gate 8 and the A-series closures (2026-12-04)" below.** At `9540e68cfe` the tags select 18 cases for `[5766]~[tsan-heavy]` (adds `[5766seamcontract]` H4b, `[5766f2setter]`, `[5766f2exact]` and `[5766s1watchdog]`) and 7 for `[5676]` (adds `[5676censusbypass]` and `[5676censusarmed]`). Those case counts are derived by parsing the `TEST_CASE` tags in the tree, [INFERRED] because no test binary was run for this edit; the same parse gives 14 and 5 at `6a6d65691e`, matching the text above. The assertion counts (309 and 215) were NOT recomputed and are stale.

## How the evidence was produced, and its limits

- Build: Linux, GCC, plain debug (`build-linux`, `-Dserver=disabled -Dbuild_tests=true`). The compiler minor version is not recorded in the retained mutant logs; plan section 16 records GCC 15.2 for the spike builds. No Windows, macOS, release or NDEBUG run of any mutant was made in this PR.
- Method: a mutant is a small patch applied to a production file (or, for `RB-1noguard`, also to the test), `tests/yuzu_agent_tests` is rebuilt, the named tag is run once, the patch is reverted and the tree checked clean. "Red" means the Catch2 session returned 42 (a failed assertion) or, where stated, the case timed out in a bounded spin. **The driver scripts lived in the author's scratchpad, not in the repository** (there is no `tools/mutate.py` in the tree; an earlier version of this file named one): `S/hooks/run_{ha,ce,fw}.sh` (they call a `tools/run_mutant.sh` that the scratchpad no longer holds), `S/layerab/mut.sh`, `S/e1s1/mutants/run-mutant.sh`, `S/combined/fs/run.sh` with `mut.py`. The Appendix reproduces every edit with enough context to replay it by hand (apply the edit, rebuild `tests/yuzu_agent_tests`, run the tag, revert).
- **Mutants were run BY TAG ONLY.** No mutant was run against a full shard (A to D). This is a departure from plan 4.7 recorded in plan 16.0 and 16.6. Consequently this file does NOT claim, for any row, that an existing test also kills the mutant: whether one does is unknown. Where a case is said to go red, that is the tagged cases only.
- Hit rate is red runs over runs. Every row is `1 run`. No mutant in Tables 1 to 6 was repeated, so no hit rate other than 1 of 1 (or 0 of 1 for a survivor) is claimed for them; the one repeated mutant, X5-1, is in the adversarial-review section (3 of 3).
- Mutants that need a "second attach of the same id" (RA-1, RB-2, RB-3, RB-4 and variants) key a process-global, mutex-guarded static on the distinctive `g3pr2-` rule-id prefix, so they cannot fire on any other case in the process. The test cases use `g3pr2-` ids for that reason.
- Retention: every artefact below is in the author's session scratchpad, which is NOT available to a reviewer unless the author shares it. The committed PR carries this table, not the logs, so **a reviewer cannot re-derive a hit rate or an assertion count from this repository; they are the author's reports.** Every patch except the test half of `RB-1noguard` was re-checked with `git apply --check` against the tree at `5620d34ec8` while regenerating this file (the later commits `24dfab4236` and `ad8ca5b093` change comments only and no production file) and applies cleanly (the `RB-1noguard` patch and its test part carry context lines of a comment that was reworded after the run and again by `89bed02d19`; the `RB-1` production half applies). The re-check shows the edit still applies, not that the mutant is still killed: see "Fix round 1 (governance)" for what was and was not re-run after the fix commits.

Provenance keys. `S` = `/tmp/claude-1000/-home-dgr-Yuzu/f71d8f13-168a-4043-a19f-82121a484d62/scratchpad/impl` (a session scratchpad).
- HOOKS = `S/hooks/mutants/` (`SUMMARY.md`, `<ID>.patch`, `<ID>.run.log`, `<ID>.summary.log`, `<ID>.build.log`; callers `S/hooks/run_ha.sh`, `run_ce.sh`, `run_fw.sh`, which invoke a `tools/run_mutant.sh` the scratchpad no longer holds)
- E1S1 = `S/e1s1/mutants/` (`README.md`, `<ID>.diff`, `<ID>-plain.log`; runner `run-mutant.sh`)
- LAB = `S/layerab/mutants/` (`README.txt`, `<ID>.patch`, `<ID>.result`, `<ID>-<tags>.log`; runners `S/layerab/mut.sh`, `runall.sh`)
- CMB = `S/combined/` (`SM-1-guard-ne-zero.patch`, `SM-1-result.log`) and CMB-FS = `S/combined/fs/` (`M1` to `M6` `.patch`, `.build.log`, `.run.log`; runner `run.sh`, patch generator `mut.py`)

### The run trees are not the final tree

The mutants were run in four scratch worktrees before the commits were assembled on `g3pr2/impl`, and before governance round 1 changed the branch (see "Fix round 1 (governance)"). "The final tree" below means the code tip as of the version in which that table was written, `ad8ca5b093`. Tables 1 to 6 were not re-run against the four later code commits (`23f17f5d99`, `e194a630a1`, `052aa1f6ce`, `fba9d8b5e4`); the RB rows in particular ran when Layer B had three cases and `check_rearm_ordering` had its earlier assertions, and were not re-run against `[5676census]` or the stronger sink-order check. What differs from `ad8ca5b093`, and what does not:

- HA, CE, FW ran on branch `g3pr2/hooks` (HA at `3e42002b5e`, CE at `c23a18bbe6`, FW at `1416e31542`). Its production files equal the final tree's except comment lines in `guardian_engine.hpp` (the setter comment and one member comment) and `guardian_outbox_drain_worker.hpp` (one sentence added), all comment-only (`git diff g3pr2/hooks 5620d34ec8 -- agents` shows 4 insertions and 4 deletions, none of them code). The H1 to H4 and C1 to C4 case text equals the final tree's, except that the final H3 has an extra section (`armed: a lost sample KEEPS ...`, added by `bffa685c28`) and line numbers shift. **The F cases in that tree drove the compliance lane only and the two setter-contract cases did not exist**; in the final tree F1, F2 and the F2 control run over both lanes (a `GENERATE`). So FW-1 to FW-4 were NOT re-run against the final F text. The final-tree lifecycle-lane coverage is evidenced by M4, M5 and M6, which were run on a later tree.
- E1 and S1 ran on `g3pr2/e1s1` (base `5bdd40510b`, E1 uncommitted at run time with the same test text per `E1S1/README.md`; S1-V1 at tree `3f8fe69a65cd188d5ce10b6867d9460d61de4825`).
- RA and RB ran on `g3pr2/layerab` (`f41ae91c1b`). The Layer A and Layer B test files at that commit are NOT byte-identical to the code tip's: `89bed02d19` changed comments in both and, in the Layer A file, replaced the case's own all-domain drain helper `drain_every_domain` with the file's existing `drain_everything` (moved ahead of its first user; same behaviour, four call sites renamed) (`git diff f41ae91c1b 5620d34ec8` on the two files, taken at that earlier tip: 34 insertions, 33 deletions). RA-1 and the RB rows were NOT re-run against these edits. The mutants were run on the working tree BEFORE the comment above the step-3 guard was reworded, so the run logs' line numbers from `:4901` onward in the reapply-skip file are lower than the final tree's (and the guard line is one higher again after `24dfab4236`).
- SM-1 ran on a tree at about `fb842caddc` (the log is stamped 13:12 UTC; commit `fb842caddc` is 13:13 UTC). M1 to M6 ran at 13:45 UTC on this worktree's working tree, before the commits were stamped (13:49 UTC). The tree hash at run time was not recorded; the assertion text and line numbers in the M logs matched the branch tree as it stood before governance round 1 (`eb063ab6f7`) at every cited location, so the case text was that text [INFERRED from that match]. Fix round 1 then changed the F-case bounds (see that section).
- **Line numbers.** The tables give FINAL-tree numbers, mapped from each log's number by content (a diff of the run tree against the code tip) and checked with `git grep -n`. Several commit messages cite the run tree's number (for example `fb842caddc` cites `:3802` for the setter-contract red, `5446c4d38f` cites `:4901` for the RB-1 guard): the code-tip numbers are `:3832` (now the `> 0 ms` bound; the red was recorded against the earlier `> 1 s` form, see SM-1) and `:4916` (`:4912` at `ad8ca5b093`; the Layer B header comment gained four lines above it in `052aa1f6ce`). The commit messages are not amended. The earlier version of this file gave numbers for the pre-round-1 tree (`eb063ab6f7`); every number below was re-derived for `ad8ca5b093` by mapping through the diffs and re-checked by content against that tree (`24dfab4236` shifted the reapply-skip numbers from the step-3 guard onward by one, and `ad8ca5b093` shifted the reconcile-file numbers from the static_assert comment onward by one).

Final-tree case locations (`tests/unit/`): drain worker file H1 `:3027`, H2 `:3073`, H3 `:3134`, H4 `:3211`, C1 `:3257`, C2 `:3290`, C3 `:3313`, C4 `:3342`, S1 `:4861` (`:4857` at `ad8ca5b093`); reconcile file F1 `:3740`, F2 `:3774`, F2 control `:3801`, F2 setter contract (zero and negative) `:3817`, F2 setter contract (timing setter) `:3837`, E1 `:13439`; runtime file Layer A `:736`; reapply-skip file Layer B `:4999`, `:5045`, `:5086` and the census case `:5145`.

### SHA map (the branch was reordered after Gates 2 to 6)

The first-round reviews (Gates 2 to 6) read `5bdd40510b..6a9f70da4f`. The branch was then reordered so the governance-round-1 fix commits sit in place, and two reviewed SHAs no longer exist on it (`6a9f70da4f` and `eb063ab6f7` are still objects in the repository, reachable only from the reflog). `git range-diff 5bdd40510b 6a9f70da4f ad8ca5b093` (read-only) shows every reviewed commit patch-identical (`=`) to its counterpart:

| reviewed SHA (pass-1 ledger rows cite it) | SHA on the branch now | note |
|---|---|---|
| `eb063ab6f7` (S1, `[5766s1]`) | `2c8215a0c1` | patch-identical; moved after `89bed02d19` |
| `6a9f70da4f` (first evidence commit) | `d7987a6a55` | patch-identical; its first version of this file is superseded by the version in `d90a0a6f97` and later |
| `777cfcacad`, `c17d68f124`, `7a7a8c877f`, `bfdea21fd5`, `fb842caddc`, `59735a5cf9`, `d1c60de370`, `bffa685c28`, `a647179c0a`, `5446c4d38f` | unchanged | each is an ancestor of `ad8ca5b093` (`git merge-base --is-ancestor`) |

The pass-1 ledger rows carry `reviewed_at_sha` `6a9f70da4f (merge-base 5bdd40510b)` and `commit_range` `5bdd40510b..6a9f70da4f`, the SHAs the reviewing agents read; read them through this map. The fix commits are `89bed02d19`, `5620d34ec8`, `24dfab4236` and `ad8ca5b093` (code, all test or comment changes plus two production header comments) and `d90a0a6f97`, `67e0d9f01b` (evidence).

## Table 1 - Hook A, the hold-read fault seam (`[5766h1]` to `[5766seamcontract]`)

Command: apply `<ID>.patch` (HOOKS) to the production file; `ninja -C build-linux tests/yuzu_agent_tests`; `./tests/yuzu_agent_tests "[5766]"` (replay today with `[5766]~[tsan-heavy]`, see the header; at the run tree the tag selected H1 to H4: 4 cases, 95 assertions green unmutated); revert. Production file `agents/core/src/guardian_outbox_drain_worker.cpp` (line numbers in the "What it changes" column are the final tree's). Provenance HOOKS (`SUMMARY.md` and `<ID>.summary.log`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| HA-1 | `blocked = false` becomes `blocked = true` in the arm-1 (blocker read) catch (`:370`) | H1, both sections: `:3042` `o.last == Sent` reads 1 == 0 with `denials` 100, also `:3046`, `:3052`, `:3065`, `:3069` (5 assertions) | 1 run | yes: hand-fed, no drain thread | HOOKS HA-1 |
| HA-2 | deletes the `blocker_read_faults` increment in the arm-1 catch (`:373`) | H1 `:3044`, `:3053`, `:3067`: fault counter reads 0 == 1 (3 assertions) | 1 run | yes | HOOKS HA-2 |
| HA-3 | removes the seam call at arm 1 (`:359`) | H1 `:3042` to `:3069`: Sent 1 == 0, pending 1 != 0, counter 0 (10 assertions) | 1 run | yes | HOOKS HA-3 |
| HA-4 | moves the arm-1 seam call above its `try` | H1: an unexpected exception escapes `wrapped_send_for_test` (2 reports; Catch2 attributes it to the last assertion run, the `~HoldRig` cleanup CHECK at `:2182`) | 1 run | yes | HOOKS HA-4 |
| HA-5 | empties the arm-2 (epoch check on an armed hold) catch body, which does `h.held_since.reset(); h.allowance = 0;` (`:415`) | H2 `:3090` to `:3092`, `:3099`, `:3116`, `:3117` (6 assertions) | 1 run | yes | HOOKS HA-5 |
| HA-6 | removes the seam call at arm 2 (`:408`) | H2, the HA-5 lines plus `:3093` and `:3118` (`hold_read_fault_pending() == 0`; 8 assertions) | 1 run | yes | HOOKS HA-6 |
| HA-7 | replaces the arm-3 `try`/`catch` with a bare block (`:458` to `:465`) | H3 `:3154` `CHECK_NOTHROW` (unexpected exception), `:3155`, `:3156`, `:3161`, `:3166` (5 assertions) | 1 run | yes | HOOKS HA-7 |
| HA-8 | removes the seam call at arm 3 (`:459`) | H3 `:3157` pending 3 != 0, `:3160` to `:3162`, `:3166` (5 assertions) | 1 run | yes | HOOKS HA-8 |
| HA-9 | the helper consumes whatever point is armed and ignores `point` (`exchange(0) != 0` throws, `:313` to `:319`) | H4 `:3224`, `:3225`, `:3230`, `:3231`, `:3242`; also H2 and H3, because it fires at arm 1 first (13 assertions, 3 cases) | 1 run | yes | HOOKS HA-9 |
| HA-EQ | deletes `blocked = false` in the arm-1 catch (`:370`) | NONE. **EQUIVALENT**: the seam fires as the first statement of the try, before either read, so `blocked` is still false when the catch runs; 95 assertions all green | 1 run | n/a | HOOKS HA-EQ-blocked-false |

Survivors: none other than the equivalent HA-EQ. HA-1 shows the equivalence is one-sided: setting it `true` is a defect, deleting the reset is not.

## Table 2 - Hook A, cross-lane allowance and release accounting (`[5766c1]` to `[5766c4]`)

Command as Table 1, tag `[5766]` (8 cases, 173 assertions green unmutated: H1 to H4 and C1 to C4). Provenance HOOKS (`SUMMARY.md`, `<ID>.summary.log`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| CE-1 | `permitted = true;` in the release branch becomes `permitted = h.allowance > 0;` (`:427`) | C1, the `N = 0` branch only: `:3273`, `:3274`, `:3279` to `:3281` (5 assertions). The `N = 1` and `N = 2` branches stay green: allowance 0 behaves as 1 | 1 run | yes: hand-fed | HOOKS CE-1 |
| CE-2 | deletes the allowance decrement `--h.allowance` (`:473` to `:474`) | C1 (`N = 1`, third call launches) `:3278`, `:3279`, `:3281`; and C4 `:3374` to `:3376` (6 assertions) | 1 run | yes | HOOKS CE-2 |
| CE-3 | counts the release only after a launch (a `released_now` flag, the `releases` increment moved after the offer, `:425`) | C3 only, the prior-denial branch: `:3339` `releases == 1` reads 0 (1 assertion) | 1 run | yes | HOOKS CE-3 |
| CE-4 | moves the decrement block to after `std::rethrow_exception` (`:473` to `:477`) | C4 (allowance one): `:3374` `l-8` throws instead of returning Retain, `:3375`, `:3376` `denials` 1 == 2 (3 assertions) | 1 run | C4 has a 5-attempt retry for a launching offer that returns Retain on a slow box, so the red is by construction on the attempt where the launching offer threw; the retained log does not record which attempt | HOOKS CE-4 |

Survivors: none in this family. Two earlier plan expectations were wrong (plan 16.2): CE-4 is also killed by an older allowance-two two-throw script, because both throwing offers were launching offers; the committed C4 (allowance one) does not depend on throw timing, which is why it is kept, together with its "precondition not observed" failure message. C2 (non-positive hold) shares the mutants of the pre-existing #3972 T11 cases and is NOT an independent kill (stated in the case and in `d1c60de370`; an earlier version of this file said "C1's", which the case does not).

## Table 3 - Hook B and the two engine forwards (`[5766f1]`, `[5766f2]`, `[5766f2ctl]`)

Command as Table 1, tag `[5766]` (11 cases, 206 assertions green unmutated at `1416e31542`). These rows ran on the compliance-lane-only F cases (see "The run trees are not the final tree"). Production files `guardian_engine.cpp`, `guardian_outbox_send_executor.hpp`. Provenance HOOKS.

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| FW-1 | blanks the `send_orphan_exceptions` forward in `journal_stats()` (assigns 0; `guardian_engine.cpp:2039`) | F1 `:3770` forward CHECK reads 0 == 1; the worker-level REQUIRE at `:3769` stays green (1 assertion) | 1 run | yes: reads a counter after the orphan is reclaimed | HOOKS FW-1 |
| FW-2 | deletes `++orphan_exceptions_discarded` in the executor (`guardian_outbox_send_executor.hpp:609`) | F1 `:3769` the worker-level REQUIRE reads 0 == 1 (1 assertion). The REQUIRE precedes the forward CHECK, so the forward assertion is not reached | 1 run | yes | HOOKS FW-2 |
| FW-3 | removes the `if (test_send_stall_threshold_.count() > 0)` wiring in `wire_spark_engine` (`guardian_engine.cpp:4286`) | F2 `:3790` `remaining_to_stall <= 300 ms` reads 4800 ms, AND the F2 control `:3814` `> 5000 ms` reads 4800 ms; each red on its own (2 assertions). The `<= 300 ms` bound is a plain assertion that already kills it, so the 60 s control is a second, scheduling-proof kill rather than the only one | 1 run | yes: both are one-sided bounds a scheduler cannot turn green on the mutated tree | HOOKS FW-3 |
| FW-4 | blanks the `send_stalls` forward (assigns 0; `guardian_engine.cpp:2041`) | F2 `:3798` forward CHECK reads 0 == 1 (1 assertion) | 1 run | yes | HOOKS FW-4 |

Survivors: none.

## Table 4 - mutants run on the combined tree (the setter contract and the later F and H3 cases)

Provenance CMB (SM-1) and CMB-FS (M1 to M6). Commands: SM-1: the tag was not recorded in the retained result log; the log holds the two failing locations only (its tail, with the summary lines, was not retained). M1, M2, M3: `build-linux/tests/yuzu_agent_tests "[5766h3]"`; M4, M6: `"[5766f2]"`; M5: `"[5766f1]"` (`CMB-FS/run.sh`). Builds: `nice -n 19 ionice -c3 ninja -j3 tests/yuzu_agent_tests`; the mutation is applied by `mut.py` (the match count must be exactly one) and reverted with `git checkout -- agents/core/src`; the script ends with a rebuild and a `git status --short` (empty, `CMB-FS/final-rebuild.log`).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| SM-1 | the engine seam's guard `test_send_stall_threshold_.count() > 0` becomes `!= 0` (`guardian_engine.cpp:4286`) | the F2 setter-contract case, zero and negative (`:3817`): **as run**, `remaining_to_stall > 1 s` (log `:3802`) and `send_stalls == 0` (log `:3804`; `:3834` at the code tip) (the -1 ms branch hands -1 ms to the executor, so every in-flight send is stalled at once and `remaining_to_stall` reads 0: `snapshot_locked` clamps a non-positive remainder to 0, `guardian_outbox_send_executor.hpp:632`). **That bound is now `> 0 ms` (`:3832`, changed by `89bed02d19`), and SM-1 was RE-RUN against the final bound on the final code** (plain Linux GCC debug, by tag `[5766f2setter]`, one run; patch and log `S/combined/sm1-final/SM-1.patch` and `SM-1.run.log`, the clean tree restored and rebuilt afterwards and the tag passing again, 36 assertions in 2 cases): the mutant is KILLED, 1 of the 2 cases and 2 of 36 assertions fail, `test_guardian_engine_spark_reconcile.cpp:3831` `CHECK( snap.remaining_to_stall > 0ms )` reads `0 ms > 0 ms`, and `:3833` `CHECK( rig.engine->journal_stats().send_stalls == 0 )` reads `1 == 0` (these are the line numbers in the retained log, taken at `24dfab4236`; `ad8ca5b093` added one comment line above them, so they are `:3832` and `:3834` at the code tip). The `send_stalls == 0` assertion was also the second, independent red in the original run. The pre-existing F2 cases CANNOT reach it: `SendForwardRig` filters its own `stall_threshold` argument to positive values, so the engine's `> 0` guard is never exercised through it (the case comment says so) | 2 runs (one per bound, each red) | yes: a sign test on a value installed at wiring | CMB `SM-1-guard-ne-zero.patch`, `SM-1-result.log` (original run: only the two failure headers are retained) and `S/combined/sm1-final/SM-1.patch`, `SM-1.run.log` (final-bound run, full expansions) |
| M1 | clears `h.held_since` in the arm-3 (first-denial epoch sample) catch (`guardian_outbox_drain_worker.cpp:461`) | H3 new section `armed: a lost sample KEEPS the previous episode's still-true value`: `:3206` `denials == 2` reads 3 == 2 (1 of 48 assertions) | 1 run | yes: hand-fed | CMB-FS `M1.patch`, `M1.run.log` |
| M2 | sets `h.epoch_at_hold = 0` in the arm-3 catch (`:461`) | the same H3 section, same assertion `:3206`, 3 == 2 (1 of 48) | 1 run | yes | CMB-FS `M2.patch`, `M2.run.log` |
| M3 | moves `h.held_since = steady_clock::now()` to AFTER the arm-3 `try`/`catch` (`:457`) | NONE: **SURVIVES, and is EQUIVALENT**: all 48 assertions pass. The clock is set in both orders and only its sampling instant differs. Fable's fresh review predicted this mutant would be killed; that prediction was wrong | 1 run | n/a | CMB-FS `M3.patch`, `M3.run.log` |
| M4 | builds the lifecycle executor with the default threshold, `lifecycle_send_exec_()` instead of `lifecycle_send_exec_(maintenance.send_stall_threshold)` (`guardian_outbox_drain_worker.cpp:107`) | the F2 control `:3814` `remaining_to_stall > 5000 ms` reads 4800 ms and F2 `:3790` `<= 300 ms` reads 4800 ms; 2 of 4 cases, 2 of 74 assertions. This is the lifecycle-lane section of the `GENERATE` | 1 run | yes | CMB-FS `M4.patch`, `M4.run.log` |
| M5 | drops the lifecycle term from `send_orphan_exception_count()` (`guardian_outbox_drain_worker.hpp:505`) | F1, lifecycle section: `:3769` `REQUIRE(send_orphan_exception_count() == 1)` reads 0 == 1 (1 of 26 assertions) | 1 run | yes | CMB-FS `M5.patch`, `M5.run.log` |
| M6 | drops the lifecycle term from `send_stall_count()` (`guardian_outbox_drain_worker.hpp:510`) | F2, lifecycle section: `:3794` the `spin_until` REQUIRE reads false, the stall never counts (1 of 73 assertions) | 1 run | the red is a bounded spin timing out, so its direction is deterministic and its wall time is the spin bound | CMB-FS `M6.patch`, `M6.run.log` |

The `[5766f2setter]` second case (the timing setter cannot reset the stall threshold, in both call orders) has no retained mutant of its own: no mutation of `set_drain_worker_timing_for_test` was run. Its claim is argued in the case comment, not evidenced here.

## Table 5 - E1 (the production `journaled_send` wrapper) and S1 (stop() against the orphan probe)

Command: `run-mutant.sh <patch> <ID> build-linux "<tag>"` (apply, `ninja -j2 tests/yuzu_agent_tests`, one run of the tag, `git apply -R`, status). Provenance E1S1.

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| EN-1 | `if (false && r == SendResult::Sent && ...)` around `journal->mark_batch_sent(...)` (`guardian_engine.cpp:4272`) | E1 (`[5766e1]`) EFFECT check `:13560` `sent_labels_written >= labels_before + 1` reads 0 >= 1; the ENTRY and MARKER checks pass (11 of 12 assertions) | 1 run | yes: E1 waits for the stamped Send, then for the executor to go idle, before reading the counter | E1S1 `EN-1.diff`, `EN-1-plain.log` |
| EN-2 (plain debug) | removes `const GuardianDetachedWorkerRole role;` from the send executor's worker (`guardian_outbox_send_executor.hpp:802`) | E1 MARKER check `:13562` `marker_on_stamped_sent == 1` reads 0 == 1 (11 of 12 assertions). With EN-2 applied the existing `[death]` tests stayed green in plain debug in the spike (they cover the `GuardianIoExecutor` marker, not the send executor's), so E1's MARKER assertion is the only test shown to catch it; no full-suite run was made against EN-2 | 1 run | yes | E1S1 `EN-2.diff`, `EN-2-plain.log` |
| EN-2 (release, and release with `-Db_ndebug=true`) | the same removal | **NOT RUN in this PR.** The prototype E1 case in the spike (plan 16.2, scratchpad `spike2/`) killed it in `-O3` and in `-O3` with `-DNDEBUG` (marker `0 == 1`; the repo's `buildtype=release` defines no NDEBUG, `b_ndebug=false`). That evidence is of the prototype, not of the committed case. The marker is read inside the callback, so it is unconditional (plan 16.3 item 2) | n/a | n/a | plan sections 16.2 and 16.3 only; no retained file for the committed case |
| S1 | none: no mutation applies. S1 (`[5766s1]`, tagged `[tsan-heavy]`) is a race test that asserts liveness and sanitizer-cleanliness and claims to detect no specific defect | n/a | n/a | n/a | E1S1 `README.md` |
| S1-V1 | guard check, NOT a defect mutant: the traffic thread's loop becomes `while (false && !quit.load(...))` | S1 goes red on its FIRST iteration at the pre-race anti-vacuity REQUIRE (`:4806`, traffic must have produced at least 3 ops, lifecycle deliveries and an extra `offer()` beyond the startup baseline), after its 10 s spin; the iteration returned in 10.204 s against the 60 s bound (7 of 8 assertions pass). Per the commit message the plan-as-written guard (`lifecycle_invocations >= 1`) passed with the traffic thread dead, which is why the baseline form is used; that statement is from `eb063ab6f7`'s message, not from a retained log | 1 run | yes | E1S1 `S1-V1-traffic-thread-dead.diff`, `S1-V1-plain.log` |

## Table 6 - Layer A and Layer B (#5676, recovery after a lost subscription)

Command: `mut.sh <ID> <patch> "<tags>"`: `git apply`, `ninja -j2 tests/yuzu_agent_tests`, `timeout 300 build-linux/tests/yuzu_agent_tests "<tags>"`, `git apply -R`, `git status --short`. RA-1 ran with `[5676a]`; every RB row with `[5676b],[5676bdrift],[5676bsuppress]` (the three Layer B cases that existed then; `[5676census]` was added later and no RB row was re-run against it). Provenance LAB. Reds that arrive by a bounded `spin_until` are timeouts of 10 s to 20 s (the scale is 1 in a plain build), so their wall time is the bound; their direction is deterministic. Line numbers are the code tip's (the run logs read lower from `:4901`, see the run-trees section).

| ID | What it changes | Case(s) that go red | Hit rate | Deterministic? | Provenance |
|---|---|---|---|---|---|
| RA-1 | `attach_core` sets `last_compliant = true` on a second attach of the same `g3pr2-` id (`guardian_spark_runtime.cpp:3243`) | Layer A `[5676a]` at step 4: `test_guardian_spark_runtime.cpp:794` `REQUIRE(fresh.size() == 1)` reads 0 == 1 (1 of 11 assertions); step 1 stays green | 1 run | yes: hand-driven synchronous evaluation | LAB `RA-1.patch`, `RA-1.result`, `RA-1-5676a.log` |
| RB-1 | `on_subscription_lost` reports `errored` but does NOT detach or erase the rule (`guardian_spark_runtime.cpp:4334`) | two of the three Layer B cases, 3 assertions: `[5676bdrift]` and both generator branches of `[5676b]`, all at the step-3 guard `reapply_skip_engine.cpp:4916` `REQUIRE(spark_armed_rule_count() == 0)` after the 10 s spin. `[5676bsuppress]` does not reach that guard and stays green | 1 run | yes (a timeout whose direction is fixed) | LAB `RB-1.patch`, `RB-1.result`, `RB-1-5676b,5676bdrift,5676bsuppress.log` |
| RB-1noguard | RB-1 together with removal of that step-3 guard from the test (`RB-1noguard-testpart.patch`) | NONE: all 3 cases pass (148 assertions). So the step-3 guard is the ONLY discriminator for RB-1: a full-sync push does NOT run `detach_all` (an earlier version of this row, and a comment in `drive_rule_to_lost` before `89bed02d19`, said it did; that was stale; `89bed02d19`'s replacement comment over-attributed the rebuild and was corrected by `24dfab4236`): `apply_rules` calls the scoped `detach_rules_except(push_ids)` (`guardian_engine.cpp:2682`; #4415, #5719), which tears down a kept rule only on the key's `faulted` bit (`guardian_spark_runtime.cpp:3904`), and the retained run log shows the rule REBUILT, not skipped: `full_sync preserved 0 rule(s)`, then `full_sync rebuilt 1 rule(s) (rebuild attempted)` with `first_attach=1` and `dead_key=0`, `faulted_key=0`, so `wait_armed(1)` passes at once. **Which arm decides that rebuild was not traced.** The scoped detach's faulted-key arm is not what the tally records, and this file no longer attributes the rebuild to a dead, faulted or unreadable key; the test comment was corrected the same way by `24dfab4236`. What the log establishes is rebuilt-not-skipped, and the "only discriminator" conclusion rests on that and on the three cases passing without the guard. This is the evidence that corrects the plan's earlier "the re-push would be an Armed skip" (plan 16.3 item 1). The case comment states it. | 1 run | n/a | LAB `RB-1noguard.patch`, `RB-1noguard.result`, `RB-1noguard-5676b,5676bdrift,5676bsuppress.log` |
| RB-2 | the second reconcile of the id returns `Inert` before the attach (`guardian_engine.cpp`, `reconcile_rule_locked` at the `attach_rule` call, `:3963`) | all 3 cases, 4 assertions: `[5676bdrift]` `:5059` `REQUIRE(r.wait_armed(1))` (after the 15 s default wait); `[5676b]` both branches `:5026` `REQUIRE(r.wait_armed(1))`; `[5676bsuppress]` `:5140` the final 20 s compliant-count wait | 1 run | yes (timeouts) | LAB `RB-2.patch`, `RB-2.result`, `RB-2-5676b,5676bdrift,5676bsuppress.log` |
| RB-3 | the RA-1 patch exercised through the engine: a re-armed rule inherits `last_compliant = true` (byte-identical to `RA-1.patch`) | `[5676b]` both branches `:5028` the 20 s `compliant_events == pre_count + 1` wait; `[5676bsuppress]` `:5140` (3 assertions, 2 cases). **SURVIVES in `[5676bdrift]`** (passes, as predicted): a drift verdict is not gated on the rule's previous compliance, so a mutant that only stales the evaluation state cannot fail it. That case exists for the non-compliant payload and the re-arm ordering, and its comment says so | 1 run | yes (timeouts) | LAB `RB-3.patch`, `RB-3.result`, `RB-3-5676b,5676bdrift,5676bsuppress.log` |
| RB-4 | the second `commit_new_generation_locked` of the id seeds no `pending_initial` entry and sets no waker (`guardian_spark_runtime.cpp:2071` and `:2075`) | all 3 cases, 4 assertions: `[5676b]` both branches `:5028`; `[5676bsuppress]` `:5140`; `[5676bdrift]` `:5064` the 20 s drift-verdict wait. Red by timeout (20 s); this does NOT show that the 600 s File-lane sweep never arrives | 1 run | yes (timeouts) | LAB `RB-4.patch`, `RB-4.result`, `RB-4-5676b,5676bdrift,5676bsuppress.log` |
| RB-4s | RB-4 with only the seed removed and the waker kept (`:2071`) | the same 4 assertions as RB-4 (all 3 cases): the seed alone is a discriminator | 1 run | yes (timeouts) | LAB `RB-4s.patch`, `RB-4s.result`, `RB-4s-...log` |
| RB-4w | RB-4 with only the waker removed and the seed kept (`:2075`) | NONE: **SURVIVES** (3 cases, 151 assertions, all pass), as predicted. The 5 s priority poll still finds the rule. The retained log records no timing; the spike (plan 16.2) recorded 5 to 6 s instead of about 0.1 s, which was not re-measured here | 1 run | n/a | LAB `RB-4w.patch`, `RB-4w.result`, `RB-4w-...log` |
| RB-5 | the engine's attach passes `emit_compliant_edge=false` (`guardian_engine.cpp:3966`) | all 3 cases, 4 assertions, **at bring-up and not at a recovery assertion**: `[5676b]` both branches and `[5676bdrift]` fail at `REQUIRE(r.wait_compliant({rid}))` at `:4890` inside `drive_rule_to_lost`, `[5676bsuppress]` at `:5108` after 15 s. Recorded as red BEFORE the assertions this mutant was aimed at, never as "killed by" them. It shows the bring-up compliant edge is required, not that the recovery edge is | 1 run | yes (timeouts) | LAB `RB-5.patch`, `RB-5.result`, `RB-5-5676b,5676bdrift,5676bsuppress.log` |

Survivors in this table: RB-3 in `[5676bdrift]` (expected, reason above), RB-4w (expected: the seed alone carries the recovery within the priority poll; the waker only makes it prompt) and RB-1noguard (a deliberate probe whose point is that the guard is the sole discriminator). Layer A has exactly one retained mutant (RA-1); no other mutation of Layer A was run. The survivors of the later `[5676census]` case are listed in the adversarial-review section.

## Table 7 - sanitizer loops retained (context, not mutant evidence)

**Every loop in the table below predates four commits of the code under evidence:** `fb842caddc` (the two setter-contract cases, 13:13 UTC), `bffa685c28` (the H3 arm-3 section and the both-lane F cases, 13:49 UTC) and the two governance-round-1 fix commits `89bed02d19` (17:55 UTC on 3 December: the F-rig KV file owner, the file-local stall constant and its `static_assert`, the `> 0 ms` bound, test comments and the Layer A helper reuse) and `5620d34ec8` (the S1 stderr seed line and comments). The combined-tree loops finished at 10:59 UTC on 2 December; the `g3pr2/hooks` and `g3pr2/layerab` loops are older. Per plan 17.1 the owner ruled that the sanitizer re-run of the newest cases is left to the pre-merge `windows-asan` dispatch (that ruling was given in conversation and is not retrievable from the repository); that dispatch runs ASan only (see "Not covered"). Sanitizer options: `halt_on_error=1`; the compile commands of the two build directories carry the matching `-fsanitize=` flag on all 791 entries each (re-checked while regenerating this file, in the build directories as they stand now). **The TSan runs of S1, of `[5766f1],[5766f2]` and of the tsan-heavy entry listed under "Chaos runs and the Astra pass" were made on the code tip and so postdate all four commits (they are not in this table); the full-tag ASan+UBSan and TSan loops under "Full-tag sanitizer loops on the code tip (2026-12-03)" were also made on the code tip and postdate the fix round too, so the loops below are no longer the only ASan+UBSan evidence and are superseded by those for the tags they cover.**

**What the retained logs show for S1** (the S1 commit message `2c8215a0c1` says "11 of 11" plain, TSan and ASan+UBSan runs and a 4.96 s meson entry; this section replaces it). The scratch directory that held those eleven-run logs (`S/e1s1/`) retains only build logs, so the "11 of 11" figures are NOT retained evidence. What is retained: (a) S1 is one of the 13 cases of the combined-tree `[5766]` tag, so it ran inside each of the 10 TSan and the 10 ASan+UBSan loops of the table below; all 20 logs hold its ten `must_return_within` iteration lines (TSan 0.207 to 0.213 s, ASan+UBSan 0.208 to 0.444 s, against the 360 s sanitizer bound) and end `All tests passed (328 assertions in 13 test cases)`, with no sanitizer report in any of them (a search of every retained `combined/` log for ThreadSanitizer, AddressSanitizer and `runtime error` finds none); (b) the TSan `meson test "agent tsan-heavy checkpoints"` entry ran ONCE on the combined tree (Ok 1, 4.94 s; both `[tsan-heavy]` cases); (c) no ASan+UBSan run of that meson entry is retained; (d) the plain-build runs are retained only as the S1-V1 guard check (Table 5). So S1 has 10 TSan and 10 ASan+UBSan retained passes inside the `[5766]` loops plus one TSan meson-entry pass, not 11 and 11, and none of them is of the code tip.

| Build | Set | Runs | Result | Provenance |
|---|---|---|---|---|
| TSan (`-Db_sanitize=thread`), combined tree | `[5766]` (13 cases, 328 assertions) and `[5676]` (4 cases, 169 assertions) | 10 each | 20 of 20 pass, no report | CMB `tsan-[5766]-N.log`, `tsan-[5676]-N.log` |
| ASan+UBSan (`-Db_sanitize=address,undefined`), combined tree | the same two tags | 10 each | 20 of 20 pass, no report | CMB `asan-[5766]-N.log`, `asan-[5676]-N.log` |
| TSan and ASan+UBSan, combined tree | `[drain]~[.]` (113 cases, 2441 assertions) | 1 each | both pass | CMB `tsan-drain.log`, `asan-drain.log` |
| TSan, combined tree | `meson test "agent tsan-heavy checkpoints"` (the `[tsan-heavy]` cases, including S1) | 1 | Ok 1, Fail 0 | CMB `tsan-heavy.log` |
| TSan and ASan+UBSan, `g3pr2/layerab` | `[5676]` (4 cases, 169 assertions) | 10 each | 20 of 20 pass, 18 to 19 s each | `S/layerab/flake-summary.log` |
| TSan and ASan+UBSan, `g3pr2/hooks` | `[5766]` (11 cases, 206 assertions) and `[drain]~[.]` | 10 and 1 | 20 of 20 pass; `[drain]` 2319 assertions in 111 cases passes | `S/hooks/tsan-5766-N.log`, `asan-5766-N.log`, `tsan-drain.log`, `asan-drain.log` |

## Chaos runs and the Astra pass (2026-12-03)

Run after the governance fix round, on the code tip `ad8ca5b093` (HEAD at the time was `3f9eed71d3`, an evidence-only descendant), Linux, GCC, by the author, "kindly to the box" (`nice -n 19 ionice -c3`, build and test starts gated on the load average). These are **author-attested**: the logs and the driver script (`run.sh`) are in the author's unshared scratchpad (`S/impl/chaos/`), so a reviewer cannot re-derive any figure here. They were run on the owner's decision of 2026-12-03 (taken in a questions window and not retrievable by a third party) to run CH-1, CH-4 and CH-6 locally before any push, and to run an Astra pass on the hooks. Nothing was built or run for this section beyond what is listed; the TSan build was a fresh `build-tsan` of the tip.

| ID | Command shape | Result | What it shows | What it does NOT show |
|---|---|---|---|---|
| CH-1 plain | `[5766s1]` x20, pinned to one core (`taskset -c 3`) with two niced busy-loop hogs on that core | 20 of 20 green; worst wall 22.33 s (the 60 s per-iteration watchdog bound, 360 s under a sanitizer, was never near; per-iteration returns ranged 0.424 to 3.011 s in the retained logs; seed printed once per run to stderr) | S1's liveness bound holds under single-core starvation in a plain build | nothing about a sanitizer build, other core counts, or Windows |
| CH-1 TSan, S1 | `[5766s1]` x5 on the fresh TSan build, same starvation, `halt_on_error=1` | 5 of 5 green (110 assertions each; per-iteration returns 0.687 to 3.070 s in the TSan logs against the 360 s sanitizer bound) | S1 under TSan on the code tip with a starved scheduler: the first TSan evidence of S1 on a tree that has the fix round | a single TSan run family on one box; a rare interleaving could still be missed |
| CH-1 TSan, F | `[5766f1],[5766f2]` x3 on the TSan build | 3 of 3 green (102 assertions in 5 cases each) | the lifecycle-lane F branches (which cross threads) clean under TSan on the tip | not run starved |
| CH-1 TSan, entry | `meson test "agent tsan-heavy checkpoints"` x2 on the TSan build | 2 of 2 green (4.93 s in the first) | the shared `[tsan-heavy]` entry, both cases, on the tip | the ASan or Windows variants of the entry |
| CH-1 report scan | `grep "WARNING: ThreadSanitizer"` over every chaos log | none | no TSan report in any chaos run | |
| CH-4 | four concurrent copies of `[5766]~[tsan-heavy],[5676]` (18 cases, 478 assertions each), a distinct `TMPDIR` per copy, pinned to two cores (`taskset -c 1,2`), 3 rounds | 3 of 3 rounds green (12 of 12 copies); 0 leftover `*.db*` files across all `TMPDIR`s | the salted temp paths do not collide across concurrent copies (the #1871 class), and the `TempDbFile` fix in `SendForwardRig` leaves no file behind, empirically | shared-`TMPDIR` collisions across different binaries or hosts |
| CH-6 | `[5676bsuppress]` x20 pinned to one core with the same hogs | 20 of 20 green (29 assertions each) | the case is not flaky under starvation | by itself, that its negative poll can fail: see SM-QE1 |
| SM-QE1 | mutant: `decide_retry` in `agents/core/src/guardian_arm_ack.cpp:705`, `return app.pending.empty() ? RetryDecision::Reapply : RetryDecision::Suppress;` becomes `return RetryDecision::Reapply;`; `[5676bsuppress]`, one run, plain debug; reverted, clean rebuild ok, tree clean | **KILLED**: 1 of 1 case red, 2 of 29 assertions fail, `test_guardian_spark_reapply_skip_engine.cpp:5127` `CHECK_FALSE( spin_until(... watch_calls ... > watch_before, 3s) )` reads `!true`, and `:5128` `CHECK( r.compliant_events(rid) == pre_count )` reads `2 == 1` | the Reapply-always mutant that review item QE-1 said had never been run is killed by the case: the Suppressed claim has a discriminating mutant | the remaining QE-1 gap: no assertion of the not-yet-recovered state before the third dispatch (deferred, follow-up A); RB-4w still survives (UP-4) |

Patch and logs: `S/impl/chaos/QE1-mutant.patch`, `qe1-run.log`, `qe1-build.log`, `qe1-rebuild.log` (reproduced in the Appendix, SM-QE1). Line numbers are the current code tip's (`fba9d8b5e4`; the run log's own numbers, `:5114` and `:5115`, are for `ad8ca5b093`).

**Astra pass (external model, gpt-6-astra, read-only).** Ruling 48 asks for an independent pass on the hooks by two external models; the Fable half was recorded earlier and the Astra half is now done. It read commits `777cfcacad` and `c17d68f124` and their tests, on the branch at the code tip `ad8ca5b093`, was shown no prior finding, and ran no build, test or mutation. Its output file (`S/astra-hooks-run/codex.opinion.md`) is local and not retrievable by a third party, so what follows is author-attested. Verdict: ship as is, no BLOCKING finding, one non-blocking SHOULD. Categories it reported clean, by reading the named lines: (1) unset production behaviour (one relaxed load and branch per reached arm; no explicit lock, allocation or thread; the 5000 ms default preserved; object layout changed, so rebuilt consumers are required; no stable C plugin ABI change; cost not measured); (2) fault fidelity (each injection reaches the intended catch with no leaf lock held; the seam exercises catch behaviour, not real mutex failure, resource exhaustion or corruption, which it marks inferred); (3) data races within the documented contracts (atomics for Hook A; Hook B's plain write races only with concurrent wiring, which its contract prohibits); (4) reset and default propagation (zero and negative are normalised at the engine wiring boundary, not inside the executor); (6) routed invariants (the seams add no arm or disarm callback, do not bypass `reconcile_rule_locked`, take no engine `mtx_` on a worker, and leave sticky stop and worker accounting unchanged; scoped to the reviewed seams, not a certification of the subsystem). The SHOULD (ledger row `astra-1`): the F2 threshold assertions do not pin the exact installed value, because a mutation of `guardian_engine.cpp` near `:4287` assigning `duration_cast<seconds>(test_send_stall_threshold_)` would round 300 ms to 0 while keeping 60 s, and F2 and its controls would still pass (0 satisfies `<= 300ms`); **inferred by Astra, the mutation was not executed**. Suggested fix: a read-only test accessor asserting the executor threshold directly for positive, zero and negative inputs on both lanes; that is a production-header change, so it is deferred (follow-up A).

## Full-tag sanitizer loops on the code tip (2026-12-03)

Serial, niced (`nice -n 19 ionice -c3`, starts gated on the load average) loops on the code tip `ad8ca5b093` (HEAD was the evidence-only `1e297da73b`; `git diff --stat ad8ca5b093 HEAD -- agents tests` is empty), Linux, GCC. TSan used the current `build-tsan` (up to date) with `halt_on_error=1`; ASan+UBSan used `build-asan` rebuilt incrementally on the tip with `halt_on_error=1` for both. Run on the owner's request of 2026-12-03 (given in conversation, not retrievable by a third party). **Author-attested:** the logs and `run.sh` are in the author's unshared scratchpad (`S/impl/sanfull/`).

| Build | Tag | Runs | Result | Longest run |
|---|---|---|---|---|
| TSan | `[5766]` (15 cases, 419 assertions each; includes S1 and E1) | 10 | 10 of 10 green | 9 s |
| TSan | `[5676]` (4 cases, 169 assertions each) | 10 | 10 of 10 green | 19 s |
| TSan | `[drain]~[.]~[tsan-heavy]` (114 cases, 2422 assertions) | 1 | green | 46 s |
| ASan+UBSan | `[5766]` (15 cases, 419 assertions each) | 10 | 10 of 10 green | 9 s |
| ASan+UBSan | `[5676]` (4 cases, 169 assertions each) | 10 | 10 of 10 green | 19 s |
| ASan+UBSan | `[drain]~[.]~[tsan-heavy]` (114 cases, 2422 assertions) | 1 | green | 46 s |

A search of every log in that directory for `WARNING: ThreadSanitizer`, `ERROR: AddressSanitizer`, `runtime error:` and `ERROR: LeakSanitizer` found none. `[5766]` includes S1 (tagged `[tsan-heavy]`), so S1 ran ten times under each sanitizer in these loops, unstarved; the starved TSan runs of S1 are in the chaos section. What this shows: the new cases, including the setter-contract cases, the H3 arm-3 section, the both-lane F cases, S1, Layer A and Layer B, are clean under both sanitizers on the tree that has the whole fix round (the table-7 loops predate it). What it does not show: Windows, macOS, release builds, other compilers, a loaded or slower box beyond the starvation runs, or any full-shard mutant result; nor does it change the `windows-asan` dispatch advice for Windows.

## Plain-debug shard runs on the code tip (2026-12-03)

All four agent unit-test shards were run, serial and niced, in plain Linux GCC debug (`build-linux`) on the code tip `ad8ca5b093` (HEAD was the evidence-only `6073b17c0b`; `agents/` and `tests/` are identical at HEAD). The build was confirmed current beforehand (`ninja -C build-linux tests/yuzu_agent_tests` reported "no work to do"). Command shape: `meson test -C build-linux --no-rebuild -j1 "agent unit tests shard X"`. Run on the owner's request of 2026-12-03 (given in conversation, not retrievable by a third party). **Author-attested:** the logs (`S/impl/shards/shard-{A,B,C,D}.log`) are in the author's unshared scratchpad.

| Shard | Result | Wall |
|---|---|---|
| A | OK, Fail 0 | 69.65 s |
| B | OK, Fail 0 | 91.50 s |
| C | OK, Fail 0 | 251.32 s |
| D | OK, Fail 0 | 0.07 s |

What this shows: the whole agent unit-test surface, including every case this PR adds (build-ci's review of the reviewed tree found the new cases in shards A and C and none in B; S1 is `[tsan-heavy]` and is in none of the four), passes in a plain debug build on the final code. What it does not show: sanitizer, release or NDEBUG builds, Windows, macOS, or any mutant result (mutants were run by tag only). The sanitizer loops and chaos runs are separate sections.

## Fix round 1 (governance)

The four commits after the evidence was first written, and which tests each changed. **No mutant was re-run for `89bed02d19`, `5620d34ec8`, `24dfab4236` or `ad8ca5b093` except SM-1, which was re-run against the final bound (see its row).** What else was run on the code tip is listed at the end of this section; it is test runs, not mutation runs. A Gate 8 re-review of these fix commits by nine governance agents did happen; the ledger row `gate8-record` records it and supersedes the earlier ledger phrases saying it was not recorded.

`89bed02d19` (test and two header comments):
- F cases (`tests/unit/test_guardian_engine_spark_reconcile.cpp`): `SendForwardRig` owns its KV file through a `TempDbFile` declared as its first member (it was a raw `KvStore::open(unique_kv_path())` that left the file and its `-wal`/`-shm` behind); a file-local `kProductionStallThreshold{5000}` with a `static_assert` against `GuardianOutboxSendExecutor::kGuardianSendStallThreshold` replaces the three odr-uses of that static member (F2 control, both setter-contract cases); the setter-contract case's lower bound `> 1 s` became `> 0 ms`. Mutant effect: FW-3 and M4 go red on the F2 control's `> kProductionStallThreshold` and F2's `<= 300 ms`, which are unchanged in meaning; SM-1 is the row that depended on the changed bound (see its row); the TempDbFile change touches no mutated line.
- Drain-worker cases (`tests/unit/test_guardian_outbox_drain_worker.cpp`): `OfferOutcome` lost its two unread members (`first`, `calls`); the H3 third-section comment no longer says re-stamping the clock turns the release into a third denial (M3, the equivalent survivor, is consistent with that); C2's comment wording.
- Layer A (`tests/unit/test_guardian_spark_runtime.cpp`): the case's own `drain_every_domain` was replaced by the file's existing `drain_everything`, moved ahead of its first user (four call sites renamed). RA-1 was not re-run.
- Layer B (`tests/unit/test_guardian_spark_reapply_skip_engine.cpp`): comments only (the full-sync mechanism wording, the current-behaviour-pin comments, the mutants file named). RB-1noguard's retained test patch no longer applies by context (see the Appendix).
- E1 comment: the release-build kill is marked as a spike result, not re-run on the committed case. Two production header comments: "No production caller." on `hold_read_fault_pending_for_test`, and the setter comment no longer states a present hazard.

`5620d34ec8` (test and `tests/meson.build` comments): S1 prints its seed once to stderr before iteration 0 (`std::fprintf` plus `<cstdio>`), because the Catch2 `INFO` is lost when the watchdog ends the process on a hang; S1's header comment no longer claims a mutant is killed by `#3972 stress` and the #3980 cases; the `tests/meson.build` comments describing S1 and the `[tsan-heavy]` entry are corrected (comments only, no `test()` entry, tag list or timeout changed).

`ad8ca5b093` (comment only; `tests/meson.build`, the reconcile test file and the runtime test file): the S1 timing sentence in `tests/meson.build` no longer names a plain-debug figure and cites the retained TSan iterations (0.207 to 0.213 s each, about 2.1 s for ten); the dated 2026-10-01 block now says it describes the case that existed then; the `static_assert` comment on `kProductionStallThreshold` says it only compares the two values at compile time so no runtime reference to the exported member is emitted (it no longer calls the comparison "not an odr-use"); the `drain_everything` comment in the runtime test file no longer names the wrong cases (it says the helper is also used by the later #3972 cases in that file). No code line changed.

`24dfab4236` (comment only, `test_guardian_spark_reapply_skip_engine.cpp`): the RB-1 step-3 guard comment in `drive_rule_to_lost` no longer says the full-sync push rebuilds the un-erased rule because its key is dead, faulted or unreadable; it states the measured log line (`full_sync rebuilt 1 rule(s)`, `first_attach=1`, every dead or faulted key counter 0) and that the arm deciding the rebuild was not traced. The conclusion is unchanged. No code line changed.

What was run for `89bed02d19` and `5620d34ec8`, at `5620d34ec8` (the author's report, plain Linux GCC debug; the later `24dfab4236` and `ad8ca5b093` changed comments only, and the code-tip runs of all four shards, the sanitizer loops and the chaos runs are in their own sections): `[5766]~[tsan-heavy]` 309 assertions in 14 cases, `[5676]` 169 in 4, `[5766f2setter]` 36 in 2, `[5766s1]` 110 in 1, agent shard A (69.35 s) and shard C (259.72 s), all passing. At that point nothing had been run in a sanitizer build, in release, on Windows or on macOS (the sanitizer loops of the later sections postdate this). The `> 0 ms` bound is evidenced by the SM-1 re-run (killed at `:3831` and `:3833` in the retained log, which are `:3832` and `:3834` at `ad8ca5b093`) as well as passing tests; the `kProductionStallThreshold` constant is evidenced by passing tests and the `static_assert`, not by a mutant run.

## External adversarial review and its fixes (2026-12-03)

**The review.** Two external reviewers, Kimi (K2.7, dynamic) and Codex (Sol, high), reviewed `5bdd40510b..e0c231a313` on 2026-12-03 (merge-base `5bdd40510b`; the code was `ad8ca5b093`'s, `e0c231a313` and its three predecessors being evidence commits). Phase 1: each reviewed alone and was not shown the other's output (both read this file and the resource ledger; Kimi read the head of the ledger fragment and Codex did not read it; Kimi retrieved the issue text itself and Codex was given the triage text in its brief). Phase 2: each cross-examined the other's findings against the code. Synthesis and adjudication against the code: the session lead (the change's author's session), so the synthesis is the author's reading of two external reviews, not a third review. Both reviewers' verdict: PASS, no CRITICAL or HIGH finding; the synthesis verdict is approving. Both ran the prebuilt plain, TSan and ASan+UBSan test binaries directly by tag (`[5766]~[tsan-heavy]` 309/14, `[5676]` 169/4, `[5766s1]` 110/1, `[5766f2setter]` 36/2 and `[5676bsuppress]` 29/1 plain, with the sanitizer subsets green and no report), the shard-partition check (an exact 8,379-case partition) and `git diff --check`; neither rebuilt anything or ran a new mutant; Codex could not reach `api.github.com`, Kimi could and read the #5676 triage comment and the #5766 criteria first-hand. **Author-attested and unshared:** the review files (`/tmp/advrev-g3pr2-local/{kimi,codex}.phase{1,2}.md` and `SYNTHESIS.md`) are in an unshared scratch directory, so a reviewer of this repository cannot retrieve them (ledger `reporter_ref` is `unresolved`); the run logs of the fixes are in the author's unshared scratchpad (`S/impl/advrev/`). Nothing was posted anywhere.

**Findings and what became of each** (the severity words are the reporters' own; "found first" counts only Phase 1, a finding adopted in Phase 2 after being shown it is not an independent confirmation). Ledger ids are `advrev-*`.

| Finding | Reporter(s), Phase 1 | Synthesis grade | Disposition |
|---|---|---|---|
| The operator census resync re-arm trigger (`emit_verdicts=true`) had no test (`advrev-census`) | both (Codex MEDIUM, Kimi LOW, later MEDIUM) | MEDIUM | Fixed: `e194a630a1` adds `[5676census]`; `052aa1f6ce` corrects the Layer B header. Residual stated below |
| Layer B's sink-order check omitted the re-arm `armed` entry (`advrev-sinkorder`) | Codex MEDIUM (Kimi adopted it in Phase 2 at LOW) | LOW to MEDIUM | Fixed: `23f17f5d99`, mutant X5-1 |
| `start_hung_sibling` waited 5 s, unscaled (`advrev-wait5s`) | Kimi LOW (Codex adopted it) | LOW | Fixed: `23f17f5d99` (30 s, the file's own convention) |
| S1's lifecycle-baseline comment overstated what was drained (`advrev-s1baseline`) | Kimi LOW (Codex adopted it) | LOW | Fixed: `23f17f5d99` (comment); `fba9d8b5e4` corrects the `ops >= 3` sentence the first rewrite left overstated (`cs2-s1-ops-comment`) |
| `git diff --check` exited 2: nine trailing-space lines in this file (`advrev-diffcheck`) | Codex LOW (Kimi adopted it) | LOW | Fixed: `dbd2455a03`; `git diff --check 5bdd40510b..HEAD` exits 0 |
| S1 green does not prove a `stop()`/probe overlap (`advrev-s1overlap`) | Codex MEDIUM (Kimi adopted it at LOW) | LOW (S1's own comment disclaims it; #5766 criterion 2 asks for exactly this stress; the deterministic #3980 cases pin the probe) | Deferred: planned follow-up issue A (an optional one-shot probe-entry hook). `ops_during_stop=0` reproduced in both reviewers' runs |
| F2 does not pin the exact installed threshold (`advrev-f2threshold`) | Kimi LOW, who had been shown the same disclosure (`astra-1`) in this file, so no independent confirmation | LOW | Note row linked to `astra-1`; deferred with it, planned follow-up issue A |
| Gate-doc statements become false at merge: `docs/spark-flip-gate.md` around :3599, :4258 to :4263 and :5248 to :5251, `docs/spark-legacy-delta-registry.md:351`, `docs/test-coverage.md:55` (`advrev-gatedocs`) | Kimi LOW (Codex adopted it at MEDIUM) | LOW | Split: the gate-doc edits are the owner's and stay local; linked to `arch-3` |

Adjudications (the synthesis against the code): Codex graded the documentation drift and the S1 overlap MEDIUM and Kimi LOW; the synthesis sided with Kimi because both are disclosed in the tests' own comments or in this file and the missing relations are pinned one layer down. Both reviewers agreed the census gap is MEDIUM. Codex cited `resource-ledger.md:236-237`, which does not exist (that file has about sixty lines); the disclosure it meant was in this file at :236 to :237 and the substance is unaffected. The synthesis recorded no false-green test, no routed catastrophic violation and no misleading evidence claim.

**What the fixes changed (tests only; no production file).** `23f17f5d99`: `check_rearm_ordering` now requires exactly one re-arm `armed` entry and asserts `errored < armed < verdict` both by `seq` and by sink arrival order; `wait_entered_hang` 5 s to 30 s; S1's baseline comment. `e194a630a1`: the new case `#5676 layer B: a lost rule recovered by an operator census resync push emits its first compliant edge again` (tags `[spark][guardian][reconcile][5676][5676census]`, rule id `g3pr2-5676census`, the SAME generation as the push that armed the rule, `push_bytes(..., full_sync=true, emit_verdicts=true)`). By the `apply_rules` reading, the erased rule is attached fresh by the flagged push: a first attach with `marked=0`, so there is no separate census verdict, and the case asserts the census line count is one higher and the line equals `resync_line_5718(0, true, "spark")`, exactly one NEW compliant entry, and `check_rearm_ordering`. `052aa1f6ce`: the Layer B group header comment. `fba9d8b5e4` (comment only, line-neutral): the S1 `ops >= 3` sentence, "three" to "four" #5676 layer B cases in the `drive_rule_to_lost` comment, and the census case's comment no longer claims to pin the `decide_retry` bypass (it does not: the ledger is drained there, so an unflagged identical push also recovers). **Layer B is now four cases**, which exceeds the original kickoff note of two or three; the owner approved adding the census case explicitly in a questions window on 2026-12-03 (given in conversation, not retrievable by a third party).

**What `[5676census]` does NOT prove.** That a census push is ISSUED after a local Lost: the server's heartbeat reconcile gate does not push after one, so recovery by this trigger needs an operator to ask for it. Green means "if a census resync push arrives, the Lost rule is recovered and emits its first compliant edge again". It also does not pin that a flagged push bypasses `decide_retry`'s Suppress (see the survivors).

### Mutants run for the fixes

Same method as Tables 1 to 6 (a patch to a production file, rebuild, run the tag, revert, tree checked clean); every run is Linux GCC plain debug and author-attested, the patches reproduced in the Appendix and the logs in `S/impl/advrev/`. X5-1, M-census-1 and M-census-2 ran on the working trees that became `23f17f5d99` and `e194a630a1` (the logs are stamped before those commits), so their red line numbers in the logs are four lower than the current tip's (`052aa1f6ce` added four lines to the Layer B header comment afterwards); the numbers below are the current tip's, the log's in parentheses. M-census-3 ran after `052aa1f6ce` and its numbers are the current ones (the log cannot tell `052aa1f6ce` from the line-neutral `fba9d8b5e4` apart).

| ID | What it changes | Where it goes red | Hit rate | Notes |
|---|---|---|---|---|
| X5-1 | `permitted = true` in `GuardianOutboxDrainWorker::wrapped_send` (the cross-lane launch hold never denies) together with a `send_` wrapper that delivers the n-th `armed` lifecycle entry of a `g3pr2-5676b*` rule only after that rule's n-th compliance send (polling, 5 ms steps, up to 400) | `[5676b]` (both generator runs) and `[5676bdrift]`, all at `test_guardian_spark_reapply_skip_engine.cpp:4994` (`:4990` in the log) `CHECK( armed_at < verdict_at )` reading `4 < 3`; 3 failures per run, 172 assertions of which 169 pass, 2 of 4 cases fail | 3 of 3 runs | The hold-off alone left `[5676]` green. Two earlier timing variants (a plain sleep in the `armed` send) did NOT isolate the new check: they failed instead at `REQUIRE(rec.armed.size() == 1)`, because `armed` landed after `settle()`, so only this delivery-ordered form shows `armed < verdict` being pinned. `[5676bsuppress]` does not call `check_rearm_ordering` and stays green |
| M-census-1 | `reconcile_rule_locked` returns `Inert` before `attach_rule` on a flagged push (`emit_verdicts`) for `g3pr2-` ids | `[5676census]` at `:5169` (`:5165` in the log) `REQUIRE( r.wait_armed(1) )`; 1 failure, 24 assertions of which 23 pass | 1 of 1 | The census case discriminates a regression in the flagged-push re-arm of an erased rule |
| M-census-2 | the X5-1 mutant retargeted to `g3pr2-5676census` | `[5676census]` at `:4994` (`:4990`) `CHECK( armed_at < verdict_at )` reading `4 < 3`; 1 failure, 43 assertions of which 42 pass | 1 of 1 | The census case reaches the shared ordering helper's new check |
| M-census-3 | `GuardianEngine::apply_rules` records the census line but does not increment `census_resync_line_count_for_test_` | `[5676census]` at `:5175` `CHECK( r.engine->census_resync_line_count_for_test() == resync_lines_before + 1 )` reading `0 == 1`; 1 failure, 43 assertions of which 42 pass | 1 of 1 | Reverted, clean rebuild, and `[5676]` green again (215 assertions, 5 cases). This kill is of the line COUNT only |

The RB rows of Table 6 were not re-run against the new case or the stronger check, so this file does not claim `[5676census]` also kills RB-1 (it calls `drive_rule_to_lost`, which carries the step-3 guard) or any other RB mutant.

**Survivors of the new case (none was killed by a recorded mutant; the second and third were named by the quality-engineer's read-only re-review of `e194a630a1` and `052aa1f6ce` and were NOT executed here [INFERRED survivors]):**
- The census line TEXT check at `:5176` `CHECK( last_census_resync_line_for_test() == resync_line_5718(0, true, "spark") )`: M-census-1 goes red earlier at `wait_armed(1)`, M-census-2 in the shared helper and M-census-3 at the count check, so no mutant reaches it.
- Removing the `!push.emit_verdicts()` bypass at `guardian_engine.cpp:2400` (so a flagged push is subject to `decide_retry` like an unflagged one): [INFERRED] green, because the ledger is drained in this case and an unflagged identical push also recovers.
- Forcing `VerdictResync` to `No` at the attach in `guardian_engine.cpp:3967`: [INFERRED] green, because a first attach marks nothing (`marked=0`).
All three are deferred with the other unmutated claims to planned follow-up issue A (ledger `qe2-census-assertions-unmutated`).

### Runs on the working tree of the fixes

| Run | Result | Wall |
|---|---|---|
| `[5676census]` x10, plain | 10 of 10 green (43 assertions, 1 case each) | the case alone about 0.04 s |
| `[5676]` x5, plain | 5 of 5 green (215 assertions, 5 cases each) | |
| TSan, `halt_on_error=1`: `[5676census]` x3 and `[5676]` x3 | 6 of 6 green, no sanitizer report | |
| ASan+UBSan, `halt_on_error=1`: `[5676census]` x3 and `[5676]` x3 | 6 of 6 green, no sanitizer report | |
| `python3 scripts/ci/check-pg-shard-partition.py --family agent` | OK: A 1101, B 883, C 6385, D 11, 8,380 cases (8,379 before, plus the new case); exact partition | |
| plain shard C, serial | OK, Fail 0 | 230.70 s |
| plain shard A, serial | OK, Fail 0 | 69.32 s |

Shards B and D were not re-run for the fixes [INFERRED unaffected: the new case is in shard C, the changed drain-worker lines are comments, and neither shard held a changed case]. The shard runs (stamped 23:01 and 23:03) and the loops (22:52 to 22:56) predate the commits of `e194a630a1`, `052aa1f6ce` and `fba9d8b5e4`, so they ran on a tree with the case and the X5 changes but before the two comment-only commits [INFERRED from the log stamps]; no test was run for the comment-only commits themselves. The full `[5766]` tag under TSan and ASan+UBSan, and `[drain]~[.]~[tsan-heavy]`, were NOT repeated on the new tip: the only drain-worker file change since `ad8ca5b093` is S1's comments (`23f17f5d99`, `fba9d8b5e4`), so the loops of "Full-tag sanitizer loops on the code tip" stand for that file and their figures for `[5676]` (4 cases, 169 assertions) describe the tree before the census case. What these runs do not show: Windows, macOS, release or NDEBUG, the `windows-asan` dispatch, any full-shard mutant, the 600 s File-lane sweep, or the census case under starvation.

## Gate 8 and the A-series closures (2026-12-04)

Range `6a6d65691e..9540e68cfe`. Every code commit in it is test-only: `git diff 6a6d65691e..HEAD -- agents` is empty. Commits: `c8d4adaa4d` (C1: 25 raw `KvStore::open(unique_kv_path())` sites in the reconcile file now own a `TempDbFile`; `grep -rn "KvStore::open(unique_kv_path" tests/` returns 0 at `9540e68cfe`), `0c6053ecae` and `e44bf356bc` (C2 setter-contract pins and the H4b case), `39abf92c21` (A1, `[5766f2exact]`), `de61369481` (C3, `YUZU_TEST_S1_SEED`), `e76d38a60a` (C4, `[5766s1watchdog]`), `c6a9fcd83b` (A2), `e92e0e05e7` (A3), `d85408d4f4` (A4, `[5676censusbypass]` and `[5676censusarmed]`) and `9540e68cfe` (the Gate 8 fix: `ScopedFd` for the pipe fds, `fflush` before the fork, the `test_bounded_return.hpp` header).

**Provenance and limits of this section.** The mutant results below are the implementing agent's report (plain debug GCC, run by tag, one run each unless a count is given). They were NOT re-run by the orchestrator. The quality-engineer judged four of them plausible BY READING the diff and the cases: the seconds-cast, RB-4w, the bypass drop and `VerdictResync::No`; it could NOT confirm SM-1 or the C2 clear-point by reading. **Which numbering a cell uses.** The cells in `test_guardian_engine_spark_reconcile.cpp`, `test_guardian_spark_reapply_skip_engine.cpp` and `test_guardian_spark_runtime.cpp` are the numbers the implementing agent reported for `d85408d4f4`; those files are unchanged since, so they are also the current numbers wherever this paragraph says they match. The cells in `test_guardian_outbox_drain_worker.cpp` are `d85408d4f4` numbering and are NOT the current numbers: two include hunks (`:25` and `:39` of the diff) shift every line after about `:44` by +3, and the `9540e68cfe` edit of the watchdog case adds 9 more after it (the `WEXITSTATUS` check was `:5021` and is `:5033`). Spot check against the tree at `9540e68cfe` (each line read). MATCHING as reported: reconcile `:3855`, `:3857`, `:3877`, `:3942`, `:3958`, `:3792`; reapply-skip `:5052`, `:5085`, `:5184`, `:5319` to `:5320`. NOT MATCHING, so the reported number is approximate: reapply-skip `:5214` (the census case's waker check reads `:5216`), `:5220` (the census text check reads `:5222`), `:5283` (the bypass REQUIREs read `:5285` and `:5286`; `:5283` is the `lines_before` declaration); drain-worker `:3271` for the C2 clear-point (at `d85408d4f4` that line was `f.drift("g3pr2-h4b")`, and the faults check of H4b was `:3282`; in the current tree it is `:3285`, so the reported number was off by 11 and is not a shift). Drain-worker cells re-read in the current tree: the H4 `pending == 0` check reported at `:3250` is `:3253` and the check reported at `:3253` is `:3256`; the C3 cells reported at `:3366`, `:3367` are `:3369`, `:3370` and those reported at `:3375`, `:3376`, `:3377` are `:3378`, `:3379`, `:3380`. NOT re-read: runtime `:801` and `:812` (`test_guardian_spark_runtime.cpp`) are the implementing agent's numbers. Treat the reported numbers as pointers to the case, not as exact lines.

| ID | What it changes | Where it goes red (as reported) | Notes |
|---|---|---|---|
| seconds-cast | the seconds-cast mutant of the installed stall threshold at `agents/core/src/guardian_engine.cpp:4287` | `test_guardian_engine_spark_reconcile.cpp:3942` and `:3958` (`[5766f2exact]`), on both lanes | killed by A1; plausible by reading (quality-engineer) |
| SM-1 | the guard `> 0` becomes `!= 0` at the wiring site | `:3855` and `:3857` (`[5766f2setter]`), both lanes | the quality-engineer could not confirm by reading |
| C2 clear-point | `start()` clears the hold-read fault point | `test_guardian_outbox_drain_worker.cpp:3271` as reported (H4b; faults 0 vs 1), in `d85408d4f4` numbering: that line was `f.drift(...)` and the faults check was `:3282` (now `:3285`) | the quality-engineer could not confirm by reading; see the line note above |
| C4 exit code | `3` becomes `4` in `test_bounded_return.hpp` | `:5021` in the `d85408d4f4` numbering of the drain-worker file (`[5766s1watchdog]`; `:5033` now, the `WEXITSTATUS(status) == 3` check) | killed; the line is the pre-`9540e68cfe` number |
| RB-4w | the waker-only removal of Table 6 (the mutant that SURVIVED there) | KILLED in 4 of 5 cases: `test_guardian_spark_reapply_skip_engine.cpp:5052` (x2, the two `[5676b]` branches), `:5085`, `:5184`, `:5214` | the fifth case was not reported red; plausible by reading. Table 6's RB-4w row ("SURVIVES") is superseded by this row |
| census text | the census line text `path=` becomes `pth=` | `:5220` | closes the first survivor named under "Mutants run for the fixes" |
| bypass drop | drop `!push.emit_verdicts()` at `guardian_engine.cpp:2400` | `:5283` (a 20 s timeout) (`[5676censusbypass]`) | closes the second named survivor; plausible by reading |
| VerdictResync::No | force `VerdictResync::No` at the attach | `:5319` and `:5320` (`[5676censusarmed]`) | closes the third named survivor; plausible by reading |
| timing-setter independence | a mutant of the timing setter's independence from the threshold setter (as reported) | `:3877`, ONLY in the order where the timing setter runs AFTER the threshold setter | the other order was not reported red |
| Layer A LA-2 / LA-3 | two Layer A mutants beyond RA-1 | `test_guardian_spark_runtime.cpp:812` (LA-2) and `:801` (LA-3) | closes "no mutant of Layer A beyond RA-1" |
| E1 ENTRY strip | E1's `ENTRY` marker is stripped | `test_guardian_engine_spark_reconcile.cpp:13677` is the ENTRY check (`first_sent_stamped == 1`) and `:13682` is the MARKER check (`marker_on_stamped_sent == 1`); both lines read in the current tree, and the report lists both as red | closes the E1 ENTRY claim |
| C3 no-prior-denial release | C3's no-prior-denial release branch | `test_guardian_outbox_drain_worker.cpp:3377` (false case) and `:3366`, `:3367`, `:3375`, `:3376` (true case), all in `d85408d4f4` numbering (`:3380`, `:3369`, `:3370`, `:3378`, `:3379` in the current tree) | closes the C3 no-prior-denial claim in the implementing agent's report only. Reading the case: `:3375` and `:3376` (`n_started == 0`, `denials == (prior_denial ? 1 : 0)`) are common to BOTH `GENERATE` branches, and `:3366`/`:3367` run only in the true branch and before `stop()`; only the releases check (`:3377`) clearly discriminates a no-prior-denial-release mutant. That reading is NOT confirmable by reading alone, and the implementing agent's report is the only evidence of the kills |
| F1 in_flight | drop `in_flight = false` at `agents/core/src/guardian_outbox_send_executor.hpp:352` | `test_guardian_engine_spark_reconcile.cpp:3792` (`CHECK_FALSE( in_flight )`), on both lanes | closes the F1 claim |
| H4 set(0) | `set(0)` is ignored | `test_guardian_outbox_drain_worker.cpp:3250` to `:3253` (`d85408d4f4` numbering; `:3253` to `:3256` now) | closes the H4 claim |

**Not mutable, stated plainly.** (1) The C2 "inert after wiring" case: production has no re-read or late-install path to mutate, so the case pins an absence and has no mutant. (2) The CE-4 survival scenario (the launching offer returns Retain and the throw arrives on a later offer): never observed in any run, still unmutated. (3) Table-4 M3 stays an EQUIVALENT mutant. These are the two claims of ledger row `qe-3` that no mutant reaches, plus M3.

**Closed by this section** (and so stale in "Not covered" below): "No mutant of the timing setter's independence and no mutant of Layer A beyond RA-1", the RB-4w survivor of Table 6, the three survivors listed under "Mutants run for the fixes", the 24 older raw `KvStore::open` sites (0 now). The Windows leg of the default watchdog action is still not exercised.

### Sanitizer and shard runs on tip `d85408d4f4` (the author's report)

Source: `out.txt` of the run, `/tmp/claude-1000/-home-dgr-Yuzu/f71d8f13-168a-4043-a19f-82121a484d62/scratchpad/impl/run2/out.txt` (an unshared scratchpad). The run header names `TREE d85408d4f4`; `9540e68cfe` (the `ScopedFd` and `fflush` fix, and the header comment) landed after it and was NOT part of these runs.

| Run | Result |
|---|---|
| TSan, `[5766s1watchdog]` | 5 of 5 green |
| TSan, `[5766]~[tsan-heavy]` | 5 of 5 green |
| TSan, `[5676]` | 5 of 5 green |
| ASan+UBSan, `[5766]~[tsan-heavy]` | 3 of 3 green |
| ASan+UBSan, `[5676]` | 3 of 3 green |
| sanitizer reports in the logs | 0 |
| plain debug shard A, serial | OK, 74.83 s |
| plain debug shard C, serial | FAIL, 239.96 s, exit status 42: ONE assertion, `tests/unit/test_filesystem_find_by_hash.cpp:695` `CHECK( open_fd_count() == before )` reading `9 == 11` in "find_by_hash descriptors: no walk, refusal or mid-file stop leaves a descriptor open" (a process-wide descriptor count; shard C is 6387 cases, rng seed 31123590). The case passed 3 of 3 alone, and the file is not touched by this range. **Cause NOT determined.** The re-run of shard C on `9540e68cfe` passed (plain debug, shard C OK, 0 failures), so the failure is 1 of 2 shard C runs and did not reproduce; it is not explained by that. See ledger row `g8-shardC-fdcount` (pass_ordinal 9, recorded in `19ffb1207a`), which stays `open`. |

**The TSan 5 of 5 and ASan+UBSan 3 of 3 results above predate `9540e68cfe`, which rewrote the body of the `[5766s1watchdog]` case (the `ScopedFd` pipe ends and the flush before the fork), so none of them ran that body.**

Orchestrator run on tip 0ed2a53225 (test code identical to 9540e68cfe; later commits are docs and evidence): `[5766s1watchdog]` 5 of 5 green under TSan and 5 of 5 under ASan+UBSan (debug, `nice 19`, serial), 0 sanitizer reports in the 10 logs (grep for ThreadSanitizer, AddressSanitizer, runtime error, LeakSanitizer). Author-attested; the logs are in an unshared scratchpad.

Shards B and D were not run for these commits [INFERRED unaffected: the range changes four test-side files and no production file].

## Not covered

- **Windows and macOS execution of any new case or mutant.** Not run. The S1 watchdog's `hard_exit` path on Windows (the windows-asan lane) was not exercised.
- **EN-2 in a release or NDEBUG build, against the committed E1 case.** Not run in this PR; only the spike prototype was (Table 5).
- **Full-shard mutant runs.** No mutant was run against shards A to D, so no "also killed by existing test X" is claimed anywhere (plan 4.7 and 16.0).
- **FW-1 to FW-4 against the final both-lane F text.** They ran on the compliance-only F cases; M4, M5 and M6 cover the lifecycle lane (on the pre-round-1 text of the same cases; see the next section).
- **The 600 s File-lane sweep.** RB-4 and RB-4s go red at a 20 s bound; whether a self-heal arrives on the 600 s cadence is not tested. No issue tracks "a local Lost does not self-heal until a later push or restart" (plan 16.4; lexical search is not proof of absence).
- **Sanitizer re-run of the setter-contract cases and the FS (M1 to M6 related) cases, and of the H3 arm-3 section and both-lane F cases.** Under TSan, S1 (5 starved runs), `[5766f1],[5766f2]` (3 runs) and the tsan-heavy entry (2 runs) have now been run locally on the code tip (see "Chaos runs and the Astra pass"). The full `[5766]` and `[5676]` tags and `[drain]~[.]~[tsan-heavy]` have also now been run under BOTH TSan and ASan+UBSan on the code tip (see "Full-tag sanitizer loops on the code tip (2026-12-03)"), and `[5766]` contains the setter-contract cases, the H3 arm-3 section, the both-lane F cases and S1, so ASan+UBSan of the fix round and of those commits is done. Still NOT run: Windows, macOS, release or NDEBUG (EN-2), the `windows-asan` dispatch (needs its own typed go; ASan only), full-shard mutants and the 600 s File-lane sweep. The sanitizer runs were serial and unstarved (the starved runs are the chaos section's), one box, one compiler.
- **No mutant of the timing setter's independence** (the second `[5766f2setter]` case) and **no mutant of Layer A beyond RA-1.**
- **The CE-4 survival scenario** (the launching offer returns Retain and the throw arrives on a later offer) was never observed in any run.
- **No `remaining_to_stall > 0 ms` bound in F2 (the 300 ms case), deliberately (review item N2).** (The setter-contract case does carry a `> 0 ms` bound since `89bed02d19`; that is a different situation: there the installed threshold is about 5 s, so a reading of 0 can only mean a stalled-at-once threshold.) After the 200 ms offer wait on a loaded or sanitizer box a crossed-but-uncounted threshold could read a `remaining_to_stall` of 0, which would be a spurious red on a correct tree. The F2 `<= 300 ms` bound is one-sided for that reason, and the long-threshold control (60 s, `> 5000 ms`) is the scheduling-proof kill for a missing wiring `if`.
- **`/test` (the pre-push pipeline)** was not run as part of this evidence. The Astra pass on the hooks has now been run (see "Chaos runs and the Astra pass"); its one SHOULD is deferred. An external adversarial review of the tests and the hooks (Kimi and Codex, 2026-12-03) has also been run: see "External adversarial review and its fixes (2026-12-03)".
- **The trigger chain.** The cases prove recovery given a push; they do not prove a push arrives. The server's heartbeat reconcile gate does not push after a local Lost (the deferral is recorded in the `docs/spark-flip-gate.md` register). Layer B hand-dispatches the push through `guardian_dispatch_push_bytes_for_test`. Green therefore means "if a push arrives, the rule recovers and emits its first verdict again", not "a push arrives". The census trigger is in the same position: `[5676census]` shows that an operator census resync push, when it arrives, recovers a Lost rule; it does NOT show that a census push is issued after a local Lost (the server gate does not push after one).
- **E1's reach.** E1 covers `GuardianEngine::journaled_send` and the `GuardianDetachedWorkerRole` marker only. It does not cover `AgentImpl::send_guardian_outbox_entry` or `stream_write_mu_` (#2041).
- **TSan on the new cases is local Linux GCC runs only, and no CI lane runs TSan on a pull request or a push to dev.** `windows-asan` is ASan only; the nightly run covers `main` only. S1 (`[tsan-heavy]`) and the lifecycle-lane branches of F1 and F2 (which cross threads) have local TSan evidence on the code tip (starved S1 5 of 5, F 3 of 3, entry 2 of 2, see "Chaos runs and the Astra pass"; and the full `[5766]` tag 10 of 10, in which S1 ran 10 times per loop unstarved, see "Full-tag sanitizer loops on the code tip"; all author-attested) as well as the older combined-tree loops of Table 7; no CI lane repeats any of it before merge. S1's first CI run under TSan is the nightly on `main` after merge (its first run under any sanitizer before merge is the `windows-asan` dispatch, ASan only, on request and dependent on the Windows runner pool being healthy), and its watchdog ends the whole process on a hang, so a hang there also loses the other `[tsan-heavy]` case's result for that run.
- **Layer A and Layer B pin the ABSENCE of self-heal.** Their preconditions (`spark_armed_rule_count() == 0`, exactly one unwatch, two watches only after the push) encode today's behaviour; a future design that re-arms a rule on its own is expected to fail them there, not at a recovery assertion. The tests now carry comments saying so (`drive_rule_to_lost` and `[5676bsuppress]`, added by `89bed02d19`), and the right response then is to revise them with that design, not to treat the failure as a regression.
- **Nothing here closes #5766 or #5676, or any `docs/spark-flip-gate.md` line.** Both issues stay open; this PR adds hold-seam and recovery tests. Gate-doc statements that become stale after merge (as located by the review: `docs/spark-flip-gate.md` around :3599, :4258 to :4263 and :5249; `docs/spark-legacy-delta-registry.md:351`; `docs/test-coverage.md:55`) are the owner's to edit and stay local.
- **File-mechanism rules only.** Layer A and Layer B drive File-spec rules through the File mechanism's lost-subscription path. Registry and Service recovery and the boot re-arm path are untested here. The census resync push is exercised, for a File rule recovered after a Lost, by `[5676census]` (a recovery that arrives; see the adversarial-review section for what that case does and does not pin); the server side of the census is not.
- **The mutant logs are in an unshared scratchpad**, so a reviewer cannot re-derive any hit rate or assertion count from this repository (see Retention).
- **Part of the sanitizer evidence predates the newest commits.** The Table 7 loops predate `fb842caddc` (setter contract), `bffa685c28` (arm-3 section and both-lane F cases), `89bed02d19`, `5620d34ec8`, `24dfab4236` and `ad8ca5b093` (governance round 1, the last two comment-only). The TSan runs under "Chaos runs and the Astra pass" and ALL the loops under "Full-tag sanitizer loops on the code tip" (TSan and ASan+UBSan) postdate all of them.
- **Plain-debug shards A to D: all four were run green on the code tip** (see "Plain-debug shard runs on the code tip (2026-12-03)"). Earlier runs, for context, are superseded by them: the combined tree before governance round 1 had all four green (the Gate 1 summary: A 69 s, B 90 s, C 220 s, D 0.07 s) and A and C were re-run at `5620d34ec8`. Everything here is the author's report.
- **The F-rig residue convention is unchanged:** `SendForwardRig` owns its KV file through a `TempDbFile`, and the `-wal`/`-shm` siblings are removed with it; the per-uid directory convention (`yuzu_test_guardian_reconcile_<uid>`) and the `yuzu_test_` prefix are unchanged, and the 24 older raw sites are unchanged (resource ledger T5). The sanitizer loops did not alter any of that.
- **Not run for the chaos and sanitizer-loop sections:** Windows, macOS, release or NDEBUG builds, the `windows-asan` dispatch, any full-shard mutant run, the 600 s File-lane sweep, CH-2, CH-3, CH-5, CH-7, CH-8 and CH-9 (deferred to follow-up issues), and the Astra-inferred rounding mutation of `guardian_engine.cpp` near `:4287`.
- **The FW mutants ran on the older compliance-only F cases.** FW-1 to FW-4 did not see the lifecycle-lane branches; M4 to M6 cover the lifecycle lane (Table 4).

## Appendix - the exact edits

The retained patches live in a session scratchpad a reviewer cannot read, so each edit is reproduced here from the patch that was applied, **with its enclosing function named (`@@ in:`) and three context lines on each side**, so a reviewer can find the place and replay it by hand: locate the function, make the `-`/`+` change, rebuild `tests/yuzu_agent_tests`, run the tag, revert. Line numbers are omitted because they differ between the run trees and the code tip. `-` is the text removed, `+` the text added; a moved block (HA-4, CE-4, M3) shows as the same lines removed and added, so read the order of the `-` and `+` lines against the Table 1 to 4 descriptions. The context lines are copied from the run trees: the production files they come from equal the code tip's (every production hunk below passes `git apply --check` against `5620d34ec8`), but the test files were later edited, so test-side hunks (S1-V1, and the test part of RB-1noguard at the end) are replayed by their changed line, not by exact context.

**HA-1**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 blocker_seq = *front;
             }
         } catch (...) {
-            blocked = false;
+            blocked = true;
             // Still fails open (unchanged); the counter and the first-per-lane warn make the
             // fault visible.
             h.blocker_read_faults.fetch_add(1, std::memory_order_relaxed);
```

**HA-2**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
             blocked = false;
             // Still fails open (unchanged); the counter and the first-per-lane warn make the
             // fault visible.
-            h.blocker_read_faults.fetch_add(1, std::memory_order_relaxed);
             if (!h.logged_blocker_fault) {
                 h.logged_blocker_fault = true;
                 try {
```

**HA-3**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
         }
     } else {
         try {
-            hold_read_fault_here_for_test(1);
             const auto front = y == kLifecycleLane ? rt_.lifecycle_front_seq() : rt_.outbox_front_seq();
             const auto snap = exec_of(y).in_flight_snapshot();
             if (snap.running && snap.seq != 0 && snap.seq < entry.seq) {
```

**HA-4**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
             }
         }
     } else {
+        hold_read_fault_here_for_test(1);
         try {
-            hold_read_fault_here_for_test(1);
             const auto front = y == kLifecycleLane ? rt_.lifecycle_front_seq() : rt_.outbox_front_seq();
             const auto snap = exec_of(y).in_flight_snapshot();
             if (snap.running && snap.seq != 0 && snap.seq < entry.seq) {
```

**HA-5**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                     h.allowance = 0;
                 }
             } catch (...) {
-                h.held_since.reset();
-                h.allowance = 0;
             }
         }
         if (h.allowance == 0) {
```

**HA-6**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 // lane waits a fresh H rather than being released. The epoch read takes the same
                 // mutex (outbox_mu_) as the blocker reads above, so a persistent fault throws
                 // there first, which leaves `blocked` false (fails open).
-                hold_read_fault_here_for_test(2);
                 const auto epoch =
                     x == kLifecycleLane ? rt_.lifecycle_empty_epoch() : rt_.outbox_empty_epoch();
                 if (epoch != h.epoch_at_hold) {
```

**HA-7**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
     if (trace.launch_denied) {
         if (!h.held_since) {
             h.held_since = std::chrono::steady_clock::now();
-            try {
+            {
                 hold_read_fault_here_for_test(3);
                 h.epoch_at_hold = x == kLifecycleLane ? rt_.lifecycle_empty_epoch() : rt_.outbox_empty_epoch();
-            } catch (...) {
-                // epoch_at_hold keeps the previous episode's value: if the lane has emptied
-                // since that sample, the next check's epoch comparison differs and clears the
-                // clock (fails toward clearing); otherwise the stale value is still the true one.
             }
         }
         h.denied_this_pass = true;
```

**HA-8**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
         if (!h.held_since) {
             h.held_since = std::chrono::steady_clock::now();
             try {
-                hold_read_fault_here_for_test(3);
                 h.epoch_at_hold = x == kLifecycleLane ? rt_.lifecycle_empty_epoch() : rt_.outbox_empty_epoch();
             } catch (...) {
                 // epoch_at_hold keeps the previous episode's value: if the lane has emptied
```

**HA-9**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: GuardianSparkRuntime::DrainOutcome GuardianOutboxDrainWorker::drain_bounded() {
 }

 void GuardianOutboxDrainWorker::hold_read_fault_here_for_test(int point) {
-    // The plain load keeps the unset path to one relaxed load (no locked read-modify-write).
-    if (hold_read_fault_point_for_test_.load(std::memory_order_relaxed) != point)
-        return;
-    int expected = point;
-    if (hold_read_fault_point_for_test_.compare_exchange_strong(expected, 0, std::memory_order_relaxed))
+    (void)point;
+    if (hold_read_fault_point_for_test_.exchange(0, std::memory_order_relaxed) != 0)
         throw std::runtime_error{"injected hold-read fault (#5766 seam)"};
 }

```

**HA-EQ**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 blocker_seq = *front;
             }
         } catch (...) {
-            blocked = false;
             // Still fails open (unchanged); the counter and the first-per-lane warn make the
             // fault visible.
             h.blocker_read_faults.fetch_add(1, std::memory_order_relaxed);
```

**CE-1**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 h.allowance = maint_.cross_lane_release_allowance;
                 h.releases.fetch_add(1, std::memory_order_relaxed);
                 h.held_since.reset();
-                permitted = true;
+                permitted = h.allowance > 0;
                 if (!h.logged_release) {
                     h.logged_release = true;
                     try {
```

**CE-2**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
         h.last_blocker_seq.store(blocker_seq, std::memory_order_relaxed);
     }
     // An overtake consumed one unit; a launch with no blocker consumes none.
-    if (trace.launched && blocked && h.allowance > 0)
-        --h.allowance;
     if (r == SendResult::Sent)
         h.sent_this_pass = true;
     if (thrown)
```

**CE-3**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
     // when the held lane has EMPTIED since the hold began: that ends the episode, so entries
     // that refill the lane behind the same blocker need a further H, not the stale allowance.
     bool permitted = true;
+    bool released_now = false;
     if (!blocked) {
         h.held_since.reset();
         h.allowance = 0;
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
             if (h.held_since &&
                 std::chrono::steady_clock::now() - *h.held_since >= maint_.cross_lane_order_hold) {
                 h.allowance = maint_.cross_lane_release_allowance;
-                h.releases.fetch_add(1, std::memory_order_relaxed);
+                released_now = true;
                 h.held_since.reset();
                 permitted = true;
                 if (!h.logged_release) {
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
         h.denials.fetch_add(1, std::memory_order_relaxed);
         h.last_blocker_seq.store(blocker_seq, std::memory_order_relaxed);
     }
+    if (released_now && trace.launched)
+        h.releases.fetch_add(1, std::memory_order_relaxed);
     // An overtake consumed one unit; a launch with no blocker consumes none.
     if (trace.launched && blocked && h.allowance > 0)
         --h.allowance;
```

**CE-4**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
         h.denials.fetch_add(1, std::memory_order_relaxed);
         h.last_blocker_seq.store(blocker_seq, std::memory_order_relaxed);
     }
-    // An overtake consumed one unit; a launch with no blocker consumes none.
-    if (trace.launched && blocked && h.allowance > 0)
-        --h.allowance;
     if (r == SendResult::Sent)
         h.sent_this_pass = true;
     if (thrown)
         std::rethrow_exception(thrown);
+    // An overtake consumed one unit; a launch with no blocker consumes none.
+    if (trace.launched && blocked && h.allowance > 0)
+        --h.allowance;
     return r;
 }

```

**FW-1**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: GuardianJournalStats GuardianEngine::journal_stats() const {
     s.drain_exceptions = spark_drain_worker_ ? spark_drain_worker_->drain_exception_count() : 0;
     s.sweep_exceptions = spark_scheduler_ ? spark_scheduler_->sweep_exception_count() : 0;
     // #3953 items 1+2: both GuardianOutboxSendExecutor lanes, summed.
-    s.send_orphan_exceptions =
-        spark_drain_worker_ ? spark_drain_worker_->send_orphan_exception_count() : 0;
+    s.send_orphan_exceptions = 0;
     s.send_stalls = spark_drain_worker_ ? spark_drain_worker_->send_stall_count() : 0;
     s.send_order_hold_releases =
         spark_drain_worker_ ? spark_drain_worker_->cross_lane_order_release_count() : 0;
```

**FW-2**
```diff
# agents/core/src/guardian_outbox_send_executor.hpp
@@ in: private:
     ReclaimOutcome reclaim_done_orphan_locked() {
         ReclaimOutcome out;
         if (state_->eptr) {
-            ++state_->orphan_exceptions_discarded;
             out.log_orphan_exception = (state_->orphan_exceptions_discarded == 1);
         }
         check_stall_locked();
```

**FW-3**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: void GuardianEngine::wire_spark_engine(SparkEngine* engine, bool spark_disabled_
             maint.page_interval = test_page_interval_;
         if (test_prune_interval_.count() > 0)
             maint.prune_interval = test_prune_interval_;
-        if (test_send_stall_threshold_.count() > 0)
-            maint.send_stall_threshold = test_send_stall_threshold_;
         spark_drain_worker_ = std::make_unique<GuardianOutboxDrainWorker>(
             *spark_runtime_, std::move(journaled_send),
             test_periodic_bound_ms_ > 0 ? test_periodic_bound_ms_
```

**FW-4**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: GuardianJournalStats GuardianEngine::journal_stats() const {
     // #3953 items 1+2: both GuardianOutboxSendExecutor lanes, summed.
     s.send_orphan_exceptions =
         spark_drain_worker_ ? spark_drain_worker_->send_orphan_exception_count() : 0;
-    s.send_stalls = spark_drain_worker_ ? spark_drain_worker_->send_stall_count() : 0;
+    s.send_stalls = 0;
     s.send_order_hold_releases =
         spark_drain_worker_ ? spark_drain_worker_->cross_lane_order_release_count() : 0;
     return s;
```

**SM-1**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: void GuardianEngine::wire_spark_engine(SparkEngine* engine, bool spark_disabled_
             maint.page_interval = test_page_interval_;
         if (test_prune_interval_.count() > 0)
             maint.prune_interval = test_prune_interval_;
-        if (test_send_stall_threshold_.count() > 0)
+        if (test_send_stall_threshold_.count() != 0)
             maint.send_stall_threshold = test_send_stall_threshold_;
         spark_drain_worker_ = std::make_unique<GuardianOutboxDrainWorker>(
             *spark_runtime_, std::move(journaled_send),
```

**M1**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 hold_read_fault_here_for_test(3);
                 h.epoch_at_hold = x == kLifecycleLane ? rt_.lifecycle_empty_epoch() : rt_.outbox_empty_epoch();
             } catch (...) {
+                h.held_since.reset();
                 // epoch_at_hold keeps the previous episode's value: if the lane has emptied
                 // since that sample, the next check's epoch comparison differs and clears the
                 // clock (fails toward clearing); otherwise the stale value is still the true one.
```

**M2**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 hold_read_fault_here_for_test(3);
                 h.epoch_at_hold = x == kLifecycleLane ? rt_.lifecycle_empty_epoch() : rt_.outbox_empty_epoch();
             } catch (...) {
+                h.epoch_at_hold = 0;
                 // epoch_at_hold keeps the previous episode's value: if the lane has emptied
                 // since that sample, the next check's epoch comparison differs and clears the
                 // clock (fails toward clearing); otherwise the stale value is still the true one.
```

**M3**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
     }
     if (trace.launch_denied) {
         if (!h.held_since) {
-            h.held_since = std::chrono::steady_clock::now();
             try {
                 hold_read_fault_here_for_test(3);
                 h.epoch_at_hold = x == kLifecycleLane ? rt_.lifecycle_empty_epoch() : rt_.outbox_empty_epoch();
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry) {
                 // since that sample, the next check's epoch comparison differs and clears the
                 // clock (fails toward clearing); otherwise the stale value is still the true one.
             }
+            h.held_since = std::chrono::steady_clock::now();
         }
         h.denied_this_pass = true;
         h.blocker_running_this_pass = blocker_running;
```

**M4**
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: GuardianOutboxDrainWorker::GuardianOutboxDrainWorker(GuardianSparkRuntime& rt, S
     : rt_(rt), send_(std::move(send)),
       // From the ctor PARAMETER: maint_ is declared after the executors, so it is not yet
       // constructed here (no member-order dependency).
-      lifecycle_send_exec_(maintenance.send_stall_threshold),
+      lifecycle_send_exec_(),
       compliance_send_exec_(maintenance.send_stall_threshold),
       periodic_bound_ms_(periodic_bound_ms), maint_(maintenance), sig_(std::make_shared<Signal>()),
       jitter_rng_(std::random_device{}()) {}
```

**M5**
```diff
# agents/core/src/guardian_outbox_drain_worker.hpp
@@ in: public:

     /// #3953 item 1: fleet sum of both lanes' reclaimed-orphan thrown-exception counts.
     [[nodiscard]] std::uint64_t send_orphan_exception_count() const {
-        return lifecycle_send_exec_.orphan_exception_count() + compliance_send_exec_.orphan_exception_count();
+        return compliance_send_exec_.orphan_exception_count();
     }

     /// #3953 item 2: fleet sum of both lanes' send-stall counts.
```

**M6**
```diff
# agents/core/src/guardian_outbox_drain_worker.hpp
@@ in: public:

     /// #3953 item 2: fleet sum of both lanes' send-stall counts.
     [[nodiscard]] std::uint64_t send_stall_count() const {
-        return lifecycle_send_exec_.send_stall_count() + compliance_send_exec_.send_stall_count();
+        return compliance_send_exec_.send_stall_count();
     }

     /// Test-only forwarder to the private wrapped_send() (#3953 item 6) - lets a test
```

**EN-1**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: void GuardianEngine::wire_spark_engine(SparkEngine* engine, bool spark_disabled_
         auto journal = lifecycle_journal_; // shared: the wrap keeps it alive on its own
         auto journaled_send = [journal, send = std::move(send)](const OutboxEntry& e) -> SendResult {
             const SendResult r = send(e);
-            if (r == SendResult::Sent && e.journal_last_in_batch && !e.journal_batch_key.empty() &&
+            if (false && r == SendResult::Sent && e.journal_last_in_batch && !e.journal_batch_key.empty() &&
                 journal)
                 journal->mark_batch_sent(e.journal_batch_key);
             return r;
```

**EN-2**
```diff
# agents/core/src/guardian_outbox_send_executor.hpp
@@ in: private:
                 // `send` ever takes mtx_ (lock-vs-lifetime, guardian_detached_worker_role.hpp).
                 // The production send takes only stream_write_mu_ and KvStore's own mutex
                 // (agent.cpp send_guardian_outbox_entry, journaled_send), never mtx_.
-                const GuardianDetachedWorkerRole role;
+                /* EN-2 MUTANT: role marker removed */
                 SendResult r = SendResult::Retain;
                 std::exception_ptr eptr;
                 try {
```

**S1-V1**
```diff
# tests/unit/test_guardian_outbox_drain_worker.cpp
@@ in: S1Outcome5766 run_s1_iteration_5766(std::mt19937& rng) {
     // The traffic thread: raw runtime calls only, no Catch2 macro (it is not the test thread).
     std::thread traffic([&] {
         long n = 0;
-        while (!quit.load(std::memory_order_acquire)) {
+        while (false && !quit.load(std::memory_order_acquire)) {
             const std::string id = "t" + std::to_string(n % 256);
             f.rig.reader->file = read_known(FileSnapshot{.exists = true});
             f.rig.rt->attach_rule(id, file_spec("/" + id), file_exists_rule(id),
```

**RA-1 and RB-3 (one patch)**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@ in: GuardianSparkRuntime::attach_core(const std::string& key, std::string rule_id, S
     rg->emit_compliant_edge = emit_compliant_edge;
     rg->assertion = std::move(assertion);
     rg->assertion.rule_id = rule_id; // keep the assertion's own rule_id authoritative
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen; // G3 MUTANT RA-1/RB-3
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          if (!g3_seen.insert(rule_id).second)
+              rg->eval.emit.last_compliant = true; // a re-armed rule inherits "already compliant"
+      } }

     std::uint64_t gen = 0;
     std::shared_ptr<KeyClaim> to_dispatch;  // set iff this call must dispatch it
```

**RB-1**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@ in: void GuardianSparkRuntime::on_subscription_lost(const std::string& key,
                          rule_ids.size());
         } catch (...) {
         }
-        for (const auto& rid : rule_ids)
-            (void)detach_rule_locked(rid, "errored");
+        for (const auto& rid : rule_ids) { // G3 MUTANT RB-1: report errored, do NOT detach/erase
+            const auto g3_rit = rules_.find(rid);
+            if (g3_rit != rules_.end())
+                (void)enqueue_lifecycle_locked(rid, g3_rit->second->generation, "errored",
+                                               guard_type_for(g3_rit->second->assertion.kind),
+                                               g3_rit->second->assertion.rule_name);
+        }
         // The last detach above queued a Disarm claim for the dead id at the key's
         // head (rung 9c R5.2). The guard above already proves that id dead, so driving
         // it would be a guaranteed no-op backend call that the next same-key attach
```

**RB-2**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: GuardianEngine::reconcile_rule_locked(const gpb::GuaranteedStateRule& rule, bool
             // unaffected: a rebuilt rule emits its own first verdict, and a re-observed arm emits one
             // when it commits. Production always passes emit_compliant_edge true, so a marked rule
             // can produce a compliant verdict (a generation built without the edge could not).
+            { static std::mutex g3_mu; static std::set<std::string> g3_seen; // G3 MUTANT RB-2
+              if (rule.rule_id().rfind("g3pr2-", 0) == 0) {
+                  std::lock_guard<std::mutex> g3_lk{g3_mu};
+                  if (!g3_seen.insert(rule.rule_id()).second)
+                      return ReconcileOutcome::Inert; // the second reconcile of this id never reaches the attach
+              } }
             auto res = spark_runtime_->attach_rule(
                 GuardianSparkRuntime::NonWaiting{}, rule.rule_id(), std::move(*spec),
                 std::move(*assertion),
```

**RB-4**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@ in: void GuardianSparkRuntime::commit_new_generation_locked(
     const std::string& rule_name, const std::shared_ptr<PerKey>& pk,
     std::shared_ptr<RuleGeneration> rg, std::chrono::steady_clock::time_point attach_now,
     std::function<void()>& waker, std::function<void()>& outbox_waker, CommitPath via) {
+    bool g3_skip = false; // G3 MUTANT RB-4: second commit of a distinctive id seeds nothing
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen;
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          g3_skip = !g3_seen.insert(rule_id).second;
+      } }
     rules_.insert_or_assign(rule_id, std::move(rg));
-    pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
+    if (!g3_skip)
+        pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
     // Copy the wakers (throwing std::function copies) BEFORE the lifecycle enqueue so
     // a throw here rolls back with NO audit entry yet - see the callers' own rollback
     // guards for the full reasoning.
-    waker = pending_initial_waker_;
+    if (!g3_skip)
+        waker = pending_initial_waker_;
     outbox_waker = outbox_enqueue_waker_;
     enqueue_lifecycle_locked(rule_id, gen, "armed", guard_type, rule_name);
     // R5.7 T2 (docs/spark-stage2-guardian-consumer-design.md): the runtime's own
```

**RB-4s**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@ in: void GuardianSparkRuntime::commit_new_generation_locked(
     const std::string& rule_name, const std::shared_ptr<PerKey>& pk,
     std::shared_ptr<RuleGeneration> rg, std::chrono::steady_clock::time_point attach_now,
     std::function<void()>& waker, std::function<void()>& outbox_waker, CommitPath via) {
+    bool g3_skip = false; // G3 MUTANT RB-4s: second commit of a distinctive id: SEED removed, WAKER kept
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen;
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          g3_skip = !g3_seen.insert(rule_id).second;
+      } }
     rules_.insert_or_assign(rule_id, std::move(rg));
-    pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
+    if (!g3_skip)
+        pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
     // Copy the wakers (throwing std::function copies) BEFORE the lifecycle enqueue so
     // a throw here rolls back with NO audit entry yet - see the callers' own rollback
     // guards for the full reasoning.
```

**RB-4w**
```diff
# agents/core/src/guardian_spark_runtime.cpp
@@ in: void GuardianSparkRuntime::commit_new_generation_locked(
     const std::string& rule_name, const std::shared_ptr<PerKey>& pk,
     std::shared_ptr<RuleGeneration> rg, std::chrono::steady_clock::time_point attach_now,
     std::function<void()>& waker, std::function<void()>& outbox_waker, CommitPath via) {
+    bool g3_skip = false; // G3 MUTANT RB-4w: second commit of a distinctive id: SEED kept, WAKER removed
+    { static std::mutex g3_mu; static std::set<std::string> g3_seen;
+      if (rule_id.rfind("g3pr2-", 0) == 0) {
+          std::lock_guard<std::mutex> g3_lk{g3_mu};
+          g3_skip = !g3_seen.insert(rule_id).second;
+      } }
     rules_.insert_or_assign(rule_id, std::move(rg));
     pk->pending_initial.insert_or_assign(rule_id, PendingState{attach_now, 0, false});
     // Copy the wakers (throwing std::function copies) BEFORE the lifecycle enqueue so
     // a throw here rolls back with NO audit entry yet - see the callers' own rollback
     // guards for the full reasoning.
-    waker = pending_initial_waker_;
+    if (!g3_skip)
+        waker = pending_initial_waker_;
     outbox_waker = outbox_enqueue_waker_;
     enqueue_lifecycle_locked(rule_id, gen, "armed", guard_type, rule_name);
     // R5.7 T2 (docs/spark-stage2-guardian-consumer-design.md): the runtime's own
```

**RB-5**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: GuardianEngine::reconcile_rule_locked(const gpb::GuaranteedStateRule& rule, bool
             auto res = spark_runtime_->attach_rule(
                 GuardianSparkRuntime::NonWaiting{}, rule.rule_id(), std::move(*spec),
                 std::move(*assertion),
-                /*emit_compliant_edge=*/true,
+                /*emit_compliant_edge=*/false, // G3 MUTANT RB-5
                 emit_verdicts ? GuardianSparkRuntime::VerdictResync::Yes
                               : GuardianSparkRuntime::VerdictResync::No);
             // TEST-ONLY: the fence (baseline_fence) is still held here, after attach_core's
```

**RB-1noguard (test part, in addition to RB-1)**
```diff
# tests/unit/test_guardian_spark_reapply_skip_engine.cpp
@@ in: LostRule drive_rule_to_lost(Rig& r, HungSibling& hs, const fs::path& path, const std::string& rid)
-    REQUIRE(yuzu::test::spin_until([&] { return r.engine->spark_armed_rule_count() == 0; }, 10s));
```
The retained `RB-1noguard-testpart.patch` carries three context lines (a comment above the guard) that `89bed02d19` has since reworded, so it no longer applies; the single removed line above, the step-3 guard that follows the comment block in `drive_rule_to_lost`, is the whole test edit, and a reviewer replays it by deleting that one line.

**SM-QE1**
```diff
# agents/core/src/guardian_arm_ack.cpp
@@ in: GuardianArmAckLedger::RetryDecision GuardianArmAckLedger::decide_retry(
         // that is not, so it is not free for those; what it restores is that the retry runs
         // AT ALL. With pending non-empty and
         // every receipt Pending/Committed, an identical retry is a pure Suppress.
-        return app.pending.empty() ? RetryDecision::Reapply : RetryDecision::Suppress;
+        return RetryDecision::Reapply;
     }

     // Safety valve (#5459): a decision-count bound on wedge/compensation suppression.
```

**X5-1** (the same edit retargeted to `g3pr2-5676census` is M-census-2: only the string `"g3pr2-5676b"` in the `rfind` call changes to `"g3pr2-5676census"`)
```diff
# agents/core/src/guardian_outbox_drain_worker.cpp
@@ in: the #include block (four headers added)
 #include <exception>
+#include <map>
+#include <mutex>
+#include <string>
+#include <thread>
 #include <optional>
 #include <random>
@@ in: SendResult GuardianOutboxDrainWorker::wrapped_send(const OutboxEntry& entry)
         }
     }

+    permitted = true; // MUTANT X5-1: the cross-lane launch hold never denies
+    // MUTANT X5-1: the n-th `armed` of a g3pr2-5676b rule is delivered only after its n-th verdict
+    const SendFn slow_send = [this](const OutboxEntry& e) {
+        static std::mutex mu;
+        static std::map<std::string, int> armed_n, comp_n;
+        const bool mine = e.rule_id.rfind("g3pr2-5676b", 0) == 0;
+        if (mine && e.domain == OutboxDomain::Lifecycle && e.lifecycle_kind == "armed") {
+            int n;
+            {
+                std::lock_guard<std::mutex> lk{mu};
+                n = ++armed_n[e.rule_id];
+            }
+            for (int i = 0; i < 400; ++i) {
+                {
+                    std::lock_guard<std::mutex> lk{mu};
+                    if (comp_n[e.rule_id] >= n)
+                        break;
+                }
+                std::this_thread::sleep_for(std::chrono::milliseconds{5});
+            }
+            return send_(e);
+        }
+        const auto res = send_(e);
+        if (mine && e.domain == OutboxDomain::Compliance) {
+            std::lock_guard<std::mutex> lk{mu};
+            ++comp_n[e.rule_id];
+        }
+        return res;
+    };
     GuardianOutboxSendExecutor::OfferTrace trace;
     // A throw from offer() is the completed send's own: account for the launch first, then
     // re-throw it unchanged for drain_log_unlocked to count (send_exceptions_).
     SendResult r = SendResult::Retain;
     std::exception_ptr thrown;
     try {
-        r = exec_of(x).offer(entry, send_, kGuardianSendOfferWait, permitted, &trace).value_or(SendResult::Retain);
+        r = exec_of(x).offer(entry, slow_send, kGuardianSendOfferWait, permitted, &trace).value_or(SendResult::Retain);
     } catch (...) {
         thrown = std::current_exception();
     }
```

**M-census-1**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: GuardianEngine::reconcile_rule_locked(const gpb::GuaranteedStateRule& rule, bool ...
             // unaffected: a rebuilt rule emits its own first verdict, and a re-observed arm emits one
             // when it commits. Production always passes emit_compliant_edge true, so a marked rule
             // can produce a compliant verdict (a generation built without the edge could not).
+            if (emit_verdicts && rule.rule_id().rfind("g3pr2-", 0) == 0)
+                return ReconcileOutcome::Inert; // MUTANT M-census-1: a flagged push does not re-arm
             auto res = spark_runtime_->attach_rule(
                 GuardianSparkRuntime::NonWaiting{}, rule.rule_id(), std::move(*spec),
                 std::move(*assertion),
```

**M-census-3**
```diff
# agents/core/src/guardian_engine.cpp
@@ in: GuardianEngine::apply_rules(const gpb::GuaranteedStatePush& push)
                         ", path=" + (spark_path ? "spark" : "legacy") + ")";
             spdlog::info("{}", line);
             last_census_resync_line_for_test_ = std::move(line);
-            ++census_resync_line_count_for_test_;
+            // MUTANT census-line-miscount: record the line but never count it
+
         } catch (...) {
         }
     }
```
