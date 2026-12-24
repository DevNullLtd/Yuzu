# #9604 H1 (held check): Windows run record

Durable, repo-tracked record of the Windows runs of the merged H1 tree (the main run and a follow-up), what they covered and what
it did not. It answers compliance finding `cmp-C1` (CC8.1) in
`governance.d/9604-registry-held-verify.3mo8it.jsonl`. The raw logs are held locally by the author
only and are NOT copied into the repo; their names and the first 16 hex digits of their SHA-256
are listed below so a copy handed over later can be checked against this note.

## Scope and status

- **Author-run, not independent.** One box, read by the author: one run of the main set and of each probe, and the follow-up run below (`[9604]` three times, the committed CH-2 case five times).
- **A debug build** (the project's default `build-windows` configuration: meson default buildtype `debug`, with `-Ddebug=false -Dcpp_args=-Z7` in the compile log's option summary), not a release
  build, not a fleet, not real fleet SACLs. The held check's own Security-log record counts were
  NOT measured in this run; they are in `9604-h1-held-check-audit-run.md`.
- The Registry path check is opt-in and OFF by default and Spark is not live in production, so
  these results describe test behaviour on one box, not an observed production cost.
- The probe cases (CH-1A, CH-1B, CH-2, CH-3-short) were applied to the test file for this run only
  and reverted afterwards (`git status` clean at the end). They are not in the repository, except
  that two of them became committed regression cases in `5baf1a52ce` (see "Follow-up run"): CH-2 as
  its own case, and CH-1B's "no held Same" check as one added line in the existing renamed-ancestor
  case. CH-1A and CH-3-short stay local.

## Box, build, window

| | |
|---|---|
| Box | the Windows test box, Windows 11 (build 10.0.26100.2605 is taken from `9604-registry-verify-audit-run.md`, the same box; this run's logs do not print it) |
| Commit | `ac1b2dcbf2` (H1 `fix/9604-held-verify`, `0d4342a007` fixes on the merge `5c331c8564` of dev `7f125aabfa`) |
| Lock window | 2026-12-22 15:45:54Z to 16:19:31Z; CH-2 rerun 16:22:37Z to 16:23:00Z |
| Compile | full `meson compile`, rc 0, 180 s, 808 warnings. In the files this change touched they are the `main.cpp` pair `getenv` C4996 and `log_quietly` C4505, and `spark_mechanism.hpp(470)` C4100 (`incarnation`, unreferenced parameter, 13 translation units); all three are in files this change touched but did not introduce (the last since 2026-09-18) |

## Results

| Case | Result |
|---|---|
| `[9604]` | passed, 15 cases, 646 assertions, 24 s |
| `[r3chain]` | passed, 120 cases, 32,442 assertions, 129 s (includes W16, the confirmation-window rename) |
| "a permanent cause hides a failed wait creation (#9604)" | passed 3 of 3 runs |
| `meson test --suite agent` (`--num-processes 1 --timeout-multiplier 2`) | 56 of 56 OK, wall 1,458 s; 29 test cases skipped by their own conditions |
| Shard B (the shard the held-check cases run in) | 210.67 s against a 240 s timeout (about 12% headroom); the shard had no measurement before this run |
| Other shards | A 121.56 s, C 350.94 s, D 114.90 s, E 99.58 s, F 128.93 s, G 45.87 s, H 163.92 s |

### Probes

| Probe | Question | Result |
|---|---|---|
| CH-1A | Does a held descendant's NT name follow an ancestor rename? | Yes. Before: `...\A\B\T`. After `RegRenameKey` of `A`: `...\A_away\B\T`, read through the same open handle. This is the premise the held check rests on. |
| CH-1B | A rename of an ancestor with the path re-created: can a held Same be answered? | No. `chain_held_same` did not move after the rename, `chain_held_fallthrough` rose, the by-path check faulted the watch as `registry watch key moved from its path`. 17 assertions passed. |
| CH-2 | Does a rename in the re-arm's confirmation window leave a stale committed name that earns a held Same? | No. The retry committed the new key's name (no `_renamed` in it), a held Same was answered on the new tree, and after a second rename `chain_held_same` did not move. The first run failed on the probe's own second `rename_a()` (Win32 error 5; the cause is inferred to be a rename onto the name `A_renamed` that already existed, not read from the log, and it was a probe defect, not the product); the rerun with a distinct name passed, 24 assertions. |
| CH-3-short | Does a second shared registration, or any process handle or pool-quota counter, accumulate over sibling churn answered on the held handles? | No growth seen. 1,500 create/delete cycles (3,000 held checks, all answered Same, no fall-through): process handles 183 at every one of the 5 block samples, paged pool quota 498,304 bytes and non-paged 15,152 bytes at every sample. The probe's tolerances were the last sample at most 6 handles and 64 KiB paged above the first. "Pool" here is the process's pool-quota counters from `GetProcessMemoryInfo`, not kernel pool tags. |

### Not covered

- The concurrent trigger for UP-2 (the kernel signalling a node's two registrations non-atomically)
  was not forced: the churn was sequential. A long soak is still owed before the check is enabled
  by default.
- The straddle between `ResetEvent` and the poll (`sec-F2`) was not exercised.
- A rename landing while a held check is running (the probes renamed between checks; the
  parked-before-the-name-read case is measured in the "Mid-check rename run" section below, and a
  rename after the name read is reasoned, not measured).
- A release build, real fleet SACLs and checks that start together after a boot. The held check's
  Security-log record counts are measured in `9604-h1-held-check-audit-run.md`.
- macOS, and Linux-only suites (the Linux `[r3chain]` and `[9604]` cases pass separately).

## Raw files (kept locally; SHA-256, first 16 hex digits)

| File | Hash |
|---|---|
| `yuzu-9604-h1fin-run.log` | `3ec9e290363714a2` |
| `yuzu-9604-h1fin-testlog.txt` | `b506007a2c18377f` |
| `yuzu-9604-h1fin-suite.log` | `c948c5fe56db8f48` |
| `yuzu-9604-h1fin-probe-PROBE_9604_CH_1A_.log` | `059b1f332517437e` |
| `yuzu-9604-h1fin-probe-PROBE_9604_CH_1B_.log` | `88d4755322cfd692` |
| `yuzu-9604-h1fin2-ch2.log` (CH-2 rerun) | `4ded29b52e4c2d68` |
| `yuzu-9604-h1fin-probe-PROBE_9604_CH_3_short_.log` | `f313fa1aacf0df36` |
| `yuzu-9604-h1fin-probe-PROBE_9604_CH_2_.log` (the failed first CH-2 run) | `c2cba2ccab6a04cf` |
| `yuzu-9604-h1fin-compile.log` | `3a4b2d056cb8ec17` |
| `yuzu-9604-h1-probes.patch` (the temporary probe cases) | `d1a29f3fdfadc0ce` |
| `yuzu-9604-h1-probes2.patch` (the same with CH-2's second rename fixed) | `e24f1432f6b06351` |

The probe test executable was not retained: the follow-up build below replaced it, so it has no hash.

## Follow-up run (`5baf1a52ce`, Gate 8 fixes)

After the Gate 8 re-review, `5baf1a52ce` committed the CH-2 case as a regression test, added the
"no held Same" check to the renamed-ancestor case, and made the two `chain_held_launched` checks
wait for the counter. One run on the same box, lock window 2026-12-22 16:55:43Z to 17:03:35Z, an
incremental compile (rc 0, 47 s, 200 warnings, 13 of them the `spark_mechanism.hpp(470)` C4100
above):

| Case | Result |
|---|---|
| `[9604]` | 3 of 3 runs passed, 16 cases, 671 assertions, 25 s each |
| `[r3chain]` | passed, 120 cases, 32,576 assertions, 131 s |
| the committed CH-2 case | 5 of 5 runs passed, 24 assertions each |
| shard B alone (`meson test`, no timeout multiplier) | OK, 211.23 s against its 240 s timeout (88%); the first run measured 210.67 s |

Shard B is above the 50% budget rule of `docs/testing/unit-test-conventions.md`. How much of the
211 s belongs to this branch is unmeasured: shard B had no earlier measurement, and the `[9604]`
cases total 25 s of it (derived from the tagged run, not measured per case). Owner ruling
2026-12-22: accepted as a measured exception for now; measure on the CI pool after the PR opens and
split `[9604]` out then if CI shows a timeout risk. This box is one runner, not the CI pool.

| File | Hash |
|---|---|
| `yuzu-9604-h1fix3-run.log` | `b23550ab3e245c64` |
| `yuzu-9604-h1fix3-compile.log` | `9ab2838aa1c68369` |
| `yuzu-9604-h1fix3-a-9604-1.log` | `19f6439399f7b995` |
| `yuzu-9604-h1fix3-a-r3chain.log` | `c519968e3be4fabc` |
| `yuzu-9604-h1fix3-a-ch2-1.log` | `7c68b7fa4549666f` |
| `yuzu-9604-h1fix3-shardB.log` | `aec4e01a2bf89c37` |

## Mid-check rename run (commit `994895120e`)

Author-run on the same box, one run of the mutant, five of each case. The new case is "an ancestor
renamed while a held check is parked is not answered as a held Same": the held check is parked ahead
of its name read (the name hook), an ancestor is renamed and the path re-created, and the check is
released. The check reads the moved tree's name, falls through, and the by-path check faults the
watch as moved.

| Run | Result |
|---|---|
| compile (MSVC, rc 0) | 26 s |
| the new case | 5 of 5 passed, 20 assertions each |
| the confirmation-window case, with the added `name_names_key` check | 5 of 5 passed |
| `[9604]` | 3 of 3 runs passed, 17 cases, 692 assertions, 26 s each |
| mutant: `held_answer` returns `Same` whatever the name compare says | the new case failed 1 of 14 assertions (the wait for the moved fault), the confirmation-window case failed 2 of 25 |

Not covered: the by-path "renamed ancestor falls through" case was not run against the mutant (its
name contains a comma, which Catch2 reads as a filter separator, so the filter matched nothing:
exit code 2, no case run); the mutation run proves the new case can fail, not that the older one
can. A rename landing after the name read is reasoned (the nodes were registered again before the
read, so the rename fires one and owes another verification; lexical pin 17 holds that order), not
measured. The mutant was built in the checkout and reverted (`git checkout -- <file>`, status clean,
rebuilt rc 0) before the lock was released.

| File | Hash |
|---|---|
| `yuzu-9604-h1fix4-run.log` | `bac5dd218d48cfa4` |
| `yuzu-9604-h1fix4-compile.log` | `e1c6fe777a06253b` |
| `yuzu-9604-h1fix4-mid-1.log` | `c2d08ed38a27c6b3` |
| `yuzu-9604-h1mut-run.log` | `c4c035572a9b47b4` |
| `yuzu-9604-h1mut-compile.log` | `7185a72e256fa3a9` |
| mutant log, the new case | `999b599d7f5ad7c0` |
| mutant log, the confirmation-window case | `d625b779a96e0171` |
| mutant log, the filter that matched nothing | `5b8cbb3069c2d8c1` |

## Fix round: runs on weecolin (2026-12-23)

Same box and procedure as above. Run 1 was on `b1505b310d`, run 2 on `da576b2e4c` (the Gate 8 round 3 fixes).

| Step | Run 1 (`b1505b310d`) | Run 2 (`da576b2e4c`) |
|---|---|---|
| Compile | rc 0, 138 s, 0 warnings in `test_spark_mechanism` | rc 0, 29 s (incremental), 0 warnings in `test_spark_mechanism` |
| `[9604]` | 3 runs, 880 assertions in 17 cases, all passed | 1 run, 883 assertions in 17 cases, passed |
| `[r3chain]` | passed (129 s) | not run |
| Strike-streak case | 5 of 5 | not run |
| Handle-release case (8 cycles, bound +4) | 5 of 5 | not run |
| Periodic-first case | not run (the case name holds commas, which Catch2 reads as filter separators, so the filter matched nothing, rc 2) | 8 of 8 (39 assertions each, 8 to 9 s) |
| Shard B | 219.04 s of 240 s (91%) | not run |

The handle count before and after the loop is not printed on success, so the margin under the bound of 4 is not measured. Logs pulled back to the session scratch directory; the lock was released after each run.
