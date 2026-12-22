# #9604 H1 (held check): Windows run record

Durable, repo-tracked record of the one Windows run of the merged H1 tree, what it covered and what
it did not. It answers compliance finding `cmp-C1` (CC8.1) in
`governance.d/9604-registry-held-verify.3mo8it.jsonl`. The raw logs are held locally by the author
only and are NOT copied into the repo; their names and the first 16 hex digits of their SHA-256
are listed below so a copy handed over later can be checked against this note.

## Scope and status

- **Author-run, not independent.** One run per case on one box, read by the author.
- **A debug build** (MSVC debug, the project's default `build-windows` configuration), not a release
  build, not a fleet, not real fleet SACLs. The held check's own Security-log record counts were
  NOT measured here.
- The Registry path check is opt-in and OFF by default and Spark is not live in production, so
  these results describe test behaviour on one box, not an observed production cost.
- The probe cases (CH-1A, CH-1B, CH-2, CH-3-short) were applied to the test file for this run only
  and reverted afterwards (`git status` clean at the end). They are not in the repository.

## Box, build, window

| | |
|---|---|
| Box | the Windows test box, Windows 11 build 10.0.26100.2605 (see `9604-registry-verify-audit-run.md`) |
| Commit | `ac1b2dcbf2` (H1 `fix/9604-held-verify`, `0d4342a007` fixes on the merge `5c331c8564` of dev `7f125aabfa`) |
| Lock window | 2026-12-22 15:45:54Z to 16:19:31Z; CH-2 rerun 16:22:37Z to 16:23:00Z |
| Compile | full `meson compile`, rc 0, 180 s, 808 warnings (the ones in the files this change touched are the two `main.cpp` warnings that predate it: `getenv` C4996 and `log_quietly` C4505) |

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
| CH-2 | Does a rename in the re-arm's confirmation window leave a stale committed name that earns a held Same? | No. The retry committed the new key's name (no `_renamed` in it), a held Same was answered on the new tree, and after a second rename `chain_held_same` did not move. The first run failed on the probe's own second `rename_a()` (Win32 error 5, because `A_renamed` already existed, a probe defect and not the product); the rerun with a distinct name passed, 24 assertions. |
| CH-3-short | Does a second shared registration, or any handle or pool quota, accumulate over sibling churn answered on the held handles? | No growth seen. 1,500 create/delete cycles (3,000 held checks, all answered Same, no fall-through): process handles 183 at every one of the 5 block samples, paged pool quota 498,304 bytes and non-paged 15,152 bytes at every sample. |

### Not covered

- The concurrent trigger for UP-2 (the kernel signalling a node's two registrations non-atomically)
  was not forced: the churn was sequential. A long soak is still owed before the check is enabled
  by default.
- The straddle between `ResetEvent` and the poll (`sec-F2`) was not exercised.
- The held check's Security-log record counts, a release build, real fleet SACLs and checks that
  start together after a boot.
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
