# #9604 Registry path verification: audit-cost measurement, method and results

Durable, repo-tracked record of how the Security-log (audit) cost figures quoted for the Spark
Registry mechanism's periodic path check were measured, on what, and what was NOT measured. It
exists because those figures are author-measured, one run per cell, and the raw evidence is held
locally by the author only (compliance finding `g8r4-evid-1`, CC8.1, recorded in
`governance.d/9604-registry-verify-never-arms.g1vrw0.jsonl`). The raw files are NOT copied into
the repo; their names and SHA-256 hashes are recorded below so that a copy handed over later can be
checked against this note.

## Scope and status

- **Author-measured, not independent.** The author of the change ran the rig and read the output.
  No second person repeated or reviewed the runs.
- **One run per cell, no repeats.** Run-to-run variation is not measured. The one visible
  variation, the `unnamed-event` cell, counted 38 verifications on plain dev and 34 on the H2 build
  under Registry auditing alone.
- **A debug build of the agent core only** (`yuzu_agent_core`, MSVC debug, `/MDd /Od`), driven
  through a test probe. Not a release build, not the full agent, not a server, not a fleet.
- **The real Registry mechanism, driven through its test controls**, against scratch hives only.
  No HKCU and no real hive was touched.
- **Registry spark path verification is opt-in and OFF by default**
  (`--spark-registry-path-verify-interval` / `YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL`, `0`
  or unset = off), and Spark is not live in production. These figures describe the cost a site
  would accept by switching the check on, on one test box; they are not an observed production
  cost.
- Three builds were measured: plain dev (A), the H2 fix (B) and the H2 fix plus the partial-chain
  repair-once change (C).

## Test box and builds

One Windows test box: Windows 11, build 10.0.26100.2605 (the host is referred to here only as the
Windows test box; the same box and build are named in the shipped passages listed under "Used
by"). Same rig, same day (2026-12-20). The probe was compiled `-Od -MDd` against the debug spdlog
and fmt libraries (the earlier Stage 0 recipe used `-O2 -MD` against release libraries; that is the
one deviation from it), the helper `-O2 -MD`. Build config for the DLL: meson `-Dbuild_tests=true
-Dbuild_server=false -Ddebug=false -Dcpp_args=-Z7 -Dc_args=-Z7`, default buildtype `debug`, only
target `yuzu_agent_core` built.

| | A: plain dev | B: H2 fix | C: H2 + partial-chain repair-once |
|---|---|---|---|
| commit | `553604cdec3b7d81ec3a7944d311433a23b96c9e` (merge of PR #10632; B's merge base with dev) | `f7d10f8aff9692df6880008047564a220cb28beb` (branch `fix/9604-verify-never-arms`) | `562f88d685886b2f9a7a4cfcd3164108a6b80d29` (same branch, not pushed when measured) |
| `spark_registry.cpp` blob | `ab83346aaad364f25ff1dd136401493848352702` | `276512700d9ccea69014089b1488f513a071957f` | `068957af6f8caad51aed18b349e81d95d527a716` |
| `yuzu_agent_core.dll` sha256 | `9ef74cca2ae6f577b78cbb112b37e9b82fc67868b131c300229daa58546bcbe6` | `686c87551376bc38a608f3b8df089f9eb03c3f80b93f698d77f21c009206dbd7` | `8c7d3486cde0ab33f879d9e441e17fe9ac67198e23e472adf112851240f6bcdc` |
| probe exe (sha256 first 12) | `038800c7f237` | `3cdfb0590ee6` | `6ad016909a36` |
| helper exe (sha256 first 12) | not recorded | not recorded | `f897caf1efe0` |
| run directory stamp (UTC, 2026-12-20) | 11:34:42 | 11:54:34 | 20:29:27 |

The blob ids equal `git rev-parse <commit>:agents/core/src/spark_registry.cpp` and were
re-checked against this repository when this note was written. The probe source
(`r9603_probe.cpp`) and helper source (`r9603_helper.cpp`) are unchanged across all three builds
(sha256 prefixes `ad7ecfbb28f5aeb6` and `a7a8ac079690fd14`; full hashes below); the same probe
source was compiled against each tree.

How the author checked that each DLL came from the intended source: for A versus B, the probe
result struct `ProbeResult` has no `armed` member at A and has one at B (3 sites in B, 0 in A; a
grep for `armed` alone does not tell them apart because `armed` is also a watch field at A). B's
build directory had been built at an earlier commit that differs from `f7d10f8aff` only in a
gateway test and a governance file, so the author touched `spark_registry.cpp` (mtime only) and
rebuilt so the DLL provably comes from the checked-out source. For C, the `spark_registry.cpp` blob
was verified (the build script refuses on a mismatch), `chain_armed_held` (the member the
partial-chain change adds) appears 5 times in it, and ninja recompiled the object; the shell has
`CC="ccache cl"`, so the object may have come from ccache, which keys on the preprocessed source.
The DLL was not disassembled.

## Method

1. **Scratch hive.** Each cell creates a fresh app hive `HKU\yuzu_test_9603_<time><tag>` with the
   helper, so no real key is involved.
2. **Audit rule.** A Notify-right audit SACL (Everyone, Success and Failure, container-inherit) is
   put on the EMPTY root of the scratch hive BEFORE the watch tree is built; the rig then proves
   that the rule is inherited by the keys under it (`reg-sacl.ps1 prove`). Only the Notify right is
   audited.
3. **Audit policy.** `auditpol` subcategories Registry and Handle Manipulation, Success and
   Failure. R1 = Registry only. R2 = Registry + Handle Manipulation. R1 then R2 in each job; the
   policy is saved before, restored after each half, and the diff against the saved state must be
   empty.
4. **The mechanism under test.** The real Registry mechanism in `yuzu_agent_core`, driven through
   its test controls by a probe process. Each cell: 10 watches (1 for `fire` and `shelter-fire`) at
   depth 8; for the periodic cells a 5 s verification interval, a 13 s settle and a 30 s window,
   which is 60 verifications (6 rounds of 10); for the event cells 10 churn changes per second on
   node 1 (1 per second for `fire` and `shelter-fire`), a 10 s settle and a 30 s window
   (`unnamed-event`: 40 s window).
5. **What a record is.** One Security-log event with ID 4656 (handle open), 4658 (handle close),
   4663 (object access attempt, which is the Notify arm), or 4690 (handle duplicate), whose
   ProcessId, SourceProcessId or TargetProcessId is the probe's pid and whose time lies inside the
   probe's own window. Each cell's Security records are one contiguous RecordId range,
   gap-checked: `gaps=0` in all 38 collections (16 for A, 16 for B, 6 for C), none void.
6. **What a verification is.** `d_verify_launched + d_chain_verify_launched` from the probe's
   counters over the window (a periodic path check, or an event-driven chain verification). For
   `fire`, `shelter-fire` and `rootheld` there is none, so the figure is records per probe launch
   (`d_probe_launched`).
7. **Cells.** `periodic-healthy` (complete chain, target present); `periodic-ancestor` (target
   key absent, the watch holds its nearest existing ancestor, "Ancestor-mode"); `periodic-partial`
   (a denied ancestor, node 3); `event-verify` (event-driven chain verification under sibling
   churn); `unnamed-event` (the same with an unnamed-event path); `fire` and `shelter-fire` (a real
   notification consumed, ordinary re-arm); `rootheld` (a watch on an absent top-level key while
   scratch hives load and unload). Definitions are `base_cells` in `r27-audit.sh`, unchanged. Build
   C ran only the three periodic cells, copied verbatim into `partial_cells` in
   `r27-audit-partial.sh` (the only other edit: its policy files go to a separate directory so that
   run records its own before-state).
8. **Whole-life view (build C only).** `events.csv` holds every record for the probe pid from
   before the probe started to 6 s after teardown, so the author also counted the whole probe
   lifetime and bucketed it by time from the probe's `cell-start` mark (`partial_life.py`, output
   `life-breakdown.txt`). The probe's `arm_*` counters cover establishment (about 3 s), its `d_*`
   counters cover the 30 s window; nothing in the unchanged probe counts the settle period (about 3
   s to 16 s) except the cumulative `verify_launched` / `probe_launched` printed just before
   teardown.

## Results: A versus B (plain dev versus the H2 fix)

Records per verification; the raw column is the total records in the window, as `[event id:count]`.
The Stage 0 column is the earlier (2026-12-13) per-verification table, where one was published
("-" otherwise); build A reproduces it, which is the author's check that the rig behaves as it did.

### R1: Registry auditing only

| cell | A records/verif | A raw | B records/verif | B raw | Stage 0 |
|---|---|---|---|---|---|
| periodic-healthy | 1.00 (V=60) | 60 [4663:60] | 0.00 (V=60) | 0 [] | 1 |
| periodic-ancestor | 7.00 (V=60) | 420 [4663:420] | 0.00 (V=60) | 0 [] | 7 |
| periodic-partial | 7.00 (V=60) | 420 [4663:420] | 6.00 (V=60) | 360 [4663:360] | 7 |
| event-verify | 8.00 (V=60) | 480 [4663:480] | 7.00 (V=60) | 420 [4663:420] | 8 |
| unnamed-event | 9.68 (V=38) | 368 [4663:368] | 9.71 (V=34) | 330 [4663:330] | - |
| fire | n/a, 8.00 per probe launch (P=31) | 248 [4663:248] | n/a, 8.00 per probe launch (P=30) | 240 [4663:240] | - |
| shelter-fire | n/a, 7.00 per probe launch (P=30) | 210 [4663:210] | n/a, 7.00 per probe launch (P=31) | 217 [4663:217] | - |
| rootheld | n/a, 0.00 per probe launch (P=10) | 0 [] | n/a, 0.00 per probe launch (P=10) | 0 [] | - |

### R2: Registry auditing plus Handle Manipulation

| cell | A records/verif | A raw | B records/verif | B raw | Stage 0 |
|---|---|---|---|---|---|
| periodic-healthy | 8.60 (V=60) | 516 [4656:60 4658:228 4663:60 4690:168] | 7.60 (V=60) | 456 [4656:60 4658:228 4690:168] | 8.6 |
| periodic-ancestor | 38.60 (V=60) | 2316 [4656:420 4658:948 4663:420 4690:528] | 7.60 (V=60) | 456 [4656:60 4658:228 4690:168] | 38.6 |
| periodic-partial | 39.60 (V=60) | 2376 [4656:480 4658:948 4663:420 4690:528] | 38.60 (V=60) | 2316 [4656:480 4658:948 4663:360 4690:528] | 39.6 |
| event-verify | 42.27 (V=60) | 2536 [4656:480 4658:1028 4663:480 4690:548] | 41.27 (V=60) | 2476 [4656:480 4658:1028 4663:420 4690:548] | 42 |
| unnamed-event | 52.12 (V=34) | 1772 [4656:344 4658:702 4663:336 4690:390] | 51.12 (V=34) | 1738 [4656:344 4658:702 4663:302 4690:390] | - |
| fire | n/a, 45.20 per probe launch (P=30) | 1356 [4656:279 4658:550 4663:248 4690:279] | n/a, 44.00 per probe launch (P=30) | 1320 [4656:270 4658:540 4663:240 4690:270] | - |
| shelter-fire | n/a, 34.77 per probe launch (P=31) | 1078 [4656:217 4658:427 4663:217 4690:217] | n/a, 35.93 per probe launch (P=30) | 1078 [4656:217 4658:427 4663:217 4690:217] | - |
| rootheld | n/a, 0.00 per probe launch (P=10) | 0 [] | n/a, 0.00 per probe launch (P=10) | 0 [] | - |

Launch counts of `unnamed-event` and `fire` differ a little between A and B through the timing of
the probe's churn.

### What the author read from these tables

- **Periodic check, healthy target.** H2 removes exactly the one 4663 per check: 1.00 to 0.00
  (R1) and 8.60 to 7.60 (R2). The R2 remainder of 7.60 is 456 records over 60 checks: 60 opens
  (4656), 228 closes (4658), 168 duplicate-handle records (4690) and no 4663, about 1 open, 3.8
  closes and 2.8 duplicates per check. An earlier derived figure of "about 4" with Handle
  Manipulation on was too low; the measured figure is 7.6.
- **Ancestor-mode.** 7.00 to 0.00 (R1) and 38.60 to 7.60 (R2).
- **Partial chain, at B.** Still registers: 6.00 (R1) and 38.60 (R2) per check, because the repair
  path reinstalled the chain at every check (`d_chain_installed_partial` was 60 of 60 in both A and
  B).
- **Event-driven chain verification under churn is not 0.** B: 7.00 (R1) and 41.27 (R2), against
  8.00 and 42.27 at A. The saving is exactly 1, the target's own arm. The other 7 are the ancestor
  chain's node registrations: all 60 chain verifications resolved "same" and reinstalled the chain
  (`d_chain_verify_same` = `d_chain_same_resync` = `d_chain_installed_total` = 60; depth 8 gives K-1
  = 7 nodes).
- **Fire and shelter-fire** (a real notification consumed, ordinary re-arm) are unchanged by H2
  (R1 8.00 and 7.00 per probe launch in both builds). `rootheld` is 0 in both.
- **Counters that were 0 in every periodic and event-verify cell of both builds:**
  `d_verify_undecided`, `d_verify_ancestor_recommitted`, `d_commit_capture_retry`, and (outside
  `unnamed-event`) `d_faulted`. `d_verify_admission_rejected` (48 of 60 in the healthy cell) is
  identical in A and B and also shows in the no-audit smoke run, so it is the harness's pool
  admission and not an effect of the change.
- **Fall-through rate** (how often a verification falls through into a re-arm): the probe has no
  counter for it, so it is NOT measured.

## Results: build C (partial-chain repair-once)

### Windowed, records per verification

| cell | R1: A | R1: B | R1: C | R2: A | R2: B | R2: C | C raw (R2) |
|---|---|---|---|---|---|---|---|
| periodic-healthy | 1.00 | 0.00 | 0.00 (V=60) | 8.60 | 7.60 | 7.60 (V=60) | 456 [4656:60 4658:228 4690:168] |
| periodic-ancestor | 7.00 | 0.00 | 0.00 (V=60) | 38.60 | 7.60 | 7.60 (V=60) | 456 [same split] |
| periodic-partial | 7.00 | 6.00 | 0.00 (V=60) | 39.60 | 38.60 | 7.60 (V=60) | 456 [4656:60 4658:228 4690:168] |

The C raw count under R1 is 0 in all three cells. The healthy and ancestor controls match B
exactly, so build C did not move them. Window counters for C `periodic-partial`:
`d_verify_launched`=60, `d_chain_installed_partial`=0, `d_chain_installed_total`=0,
`d_chain_verify_launched`=0, `d_verify_admission_rejected`=48 (the same 48 of 60 as every cell in A
and B), `g_chain_partial_now`=10 at the end (the chain is still partial; it is not retried). B had
`d_chain_installed_partial`=60 of 60.

### Whole probe life and first-check breakdown (about 46 s; arming at t=0, checks at about t=5, 10, 15 ...)

Cumulative verifications before teardown: `verify_launched`=90 (30 before the window, 60 in it),
`probe_launched`=100, in every cell. One round is 10 verifications, one per watch.

| cell | records, whole life | at arming (t=0) | round 1 (t about 5 s) | rounds 2 to 9 | in window |
|---|---|---|---|---|---|
| R1 periodic-healthy | 80 [4663:80] | 80 | 0 | 0 | 0 |
| R1 periodic-ancestor | 70 [4663:70] | 70 | 0 | 0 | 0 |
| R1 periodic-partial | 130 [4663:130] | 70 | 60 [4663:60] | 0 | 0 |
| R2 periodic-healthy | 1124 | 360 | 76 | 76 each | 456 |
| R2 periodic-ancestor | 1014 | 280 | 66 | 66, then 76 each | 456 |
| R2 periodic-partial | 1394 | 330 | 386 [4656:80 4658:158 4663:60 4690:88] | 76 each | 456 |

The R2 rows also hold a final bucket of 70 to 80 `4658` handle closes at teardown, outside the
window. What the author read from this:

- Under R1 the first check of a permanently partial chain wrote about 6 records per verification
  (60 records at t=5.06 to 5.23 s = 10 watches x 6 nodes, all 4663) and every later check wrote 0;
  rounds at t=10, 15, 20 ... 45 s hold no record. Whole-life rate for the cell: 60 records over 90
  verifications, 0.67 per verification, all of it in the first round.
- Under R2 the first check is 38.60 per verification (386 records over 10) and every later check
  7.60 (76 per round: 10 x 4656, 38 x 4658, 28 x 4690, the same as the healthy cell). The excess of
  the first round over steady state is 310 records, 31.0 per verification: the repair's 6 x 4663
  plus its handle opens, closes and duplicates. The first-round figure, 38.60, is the same figure
  B paid at EVERY check.
- The repair falls in the settle period, before the measured window (the first check happened about
  5 s into the probe's life, the window opened at about 16 s), so the windowed figure (0.00 and
  7.60) does not show it; the whole-life view does.
- A partial chain is still partial after the repair (`g_chain_partial_now`=10), and with this build
  it is not retried at the later checks within the 46 s observed.

## What is NOT measured

Copied from the RESULTS files and the shipped manual passages; the shipped text says the same.

- **The number of repairs.** "One repair per watch" in build C is inferred from 60 records = 10
  watches x 6 nodes, the same 6 records per repair that B showed at every check. It is not counted:
  the probe has no counter for the settle period.
- **The every-check repair cases** (a transient cause, a stale chain, an install-failed chain, and
  the hold-off corner in which the warning claim is refused) are by construction from the code, not
  measured.
- **A long run.** The partial-chain observation is 46 s (9 rounds of checks, 3 before the window
  and 6 inside it). Nothing here says what happens over hours, or about the once-an-hour re-warning.
- **A denied ancestor that later becomes openable.** After the one repair a periodic check does
  not retry a permanent partial chain; what happens when the cause clears was not run.
- **A moved shelter or an appeared target** (the watch is re-established, which opens and
  registers) and **a check that faults the watch** (the retry re-establishes it): by construction
  from the code, not measured.
- **Fall-through rate** of an event verification into the reinstall (no counter).
- **The second confirming open** on every establishment, re-arm and retry of a non-root Target
  watch: its figures (no event with Registry auditing alone, about four with Handle Manipulation)
  remain DERIVED from the 2026-12-13 per-operation measurement of an open, name read and close, and
  are not measured on this code. The same derivation gave about four for a whole periodic check
  that then measured 7.6, so "about four" is a derivation and not an estimate of measured cost.
- **A release build.** Debug only.
- **Real fleet SACLs** (which may audit other rights than Notify), **many keys** (10 watches
  here), and **checks that start together after a boot** (a herd).
- **Run-to-run variation, and any independent repeat.**

## Audit-policy governance and restore

The measurement changes host audit configuration, so it ran under explicit owner approval:

- Three changes: `auditpol` Registry, `auditpol` Handle Manipulation, and one SACL on the scratch
  hive root only (never HKCU, never a real hive).
- The owner typed an approval of the three changes on 2026-12-20 for the A/B job and typed it
  again on 2026-12-20 for the build C run. These are recorded in the author's notes; no verbatim
  approval text is held in this repository. (The `r27-audit.sh` header cites an earlier typed
  approval dated 2026-12-13, which belonged to the Stage 0 rig this script was reused from; that
  header was not edited for this run.)
- **Restore, A/B job.** After job B at 12:13Z: Registry `No Auditing`, Handle Manipulation `No
  Auditing`, all 14 Object Access subcategories `No Auditing`. Each job restored twice (after R1,
  after R2): `restored; diff empty; marker removed` 4 of 4. A file compare of the before and
  after `auditpol` get output reported no differences (the before file was saved at 11:34:43Z,
  before any change). No audit-window marker file remained and no dead-man watchdog fired (both
  logged "job finished, deadman exiting"); no `yuzu_test_*` hive remained loaded; no probe or
  helper process remained; the cross-session rig lock was released.
- **Restore, build C job.** Before: Registry and Handle Manipulation both `No Auditing` (saved at
  20:29:28Z). Each half restored (`restored; diff empty; marker removed` twice). After the job the
  file compare reported no differences (the before and after `auditpol` get files hash
  identically, below), and a fresh `auditpol /get /category:"Object Access"` showed all 14
  subcategories `No Auditing`. Watchdog logged "job finished, deadman exiting" at 20:36:24Z; lock
  taken 20:29:27Z and released 20:36:10Z; no one else held it.
- **Security log rollover (irreversible).** The Security log on the test box is 20 MB circular
  (retention off, no autobackup). During the A/B job the RecordId ran from 1393857 to 1442358, about
  48,500 records, so older Security events were overwritten while auditing was on; the build C
  cells span RecordIds 1449984 to 1455571, about 5,600 more records (the finding records the
  total as roughly 54,000). A full export of the Security log was taken before each job and never
  cleared; those `.evtx` exports (21 MB class each) stay on the test box and are NOT among the local
  files hashed below. No production log was affected: it is a test box.
- **Scratch-hive SACLs.** The SACL lives only inside the scratch hive files (set on the empty root
  of an app hive); the rig unloads the hive and never clears a SACL. 38 unloaded hive files that
  still carry that inert SACL remained on the box after the A/B job and six more after the build C
  job, awaiting the owner's word on deleting them if a literal "cleared" is wanted. No loaded key
  carries one.

## Raw evidence: file names and SHA-256

The files are held locally by the author (the `registry-half` evidence set of the Spark Registry
work, `RESULTS-*` notes plus a `rig-evidence` tree with one directory per measurement) and are
available from the author on request. They are not copied here. Paths below are relative to those
directories; hashes were computed with `sha256sum` on the local copies when this note was written.

Result notes:

```
f13d20a57acd18b5dcef1a23834798368fc5fa999ea7fd46e8e12f123c451260  RESULTS-h2-audit-2026-12-20.md
81a33512227c14308f6ef5002deb943c1f33613d5afb799cb78abaa248bfecf1  RESULTS-partial-chain-2026-12-20.md
```

Whole-tree manifests: the SHA-256 of the sorted `sha256sum` listing of every file in the tree
(`find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum`), 159 files in
`h2-audit-2026-12-20` (builds A and B) and 49 files in `h2-audit-partial-2026-12-20` (build C):

```
7f2b8c687f3004e83f3fe9fa054f68bf6141218d846c0369c1b97fa539742ae7  h2-audit-2026-12-20 (159 files)
7ad4855446dbc2577a698947b4da3abbb34e809f9eee106f2fcbff1d8b7a73e4  h2-audit-partial-2026-12-20 (49 files)
```

`h2-audit-2026-12-20`: summary, restore proof, per-job counts and collection logs, policy logs,
analyzer and rig scripts, probe and helper sources:

```
b78fdacbea9be4615338313e9f853269f06082538717e47a0c3440ac559941e8  summary.md
9271887781b3963ccb45108ab784d14c45f70bea2419f9ebb0c5ee7d309f253e  restore-proof-after-B.txt
1c8368fa9dc8267a421f4a1011d61dfedf63b0cc00c95d1db8ff5afefe833142  A/audit-counts-A.txt
aead15c89e85a52f9a99fe49cef686542c4d459839020300ed7207efe1b6cb63  A/collect.txt
b5e87baa6af42452cabb34a76f39f2ca66735aeb20902169a52dc63f4d1aa107  A/policy.txt
1ffbbf683f1cd3232590ab82bf65947b3c4877d4a16d796cb16d25e30279ee07  B/collect.txt
570e2198e636c11f26bc0804544b4e94931c87e71b063cd3032bb5316d12fe07  B/policy.txt
2d600b29380bb20948dd067958b496a70bc72566c86cef8c432a4ec0fb6ef166  rig-scripts/r27-audit.sh
d5703ebc82be5d9a0a791d306c5e42c4a2cad58a955bcdb85f9e34813df18617  rig-scripts/r9604_analyze.py
62b15967764a4f8029c74025a7643b40b7cd0040c2edc81abf5d47010a88a9a0  rig-scripts/aggregate.py
f834be8bd7d7aa0ddf382e7017af491c267b1d52e393b2a93042601c5b6376fd  rig-scripts/audit-policy.ps1
e54d55ffa4f2acb6d9b46703ffd1e62c58f1a2a5478585cffc9210c0377cb3b4  rig-scripts/reg-sacl.ps1
4ee22b279a74e98e295cf4267403706bc87ab8ae1b497938e35178c21ab5bd45  rig-scripts/collect-range.ps1
ad7ecfbb28f5aeb628f8a612a2e9ebdfe8a69ec527d2317aa8218441b8a922f8  rig-scripts/r9603_probe.cpp
a7a8ac079690fd143ccd25d1aac1e3c04e4b4d2a08cc5a983fed9c44f968d7c1  rig-scripts/r9603_helper.cpp
a979430ad460fd373a4c6936f35e6c07426fbfcc3f30eb32edef53c7e2dfbd81  rig-scripts/r9603_common.hpp
```

`h2-audit-2026-12-20`: per-cell raw Security-record exports (`events.csv`, one per cell: the
evidence the record counts were taken from), build A:

```
1f05985037998f5eeec98b46ba9acd9efb1ec064faabb3c17fd9d14e9b92d887  A/b-R1-event-verify.events.csv
a18b6090dcf565842ebda396eb5b671d84fbc877b3ec3c38f75413ce4815868a  A/b-R1-fire.events.csv
151852e5e026115c6f88c68bdbfe0ea4a6a3449c864e51af5d4b71c9c7d227c6  A/b-R1-periodic-ancestor.events.csv
08ac5c9f80e625c99f63e29b6c49288aa91670cc630e60326d8db2b93e6f3e6b  A/b-R1-periodic-healthy.events.csv
1c2e420637b72fede0b367fa1cb52b6f036cc3eac413c52b701f02881aaa679a  A/b-R1-periodic-partial.events.csv
3e60f407bf10a931085381fe429ff4ad0136c9f6b52fdf68649e0143db4b3a20  A/b-R1-rootheld.events.csv
46991827c492d9923a327de18e297d1262f10b4265d130e7894be876cf7b72bb  A/b-R1-shelter-fire.events.csv
6930395812f35f9a6b6ec712b509b597f8c0f63c048fe885289e18b2e1fbf8a7  A/b-R1-unnamed-event.events.csv
261c345ccb7db989ff8a628467caddd6303fb414cb02db86dcde49e9833f97bf  A/b-R2-event-verify.events.csv
d7387be9bb9f442b37149170f6fe8aaf430b89b10a9edbc8b24c9543a4185554  A/b-R2-fire.events.csv
48fc5eac64226f662fce24408fd1ba545eda7dcafdbd59eb8fe5fd2e91764e52  A/b-R2-periodic-ancestor.events.csv
e90bffa9d2d38ba4a25dbd169cc530a896e5cacbf7b8350d70208594f66c8eaa  A/b-R2-periodic-healthy.events.csv
682c8f7f3c4604c5476bcac5820eb3c4023e057894e2b14ada6ffdedf5653487  A/b-R2-periodic-partial.events.csv
f671f8d23086889df26000b5c092a45162b31b80d95418615e1a974d9cc60497  A/b-R2-rootheld.events.csv
3f8c3d67500051ecdb2c469e1ac729fda3a76333bd8956823a55916cc838e85d  A/b-R2-shelter-fire.events.csv
ff453603b01d2e38a7db8911df90564d3ece3f8253b2a1cbe0c96d2b63074167  A/b-R2-unnamed-event.events.csv
```

Build B:

```
59f10646ac6479429fbfe07002c9805c903de50f8017b20f345d95522cae2eca  B/b-R1-event-verify.events.csv
efd689db79f70c509ae7ec6872028d83e7b051e86a8b48b60f69a83b1034a86e  B/b-R1-fire.events.csv
c9129219f89a4ed2c9cbc170040be55dba2afcb17086d654680d25f515d53670  B/b-R1-periodic-ancestor.events.csv
eae34529311558b25d452eaf837407e5a7ccc95ec2f3f416f1544066fd7335fc  B/b-R1-periodic-healthy.events.csv
60dbc160ccf3208e6c73b5334b1b1bbe112ed5fd3b4459bd0ca11ec87dbdf0e6  B/b-R1-periodic-partial.events.csv
410f7d7d5a56b301ae8d35907ac911312e1dd05ffd6574f2b890ea7f4b56f660  B/b-R1-rootheld.events.csv
aa60328157ca22462dfa39f125c72952c0ae910ab036d206f150b307bb363183  B/b-R1-shelter-fire.events.csv
8a3d49e17b5e9e62766c98e5754fb052d31772fc409f1868dc7ffe62be8c3c2b  B/b-R1-unnamed-event.events.csv
77bcabd47694d8b280f209611ed1375d630a51998aabf2df198129755917e7f9  B/b-R2-event-verify.events.csv
c452aa6b00af02bb39c33313c8dd3797b1d93c0741f35313a8a2a267aed93449  B/b-R2-fire.events.csv
16c50511113a4a95d04ff32ded220c3887bbad823063cf91403a26137b2b04c5  B/b-R2-periodic-ancestor.events.csv
6cce58626fdaa9424f2d10292520b74339f77cd5d0a255a5ce7a30a44a5c91ea  B/b-R2-periodic-healthy.events.csv
2fc07e76e0dcc8e0cbff4dc547f9d772e230e303233c3c508db60c3e48c95c89  B/b-R2-periodic-partial.events.csv
f671f8d23086889df26000b5c092a45162b31b80d95418615e1a974d9cc60497  B/b-R2-rootheld.events.csv
cb4e919cf318a1697345fc6c743ff5e5d5a32415059d308e0423f69b3fb67c2d  B/b-R2-shelter-fire.events.csv
b35616c92ffee19cdd1d3e78ced0f78dcc638f744d6ae9c866fcb1b5eb730b9d  B/b-R2-unnamed-event.events.csv
```

`h2-audit-partial-2026-12-20` (build C): whole-life breakdown, restore proof, collection and policy
logs, before and after `auditpol` states, the two analysers and the rig script:

```
cd79142bf14564848d1df60d00a839281ca3df85066980794e9b141d47eeb68d  life-breakdown.txt
5be2e60fdb828af1504daefca538aaf0a6fb354d528e8297fb8433d57eb4ac07  restore-proof-final.txt
057da5a48ddf55e5bc5afdcd4b5c2287e66d41724a74253912a80a258c828975  C/collect.txt
5c80b3fa3d257f425edca7bf88690eaad4bc35614440dc7401d708c573be3fcb  C/policy.txt
eedcfbe04056b142c3961331b43a788cd55120a32116a72312cfca314e418552  policy/auditpol-before-get.txt
eedcfbe04056b142c3961331b43a788cd55120a32116a72312cfca314e418552  policy/auditpol-after-get.txt
3ccad0ba4e6c6b7eab63060451ee9fc16257d21c6b54e084ee3024292e289a3c  rig-scripts/r27-audit-partial.sh
e33a27b336582381211e035dc7af995a621066a8f61742f4b740ca7f827652bc  rig-scripts/partial_life.py
d5703ebc82be5d9a0a791d306c5e42c4a2cad58a955bcdb85f9e34813df18617  rig-scripts/r9604_analyze.py
```

Build C per-cell raw Security-record exports:

```
26f35738ad494854e8be6fe28249a00462f7f6d0dd0ebd01b9defa57ec1d4b34  C/b-R1-periodic-ancestor.events.csv
5322dcbf0f2854fccdc4d0bbad7f6cd1e7b1d5f543168c6084be1028046d0415  C/b-R1-periodic-healthy.events.csv
5fff0476ee4b234f15407a4993a5e0a45cd891254ae15848ff2922b6dfe752cb  C/b-R1-periodic-partial.events.csv
f9a0b986f13237b06cfb44473e932b10126671f940e99ff004b4ae1e461ff909  C/b-R2-periodic-ancestor.events.csv
40397a0bf640804e11f48fe701d63ec862fea0dd30079a82ff5ccf5c9e0180ac  C/b-R2-periodic-healthy.events.csv
ce5e776ecc688ea0214dc538ccc3768eda775990aee3facdc58bb34004b4c80c  C/b-R2-periodic-partial.events.csv
```

RecordId ranges of the contiguous collections (from `collect.txt`, `gaps=0` in every one): build A
cells 1393858 to 1420528, build B cells 1420759 to 1442358 (the two together are the 1393857 to
1442358 of the first job pair), build C cells 1449984 to 1455571. The per-cell first and last
RecordId are in each `collect.txt` (hashed above).

## How to re-run

The rig is the set of scripts hashed above, run on a Windows box with the test lock held:
`r27-audit.sh` (cells, policy save and restore, hive handling; `base` part for A and B),
`r27-audit-partial.sh` (build C's three cells), `r27-deadman.sh` and `r27-deadman-partial.sh`
(watchdogs that restore audit policy if the job dies), `audit-policy.ps1` (save, set, restore with
a diff), `reg-sacl.ps1` (set and prove the SACL on the scratch hive root), `collect-range.ps1`
(contiguous RecordId collection and filtering by probe pid), `r9603_probe.cpp` and
`r9603_helper.cpp` (the probe and the scratch-hive helper), and the analysers `r9604_analyze.py`,
`aggregate.py` and `partial_life.py`. Build each DLL from the commit in the table above (build
C's script refuses when the `spark_registry.cpp` blob differs), compile the probe against the debug
libraries, and run A, B and C in that order, each with its own saved audit before-state. Repeat
each cell to obtain the run-to-run variation this note does not have. Re-running changes host audit
policy and rolls the Security log: obtain the owner's approval for the three changes first and
export the log before each job.

## Used by

The shipped passages that cite these figures:

- `docs/user-manual/guaranteed-state.md`, the Registry paragraph of the SparkEngine section (all
  tables above; the whole-life partial-chain figures).
- `docs/user-manual/server-admin.md`, the `YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL`
  paragraph.
- `docs/spark-legacy-delta-registry.md`, the Registry rename-detection row (its "Operator
  symptom" cell).
- `changelog.d/9604-registry-verify-no-arm.fixed.md`.
