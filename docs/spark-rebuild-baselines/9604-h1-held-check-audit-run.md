# #9604 H1 held check: Security-log (audit) cost measurement, method and results

Durable record of how the Security-log cost of the held check was measured, on what, and what was
NOT measured. The raw files are held locally by the author only (as for
`9604-registry-verify-audit-run.md`); their names and SHA-256 prefixes are below.

## Scope and status

- **Author-measured, not independent.** The author ran the rig and read the output.
- **Three runs per cell and build**, on one box. Where the runs agree exactly the table says so;
  the unnamed-event cell varied from run to run (34 to 38 verifications), as it did in the earlier
  record.
- **A debug build of the agent core only** (`yuzu_agent_core`, MSVC debug, `/MDd /Od`), driven
  through a test probe against scratch hives. Not a release build, not the full agent, not a fleet,
  not real fleet SACLs. Nothing under HKCU or any real hive was touched.
- **Registry spark path verification is opt-in and OFF by default**, and Spark is not live in
  production. These figures describe the cost a site would accept by switching the check on; they
  are not an observed production cost.
- One earlier launch of the same job stopped after six cells (a scratch hive failed to create with
  error 1009 and the rig stopped; the audit policy was restored, diff empty). Its six cells are not
  in the tables; they agree with them (R1 event-verify 7.47 against 0.00, R1 periodic-healthy 0.00
  and 0.00, R1 unnamed-event 9.71 against 8.03). The job was then given a retry for a hive that
  fails to create or to prove, and run again in full. The retry did not fire in the second run.

## Builds

| | A1: dev | B1: H1 branch |
|---|---|---|
| commit | `7f125aabfa972bb26340c269687960e4f39b1bc8` (H2 and H4b merged, the base of H1) | `994895120ed2ced8973210f21d2a6670b66e878d` |
| `spark_registry.cpp` blob | `3f4cfaaae2897ddca908aeba4693c537cc01c7fc` | `66ede05fc56da9392ef353aead729ebefcb964ec` |
| `yuzu_agent_core.dll` sha256 | `9f81365b79bbbf997276ccf845d66bf3b12ea88e698d33246ce80829c55d8be4` | `07df0febc4a67c324ec3c7a2de2ccfa197e1a62069dc6a1eb4d4d10c454fabcf` |
| probe exe (sha256 first 12) | `f84af16a2888` | `5e2c6330c135` |
| helper exe (sha256 first 12) | `c8586a00f30c` | `67d9b20dcf10` |

Both DLLs were built in the one H1 checkout, one after the other (`meson compile yuzu_agent_core`,
debug buildtype, `-Ddebug=false -Dcpp_args=-Z7`); the code diff between the two commits is
`agents/core/src` (`agent.cpp`, `main.cpp`, `spark_mechanism.hpp`, `spark_registry.cpp`,
`spark_registry_chain.hpp`, `spark_registry_verdict.hpp`) and one README line. The probe source is
the one used for `9604-registry-verify-audit-run.md` plus five counter lines, compiled only into B1
(`-DPROBE_HELD`): `chain_held_launched`, `chain_held_same`, `chain_held_fallthrough`,
`chain_held_no_fired_node`, `chain_event_path_launched`.

## Method

The rig, the cell definitions and the counting rules are those of
`9604-registry-verify-audit-run.md` (scratch hive with a Notify audit SACL on its empty root, proved
inherited; `auditpol` Registry (R1) and Registry plus Handle Manipulation (R2), Success and Failure,
saved before and restored after each half with an empty diff; a record is a 4656, 4658, 4663 or 4690
event naming the probe's pid inside the probe's own window; every collection gap-checked, here 36 of
36 with `gaps=0`). A verification is `d_verify_launched + d_chain_verify_launched`; the held checks
are counted in `chain_verify_launched`, so the two builds count the same thing.

Three cells, 10 watches at depth 8 each: `event-verify` (event verifications under churn of 10
changes a second on node 1, 30 s window, 60 verifications), `periodic-healthy` (5 s interval, 30 s
window, 60 verifications) and `unnamed-event` (the same churn with an unnamed-event path, 40 s
window). Each ran three times per build and policy. The builds alternated within a policy, with the
order swapped on the second repeat.

## Results: records per verification, mean [min..max], 3 runs

| cell | policy | A1 (dev) | B1 (H1) |
|---|---|---|---|
| event-verify | R1 | 7.16 [7.00..7.47] | 0.00 [0.00..0.00] |
| event-verify | R2 | 41.27 [41.27..41.27] | 0.00 [0.00..0.00] |
| periodic-healthy | R1 | 0.00 | 0.00 |
| periodic-healthy | R2 | 7.60 [7.60..7.60] | 4.00 [4.00..4.00] |
| unnamed-event | R1 | 8.75 [8.68..8.88] | 8.03 [8.03..8.03] |
| unnamed-event | R2 | 50.74 [50.26..51.12] | 44.25 [44.00..44.37] |

- **`event-verify`:** all 60 verifications in every B1 run were held checks answered as the same
  (`chain_held_launched` 60, `chain_held_same` 60, no fall-through, no fault), and the probe pid had
  no Security record in the window at all, under either policy. The same probe pid had 360 records
  in establishment before the window and 80 in teardown after it, in the same file, so the
  collection saw the pid; A1 had 2,476 records in the same window under R2 (4656: 480, 4658: 1,028,
  4663: 420, 4690: 548). A1 is dev 7f125aabfa (PR #10845); `9604-registry-verify-audit-run.md` shows 7.00 / 41.27 for that code for
  the same cell (7.00 and 41.27 per verification).
- **`periodic-healthy`:** no code path of the held check runs here (no held launch in B1). Under R2
  the B1 figure is lower than A1's; the 4690 (handle duplicate) records fell from 168 to 60 over the
  window and the 4658 records from 228 to 120, which is what removing the duplicate of the held
  handle from the by-path check would do. That is consistent with the diff; no other cause was
  tested.
- **`unnamed-event`:** the held check does not apply to an unnamed-event path (5 or 6 held launches
  of 35 verifications, 30 by path); the lower per-verification figure comes with the same duplicate
  removal, and B1's verification count (35 or 36) sits inside the range A1 showed (34 to 38).

## Not covered

- Cells not re-run: `periodic-ancestor`, `periodic-partial`, `fire`, `shelter-fire` and `rootheld`.
  Their figures in `9604-registry-verify-audit-run.md` were measured on dev 553604cdec and on the PR #10845 branch and are not repeated on B1.
- A held check that falls through (a differing name, an unreadable name, no fired node) runs the
  by-path check afterwards and costs what that costs; `unnamed-event` contains a few such cases,
  but no cell was built to measure it.
- One churn rate, one watch depth, one layout per cell; a release build; real fleet SACLs (auditing
  of other rights, other processes or other keys); a production agent. The held check re-registers
  the notifications of the nodes that fired; whether another SACL (for example one auditing
  `KEY_QUERY_VALUE` or `READ_CONTROL` on the held handle) would audit that is not measured: only the
  Notify right was audited.

| File (local, `~/.claude/plans/spark-9603-evidence/registry-half/rig-evidence/h1-audit-2026-12-22/`) | Hash (sha256, first 16) |
|---|---|
| `rig-scripts/r27-audit-h1.sh` | `9bd47e5939906475` |
| `rig-scripts/a9604h1-build.sh` | `802dfd421a9c5fed` |
| `rig-scripts/r9603_probe_h1.cpp` | `31eb6bec04ae579b` |
| `rig-scripts/h1_analyze.py` | `cad75c5bdaed1db9` |
| `analysis-final.txt` | `0cb72d4256afaa2b` |
| `data/r27-audit-h1.out` (the second run's log) | `b14f43bf65cc3f62` |
| `data/a9604h1-build.out` | `a58246da2741d182` |
| `data/.../policy.txt` (save, set, restore, diff empty, both halves) | `570e2198e636c11f` |
| `data/.../h-R2-B1-r1-event-verify.events.csv` | `0fe30b60696f0e62` |
| `data/.../h-R2-A1-r1-event-verify.events.csv` | `f19f85a16b662f99` |
