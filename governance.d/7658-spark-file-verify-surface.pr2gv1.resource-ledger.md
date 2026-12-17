# Resource Ledger - Spark File verification counters + shared export surface, PR 2 of #7658 (governance Gate 1)

Range: `0915a55b00..HEAD` of branch `feat/7658-spark-file-verify-surface` (13 feature commits `4d6220d9ec` to `4b27a2a4f7`, plus the Gate 7 fix commits `381ad77e1f` and `7e6b2373a6`, plus this ledger). Base `0915a55b00`; `origin/dev` was `e5518bfb77` at review, not rebased (a merge-tree against it was clean).

## Summary

No new owned OS resource anywhere in the diff: no thread, fd, HANDLE, socket, `FILE*`, `sqlite3*`, OpenSSL or BCrypt object, mapped library, temp path, subprocess, allocated C string or callback context, and no raw `new`/`delete`. Agent half: one `std::atomic<bool>`, one `bool` in a pass-local struct, one optional by-value stats struct, one emitter into the existing per-beat tag map. Server half: per-sweep stack locals and metrics-registry writes inside the existing sweep.

## Table 1 - agent state introduced or changed in production code

| ID | Construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `std::atomic<bool> file_engaged_{false}` (member of the File mechanism, `spark_file.cpp`) | the mechanism object (value member) | stored `true` (idempotent) under `mu_` on EVERY committed `watch_incarnation`, never only the first; construction `false` | mechanism destruction; never reset, so it outlives the last unwatch and `stop()` | none | n/a. Read relaxed and lock-free in `stats()` |
| R2 | `bool ProbeLaunch::sentinel` (pass-local struct) set from `for_sentinel_debt` at staging; the counting line `(pl.sentinel ? sentinel_verify_launched_ : verify_launched_).fetch_add(...)` | the reconcile pass's stack frame | staging | end of the pass | none | n/a. Behaviour fix: a launch is counted in the class recorded at staging, not re-read from the live watch |
| R3 | `std::optional<SparkFileVerifyStats> SparkMechanismStats::file_verify` (six `uint64`), filled in the File `stats()` | by-value result of `stats()` | per call | caller's copy | returned by value | n/a. LOCK-FREE: six relaxed atomic loads behind `file_engaged_.load`; no `mu_`, no `debug_counters()`, no `*_for_test` export (SparkEngine::stats_by_type holds the engine `mu_` across it) |
| R4 | `emit_spark_file_verify_tags` and `spark_emit_set_contained` (`spark_heartbeat.hpp`) | six `std::string` values built first, then assigned into the existing heartbeat `TagMap` (owner unchanged) | per beat, only when `file_verify` has a value | the map's per-beat lifetime | moved into the map | rows 1-5 written first, the presence row 0 LAST; the per-set wrapper is `noexcept` and swallows, with no rollback, so a throw part-way can ship a partial set (the server counts it once in `_tag_rejected` and in no count) |

## Table 2 - server state introduced or changed in production code

Every row runs inside the existing `AgentHealthStore::recompute_metrics` pass under `mu_`, on the existing `health_recompute_thread_` behind `run_health_sweep_contained`. No new thread, lock or job row.

| ID | Construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| S1 | `std::unordered_map<std::string, SparkCountOsBucket<6>> sfv_os` and the per-agent `counted` array and tally scalars | the sweep's stack frame | per sweep / per agent | end of the pass / iteration | none | a throw leaves the previous sweep's published gauges; the sweep-failure counter moves and the last-success timestamp does not |
| S2 | function-static key array `sfv_keys` (six strings) | function-local static | first sweep | process exit | none | n/a |
| S3 | `publish_spark_count_set` (`spark_count_set_fleet_tags.hpp`): clears `_reporting`, `_rejected`, then the six count families, then per `os` sets counts (only where `reporting > 0`), `_rejected`, `_reporting` LAST | the metrics registry owns the series | each sweep | cleared at the next sweep, so an `os` that stops reporting leaves no stale series | none | NOT scrape-atomic (the registry locks per operation, no batch call); the order guarantees `_reporting` above 0 is never visible without that os's counts |
| S4 | `kSparkFileVerifyRows[]`, the two meta gauge names and HELP (`spark_file_verify_fleet_tags.hpp`) and the describe loop in `server.cpp` | `inline constexpr` data and the registry | server construction | process exit | none | n/a. HELP is 7-bit ASCII, enforced by `scripts/ci/check-metrics-help-ascii.sh` |

## Rulings and decisions (owner Dave)

- Shape A (one PR) replaced the earlier two-PR split; the Registry set and its chain counters are PR 3. Provenance: Dave, QW answer "One PR, Shape A (Recommended)", 2026-12-08.
- W9 and W8b (the two Windows cases that would show launch-class attribution) were SKIPPED at first (Dave, QW answer "Skip both for 2a (Recommended)", 2026-12-08). After the external adversarial review Dave said "yes, fix these" (2026-12-08) and an equivalent case was added, with two test-only controls; it is uncompiled.
- The shared helper uses neutral names (`SparkCountRow`, `classify_spark_witness`, `tally_spark_count_rows`, `SparkCountOsBucket<N>`, `publish_spark_count_set`) instead of plan v3's names, so PR 3 can add a Registry set. SPARK CHAOS accepted this.
- Gate 7 fixed the publisher order (up-1 / sre6-2) in this PR; the Guardian trio keeps its order.
- `docs/spark-flip-gate.md` is deliberately not edited; its stale passages go in the PR body.

## Not verified

- `agents/core/src/spark_file.cpp` and the edited cases in `tests/unit/test_spark_mechanism.cpp` are Windows-only and have NEVER been compiled. Windows CI is the first compile.
- Two Windows cases added after the external adversarial review (a non-zero `verify_launch_failed`, and a launch whose watch is removed before its reconcile counted in the class it was staged for) use two new test-only controls on `FileMechanismTestControls` (`verify_lane_fail_launch`, `verify_launch_hook`); they and the cases are Windows-only and have never been compiled or run.
- The gateway `heartbeat_tags.eterm` fixture edit is not parsed by any CI job.
- No `/test`, no rig, no full meson suite. Linux checks run: `yuzu_server_tests "[spark],[file_verify]"` (37 cases), the 30-test lexical gate, the HELP-ASCII check, `test_issue_docs.py` and the changelog lint.
- Windows-only P0 checklist for the PR body: build of both Windows files; latch at the first committed registration and six zeros, `nullopt` before; latch then all watches removed then `stop()`, counters persist and `stats()` takes no lock; a stalled worker ships frozen counters; a staged-then-removed parent-folder launch counts in the sentinel class; launch failure and rejection accounting; the 1e9 saturation boundary.

## Findings and dispositions (Gates 2 to 6)

No CRITICAL or HIGH from any agent. Fixed in the Gate 7 commits unless noted.

- MEDIUM: qe-1 (emitter rows not value-distinguished) fixed; up-1 / sre6-2 (publisher not scrape-atomic, `_reporting` could appear without counts) fixed by reorder, comment and a throw-injection test; cpps-3 (launch-class attribution untested) fixed after the external review with an uncompiled Windows case; bci-1 (drift gate not on a docs-only CI path) fixed after the external review: the three Spark lexical gates now run in `docs-lint-wiring-tripwires`.
- LOW and INFO wording and truth fixes: doc-1/cppx-1, doc-2/cppx-2, ca-1, ca-2, ca-3, sre-1, sec-2, er-1, er-2, er-3, er-4, co-1, doc-3/qe-5/ca-7, doc-4/cppx-3/arch-5, cpps-1, ca-5, qe-3, hp-2, cppx-4, cppx-5, and the two 101-column lines. co-2 (name the reachability reproducer) goes in the PR body: `grep -n 'prefer_spark=\*/' agents/core/src/agent.cpp` plus the single production `arm` caller.
- Follow-ups, filed at push: #10041 (one accumulation helper and an atomic batch write; arch-2, up-1), #10042 (alert `YuzuFleetHealthSweepStalled`; chaos-3), #10043 (PR 3 friction; arch-1..3), #10044 (gateway 512-tag headroom; gw-2), #10040 (the `#5766 S1` Windows failure, pre-existing and unrelated).
