# Resource Ledger — #7877 F2, File parent-directory watch and ancestor-shelter twin

Range: `origin/dev..HEAD` (branch `feat/7877-f2-file-parent-watch`)

Recorded by: Claude (Sonnet 5.5, orchestrator); corrected after Gate 3 (cpp-safety CS-1, consistency-auditor CA-6): the Gate 1 table said "no new thread" and "no new atomic except counters", both false. This file is the corrected ledger.

## Summary

Windows only (the File spark mechanism); not enabled in production (`prefer_spark_` is false). The change adds one resident OS handle, one 8 KiB buffer and one outstanding overlapped directory-change read per DISTINCT parent directory of a watched directory, a third detached lane (`rearm_lane_`) whose per-job detached workers open a parent directory, and scalar per-watch state. It adds no thread kind (detached lane workers are the existing `SparkDetachedLane` machinery, counted by the shared F3 counter), no lock (`mu_` as before), no subprocess, no socket, no `FILE*`, no SQLite or OpenSSL object, no mapped library. The pure header `spark_file_sentinel.hpp` owns nothing.

## Table 1 — new owned resources

| Resource | Acquired | Owner | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|
| Parent directory handle, unassociated | discovery probe or re-arm job on a detached worker (`open_parent`) | `FileProbeResult.parent_handle` (`DirHandle`) | its destructor on whichever thread drops it, or moved into the slot | moved into `ParentSentinel::handle` at attach, or discarded (`discard_parent`) when the live slot already holds that directory | `refuse` / `discard_parent` close it; never issued a read before commit |
| Parent directory handle, IOCP-associated | `attach_sentinel_locked` (under `mu_`) | `ParentSentinel::handle` (`DirHandle`) | `drop_sentinel` (slot destructor) only after no read is outstanding; `kill_sentinel_locked` after a failed completion | none | a failed associate or first issue drops the slot whole (handle closed under `mu_`, as the DirWatch create path does); a slot with a live read is retired (`CancelIoEx`) and kept alive until its completion frees it |
| Notify buffer (8 KiB, policy value) | `attach_sentinel_locked`, before any OS call | `ParentSentinel::buf` (`std::unique_ptr<std::byte[]>`) | slot destructor | none | allocation failure is caught before any read is issued |
| `OVERLAPPED` | member of the slot | the slot | slot destructor | none | the slot is heap-owned and never moves after the read is issued |
| `ParentSentinel` slot | `attach_sentinel_locked` | `sentinels_`, then `sentinel_retiring_` (`std::unique_ptr`) | `drop_sentinel` on the worker, or `stop()` | moved from `sentinels_` to `sentinel_retiring_` by `retire_sentinel_locked` (the move cannot throw once the emplace has succeeded; if the emplace throws the slot stays in place marked removing) | a lost shutdown completion moves the slot to a process-lifetime static quarantine (`s_sentinel_quarantine`), counted and logged |
| Id lookup entry | `reserve_entry` before the read is issued | `sentinel_by_id_` (non-owning pointer, id never reused) | erased where the slot is freed | none | rolled back in `attach_sentinel_locked`'s catch |
| IOCP completion key | tagged id `(id << 1)` with the low bit set | n/a | n/a | n/a | classified before the pre-existing `reinterpret_cast<DirWatch*>(key)` in `run()` and `stop()`; an unknown id is a counted no-op |
| Re-arm job | `SparkDetachedLane::launch` on `rearm_lane_` (a THIRD detached lane, cap 4 concurrent) | `DirWatch::sentinel_call` (`std::optional<DetachedCall<FileProbeResult>>`) | harvest, `unwatch` (moved to `stale_calls`), or `stop()` (abandoned and counted) | result handle moved into the slot at attach | detached worker owns only strings and `shared_ptr` hooks; the result's handle closes on the worker if abandoned |
| `ReadDirectoryChangesExW` pointer | `GetProcAddress` once, in `start()` before the worker exists | function-local static | never | n/a | absent on older Windows: plain `ReadDirectoryChangesW` fallback |
| Parent-open and verify detached workers | existing `probe_lane_` (cap 16) and `verify_lane_` (cap 4) | the lanes | worker exit | n/a | unchanged; both now also open a parent directory |
| Threads | none resident; `rearm_lane_` workers are detached per job | `SparkDetachedLane` | worker exit | n/a | the shared F3 counter counts every physical worker for the `hard_exit` grace: the detached-worker ceiling rises from 20 to 24 |
| Callbacks | none that reach Guardian; one new TEST hook `health_edge_fail_hook_` (a `std::function` member set through the test controls, stored and run under `mu_`, allowed to throw, null in production), plus the other test hooks of the same group (`sentinel_open_hook`, `sentinel_fail_hook`, `sentinel_extended_read_fail`'s stored error `sentinel_extended_fail_err_` and remaining count `sentinel_extended_fail_left_` (control field `sentinel_extended_read_fail_count`, default 1; plain scalars under `mu_`, no ownership), `probe_post_open_hook`) | the mechanism | process | n/a | `emit`/`fault`/`established` only from `run_off_lock` with `mu_` released, as before; hooks capture by value and hold no raw pointer or reference |
| New atomics (non-counter) | construction | the mechanism | process | n/a | `sentinel_floor_ms_` (the floor, read by the sentinel's due test), `sentinel_buffer_bytes_` (test-controllable buffer size); plus sentinel counters (`std::atomic<std::uint64_t>`, test-only) |
| New plain members under `mu_` | construction | the mechanism | process | n/a | `parent_sentinel_off_`, `shelter_gate_retiring_bias_` (test controls), the `sentinel_*` containers, `sentinel_retiring_cap_latched_` (edge latch of the retiring-bound warning, reset in `stop()`), per-`DirWatch` scalars (`SentinelDebt`, unarmed reason, retry stamps, `shelter_gate_warned`, `verify_parent_staged`, `extended_strikes` (consecutive resource-class refusals of the first extended read, bound 3 (`kSentinelExtendedTransientStrikes`); only a watched directory (Target) is ever struck, a shelter holds none and downgrades at once; a retried refusal restores prior+1 after `refuse()` zeroes it; reset on arm and by any refusal that goes through the attach path's `refuse()`; the direct `set_sentinel_unarmed_locked` callers do not reset it) |

## Table 2 — pre-existing resources touched without changing ownership

| Resource | Interaction |
|---|---|
| `DirWatch` handle / buffer / OVERLAPPED | unchanged; the sentinel read is issued BEFORE the directory's own read in the same `mu_` hold |
| `retiring_` list | shelter invalidation shares it (gated at half its cap); sentinel slots have their own bound (64) that refuses only new sentinel arms |
| verify lane (4 slots) | now shared between periodic checks and sentinel debt (pick order reserves one slot for the periodic class) |
| IOCP | one more completion class; `stop()` reaps sentinel reads in the shared loop (2,000 ms wait per dequeue, no total bound, unchanged in form) |

## Table 3 — tests

Windows File cases use `F2Tree` (`unique_temp_path` with the `yuzu_test_f2_` prefix, `TempDir` RAII) and the mechanism's test controls (hooks capture by value, state in `shared_ptr`). The Linux pure cases (`[f2sentinel]`) allocate only standard containers.

Added after the governance run (test code, `tests/unit/test_spark_mechanism.cpp`):

| Owner | Resource | Acquired | Released | Notes |
|---|---|---|---|---|
| `f2_volume_accepts_extended_read` | a directory `HANDLE` (`CreateFileW`, overlapped) and a manual-reset event `HANDLE` (`CreateEventW`) | at the top of the helper | two `UniqueHandle` owners (the file's existing test-side owner), event closed first, directory second | one `ReadDirectoryChangesExW` is issued on the directory handle with a 4096-byte stack buffer and a stack `OVERLAPPED`. When it is accepted it is cancelled (`CancelIoEx`) and waited for (`GetOverlappedResult`, wait) before the buffer and the `OVERLAPPED` leave scope, and both handles close after that wait, so no I/O is outstanding at release. A `CancelIoEx` failure other than `ERROR_NOT_FOUND` stops the process (the kernel would still own the buffer); a refusal at issue queues nothing. A failed `CreateFileW` or `CreateEventW` fails the calling case. |
| `F2Tree("ext_probe")` (temporary) | a temp directory tree | in the call's condition | `remove_all` at the end of the full expression, after the helper has closed its handles | salted by `unique_temp_path` with the `yuzu_test_f2_` prefix |

