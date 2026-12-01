# Resource Ledger - #7877 item 48 step F1 (`--spark-file-path-verify-interval`)

Scope: `b10ba3373e` to the branch tip (`origin/dev...HEAD`, merge-base `317f2283f3`). A Resource Ledger is a
policy-floor artefact for a C++ diff (CLAUDE.md standing rule 2). It was the Gate 1 summary of the
governance run, was re-derived by `cpp-safety` at Gate 3 and at the Gate 8 re-review of each fix round,
and this file is the final form.

Nothing in this change adds a file descriptor, HANDLE, SOCKET, `FILE*`, `sqlite3*` or `sqlite3_stmt*`,
OpenSSL or BCrypt object, allocated C string, mapped library, temp path, subprocess, callback context
or thread. No `new`/`delete`, `malloc`/`free`, `reinterpret_cast`, `const_cast` or manual cleanup is
added. The new production state is below.

| Item | Kind | Owner | Written | Read | Release / lifetime |
|---|---|---|---|---|---|
| `WindowsFileMechanism::path_verify_ms_` (existing `std::atomic<std::int64_t>`) | config value | the mechanism object | the constructor body (negative maps to the default) before `start()` creates the worker; `apply_test_controls` (test seam, only values > 0) under `mu_` | the worker under `mu_`; `debug_counters()` as a lock-free load | member, lives and dies with the mechanism; no resource attached |
| `WindowsFileMechanism::verify_launched_` (new `std::atomic<std::uint64_t>`) | monotonic counter | the mechanism object | `reconcile_probe_launches_locked` on the worker, under `mu_`, relaxed `fetch_add` | `debug_counters()` loads (test seam) | member; nothing is released against it |
| `FileMechanismDebugCounters::verify_launched`, `::path_verify_ms` (new members) | plain data copied out | the caller of `file_debug_counters_for_test` | `debug_counters()` | tests | value type, no ownership |
| `Config::spark_file_path_verify_interval_s` (new `int`) | config value | `Config` | CLI11 parse in `main.cpp` | `Agent::run()` once, at boot | value type |
| `verify_scheduled(w)` | pure predicate (`const noexcept`) | n/a | n/a | the two sweep sites, under `mu_` | none |

Ownership and ordering proofs (Gate 3, repeated at Gate 8): the worker is created only in `start()`
(`worker_ = std::thread(...)` under `mu_`), never in the constructor, so the constructor store of
`path_verify_ms_` happens-before the worker's first read (thread creation synchronises-with the start
of the thread function; the `mu_` edge is a second one). `debug_counters()` takes its atomics before
`mu_`, the same shape as before, so no new lock edge. At interval 0 `stage_verify_locked` is
unreachable (it is called only for the gated pick list), so no `verify_lane_` slot, `DetachedCall`,
detached worker or F3 counter increment occurs; with the interval at 0 the idle worker waits INFINITE
and exits on `stop()` like any idle watch. No `mtx_` is taken on a worker or callback path; nothing in
the diff reaches `watch()`/`unwatch()`, so the routed Spark clause that they never call `emit()`/`fault()`
synchronously is untouched, as are sticky `stop()`, `prefer_spark_` and `reconcile_rule_locked`.

Python tests (`tests/test_file_verify_cli_executed.py`): the child agent is started with an argv list
(no shell), always killed and reaped in a `finally`, its reader thread is a daemon joined with a
timeout, and output is decoded as UTF-8 with replacement.

Sanitizer coverage: the mechanism body is `#ifdef _WIN32`, so Linux ASan/TSan reach only the clamp and
Config cases and the executed test; the Windows cases ran on a rig (not CI). The diff adds no new
sharing beyond relaxed atomics, so no sanitizer leg is required for merge.
