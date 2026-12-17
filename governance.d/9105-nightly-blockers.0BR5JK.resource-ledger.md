# Resource Ledger — #9105 nightly blockers (hotfix to main)

Run: `governance.d/9105-nightly-blockers.0BR5JK.jsonl`
Range: `3f8e527225..9f7abb0d29` (branch `fix/9105-nightly-blockers`, cut from `origin/main`)

## Summary

The only C++ in the diff is `tests/unit/test_guardian_engine_spark_reconcile.cpp`. It adds ONE
temp path (the staged sibling `<target>.yuzu_test_staged`) and one short-lived file descriptor
(the `std::ofstream` that writes it). It also moves ONE declaration (`Spark4045Target` in #5605 T6)
so the directory that owns the target outlives the engine that reads it. It adds no HANDLE,
SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
subprocess, thread or callback. Every resource below is released by RAII; there is no manual
cleanup to wrap.

The Python and meson changes (`tests/test_guardian_reconcile_wiring_lexical.py`,
`tests/meson.build`) hold no resource beyond the interpreter's own file reads.

## Table 1 — new resources

| Resource | Type | Acquired | Owner | Released / transferred | Failure path |
|---|---|---|---|---|---|
| Staged file `<target>.yuzu_test_staged` | temp path (regular file) | `std::ofstream` construction in `Spark4045Target::write` (`std::ios::binary \| std::ios::trunc`) | `Spark4045Target::dir`, a `yuzu::test::TempDir` with prefix `yuzu_test_4045_` (salted by `unique_temp_path`, so the fixed basename is unique across the shared-identity CI runners, #1871) | **Consumed** by `fs::rename(staged, p, ec)`, which moves it over the target. No other transfer. | If the write fails (`REQUIRE_FALSE(o.fail())`) or every rename attempt fails (`REQUIRE(renamed)`), Catch2 throws and the case aborts. The staged file is left inside the `TempDir`, and `~TempDir` deletes it with `fs::remove_all(path, ec)` (non-throwing) at scope exit. |
| `std::ofstream o` | file descriptor (RAII) | `std::ofstream` construction | the inner block scope in `write` | `o.close()` is called explicitly before `o.fail()` is checked, so a failed flush is caught (the old `good()` check missed one). The destructor closes again (a no-op) at block exit, including on the unwind from `REQUIRE_FALSE`. | The descriptor is closed by the destructor on every exit path. It is closed BEFORE the rename, so on Windows the writer never holds the staged file open while it is renamed. |

## Table 2 — new value-type state

| Resource | Type | Owner | Notes |
|---|---|---|---|
| `staged` | `fs::path` (stack) | `Spark4045Target::write` | Copy of `p` with the suffix appended; never escapes the call. |
| `ec` | `std::error_code` (stack) | `Spark4045Target::write` | Captured by reference in the `spin_until` lambda. The lambda runs synchronously inside `spin_until` and does not outlive the call. `fs::rename` clears `ec` on success. |
| `renamed` | `bool` (stack) | `Spark4045Target::write` | Result of `yuzu::test::spin_until` (5 s scaled by `kSpinScale`, 1 ms poll, liveness only). |

## Table 3 — pre-existing resources this diff touches without changing ownership

| Resource | Owner | This diff's interaction |
|---|---|---|
| The target file `p` | `Spark4045Target::dir` (`TempDir`) | Written by replacement instead of in place. A concurrent reader (the convergence scheduler's priority lane, `sweep_pending_initial` → `evaluate_key`) sees no file, the previous content, or the whole new content, never the empty file `std::ofstream` creates before it flushes. POSIX `rename` replaces over an open reader. On Windows the reader (`GuardianStateReader` `read_file_blocking`) opens with `FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE`; a replacing rename can still be refused while the reader holds the file, so the rename is retried, bounded. |
| `Spark4045Target t` in `#5605 T6` (commit `ab25b8f1df`) | the test case | Now declared BEFORE `SparkReconcileFixture f`, so it is destroyed AFTER the fixture's engine (reverse declaration order). The engine and its scheduler threads may read the target until they are joined, so the `TempDir` must outlive them. T6 never creates the target, so before the move this was a cleanup-order defect, not a use-after-free. The state reader's file-read worker can run detached past its deadline and outlive the engine (`guardian_state_reader.cpp` ~713-720); it holds its own copy of the path, so the worst case is a temp directory left behind on Windows after a read that overran. All 32 `Spark4045Target t` declarations in the file come before any fixture or engine (Gate 8 cpp-safety enumerated them). |
| The convergence scheduler's priority-lane `std::thread` | `ConvergenceScheduler` (product code, unchanged) | Not touched. The comment that said the arm-time evaluation runs "inside `apply()`" now says it runs on this thread after `apply()` returns. |

## Sanitizer and platform coverage

- Linux debug (GCC), local runs at `886867295c` recorded in the PR #9202 body: E8 30/30; all 861
  `[guardian]` cases pass. Gate 8 (quality-engineer) re-ran `[5605]` and `#4045 E8*` 5 times each
  at `9f7abb0d29`: all clean.
- Branch nightly dispatch at `9f7abb0d29`,
  [run 46735911503](https://github.com/DevNullLtd/Yuzu/actions/runs/46735911503): coverage green
  on both attempts; sanitize-asan and sanitize-tsan ran the changed file with no failure in it.
  Windows ASan was green on that run, which indicates the changed file builds and runs under MSVC.
- Reproduction (scratch worktree only, recorded in the PR #9202 body): with a 20 ms sleep in
  `sweep_pending_initial` and a 50 ms sleep between `ofstream` construction and flush, the old
  write failed E8 in 10 of 10 runs with the empty hash; the new write failed in 0 of 20.

## Residuals

- On POSIX the bounded retry also applies, so a permanent rename error fails after
  5 s × `kSpinScale` instead of at once (correct report, slower; CPP-N1, NICE).
- A rename refused for the whole retry window inside an engine hook spins under the engine mutex
  before failing loudly (UP-10, pre-existing shape, not a false green).
