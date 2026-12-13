# Resource Ledger: #9972 sweep of the shared-node-sensitive R3 chain checks

Range: `82f558da86..HEAD` (branch `fix/9972-r3chain-sweep`)

This diff adds **no** fd, HANDLE, SOCKET, `FILE*`, `sqlite3*`, OpenSSL or BCrypt object, allocated C string, mapped
library, temp path, subprocess, callback context or thread. Test-only: `tests/unit/test_spark_mechanism.cpp`, the
Windows-only `[r3chain]` region (the `#ifdef _WIN32` block).

## Table 1: new owned state

| ID | Construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `const auto` counter and hook-tally copies (`c`, `d`, `d2`, `opens`, `opens2`, `opens_est`, `installed0`, `retired`, `repointed`, `kept_stale`, `signals_seen`, `signals_at_park`) | value locals | per case run | scope exit | none | value types: copies of `h.counters()` and `ChainHookState::count`, no reference into the mechanism |
| R2 | `std::vector<RegistryChainStage>` locals in W34 (`seq`, `establishment_seq`, `degrade_seq`, `restore_seq`) | value locals | per case run | scope exit | none | RAII container |
| R3 | `constexpr std::uint64_t sig_base`, `signals0` | compile-time constants | n/a | n/a | none | none |
| R4 | lambdas passed to `chain_exact_if_quiet` (`exact`, `noisy`) and to `chain_await_resync` | prvalue arguments, forwarding references | at the call | end of the full-expression | none: invoked synchronously, never stored or moved out | none needed |

## Table 2: control-flow paths that touch an existing owner

| Path | Existing owner | Proof |
|---|---|---|
| E2-12 anchor settle wait timeout: `mech->stop()` then SKIP or FAIL | `mech` (unique_ptr), `gate`, `open_gate` (ScopeExit) | the gate is still open at that point (it closes only after the settle wait), so no worker is parked and `stop()` cannot block; declaration order releases the gate first, then destroys `mech`; the sink lambda's captured atomics outlive `mech` |
| `chain_await_resync` timeout: `h.engine.stop()` then `chain_inconclusive_skip` or `FAIL` | `RegVerifyHarness h` | the counters are read before `stop()`; `stop()` is idempotent and `~SparkEngine` stops again; SKIP and FAIL throw, so the harness destructor runs on an already-stopped mechanism, the same as the normal exit |
| `chain_exact_counts_skipped` under YUZU_R3_REQUIRE_QUIET (`FAIL_CHECK`, non-throwing) then `noisy()` | none | no throw point in the helper; the bodies contain only `CHECK` |
| handle cycles: hook tallies read before the counters | `ChainHookState::mu`, the mechanism's `mu_` | two separate acquisitions, never nested in the test; production nests `mu_` then the hook mutex, which the test does not invert |

No manual cleanup was added. Compiled and run: **no** (Windows-only code, Linux session). A scratch
`g++ -std=c++23 -Wall -Wextra -Wconversion -Wsign-compare -fsyntax-only` check of the helper, `record_pairs_are`
and `chain_await_resync` against mocks was clean; it does not cover the Windows file.
