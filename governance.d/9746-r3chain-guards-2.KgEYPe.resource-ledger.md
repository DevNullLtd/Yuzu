# Resource Ledger: second #9746 PR, two more R3 chain guards

Range: `a2e7a4a9bb..HEAD` (branch `fix/9746-r3chain-guards-2`)

This diff adds **no** fd, HANDLE, SOCKET, `FILE*`, `sqlite3*`/`sqlite3_stmt*`, OpenSSL or BCrypt object,
allocated C string, mapped library, temp path, subprocess, callback context or thread. Test-only
(`tests/unit/test_spark_mechanism.cpp`, Windows-only `[r3chain]` cases).

## Table 1: new owned state

| ID | Construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `signals_total`, `signals_seen`, `seen` (`h.counters()` copy) | `const` value locals | per case run | scope exit | none | value types, copies of the counters: no reference into the mechanism |

## Table 2: control-flow paths that touch an existing owner

| Path | Existing owner | Proof |
|---|---|---|
| Prompt-repair timeout: `h.counters()` copy, `h.engine.stop()`, then `chain_inconclusive_skip` or `FAIL` | `RegVerifyHarness h`, `ChainHookState` `st` (shared_ptr), `EvRig rig` | the counters are copied before `stop()`; `stop()` is idempotent and `~SparkEngine` stops again; `h` is destroyed before `st` and `rig`; the chain hook captures `st` by shared_ptr so a detached worker cannot dangle; the helper's precondition (mechanism already stopped) holds |
| E4-2 side 1: `chain_exact_counts_skipped` (WARN or FAIL_CHECK, no throw) then the case continues | `RegVerifyHarness h` | no early exit; the repair block that follows is unchanged; a failing REQUIRE unwinds `h` with the persistent `throw_at(reserve)` injection set, harmless because teardown never calls the reserve stage |

No manual cleanup was added. Compiled and run: **no** (Windows-only code, Linux session).

## Addendum (round 3 and its follow-up): `git show 4741e19720` and the commit after it

Two more files: `tests/unit/test_guardian_outbox_send_executor.cpp` (cross-platform, not Windows-only) and the CH-2 case in
`test_spark_mechanism.cpp` (`#ifdef _WIN32`, tagged `[spark][mechanism][windows]`, not `[r3chain]`). No new owned resource:
a counters copy inside a lambda and one `const auto launches0`, two `GuardianOutboxSendExecutor` threshold/sleep literals, and
one `OfferTrace` value local on the stack. The follow-up outbox test now passes `launch_permitted=false`, so it launches NO
second detached worker; the executor and its destructor ordering are unchanged. Compiled and run: no.
