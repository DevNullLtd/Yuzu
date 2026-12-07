# Resource Ledger: #9746 R3 chain shared-node guards

Range: `origin/dev..HEAD` (branch `fix/9746-r3chain-shared-node-guards`)

This diff adds **no** fd, HANDLE, SOCKET, `FILE*`, `sqlite3*`/`sqlite3_stmt*`, OpenSSL or BCrypt object,
allocated C string, mapped library, temp path, subprocess, callback context or thread. It is test-only
(`tests/unit/test_spark_mechanism.cpp`, Windows-only `[r3chain]` cases).

## Table 1: new owned state

| ID | Construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `std::array<std::size_t, 3> per_level` | value local in a braced block | per case run | block exit | none | value type |
| R2 | `const` counter snapshots (`opens`, `opens0`, `events`, `signals_after`, `signals_seen`, `same_before_rename`, `c_est`) | value locals | per case run | scope exit | none | value types; none is a reference into the mechanism, they are copies of `h.counters()` |
| R3 | new `#include <array>` | n/a | n/a | n/a | n/a | n/a |

## Table 2: control-flow paths that touch an existing owner

| Path | Existing owner | Proof |
|---|---|---|
| Row-10 timeout: `h.engine.stop()` then `chain_inconclusive_skip` / `FAIL` | `RegVerifyHarness h`, `NameHookGate gate` | `stop()` is idempotent; the helper's documented precondition (mechanism already stopped) holds; `gate` was never parked on this path; unwind destroys `h` before `gate` and the hook captures a `shared_ptr` state |
| W6 `verify_workers_active == 0` wait after `gate.release()` | `VerGate gate` (declared before `h`) | the gate is already open, `VerGate::~VerGate` releases idempotently, a failed REQUIRE unwinds `h` (joining the workers) before `gate` |
| Unnamed strike: `same_before_rename` sampled while a worker is parked | `ParkGate gate`, `OpenGateOnExit` | a copy of a counter; `OpenGateOnExit` is declared after `h` so a failed REQUIRE unparks before the engine joins |

No manual cleanup was added. Compiled and run: **no** (Windows-only code, Linux session).
