# Resource Ledger: 9907-spark-drift-after-compliant

Range `9d2f391545..HEAD` (`agents/core/src/guardian_emit_decider.hpp` plus unit tests). The diff adds one statement, `state.last_emit.reset()`, to the `CompliantEdge` branch of the pure function `decide_emit`.

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `EmitDeciderState::last_emit` (`std::optional<std::chrono::steady_clock::time_point>`) | the per-rule `RuleEvalState` / scratch decider copy that already holds it | unchanged | `reset()` clears the optional in place | none | none needed; a value type, no handle |

No fd, HANDLE, socket, `FILE*`, SQLite or OpenSSL object, thread, callback, subprocess, mapped library, temp path or manual cleanup is added. The new tests use the existing `SettableClock`, `FakeReader`, `FakeBackend` and `drain_all` fixtures.
