# Resource Ledger: 9077-baseline-reread-refuse

The C++ diff owns nothing new. It changes one control-flow arm in `guardian_persist_baseline` (`agents/core/src/guardian_engine.cpp`), widens three file-local helpers and two `_for_test` forwarders from `KvStore` to its base `IJournalStore` (`guardian_engine.hpp`), and adds one forwarder returning a `std::string`. Branch `fix/9077-baseline-reread-refuse`, range `9d2f391545..HEAD`.

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `IJournalStore*` / `IJournalStore&` parameters of `read_baseline_record`, `guardian_seed_baseline`, `guardian_persist_baseline` and the forwarders | none: borrowed. Production passes `GuardianEngine::kv_` (a `KvStore*`, type pinned by the existing `static_assert`); tests pass a `FakeJournalStore` or a `KvStore` they own | n/a | n/a | none; never stored, used only for the call | the new `ReadError` arm returns `Failed` before `kv->set`, so no write and nothing to clean up |
| R2 | `BaselineRecord existing` and the `nlohmann::json` in `guardian_persist_baseline` | stack values | in the function | end of scope | none | the early `return Failed` leaves both to their destructors |
| R3 | The outcome name returned by `guardian_persist_baseline_outcome_for_test` | `std::string` by value, from string literals | at return | caller | by value | none needed; no internal enum is exported |

## Borrowed state (owned elsewhere, unchanged)

| Borrowed | Owner | This diff's interaction |
|---|---|---|
| `KvStore` / its mutex and SQLite connection | `agent.cpp` (`kv_store` declared before `guardian_`) | one `get_entry` read as before; one fewer `set` on a failed read |
| `GuardianBaselinePersister` staged captures | `GuardianSparkRuntime` | unchanged: a `Failed` outcome keeps the tuple staged, as for a failed write |
