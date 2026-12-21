# Resource Ledger: 10553-guardian-stop-pass-reread-skip

The C++ diff owns nothing new. It adds one `BaselinePersistOutcome` enumerator (`RecheckReadFailed`, `agents/core/src/guardian_engine.cpp`), two stack counters in `GuardianBaselinePersister::persist_staged`, and one `std::size_t` member (`max_read_refusals`, default 3) on the `GuardianBaselinePassBudget` aggregate in `agents/core/src/guardian_baseline_persister.hpp`. No production thread, lock, handle, allocation or callback is added or changed (the new tests install post-write hook closures borrowing stack locals, cleared by the non-copyable `HookGuard4045` before those locals die). Branch `fix/10553-stop-pass-reread-budget`, range `origin/dev (205b744e4c)..HEAD`.

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `write_failures`, `read_refusals` (`std::size_t`) in `persist_staged` | stack values | declared before the tuple loop | end of the function | none | a throw out of the loop body leaves both to the stack; the existing `catch (...)` around `guardian_persist_baseline` still leaves `r == Failed`, so a throw counts as a write failure as before |
| R2 | `max_read_refusals` on `GuardianBaselinePassBudget` | aggregate member, copied by value into `pass_budget_` / `stop_budget_` under `persist_mu_` | static constants and `set_budgets_for_test` | with the persister | by value | none |
| R3 | `BaselinePersistOutcome::RecheckReadFailed` | enum value | returned by `guardian_persist_baseline` | n/a | by value | the persister loop treats it like `Failed` for everything but the budget: `++out.failed`, never `done[idx]`, so the capture stays staged (the enum doc says a value the loop does not handle stays staged; `done[idx]` is set only for Written and Refused) |

## Borrowed state (owned elsewhere, unchanged)

| Borrowed | Owner | This diff's interaction |
|---|---|---|
| `KvStore` and its SQLite connection | `agent.cpp` (`kv_store` declared before `guardian_`) | unchanged: the same `get_entry` read and `set` write per tuple; a pass can now attempt up to three refused reads before it stops, where it attempted one |
| `GuardianBaselinePersister` staged captures | `GuardianSparkRuntime` | unchanged: a refused-read tuple stays staged and is retried |
