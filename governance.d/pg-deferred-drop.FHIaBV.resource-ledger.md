# Resource Ledger, deferred per-test database drops (`PgDeferredDropper`), range origin/dev..c3d9154153 plus the review fix round

Committed beside `governance.d/pg-deferred-drop.FHIaBV.jsonl` (the run ledger). Its `cs-ledger` finding (a Resource Ledger omission on the fix round, a policy floor) was dispositioned `fixed` against rows that lived only in the authoring session's Gate 1 notes. PR #9121's review (FortitudeEtc, review 6122115248) correctly found no durable evidence behind that row. This file is that evidence. The superseding `cs-ledger` row in the run ledger cites it.

Authorship and independence. This file was written by the authoring Claude Code session from its own Gate 1 summary, which cpp-safety checked at Gate 3 and Gate 8. Each row below was re-checked against `tests/unit/test_helpers.hpp` and `tests/unit/server/test_pg_template_cleanup.cpp` at the head of this branch. Those governance subagents are same-session actors, not independent reviewers.

## Gate 1 baseline (00722628bc): `tests/unit/test_helpers.hpp`, class `PgDeferredDropper`

| Resource | Owner | Acquired | Released | Transfer / borrowed lifetime | Failure path |
|---|---|---|---|---|---|
| `State` (mutex, two condition variables, `std::deque<Item>`, counters, phase, `std::thread worker`) | `PgDeferredDropper::state()`'s function-local `static State* st = new State();` | First call to `state()` (from `enable()`, `active()`, `enqueue()`, `flush()` or `drain()`) | **Never: a deliberate leak.** | Borrowed by reference by every static member and by the worker lambda. It is never freed, so every reference stays valid for the life of the process. | A throwing `new` propagates into the caller's `try`; each public function is `noexcept` with a `catch (...)`. `enqueue()` then returns false and the destructor drops synchronously. |
| Why `State` is leaked and not joined at exit | | | | | A static destructor would have to join the worker. At static-destruction time, libpq's OpenSSL may already be torn down by its atexit handlers, so a drop in flight could run against freed TLS state. A forked child that exits would also run that destructor and try to join a thread that does not exist in the child. Leaking `State` means `~std::thread` never runs on a joinable thread, so `std::terminate` cannot fire at exit. The worker is joined only by `drain()`, from the Catch2 `testRunEnded` listener, while libpq and OpenSSL are still alive. |
| Worker `std::thread` | `State::worker` | `enable()`, under `st.mu`, while the phase is `Off` (from the `testRunStarting` listener) | `drain()` joins it, from `testRunEnded`, after the shared databases and templates are dropped | None. `drain()` skips the join when it runs on the worker thread itself (Catch2's fatal-signal handler can call `testRunEnded` on the faulting thread), so it never self-joins. | If thread construction throws, the phase stays `Off` and no thread exists, so drops stay synchronous. If `drain()` never runs (abnormal exit), the thread dies with the process; `State` is leaked, so `~thread` never runs on it. |
| Worker callback context: the lambda `[&st] { run(st); }` | The `std::thread` above | Same as the thread | Lambda destroyed on the worker thread when `run()` returns, just before `drain()`'s join completes | Captures a reference to the leaked `State`, which outlives the thread by construction | None needed |
| Worker admin connection (`PGconn*`), reused across drops | `yuzu::server::pg::PgConn conn`, local to `run()` | `drop_one()`: `conn = PgConn{PQconnectdb(item.admin_dsn)}` when there is no connection, the DSN changed or the link was lost | Move-assignment finishes the previous connection (`PQfinish`); `conn.reset()` after a failed connect; `~PgConn` when `run()` returns, which is on the worker thread inside `drain()`'s join, before `testRunEnded` returns | Passed to `drop_one()` by reference; never leaves the worker thread | RAII on every path. A failed connect logs, resets and returns false; the item counts as failed and the stale sweep reclaims the database. |
| Per-drop result (`PGresult*`) | `yuzu::server::pg::PgResult res`, local to `drop_one()` | `PQexec(conn, "DROP DATABASE IF EXISTS ... WITH (FORCE)")` | `~PgResult` (`PQclear`) at the end of each loop iteration | None | RAII |
| Queue items (`Item{admin_dsn, db_name}` strings) | `State::queue`, then moved to a local `item` in `run()` | `enqueue()`, under `st.mu` | When the worker's local `item` goes out of scope | Moved out of the deque under the lock, then used without the lock | An allocation throw in `enqueue()` returns false, and `~PostgresTestDb` drops synchronously |

No file descriptor, HANDLE, SOCKET, `FILE*`, SQLite or OpenSSL object, subprocess, temp path, mapped library or callback registration is added. The only thread is the worker. The only callback context is the lambda capture above.

## Addendum: fix round a9c86e4284 (the rows cpp-safety's Gate 8 found missing)

| Resource | Owner | Acquired | Released | Transfer / borrowed lifetime | Failure path |
|---|---|---|---|---|---|
| Synchronous-drop admin connection (`PGconn*`) | `yuzu::server::pg::PgConn conn`, local to `PostgresTestDb::drop_sync()` (the old destructor body, moved unchanged) | `PQconnectdb(admin_dsn_)` | `~PgConn` at scope exit (`PQfinish`, null-safe) | None | RAII. A failed connect or a failed DROP is logged through `log_leak` and returns. `drop_now()` still clears `db_name_`, so the destructor does not retry; the stale sweep reclaims the database. |
| Synchronous-drop result (`PGresult*`) | `yuzu::server::pg::PgResult`, local to `drop_sync()` | `PQexec(DROP ...)` | `~PgResult` (`PQclear`) | None | RAII |
| Who reaches `drop_sync()` | `~PostgresTestDb` (deferral off, or `enqueue()` refused) and the new public `drop_now()` | | | | `drop_now()` clears `db_name_` and sets `available_ = false` after `drop_sync()`, so the destructor's early return (`db_name_.empty()`) means the database is never dropped twice |
| Test victim connection (`PGconn*`) | `yuzu::server::pg::PgConn victim`, local to TEST_CASE "PostgresTestDb::drop_now drops synchronously even while drops are deferred" (`test_pg_template_cleanup.cpp`) | `PQconnectdb(db.dsn())` | `~PgConn` at test scope exit. `drop_now()`'s `WITH (FORCE)` has already terminated the backend; `PQfinish` on a dead connection is safe. | None | RAII |
| Test result (`PGresult*`) | `yuzu::server::pg::PgResult res`, local to that TEST_CASE | `PQexec(victim, "SELECT 1")`; a null or fatal result is the expected outcome | `~PgResult` (null-safe) | None | RAII |

## Later commits (no new resources)

- `b3eaa9204a`, `dced8c7b65`: comments and docs only. No new resource.
- `efd5d2a0da`: the run ledger and one sentence in `docs/testing/unit-test-conventions.md`. No new resource.
- `a19236f2e4`: in `test_access_review_model.cpp`, the two #6969 grant-owner tests from the dev merge call `doomed->drop_now()` instead of `doomed.reset()`. `drop_now()` uses the `drop_sync()` connection and result recorded above. `std::optional<PostgresTestDb> doomed` still owns the database object and destroys it at scope end; `drop_now()` has already cleared its name, so the destructor does nothing. No new resource.
- `a2a499d9e4` and the commit after it: comment lines in `test_guardian_routes.cpp` and this file. No resource.

## Sanitizer coverage

- TSan: not run locally on the dropper. The worker thread runs under the nightly `sanitize-tsan` job on its first nightly after merge; the server suites run only on Linux (ADR-0035 ladder step 1).
- ASan: not run locally.
- Concurrency was reviewed by reading the code: one mutex, two condition variables, and `notify_all` on the condition variable that `enqueue` and `flush` share. The PR #9121 review found no deadlock or lost wakeup.
- The chaos runs were done on scratch builds only: a 200 ms and a 2 s delay injected in the worker, and a SIGSEGV raised on the worker. See the run ledger.
