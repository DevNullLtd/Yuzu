# Resource Ledger: 10713-lifecycle-guard-lock-wait.2iQXjo

Range `origin/dev..9bcdded486` (commits 8173a1570e, 3454ca08c4, 48720d1425 and 9bcdded486). The only change is in
`tests/unit/server/test_rbac_account_lifecycle_guard.cpp`. No product code changes. No new descriptor, socket,
`FILE*`, SQLite or OpenSSL object, temp path, subprocess, cast or thread type is added; the only threads are the
existing `yuzu::test::Workers`.

| ID | Construct | Owner | Lifetime | Failure behaviour |
|---|---|---|---|---|
| R1 | probe `PGconn*` in `wait_for_blocked_backends` | `pg::PgConn` (move-only, `PQfinish` in the destructor) | opened on the first poll and after any failure; destroyed on every return path of the function | a failed connect or query is finished at once by move-assigning `pg::PgConn{}`; the error text is copied (connect text through `pg::connect_failure_cause`) before the reset; borrowed as `PGconn*` into `blocked_backend_pids` for one call only |
| R2 | `pg::PgResult` in `blocked_backend_pids` | `pg::PgResult` (`PQclear` in the destructor) | the call | `PQerrorMessage` is copied into an owned `std::string` and its trailing newline trimmed before return |
| R3 | worker threads | `yuzu::test::Workers` (existing; `before_join` = `hold.rollback()`, then join, in the destructor) | until `join_all()` or the destructor | unchanged; declared after `HeldLocks` in every switched case, so a failing REQUIRE rolls the held lock back before the join and a parked worker is released at once, never after the 30 s parked bound |
| R4 | held lock connection | `yuzu::test::HeldLocks` (existing pool lease, ROLLBACK in the destructor) | until `rollback()`, `commit()` or the destructor | unchanged; `rollback()` is a no-op once the lease is reset |
| R5 | backends terminated in the connection-lost and mu_ cases | not owned by the test: pool connections leased by the workers | until `SELECT 1 / pg_terminate_backend(pid)::int` from the held connection (division by zero if the pid is gone, so the terminate is asserted) | the pool discards the dead connection when its lease is released (`pg_pool.cpp` release path); order is terminate, join, rollback, so a released waiter cannot commit |
| R6 | pool lease in `query_col` (existing helper, new call in 9bcdded486 reading `current_setting('statement_timeout')`) | `PgPool` lease (RAII) | the call | unchanged helper; `REQUIRE`s `PGRES_TUPLES_OK` |

Reviewed by cpp-safety (Gates 3 and 8): complete. Clean passes with no findings, not recorded as rows: happy-path
(Gate 4), enterprise-readiness (Gate 6), and the Gate 8 re-reviews of 9bcdded486 by quality-engineer (tag 3002
assertions in 65 cases, green) and cpp-expert.

Evidence (scratch git worktree outside the repo, no tracked file in the PR worktree mutated): M0 dev + 2.5 s stagger
RED with the nightly signature `0 >= 2`; M1 fix GREEN; M2 fix with the parked macro reverted RED ("peak seen 1, last 0,
1678 polls") and the regression case RED; M3 whole tag GREEN; chaos CH-1 staggers 8, 9.5 and 12 s GREEN, CH-2
toggle-first 5 and 9 s GREEN. The four commits cherry-pick clean onto origin/main 5725059c3c.
