# Resource Ledger: 10225-spark-residue-wait.m7v1gL

Range `origin/dev..e8b6a011c7` (commits 81d72fada4, 17ada77e3b and e8b6a011c7). The only C++ change is in
`tests/unit/test_guardian_spark_runtime.cpp`. No product code changes. No descriptor, handle, socket, `FILE*`,
SQLite or OpenSSL object, allocated string, mapped library, temp path, subprocess or thread is added.

| ID | Construct | Owner | Lifetime | Failure behaviour |
|---|---|---|---|---|
| R1 | `await_double_fault_residue(const GuardianSparkRuntime& rt)`, a file-local helper in the anonymous namespace | borrows `rt` from the calling test's `std::shared_ptr<GuardianSparkRuntime>`, which outlives the call | the call only; its `[&]` lambda is passed to `yuzu::test::spin_until` by value and run synchronously, never stored | `REQUIRE` fails after 10 s (60 s on sanitizer legs) if an io_executor_ worker stays alive; in the two #5322 tests the existing `ScopeExit cleanup` then calls `begin_stop()` and joins the waiter thread, so nothing is left joinable |
| R2 | The existing `std::thread waiter` and `yuzu::test::ScopeExit cleanup` in the two #5322 tests (unchanged) | the test body | until `cleanup` runs on every exit path, including the new `REQUIRE` throwing | unchanged: `begin_stop()` makes the blocked `attach_rule` return "stopping", then `join()` |

Reviewed by cpp-safety (Gate 3) and security-guardian (Gates 2 and 8): complete.
