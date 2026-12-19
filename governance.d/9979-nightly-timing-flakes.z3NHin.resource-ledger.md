# Resource Ledger: 9979-nightly-timing-flakes.z3NHin

Range `origin/dev...fix/nightly-timing-flakes` (commits 35228dcfed, 503ccf49e0, 20c51098af, c96cf3d58f and 612a129020). The C++ changes are in four test
files under `tests/unit/`. No product code changes. No descriptor, handle, socket, `FILE*`, SQLite or OpenSSL object,
allocated string, mapped library, temp path or subprocess is added.

| ID | Construct | Owner | Lifetime | Failure behaviour |
|---|---|---|---|---|
| R1 | `Gate` (a `std::mutex`, a `std::condition_variable`, a flag) in the slot case of `tests/unit/test_local_path_policy.cpp` | `std::shared_ptr<Gate>`, shared by the test body and the lambda that `bounded_call_ex` runs on its detached worker | until both the test body and the worker have dropped their copies, so the worker never touches a destroyed gate however late it runs | `yuzu::test::ScopeExit open_gate` releases the gate on every exit path, including a failed `REQUIRE`, so the parked worker always ends and gives its slot back |
| R2 | The detached worker thread that `bounded_call_ex` starts (unchanged product behaviour; the tests now wait on it) | `bounded_call_ex` / `OutstandingCallGuard` (product code, unchanged) | until the worker's callable returns; the slot is released by the guard at that point | the new start-from-zero and drain waits are `spin_until` liveness bounds (10 s, scaled on sanitizer legs); a worker that never ends fails the case instead of hanging it |

The Erlang changes (`gateway/apps/yuzu_gw/test/yuzu_grpc_client_channel_tests.erl`,
`yuzu_gw_replay_concurrency_tests.erl`) add test-only processes:
- holder processes in the `{gated, Pid}` raw listener mode, each owning one accepted socket and closing it on `release` or when the listener (its acceptor, which it monitors) is gone;
- the processes each test starts with `spawn_link` (the pick callers `Caller` and `Live`, the quitter, and `Caller2` for the trailing unary call), all linked to the test process, so they end on every exit path.

They hold no OS resource beyond those sockets, which the listener's existing cleanup closes.
