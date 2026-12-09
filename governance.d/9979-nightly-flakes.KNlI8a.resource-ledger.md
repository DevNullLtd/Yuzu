# Resource Ledger: 9979-nightly-flakes.KNlI8a

Range `origin/dev...fix/9979-nightly-flakes` (commits 4f5d13d1dc, 8597f80ba1, b6c8a416d6 and the test-only follow-ups through 214cd92981). The only C++ change is one call in the
shared Catch2 runner, `tests/unit/test_runner_main.cpp`. It creates no descriptor, handle, socket, `FILE*`, SQLite
object, OpenSSL object, allocated string, mapped library, temp path, subprocess, callback context or thread.

| ID | Construct | Owner | Lifetime | Failure behaviour |
|---|---|---|---|---|
| R1 | OpenSSL's library-global state, initialised by `OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, nullptr)` at the top of `main()` | OpenSSL (process-global, not owned by test code) | process lifetime; with `NO_ATEXIT` it is never freed by `OPENSSL_cleanup()` at exit, so it is reclaimed by process teardown, and each thread's own state is still freed by OpenSSL's thread-exit handler | a failed init (return value other than 1) prints a `[DIAG]` line and the run continues; OpenSSL records the failed base init, so later OpenSSL calls fail as well, exactly as the same base init would have failed at a test's first OpenSSL use before this change |

The Erlang change (`gateway/apps/yuzu_gw/test/yuzu_gw_replay_concurrency_tests.erl`) holds no OS resource. Its
sampler process turns on garbage-collection tracing of the upstream (`erlang:trace/3`, tracer = itself), forces
collections with `erlang:garbage_collect/1`, and turns tracing off when told to stop; the VM also drops the trace
when either process exits. `garbage_collect/1` on an exited process returns `false`.
