# Resource Ledger - Guardian reconcile: session identity compare in the route resolver (#8906)

Range: `d9782e5b5c..16d7ad114c` (branch `fix/8906-reconcile-session-compare`; code commits `90387f7558` and `a49822e374`). The pinned tip `16d7ad114c` is a merge that brought in origin/dev `8bd5d604f2`, so this range spans 401 commits; the branch-only change is `git diff 8bd5d604f2..16d7ad114c` (9 commits, `git rev-list --count 8bd5d604f2..16d7ad114c`).

## Summary

This diff adds **no new owned resource**: no thread, lock, file, socket, fd, timer, subprocess, `FILE*`,
`sqlite3*`, OpenSSL object, BCrypt handle, mapped library or temp path, and no raw `new`/`delete`,
`release()`, `reinterpret_cast` or `const_cast` in production code. The only new state is one call-scoped
borrowed argument threaded through existing calls. Statements below were checked against
`git show 90387f7558 a49822e374`.

## Table 1 - state introduced or changed in production code

| ID | Construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | `const std::string& session_id_at_start` passed through the `send_push` `std::function` (`GuardianReconcileFlowDeps::send_push`, fourth parameter) | borrowed reference to the local `const std::string session_id_at_start` in `GuardianReconcileFlow::run()` | initialised at the top of `run()` from `session_id_(agent_id)`, before the OS read | function exit of `run()` | none: the `std::function` and the `[this]` lambda in `server.cpp` receive it as a `const&` and forward it as `session_id` to `ServerImpl::send_guardian_push` and then to `resolve_guardian_directory_route` as `expected_session_id` | nothing to clean: the call is synchronous, nothing stores the reference, and the referent outlives the whole `send_push_` call |
| R2 | `[this]` capture in the `send_push` lambda (`server.cpp`) | not new: the lambda already captured `this` before this change | n/a | n/a | n/a | n/a. The change adds one parameter to its signature and one argument to its forwarding call; the capture list is unchanged |
| R3 | `resolve_guardian_directory_route(registry, store, agent_id, expected_session_id)` | pure function, no state | n/a | n/a | n/a | The `const std::string&` parameters are used within the call and not retained. Each `registry.session_id_of(agent_id)` returns a `std::string` by value, a call-scoped temporary compared and dropped, the same kind of value the code it replaces produced. |

## Registry reads (cost, not ownership)

The old resolver read the registry session once before the directory read (`local_session`) and once after
it. The new resolver reads it once as its first statement (compared against the expected id) and once after
the directory read, so on the routed arm the count is unchanged at two reads: the old pre-read is replaced
by the top compare, not removed. **The `not_needed` and no-store arms gain one `session_id_of` read that
they did not make before** (the top compare runs on every resolver arm before the early return). Each registry call
takes its own short lock; none is held across the directory read, as before. A claim of "one fewer registry
session read" was NOT confirmed by the diff and is not made.

## Test-side contexts (not production)

`tests/unit/server/test_guardian_directory_route.cpp` adds `StreamStandIn`, an RAII helper that installs a
`reinterpret_cast` stream pointer on a session so `needs_directory_consult` reads false. The pointer targets
a member `char` of the helper, is only null-checked by the registry and is never dereferenced, and the
destructor takes `stream_mu` and nulls it, so every exit path of the case (including a failed `REQUIRE`)
clears it before the storage is gone. The helper is non-copyable. It is used by the three cases that need a live stand-in: the two live-stream cases with a store wired and the no-store case with a matching expected session. One older case in the same file
(`a session that can deliver, or no store, never consults the directory`) keeps its own inline stand-in of
the same kind, nulled by a statement at the end of the case rather than by a destructor; its stand-in handling
predates this change and is not altered by it (the change only adds the fourth argument to its resolver calls).

Round 4 (`9dbf0d10ce`, after the range pinned above) adds one more test-side owner in the same file: the case
`a session re-registered during the directory read ...` holds a database `ACCESS EXCLUSIVE` lock through the
RAII `HeldLocks` and runs the resolver on one worker thread owned by the RAII `Workers`; its destructor rolls
the lock back and joins on every exit path, including a failed `REQUIRE`. The shared test pool grows from 2
to 3 connections so the holder, the parked read and the lock-waiter probe each get one. No production file
changes in that commit.

## What is NOT introduced

No new background loop, sampler, thread or timer; no change to lock order; no new allocation pattern in
production code beyond the call-scoped temporaries described above.
