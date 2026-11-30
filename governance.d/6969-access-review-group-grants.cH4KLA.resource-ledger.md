# Resource Ledger, group-role grants in the access-review population (#6969 PR-B), range fec254a57a..e2a737bdfb plus the uncommitted Gate 7/8 fix round

Committed beside `governance.d/6969-access-review-group-grants.cH4KLA.jsonl` (the run ledger; its policy-floor findings `g3-saf-1-interleave-test-unjoined-thread` and `g6-comp-4-governance-ledger-and-resource-ledger-required` are closed by the commit that adds both files).

Authorship and independence. Every row and this file were written by the authoring Claude Code session from the reports of its own governance subagents (security-guardian, docs-writer, architect, cpp-expert, cpp-safety, quality-engineer, sre, build-ci, happy-path, unhappy-path, consistency-auditor, chaos-injector, compliance-officer, enterprise-readiness). Those subagents are same-session actors, not independent reviewers: independence is asserted, not enforced. Where a row de-escalates a derived HIGH, `adjudicated_by` names the subagent that re-derived the band; that is an audit trail, not a verified control.

## Gate 1 baseline (e2a737bdfb)

New C++ resources, all RAII or borrowed:
- `AccessReviewGrantOwner` (`server/core/src/access_review_grant_owner.{hpp,cpp}`): holds a borrowed `pg::PgPool&` and a borrowed `yuzu::MetricsRegistry*` (both outlive it: `server.cpp` declares the owner after `pg_pool_`, `metrics_` and `mgmt_group_store_` and resets it in `stop()` before `access_review_store_` and the pool, after the web thread and MCP sessions are drained), and a `mutable RefusalLogThrottle` (own mutex, bounded to 1024 keys). `read_all_checked()` takes one `pg::PgPool::Lease` from `try_acquire_for(2 s)` and one `pg::PgResult`; both are RAII and released on every return path, including the early `return fault(...)`. No fd, HANDLE, SOCKET, FILE*, sqlite3*, OpenSSL/BCrypt object, subprocess, temp path, thread or callback context. `PQgetvalue` strings are copied into `std::string` before the result is destroyed.
- Callers hold the owner as a non-owning `const AccessReviewGrantOwner*`: REST captures it by value at registration (before `register_routes`), MCP and Settings read their member at call time, the Access page's `.grants_fn` lambda reads the `ServerImpl` member; the setters run at boot before the web thread is created.
- `build_access_review`: moves out of a `std::map` node's bucket (strings only) after their last read; structured bindings bind to the const key of a node that is never mutated during the loop.

## Addendum (Gate 7/8 fix round)

- Owner: the SQL gains a constant source column; an empty-group-id row returns `fault()` (no resource change); the group id and role in the new warn pass through `yuzu::log_id_token`.
- Store: the two database-error texts in `open_campaign` now go through the existing `logged_write_fault` (`log_key_token`); no resource change.
- Tests: `run_interleaving` (`tests/unit/server/test_access_review_grant_owner.cpp`) owns one `std::thread` (the reader) behind `ReaderGuard`, a stack-only non-owning guard (`std::thread&` plus a borrowed `PGconn*` of the writer's lease). Declaration order: writer lease, `failure`, `got`, `err`, `done`, `reader`, `guard`; reverse destruction runs the guard first (non-throwing `ROLLBACK` then `join`) while every object the reader references is alive, then the lease. No Catch2 macro runs while the reader is joinable. The Gate 1 claim 'threads joined on every path' was inaccurate before this fix and is true after it (cpp-safety and cpp-expert Gate 8).
- All other threads: none.

## Addendum 2 (in-flight budget, commit 4a8c1e1f8a and the rounds after it)

A callback context was added after the baseline above: the lease handle of the in-flight budget. Recorded here because the Gate 1 baseline predates it.

- **Resource:** `AccessReviewInflightBudget` (`server/core/src/access_review_inflight.hpp`) is a counter (`std::atomic<int> in_flight_`, fixed `limit_`) and its `Lease`, a `std::shared_ptr<const void>` whose control block carries a custom deleter. The deleter is a captureless lambda that receives the budget as a raw `const void*` (the `this` of the budget) and does `in_flight_.fetch_sub(1)` on it. That raw pointer is the callback context.
- **Owner:** the budget is a data member (`inflight_`) of `AccessReviewGrantOwner` (`access_review_grant_owner.hpp:97`), so it lives exactly as long as the owner, which `server.cpp` declares after `pg_pool_`, `metrics_` and `mgmt_group_store_` and resets in `stop()` after the web thread and the MCP sessions are drained (see the Gate 1 baseline above for that ordering).
- **Acquire:** `try_acquire()`, a compare-exchange loop that only increments `in_flight_` while it is below `limit_`; it never blocks and returns `std::nullopt` when the budget is full. The lease is built right after a successful increment.
- **Release:** the deleter runs when the LAST copy of the lease is destroyed, and decrements the counter once. A lease that is never copied releases when its holder is destroyed.
- **Failure cleanup:** if the `shared_ptr` control block cannot be allocated, the standard requires the deleter to run on the pointer passed to the constructor, so the count is returned and never leaked (stated in the `try_acquire` comment).
- **Transfer and carriers:** `AccessReviewPopulation` (`access_review_model.hpp:186-207`) is move-only and holds one lease; a copy would duplicate rows under one slot. The Access page's view struct (`access_reviews_render.hpp:92`) holds a COPY of the lease so the slot lives as long as the rendered rows. No other holder exists.
- **Lifetime requirement:** the deleter dereferences the budget, so every copy of a lease must be destroyed before the owner is. The consumers are request-scoped (REST, Settings and Access handlers, MCP calls); the web thread and MCP sessions are drained before the owner is reset, so no handler outlives the budget. This is argued from the code, not enforced by a type.
- **Threads and callbacks:** none added. The deleter runs on whichever thread drops the last copy; it touches only the atomic counter.
- **Validation after the last rounds:** the `[inflight]`, `[6969]` and `[access_review]` suites on real Postgres pass at the branch tip, and a full default `/test` run on the merged head passed (19 pass, 0 fail, 1 skip). TSan was run on the earlier tree only (see below); ASan and TSan were NOT re-run on the budget or any of the last rounds.

## Sanitizer coverage needed

- TSan on the `[interleave]` cases (the only threaded tests: the `got`/`err` read after `join` ordering): RUN at 5646fdfe06 (`[grant_owner]` 7 cases, `[settings][access_review]` 12, `[6969]` 51, real Postgres, 0 ThreadSanitizer reports). Only project code was instrumented: the instrumented vcpkg tree was months stale (httplib 0.37.1 against the 0.59.0 the server needs), so the build used the current uninstrumented dependency tree. Races inside third-party library code are not checked. Concurrent `AccessReviewGrantOwner::read_all_checked()` calls (`RefusalLogThrottle` mutex, `MetricsRegistry::counter`) are still never driven concurrently in tests: NOT run.
- ASan: a cheap confirm of the move-heavy model code and `PgResult` lifetimes. NOT run.
- Shutdown mid-export under a sanitizer build (chaos CH-9): NOT run.
