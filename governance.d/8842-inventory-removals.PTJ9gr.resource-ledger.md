# Resource Ledger: the device removals feed (migration v7, tombstone write, read, prune, REST route and MCP twin)

Range reviewed: `origin/dev..HEAD` of `feat/inventory-removals-feed` (store and v7, docs, route and MCP twin, the PR 1 test flake fix, and
governance fix round 1). Companion to the `8842-inventory-removals.*.jsonl` fragment. The Gate 1 ledger first written for this run omitted the
callback closures and the second lease; this file is the corrected one.

## Production code

| Resource | Owner type | Acquired | Released | Failure cleanup |
|---|---|---|---|---|
| Pooled connection, `delete_agent` (one CTE statement: delete the `device_ci` row and append the tombstone) | `pool_.try_acquire_for(kIngestAcquireTimeout)` lease (RAII) | start of the method, after the write-gate and empty-id checks | end of the method | a lease timeout, a closed store, a paused write gate, an empty id or a SQL error returns `false` and nothing commits (one statement, one transaction), so the delete and the tombstone commit or fail together |
| `PgResult` of that statement | `pg::PgResult` (RAII) | after `exec_params` | end of scope | checked for `PGRES_COMMAND_OK` |
| Pooled connection, `list_device_removals` | `with_txn` style lease (RAII), one transaction per call | start of the call | end of the call | `std::nullopt` plus a degrade reason (`pool_acquire_timeout`, `query_error`, closed) |
| Pooled connection, `removals_complete_since` (and the `read_scalar_i64` helper) | lease (RAII) | start of the call | end of the call | `std::nullopt` on a closed store, a lease timeout, a SQL error or a garbled stored value |
| TWO sequential leases in `run_retention_prune_removals` | (1) a lease for the autocommit pre-raise statement, closed before the guard; (2) the lease(s) `pg::run_clock_guarded_prune` takes itself, with its own transaction and advisory lock | (1) before the guard; (2) inside the helper | (1) end of its scope; (2) by the helper | a failed or lease-less pre-raise returns -1 and the guard is never called (nothing is deleted); the helper's own error/decline/skip outcomes are mapped to 0 / -1 as in the software change-ledger prune |
| Callback contexts: three `[this]` closures in `ServerImpl` (`dev_removals_reader`, `dev_removals_complete_since_fn`, `dev_removals_watermark_fn`) | `std::function` members copied into `HardwareRoutes::Deps` and `mcp::ToolDeps` (copies owned by the route/tool objects) | at route and tool registration in `server.cpp` | when `hardware_routes_` and `mcp_server_` are destroyed | each closure null-checks `device_inventory_store_` on EVERY call and degrades to a 503 when it is null; the captured `this` and the store outlive every caller because `stop()` stops the web server and joins the preflight runner thread BEFORE `device_inventory_store_.reset()` (server.cpp stop order, the same guarantee `hw_ci_watermark_fn` already relies on) |
| Bulk-read slot (`BulkReadSlots::Slot` held in `Page::hold`) | move-only RAII owned by the `Page` returned from `read_page` | in `read_page`, after every argument, scope and cursor refusal | `release_slot()` before the response body is built, or the destructor on any refusal, discard, audit failure or exception | the slot is never leaked: busy, too-old (rows discarded) and degraded paths return before a `Page` exists |
| Cursor decode views (`std::string_view` into the token and the decoded payload) | borrowed, call-scoped | in `decode_cursor` | end of the function | every view dies with its owning strings in the same function |
| The hourly prune block on the EXISTING preflight runner thread | no new thread; try/catch around the pass, stop flag checked between the (at most 12) drain passes | each `kDeviceRemovalPruneEveryNTicks` tick | with the thread, joined before the store is reset | a thrown exception is caught and logged; a pass is bounded by the pool statement timeout |

No new fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library, temp path, subprocess or
thread, and no raw cast or manual cleanup.

## Test code

New fixtures use `PgPool` and lease RAII, `YUZU_REQUIRE_PG_DB_TPL` / `_MIGRATION_DB` clones (one database per case), no sleeps, no external paths.
`FakeRemovalsStore` is a plain value type; its `during_read` hook is a `std::function` owned by the fixture for the duration of one test.
