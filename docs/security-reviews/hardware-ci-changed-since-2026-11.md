# Bulk device-CI read: the `changed_since` delta filter, decisions and residuals

**Date:** 2026-11-24
**Change:** `GET /api/v1/hardware-ci` and the MCP tool `list_hardware_ci_records` gain a `changed_since`
filter, a per-row `changed_at` and a `next_changed_since` on the first response of a walk (PR 1 of 2; PR 2 is the removal feed).
**Status:** merged (PR #8856). Tracking issue #8833. The design was reviewed (Fable) and approved by the
owner before implementation, and the governance round that followed changed it in one respect: the watermark is
returned on the first response of a walk only (owner ruling 2026-11-24, decision 5 below). Migration v6 was added on
2026-11-26 to mitigate HWCI-DELTA-PLAN-FLIP and the runtime index check now covers `device_ci_changed_at_idx` too
(HWCI-DELTA-INDEX-NO-WARN, closed); see "Migration v6" under "Measured query plans". On 2026-11-26 the owner ruled on
every row that needed it: HWCI-DELTA-PLAN-FLIP (the remainder), HWCI-DELTA-MARGIN-ESTIMATE,
HWCI-DELTA-HOT-LOSS and HWCI-DELTA-AUDIT-NO-MARKER (since built, #8841) are accepted, with the
follow-up issues named in the table. HWCI-DELTA-NO-REMOVALS was accepted on that day on the condition that PR 2 follows; it is
closed by PR 2 (issue #8842, the device removals feed), whose design record is
`docs/security-reviews/device-removals-feed-2026-11.md`. HWCI-DELTA-MIXED-BUILDS and HWCI-DELTA-REPARSE were also ruled on that day (a
procedural fresh-deployment rule, and the full-walk rule); on the review of PR #8856 they became "Closed by the
deployment contract", because the hard-cutover contract excludes the mixed builds and upgrades they describe, and the
record no longer documents those procedures (the plan-flip `retry_after_ms` hint was the waived-A5 ledger entry in
`docs/agentic-first-principle.md`, closed by issue #8839). Residuals recorded as design consequences, which this record does
not ask the owner to waive: HWCI-DELTA-SCOPED-REFUSED, HWCI-DELTA-LAST-SEEN-STALE and HWCI-DELTA-ENTER-SCOPE.
This
record is additive: it does not edit
`docs/security-reviews/hardware-ci-bulk-read-bounds-2026-11.md`, which stays authoritative for the
concurrency cap, the byte bound and their residuals, and all of which this change keeps.

## Why

The bulk read had no way to ask what changed, so each ServiceNow (CMDB) pull re-read every row.
`ci.last_seen` cannot serve: every hash-skip daily sync bumps it, so it moves on every device every day.
A real change marker and a delta filter close that.

## Design decisions

1. **A new column, `device_ci.changed_at BIGINT NOT NULL`** (migration v5), in epoch seconds, the unit of
   `first_seen` and `last_seen`. It is set only in the one content upsert: on insert, and on conflict only
   when `content_hash` differs from the stored one. The hash-skip touch does not write it, and it is not
   part of the canonical hash. A full payload whose hash is unchanged reaches the upsert and leaves it alone.
2. **Stamped from the database clock, in SQL** (`EXTRACT(EPOCH FROM clock_timestamp())::bigint`), never the
   replica's `now_secs()`. Under active-active replicas a replica clock that runs behind would stamp a row
   earlier than a watermark another replica already handed out, and the next delta would skip it. One clock
   (the database's) orders every writer and every watermark, for a single primary: a clock step, an NTP
   correction or a failover to a node whose clock is skewed breaks that (HWCI-DELTA-MARGIN-ESTIMATE). `changed_at`
   is on the database clock while `first_seen` and `last_seen` are on the replica clock
   (HWCI-DELTA-CLOCK-DOMAINS).
3. **Backfill by default value, metadata only.** `ADD COLUMN ... DEFAULT (EXTRACT(EPOCH FROM now()))::bigint`
   is a stable (not volatile) default, which PostgreSQL 11 and later apply without rewriting the table.
   In a fresh deployment the column is created with the empty table, so no row reads as changed at a migration
   time. The index is built in the same migration under the `SET LOCAL lock_timeout` and `statement_timeout`
   pattern that migration v4 uses.
4. **Filter `changed_at >= $n`**, so delivery is at-least-once: a row exactly at the boundary is served again
   rather than lost. The client upserts by `agent_id`. With no filter the SQL text and parameters are
   byte-identical to before.
5. **Watermark `next_changed_since` = database clock minus 300 s** (`kChangedSinceMarginSecs`), returned on the
   FIRST response of a walk ONLY (owner ruling 2026-11-24): a bulk response that carries no `cursor` and no
   `agent_id`. Cursor pages and `agent_id` point reads omit the key entirely (absent, not null, not 0), so they
   take no second pool lease and gain no new `503` dependency. A failed watermark read on a first page is a
   definitive `503` (`retry_after_ms` 5000), never a guessed value. A first page does hold a second pool lease for the
   watermark read while its bulk-read slot is held, so its worst-case slot hold is longer than a cursor page's: the sums
   of the bounds in the source (`kQueryAcquireTimeout` in `device_inventory_store.cpp`, the pool defaults in `pg_pool.hpp`,
   `kWriteTimeout` in `audit_store.cpp`) are about 62 s for a REST cursor page and about 80 s for a first page, and about
   106 s and about 124 s on MCP, which writes two audit rows. They are sums of bounds, not measurements, and they assume
   `BEGIN` and the `SET LOCAL statement_timeout` answer promptly: those two statements run before the 5 s cap exists,
   under the pool's 30 s default, and are not separately capped (HWCI-DELTA-FIRST-PAGE-TIMING). The client keeps that first value. The
   guarantee is "stamped within 300 s before the clock that minted the value", not "200 s before the value": a
   write whose transaction was open (or whose commit was delayed) when the walk began commits with a
   `changed_at` earlier than the watermark yet becomes visible only after the read, and the margin covers it. It
   is an estimate of that lag, not a bound on it (HWCI-DELTA-MARGIN-ESTIMATE). A client that kept the LAST
   page's value, or one derived from `max(changed_at)` or its own clock, silently misses changes behind the
   cursor on a long walk, which is why the first-response-only rule exists and why the manual says to keep that
   value and nothing else. A first response without the key means the filter was not applied: the client must not
   advance its watermark.
6. **A delta needs a global-read credential.** A scope-confined caller (management group or service scoped)
   who sends `changed_since` gets a definitive refusal that names no device and no count (message `changed_since needs a credential with global read; a scope-confined credential cannot use a delta pull`, remediation `use a credential holding a fleet-wide Inventory:Read grant (a management-group or service-scoped token cannot), or omit changed_since and walk the full set`). On MCP the refusal writes both audit rows (the domain row and the generic row), and on REST its best-effort `denied` row can carry `Sec-Audit-Failed: true`, like the scope-over-10,000 refusal. A device that
   enters a caller's scope does not change its record, so `changed_at` does not move and a scoped delta
   would silently omit it. Pushing the scope into the delta SQL does not make it safe: it would be a
   query that looks complete and is not. The scope-confined caller keeps the full walk.
7. **Validation.** A malformed or negative value is `400` (MCP `-32602`) with `invalid changed_since (expected epoch seconds as a non-negative integer)`; a value past `now + 60 s` on the replica's wall clock is `400` /
   `-32602` with `invalid changed_since (it is in the future, or this server's clock is behind the database clock)`, the precedent of `hardware_routes.cpp` for `limit`. The accepted range is therefore 0 up to the
   server's current time plus 60 seconds (the MCP schema's static maximum is coarser; the server check is the one
   that applies). The 60 s absorbs clock skew between a client and a replica. The value is bound into the cursor
   filter fingerprint; the no-filter fingerprint is byte-identical to before, so a cursor issued before this
   change still decodes (the `h1` format is frozen). The cursor is bound to `agent_id` AND `changed_since`.
8. **Schema safety.** The store constructor's projection probes include `changed_at`, so a schema without it
   fails closed the way v2 to v4 do. Migration v5 also checks, after `ADD COLUMN IF NOT EXISTS`, that an
   existing `changed_at` is `bigint NOT NULL` and raises an exception when it is not (a pre-existing column of
   another type would otherwise be skipped by `IF NOT EXISTS`, and every upsert and delta would then fail at run
   time). The v5 `ALTER` takes `ACCESS EXCLUSIVE`, held through the index build, so reads and writes of
   `device_ci` are blocked for the migration (about 0.2 to 0.7 s per million rows on 18.4, measured on populated tables; the table of a fresh
   deployment is empty); it waits up to 30 s for the lock and then fails, and the server refuses to start. The supported
   deployment is a fresh database (`docs/user-manual/upgrading.md`, "Deployment contract (hard cutover)"), so this
   record gives no upgrade, rollback or hash-drift procedure.
9. **Data classification.** `changed_at` is stored in `device_ci` and served on every row to whoever may read the
   row; it is in the same behavioural-PII tier as the rest of the record (ADR-0016). Only the
   `changed_since` filter is restricted to global-read credentials. The watermark is not: it is returned on every FIRST
   response, including to a scope-confined caller (a known caveat: that caller's first page without `changed_since` still
   reads and returns it; it is a clock value, not device data, and a scope-confined first walk's value must not be used
   for a later global delta, see HWCI-DELTA-SCOPED-WALK-WATERMARK). It lives and dies with the
   `device_ci` row: a decommission deletes it and its index entry.

## Unchanged contract

The 4 MiB REST and 1 MiB MCP byte bounds, the `BulkReadSlots` cap held through the audit write, the
collation gate refusal, the A5 MCP annotations, the fail-closed `inventory.devices.ci` audit row and the
byte-ordered (`COLLATE "C"`) keyset are untouched.

One claim of the A5 checklist does NOT stay untouched: the honest `retry_after_ms`. A delta whose query plan
flips (HWCI-DELTA-PLAN-FLIP; after migration v6 only when the keyset index is missing or invalid, which the server
warns about at start, or the planner still chooses badly) answers a deterministic statement-timeout `503` /
`kInternalError`, and a retry reaches the same page and the same error, so the generic store-fault hint `retry_after_ms`
5000 would NOT be honest advice for it. The retry-hint cause discriminator is built (issue #8839): the keyset read reads the
failed SELECT's SQLSTATE, and `57014` (`query_canceled`, which is also what an operator cancelling the backend raises: an
accepted ambiguity) is the one cause answered with no `retry_after_ms`, no `Retry-After` header and a remediation to drop
`changed_since` and run one full walk, audited `state=statement timeout`. Every other store fault, and the watermark read's
failure, keep `retry_after_ms` 5000. The waived-A5 ledger row in `docs/agentic-first-principle.md` is closed by it.

## Measured query plans

Measured on PostgreSQL 18.4 (`postgres:18.4-bookworm`, one container), with wide rows,
by `EXPLAIN (ANALYZE, BUFFERS)` of the real `device_ci_keyset_statement()` at limit 1001. The raw logs
are the author's scratch files and are not kept in the repository; the figures below are the record.

**Backfill is metadata-only.** `ALTER TABLE ... ADD COLUMN changed_at BIGINT NOT NULL DEFAULT
(EXTRACT(EPOCH FROM now()))::bigint` took 0.6 ms at 300k and at 1M rows. The table's `relfilenode` was
identical before and after (1M rows: 617,062,400 bytes before and after), and a control with a volatile
default (`clock_timestamp()`) did change it, so the check does detect a rewrite. The whole v5 migration
through the store (ALTER, index build, projection probes) took 107 ms at 300k and 684 ms at 1M rows. The
index is about 7 MB at 1M rows.

| Case at 1M rows (before v6: the v4 index plus the v5 index) | Plan | Execution |
|---|---|---|
| Sparse, 0.1% scattered, first page | `device_ci_changed_at_idx` + top-N sort | 6.1 ms |
| Sparse, 0.1% scattered, mid-walk page | `device_ci_changed_at_idx` + top-N sort | 0.9 ms |
| Sparse, 0.1% clustered at the tail | `device_ci_changed_at_idx` + top-N sort | 5.7 ms |
| 2% clustered at the tail, first page | `device_ci_changed_at_idx` | 92 ms |
| 5% scattered | `device_ci_agent_id_c_idx` with filter | 91 ms first page, 48 ms mid-walk |
| Dense, 90% scattered | `device_ci_agent_id_c_idx` with filter | 6.6 ms |
| All rows (the state right after migration) | `device_ci_agent_id_c_idx` with filter | 7.5 ms |
| No filter (reference) | `device_ci_agent_id_c_idx` | 2.7 ms |

Whole walks at 1M rows: the sparse delta took 2 pages and 9.3 ms in total; the dense delta took 900 pages,
13.5 ms at most per page and 8.2 s in total, against 8.7 s for the unfiltered walk.

**The slow case (HWCI-DELTA-PLAN-FLIP).** The earlier version of this record described one slow case, a
5% delta clustered at the tail, at 2.2 s a page and an extrapolated limit breach at about 2.5M rows. The governance
round measured it again at 1M rows and the figure was understated. The planner flips from the
`device_ci_changed_at_idx` plan to an `agent_id` index scan with a filter at roughly 2 to 3% density, and the
filter then scans most of the table before it finds a page. The result is slow for ANY clustered delta of 3% or
more on its first page, on its final page, or after a gap in the middle of a walk. (The governance round's
performance review took these figures on PostgreSQL 18.4 at 1M rows; like the rest of this section, the raw logs
were not retained, so the numbers are a record of that review, not reproducible from the repository.) The worst case measured is a
5% delta clustered at the head of `agent_id` order, whose terminal page took 3.6 to 3.8 s at 1M rows in that review's
measurement (the first re-measure under "Migration v6" below took 262 to 268 ms for the same shape; a later one traced the gap
to heap order and reproduced both figures: about 0.3 s on a table whose heap order follows `agent_id` order and 2.5 s on a
random heap, which is the realistic one). On the random-heap figure that breaches the 5 s statement limit at about
1.3M to 2M rows on a warm cache, and earlier on a cold one; on the ordered-heap figure at about 16M to 19M rows. A page that
exceeds the limit answers the statement-timeout `503` (no `retry_after_ms`, no `Retry-After`), and the same `changed_since` reaches the same page
again, so the answer is deterministic: a retry gets the same `503` and the walk wedges. A `5000` hint would be wrong
advice for it, because nothing about the retry changes, so the answer carries none. The mitigation for a client is conditional and capped: fall back only when a delta page
answers the statement-timeout failure (REST `503` with no `retry_after_ms`; MCP `-32603` with
`retry_after_ms` null and the statement-time-limit message). The generic store fault (`retry_after_ms` 5000) stays retryable and every other hint is honoured and
never triggers it (5000 store fault, 2000 read capacity, 60000 collation, an audit failure). Then drop `changed_since` and run ONE full walk
(a full walk does not run the delta filter), at most once per walk and not as the answer to every scheduled run. If a
full-walk page also answers the statement-timeout failure, the cause is not the delta plan: stop and ask an administrator to check the device CI table indexes and size, do not loop;
fallbacks that recur run after run mean the delta plan is slow, to be raised with the operator. A composite index `(agent_id COLLATE "C",
changed_at)` was measured by that review to take the worst page from 3.7 s to 44 ms, and it was built as
migration v6 (next subsection), REPLACING `device_ci_agent_id_c_idx`. The reason to replace and not add is that the
composite serves every query v4's index served (v4's key is its first column), so v4's index is a strict prefix:
kept, it costs about 56 MB per million rows and a write per update for nothing. (An earlier draft of this record
gave the runtime check's exact-key test as the reason; that check cannot influence the planner, and no measurement
with both indexes present was recorded.) The earlier claim in this record that a composite `(changed_at, agent_id)` index does not change the plan
choice was about a different key order and does not describe the built index.

**Migration v6 (2026-11-26): the composite keyset index.** v6, in one transaction, takes `ACCESS EXCLUSIVE` on `device_ci` first, drops any index named
`device_ci_agent_id_c_changed_idx`, builds it on `device_ci (agent_id COLLATE "C", changed_at)` and then drops v4's
`device_ci_agent_id_c_idx`. The drop-first order is deliberate (a 2026-11-26 external opinion): a bare `IF NOT
EXISTS` build would be skipped over a same-named index left invalid or differently defined by a cancelled hand
build, and the drop of v4's index would then leave no usable keyset index; a test runs v6 over such leftovers
(the lock comes first because a build that took `SHARE` and upgraded at the drop deadlocked against a read-then-write
session, reproduced on PostgreSQL 18.4; the drops are schema-qualified because the runner's `search_path` falls
through to `public`; a separate migration, not an edit of v5). The
planner can then test `changed_at` INSIDE the index (an `Index Cond:` line) where it used to test it on each heap row
(a `Filter:` line). A unit test pins that plan shape (`a clustered delta's terminal page tests changed_at inside the
keyset index, not row by row`).

Re-measured on PostgreSQL 18.4 (`postgres:18.4-bookworm`, one container), 1M synthetic rows of about 726 MB
(`agent_id` a 36-character uuid, 17 text columns), `EXPLAIN (ANALYZE)` of the keyset statement shape at limit 1001, second
run. A = v4's index plus `device_ci_changed_at_idx` (before v6); B = the composite plus `device_ci_changed_at_idx`
(what ships); C = the composite alone (not shipped, to show why the changed_at index stays).

| Case at 1M rows | A, before v6 | B, as shipped | C, composite only |
|---|---|---|---|
| Sparse, 0.1% scattered, first page | 5.1 ms | 5.0 ms | 27.8 ms |
| 2% clustered at the tail, first page | 11.0 ms | 22.6 ms | 22.5 ms |
| 3% clustered in the middle, first page | 15.5 ms | 12.5 ms | 12.5 ms |
| 5% clustered at the head, first page | 0.9 ms | 0.9 ms | 0.9 ms |
| 5% clustered at the head, terminal page | 262 ms | 22 ms | 22 ms |
| 5% scattered, first page | 7.8 ms | 2.0 ms | 2.1 ms |
| All rows (right after migration) | 1.0 ms | 1.0 ms | 1.0 ms |
| No filter (reference) | 1.0 ms | 0.9 ms | 0.9 ms |

The terminal-page row was repeated in a container capped at 700 MB of memory with PostgreSQL's default
`shared_buffers` (128 MB): A 268 ms, B 24 ms. Index sizes: v4's index 56 MB, the composite 65 MB (a net +9 MB when it
replaces v4's; the earlier "+65 MB" figure was the size of the composite, which is only paid in full if v4's index is
kept), `device_ci_changed_at_idx` 6.8 MB. The v6 swap (build the composite, drop v4's) took 0.58 s.

The first table above and this one come from different rigs, and the gap is systematic, not confined to the worst
case: the same pre-v6 shapes cost 92 ms (2% clustered at the tail), 91 ms (5% scattered), 7.5 ms (all rows) and
2.7 ms (no filter) in the first table against 11 ms, 7.8 ms, 1.0 ms and 1.0 ms here. The gate-3 performance review
(2026-11-26) found the cause: the correlation between the heap (insertion) order and the `agent_id` order. This
table's heap ended up correlated with `agent_id` order (a likely, untested mechanism: the `UPDATE` that assigned its
rank column rewrote every row in an `agent_id`-sorted join order), so the old plan's one heap fetch per non-matching
row hit neighbouring pages; a table whose rows are in registration order with random `agent_id`s (the real case: ids
are random identifiers) costs far more. On a 1M-row, 601 MB table in a
default-`shared_buffers` container, the 5%-at-the-head terminal page took 2,513 ms before v6 on a random heap and 321
ms on an ordered one, against 23 and 24 ms for the composite index; the 5% scattered first page took 79 ms against 3.3
ms (random) and 10.8 ms against 2.1 ms (ordered). So the realistic speed-up is about 100 times, not 12, the review's
3.6 to 3.8 s was most likely a random-heap measurement (2.5 s was reproduced on a random heap; the residual gap is
unexplained), and the 262 to 268 ms of this table's figures was most likely an ordered-heap one.
The composite index is insensitive to the heap layout (about 23 ms in both). The "11 ms to 23 ms regression" for the
2% clustered tail below appeared on this rig only; on the random-heap rig both layouts chose the `changed_at` index
and cost the same, so the planner's choice at the 2 to 3% boundary is unstable and the regression is not a stable
effect. None of the raw logs of any of these runs is retained (the figures above are the record, as for the review's).

After v6 the terminal page of a clustered delta is still a linear walk of the keyset index: the composite removes the
heap fetches, not the index walk. The performance review measured buffers touched growing with the table (about 8k at
1M, 17k at 2M, 37k at 4M entries) and the time at 22.5 ms at 1M, 98 ms at 2M and 178 ms at 4M, because the index no
longer fits in `shared_buffers` from about 2M rows. So 22 ms per million holds only in cache; beyond it, about 44 ms
per million on a warm operating-system cache and worse on cold disk, which puts the 5 s statement limit at about 100
million rows or fewer, still far beyond any plausible fleet. A delta that matches nothing uses
`device_ci_changed_at_idx` and takes 0.06 ms, so the steady-state poll is unaffected. The swap itself (timed on the earlier SHARE-first text, before the lock-first change; the idle figure is unaffected), measured under
eight concurrent writers (about 14k transactions a second), took about 1.9 s per million rows end to end, with the worst
writer stall 1.9 s; the idle figure is 0.58 s. Content-update cost against the pre-v6 indexes: about +4% WAL and
unchanged time for an update, +5 to 6% WAL and +5% time for an upsert that changes the hash, no HOT loss attributable to
v6 (`changed_at` was already indexed), and hash-skip and `last_seen`-only updates keep HOT eligibility.

What the first re-measure did not reproduce was the governance review's 3.6 to 3.8 s for the old plan's worst page: it
gave 262 to 268 ms for the same shape, and the performance review above traced the gap to heap order. Two small
differences are visible in the table and are small in absolute terms: the 2% clustered-tail first page moves from
11 ms to 23 ms on the ordered-heap rig (not on the random one), and C shows why `device_ci_changed_at_idx` stays (a
sparse delta without it is 28 ms instead of 5).

## Chaos run (2026-11-26)

Run against the final v6 text as a psql emulation of the migration runner (BEGIN, the per-store advisory lock, the
transaction-local `search_path`, the migration as one message, the stamp, COMMIT; sessions with the pool's
`lock_timeout` 10 s and `statement_timeout` 30 s) on throwaway PostgreSQL 18.4 containers, 1M rows (6M for the kill and
deadlock cases), not the real server or pool. Raw logs are not retained. All six scenarios met their criteria:

| Scenario | Observed |
|---|---|
| Long reader or slowed `pg_dump` at start | the migration fails at its lock timeout and rolls back completely (stamp 5, v4's index kept, no invalid index); a writer queued during the wait stalled and recovered the moment it failed; pooled `device_ci` requests fail at exactly 10 s (the pool's timeout is shorter than v6's 30 s); a second replica fails at the pool's 10 s on the advisory lock; the next start re-runs the migration in about 0.5 s |
| `kill -9` of the client mid-build | the backend finishes the whole message, then rolls back; locks held 2.2 s after the kill (grows with the table); v5 intact; `client_connection_check_interval` shortens it |
| Client cut after the last statement, before the commit | the session stays `idle in transaction` holding the exclusive and advisory locks (65 s or more observed; about 2 h 11 min of OS keepalive by calculation); restarts fail at 10 s; `pg_terminate_backend` leaves v5 intact and the next start re-runs the migration; `idle_in_transaction_session_timeout` bounds it |
| Deadlock against a read-then-write session | the final text never deadlocks (the writer jumps the queue in 0.56 ms; the migration waits for its commit); the rejected SHARE-first text deadlocked with the migration as the victim |
| Hand `CREATE INDEX CONCURRENTLY` in progress | blocks the migration's lock, which fails at its timeout and rolls back; after the build is cancelled a re-run drops the invalid index and rebuilds |
| Disk full | error 53100 (sort spill or extending a file), full rollback, reads and writes still served, a re-run converges once space is freed; with a small WAL ring on the same volume PostgreSQL itself crash-restarted twice and recovered |
| Composite missing, v4's index present (a restore) | plain pages and the first delta page about 0.6 ms; the terminal delta page 640 ms without the composite and 21 to 46 ms after the WARN's statement |

Findings, kept here as developer facts and not as an operator procedure: the orphaned-session case and its
bounds; the pool's 10 s failure behaviour while v6 waits (v6 keeps its 30 s wait by decision: a shorter one
gives up on a briefly busy table); the disk and WAL headroom; and that v6 does not remove an invalid
`device_ci_agent_id_c_idx_ccnew` left by a cancelled `REINDEX CONCURRENTLY`. Not shown by this emulation: the real C++
runner and pool, foreign-key child writes, a write load, and sizes beyond 6M rows (larger figures are extrapolations).

## Residuals

Each row is stated so a client, a reviewer and the owner can plan around it. A status of "Accepted by owner
2026-11-26" records the owner's ruling of that date; "Closed by the deployment contract" means the row describes a situation the hard-cutover contract excludes (fresh
database, one build), so no procedure is documented for it (for builds before the first production release only: the contract's 2026-12-05 amendment in `docs/user-manual/upgrading.md` requires the notes of any later release that allows an upgrade, a mixed window or a return to address each such row the move reaches); "Closed by PR 2 (#8842)" means the mitigation the row named has shipped in the second change of this pair and the row no longer describes an open gap; "design consequence" means the behaviour follows from a recorded
design decision and is stated, not waived; "Residual" rows are not waived either. The owner of every row is the
repository owner (FortitudeEtc); the issue column names where the work or the decision is tracked (#8833 is the
tracking issue for the whole change).

| Id | Residual | Mitigation | Status | Owner / issue |
|---|---|---|---|---|
| HWCI-DELTA-MARGIN-ESTIMATE | The 300 s margin is an estimate of how late a committed write can become visible to a walk that began earlier, not a bound. Three ways a row ends up below a watermark that was already handed out, so that a later delta misses it: (1) a transaction held open longer than the margin; (2) a long commit: an ingest transaction whose `COMMIT` is delayed past the margin (a network blackhole, with no `idle_in_transaction_session_timeout`); (3) the database clock stepped backward by more than the margin (an NTP step, a VM resume, or a failover to a skewed node), so new stamps land below watermarks already issued. A replica clock more than about 360 s behind the database clock can also `400` a value the server itself issued (the future check uses the replica clock, the watermark the database clock). | The documented backstop is a periodic full walk (weekly). The margin is a named constant, not a flag. Mitigations NOT built: (a) stamping `GREATEST(clock_timestamp(), max(changed_at))` for the clock-step case was examined on 2026-11-26 and REJECTED as a fix, so it is no longer a candidate: it lifts a new stamp only to the newest earlier STAMP, but a watermark is the clock minus 300 s at the moment a first page is served, so after any quiet stretch (no content change for more than 300 s, normal for a delta) the newest stamp is already below the watermark and the new stamp still lands under it; and after a forward clock excursion it pins every new stamp at the excursion's value until real time catches up. Closing the case with stamps alone needs a persisted high-water of the watermarks handed out, which puts a write on a read path. A second option the 2026-11-26 external opinion raised, NOT built and not tested: pair GREATEST stamping with a data-capped watermark, `LEAST(clock - 300, max(changed_at))`, so every issued watermark is at or below the current maximum stamp and every later stamp is at or above it, which covers the quiet-stretch case without a write on the read path. Its residuals, by analysis only: decommissioning the row that holds the maximum lowers the cap (closing that needs a one-row high-water written on the write path), a forward excursion pins stamps so the pinned rows are redelivered until real time catches up (at-least-once still holds), the newest second's rows are redelivered on every quiet delta, and it costs one index-end probe per content upsert and per first page. It changes the watermark value clients see, so it is a design item for the owner, not a small SQL edit. (b) a pre-`COMMIT` check that `clock - stamp` is still inside the margin for the long-commit case. Operators: run NTP on every replica and the database host. | Accepted by owner 2026-11-26 (the margin and the full-walk backstop stand) | #8840 (design and measurement of the data-capped watermark), #8833 |
| HWCI-DELTA-SCOPED-REFUSED | A scope-confined caller cannot use `changed_since` and is refused. A device entering a scope does not bump `changed_at`, and the delta cannot see it. | Use a global-read credential for a delta, or a full walk. A caller holding only group-scoped grants is refused even when its groups cover every device, because the scope is engaged either way. A scoped delta is a follow-up only if it can include scope-entry events. The refusal carries a remediation naming the credential it needs. | Design consequence | #8833 |
| HWCI-DELTA-LAST-SEEN-STALE | `ci.last_seen` moves on the daily sync that finds nothing new and `changed_at` does not, so a CMDB fed only by delta pulls holds a stale `last_seen` for an unchanged device. | Documented in the manual: read `last_seen` from a full walk or `?agent_id=` if it is used as a staleness signal. | Design consequence | #8833 |
| HWCI-DELTA-NO-REMOVALS | A delta has no removal signal: a decommissioned device simply stops appearing. Erasure: `changed_at` and its index live and die with the `device_ci` row, but a CMDB copy of the serial, MAC or UUID is NOT erased by a decommission without a signal to erase it. | Closed by PR 2: the removals feed (`GET /api/v1/inventory/removals`, MCP `list_device_removals`) serves tombstones holding `agent_id` and `removed_at` only (no serial, MAC or UUID; right to erasure), written unconditionally by the device-CI store's `delete_agent` so a device with software rows but no CI row also leaves a signal, kept 90 days under the clock-guarded retention rules (a guarded prune that Declines on a missing anchor, and a persisted `complete_since`, raised inside the prune's own transaction, that makes an older `removed_since` a terminal `400` instead of a silently incomplete answer), readable only with a global `Inventory:Read` grant (a scope-confined caller is refused), fail-closed audited as `inventory.devices.removals`. The consumer erases the hardware CI and the installed software it holds for each `agent_id` unless the device registered again after `removed_at`. Decisions and the residuals of the feed itself (DEVREM-*): `docs/security-reviews/device-removals-feed-2026-11.md`. | Closed by PR 2 (#8842) | #8842, #8833 |
| HWCI-DELTA-REPARSE | A build that changes how stored records are interpreted without changing `content_hash` would leave `changed_at` where it was. | Not applicable in a supported deployment: the hard-cutover contract (fresh database, every writer on one build) excludes a database that outlives a build, so no stored record is reinterpreted by a later one. The periodic full walk is the general backstop. | Closed by the deployment contract | #8833 |
| HWCI-DELTA-ENTER-SCOPE | The same mechanism as HWCI-DELTA-SCOPED-REFUSED seen from the data side: any consumer that filters by a scope it computes itself (a management group or a tag) and then uses a delta will miss a device that joined that scope without a content change. | Recompute the scope membership on a full walk, or filter after the pull. | Design consequence | #8833 |
| HWCI-DELTA-PLAN-FLIP | See "The slow case" above. The planner flips at roughly 2 to 3% density; any clustered delta of 3% or more on its first page, final page or a mid-walk gap is slow; the worst case (5% clustered at the head) took 3.6 to 3.8 s on its terminal page at 1M rows in the governance review, 2.5 s on a random-heap table and 0.26 to 0.32 s on a heap-ordered one in the later re-measures (the gap is heap order against `agent_id` order; see "Migration v6"), and breaches the 5 s statement limit at about 1.3M to 2M rows warm on a random heap, earlier cold. The `503` it produces is deterministic (the same `changed_since` hits the same page) and wedges the walk; it carries no `retry_after_ms` (#8839). | Client: fall back only for the statement-timeout failure (REST `503` / MCP `-32603` with no `retry_after_ms`, the statement-time-limit message): ONE full walk, at most once per walk and not on every scheduled run; every other hint (5000 store fault, 2000, 60000, an audit failure) is honoured and never triggers it; if the fallback also fails with the same error, stop and ask an administrator to check the device CI table indexes and size; recurring fallbacks mean the delta plan is slow, to be raised with the operator. Server: mitigated by migration v6, the composite `(agent_id COLLATE "C", changed_at)` index that replaces v4's (see "Migration v6": the measured clustered cases drop to 12 to 24 ms; net +9 MB at 1M rows). What remains: a missing or invalid keyset index (the server now warns at start), and the fact that the walk is still linear in the table (the composite removes the heap fetches, not the index walk; about 22 ms per million entries in cache on the re-measure rig and about 44 ms per million beyond the cache, so roughly 100 million rows to the limit). Built (#8839): a retry-hint cause discriminator, so the deterministic `503` no longer advises a retry. | Mitigated by migration v6 for the measured shapes and by #8839 for the retry hint; the remainder accepted by owner 2026-11-26 | #8839 (closed: retry hint for a deterministic statement timeout), #7952 (missing-index gauge), #8833 |
| HWCI-DELTA-MIXED-BUILDS | A build that does not maintain `changed_at` writing device-CI rows beside this one would leave a content update unstamped, and every later delta would miss it. | Not applicable in a supported deployment: the hard-cutover contract excludes mixed-build operation and a return to an earlier build, and no procedure for either is documented. | Closed by the deployment contract (owner ruling 2026-11-26: no enforcement planned) | #8833 |
| HWCI-DELTA-PITR-RESTORE | A point-in-time restore or a restore from backup leaves `changed_at` stamps older than watermarks that clients already hold, so a delta will not show a row whose stored state the restore rolled back. | A full walk after any restore. | Residual | #8833 |
| HWCI-DELTA-HASH-FLAPPING | An agent whose collector output changes nondeterministically (the content hash flaps) bumps `changed_at` on every full send, so that device is re-served on every delta. | Harmless to correctness (at-least-once), a cost only; fix the agent's nondeterminism. | Residual | #8833 |
| HWCI-DELTA-HOT-LOSS | A content update now rewrites an indexed column, so it loses the heap-only-tuple (HOT) update path: about +29% cost per content update, a figure from the governance round's performance review on PostgreSQL 18.4 (raw logs not retained, so it is a recorded measurement, not a reproducible one). The hash-skip path is untouched. Migration v6 does not change the index count (the composite replaces v4's, and `changed_at` already forced the non-HOT path), but its entries are 8 bytes wider: measured on 2026-11-26 as about +4% WAL and unchanged time for a content update and +5 to 6% WAL and +5% time for an upsert with a changed hash, with HOT eligibility unchanged for `last_seen`-only updates and unchanged-hash upserts. | Not mitigated; no owner acceptance recorded. | Accepted by owner 2026-11-26 | #8833 |
| HWCI-DELTA-V5-LOCK | The v5 `ALTER` takes `ACCESS EXCLUSIVE` held through the index build, and v6 takes `ACCESS EXCLUSIVE` first (no lock upgrade, so no upgrade deadlock); both wait up to 30 s and then fail, and the server refuses to start. On the empty table of a fresh deployment the lock is held for milliseconds. The pool's 10 s lock timeout also bounds a second replica waiting on the migration advisory lock (#8835). | The migrations are idempotent (a re-run drops and rebuilds). No operator procedure is documented for a populated table, because a supported deployment does not have one. | Residual | #8833; related #8834, #8835 |
| HWCI-DELTA-SCOPED-WALK-WATERMARK | A first page returns `next_changed_since` to any admitted caller, including a scope-confined one whose first page carries no `changed_since` (such a caller is refused only when it SENDS `changed_since`). A client that takes its first watermark from a scope-confined full walk holds a value that is correct as a clock reading but whose walk did not cover the whole fleet, so a later global delta started from it never delivers the devices that walk did not read. | Documented: run the first full walk under the SAME global credential that will run the deltas (the credential checklist in `rest-api.md`, the MCP tool description and `mcp.md`). Not built: refusing a watermark to a scope-confined caller (it would add a second scope branch to the first-page path). | Design consequence (LOW) | #8833 |
| HWCI-DELTA-THROW-NO-AUDIT | An exception that escapes the watermark provider (a `bad_alloc`-class throw is the only realistic one: the provider returns `nullopt` for every database failure) is not converted to the `503`/`kInternalError` answer. It reaches httplib's default handler as a bare `500` with no audit row and no A4 body. The bulk-read slot is freed by unwinding (an RAII member of the page held in the failed read), so nothing leaks. | Informational: not mitigated, no change planned. | Informational | #8833 |
| HWCI-DELTA-WATERMARK-OBSERVABILITY | A failed watermark read on a first page is indistinguishable from a failed page read in the audit row and in the `503` counters (both are a store failure with `retry_after_ms` 5000). | Not mitigated. The degrade is counted under `yuzu_inventory_read_degrade_total{source="device_ci"}` with the same `reason` labels a page read uses, so the counter does not tell the two apart either. | Residual | #8833 |
| HWCI-DELTA-AUDIT-NO-MARKER | A served delta page used to write the same `inventory.devices.ci` `success` row as a full page, so the audit trail could not tell a delta read from a full read. | Built (#8841): a page served for a request that carried `changed_since` (0 included) ends its `success` detail with ` delta=1`, after ` byte_capped=1`, on both transports and on the MCP generic row; a full page never carries it, and a refused delta writes no marker. Documented in `audit-log.md`. | Closed | #8841 |
| HWCI-DELTA-FIRST-PAGE-TIMING | A first page takes a second pool lease for the watermark read, so its worst-case bulk-read slot hold is longer than a cursor page's (REST about 80 s against about 62 s; MCP about 124 s against about 106 s), and the client timeout advice (at least about 90 s) covers the 80 s bound plus a typical authorization read but not a stalled authorization read. The figures are sums of source constants, not measurements, and exclude `BEGIN` and the `SET LOCAL` (uncapped by the 5 s statement cap, under the pool's 30 s default). | Documented in `rest-api.md` (client loop, step 5) and `server-admin.md` ("Slot hold time"). Not mitigated: no separate bound on `BEGIN`/`SET LOCAL`. | Residual | #8833 |
| HWCI-DELTA-INDEX-NO-WARN | The runtime check at open used to WARN only for v4's `device_ci_agent_id_c_idx`; nothing warned when `device_ci_changed_at_idx` was missing. A delta stays correct without it. | Closed on 2026-11-26: one generic check now covers both read indexes (the v6 keyset index and `device_ci_changed_at_idx`), judging name, validity, readiness, predicate and the exact printed key list, and each WARN names its own cost and the statement to run (unit tests for each way an index can be wrong). | Closed | n/a |
| HWCI-DELTA-CLOCK-DOMAINS | `changed_at` is stamped from the database clock, while `first_seen` and `last_seen` are stamped from the replica clock. The three are not comparable to better than the replica-to-database skew. | Documented; run NTP on every replica and the database host. | Residual | #8833 |

## Push-time record (2026-11-26)

Done at the push, in this order:

1. Owner rulings on the seven "Ruling needed" rows were given on 2026-11-26 and are recorded in the table above (two of them, MIXED-BUILDS and REPARSE, were later closed by the deployment contract, see the note above the table).
2. The tracking issue (#8833) and the follow-up issues were filed, one outcome each: #8834 (an orphaned migration backend
   and `idle_in_transaction_session_timeout`), #8835 (the runner's 10 s advisory-lock wall for a second replica), #8836 (the
   WARN recognising v4's leftover index), #8837 (a non-superuser way to test the invalid-index replacement), #8838 (the chaos
   runs repeated against the real server and pool; the psql emulation above passed, and what it cannot show is listed
   there), #8839 (a retry hint for a deterministic statement timeout, the waived A5 item; built), #8840 (the data-capped
   watermark), #8841 (a delta marker in the audit row; built) and #8842 (PR 2, the removals feed). The missing-index gauge
   or periodic re-check is tracked on the existing #7952, whose scope now covers both read indexes. The PR body uses no
   closing keyword.
3. The changelog fragment is `changelog.d/8833-hardware-ci-changed-since.added.md`.
4. The waived-A5 row is in `docs/agentic-first-principle.md` (surface `list_hardware_ci_records` and
   `GET /api/v1/hardware-ci`; waived item: the honest `retry_after_ms` on a deterministic statement-timeout error;
   issue #8839, closed by the cause discriminator).
5. The governance ledger fragment (`governance.d/0000-hwci-changed-since-v6.*.jsonl` with its Resource Ledger) ships in
   the PR, with every `deferred-to-issue` disposition filled in by superseding rows.

Deliberately closed rather than filed: a `pg_dump` holding the lock (a populated table only, outside the deployment contract), the
`pg_get_indexdef` print format changing (stable on 18.4 across C, ICU and tuned indexes; revisit on a PostgreSQL major
upgrade), the WARN remedy being a plain build (the WARN says so), index bloat after a mass content change
(autovacuum), the upgrade deadlock (removed by lock-first) and a restore without the composite (the WARN covers it).

PR 2 (the removals feed, #8842) is a separate change with its own record, `docs/security-reviews/device-removals-feed-2026-11.md`. Its migration is v7 of this store (earlier plan notes say v6; four tests index the migration list by position and use `size() >= 6`).

## Where to read more

Client recipe: `docs/user-manual/rest-api.md` (`GET /api/v1/hardware-ci`, "Delta sync"). MCP twin:
`docs/user-manual/mcp.md` (`list_hardware_ci_records`). Operator notes: `docs/user-manual/upgrading.md`.
The removals feed (the second change of the pair): `docs/security-reviews/device-removals-feed-2026-11.md`.
Concurrency, byte bound and their residuals: `docs/security-reviews/hardware-ci-bulk-read-bounds-2026-11.md`.
