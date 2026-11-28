# Device removals feed: design, data classification and residuals

**Date:** 2026-11-27
**Change:** `GET /api/v1/inventory/removals` and the MCP tool `list_device_removals` serve one tombstone per
decommissioned device (`agent_id` and `removed_at`), so an external CMDB can erase the hardware CI and the
installed software it holds for that device (PR 2 of 2; PR 1 is the `changed_since` delta filter, recorded in
`docs/security-reviews/hardware-ci-changed-since-2026-11.md`).
**Status:** recorded for the owner. Tracking issue #8842. The design was ruled on by the owner before
implementation (rulings listed under "Why"); the residuals below are recorded for the owner, none is waived by this record.
**Companion:** closes `HWCI-DELTA-NO-REMOVALS` of the record above.

## Why

A CMDB pulls the hardware CI (`GET /api/v1/hardware-ci`, delta via `changed_since`) and the installed software
(`GET /api/v1/inventory/software*`). A decommission (`DELETE /api/v1/sle/agents/{agent_id}`) deletes the device's rows in
ten stores and leaves no signal, so the CMDB keeps the device's serial number, MAC addresses, system UUID and its
software list. Those values are personal data on the same footing as the device identity (see the data classification
below), so a decommission that does not reach the consumer's copy is an erasure gap, not only a stale-data problem.

Owner rulings that bind this design:

1. A tombstone holds `agent_id` and `removed_at` only: no serial, MAC address or system UUID (right to erasure).
2. The route is `GET /api/v1/inventory/removals`, not `hardware-ci/removals`, and the MCP twin is
   `list_device_removals`: one feed covers hardware AND software, so the names say "device".
3. The software change feed watermark (#7766), the wide-scope skip (#7789) and tags are out of scope.
4. The schema is migration v7 of `device_inventory_store`, created when the store is first initialised on an empty
   database (the hard-cutover deployment contract, `docs/user-manual/upgrading.md` "Deployment contract").

## Data classification

| Field | Class | Why |
|---|---|---|
| `agent_id` | Device identifier | Already returned by every inventory read of the same credential. The default is a generated UUID, but `--agent-id` is operator-set (within a character set) and can embed a hostname, so treat it as personal data on the same footing as the device identity. It leaves the table only through the 90 day prune (`DEVREM-AGENT-ID-CLASS`). |
| `removed_at` | Operational timestamp | Epoch seconds from the database clock. States when a decommission was recorded. |
| (none) | n/a | No hostname, serial number, MAC address, system UUID or software list is stored in a tombstone, so the table is not a second copy of the erased data. |

The audit tier is the behavioural-PII tier all the same (verb `inventory.devices.removals`, fail-closed, one row per
served page, never listing device ids): a page ties a set of device identifiers to a decommission event, and the
fleet-wide reader of it is an actor an access review should be able to name. The server holds no hostname or serial for a
tombstone, so there is nothing further to redact.

## Design decisions

1. **A new append-only table `device_removal(seq, agent_id, removed_at)`** with `seq` a `BIGINT GENERATED ALWAYS AS
   IDENTITY` primary key and an index on `removed_at` (migration v7, frozen once written, pinned by a SHA-256 test like
   v4, v5 and v6). The same migration creates `retention_meta` and seeds the key `removals_complete_since` with the
   database clock at creation minus 300 s, once (`ON CONFLICT DO NOTHING`). The 300 s offset is the first-page
   watermark margin: a first page's `next_removed_since` (the database clock minus 300 s) is then never below the
   claim, and the claim does not slide. On a fresh database the table is empty when v7 runs.
2. **The tombstone is written unconditionally by `DeviceInventoryStore::delete_agent`**, in the one statement that
   deletes the `device_ci` row (a data-modifying CTE that always runs). A device with installed software but no
   `device_ci` row (an agent whose hardware section never arrived) still leaves a signal, which a tombstone conditional
   on the deleted row would not. Every existing refusal and the `bool` contract are unchanged (closed store, empty id,
   the collation write pause, lease timeout, SQL error): no change to `AgentDecommission`, its ten-store target list or
   its wiring. The tombstone and the row delete commit together or not at all.
3. **A retry appends another row for the same `agent_id`.** The decommission cascade is idempotent and re-issued on a
   partial failure, and each re-issue records one more tombstone. That is harmless by contract: the consumer's erase is
   idempotent and the feed is at-least-once. The table is not de-duplicated: the write is one unconditional statement with no
   conflict path, which keeps the decommission's failure behaviour unchanged.
4. **A tombstone does not block re-ingest.** A still-running agent repopulates its rows on its next report, and the
   tombstone stays. The consumer therefore erases unless the device registered again after `removed_at` (hardware
   `changed_at`, software `last_seen`). The feed makes no statement about the device after `removed_at`.
5. **No collation gate on the read, deliberately.** The device-CI collation gate (the routed-concern row for
   `device_inventory_store.*`, `agent_decommission.*` and `hardware_routes.*`) protects ordered reads of the text key
   `agent_id`. The removals read pages by `seq` (an integer) and by `removed_at` (an integer) and never orders by,
   compares or looks up `agent_id`, so a collation change cannot make it skip or duplicate a row, and it is not refused
   by the gate. The write is paused with the other device-CI writes while the gate reads Mismatch (the decommission is not
   attempted, so no tombstone is recorded until it is retried). This is the one device-store read that is deliberately
   ungated; see `DEVREM-NO-GATE` below.
6. **Keyset on an append-only identity `seq`.** `WHERE removed_at >= removed_since AND seq > after_seq ORDER BY seq`.
   Identity values are allocated before commit, so a transaction that took a lower `seq` can commit after a reader has
   already passed it. That late commit is bounded by the same 300 s margin `next_removed_since` uses (the database clock
   minus 300 s, taken from the same implementation as `next_changed_since`) and by the periodic full walk, which is the
   documented backstop. This is the same estimate as `HWCI-DELTA-MARGIN-ESTIMATE`, not a proof.
7. **Retention is a clock-guarded prune, and the completeness claim is raised INSIDE the guard's own transaction.**
   `run_retention_prune_removals` runs through the shared `pg::run_clock_guarded_prune`, a 90 day window (7,776,000 s),
   Decline on a missing anchor, at most 50,000 rows per pass, its own advisory lock and its own
   `removals_prune_{anchor,settled,facts}` keys in `retention_meta` (`docs/clock-guarded-retention.md`, adoption
   register). `removed_at` is authored from the database clock in the write statement, so the column and the cutoff share
   one clock domain. **Claim:** the shared helper gained one optional spec field, `after_delete_sql`, a compile-time
   constant statement that runs on the guard's own connection, in the same transaction, immediately after the capped
   delete succeeded, with `$1` bound to the cutoff the delete used. The removals prune sets it to an upsert that raises
   `retention_meta.removals_complete_since` to `GREATEST(existing, cutoff)`. If that statement fails, the whole pass
   fails (the delete is undone and the pass reports an error). It does not run on a declined pass, a pass skipped on
   the advisory lock, a pass with nothing expired or a failed one. The claim therefore only ever equals the seed (the creation time minus 300 s)
   or a cutoff that a committed deleting pass used (raised in that delete's own transaction with `GREATEST`, so it never moves earlier).
   The reader returns it as is, and it is never ahead of the deletes by a timing assumption. A young store's claim stays at the
   seed until the first deleting pass, which cannot happen before the store is about 90 days old.
   The other adopters of the helper leave the field empty and behave exactly as before. The claim is NOT immune to a step
   of the database clock: because it is a cutoff, a clock step that the guard accepts (or that its repeat drain later lets
   through) moves it, and the bands are stated in `DEVREM-CLOCK-STEP`. In every band the claim stays honest about the deletes
   that happened, so the failure is a refusal, never a short `200`. There is no read-time clamp, and none may be added: a
   clamp would serve short `200`s. A first page's `next_removed_since` (the clock minus 300 s) is far above the claim in the
   normal case, so no valid `removed_since` is lost.
8. **`complete_since` makes truncation visible.** A `removed_since` older than `removals_complete_since` is a terminal
   `400` and never a `200` that silently lacks removals. The remediation is ordered: keep `next_removed_since` from a
   first page requested with `removed_since` set to the current time, THEN run the full walks of the hardware CI and the
   installed software and reconcile, THEN continue from the kept value (a watermark taken after the walks would never
   deliver a removal that landed during them). `complete_since` is returned on every page. **Read order:** the scope
   refusal is the first statement of the read; then the page rows, then the watermark on a first page, and
   `complete_since` last, in the same bulk-read slot. If `removed_since` is below it at that point the rows are
   discarded and the too-old refusal is returned, so a prune that commits during the request is caught and the request
   is refused, never served short. A first page also reports `next_removed_since = max(watermark, complete_since)`, a
   belt-and-braces guarantee that the value a consumer keeps is never below the claim. The 90 days are a window for a
   consumer to resume in, not a retention of the personal data of the device (a tombstone holds none).
9. **Global read only.** `Inventory:Read` through `require_fleet_read`, and a scope-confined caller is refused. A removed
   device has left every group, so a scope cannot be applied to its tombstone, and a confined partial list would read as
   a complete one. The refusal names no device and no count. The REST outcome depends on the caller: a management-group
   caller gets the terminal `400` with a remediation; a service-scoped caller gets `403` when RBAC enforcement is off or
   the ITServiceOwner ceiling lacks `Inventory:Read`, and the terminal `400` (the scope refusal) when RBAC is on and the
   ceiling admits it. On MCP the tool is classed `ServiceScopeClass::denied` (the honest declaration: every service-scoped
   caller is refused, never a partial answer), so a service-scoped session is always refused there, and a
   management-group caller gets a terminal `-32602`. The confined refusal is decided after argument parsing and before
   any store read, so a request with bad arguments gets only the argument `400` and no `denied` row.
10. **Route name `inventory/removals`, not `hardware-ci/removals`.** The feed erases the installed software too, and a
    `hardware` name would invite a consumer to run a hardware-only erase and leave the software behind.
11. **Shared bulk-read slots.** The route takes a slot from the same per-replica pool as `GET /api/v1/hardware-ci`
    (`--hardware-ci-read-concurrency`); a busy refusal is the same `503` with `retry_after_ms` 2000 and writes no audit row.
12. **Fail-closed audit.** One `inventory.devices.removals` row per served page, written after the read; a page whose row
    does not persist is withheld (`503` + `Sec-Audit-Failed: true`). The MCP twin writes the generic
    `mcp.list_device_removals` row too and fails closed on either.
13. **Shape differences from the hardware CI feed.** A shared pager loop must tolerate two: `next_cursor` is JSON `null`
    on the last page (the hardware CI feed returns an empty string), and the audit-unavailable error text on the MCP twin
    uses a comma where the REST hardware CI text uses a dash. Do not copy the dash.

## Unchanged contract

`GET /api/v1/hardware-ci`, its cursor format (`h1`), its frozen keyset SQL and v4/v5/v6 indexes, the `changed_since`
filter and the `AgentDecommission` cascade (ten stores, `kCascadeStoreCount`) are untouched. The tombstone is an
additional write inside the existing device-CI store `delete_agent`.

## Residuals

Each row is stated so a client, a reviewer and the owner can plan around it. "Design consequence" means the behaviour
follows from a recorded decision and is stated, not waived; "Residual" rows are not waived either. The owner of every
row is the repository owner (FortitudeEtc); #8842 is the tracking issue for the whole change.

| Id | Residual | Mitigation | Status | Owner / issue |
|---|---|---|---|---|
| DEVREM-LATE-COMMIT | A tombstone whose transaction took an early `seq` and committed after a reader passed it (or after the watermark was handed out) is missed by that pull. The margin is an estimate, the same one as `HWCI-DELTA-MARGIN-ESTIMATE` (a transaction held open, a commit delayed past 300 s, or a database clock stepped backward). | `next_removed_since` is the database clock minus 300 s; the consumer pulls with `>=`, upserts idempotently, and runs the periodic full walk of the hardware CI and the installed software as the backstop. | Residual | #8842 |
| DEVREM-REREGISTER | A tombstone does not block re-ingest, so a decommission of a device whose agent keeps running is undone by its next report, while the feed still carries the tombstone. A consumer that erases on the tombstone alone would erase a live device. | The recipe compares `removed_at` with the device's later hardware `changed_at` or software `last_seen` and keeps the record when the device is newer. Stop the agent before decommissioning (the existing decommission guidance). | Design consequence | #8842 |
| DEVREM-REPEAT | A retry of a failed cascade records another tombstone for the same `agent_id`, so a device can appear more than once in the feed. | Delivery is at-least-once by contract; the erase is idempotent. No de-duplication is built (decision 3). | Design consequence | #8842 |
| DEVREM-HORIZON | A consumer whose `removed_since` is older than `complete_since` receives the terminal `400` and cannot learn the removals it missed from the feed. `complete_since` is never later than about 90 days back (except on a store younger than about 90 days, where it is the seed (the creation time minus 300 s)), so a consumer that pulls within 90 days is not refused (a longer gap may be served or refused: always act on the refusal). | The terminal `400` says so and names the remediation, in order: keep `next_removed_since` from a first page requested with `removed_since` set to the current time, run the full walks of the hardware CI and the installed software and reconcile, then continue from the kept value. The window is a constant of the prune pass, not a flag. | Design consequence | #8842 |
| DEVREM-NOT-DECOMMISSIONED | A device that stopped reporting but was never decommissioned has no tombstone, and a device decommissioned while the device-CI store was not configured, or while its write pause was on and never retried, has none either. The feed is a record of decommissions, not of absence. | Retire from absence only through your own process, confirm with `GET /api/v1/hardware-ci?agent_id=<id>`, and run the periodic full walk. | Design consequence | #8842 |
| DEVREM-GLOBAL-ONLY | A scope-confined (management group or service-scoped) consumer cannot use the feed at all. REST: a management-group caller gets the terminal `400`; a service-scoped caller gets `403` when RBAC enforcement is off or the ITServiceOwner ceiling lacks `Inventory:Read`, and the terminal `400` when RBAC is on and the ceiling admits it. MCP: the tool is classed `ServiceScopeClass::denied` and always refuses a service-scoped token (decision 9). | A credential with a fleet-wide `Inventory:Read` grant, the same as for a delta pull. A scoped feed is not built: a removed device has no group left to scope it by. | Design consequence | #8842 |
| DEVREM-PRUNE-NO-COUNTER | The prune pass has no counter yet (the same gap as the software change ledger, #4095), so a backlog shows only as repeated `clock_guarded_prune[device_inventory_store]` info lines. A prune that keeps failing stops deleting tombstones, and because the claim is raised in the same transaction as the delete it stops advancing too: the feed then over-delivers (older tombstones stay readable, the claim stays honest), never a short `200`. | The cap is 50,000 rows per pass and a tombstone is two integers and a short text; a decommission rate that outruns the cap is not expected. A follow-up for a prune outcome counter is filed at push time. | Residual | #8842, #4095 |
| DEVREM-SHARED-SLOTS | The removals pull and the hardware pull share the per-replica bulk-read slots, so one caller can hold every slot and starve the other feed. | The same recorded residual as `docs/security-reviews/hardware-ci-bulk-read-bounds-2026-11.md` (a per-principal limit is its follow-up). | Residual | #8842 |
| DEVREM-PRUNE-ORDER | The completeness claim must never say rows are gone that still exist, and must never lag behind deletes that committed. | The claim is raised inside the guard's own transaction, from the same cutoff the delete used (decision 7): the two stand or fall together, so there is no window between them and no timing margin to outlast. A declined, lock-skipped or empty pass changes neither. | Design consequence | #8842 |
| DEVREM-COMPLETE-SINCE-SEED | `removals_complete_since` is seeded with the database clock at creation minus 300 s when the store is first initialised, so on a new deployment the feed is complete from about that moment and a `removed_since` before it is refused. The claim stays at the seed until a retention pass first deletes expired tombstones, which cannot happen before the store is about 90 days old. If the database clock is ahead of the replica clocks at initialisation, the seed can be unreachable by a replica clock (a consumer on a replica time just before the seed is refused until real time passes it): the same class as `DEVREM-CLOCK-DOMAINS`. | Intended: no decommission can have been recorded before the table existed. The offset equals the first-page watermark margin, so a first page's `next_removed_since` is never below the claim and a watermark that was handed out is not refused later by a sliding claim. A consumer starts from a fresh `next_removed_since`. Run NTP on every replica and the database host. | Design consequence | #8842 |
| DEVREM-PARTIAL-CASCADE | The decommission cascade is ten stores, each its own transaction. If the device store succeeds while another store fails, the tombstone stands, a retry appends another, and a consumer that erased on the first tombstone and then re-walks the installed software before the retry can resurrect the rows that store still holds, until the retry removes them. In the other direction, a paused device store (collation write pause) writes NO tombstone while the software rows are already gone, so the feed is silent about that device until the DELETE is re-issued. The tombstone follows software erasure only because `software_inventory` is registered before `device_inventory` in the cascade's target order. | The order is pinned by a test (a comment there says why: the tombstone must follow software erasure); the retry is idempotent and the consumer's erase is idempotent; the periodic full walk is the backstop; the `sle.agent.decommission` `result=partial` audit rows list the devices to re-issue. | Residual | #8842 |
| DEVREM-FIRST-PAGE-COST | The cost of a first page grows with the size of the `device_removal` table when `removed_since` is far back. | Accepted bound: measured 276 to 620 ms at 5 million tombstones for a first page with `removed_since` 1 to 60 days back, about 8 times under the 5 s statement limit, and that table size is reached only near 40 to 50 million rows given the 90 day window and the 50,000 per pass cap. | Residual | #8842 |
| DEVREM-CLOCK-STEP | The claim moves with the cutoff of a deleting pass, so a step of the database clock can move it. Bands: (i) a forward step under one day is not flagged by the guard's big-step floor, and the claim moves by that step (ahead of the true now minus 90 days by less than one day): a consumer in that band gets the terminal `400` and re-baselines. (ii) A forward step of one day or more that is held for at least 2 hourly passes (at least 3 for a step over 90 days: a Step decline, then a Wipe decline, then the repeat drains) moves the claim by the FULL step. (iii) A step over 90 days that is then corrected backward leaves the claim in the FUTURE: `removed_since` set to the current time is refused as too old, and a watermark of `max(clock - 300 s, claim)` is refused as a future value, until real time passes the claim or an operator repairs the row. No short `200` ever results, because the claim is honest about the deletes that happened. | Run NTP on the database host (the same rule as `DEVREM-CLOCK-DOMAINS`). A refused consumer re-baselines (terminal `400`: keep a first page's `next_removed_since`, run the full walks, continue). There is no read-time clamp and none may be added: it would serve short `200`s. Operator repair after a clock anomaly (not a procedure for any build change; consumers then run full walks): `UPDATE device_inventory_store.retention_meta SET value = ((EXTRACT(EPOCH FROM now()))::bigint - 300)::text WHERE key = 'removals_complete_since'`. | Residual | #8842 |
| DEVREM-SHARED-BUSY-COUNTER | `yuzu_hardware_ci_read_busy_total` serves both feeds: a busy refusal of the removals route or tool is counted in the same series as the hardware one, with only the `surface` label (`rest` or `mcp`) to tell the transport apart, so an operator cannot tell from the counter which feed was refused. | Documented in `docs/user-manual/metrics.md`; the slot pool is shared by design, so one saturation signal is the honest one. A per-feed label is not built. | Residual | #8842 |
| DEVREM-UNBOUNDED-DELETE-IDS | Every `DELETE /api/v1/sle/agents/{id}` appends a tombstone, whether or not the device ever existed, so repeated DELETEs of arbitrary ids append tombstones. | Bounded by the id check in the decommission route, the 90 day prune and the 50,000 per pass delete cap; the caller needs the decommission permission. | Residual | #8842 |
| DEVREM-ID-BOUND | `DeviceInventoryStore::delete_agent` applies no bound of its own on the length or content of the `agent_id` it records; the tombstone is as large as the id it is given. | The route bounds the id before it reaches the store; no other caller of `delete_agent` is added by this change. | Design consequence | #8842 |
| DEVREM-NO-GATE | The removals read is the one device-store read that is deliberately not behind the device-CI collation gate, so it is served while the gate reads Mismatch. | It never orders, compares or looks up by `agent_id` (decision 5): it pages by `seq` and filters by `removed_at`, both integers, so a collation change cannot make it skip or duplicate a row. The frozen items of the routed-concern row are untouched. | Design consequence | #8842 |
| DEVREM-RESTORE | A database restore from backup reverts the tombstones and the claim together, and rewinds the identity sequence, so a saved cursor or watermark no longer matches the data and tombstones recorded after the backup are gone. Same class as `HWCI-DELTA-PITR-RESTORE`. | Operator rule: after ANY database restore, discard the saved cursor, restart from a fresh watermark (call the feed with `removed_since` set to the current time and keep that first page's `next_removed_since`) and run the full walks of the hardware CI and the installed software. | Residual | #8842 |
| DEVREM-CLOCK-DOMAINS | `removed_at` and the watermark are on the database clock, while software `last_seen` is the server receipt time on a replica, so the two domains differ by the replica's clock error. A replica more than about 360 s behind the database can refuse a watermark it issued (the same residual as the hardware delta). | Run NTP on every replica and the database host. A gap under 300 s between `removed_at` and `last_seen` is read as "keep and verify on the next full walk". | Residual | #8842 |
| DEVREM-AUDIT-SLOT-HOLD | The bulk-read slot is held through the audit write (as on the hardware CI route), so a stalled audit store pins the shared slots and starves both feeds. Worst case about 24 s per page in a degraded database. | The same recorded residual as the hardware CI route (`docs/security-reviews/hardware-ci-bulk-read-bounds-2026-11.md`); a request refused for want of a slot is the retryable `503` with `retry_after_ms` 2000, and the cap bounds how many pooled connections the held slots can pin. | Residual | #8842 |
| DEVREM-HAND-EDIT | A hand-edited, garbled or deleted `retention_meta` value for `removals_complete_since` or a prune key. A non-numeric value: the after-delete hook's `::bigint` cast fails every hourly pass and the pass rolls back (the delete, the anchor and the facts), so tombstones stop being deleted (the table grows) and reads degrade to `503`; this is visible in logs only (no counter, #4095). A missing claim row: reads degrade to `503` until a deleting pass re-creates it. | Reads degrade to `503` (never an empty `200`). Repair a non-numeric value or a missing row with the statement in `DEVREM-CLOCK-STEP` (for a missing row, `INSERT INTO device_inventory_store.retention_meta (key, value) VALUES ('removals_complete_since', ((EXTRACT(EPOCH FROM now()))::bigint - 300)::text)`); consumers then run full walks. | Residual | #8842 |
| DEVREM-GUARD-WIPE-LINGER | After 90 days with no decommission the shared wipe guard keeps declining until its repeat-fact drain, so expired tombstones can linger past 90 days. | Served results stay correct: the claim does not move while the pass declines, so the feed is complete from the stale claim and the older rows it still holds are real. | Residual | #8842 |
| DEVREM-AGENT-ID-CLASS | `agent_id` is the device identifier, and `--agent-id` is operator-set within a character set, so it can embed a hostname. | Treat it as personal data on the same footing as the device identity; it leaves the table only through the 90 day prune, and the audit rows never list it. | Residual | #8842 |
| DEVREM-CONSUMER-DUTY | The feed gives no per-consumer acknowledgement and cannot reach a copy outside Yuzu. A consumer past the 90 day horizon keeps its copy until its full walk, and erasing the CMDB copy is the consumer's duty as controller. A tombstone means the DEVICE store deleted, not that all ten cascade stores did. | The recipe applies the "registered again after `removed_at`" test (with `>=`, so a same-second registration keeps the row) to EVERY row of any later walk for a tombstoned `agent_id`, because a partial cascade can leave software rows that a walk before the operator's retry returns again. | Residual | #8842 |

## Where to read more

Client recipe and errors: `docs/user-manual/rest-api.md` (`GET /api/v1/inventory/removals`). MCP twin:
`docs/user-manual/mcp.md` (`list_device_removals`). Audit rows: `docs/user-manual/audit-log.md`
(`inventory.devices.removals`, `mcp.list_device_removals`). Retention: `docs/clock-guarded-retention.md` (the adoption
register row for the `device_inventory_store` removals prune) and `docs/ha-background-jobs.md`. The delta filter this
pairs with: `docs/security-reviews/hardware-ci-changed-since-2026-11.md`.
