# Device removals feed: design, data classification and residuals

**Date:** 2026-11-27
**Change:** `GET /api/v1/inventory/removals` and the MCP tool `list_device_removals` serve one tombstone per
decommissioned device (`agent_id` and `removed_at`), so an external CMDB can erase the hardware CI and the
installed software it holds for that device (PR 2 of 2; PR 1 is the `changed_since` delta filter, recorded in
`docs/security-reviews/hardware-ci-changed-since-2026-11.md`).
**Status:** recorded for the owner. Tracking issue #8842. The design was ruled on by the owner before
implementation (rulings listed under "Why"); the residuals below are recorded for the owner, none is waived by this record.
**Round 4 (2026-11-28, owner ruling):** the restore epoch (decision 14) and the defensive claim row (decision 15) were added
before the push, replacing two documented-only residuals with detection and repair code. The chaos-injection gate was skipped for this
round by the owner's decision (recorded here and in the resource ledger `governance.d/8842-inventory-removals.PTJ9gr.resource-ledger.md`).
**Round 5 (2026-11-28):** the claim regex now rejects a zero-padded value (`^[1-9][0-9]{9,17}$`, decision 15), the
epoch-mismatch text now says the re-baselining first page is sent WITHOUT the stale epoch (decision 14), the cannot-detect list gained two
cases (decision 14, `DEVREM-RESTORE`), and the operator residuals of the epoch read were added (`DEVREM-EPOCH-PRIVILEGE`,
`DEVREM-EPOCH-HERD`, `DEVREM-EPOCH-NO-COUNTER`, `DEVREM-GUARD-HOOK-SLOTS`, `DEVREM-EPOCH-TABLE-BOUND`). See "Gate record" at the end.
**Round 6 (2026-11-28, owner ruling):** the five restore classes the epoch cannot see now have an OPERATOR EPOCH BUMP: a documented SQL
statement the DBA runs after any restore, which stores a random nonce under `retention_meta` key `removals_epoch_nonce`, a fourth input of the
epoch (decision 14). It is manual by design in this change; a REST route or MCP tool for it is a separate follow-up with its own governance
(`DEVREM-EPOCH-BUMP-MANUAL`). `DEVREM-RESTORE` was rewritten: the residual is now "the operator forgets, and consumers that send no `epoch`".
**Round 7 (2026-11-28, adversarial review, owner ruling):** an external adversarial review (Kimi K2.7 in trusted-dynamic mode, Codex Sol at high
reasoning) found that the claim repair at the clock minus 300 s could sit below a tombstone a future-cutoff pass had already deleted
(CDX-P1-01, ruled blocking). The repair value is now the clock at the moment of the repair, the first page after a repair is a retryable `503` for
up to 300 s, and the operator statement uses `clock_timestamp()` and is paired with the epoch bump (decision 15(g), `DEVREM-REPAIR-WARMING`,
`DEVREM-CLOCK-STEP`, `DEVREM-CLOCK-STEP-STAMPS`). The other review findings were refuted or already recorded (see "Gate record"). The chaos-injection gate
was not run for this round (the owner's skip ruling of 2026-11-28 covered rounds 4 and 5; this round is put to the owner before the push).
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
5. (2026-11-28) A database restore from backup, and a hand-edited, garbled or missing `removals_complete_since` row, get CODE fixes
   before the PR is pushed: the restore epoch (decision 14) and the defensive claim row (decision 15). The architect reviewed the
   design; the detect and cannot-detect lists below are its record.

## Data classification

| Field | Class | Why |
|---|---|---|
| `agent_id` | Device identifier | Already returned by every inventory read of the same credential. The default is a generated UUID, but `--agent-id` is operator-set (within a character set) and can embed a hostname, so treat it as personal data on the same footing as the device identity. It leaves the table only through the 90 day prune (`DEVREM-AGENT-ID-CLASS`). |
| `removed_at` | Operational timestamp | Epoch seconds from the database clock. States when a decommission was recorded. |
| `epoch` | Opaque database token | `e1:` and the first 16 hex digits of a SHA-256 over the cluster's identifier, the WAL timeline and the removal table's identity, so it is a truncated digest and reveals none of its inputs. It is not personal data, is served on every page behind the same fleet-wide `Inventory:Read` gate as the tombstones, and is stored nowhere (computed per request). |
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
   delete succeeded, with `$1` bound to the cutoff the delete used. The removals prune sets it to a statement that raises
   `retention_meta.removals_complete_since` to `GREATEST(existing, cutoff)`. If that statement fails, the whole pass
   fails (the delete is undone and the pass reports an error). It does not run on a declined pass, a pass skipped on
   the advisory lock, a pass with nothing expired or a failed one, and its `GREATEST` counts a damaged stored value as 0 (a `CASE` on
   the regex `^[1-9][0-9]{9,17}$`, never an `OR`, because Postgres does not guarantee that an `OR` short-circuits). The regex means 10 to 18
   decimal digits with no leading zero, so a usable value is always at least 1,000,000,000 and a zero-padded value such as `0000000001` is
   damaged, not small. A USABLE claim therefore only
   ever equals the seed (the creation time minus 300 s), a cutoff that a committed deleting pass used (raised in that delete's own
   transaction with `GREATEST`, so it never moves earlier), or the repair value of decision 15 (the database clock at the moment of the repair).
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
   refusal is the first statement of the read; then the argument and cursor syntax, the bulk-read slot, the database epoch and
   its comparison (decision 14), the page rows, the watermark on a first page, and `complete_since` last, in the same bulk-read slot. If `removed_since` is below it at that point the rows are
   discarded and the too-old refusal is returned, so a prune that commits during the request is caught and the request
   is refused, never served short. The first page's `next_removed_since` is the database clock minus 300 s and is never below the claim; a
   first page that would be below the claim is refused as retryable (decision 15(g)). The 90 days are a window for a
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
14. **A restore epoch, computed per request, nothing stored (round 4).** Every 200 body carries `data.epoch`, `e1:` and 16 hex
    digits, from `DeviceInventoryStore::database_epoch()`:
    `SELECT 'e1:' || substr(encode(sha256(convert_to((SELECT system_identifier FROM pg_control_system())::text || ':' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8) || ':' || (to_regclass('device_inventory_store.device_removal')::oid)::text || ':' || coalesce((SELECT value FROM device_inventory_store.retention_meta WHERE key = 'removals_epoch_nonce'), ''), 'UTF8')), 'hex'), 1, 16)`.
    It names the cluster (`pg_control_system().system_identifier`), the WAL timeline (the first 8 hex digits of the current WAL file
    name, the leader elector's expression; on a standby the WAL function raises, which is a degrade), the removal table
    (`to_regclass(...)::oid`) and the operator nonce (round 6, below). The read stores nothing and there is no schema change: the nonce row lives in the
    existing `retention_meta` table and is ABSENT in the normal state (it reads as the empty string), so it adds no migration (the v7 text and its SHA-256 pin are untouched by it). A consumer stores `(next_removed_since, epoch)` together from
    the same first page and sends `epoch` (optional request parameter) on every pull; it is checked on EVERY request, cursor pages
    included, and a mismatch is a terminal `400` / MCP `-32602` (`ReadError::kEpochMismatch`, one message constant and one remediation constant shared by REST, MCP,
    OpenAPI, the docs and the tests). The text states the whole recovery, including the part a worker that follows only the machine text would
    otherwise get wrong: the re-baselining first page is requested WITHOUT the stale `epoch` (a stale value is refused again, so a worker that
    kept sending it would loop on terminal `400`s). Message: `database epoch changed (restore or failover): request a first page with removed_since set to the current time and no epoch parameter, keep its next_removed_since and epoch, then run the full walks of GET /api/v1/hardware-ci and of the installed-software inventory, reconcile, and continue from the kept values`. Remediation: `request a first page with removed_since set to the current time and no epoch parameter, keep its next_removed_since and epoch, then run full walks of the hardware CI and the installed software, reconcile your copy, and continue pulling removals from the kept values`. The MCP tool description and the `epoch` input-schema description say: omit `epoch` on the re-baselining first page, then send the new one on every pull. The cursor payload also binds the epoch (`{after_seq, epoch}`), so a cursor minted under one epoch
    and presented under another is the SAME epoch refusal (not "invalid cursor"), which protects a consumer that sends no `epoch` from
    a mid-walk sequence rewind. The epoch is not folded into `next_removed_since` (an integer contract shared with the hardware delta).
    The epoch read sits after the slot and before the rows, so a mismatch discards nothing; an unwired or failing provider is the
    degraded `503`. `pg_postmaster_start_time` was rejected: it changes on every routine restart. **Detected** (the epoch changes): a
    point-in-time or base-backup restore promoted onto a new timeline; a `pg_dump` and `pg_restore` into a new cluster (new cluster
    identity) or into the same cluster (new table identity); a failover to a standby (new timeline); the promotion of a logical
    replica (detected through its different `system_identifier`, not through the timeline). **Not detected** (the epoch is unchanged and the
    feed goes on answering `200`): (1) a file-system or virtual-machine snapshot of a stopped primary that is reverted; (2) a base backup
    restored without a recovery signal file (crash recovery on the same timeline); (3) a data-only restore into the same table; (4) two
    promotions that land on the SAME timeline number from the same base backup (a restore re-run from the same backup, an archive that lacks
    the earlier timeline history file, diverged clones or a split-brain promotion): the cluster identifier, the timeline and the table
    identity are all equal, so the epoch repeats while the data differs; (5) `TRUNCATE ... RESTART IDENTITY` on the removal table (the table
    identity is unchanged and the sequence rewinds). These five are NOT detected automatically; the operator closes them with the epoch bump
    below, and until the operator runs it they are covered only by the generic "full walk after any restore" backstop and by the operator
    telling every consumer to re-baseline. **Unverified caveat:** a managed PostgreSQL provider that uses storage-level replication may keep
    the timeline across a failover, in which case a failover on that provider would not change the epoch; this was not verified against any
    provider, so a deployment on one should treat a failover as class (4), run the bump and tell its consumers. **False positive by design:** a failover is a new timeline whether or not it lost anything, so
    it costs every consumer that sends `epoch` one re-baseline; if asynchronous replication lost recent tombstones the refusal is a true
    positive. A consumer that sends no `epoch` is documented UNPROTECTED against a restore (only its cursors are bound).
    **Operator epoch bump (round 6, owner ruling 2026-11-28).** The nonce is the text of `device_inventory_store.retention_meta` key
    `removals_epoch_nonce`, mixed into the digest after the table oid (`... || ':' || coalesce((SELECT value ... WHERE key =
    'removals_epoch_nonce'), '')`); an absent row is the empty string, so a deployment that never bumps has a well-formed epoch with nothing
    seeded. The documented statement, run by the DBA as the table owner on the primary after a restore, is exactly:
    `INSERT INTO device_inventory_store.retention_meta (key, value) VALUES ('removals_epoch_nonce', gen_random_uuid()::text) ON CONFLICT (key) DO UPDATE SET value = excluded.value;`
    It is a DOCUMENTED SQL statement, not an API: no REST route, no MCP tool and no server flag (a route or tool is a separate follow-up PR with
    its own governance). Why RANDOM and not a counter: a restore that reverts an earlier bump puts the earlier nonce back, and the next counter
    value could equal one a consumer already holds, so that bump would change nothing for it; a random UUID (122 bits) never repeats an earlier
    one, so a bump after a restore always differs from every value any consumer could have seen. Running it twice gives two different epochs and
    leaves one row. It needs no server restart (the epoch is computed per request, on every replica). It is safe to run when unsure: the cost is
    one re-baseline per consumer. The prune and the every-pass repair touch only `removals_complete_since` and the `removals_prune_*` rows and never
    this row (tested); a DELETE of the nonce row returns the epoch to the empty-nonce value a consumer may already hold, so the runbook says to
    re-run the statement instead. The runbook is `docs/user-manual/server-admin.md` "Device removals feed: operator epoch bump after a restore".
15. **A defensive claim row (round 4).** (a) The hook SQL tolerates a garbled stored value: `GREATEST(CASE WHEN retention_meta.value ~
    '^[1-9][0-9]{9,17}$' THEN retention_meta.value::bigint ELSE 0 END, excluded.value::bigint)::text` (a `CASE`, never an `OR`). (b) The shared
    helper gained a second optional spec field, `every_pass_sql` (default empty: the five other adopters are unchanged), a compile-time
    constant command run INSIDE the guard's transaction under the advisory lock, AFTER the anomaly decision (a declined pass never
    repairs; a lock-skipped pass never repairs) and BEFORE the nothing-expired return (a pass with nothing to delete still repairs),
    with `$1` = the pass's `now_unit`; it must return `PGRES_COMMAND_OK` or the whole pass is undone. Order inside a pass: repair, delete,
    `after_delete_sql`. The removals value is one `MERGE INTO device_inventory_store.retention_meta AS t USING (SELECT 'removals_complete_since'::text AS key, GREATEST($1::bigint, EXTRACT(EPOCH FROM clock_timestamp())::bigint)::text AS value) AS src ON t.key = src.key WHEN MATCHED AND t.value !~ '^[1-9][0-9]{9,17}$' THEN UPDATE SET value = src.value WHEN NOT MATCHED THEN INSERT (key, value) VALUES (src.key, src.value)`:
    it sets the claim to the database clock at the moment of the statement (`clock_timestamp()`, floored at the pass's own reading `$1`) only when the stored row is missing or does not match the regex (which also covers every value
    below epoch second 1,000,000,000 (September 2001), zero-padded ones such as `0000000001` included), leaving a usable row untouched; a pass whose
    statement changed a row logs a WARN (`clock_guarded_prune[<store>]: every-pass statement changed N row(s)`) after the commit. (c) The
    reader returns NULL for a damaged value through the same regex (a degrade, never a guess, and no SQL error in the log). A damaged row
    therefore heals on the next pass that is not declined (normally within an hour); consumers whose watermark is older than the repaired
    claim are refused as too old and re-baseline: the honest outcome. (d) **The hook `CASE` is defence in depth, and only the lexical test pins it.**
    The every-pass repair runs first in the same transaction and replaces a damaged value before the delete and the hook run, so on a pass
    that reaches the hook the stored value is already usable and the `CASE` never sees a garbled one. No behavioural test can tell the hook
    with the `CASE` from the hook without it (deleting the `CASE` keeps every behavioural test green); the test file's lexical pin
    (`test_hw_ci_detail_wiring_lexical.cpp`) is what keeps it. It stays because a future change that reorders the statements, or a second
    writer of the row, must not turn a damaged value into a failed pass. (e) **The same regex in all four places** (the hook `CASE`, the repair,
    the reader and the lexical pins): a digits-only pattern such as `^[0-9]{10,18}$` would accept a zero-padded claim like `0000000000` or `0000000001`,
    so the repair would skip it and the reader would serve 0 or 1 as the bound, a short `200` until the next deleting pass; `^[1-9][0-9]{9,17}$`
    closes that. (f) After
    a repair the claim sits at the database clock of the repairing pass until the 90-day cutoff overtakes it (about 90 days): only a consumer whose watermark
    predates the repair is refused and re-baselines. A stale-low VALID claim (a usable value far in the past) is not repaired and self-heals only
    at the next deleting pass. (g) **The repair value is the clock at the moment of the repair, never the clock minus 300 s, and the first page then waits** (adversarial review
    2026-11-28: CDX-P1-01 ruled blocking, with the follow-on findings of the governance re-run, ruled by the owner). A claim the repair LOWERS must not sit
    below the `removed_at` of a tombstone a committed pass deleted. A pass that deleted with a future cutoff (`DEVREM-CLOCK-STEP`) deleted
    tombstones written before the repair runs, and on a clock that has not stepped backward their `removed_at` is not later than the clock when the
    repair statement runs (the stamp and the repair value are both `EXTRACT(EPOCH FROM clock_timestamp())::bigint`, the same rounding, so the
    repair value is never below a stamp written earlier). Three consequences, each deliberate. (1) The statement uses `clock_timestamp()`, never
    `now()`: inside a transaction that was open before a tombstone was stamped, `now()` is the transaction START and lands below that stamp
    (run it as its own autocommit statement; the automatic repair is floored at its own `clock_timestamp()` for the same reason). (2) The claim is
    now the clock, so for 300 s after a repair the first-page watermark (the clock minus 300 s) is below the claim. A first page is therefore
    REFUSED as retryable (`kClaimWarming`: a `503` with `Retry-After` of the seconds until the claim is 300 s old, no domain audit row) instead of
    being served with the claim as its watermark: that would shrink the 300 s late-commit margin to the time since the repair, and a decommission
    stamped just before the repair and committed just after it (a lock wait of a few seconds is enough) would never be served to a consumer that
    re-baselined in the gap. After the wait the watermark is the clock term again and the full margin applies. A cursor page is never affected.
    (3) A consumer that follows the re-baseline recipe (a first page with `removed_since` set to its current time) is refused as too old for the
    seconds in which its clock is behind the repair value, then asked to retry for up to 300 s, then served. The premise of (1) is a clock that did not
    step backward since the tombstones were written: tombstones stamped under a forward clock step held longer than the retention window and
    then corrected can have a `removed_at` above the corrected clock, so the operator repair after such an anomaly is paired with the epoch
    bump (`DEVREM-CLOCK-STEP`), which makes consumers that send their `epoch` re-baseline.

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
| DEVREM-LATE-COMMIT | A tombstone whose transaction took an early `seq` and committed after a reader passed it (or after the watermark was handed out) is missed by that pull. The margin is an estimate, the same one as `HWCI-DELTA-MARGIN-ESTIMATE` (a transaction held open, a commit delayed past 300 s, or a database clock stepped backward). | `next_removed_since` is the database clock minus 300 s; the consumer pulls with `>=`, upserts idempotently, and runs the periodic full walk of the hardware CI and the installed software as the backstop. After a repair of the claim, the first page waits until the claim is 300 s old so the margin is not shortened (DEVREM-REPAIR-WARMING). | Residual | #8842 |
| DEVREM-REPAIR-WARMING | After a repair of the claim (the automatic repair of a missing or garbled row, or the operator statement of `DEVREM-CLOCK-STEP`) the claim is the database clock, so for 300 s a first page's watermark (the clock minus 300 s) is below it and a first page answers the retryable refusal (REST `503` with `Retry-After`, MCP a retryable error with `retry_after_ms`; REST writes no audit row, MCP writes only the generic per-call row `mcp.list_device_removals` with outcome `failure` and neither writes the domain row, like a too-old refusal; not counted in the busy metric). Every consumer whose kept watermark predates the repair is first refused as too old (terminal `400`) and re-baselines, so all consumers re-baseline together and then wait together, on the shared bulk-read slots (the same herd class as `DEVREM-EPOCH-HERD`). Every consumer is given the same hint with no jitter, so they all retry together. A consumer whose clock is behind the repair value gets the terminal `400` for as many seconds as its lag (and one that sends `removed_since` equal to its clock can be refused as too old for up to about 1.5 s because of second rounding) before it reaches the retryable refusal. A refused first-page poll still reads up to 1,001 rows before it is refused (the page rows are read first, the claim last), bounded by the shared bulk-read slot cap and wait, and a very frequent poller can slow hardware-ci bulk reads for the window. The refusal has no dedicated counter and no log line (a follow-up issue is filed at the push), and a load balancer with passive health ejection could eject a replica that serves the refusal for minutes (speculative, not observed). | The wait is what keeps the 300 s late-commit margin: serving the first page with the claim as its watermark would shrink the margin to the time since the repair, and a decommission stamped just before the repair and committed just after it would be missed (reproduced on a throwaway PostgreSQL in the adversarial review of 2026-11-28); the owner ruled on 2026-11-28 to close it in code with the retryable refusal. A consumer that follows the recipe (keep the first page's `next_removed_since`, then run the full walks) loses nothing by waiting. | Design consequence | #8842 |
| DEVREM-CLOCK-STEP-STAMPS | The repair of decision 15(g) is sound on a clock that did not step backward since the tombstones were written. After a forward step held longer than the retention window (about 90 days) and then corrected, the tombstones written during the step carry a `removed_at` above the corrected clock; some can be deleted by the passes of the excursion, and a repair to the corrected clock is below them. No consumer harm was derived: consumers are refused while the claim is in the future and re-baseline after the repair, and the repair is paired with the epoch bump so consumers that send their `epoch` are refused. | The documented repair includes the epoch bump (`DEVREM-CLOCK-STEP`); NTP on the database host (`DEVREM-CLOCK-DOMAINS`); a code guard for a claim ahead of the clock is a follow-up. | Residual | #8842 |
| DEVREM-REREGISTER | A tombstone does not block re-ingest, so a decommission of a device whose agent keeps running is undone by its next report, while the feed still carries the tombstone. A consumer that erases on the tombstone alone would erase a live device. | The recipe compares `removed_at` with the device's later hardware `changed_at` or software `last_seen` and keeps the record when the device is newer. Stop the agent before decommissioning (the existing decommission guidance). | Design consequence | #8842 |
| DEVREM-REPEAT | A retry of a failed cascade records another tombstone for the same `agent_id`, so a device can appear more than once in the feed. | Delivery is at-least-once by contract; the erase is idempotent. No de-duplication is built (decision 3). | Design consequence | #8842 |
| DEVREM-HORIZON | A consumer whose `removed_since` is older than `complete_since` receives the terminal `400` and cannot learn the removals it missed from the feed. `complete_since` is never later than about 90 days back (except on a store younger than about 90 days, where it is the seed (the creation time minus 300 s), and after a repair, where it is the database clock of the repair until the 90 day cutoff overtakes it, about 90 days), so a consumer that pulls within 90 days is not refused, except that a repair of the claim refuses every consumer whose kept watermark predates it (a longer gap may be served or refused: always act on the refusal). | The terminal `400` says so and names the remediation, in order: keep `next_removed_since` from a first page requested with `removed_since` set to the current time, run the full walks of the hardware CI and the installed software and reconcile, then continue from the kept value. The window is a constant of the prune pass, not a flag. | Design consequence | #8842 |
| DEVREM-NOT-DECOMMISSIONED | A device that stopped reporting but was never decommissioned has no tombstone, and a device decommissioned while the device-CI store was not configured, or while its write pause was on and never retried, has none either. The feed is a record of decommissions, not of absence. | Retire from absence only through your own process, confirm with `GET /api/v1/hardware-ci?agent_id=<id>`, and run the periodic full walk. | Design consequence | #8842 |
| DEVREM-GLOBAL-ONLY | A scope-confined (management group or service-scoped) consumer cannot use the feed at all. REST: a management-group caller gets the terminal `400`; a service-scoped caller gets `403` when RBAC enforcement is off or the ITServiceOwner ceiling lacks `Inventory:Read`, and the terminal `400` when RBAC is on and the ceiling admits it. MCP: the tool is classed `ServiceScopeClass::denied` and always refuses a service-scoped token (decision 9). | A credential with a fleet-wide `Inventory:Read` grant, the same as for a delta pull. A scoped feed is not built: a removed device has no group left to scope it by. | Design consequence | #8842 |
| DEVREM-PRUNE-NO-COUNTER | The prune pass has no counter yet (the same gap as the software change ledger, #4095), so a backlog shows only as repeated `clock_guarded_prune[device_inventory_store]` info lines. A prune that keeps failing stops deleting tombstones, and because the claim is raised in the same transaction as the delete it stops advancing too: the feed then over-delivers (older tombstones stay readable, the claim stays honest), never a short `200`. | The cap is 50,000 rows per pass and a tombstone is two integers and a short text; a decommission rate that outruns the cap is not expected. A follow-up for a prune outcome counter is filed at push time. | Residual | #8842, #4095 |
| DEVREM-SHARED-SLOTS | The removals pull and the hardware pull share the per-replica bulk-read slots, so one caller can hold every slot and starve the other feed. | The same recorded residual as `docs/security-reviews/hardware-ci-bulk-read-bounds-2026-11.md` (a per-principal limit is its follow-up). | Residual | #8842 |
| DEVREM-PRUNE-ORDER | The completeness claim must never say rows are gone that still exist, and must never lag behind deletes that committed. | The claim is raised inside the guard's own transaction, from the same cutoff the delete used (decision 7): the two stand or fall together, so there is no window between them and no timing margin to outlast. A declined or lock-skipped pass changes neither, and a pass with nothing expired raises nothing (it can only repair a damaged row, decision 15). | Design consequence | #8842 |
| DEVREM-COMPLETE-SINCE-SEED | `removals_complete_since` is seeded with the database clock at creation minus 300 s when the store is first initialised, so on a new deployment the feed is complete from about that moment and a `removed_since` before it is refused. The claim stays at the seed until a retention pass first deletes expired tombstones, which cannot happen before the store is about 90 days old. If the database clock is ahead of the replica clocks at initialisation, the seed can be unreachable by a replica clock (a consumer on a replica time just before the seed is refused until real time passes it): the same class as `DEVREM-CLOCK-DOMAINS`. | Intended: no decommission can have been recorded before the table existed. The offset equals the first-page watermark margin, so a first page's `next_removed_since` is never below the claim and a watermark that was handed out is not refused later by a sliding claim. A consumer starts from a fresh `next_removed_since`. Run NTP on every replica and the database host. | Design consequence | #8842 |
| DEVREM-PARTIAL-CASCADE | The decommission cascade is ten stores, each its own transaction. If the device store succeeds while another store fails, the tombstone stands, a retry appends another, and a consumer that erased on the first tombstone and then re-walks the installed software before the retry can resurrect the rows that store still holds, until the retry removes them. In the other direction, a paused device store (collation write pause) writes NO tombstone while the software rows are already gone, so the feed is silent about that device until the DELETE is re-issued. The tombstone follows software erasure only because `software_inventory` is registered before `device_inventory` in the cascade's target order. | The order is pinned by a test (a comment there says why: the tombstone must follow software erasure); the retry is idempotent and the consumer's erase is idempotent; the periodic full walk is the backstop; the `sle.agent.decommission` `result=partial` audit rows list the devices to re-issue. | Residual | #8842 |
| DEVREM-FIRST-PAGE-COST | The cost of a first page grows with the size of the `device_removal` table when `removed_since` is far back. | Accepted bound: measured 276 to 620 ms at 5 million tombstones for a first page with `removed_since` 1 to 60 days back, about 8 times under the 5 s statement limit, and that table size is reached only near 40 to 50 million rows given the 90 day window and the 50,000 per pass cap. | Residual | #8842 |
| DEVREM-CLOCK-STEP | The claim moves with the cutoff of a deleting pass, so a step of the database clock can move it. Bands: (i) a forward step under one day is not flagged by the guard's big-step floor, and the claim moves by that step (ahead of the true now minus 90 days by less than one day): a consumer in that band gets the terminal `400` and re-baselines. (ii) A forward step of one day or more that is held for at least 2 hourly passes (at least 3 for a step over 90 days: a Step decline, then a Wipe decline, then the repeat drains) moves the claim by the FULL step. (iii) A step over 90 days that is then corrected backward leaves the claim in the FUTURE: `removed_since` set to the current time is refused as too old, until real time passes the claim or an operator repairs the row. No short `200` results from the claim itself, because it is honest about the deletes that happened. | Run NTP on the database host (the same rule as `DEVREM-CLOCK-DOMAINS`). A refused consumer re-baselines (terminal `400`: keep a first page's `next_removed_since`, run the full walks, continue). There is no read-time clamp and none may be added: it would serve short `200`s. Operator repair after a clock anomaly, run only after the database clock is corrected, as its own autocommit statement (not a procedure for any build change; consumers then run full walks): `UPDATE device_inventory_store.retention_meta SET value = (EXTRACT(EPOCH FROM clock_timestamp()))::bigint::text WHERE key = 'removals_complete_since'`, expecting `UPDATE 1` (`UPDATE 0` means the row is missing: the next pass restores it), then the epoch bump of `docs/user-manual/server-admin.md` ("Device removals feed: operator epoch bump after a restore"), so consumers that send their `epoch` re-baseline. The value is the clock at that moment, not the clock minus 300 s and not `now()` (decision 15(g)): a tombstone a future-clock pass deleted was written before the repair runs, so a claim at the clock is not below its `removed_at`, while a value 300 s lower can be, and a first page taken in that interval would be served a short `200`. After the repair the first page is retryable for up to 300 s (`DEVREM-REPAIR-WARMING`). The statement writes no Yuzu audit row and no log line (only the database's own statement log); it leaves a manual write to an integrity claim that the operator's change record must carry. The statement is unguarded: run on a healthy claim it only forces every consumer to re-baseline. "No short `200` ever results" holds for a claim written by a pass, the automatic repair or this statement on a clock that did not step backward since the tombstones were written; a hand edit to another plausible number is not detected (`DEVREM-HAND-EDIT`). The automatic every-pass repair (decision 15) does NOT fix this: a future claim is a usable number, so it is left untouched. | Residual | #8842 |
| DEVREM-SHARED-BUSY-COUNTER | `yuzu_hardware_ci_read_busy_total` serves both feeds: a busy refusal of the removals route or tool is counted in the same series as the hardware one, with only the `surface` label (`rest` or `mcp`) to tell the transport apart, so an operator cannot tell from the counter which feed was refused. | Documented in `docs/user-manual/metrics.md`; the slot pool is shared by design, so one saturation signal is the honest one. A per-feed label is not built. | Residual | #8842 |
| DEVREM-UNBOUNDED-DELETE-IDS | Every `DELETE /api/v1/sle/agents/{id}` appends a tombstone, whether or not the device ever existed, so repeated DELETEs of arbitrary ids append tombstones. | Bounded by the id check in the decommission route, the 90 day prune and the 50,000 per pass delete cap; the caller needs the decommission permission. | Residual | #8842 |
| DEVREM-ID-BOUND | `DeviceInventoryStore::delete_agent` applies no bound of its own on the length or content of the `agent_id` it records; the tombstone is as large as the id it is given. | The route bounds the id before it reaches the store; no other caller of `delete_agent` is added by this change. | Design consequence | #8842 |
| DEVREM-NO-GATE | The removals read is the one device-store read that is deliberately not behind the device-CI collation gate, so it is served while the gate reads Mismatch. | It never orders, compares or looks up by `agent_id` (decision 5): it pages by `seq` and filters by `removed_at`, both integers, so a collation change cannot make it skip or duplicate a row. The frozen items of the routed-concern row are untouched. | Design consequence | #8842 |
| DEVREM-RESTORE | A database restore reverts the tombstones and the claim together and rewinds the identity sequence, so a kept watermark or cursor no longer matches the data and tombstones recorded after the backup are gone. Same class as `HWCI-DELTA-PITR-RESTORE`, which stays a documented residual for the hardware delta. For THIS feed the restore classes below are DETECTED automatically when the consumer sends `epoch` (decision 14): a point-in-time or base-backup restore promoted onto a new timeline, a `pg_dump` and `pg_restore` into a new cluster or into the same cluster (a new table), a failover to a standby, the promotion of a logical replica. Five classes are NOT seen by the epoch on its own: (1) a file-system or virtual-machine snapshot of a stopped primary that is reverted; (2) a base backup restored without a recovery signal file (crash recovery on the same timeline); (3) a data-only restore into the same table; (4) two promotions that land on the SAME timeline number from the same base backup (a restore re-run from the same backup, an archive that lacks the earlier timeline history file, diverged clones or a split-brain promotion), where the cluster identifier, the timeline and the table identity are all equal while the data differs; (5) `TRUNCATE ... RESTART IDENTITY` on the removal table (the epoch is unchanged and the sequence rewinds). Since round 6 those five are COVERED when the operator runs the documented epoch bump after the restore (decision 14, `DEVREM-EPOCH-BUMP-MANUAL`): the nonce changes the epoch, so every consumer that sends `epoch` is refused and re-baselines. The residual is that the operator forgets (or does not know a restore of one of those kinds happened): the feed then goes on answering `200`, and only the generic "full walk after any restore" backstop covers it. A managed PostgreSQL provider with storage-level replication may keep the timeline across a failover; that was not verified, so on such a provider treat a failover as class (4) and run the bump. A consumer that sends no `epoch` is unprotected against every class, bump or not (only its cursors are bound to the epoch). | A consumer that sends `epoch` is refused with the terminal `400` and re-baselines: a first page requested with `removed_since` set to the current time and WITHOUT the stale `epoch` (the refusal text says so), keep both values, run the full walks of the hardware CI and the installed software, reconcile, continue. For the five classes the operator runs the documented statement (the runbook in `docs/user-manual/server-admin.md`); without it the operator must tell every consumer to re-baseline (the feed keeps answering `200`), and the periodic full walk is the backstop. The epoch is documented as recommended, not mandatory, on every surface. | Residual (the operator forgets; consumers that send no `epoch`); detection for the rest is a design consequence | #8842 |
| DEVREM-EPOCH-FAILOVER | The epoch changes on every failover or promotion (a new timeline), whether or not any tombstone was lost, so each consumer that sends `epoch` is refused once and runs a full re-baseline after each failover. If replication lost nothing the refusal is a false positive; if asynchronous replication lost recent tombstones it is a true positive. | Accepted by design (a detector that missed the lossy case would be worse): the cost is one first page and the full walks per consumer per failover. A routine restart does not change the epoch (`pg_postmaster_start_time` was rejected for that reason). | Design consequence | #8842 |
| DEVREM-EPOCH-OPTIONAL | `epoch` is an optional request parameter, so a consumer that never sends it gets today's behaviour and no protection against a restore beyond the epoch bound into its cursor (which only protects a walk in progress). It is not mandatory because the first page is the bootstrap: nothing is kept yet to send. | The recipe, the parameter table, the MCP row and the OpenAPI text say "send `epoch` on every pull"; the consumer that omits it is documented as unprotected. | Residual | #8842 |
| DEVREM-EPOCH-BUMP-MANUAL | The epoch bump that closes the five undetectable restore classes is MANUAL by design in this change: Yuzu cannot tell that a restore happened (that is the defect being closed), so it cannot run the statement, and it only helps if the operator runs it. It needs SQL access to the primary as the table owner or a superuser, which is more than an API caller holds. Yuzu writes NO audit row for a statement run directly on the database. A REST route or MCP tool for the bump is a follow-up PR with its own governance (it would need an RBAC securable, MFA step-up classification, an audit row and a twin), and is not built here. | The runbook in `docs/user-manual/server-admin.md` ("Device removals feed: operator epoch bump after a restore") says when (after ANY restore, once the database is serving), what (the exact statement of decision 14) and what consumers then see, and that it is harmless when unsure. The operator's evidence that it was run is PostgreSQL's own statement logging (`log_statement = 'mod'` or pgaudit). The nonce is not a secret (it only has to differ). Tested by the epoch-bump cases listed in `docs/test-coverage.md`: the statement changes the epoch, a second run changes it again, the retention rows and the prune are unaffected. | Residual (manual by design; the follow-up PR removes the SQL-access requirement, not the need to remember) | #8842 |
| DEVREM-CLOCK-DOMAINS | `removed_at` and the watermark are on the database clock, while software `last_seen` is the server receipt time on a replica, so the two domains differ by the replica's clock error. A replica more than about 360 s behind the database can refuse a watermark it issued (the same residual as the hardware delta). | Run NTP on every replica and the database host. A gap under 300 s between `removed_at` and `last_seen` is read as "keep and verify on the next full walk". | Residual | #8842 |
| DEVREM-AUDIT-SLOT-HOLD | The bulk-read slot is held through the audit write (as on the hardware CI route), so a stalled audit store pins the shared slots and starves both feeds. Each store read is bounded by a pool lease of up to about 13 s (the 3 s wait plus a connection attempt already started, up to 10 s: `pg_pool.hpp` `try_acquire_for`) plus a 5 s statement timeout, 18 s in all (8 s when a connection is already open): a first page makes four store reads (epoch, rows, watermark, claim), 72 s, and a cursor page three (epoch, rows, claim), 54 s, plus the audit write, in a degraded database. | The same recorded residual as the hardware CI route (`docs/security-reviews/hardware-ci-bulk-read-bounds-2026-11.md`); a request refused for want of a slot is the retryable `503` with `retry_after_ms` 2000, and the cap bounds how many pooled connections the held slots can pin. | Residual | #8842 |
| DEVREM-HAND-EDIT | A hand-edited, garbled or deleted `retention_meta` value for `removals_complete_since`. The hook SQL tolerates a garbled stored value (a `CASE` on `^[1-9][0-9]{9,17}$`, a damaged value counting as 0; the `CASE` is defence in depth, decision 15(d)), so a deleting pass no longer fails on it, and every pass that holds the lock and is not declined repairs a missing row, or a value that does not match the regex (a word, an empty or negative value, a zero-padded value such as `0000000001`, a 19-digit value, anything below epoch second 1,000,000,000), to the database clock at that pass (`clock_timestamp()`, decision 15(g)), leaving a usable row untouched (decision 15). The reader returns NULL for a damaged value (a degrade, no SQL error log), so reads answer `503` (never a guess, never an empty `200`) only until the next pass that is not declined, normally within an hour. A repaired claim means a consumer whose watermark is older than it is refused as too old and re-baselines. | What is left: a damaged claim read logs ONE sampled WARN `DeviceInventoryStore: removals complete_since read failed: no value` and counts a `query_error` degrade (`yuzu_inventory_read_degrade_total{reason="query_error",source="device_ci"}`), the string to search for; the SQL no longer errors. A garbled claim also makes each request do the whole read (epoch, rows, watermark) before it fails at the end with the `503`, because `complete_since` is read last, so consumers retry every 5 s on the shared bulk-read slots until the repair pass (low severity, recorded). After a repair the claim sits at the database clock of the repairing pass until the 90-day cutoff overtakes it (about 90 days): every consumer whose watermark predates the repair is refused as too old and re-baselines, a first page is retryable for up to 300 s (decision 15(g), `DEVREM-REPAIR-WARMING`), and a stale-low VALID claim self-heals only at the next deleting pass. A repair is visible only as the WARN line `clock_guarded_prune[device_inventory_store]: every-pass statement changed N row(s)` (no counter, #4095); a declined pass (a clock anomaly, the wipe linger of `DEVREM-GUARD-WIPE-LINGER`) or a pass skipped on the advisory lock repairs nothing, so a damaged row waits for the next pass that runs; a damaged PRUNE key (`removals_prune_anchor`, `removals_prune_settled`, `removals_prune_facts`) is the shared guard's concern and is not repaired by this statement; and a hand edit to ANOTHER plausible number is not detectable (a future value is `DEVREM-CLOCK-STEP`, whose operator repair applies). A deleted row after a future-cutoff drain is repaired to the clock like any other missing row, so it no longer lowers the claim below a deleted tombstone (decision 15(g)). | Residual (shrunk to the visible log line and the cases above) | #8842 |
| DEVREM-GUARD-WIPE-LINGER | After 90 days with no decommission the shared wipe guard keeps declining until its repeat-fact drain, so expired tombstones can linger past 90 days. | Served results stay correct: the claim does not move while the pass declines, so the feed is complete from the stale claim and the older rows it still holds are real. | Residual | #8842 |
| DEVREM-AGENT-ID-CLASS | `agent_id` is the device identifier, and `--agent-id` is operator-set within a character set, so it can embed a hostname. | Treat it as personal data on the same footing as the device identity; it leaves the table only through the 90 day prune, and the audit rows never list it. | Residual | #8842 |
| DEVREM-EPOCH-PRIVILEGE | The epoch read needs EXECUTE on `pg_control_system()`, `pg_walfile_name(...)` and `pg_current_wal_lsn()`. They are executable by PUBLIC by default on PostgreSQL 18, but a `REVOKE` makes every page of both transports answer `503`. A standby (the WAL function raises) and a missing removal table surface the same way. | The operator sees `yuzu_inventory_read_degrade_total{reason="query_error",source="device_ci"}` rise, the existing `YuzuInventoryReadDegraded` alert after 5 minutes and a sampled WARN `DeviceInventoryStore: database epoch read failed: ...`. Documented in `docs/user-manual/server-admin.md`; keep the three grants on the server's database role. | Residual | #8842 |
| DEVREM-EPOCH-HERD | A failover, or a move of the data to a new cluster (a new system identifier), changes the epoch, so EVERY consumer is refused at once and each runs a first page plus the full walks of the hardware CI and the installed software, all competing for the shared bulk-read slots: busy `503`s (`retry_after_ms` 2000) and a rise of `yuzu_hardware_ci_read_busy_total` are expected and benign. | Stagger consumer restarts when the fleet of consumers is large. Consumers retry on the hint; nothing is served short. | Residual | #8842 |
| DEVREM-EPOCH-NO-COUNTER | Nothing counts an epoch mismatch or a too-old `400`, so an operator cannot see a consumer that is stuck on terminal `400`s (for example one that keeps sending the stale `epoch`). | The refusal text and the recipe state the recovery in order (a first page WITHOUT the stale `epoch`). A counter is the same follow-up as the prune outcome counter, #4095. | Residual | #8842, #4095 |
| DEVREM-GUARD-HOOK-SLOTS | The shared retention guard now has TWO optional SQL-string hooks (`after_delete_sql` and `every_pass_sql`). | A THIRD statement slot is a REDESIGN TRIGGER, not another field: it needs a typed callback or an ordered hook list under architect review (recorded in `docs/clock-guarded-retention.md`). | Design consequence | #8842 |
| DEVREM-EPOCH-TABLE-BOUND | `database_epoch()` is bound to the `device_removal` table identity, so it protects THIS feed only. A later feed (PR 3 inherits this) needs its own table argument or a shared helper; the hardware CI delta has no epoch, so `HWCI-DELTA-PITR-RESTORE` stays unprotected. | None built: a second feed adds the argument when it is built. | Residual | #8842 |
| DEVREM-CONSUMER-DUTY | The feed gives no per-consumer acknowledgement and cannot reach a copy outside Yuzu. A consumer past the 90 day horizon keeps its copy until its full walk, and erasing the CMDB copy is the consumer's duty as controller. A tombstone means the DEVICE store deleted, not that all ten cascade stores did. | The recipe applies the "registered again after `removed_at`" test (with `>=`, so a same-second registration keeps the row) to EVERY row of any later walk for a tombstoned `agent_id`, because a partial cascade can leave software rows that a walk before the operator's retry returns again. | Residual | #8842 |

## Gate record

**Round 7 (2026-11-28, adversarial review and the governance re-run of its fix).** Reviewers: Kimi K2.7 (trusted-dynamic: ran every PostgreSQL tag
green at the reviewed commit, probed the epoch functions as an unprivileged role) and Codex Sol (static for every PostgreSQL-backed path: its sandbox
could not reach the test database). Verdicts: Codex BLOCK, Kimi PASS with the clock-repair finding at MEDIUM; the orchestrator ruled the derived band
HIGH (impact: a wrong result presented as correct; a rare environmental exposure does not lower it). Findings and dispositions: CDX-P1-01 (the repair
below a deleted tombstone) FIXED as decision 15(g); CDX-P1-02 (a blank line at the end of a test file) FIXED; K1 (no direct REST route test) REFUTED
(the route is exercised from `tests/unit/server/test_mcp_tools_hardware.cpp`); K2 (epoch functions verified only on PostgreSQL 18) not a finding
(`DEVREM-EPOCH-PRIVILEGE`); K3 (removals read errors counted under the device-CI label) is recorded here and in a follow-up issue filed at the push (#4095 covers the prune and reconciler counters, not the read-degrade label). The governance
re-run of the fix found, and the fix closed: the operator statement used the transaction-start `now()` (now `clock_timestamp()`), the 300 s
late-commit margin shrank after a repair (now the retryable first-page refusal), stale prose at several sites, no user-manual runbook for the
operator repair, and a drift between the statement in this record and the unit test (now pinned by `tests/test_removals_repair_statement_pin.py`). A second governance pass over that fix found and closed the review-record table damage, the missing user-manual 503 and audit statements, the stale clamp prose, the horizon wording and the unguarded privilege advice in the runbook.
Not closed, recorded: a stronger regression test needs a seam to inject the guard's clock so three real passes with a future cutoff can run (follow-up
issue); an operator transaction left open on the claim row makes every hourly pass fail until the lock timeout (closed by the owner's ruling of 2026-11-28 with a code fix: the every-pass statement is one `MERGE` that acts only on a missing or damaged value, so a healthy claim row is never locked (an `INSERT .. ON CONFLICT DO UPDATE .. WHERE` locks the existing row even when its WHERE is false); reads stay up and nothing is served short); the cost of a refused first-page poll (see `DEVREM-REPAIR-WARMING`); the equal-second corner (a deleted tombstone stamped in the same rounded second as the repair) was ruled unreachable by every reviewer who
checked it. No live run covers: the clock-repair cascade on a real stepped clock, the herd of consumers after a repair, the repair run on a standby or
as a role without update rights beyond what the reviewers probed on a throwaway database.

**Round 6 (2026-11-28).** Adds the operator nonce and the documented bump statement. It is covered by unit and PostgreSQL tests that simulate the
restore by editing rows, not by a real restore: the statement changes the epoch, a second run changes it again, an absent row equals an empty one,
the prune and the every-pass repair leave the nonce and the retention anchors alone, and the route refuses a kept epoch after the bump and serves a
first page without an epoch (the case names are in `docs/test-coverage.md`). No live run covers it; what one would verify, so it is not read as
covered: each of the five restore classes performed for real on a cluster followed by the statement (the epoch moves and the consumer is refused);
the statement run on a standby (read-only error) and by a role that does not own the table (permission error); and a restore taken after a bump
(the earlier nonce returns, and a fresh run of the statement lands on a new value). The gate sequence of this round is recorded by the
governance run, not here. The rows above for rounds 4 and 5 stand.

The chaos-injection gate was SKIPPED for rounds 4 and 5 by the owner's decision (2026-11-28) and was not run for round 7 (put to the owner before the push); no chaos run covers the epoch read, the
every-pass statement or the claim regex. Every other gate ran on the final tree. The epoch detection and the claim repair are covered by
unit and PostgreSQL tests that simulate the events (a recreated removal table, a damaged stored value), not by a live stack. What a live
chaos run would have verified, recorded here so it is not read as covered:

- a real promotion of a standby, and a second promotion from the same base backup (the same-timeline class of `DEVREM-RESTORE`, which is
  documented as undetectable): whether the epoch changes in each case on a real cluster;
- a failover while a consumer is part-way through a walk (a cursor minted before the failover, presented after it);
- a damaged `removals_complete_since` row together with a failing delete in the same pass (the repair, the delete and the hook share one
  transaction: confirm the whole pass is undone and the next pass repairs);
- a `REVOKE` of the three epoch functions and a standby read (the `503`, the degrade counter, the WARN line);
- the herd of every consumer re-baselining at once after a failover (`DEVREM-EPOCH-HERD`).

## Where to read more

Client recipe and errors: `docs/user-manual/rest-api.md` (`GET /api/v1/inventory/removals`). MCP twin:
`docs/user-manual/mcp.md` (`list_device_removals`). Audit rows: `docs/user-manual/audit-log.md`
(`inventory.devices.removals`, `mcp.list_device_removals`). Retention: `docs/clock-guarded-retention.md` (the adoption
register row for the `device_inventory_store` removals prune) and `docs/ha-background-jobs.md`. The delta filter this
pairs with: `docs/security-reviews/hardware-ci-changed-since-2026-11.md`.
