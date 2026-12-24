# ADR-0078: Outbound request store and enqueue service on PostgreSQL

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
- **Date:** 2026-12-18
- **Authors:** jcass931 (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner. The decisions below were ruled on 2026-12-17.
- **Related:** ADR-0006/0007/0008 (substrate), ADR-0012 (store contract), ADR-0036 (errors are never
  an empty answer), ADR-0077 (connection store); `docs/outbound-requests.md`,
  `docs/outbound-delivery-contract.md`; issue #9382.

## Context

The outbound REST engine needs a queue: a request must be held durably, bound to what was asked,
deduplicated by a caller's key, bounded in size, and expire if it is not sent. The sender (a later
PR) must be able to claim a request, record that it is about to send and settle the result without a
schema change.

## Decision

1. **A new store, born on Postgres.** `OutboundRequestStore`, schema `outbound_request_store`, tables
   `request` and `attempt`. Authoritative and fail-closed: a migration or probe failure refuses the
   server start, and a read that fails is an error, never "not found" or an empty list. The probe
   checks every column and its type, that each table is a table, the unique anchor, the `id` default
   and the `audit_owed` index, because the migration runner skips a version at or below the stored one.
2. **All timestamps are authored by Postgres.** No process clock value is bound into a statement,
   and the interface has no parameter that could carry one. Times are `timestamptz`; views expose
   milliseconds.
3. **The state machine is data.** Nine states and a table of allowed moves, one row per state, with a
   compile-time check that no state lacks a row. 1.5 makes `new -> pending` and
   `pending/retry_wait -> expired`; the other moves are listed for the PRs that make them. A claimed
   request does not expire.
4. **Deduplication.** `UNIQUE (namespace_key, caller_key)` is the anchor. The namespace is a SHA-256
   over submitter, connection id and definition id (length-prefixed), so keys never collide across
   submitters and one submitter cannot learn another's keys. The payload digest also covers the pack
   name, version, a SHA-256 of the pack document (`Pack::digest()`), the registry version and the
   canonical variable bytes. The same key and payload returns the first request, even when it is
   finished or the queue is full; another payload is `key_conflict`. A request with no key is never
   deduplicated.
5. **A global queue cap, no per-connection quota.** 10,000 requests and 64 MiB of rendered body bytes
   across `pending`, `sending`, `retry_wait` and `needs_resolution`. The cap check and the insert run
   under one transaction-scoped advisory lock, so concurrent submits cannot pass it. The cost is that
   submits take turns; acceptable for an administrator-only queue. The transaction bounds its lock
   wait (2 s), statement time (5 s) and idle time (5 s), each the stricter of ours and the
   connection's, and a wait that expires is `busy`.
6. **Expiry.** Default 24 hours, at most 7 days, set in SQL as `now() + ttl`. `expire_due` moves due
   `pending` and `retry_wait` rows to `expired` with the reason `expired_unsent` (or the stored reason while `audit_owed` is set, see ADR-0079) and skips locked rows.
7. **Submit checks are advisory.** The enqueue service refuses a missing or paused connection, a
   definition the connection does not allow or the build does not ship, and variables or a rendered
   size the renderer would refuse (one dry render with a placeholder key). The sender repeats every
   check on the claimed row. The service opens no credential.
8. **Audit first.** An `attempted` row is written before the request is stored; if it cannot be
   stored nothing is queued. A lost outcome row keeps the success and says so.
9. **Variables are stored as the canonical bytes**, in a `bytea` column (the bytes hold length
   prefixes, so they can hold NUL), so the digest and the stored value cannot drift and no JSON is
   parsed. They are kept in clear text until the request is deleted by retention (see "Update:
   retention" below: the dedup record of a deleted request is kept in the
   `dedup_tombstone` table).
10. **No foreign key across stores.** A deleted connection leaves its requests; the sender ends them
    `dead` with the reason `connection_removed`.
11. **`audit_owed`** is in the schema from v1 and written `false` here. The design is that the sender
    sets it in the statement that settles a request (a denial release and a reclaim to
    `needs_resolution` also set it) and clears it once that attempt's outcome audit row is stored,
    so a failed audit write after an effect never causes a second send of that request. A request
    that settles to `retry_wait` is sent again by design. That is the sender's release, not this one.

## Consequences

- Nothing submits and nothing sends in this release; the service and `expire_due` have no
  production caller until the sender and the submit surface land.
- The queue is shown on `/health` and `/readyz` as `outbound_request_store` (boot state, as for
  the connection store), and failed reads are counted in
  `yuzu_server_outbound_request_read_degrade_total{reason}`.
- Request payloads stay in Postgres until the payload drop empties them, 30 days after the request
  ended (see "Update: retention"; documented as a known limit).

## Update: retention

Ended requests lose their variable values, then are deleted, and the dedup record of a deleted keyed
request is kept in the `dedup_tombstone` table. Owner approval given for this decision: the 30-day and
180-day windows, the 210-day dedup horizon and the three guarded passes below. The retention is
tracked in #10780 and #10950.

1. **Two stages: values at 30 days, the row at 180.** Both are counted from the last update of the
   row, which for an ended request is the moment it ended. At 30 days a request in `delivered`,
   `dead`, `cancelled`, `expired` or `abandoned` has its `variables` set to an empty value and
   `payload_dropped_at` set to the database time (the payload drop, an update). It changes nothing
   else: not `updated_at`, so the drop does not restart the second window, and not the state,
   outcome, reason, vendor reference, submitter, token id, caller key, connection, definition,
   payload digest or attempt records. The identity fields and the digest are kept on purpose: the
   audit store keeps its own rows that name the submitter and the connection, under its own
   retention, and the dedup answer needs the digest. The digest has no secret key, so a reader of
   the database or a backup who holds a candidate set of values can confirm a match; access to the
   database and its backups is the control, and keying the digest is tracked in #10961. At 180 days the request row, with its attempt records, is deleted (the foreign key from
   `attempt` to `request` cascades). A request in `pending`, `sending`, `retry_wait` or
   `needs_resolution` is never selected by either stage, at any age. An ended request whose audit row
   is still owed (`audit_owed` or `submit_audit_owed`) is not selected by the delete stage until the
   flag clears, but the payload drop does not wait for the flag: the values are not the evidence the
   flag protects. `dead` is dropped and pruned like the others; the rule for an ordered key's
   blocking head is a later decision and will amend the two expressions that select rows
   (`kPrunableAtSql` and `kPayloadDroppableAtSql`). Migrations 3 and 4 build their indexes from
   frozen literal copies of those expressions, not from the constants, so amending a constant does
   not change the text of an applied migration (the runner refuses a stored version whose text
   differs).
2. **A trigger writes the dedup record.** A `BEFORE DELETE ... FOR EACH ROW` trigger
   (`request_keep_tombstone`) inserts, for each deleted row that has a caller key and an ended
   state, the namespace, caller key, payload digest, request id, state, reason and vendor reference
   into `dedup_tombstone` (primary key namespace and caller key; a conflict does nothing). The
   delete and the insert are one statement in one transaction, so a failed pass keeps both the row
   and its attempt records, and no pass deletes a keyed request without leaving its record. In
   delete mode the shared prune helper only deletes and its two hooks cannot see the deleted rows, so a
   trigger is the one way to write the record from that helper. The record holds no variable values,
   submitter, token id or connection id. A keyless request leaves nothing, because nothing can
   deduplicate against it. A hand deletion of a request that has not ended writes no record and is
   not refused. The store's probe refuses to open a schema whose trigger is missing, disabled or not
   `BEFORE DELETE`, whose foreign key does not cascade, or whose record table or retention index is
   missing, because the migration runner skips a version at or below the stored one.
3. **Enqueue and `find_by_key` read the record.** The request and the record are read in one
   statement, so one snapshot sees the row or the record and never neither (the prune deletes and
   inserts in one transaction). The same key and payload returns `existing` with the original request
   id and state; another payload is `key_conflict`. The answer is given before the queue cap check,
   as for a live row. A request id read after deletion is not found: the record is not readable by id.
4. **Windows.** The record is deleted 30 days after it was written, and it is written when the
   request row is deleted at day 180. The dedup horizon of a keyed request is therefore 210 days
   from the moment it ended (the request row answers the key for 180 days, its record for 30 more).
   It is at least the longest receiver dedup window a pack may declare (30 days), and a compile-time
   check ties the record's window to that limit. After the horizon the same key and payload queue a
   new request. The windows are compile-time constants; there is no setting and no switch to turn
   the prune off.
5. **Three guarded passes**, one for the payload drop, one for requests and one for the dedup
   records, through the shared clock-guarded prune helper, hourly on every replica, in that order
   (the helper takes a transaction-scoped advisory lock and reads the Postgres clock in the
   statement). Each has its own stored clock reading, fact set and advisory lock, so a decline in
   one never marks another. The seven parts and the caps (1,000, 1,000 and 5,000 rows a statement;
   each hour a pass runs statements until one changes fewer rows than its cap, the server is
   stopping, 240 statements have run or 5 minutes have passed since its first statement) are decided
   and recorded in the adoption register of `docs/clock-guarded-retention.md`; a missing stored
   clock reading declines the first pass that finds rows due, and the next pass drains (or the one
   after it when every dated row is due).
6. **Counters.** `yuzu_server_outbound_retention_passes_total{target,result}` (`target` is
   `payload`, `request` or `tombstone`), `yuzu_server_outbound_retention_deleted_total{target}`,
   `yuzu_server_outbound_retention_payloads_dropped_total`,
   `yuzu_server_outbound_retention_declines_total{target,reason}` (`reason` is `no_anchor`, `wipe`,
   `step` or `bad_state`, so an operator can tell a quiet table from a clock that stepped back) and
   the gauge `yuzu_server_outbound_tombstones`, all per replica, pre-seeded at 0. Four sample alert
   rules (`docs/prometheus/yuzu-alerts.yml`, not loaded by anything shipped) cover retention: three
   read the pass counter and one reads the gauge of ended requests that still hold their values past
   31 days; no rule reads the deleted counter, the payloads dropped counter, the declines counter or
   the tombstones gauge.
   No audit row is written per pass: a pass is a system job, and the audit store keeps its own
   `outbound.request.*` rows, which outlive the request.

7. **The payload drop is an update through the shared helper.** The helper has one optional
   field, `update_set_sql`: when set, its capped statement is an `UPDATE ... SET <that list>` over the
   same `ctid` sub-select instead of the `DELETE`, and the lock, the clock reading, the probes, the
   decision and the cap are the helper's own. The alternatives were to run the update in the helper's
   every-pass slot (unsafe: that slot runs on a pass with nothing due, where a forward clock step is
   not classified), to copy the guard (forbidden), or to move the variables to a side table (a change
   to the claim path). The caller's SET list must make the row's timestamp expression NULL, or the
   next pass selects the same rows again.
8. **A constraint ties a dropped payload to an ended state.** Migration 4 adds the column
   `payload_dropped_at`, the check `request_payload_drop_needs_end` (the column is NULL, or the state
   is one of the five ended states) and the partial index `request_payload_drop_idx`. A request whose
   values were removed can therefore never be `pending`, `retry_wait`, `sending` or
   `needs_resolution`, so the sender cannot claim it and render it from empty values, and a later
   replay of a dead request must refuse a dropped one before it moves the state. The store's probe
   refuses to open a schema without the column, the validated check or the index.
9. **The queue gauges are split.** Keeping ended rows for 180 days makes a count over the whole table
   on every claim and settle more expensive, so the write paths read only the four queued states and
   the queued bytes (`refresh_queued_gauges`; the statement's predicate on the state matches the leading column of the claim index, so the claim index can serve it; no plan was measured). The depth gauges for
   the five ended states are read from the database about every 30 seconds and once when an hourly run
   of request statements ends after it deleted requests.

Accepted limits: the identity fields and the payload digest stay on a request for 180 days after it
ended, 150 days longer than its variable values; a request id is readable for 180 days; removed values and deleted rows remain in database backups and write-ahead log until those expire, and PostgreSQL keeps the earlier version of an updated row until vacuum reclaims it; a caller
key is stored in the clear on the request and then on its record, so a caller key must not carry
personal data; a request whose audit row stays owed is not deleted.
