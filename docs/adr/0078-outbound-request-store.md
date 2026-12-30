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
   name, version, a SHA-256 of the pack document (`Pack::digest()`), the registry version the pack
   states and the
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
    that settles to `retry_wait` is sent again by design, once its row is stored: the sender does
    not claim a `retry_wait` request that still owes its row (ADR-0079, Decision 13). That is the
    sender's release, not this one.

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
   flag protects. `dead` is dropped and pruned like the others, except a `dead` request that has an
   ordering key (see "Update: ordering key"). Migrations 3 and 4 build their indexes from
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

## Update: ordering key

An optional `ordering_key` on a request asks that requests sharing it are sent in the order they were
queued. The guarantee: Yuzu does not start sending a keyed request until every earlier request of its key
(same connection, same submitter) has ended. `delivered`, `cancelled`, `expired` and `abandoned` have
ended; `pending`, `sending`, `retry_wait`, `needs_resolution` and `dead` have not. Arrival order at the
vendor is not promised while an earlier ambiguous attempt may still be in flight (the delayed-former-sender
residual of ADR-0079), and two submitters' requests for one record are not ordered against each other.

1. **Sequence under the enqueue lock.** A request with a key takes `ordering_seq` from the sequence
   `request_ordering_seq` in the same insert, inside the transaction that holds the enqueue advisory lock to
   its commit, so a larger number is always a later commit. `created_at` is not used: it is the transaction's
   start time and can invert against commit order. That holds only while the sequence is created with `CACHE 1`
   (migration 5 does so): with a larger cache, sessions take blocks of numbers ahead and hand them out of commit
   order. The store checks the cache size when it opens and refuses to start if it has been changed. An
   unkeyed request has neither a key nor a number (a check constraint ties the two columns together).
   The sequence is owned by the column `request.ordering_seq`, so a dump of the table can carry it. A
   restore of the request table alone, or a manual change of the sequence, can still leave the sequence behind
   the stored numbers: the next keyed submit would then collide with a stored number, or take a place before
   requests that were queued earlier. So at start, after the schema check and before it reports open, the store
   takes the enqueue lock and, when the sequence's next number is not greater than the highest stored
   `ordering_seq`, moves the sequence forward so that the next number is one past it, and logs one warning
   with the next number before and after (numbers only). The sequence is never moved backward. If that step
   fails, the store does not open. That transaction waits up to 15 seconds for the enqueue lock (a request
   waits 2 seconds), because a refusal to open costs a restart; the statement bound is raised with it, since
   it also counts the lock wait.
   The start-time repair cannot see a restore or a manual change made while a replica is running. So the
   keyed insert takes its position as the larger of `nextval` and one more than the highest stored
   `ordering_seq` (read from the unique index on that column, under the enqueue lock that is held to
   commit), so a position is always above every committed one: it cannot collide with a stored position or
   fall into a gap below a queued request. When the second number was the larger, the same transaction
   moves the sequence forward to the position it took and logs one warning with the numbers. A restore
   that has not committed yet is invisible to it, and requests stored earlier are not renumbered, so the
   operator procedure is to stop every replica before restoring the table or setting the sequence back.
   The server's role needs `USAGE`, `SELECT` and `UPDATE` on the sequence (it owns it when it ran the migration) and
   a read-write connection, because the repair and the guard call `setval`.
   Over MCP the number is taken when the approved submit is stored, not when the ticket was created.
2. **Claim predicate.** The claim statement skips a keyed request while any request of the same connection,
   submitter and key with a smaller `ordering_seq` is in one of the blocking states, which one constant
   (`kOrderingBlockingStatesSql`) spells for the claim and for the read view. Migration 5 builds the
   partial index `request_ordering_block_idx` that serves the probe from a frozen copy of that text,
   which a test pins equal to the constant today. The claim lock already serialises claimers, so no
   second claimer passes the check at the same time. A blocked request is still `pending` or `retry_wait`
   and still expires at its own `expires_at`: a key blocked for longer than its requests' lifetimes loses
   its later requests.
3. **Scope is connection, submitter and key.** The submitter is the root principal that submitted (never an
   approver). A token acts as the account that minted it, so the key scope is that account, shared by every
   token the account mints: two integrations that use one account's tokens share their keys. That is a design
   choice, documented for operators. A connection-wide scope was rejected: any account that may submit could stall another account's
   key by queuing a request that ends `dead`. The cost is accepted and documented: requests for one record
   from two principals are not ordered against each other.
4. **`dead` holds the key, and an operator cancels or replays it.** Skipping a request that failed or whose
   outcome is unknown would break the order, so `dead` blocks. A request that expires unsent releases the
   key, because its lifetime is the bound the caller chose for how long it may wait. An operator can
   also send a `dead` head again by replay (a replay keeps its place in the order). The
   operator cancel (same permission, step-up and audit as for a queued request) also accepts a `dead` request
   that has an ordering key and moves it to `cancelled` with the reason `operator_cancelled`, keeping the
   `outcome` of the failure; the transition table gains `dead -> cancelled` and the store enforces it only
   when `ordering_key IS NOT NULL`, so an unkeyed `dead` request stays uncancellable (it blocks nothing).
   `needs_resolution` is released by the existing resolve actions, and `send_again` keeps the request's
   `ordering_seq`, so it stays the head.
5. **Retention never prunes a blocking head.** Both selecting expressions, `kPrunableAtSql` and
   `kPayloadDroppableAtSql`, select `dead` only when `ordering_key IS NULL`. A keyed `dead` request keeps its
   row and its variable values at any age until it is cancelled, or replayed and then ends, then ages like
   the other ended states. The expressions stay row-local, so they remain valid index expressions.
   Migration 5 drops and recreates `request_prune_idx` and `request_payload_drop_idx` for the new
   expressions; migrations 3 and 4 keep their frozen literal text.
6. **An unreleased keyed `dead` request counts toward its own submitter's queue cap only.** The
   per-submitter cap counts `dead` rows with an ordering key as it counts the four queued states; the
   global count cap and the body-byte cap count the four queued states only, as before, so the queue
   gauges, the 80 percent alert and their texts stay true. Without a count, a holder of the submit
   permission could add unprunable rows without limit, one fresh key per rejected request; counting them
   against the submitter's own cap bounds that without letting one submitter's rows take room from the
   others. A design limit: the rows are bounded per submitter, not globally. The per-submitter queue
   index is recreated in migration 5 to match.
7. **The key is part of the payload digest.** It is appended to the digest input only when present, so every
   unkeyed digest, stored row and dedup record is byte-identical to before. The same caller key with a
   different ordering key is a `key_conflict`, and an MCP approval is bound to the key. A submit with an
   ordering key must also carry a caller key (MCP already requires one; REST refuses the body with the reason
   `ordering_key_needs_caller_key`): a repeat of a submit whose answer was lost then finds the first request
   instead of queuing a second one behind later requests of the key. The view shows
   `has_ordering_key` and, for a waiting request, `blocked_by` (the id of the earliest blocking request,
   always the same submitter's); the key value is never shown, and the live `success` submit audit row says `ordered=true` or
   `ordered=false`, never the key.
8. **Migration 5** creates the sequence and adds the nullable `ordering_key` and `ordering_seq` columns,
   their checks (key charset and length; both or neither), the unique index on `ordering_seq` and the
   blocking-state partial index, and recreates the three indexes above. A request submitted without a key has no
   key and no number. The store's probe refuses to open a schema without the two columns, the sequence, the named
   check that both or neither of the key and the number are set (validated), the unique index on
   `ordering_seq`, the claim index (valid, four columns, a predicate present) or the three recreated
   indexes with the ordering predicate. It does not probe the key's character and length check, nor
   which predicate the claim index has; the C++ validators refuse a bad key before the insert.

Alternatives rejected:

- **A connection-wide key scope.** Rejected for the stall risk in item 3.
- **`dead` does not block until replay exists.** Smaller, but it gives up the rule that a later request is not
  sent ahead of one that failed; with a key blocked on `dead`, the order stays right and an operator decides.
- **A separate "release" verb.** More surface (a route, a tool, a permission decision) for the same effect as
  cancelling a request that will not be sent; the cancel already carries the right permission, step-up and
  audit.
- **Ordering by `created_at`.** It is the transaction's start time, so a request that starts earlier can
  commit later.
- **Showing the key value in the view.** The caller key is never shown, and the ordering key is held to the
  same rule.

Accepted limits: a key blocked by `dead` or `needs_resolution` stays blocked until an operator acts or the
check of a class C request finds the record and marks it `delivered`, and its later requests expire at
their lifetime; an unreleased keyed `dead` request keeps its row and its variable values
at any age and holds its submitter's share of the queue cap; no metric or alert names a blocked key; ordering is
within one connection and one submitter only.

## Update (2026-12-26): replay and preview of a `dead` request

An operator can send a `dead` request again, and can see what the next send would be first. The
decisions below hold for the replay and the preview.

1. **Replay moves `dead` to `pending`.** The transition table allows `dead -> pending`, and the replay
   makes that move. The store makes it one guarded update: the request must be `dead`, at the attempt
   number the caller read, with its variables still held, and it must not owe the sender's outcome row.
   The generation rises by one (so the vendor sees a new idempotency key), the reason is
   `operator_replayed`, and the queue caps are checked in the same transaction under the enqueue lock.
   The request keeps its `ordering_key` and `ordering_seq`, so a keyed request keeps its place and is
   sent before the requests queued after it.
2. **The lifetime restarts.** A replay gives the request a full default lifetime (24 hours), as `send_again`
   does; the lifetime it was submitted with is not kept. A replayed request on a paused connection waits at
   most that lifetime, then ends `expired`, cannot be replayed and releases its key.
3. **The preview token is required.** A replay carries the token of a preview read just before. The token
   binds the request id, its attempt number, the next generation, the payload digest, the pack digest the
   request stored and the connection's id and revision, never a rendered value. It is a staleness check, not
   a secret. `send_again` accepts the token optionally. A pack that changed since the request was submitted
   is refused by the preview itself, not by the token.
4. **No second confirmation.** Yuzu treats a `dead` request as having had no effect in its current
   generation: every send whose outcome it reads as unknown goes to `needs_resolution`, which keeps its own
   action and its duplicate-risk confirmation. A vendor's answer that ends a request `dead` is a reading,
   not a proof, so the operator is told to search the vendor for the record before such a replay. The token is the confirmation of a replay. A
   replay is also refused as `duplicate_found` when a check found more than one row for the request
   (ADR-0079). The other guard, `effect_unknown`, reads
   the attempt of the request's latest claim only. It does not read the attempts of earlier claims: when an
   operator sent the request again earlier, that decision already carried the duplicate-risk confirmation,
   and refusing every older ambiguous attempt would send the operator to a new submit with the same risk
   and no place in the order. The operator is told to read the earlier attempts in the audit rows first.
5. **The preview is a masked read.** It renders what the next send would be, with personal values replaced
   by a stand-in and the credential header named without a value; it opens no credential and sends nothing.
   A preview served over REST writes no audit row by design, because personal values are masked and the
   credential is never opened; other values are shown in clear to a holder of `OutboundRequest:Write`, the
   permission the preview needs, for a request the caller submitted, or any request with
   `OutboundRequestAll:Read`; another submitter's id answers as an unknown id. The MCP twin writes the generic row every MCP call writes.
6. **Retention and ordering follow the replay.** A replayed request is not ended while it is sent again,
   so its retention windows restart at its last end, and no count limit is set on replays. A keyed
   `dead` request holds its key until it is cancelled, or replayed and it then ends.

ADR-0079 decision 4 says that a `dead` request can be sent again, and its decision 13 names the replay
among the operator changes that write a request's owed row first.

## Update: the check of an unclear class C send

The store holds the state of a class C request's check (ADR-0079 decisions 19 to 23).

1. **Schema.** The `request` table holds `probe_deadline` and `probe_next_at` (the
   database's time; set together, and only in `needs_resolution` or `sending`), `probe_checks` (the
   checks sent for this unclear send), `probe_delay_s` (the settle delay, stored with the intent so a
   reclaim after a lost claim can open the check), `duplicate_found` and `claim_is_probe` (a claim
   that is a check; only in `sending`, and only with a deadline), with a partial index on
   `probe_next_at` where a deadline is set.
2. **One new transition.** `needs_resolution` to `sending` is the claim of a check. The claim picks
   a send or a check in one order by due time, ignores the request's own expiry for a check and does
   not apply the ordering-key rule to it (a check is a read by the head itself).
3. **Settles never leave the check.** A settle of a check goes to `delivered` or back to
   `needs_resolution`; a release of a check goes back to `needs_resolution`; a reclaim of a lost
   check goes back to `needs_resolution`. The database's checks refuse a check claim in any other
   state, so no statement can move such a row to `retry_wait`: the database refuses it.
4. **The sweep.** `end_overdue_probes` closes the checks past their deadline, fenced, whatever the
   connection's state. A row that owes its audit row keeps its reason unless that reason is the
   check's own (`probe_retry`, `probe_lost`), which become `probe_timed_out`. `resolve_send_again` matches only a request with no open check and no
   `duplicate_found`, and `replay_dead` matches only a `dead` request with no `duplicate_found`; `resolve_delivered` and `resolve_abandon` match while a check waits and close
   it. Cancel, `expire_due`, replay and retention do not match a request in `needs_resolution`.
   While a check is being sent the request is `sending`, and `resolve_delivered` and
   `resolve_abandon` do not match it.
5. **Reads.** The queue depth read counts `checking`, the part of `needs_resolution` whose check is
   open, which is not added again to the total; the needs-resolution stats read leaves out checks that are
   open and before their deadline and counts them as `open_checks`. A check past its deadline that the
   sweep has not ended counts as held, with its age taken from the deadline. The due-age read also counts a
   check that is due and before its deadline.

## Update: the state of the duplicate look of a delivered class C request

The store holds the state of the look that ADR-0079 decisions 24 to 27 describe.

1. **Schema (migration 7).** The `request` table holds `effect_sends` (the class C mutation sends,
   less the ones that ended as not sent: `record_send_intent` adds 1 for a send claim that stores a
   settle delay, and `settle` takes it back when the settled result is `not_sent` (a late result
   does not), judged on the row as it was before the same statement cleared the settle delay),
   `dup_next_at` (the next try; empty means one hour after `updated_at`), `dup_generation` (the next
   generation to read), `dup_rows` (the rows seen so far) and `dup_result` (`clear`, `duplicate` or
   `not_checked`), with four named checks and a partial index on `updated_at` for delivered requests
   with two sends or more, no result and no duplicate. `duplicate_found` is reused.
2. **Two calls, both fenced and on the database's clock.** `next_duplicate_look` gives the due look
   (earliest first) or none, leaving out the excluded connections and a connection with a request
   `sending`, except for a look that is past its end, which is always given. It claims nothing.
   `record_duplicate_step` is one guarded statement that matches only a `delivered` request with no
   result and no duplicate whose `dup_generation` is the step's: a defer waits the longest of the
   sender's delay, 15 minutes and a quarter of the time since `updated_at`, never past the end; an
   advance moves to the next generation, due at once; a finish stores the result.
3. **A look changes nothing the retention or the reconciler reads.** No statement of a look changes
   `updated_at`, the state, the reason, the reference or `audit_owed`, so the retention windows do not
   move and no owed row is rebuilt for a look.
