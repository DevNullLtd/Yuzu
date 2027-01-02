# ADR-0079: Outbound sender: claim, send intent, settle, recovery and delivery handling

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
- **Date:** 2026-12-19
- **Authors:** jcass931 (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner. Owner approval given for the decisions below.
- **Related:** ADR-0036 (errors are never an empty answer), ADR-0077 (connection store), ADR-0078
  (request store), ADR-2002 (fenced leader election); `docs/outbound-sender.md`,
  `docs/outbound-delivery-contract.md`; issue #9382.

## Context

The queue (ADR-0078) holds requests. Something must claim one, decide it is still allowed, send it
and record what came back, and a crash or a paused leader must not cause a mutation whose send
may already have started to be sent again.

## Decision

1. **The claim, the send intent and the settle are single writes, each under the leader epoch
   fence.** A request is `sending` only while it holds an attempt token and a claim. The `attempt`
   row is the durable send intent; its insert checks the token, the claim's expiry and the epoch, and
   locks the request row so a reclaim either sees it or skips the row.
2. **Reclaim never returns a request to `pending`.** An expired claim with an `attempt` row ends
   `needs_resolution` (ambiguous), with `audit_owed` set; without one it returns to `retry_wait`.
   Reclaim takes its row locks first and reads the `attempt` table in a later statement, so an intent
   committed before the lock is seen. It is two statements in one transaction on purpose: a single
   statement could read the `attempt` table in a snapshot older than the row lock and return a
   request to `retry_wait` whose intent had just committed.
3. **A stale settle changes no state.** It stores the result on the `attempt` row as a late result,
   insert-only, and counts. A sender that knows it has lost leadership takes the same path: the
   settle cannot run, so the late result is recorded and counted, and the request is left to expire
   and be reclaimed. One mark is the exception (Decision 19 to 23): a late `probe_found_many` also sets
   `duplicate_found` on the request, in the same transaction, only when the attempt took the late
   result, and changes nothing else on the request.
4. **Send-time checks are repeated on the claimed row**, on one snapshot of the connection. A pause
   and a store or credential-decrypt trouble hold the request; the other refusals end it `dead`. This
   departs from the original design for pause only (it says `dead`): a held request needs no operator, while a
   `dead` one does. An operator can send a `dead` request again by replay, which keeps its place under its
   key; the pause rule stands, and a replayed request on a paused connection waits like any other held
   request, until its lifetime ends. The pre-send recheck is also stricter than the spec: the whole
   send must fit in the claim. This is checked before the send intent is written, so a request that starts late is held (`claim_too_short`, back to `retry_wait`, no attempt row), not sent. The same check runs again after the intent because the clock moves between the two; if it fails then, the attempt row already exists and the request ends `needs_resolution` through reclaim (the narrow case).
5. **`audit_owed` is set by the settle statement, by a denial release and by a reclaim to
   `needs_resolution`, and cleared after the audit row for that outcome is stored.** An audit
   failure after an effect never causes a send that the settle would not have caused: the request
   keeps the state the settle gave it. The flag is one boolean per request, not per attempt, and the
   sender does not claim a `retry_wait` request while its flag is set (Decision 13), so a later
   attempt's stored audit row does not clear an earlier attempt's debt for a request that settled to
   `retry_wait`. The one case the guard does not cover is a `pending` request that already has the
   flag set (no statement of the store leaves one), which is claimed; it is therefore **advisory** there
   (owner approval given, no schema change): `attempt.result` keeps every outcome. Part 2's
   reconciler works from the stored request columns, and while the flag is set the expiry of the
   request keeps the stored reason.
6. **The sender has its own job thread** (`outbound_request.deliver`, `FencedLeaderOnly`) so a send
   does not stall the schedule thread. Part 1 ran one worker on it; part 2 runs four (Decision 9).
7. **Part 1's result table was one conservative table for every guarantee class.** Part 2 replaces
   it (Decision 10); an ambiguous send is still never repeated.
8. **The sender's source of truth for "may this submitter still send" is a seam**
   (`SubmitterAuthority`): the Administrator grant today, replaced by `OutboundRequest:Execute` in
   PR 1.8.

## Consequences

- A delayed former leader can still finish an HTTP request it already began; the fence and token stop
  it changing database state, not the network.
- An in-flight send is not stopped by a pause, a delete or a shutdown; shutdown can wait about 31
  seconds by design (not asserted on every path; local work such as a CA bundle load can add to it).
- Vendor text never reaches an audit row, a log or a metric label.
- Lifetimes: the sender thread is joined first; the binding-mismatch sink and the `SecretCodec`
  decrypt-failure audit hook (both capture `ServerImpl this` and the audit throttle) are cleared
  before their store or codec is destroyed. The table is in `docs/outbound-sender.md` (Lifetimes).

## Accepted limits (owner approval given)

Each is recorded in `docs/outbound-sender.md`, "Known limits".

- **The `audit_owed` flag is one boolean per request.** The reconciler (Decision 13) clears it after
  it writes the row; the limits of one flag per request are stated in Decision 13.
- **Transient causes end a request `dead`.** A changed pack digest, a definition no longer shipped
  or allowed, a removed connection and an invalid connection row are denials. A build with a
  different pack digest therefore ends the queued requests of that pack. The deployment contract
  is a hard cutover (a fresh deployment, no in-place, rolling or mixed-version upgrade), so no
  drain procedure is given.
- **A check-to-send window.** A pause, role removal or edit that lands after the pre-send checks does
  not stop that one send; this follows from the transport having no cancel.
- **A lost response to the intent insert ends `needs_resolution`.** The attempt row is committed and
  nothing was sent; reclaim is conservative (an attempt row means a send may have started).
- **Per-attempt audit rows are not throttled** (only the pre-send holds are). Under a long vendor
  outage this writes a `send_intent` row, an outcome row and an `attempt` row per retry; attempt
  rows are deleted with their request by the retention prune, 180 days after the request ended
  (see ADR-0078, "Update: retention").
- **The decrypt-failure audit row is throttled per detail** (5 minutes) by the sender hook, while
  ADR-0010 Decision 3 audits every decrypt failure. The counters are not throttled. See the note in
  ADR-0010.

## Update: part 2, delivery handling (PR 1.7)

9. **At most one request is `sending` per connection, enforced in SQL, with four workers.** The
   claim is a short transaction that takes a claim lock (an advisory lock of its own, not the
   enqueue lock) and then claims the oldest due request of a connection that has none `sending`.
   Without the lock two workers could both pass the check under READ COMMITTED. The check counts
   every `sending` row, including one whose claim has expired and waits for reclaim: its former
   sender may still be sending. Fairness between connections is not built beyond this: a pool and
   one request per connection stand in for it. The pool is inside `OutboundSender::run()`, which
   starts the extra workers and joins every one of them before it returns, so the seam gate's join
   of the sender thread covers every worker.
10. **Per-result handling replaces the conservative table.** Delivered, and a success whose
    reference or body could not be read (`delivered_reference_unknown`, flagged in the audit row),
    end `delivered`. The exception is a definition whose rules for that status have conditions on the
    body: a complete success answer whose body or conditions cannot be read, or that such a rule calls
    ambiguous, is ambiguous and waits as every ambiguous answer does. A definition with a `job` is a
    second exception: it never ends `delivered` on an assumed effect (a redirect, a cut-off success, an
    answer that no rule matched, a reference that could not be read), and an answer that says a job was
    started waits for an operator as every ambiguous answer does. A definite refusal ends `dead`;
    a refused credential (401) waits 15 minutes in
    `retry_wait` and holds the connection for the same time (a rotated credential is an operator's
    fix, and ending the request `dead` would burn every request queued behind one bad credential;
    the delivery contract's original table says `dead` for a definite rejection, so this departs from it for 401 only); a
    throttle, a not-sent and a no-effect answer wait the larger of a capped exponential backoff with
    full jitter and the vendor's `Retry-After`; every ambiguous answer waits for an operator. A
    class A request with an ambiguous answer is handled as class D: there is no re-send in the
    vendor's dedup window, because the only pack shipped is class D and a re-send path with
    no caller is the code that can send twice. A class C request gets the automatic check of the
    update "the check of an unclear class C send" below, which is a read and never a send.
11. **`Retry-After` is a floor.** A stated wait longer than the request's life ends the request
    `dead` with the reason `throttle_beyond_horizon`; so does a throttle at or after the request's
    own expiry. The request ends, but the connection is still held for the vendor's stated wait (at
    most 72 hours), so the requests queued behind it respect the vendor's delay. There is no attempt
    cap: the request's expiry bounds it.
12. **Spacing is in memory.** A minimum interval between the sends to one connection and the
    connection holds of Decision 10 and 11 are kept in the process and lost on a restart or a change
    of leader. The database state is the truth for safety; spacing only reduces load on a vendor.
13. **The `audit_owed` reconciler** is a leader-only job (`outbound_request.audit_reconcile`) on its
    own thread. It writes the outcome row from stored columns only and clears the flag; it never
    changes a request and holds no transport, so no path from an audit failure leads to a second
    send. It is at least once: a stop between the row and the flag writes the row again, marked
    `reconciled=true`. **The claim does not take a `retry_wait` request whose flag is set**
    (`claim_next` skips it): the retry waits until the row is stored, by the sender's own write, by
    the reconciler or by an operator cancel or resolve that writes it first (a replay, which works on a
    `dead` request only, writes the owed row of that request first). When the sender's own
    write failed, the wait is at least until the reconciler's first pass after the request has been
    unchanged for 10 seconds (passes run every 30 seconds), and lasts while the audit store cannot
    take the row. A keyed request held this way holds its key, as any earlier request of the key
    does. Nothing is sent twice and no request is left `sending`: settle, release and reclaim still
    take a `sending` request out of that state. The wait is visible as `audit_pending` and
    `blocked_by` on the single get, in `yuzu_server_outbound_audit_owed_oldest_seconds` and in the
    alert `YuzuOutboundAuditOwedStale`. The guard reads `audit_owed` only (never `submit_audit_owed`), and only for
    `retry_wait`: a `pending` request that already has the flag set is still claimed (a `pending`
    request has no outcome row that could be built), and no statement of the store leaves a pending request
    owed (the resolve changes and the replay do not match a request that owes its row). The expiry of a request that owes its row (`expired`) keeps the stored reason, so the
    reconciler writes one row from the stored columns with that attempt's reason and number. A later
    claim that ends `dead` or `needs_resolution` writes its own reason, and the row describes that
    outcome. The sender never claims a delivered or dead request again, and a needs-resolution one only as the check of a class C mutation while its check is open (only an
    operator's replay of a `dead` request or `send_again` of a `needs_resolution` one queues it
    again, as a new generation, after any owed row is written), so their rows are exact, and no
    send and no state change follows.
14. **The settle stores the vendor's reference** (`external_ref`, at most 256 bytes) on a delivery.
    The audit row says whether a reference is held, never its value.

### Consequences of part 2

- Spacing state is not shared between replicas and not kept across a restart; after a handover a
  queued request can get one more throttle answer.
- The attempt counter counts every claim, a claim given back for spacing included, so the backoff
  ceiling can grow faster than the number of sends.
- A slow vendor can hold up to four workers when there are more connections than workers.
- Shutdown still waits for the sends in flight, which now run side by side: the wait is the same
  about 31 seconds by design (not asserted on every path), not longer for more workers.

## Update: per-connection circuit breaker

15. **One circuit breaker per connection, in memory, on the leader.** Five consecutive failed sends
    to a connection, each within 300 seconds of the one before, open it. The wait is 30 seconds,
    doubling for each failed test up to 240 seconds; then one request is the test and a success
    closes it. The constants are fixed: a per-connection setting would be a schema, REST and MCP
    change with no caller yet. There is no manual reset. A failure is a failure before any byte was
    written, a timeout or reset after the request may have been written, a transport throw, a 2xx
    status line with the body cut by the deadline, or a complete 5xx answer that was not read as a
    throttle. A throttle answer (429, or any answer read as a throttle) and a refusal by the sender's
    own policy are neutral: they neither count nor reset a run. Any other answer, including 401, 403
    and 404, is a success, because the vendor answered; a refused credential is already held by
    Decision 10.
16. **Where it sits.** The check follows the spacing check and precedes everything that reads the
    connection, so a deferral writes no `send_intent` and no `attempt` row and no byte can leave. The
    claim excludes the connections whose breaker is open, so those requests get no attempt number and
    no due-time rewrite. A claim that reaches the check while the breaker is open (a rare race) is
    given back unsent as `paced`. The test is a real queued request, claimed under the same one
    in flight per connection rule as Decision 9, or the read of a duplicate look (decision 24), which
    is not claimed.
17. **State is not persisted and a handover starts it closed.** The attempt table has no connection
    column and no time index, and a result string does not tell a local fault from a vendor one, so
    seeding a new leader would be a schema change. A new leader sends up to five more requests to a
    vendor that was already failing, as the spacing state of Decision 12 is lost. Every admission and
    every claim carries the leader epoch: the first one under a higher epoch clears the table and
    makes the results of earlier sends stale (a result that arrives before that call is counted and
    that call empties it), and a lower epoch is let through untracked.
18. **It fails open and holds no lock across work.** The breaker reduces load on a vendor; it is not
    a safety control, so an internal failure admits the send and drops the signal. Its lock covers
    short in-memory steps only, never a send, a store call, a log line, a metric or an audit write.
    The table is bounded at 4096 connections. Opening and closing write the audit actions
    `outbound.request.circuit_opened` and `outbound.request.circuit_closed` (throttled, principal
    `system:outbound-sender`) and four metrics with no connection label.

### Consequences of the circuit breaker

- A request queued behind an open breaker is not sent and ends `expired` when its own expiry
  passes; the queue holds it, and counts it toward the cap, until then.
- One failing kind of request can pause the whole connection: the breaker is per connection, not
  per definition. Each wait is at most four minutes, but a failed test opens the breaker again, so
  the pauses repeat while the tested requests keep failing.
- A failure of the local side before the first byte (a certificate or bind problem on the server)
  counts like a vendor fault.
- No read surface and no alert rule ship with it: the gauge, the audit rows and the log are the
  signals. See `docs/outbound-circuit-breaker.md`.

## Update: the check of an unclear class C send

A mutation whose pack declares guarantee class C (`probe_reconcile`) names a check request: a GET
that finds the record carrying the request's wire key. The sender sends it.

19. **A class C request waits in `needs_resolution` with an open check.** An unclear send of such a
    mutation (an ambiguous answer, an exception after the intent, or a claim lost after the intent)
    settles to `needs_resolution`, and the settle opens a check: due after the declaration's
    settle delay, with a deadline of that delay plus one hour, fixed when the unclear send is recorded (by the
    settle, or by the reclaim of a claim lost after the intent)
    and never extended. The request waits in `needs_resolution`, not in `retry_wait`: `retry_wait`
    means "send this again": a request in it is claimed and its mutation is sent, which
    is the duplicate this class exists to prevent. No statement moves a request with an open check to `pending`, `retry_wait` or `dead`.
20. **A check is a claim.** After the delay the claim hands the request out again
    (`needs_resolution` to `sending`), in one order by due time with the sends so neither starves
    the other, under the same one-in-flight, exclusion and fence rules. It runs the same send-time
    steps as a send, with the allow and digest checks on the mutation's definition, the check
    request rendered with no variables and the same wire key, and every exit before the send giving
    the claim back to `needs_resolution` or leaving it to expire and be reclaimed there (a denial ends the check with the reason `probe_` and the
    refusal's name; a credential fault shows in a view as the one reason `probe_credential_problem`). Each check raises the attempt number.
21. **The answer is read by `evaluate_probe`, and only a complete answer counts.** One row is
    `delivered` (`probe_found`, or `probe_found_reference_unknown`); none ends the check and an
    operator decides (`probe_found_none`); more than one ends it with `duplicate_found` set, which
    refuses `send_again` and `replay` (`probe_found_many`); any answer that decides nothing asks again
    (`probe_retry`) until the deadline. Nothing sends the mutation again. A finding of none says the
    check did not find a record this account can see; it is not proof that none exists.
22. **The deadline holds whatever the connection is doing.** Housekeeping ends the checks past their
    deadline before it claims, for every connection (`probe_timed_out`, an owed audit row). A request
    that already owed its row keeps its reason unless it is the check's own (`probe_retry`,
    `probe_lost`), which become `probe_timed_out`; `ambiguous_send`, `sender_exception` and
    `claim_lost_after_intent` are kept. A lost check claim goes back to `needs_resolution`
    with its check open. A check that finds more than one row but whose settle is stale or fails is
    recorded as a late result and, alone among the late results, also sets `duplicate_found`, so
    the refusal of `send_again` and `replay` holds for every finding that was recorded; a resend queued before the late result
    arrived is not withdrawn (if it ends `dead`, a replay of it is refused), and if that write fails nothing records the finding. A late single match
    stays on the attempt only.
23. **Audit and metrics.** The rows of a check carry ` probe=true`, and an outcome row with a finding
    ends ` finding=<none|one|many>`, both built from the stored reason so the sender's row and the
    reconciler's agree. `yuzu_server_outbound_probes_total{finding}` counts what each check came to
    and `yuzu_server_outbound_probes_open` is the gauge of open checks; the needs-resolution gauges and
    alerts leave out requests whose check is open and before its deadline (one past it, not yet ended
    by the sweep, counts as held), and the due-age gauge counts a check that is due.

### Consequences of the check

- A request with an open check holds its ordering key, as any `needs_resolution` request does.
- `send_again` is refused while a check is open. After a check found more than one row `send_again` and `replay` are both refused.
  `delivered` and `abandon` stay allowed and close the check.
- The check covers the current generation only, finds nothing after a vendor that indexes slowly, and
  is blind to a record the connection's account cannot see (above all after the credential changed).
  Its finding of none is final for that check. A delivered request that was sent more than once is
  read once more for every generation by the duplicate look (below).
- With no leader nothing ends an overdue check; the next leader's first pass does.
- See `docs/outbound-sender.md` ("The automatic check of a class C request").

## Update: the duplicate look of a delivered class C request

An operator's `send_again` and `replay` each raise the generation by one, and the wire key is derived
from the request id and the generation, so two sends of one request carry two different keys and the
vendor can hold a record for each. A check covers one generation and stops at its first finding. After
the request is `delivered`, the sender reads once more, for every generation, and flags the request
when the vendor lists more than one record in all.

24. **One look, once, an hour after the delivery, for a request sent more than once.** A look is made
    for a `delivered` class C request whose mutation was sent at least twice (the store counts a
    send when it records the intent of a mutation, and takes it back when the settle stores
    `not_sent`; an automatic retry after any other result counts, a check and the sends of other
    classes do not), with no duplicate recorded and no look finished. It is due
    `kDuplicateLookDelay` (one hour) after the delivery. A request with one send is not looked at,
    so that a delivery does not cost a vendor read.
25. **It only reads.** A look never sends a mutation, and it never calls `settle`, `release_unsent`,
    `record_send_intent`, `record_late_result` or `mark_audit_written`, and never moves a request.
    It reads the pack's check request, rendered with no variables and with the wire key of
    generation g for g = 1 to the request's current generation, one read for each step, and passes
    the same send-time steps as a check (the pacer, the circuit breaker, the quota group, the
    credential). It counts a row only when every returned row carries exactly that key
    (`classify_probe_result`); none, one and many count as 0, 1 and 2 rows. Two rows in all end the
    look as `duplicate` and set `duplicate_found`; the last generation read with fewer ends it as
    `clear`, which is not proof that no other record exists. An answer that decided nothing asks
    again later, and seven days after the delivery (`kDuplicateLookLimit`) the look ends as
    `not_checked`, as does a look the send-time steps refuse (a denial).
26. **It runs where the sender already has a pass, and it is bounded.** The housekeeping worker makes
    the look, only after a claim that attempted nothing, so claiming always goes first, and
    the sender makes at most one vendor read for looks every `kDuplicateLookInterval` (10 seconds; a
    new leader starts its own interval), examining at most `kMaxLooksPerPass` (20) due looks in a
    pass. No thread, job or `server.cpp` wiring is added. The same leader gate and epoch fence
    apply.
27. **The finding is audited before it is stored, and storing changes nothing else.** The sender
    writes an `outbound.request.duplicate_check` row (`attempted` before each read, `success` for
    `clear`, `recorded` for `duplicate` and `not_checked`), and only then the store step, which is
    one guarded statement under the epoch fence. It sets `dup_result`, and `duplicate_found` for a
    duplicate, and never changes the request's state, reason, reference, `updated_at` or
    `audit_owed`. A crash between the row and the store step repeats the step: at worst one more
    read with its `attempted` row, and a second final row. The audit row is the record of the
    finding: if no later read gives a usable answer, the look ends `not_checked` and only the
    `duplicate` row names the duplicate. `yuzu_server_outbound_duplicate_checks_total{result}`
    counts the outcomes, and one error log line names a duplicate by ids.

### Consequences of the duplicate look

- A look is made only on a pass that found nothing to send or check. A server that is never idle
  neither looks nor ends a look until it is; a look past seven days then ends as `not_checked` with
  no read.
- Only `delivered` requests, and one look for each, so a record that appears later is not looked for.
- A read that hangs holds the housekeeping worker for up to the send deadline, as a send holds its
  worker. A token call that hangs holds it too, up to 10 seconds for each look examined on an OAuth
  connection.
- A look holds no claim, so sends of the same connection can overlap its read, one at a time, and the
  spacing between the read and those sends is not kept. It writes no send intent; its `attempted`
  audit row comes before its first byte.
- A look's answer feeds the credential hold, the quota group hold and the circuit breaker as a
  check's does, so a vendor that refuses or fails the read can delay the connection's sends.
- A look reads the connection as it is at that time: after a change of host it asks the new host,
  and can end `clear`.
- No alert rule ships with it. No shipped pack is class C.
- See `docs/outbound-sender.md` ("The duplicate look of a delivered class C request").
