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
   as ambiguous.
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
    end `delivered`; a definite refusal ends `dead`; a refused credential (401) waits 15 minutes in
    `retry_wait` and holds the connection for the same time (a rotated credential is an operator's
    fix, and ending the request `dead` would burn every request queued behind one bad credential;
    the delivery contract's original table says `dead` for a definite rejection, so this departs from it for 401 only); a
    throttle, a not-sent and a no-effect answer wait the larger of a capped exponential backoff with
    full jitter and the vendor's `Retry-After`; every ambiguous answer waits for an operator. A
    class A request with an ambiguous answer is handled as class D: there is no re-send in the
    vendor's dedup window and no probe, because the only pack in this release is class D and a
    re-send path with no caller is the code that can send twice.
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
    outcome. The sender never claims a delivered, dead or needs-resolution request again (only an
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
    in flight per connection rule as Decision 9.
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
