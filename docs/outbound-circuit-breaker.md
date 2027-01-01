# Outbound circuit breaker: pausing sends to a connection that keeps failing

The outbound sender keeps one circuit breaker per connection. When a connection's vendor fails five
sends in a row, the breaker opens: the sender stops sending that connection's queued requests for a
short, growing wait, then lets exactly one request (or the read of one duplicate look) through to
test the vendor, and closes again when that gets an answer. While the breaker is open the queued
requests are not sent, are not marked as attempted and are not given an `attempt` row. They stay
queued and go out after the connection recovers.

The breaker exists to stop one failing vendor from turning every queued request into a failed or
ambiguous send. Each ambiguous answer ends a request in `needs_resolution` for an operator to
decide; during an outage the breaker holds that cost to about five such requests, plus one more for
each test of the vendor, and the rest of the queue waits.

Background: [outbound sender](outbound-sender.md) (the order of one attempt, spacing and the
backoff), [outbound requests](outbound-requests.md), [operator runbook](outbound-runbook.md).

## What you need to do

Nothing. The breaker has no setting, no switch and no manual reset. Its constants are fixed (see
"The states") and the longest wait it can impose is four minutes. This page says how to see it and
how to read what it did.

## Which results count

The breaker reads facts the sender already has for each send: the transport's outcome and reason,
the response status, and whether the answer was read as a throttle. It does not read a definition's
own rules, but the rules decide the last of these: an answer they read as a throttle is Neutral.
A 5xx answer to a mutation is never read as a throttle. Each send result is one of three signals.

| Result of one send | Signal |
|---|---|
| The connection could not be made, did not resolve, or failed before any byte was written (refused, timed out while connecting, a TLS failure) | Failure |
| A timeout, a reset or another transport error after the request may have been written and before a 2xx status line was read (a read or write error, a cancelled send, a refused reconnect) | Failure |
| The transport threw while sending | Failure |
| A 2xx status line was read but the deadline cut the body | Failure |
| A complete response with a status from 500 to 599 that was not read as a throttle (a 503 that carries a `Retry-After` is a Failure, unless a read definition's rule reads that status as a throttle) | Failure |
| A complete response with a 2xx, 3xx or 4xx status other than 429 that was not read as a throttle (this includes 401, 403, 404 and 422: the vendor answered) | Success |
| A 2xx status line was read but the body was over the cap, truncated, unreadable or encoded | Success |
| A complete 429 response, or any answer the sender read as a throttle (for example a status on a mutation's not-processed list that carries a `Retry-After`) | Neutral |
| A refusal by the sender's own policy or capacity (an invalid request, a destination the guard refused, a busy resolver, this server's own addresses that could not be read, a local resource limit, a deadline that ran out before the connect) | Neutral |
| A 2xx answer before the body was acknowledged, an unrecognised outcome, or a status outside 200 to 599 | Neutral |
| Anything that stops a send before it starts: a paused or denied connection, an unknown authority, a claim that is too short, an unavailable audit store, a spacing or quota hold, a failed token call of an OAuth connection (no access token could be had, so nothing went to the resource), a lost leadership, a stop request | no signal |

What the three signals do:

- A **Failure** adds one to the connection's run of consecutive failures.
- A **Success** ends the run.
- **Neutral** and **no signal** change nothing. A throttle is the vendor asking for slower sends, not
  a failed vendor, so it neither counts toward opening nor resets a run of real failures: a vendor
  that alternates 503 and 429 still opens the breaker. The wait after a throttle is the job of the
  sender's [quota group hold](outbound-sender.md#quota-groups), not of the breaker.

A `401` is counted as a Success because the vendor answered. A rejected credential already holds the
connection through the sender's own credential hold, and counting it again would penalise it twice. The same holds for a `401` to a request sent with an OAuth access token: a refused token is
handled by the sender's token rules, not by the breaker.

## The states

| State | Meaning |
|---|---|
| Closed | Sends go out as usual. A connection that has had no recent failure has no breaker entry at all |
| Open | No sends until the open wait ends. The connection's queued requests are left unclaimed |
| Half-open | The wait has ended. One request is sent, or one duplicate look read, to test the vendor; no second one goes until that test has an answer |

The values are fixed:

| Constant | Value |
|---|---|
| Consecutive failures that open the breaker | 5 |
| Longest gap between two failures of one run | 300 seconds (a longer gap restarts the count at one) |
| First open wait | 30 seconds |
| Longest open wait | 240 seconds |
| Wait growth | doubles for each test that fails: 30, 60, 120, 240, 240 and so on |
| Lease on a test that never gets an answer | 120 seconds (the claim length) |
| Wait given to a request that meets a half-open breaker with a test in flight | 5 seconds |

How it moves:

1. **Closed to open.** The fifth consecutive failure (each within 300 seconds of the one before)
   opens the breaker for 30 seconds.
2. **Open.** A request is not sent. Results that arrive from sends made before the breaker opened
   are ignored: only the test can close the breaker or lengthen the wait.
3. **Open to half-open.** The first request that reaches the connection at or after the end of the
   wait becomes the test. The check and the grant are one step, so across all workers only one
   request is ever the test at a time.
4. **Test result.** A Success closes the breaker and forgets the run. A Failure opens it again for
   twice as long (up to 240 seconds). A Neutral result leaves the breaker half-open and frees the
   slot, so the next request is the next test; a connection that only ever answers 429 therefore
   sits half-open, sends one request at a time, and shows in the half-open count.
5. **A test that is never sent** (a pause, a hold, a lost leadership or a stop request meets the
   request first) frees the slot and counts for nothing. A test that is sent but never gets a
   result frees itself after its 120 second lease, so a connection cannot stay half-open forever.

The test is a real queued request or the read of a duplicate look
([outbound sender](outbound-sender.md#the-duplicate-look-of-a-delivered-class-c-request)): there is
no separate probe. A test that fails with an ambiguous answer (a timeout or a reset after bytes may
have been written) ends a mutation request in `needs_resolution`, as any ambiguous send does. At the
240 second wait that is at most about 360 tests a day through a total outage, and a test that fails
before any byte is written (the usual connect failure) ends the request in `retry_wait`, not
`needs_resolution`.

## What an open breaker does to a request

An open breaker is checked early, right after the sender's spacing check and before anything is
read or opened. A deferred request:

- does not read the connection or its credential, renders and sends nothing, and writes no
  `send_intent` or `outcome` audit row and no `attempt` row. No byte can leave: the first byte is
  only written after the send intent is stored, which comes later in the order of one attempt (a
  duplicate look has no intent; it is held here too, before its `attempted` row and its read);
- is not claimed at all in the normal case. The claim loop leaves the connections whose breaker is
  open out of the claim, so no attempt number is added, no due time is rewritten and the request
  keeps the state and reason its last attempt gave it;
- can still be claimed and given back in one rare race: the breaker opens between the moment the
  claim loop reads its list and the moment the claim is made. That claim is returned unsent to
  `retry_wait` with the reason `paced` (the stored reason is kept when an audit row is still owed, which with the claim guard applies to a
  `pending` request that carries the flag),
  due when the wait ends (at least one second), with no audit row. This case does add one
  to the attempt number, as every claim does; it is not refunded. See the attempt counter in the
  [sender's known limits](outbound-sender.md).

A paused connection that is also open is deferred as open. When the wait ends, the request or
the look that would be the test meets the pause and goes back unsent, without counting; pause and
resume do not reset the breaker. While the breaker is open and its wait has not ended, the breaker
answers first; once the wait has ended, the pause wins.

A host or credential edit does not reset the breaker either. The worst case is the longest open wait
of four minutes.

### A request's own expiry

An open breaker never extends a request's life and never makes a request send after its expiry. The
sweep that ends requests as `expired` when they run out of life before they were delivered does not depend on the breaker, so a request still
queued behind an open breaker when its expiry passes ends `expired` (24 hours by default,
7 days at most). During a long outage the queue holds those requests and counts them toward the
queue cap, as it does for requests waiting in `needs_resolution`, so new submits are refused with
`queue_full` once the cap is reached.

## Leadership and restarts

The breaker lives in the memory of the replica that is the leader. Nothing is written to the
database.

- After a change of leader, or after a restart, the breaker on the new leader **starts closed** and
  learns from new sends. Until it has seen five consecutive failures it will send to a vendor
  the previous leader had already found to be failing. Each of those that is ambiguous ends a request
  in `needs_resolution`, so the limit is five more requests to such a vendor after a handover. The
  sender's spacing and throttle holds are lost the same way.
- Every admission and every claim carries the leader's epoch. The first one under a higher epoch
  clears the whole table (a new term starts empty) and makes every earlier send's result stale, so
  a result of the earlier term that arrives after that is ignored. A result that arrives before
  the first admission or claim under the new epoch is counted, and that first call empties
  whatever it counted. A lower epoch (a late worker of an older term) is let through untracked and
  its result is not counted, and a call with no fence is let through untracked and stopped later by
  the fence check.
- A replica that is not the leader clears the breaker and sets its gauge to 0, so a follower does not
  keep exporting a count of open circuits. The clear happens when the replica's sender next finds it
  is no longer the leader, not at the instant the lease is lost.
- The health read and the panel (see "Seeing it") show the **leader's** breaker only. The server reads
  a snapshot of the table only while this replica believes it holds leadership, and passes that
  leadership's epoch; a snapshot for any other epoch is empty. On a replica that does not believe it
  is the leader, the circuit is unavailable, not closed. The one window is between a lost lease and
  the replica's next leadership check: until that check notices the loss, the replica still answers
  from its old table. More than one server replica is not supported today (a second replica may be
  enabled only after the safe-to-scale gate in the HA delivery matrix is met).

## Safety properties

- **One test at a time.** The grant of the test and the check for one in flight happen in one
  critical section, so any number of workers cannot start two tests for one connection.
- **No lock across work.** The breaker's lock is held only for short, in-memory steps. It is never
  held across a send, a store call, a log line, a metric update or an audit write. The sender does
  those after the breaker call returns.
- **Bounded memory.** An entry exists only while a failure run is going or the breaker is open or
  half-open; a Success, a close, a leader loss and a new epoch remove entries. The table holds at
  most 4096 connections, which is more than the 1000 connections the store allows. When the table is
  full, entries idle longer than the failure window plus the longest open wait are dropped first; if
  it is still full, a new connection is sent to untracked (its failures are not counted).
- **If the breaker itself fails** (for example a lock or memory failure inside it), the send is
  admitted as if there were no breaker and its result is dropped. The breaker reduces load on a
  failing vendor; it is not a safety control, and an internal fault must not stop delivery. A
  persistent internal fault would show only as the signals counter below not moving.
- **It never changes how an answer settles.** The breaker reads the result after the sender has
  classified it and affects only whether a later request is sent now or later.

## Seeing it

### The panel and the health read

The state of each connection's breaker is shown in the **Outbound connections** panel of the
Integrations page, and answered by `GET /api/v1/outbound/connections/health` and the MCP tool
`list_outbound_connection_health`. Each gives the circuit state (closed, half-open or open with the
seconds until the next test), the failure count of a run that is going, and one health word. It is a
snapshot of the moment it is read. The three need `OutboundConnection:Read` and
`OutboundRequestAll:Read`, because the queue counts cover every submitter's requests.

The figures are the **leader's**: the breaker is in the leader replica's memory and nothing is stored.
A replica that does not believe it holds leadership reads the circuit as unavailable (the panel says
"Not available on this replica") and the health word is `unknown`, unless the connection is paused or
holds a request. A replica that has just lost leadership still answers from its old table until its
next leadership check notices the loss; with the one replica supported today, there is no second
replica whose figures could differ. After a change of leader the new leader's figures start closed,
as described in "Leadership and restarts".
The snapshot is one lock and a copy of the table; it is not `noexcept`, and a failure to take it is
shown as an unavailable circuit. See [the connections guide](outbound-connections.md#health-and-the-panel).

### Metrics

All four are per replica and pre-seeded at 0. No label names a connection, pack or definition. See
the [metrics reference](user-manual/metrics.md).

| Metric | Type | Meaning |
|---|---|---|
| `yuzu_server_outbound_circuit_transitions_total{to}` | counter | One per transition. `to` is `open`, `half_open` or `closed`. A failed test counts `open` again |
| `yuzu_server_outbound_circuit_signals_total{signal}` | counter | One per send result that reached the breaker. `signal` is `failure`, `success` or `neutral` |
| `yuzu_server_outbound_circuit_deferred_total` | counter | Claims given back unsent by the breaker (the rare race above, or a half-open breaker whose test is still in flight) |
| `yuzu_server_outbound_circuit_connections{state}` | gauge | Connections in each state now on this replica. `state` is `open` or `half_open`. 0 on a replica that is not the leader |

A gauge of `open` above 0 for a long time usually means a vendor that keeps failing its tests. An
open circuit stays counted until a claim, or a duplicate look, for that connection next finds its
wait over, so a connection with nothing queued (its requests expired or were cancelled, or it was
deleted) can keep the gauge above 0 until a change of leader or a restart. To be told when a breaker
opens, watch the counter `yuzu_server_outbound_circuit_transitions_total` for `to` = `open`, not the
gauge alone. Because the metrics carry no connection label, the audit rows and the log say which
connection.

### Audit rows

| Action | When |
|---|---|
| `outbound.request.circuit_opened` | the breaker opened, including a re-open after a failed test |
| `outbound.request.circuit_closed` | a test succeeded and the breaker closed |

Both are written after the request that caused the transition has settled, through the same sink as
the other outbound audit rows, with the principal `system:outbound-sender` and the result `recorded`.
The target is that request. The detail is `key=value` pairs separated by one space and holds ids and
fixed words only, for example
`connection=7 pack=<pack> definition=<definition> attempt=1 from=closed to=open failures=5 open_seconds=30`.
It never holds a variable value, a credential or any text the vendor sent. A move to half-open writes
no audit row.

Each action is written at most once per connection every 5 minutes, and the two actions are counted
apart, so a breaker that flaps leaves a trail without filling the log. For a connection that flaps,
the last row is not always its current state: the log lines below are not throttled and show it;
the gauge counts connections in total and the counters count events. A refused or failed audit
write never blocks a send or a transition, and is not retried. See the
[audit log reference](user-manual/audit-log.md).

### Log lines

The server logs fixed text with no request id and no vendor text, at most one line per transition:
`warn` when a breaker opens ("connection 7: circuit open after 5 consecutive failures, no sends for
30 s") and when it re-opens after a failed test, and `info` when it goes half-open and when it
closes.

## Known limits

- **A run of failures to one kind of request can pause the whole connection.** The breaker is per
  connection, not per definition. Each wait is at most the 240 second open wait, but a test that
  fails opens the breaker again, so the pauses repeat for as long as the requests chosen as tests
  keep failing. A test that gets a Success ends the pause. Fixing the vendor, or cancelling the
  failing requests so that a healthy request is the next test, lets the breaker close.
- **A local fault before the first byte is counted like a vendor fault.** A local cause of a failed
  connect (a certificate or bind problem on this server) cannot be told apart from an unreachable
  vendor at this point and counts as a Failure. The effect is only a slower repeat of a failure that
  would recur on every request.
- **The test is a real request, or the read of a duplicate look.** The breaker sends no separate
  probe. An ambiguous failed test on a mutation ends in `needs_resolution` for an operator (for a
  class C mutation, with an open check first: see [outbound
  sender](outbound-sender.md#the-automatic-check-of-a-class-c-request)).
- **State is lost at a handover or restart.** See "Leadership and restarts": up to five more sends
  go to a vendor the previous leader knew was failing.
- **A request can stay queued for its whole life behind an open breaker.** It then ends `expired`
  without a further send. See "A request's own expiry".
- **No per-connection thresholds, no manual reset, no per-definition breaker.** The constants are
  fixed, and a pause, a resume or an edit does not reset the breaker.
- **The read surface is the leader's, and there is no alert rule.** The panel and the health read show
  the state of one connection, but only from the leader's memory and only as a snapshot; another
  replica shows it as unavailable. The gauge, the audit rows and the log remain the ways to watch for
  a change. Queued requests behind an open breaker stay due and unclaimed, so a reading that only looks
  at the age of the oldest due request does not show the cause: the gauge and the health read do.
