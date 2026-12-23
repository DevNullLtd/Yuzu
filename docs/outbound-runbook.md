# Outbound requests: operator runbook

For the administrator who looks after the outbound queue. It says what each state means, what you
can do about it, how to decide when a request is stuck in `needs_resolution`, and what that looks
like for the one pack in this release (ServiceNow, which runs as guarantee class D).

Background: [outbound requests](outbound-requests.md), [outbound sender](outbound-sender.md),
[connections](outbound-connections.md), [the ServiceNow pack](outbound-servicenow-pack.md). The operator actions are
`POST /api/v1/outbound/requests/{id}/cancel` and `POST /api/v1/outbound/requests/{id}/resolve`,
with the MCP tools `cancel_outbound_request` and `resolve_outbound_request`.

## The rule to remember

**Sending a request again can deliver it twice.** If the first attempt reached the vendor, the
vendor may already have acted on it, and a second send is a second effect (a second ticket, a second
record). Yuzu cannot tell. The vendor in this release gives the server no way to check, so the
decision is yours, and the server asks you to confirm it each time.

## What each state means, and what you can do

| State | Meaning | Your action |
|---|---|---|
| `pending` | queued, not yet claimed | `cancel` if it should not be sent |
| `sending` | the sender holds it and is sending now | none. `cancel` is refused (`in_flight`); wait for the attempt to finish |
| `retry_wait` | not sent or not delivered; the sender will try again | `cancel` if it should not be tried again. Otherwise wait, and fix the cause (a paused connection, a refused credential, a vendor that keeps failing: see "When a connection's breaker is open"). A vendor throttle or a quota group hold needs no fix: see "When the vendor throttles". A `pending` or `retry_wait` request behind an open breaker keeps its state until the breaker closes |
| `needs_resolution` | the outcome is unknown: the request may or may not have reached the vendor | decide, then `resolve` (below). Nothing moves this request on its own |
| `delivered` | finished: sent, or marked delivered by an operator | none |
| `dead` | finished: refused by the vendor or ended by a send-time check | none. To try again, submit a new request with a new caller key |
| `expired` | finished unsent: it was not sent before its expiry | none. Submit again with a new caller key |
| `cancelled` | finished: an operator cancelled it before it was sent | none |
| `abandoned` | finished: an operator decided it was not delivered and should not be sent again | none |

A cancelled, abandoned, dead or expired request keeps its caller key. Submitting the same key and
payload again returns that finished request, not a new one. Use a new caller key to send the same
payload again.

There is no replay of a `dead` request in this release.

## When the vendor throttles

A throttled answer (HTTP `429`, or a Retry-After on an answer that otherwise had no effect) puts the
request in `retry_wait` with the reason `throttled`. It is due again after the larger of the retry
backoff and the wait the vendor states. If the vendor's wait is longer than the request's life, or
the answer came after the request's own expiry, the request ends `dead` with the reason
`throttle_beyond_horizon`.

The throttle also holds the connection's **quota group**: every connection with the same
`quota_group` (a connection with none is its own group) for the same time, never more than 72 hours.
What that looks like:

- The requests of a held connection are left alone. They stay in `pending` or `retry_wait` with the
  due time they had, nothing is written for them, and their attempt count does not move, until the
  hold ends. This is not a stuck queue, and there is no cause to fix.
- A claim that is given back by a hold or a used-up budget it met at admission is a `retry_wait`
  with the reason `paced`, due when the wait ends.
- To tell a hold from a stuck queue, look at the counters in [metrics](user-manual/metrics.md):
  `yuzu_server_outbound_throttled_total` and `yuzu_server_outbound_quota_group_holds_total` rise when
  a vendor throttles, and `yuzu_server_outbound_quota_deferred_total{reason}` counts the given-back
  claims by reason (`group_held`, `budget_exhausted`, `learning`). The requests left alone are not
  counted there.
- There is no operator action that ends a hold early. `cancel` works on a waiting request as usual.
  The holds are kept in memory on the leader: a restart or a change of leader drops them (a request
  already given back keeps its due time), and the first answers then learn the vendor's state again.

## When a connection's breaker is open

After five consecutive failed sends to one connection (the vendor is unreachable, times out, resets
or answers 5xx), the sender stops sending that connection's queued requests for 30 seconds, then
sends one request to test the vendor. A failed test doubles the wait, up to 240 seconds. The queued
requests stay `pending` or `retry_wait`, with their attempt number and reason as they were, and no
audit or `attempt` row is written for them. A throttle answer (429) does not count.

What you see: the gauge `yuzu_server_outbound_circuit_connections{state="open"}` above 0, the
`warn` log line "circuit open" with the connection id, and an `outbound.request.circuit_opened` audit
row unless the same connection already wrote one in the last 5 minutes. The age of the oldest due
request does not show it. The gauge counts a circuit as `open` until
the connection's next claim finds its wait over, so a connection with nothing queued can keep it
above 0. The log line is not throttled and shows each time the circuit opened. What to do:

1. Find the connection from the audit row or the log line, and check the vendor.
2. Fix the cause (the vendor's outage, the network path, the connection's host). Nothing needs
   resetting: the next test that gets an answer closes the breaker (`outbound.request.circuit_closed`)
   and the queue is sent at the connection's usual pace. There is no manual reset, and pausing,
   resuming or editing the connection does not reset the breaker.
3. A request that is still queued when its own expiry passes ends `expired`, and until then it holds
   a queue slot. A long outage can fill the queue, and new submits are then refused.
4. The test is a real request. If it fails with an ambiguous answer (a timeout or a reset after the
   request may have been written) it waits in `needs_resolution` for you like any ambiguous send;
   at the longest wait that is at most about 360 tests a day. A restart or a change of leader starts
   the breaker closed, so up to five more requests can go to a vendor that was already failing.

See [outbound circuit breaker](outbound-circuit-breaker.md).

## Why a request waits in needs_resolution

The sender writes a durable record before it sends (the send intent). If the answer is lost or
unclear after that point (a timeout or a reset after bytes were written, a server error the pack
treats as ambiguous, a worker that threw, or a claim that expired after the intent), the request
cannot be repeated safely and cannot be called failed. It waits for you.

Two things to know:

- A request in `needs_resolution` **holds queue capacity** until you act. The queue has one global
  cap. If the backlog grows, new submits are refused with `429`. The metrics
  `yuzu_server_outbound_needs_resolution` (how many) and
  `yuzu_server_outbound_needs_resolution_oldest_age_seconds` (how long the oldest has waited) show it.
  Nothing resolves or expires these automatically.
- The audit row for the sender's own outcome may still be owed (`audit_pending` in the view). When
  you resolve such a request, the server first writes that owed row for the earlier attempt (marked
  `reconciled=true`, with the state and reason the request had before your action) and then makes
  your change. The trail then reads: your `attempted` row, the sender's owed row for the earlier
  attempt, then your outcome row. If the owed row cannot be stored, nothing is changed and the call
  answers `503`: retry it.

## How to decide: delivered or not delivered

Do not guess. Look at the vendor first.

1. Get the request: `GET /api/v1/outbound/requests/{id}` (or `get_outbound_request`). For a request in
   `needs_resolution` it lists the attempts: attempt number, when the send was started, the result,
   when it was settled, and whether a result arrived late (after the claim was lost). Note the
   latest `attempt_no`: you need it to resolve.
2. Look in the vendor for the record the request would have created. Use the vendor's own search,
   with whatever identifies the request in its content. A reference Yuzu held, if any, is in
   `external_ref`; it is untrusted vendor text.
3. Decide:

| What you found | Action | Result |
|---|---|---|
| The record exists | `resolve` with `action: "delivered"`, and the vendor's reference as `external_ref` if you have it | `delivered`, reason `operator_delivered`. Marked as resolved by an operator |
| No record, and you are sure the request never took effect | `resolve` with `action: "send_again"` and `confirm_duplicate_risk: true` | `pending` with a new generation (a new wire key); the sender sends it again |
| No record, and it should not be sent at all | `resolve` with `action: "abandon"` | `abandoned`, reason `operator_abandoned`. Frees the queue slot |
| You cannot tell | wait, or abandon | Waiting costs queue capacity only. Send again only if you accept a possible duplicate |

Yuzu does not verify your answer. "Delivered" is your word, and the view and the audit row say it was
resolved by an operator.

### What `send_again` does

- It moves the request back to `pending` and raises its generation by one. The key the vendor
  sees changes with the generation, so the vendor sees a new request, not a repeat. A vendor that
  deduplicates by key will not help you here.
- It starts a fresh lifetime of the default length (24 hours), because the original lifetime is not
  kept. Without it the request would expire at once.
- The attempt number keeps counting, so the evidence of earlier attempts stays.
- The request keeps its original submitter. At send time that submitter's permission is checked as for any
  request; if they have lost it, the request ends `dead` with the reason `submitter_not_permitted` (the audit action is `outbound.request.authorization_revoked`).
  Your identity is not substituted for theirs.
- It needs `confirm_duplicate_risk: true`, and on a browser session, MFA step-up. Over MCP it needs an
  approval ticket.

Every `resolve` needs `expected_attempt_no`, the attempt number you read in step 1. If the request
has moved on since (another operator acted, or the sender made another attempt), the call is refused
with `attempt_mismatch` and nothing changes; read the request again.

## Cancel

`cancel` ends a `pending` or `retry_wait` request before it is sent. It is refused for a request
that is `sending` (`in_flight`: the attempt finishes first; if it hangs, the claim expires and the
request goes to `needs_resolution`, where you can abandon it) and for any other state (`wrong_state`,
with the current state). Cancelling does not call the vendor.

## Repeating a call

A repeat of an action that already took effect (the request is already `cancelled`, or already
resolved the same way) answers `200` and changes nothing, so a retried HTTP call is safe. A
different action on a finished request is refused with `wrong_state`.

## Walk-through: ServiceNow (guarantee class D)

The ServiceNow pack in this release is class D: the vendor offers no way to look up a record by the
request's key and no key-based de-duplication that Yuzu relies on. So **every ambiguous send waits
for an operator**; Yuzu never decides it for you.

1. A submit for a ServiceNow definition (for example, create an incident or a normal change) is
   queued and sent.
2. The connection times out after the request was written, or ServiceNow answers `403` or `404`
   (Yuzu cannot tell whether the record was created). The request is `needs_resolution`,
   reason `ambiguous_send`. The metric `yuzu_server_outbound_needs_resolution` rises.
3. You read the request (see above). The attempt list shows one attempt, started at a time and not
   settled with a delivery.
4. In ServiceNow, search for a record created at about that time. The most direct search is the
   record's `correlation_id`, which holds the request id (seen on a ServiceNow developer
   instance); otherwise match the content to the request.
5. Found: resolve as `delivered` with the record number as `external_ref`. Not found: if you are
   sure it did not arrive, resolve as `send_again` with `confirm_duplicate_risk: true`. If the
   record is no longer needed, `abandon`.
6. If you send again and the first attempt did arrive late, ServiceNow now has two records. This is the known
   limit of class D. Close the extra one in ServiceNow.
7. A `403` or `404` that repeats may point to a lasting cause (expected causes, to confirm on the
   target instance: the service account lacks the right to create in the table, or the path is wrong). Each request sent meanwhile also waits for an
   operator, so fix the cause first, then resolve the waiting requests.

When a later release adds lookups for this pack (class C), a probe will answer step 4 for you. Until
then it is manual.

## What the audit trail records

Each operator action writes an `attempted` audit row first; if that row cannot be stored, nothing
changes and the call answers `503`. After the change it writes the outcome row. The rows name the
action, the request id, the generation, the state before and after, the attempt number and the
operator. The free-text `note` you may add goes to the audit row only. The vendor reference is never
written to the audit row (only whether one was given and its length). See the
[audit log](user-manual/audit-log.md).

## Who to ask

- **Cannot act (`403`)**: you need `OutboundRequest:Write`, which only the Administrator role
  holds by default. An engine principal, a service-scoped token and an MCP operator-tier or read-only
  token cannot resolve or cancel. Ask the administrator who manages roles.
- **Cannot decide**: ask the owner of the ticket or record in the vendor system.
- **Rows that do not clear, repeated `503`s, `unreadable_row`**: ask the server administrator;
  the logs name the request id.

## Known limits

- Yuzu cannot verify an operator's "delivered" or "not delivered".
- Sending again accepts a possible duplicate (class D).
- A request that still owes the sender's outcome row when you act gets that row written first, so
  the owed row is written after your `attempted` row and before your outcome row. The background job can write the same row at the same
  moment, which leaves two rows for one attempt (both marked `reconciled=true`).
- Cancel and abandon read only the row's classifying columns, so they work on a row the normal read
  cannot parse (`422` `unreadable_row`). The exception is a row that still owes its sender audit row:
  the server must read the whole record to write that row, so the call answers `503` with a retry
  hint until the row is readable or the audit debt is cleared. Mitigation: contact the administrator
  of the platform.
- A cancelled, abandoned, dead or expired request keeps its caller key; a retry needs a new key.
- No replay of `dead` requests.
- `needs_resolution` requests hold queue capacity until an operator acts. Nothing resolves them
  automatically.
- The MCP step-up table is data only; the approval ticket is the control for the MCP tools.
