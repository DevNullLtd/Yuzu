# Outbound requests

A request is one outbound call the server has agreed to make: which request definition (from a
shipped pack, [`outbound-pack-format.md`](outbound-pack-format.md)) to send, to which
[connection](outbound-connections.md), with which variable values. The server holds requests in
Postgres (schema `outbound_request_store`, [ADR-0078](adr/0078-outbound-request-store.md)) and
queues them through one door, the enqueue service.

There is no way to submit a request yet: the submit surface is a later release. The sender takes a
queued request, repeats the checks below and sends it ([outbound sender](outbound-sender.md)), but
with nothing to submit, a running server sends nothing. This page describes what a queued request is
and the rules the queue keeps.

## States

| State | Meaning |
|---|---|
| `pending` | queued, not yet claimed |
| `sending` | claimed by the sender: it holds an attempt token and a claim that ends two minutes after it began |
| `retry_wait` | not sent or not delivered; waits to be tried again (the sender moves a request here, [outbound sender](outbound-sender.md)) |
| `needs_resolution` | the outcome is unknown; the sender puts a request here, and no operator action to resolve it ships before a later release |
| `delivered`, `dead` | finished (the sender settles a request into one of these) |
| `cancelled`, `abandoned` | finished (later release: nothing moves a request here yet) |
| `expired` | finished unsent: it was not sent before its expiry |

A new request is `pending`, and the store's `expire_due` turns a `pending` or `retry_wait` request whose
expiry has passed into `expired` with the reason `expired_unsent` (a request whose outcome audit row is still owed keeps the stored reason of that outcome); the sender's tick calls it. A request that is `sending` never expires: its attempt
finishes first. The sender ([outbound sender](outbound-sender.md)) makes the other moves: it claims a
request (`sending`), settles it, releases an unsent claim and reclaims an expired one. The full table of allowed moves is in
`outbound_request.hpp` and is checked by a test over every pair of states.

## What a submit checks

The enqueue service refuses a submit, and stores nothing, when:

1. the request store or the connection store is not open;
2. the submitter is empty or over 256 bytes, the caller key is not 1 to 128 characters of letters,
   digits and `. _ : -`, or the lifetime is not between one second and 7 days (default 24 hours);
3. no loaded pack has the definition;
4. the connection does not exist (a connection store failure is an error, never "no such
   connection"), is paused, or does not allow the definition;
5. the variables are refused by the definition, or the rendered request would be over the size
   limit. The request is rendered once to find out, with a placeholder in place of the key that a
   receiver-dedup definition sends; the rendered bytes are discarded;
6. the audit store cannot store the `attempted` row. No row, no queued request.

Every one of these checks is advisory. A connection can be paused, changed or deleted after the
check, so the sender repeats each of them on the claimed request ([outbound
sender](outbound-sender.md#what-is-checked-at-send-time)). Nothing here opens a credential.

## Caller key and deduplication

A caller key is optional. It is scoped to the submitter, the connection and the definition, so two
submitters can use the same key, and one cannot learn that another used it. A request with a key
is bound to its payload: the pack name, version and a SHA-256 of the pack document, the definition,
the connection, the registry version and the canonical variable bytes.

- The submit checks above run first. If they pass, the same key and the same payload returns the
  first request, with `existing`, whatever its state, and even when the queue is full. A replay is
  therefore refused, like any new submit, when its connection has been paused or deleted, or when
  its definition has been removed from the connection's list or from the build, since the request
  was accepted.
- The same key and another payload is refused as `key_conflict`.
- A pack edited without a version bump is another pack (its digest differs), so a key does not
  return a request made against the old text.
- A finished request keeps its key: to try again after `dead` or `expired`, use a new key.

## The queue cap

One global cap, no per-connection quota: at most 10,000 requests in `pending`, `sending`,
`retry_wait` or `needs_resolution`, holding at most 64 MiB of rendered body bytes. A submit over
the cap is refused as `queue_full` (retry after 30 seconds). A request waiting for an operator
holds capacity until the operator acts. The cap check and the insert run under one advisory lock,
so the cap is never exceeded by concurrent submits; the cost is that submits take turns, which is
acceptable for the rate of an administrator-only queue. A submit that cannot get the lock or run
its statements within 2 and 5 seconds is refused as `busy`.

## Timestamps

Every timestamp is written by Postgres (`now()`). No server clock value is bound into a statement.

## Known limits

- **Payloads are kept.** Requests, including their variable values, stay in Postgres until a
  retention release adds a delete. Variables can hold `Personal`-class values, and they are not
  encrypted at rest. A credential is never in them: it is injected at send time.
- **Queued requests of a deleted connection** are not removed with it (there is no foreign key
  between the two stores). The sender ends each as `dead` with the reason `connection_removed`.
- **Submit checks are advisory** (above).
- **Nothing submits yet**, so nothing is sent ([outbound sender](outbound-sender.md)).
- **A `dead` or `expired` request keeps its caller key.** To try the same payload again after one, the
  submitter uses a new caller key: a repeat of the old key returns the first request.

## Audit

A submit writes `outbound.request.submit` rows: `attempted` first, then `success` or `failure`.
The detail names the connection id, pack, definition and the first 16 characters of the payload
digest, and, on success, the state and whether the request already existed. It never holds a
variable value or the caller key (only whether there was one).

## Start-up and observability

The server refuses to start if it cannot migrate the schema or if a table, column, column type, the
unique anchor, the `id` default or the `audit_owed` index is missing. Metrics (no label names a
connection, pack or definition): `yuzu_server_outbound_requests_total{state}`,
`yuzu_server_outbound_queue_depth{state}`, `yuzu_server_outbound_queue_bytes` and
`yuzu_server_outbound_submit_refused_total{reason}`. A read of the store that fails (`get`,
`list_by_state`, `count_queue`) is counted in
`yuzu_server_outbound_request_read_degrade_total{reason}` (`store_not_open`, `pool_acquire_timeout`
or `query_error`, pre-seeded at 0). `/health` and `/readyz` report the store as
`outbound_request_store`.
