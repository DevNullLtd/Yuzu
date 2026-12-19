# Outbound sender, part 1: claim, send intent, settle and recovery

The server holds a durable queue of outbound requests ([outbound requests](outbound-requests.md)).
The sender takes one request at a time off that queue on the leader, repeats every check that was
only advisory at submit time, opens the credential, renders the request, writes a durable record
that it is about to send, sends it once through the outbound transport, and records what came
back. If the server stops or loses leadership partway, the next leader recovers the request without
ever sending it twice.

**Nothing can submit a request yet.** The submit surface arrives with a later release, so a running
server has an empty queue and sends nothing. This page describes the code that will run once it
does.

This release is part 1. It does not do one-in-flight per connection, backoff, `Retry-After`, the
audit reconciler or the per-guarantee-class handling of an ambiguous send. Those are part 2.

## One attempt

The order is fixed. Nothing before step 8 writes a byte to the network, and every refusal before
step 8 leaves no `attempt` row.

| Step | What happens |
|---|---|
| 1 | The job runs on the leader only (`outbound_request.deliver`, its own thread). Each tick expires requests past their time, reclaims expired claims, then claims until none is due. |
| 2 | **Claim**: one statement moves the oldest due `pending` or `retry_wait` request to `sending`, gives it a new attempt token and a claim that ends two minutes later, and returns it. The statement carries the leader epoch fence, so a former leader claims nothing. |
| 3 | **Reauthorise** on one snapshot of the connection (below). |
| 4 | **Re-validate** the connection row: host, port, path prefix and scheme are judged again, because rows are not re-validated when read. The URL is always built `https`. |
| 5 | **Open the credential** on that snapshot. A scheme `none` connection has none. |
| 6 | **Render** from the request's stored variables, the connection's path prefix and a wire key derived from the request id and generation. A render fault is terminal. |
| 7 | **Prepare and inject**: the transport request is built and the credential header added. The transport still vets every resolved address. |
| 8 | **Claim room, then send intent**: first the claim must have room for a whole send (the send deadline, the transport's drain wait and a margin must all fit before the claim ends); if not, the request is held (`claim_too_short`): the claim is released to `retry_wait` and the throttled held row (`outbound.request.authorization_revoked`, result `held`) is written, but no `send_intent` audit row and no `attempt` row. Then the audit row `outbound.request.send_intent` is written first (if it cannot be stored, nothing is sent), then the `attempt` row. The insert checks the token, the claim's expiry and the epoch; zero rows means no send. |
| 9 | **Pre-send recheck**: still leader, no stop request, and the claim still has room for a whole send, by the same arithmetic as the check before step 8 (the clock moves between the two). This is stricter than the spec, which only needs the claim to be live: a request that starts late is held, not sent. The narrow case where the room runs out only after the intent was written is not a hold: the `attempt` row exists, so the claim expires and the request ends `needs_resolution`. |
| 10 | **Send** with a 30 second deadline. |
| 11 | **Wipe** the injected header value as soon as the send returns. The next attempt rebuilds and injects again from scratch. |
| 12 | **Classify** the result and map it to a state (below). |
| 13 | **Settle**: the new state, the attempt's result and `audit_owed` are written in one transaction. A settle that cannot run, or is stale, writes only the late result to the `attempt` row and counts `stale_settlements_total`; this includes a sender that knows it has lost leadership. |
| 14 | **Outcome audit** row `outbound.request.outcome`, then the `audit_owed` flag is cleared. |

An exception after step 8 is treated as an ambiguous send, never as "not sent".

## What is checked at send time

Every row below is checked on the claimed request, not trusted from submit time. A **hold** puts the
request back to `retry_wait` for 60 seconds and tries again until it expires. A **denial** ends it
`dead` with an audit row `outbound.request.authorization_revoked`.

| Check | Outcome |
|---|---|
| The submitter is no longer permitted | denial `submitter_not_permitted` |
| The submitter check could not be answered | hold `authority_unavailable` |
| The connection no longer exists | denial `connection_removed` |
| The connection could not be read | hold `store_unavailable` |
| The connection is **paused** | hold `connection_paused` (the credential is not opened; resume works) |
| The connection does not allow the definition | denial `definition_not_allowed` |
| No loaded pack has the definition | denial `definition_not_shipped` |
| The pack digest is not the one the request was made against | denial `pack_changed` |
| The connection row fails the write-time rules | denial `connection_invalid` |
| The row changed between the read and the credential open | hold `connection_changed` |
| The credential was sealed for another destination (tamper) | denial `credential_mismatch` |
| No sealed credential on a scheme that needs one | denial `credential_missing` |
| The credential cannot be decrypted (the key may recover) | hold `credential_unavailable` |
| The render refuses the stored variables | denial `render_fault`; the request's reason is `render_<fault name>` |
| The request cannot be prepared, or the credential does not fit its header | denial `prepare_failed`, `inject_failed` |
| The claim has no room left for a whole send (checked before the intent) | hold `claim_too_short` |
| The intent audit row could not be stored | hold `audit_unavailable` |

The submitter check in this release is "the principal still holds the Administrator role"; the
first release of the engine is administrator-only. It fails closed: when the grant cannot be read
the request is held, not sent. The principal is looked up byte for byte as a `user` principal id.
A principal with no Administrator grant row is denied, whether or not RBAC enforcement is on: a
legacy administrator account that has no grant row is denied too. PR 1.8 replaces this check with
`OutboundRequest:Execute`.

## What a result does

This release uses one conservative table for every guarantee class, so nothing is sent twice by it.

| Result | New state | Reason |
|---|---|---|
| Delivered | `delivered` | `delivered` |
| Rejected or authentication failed by the vendor | `dead` | `rejected_by_vendor` |
| Not sent, a definite no-effect answer, throttled, or a read that failed | `retry_wait`, 60 seconds | `not_sent` or `no_effect` |
| Ambiguous, or an effect assumed | `needs_resolution` | `ambiguous_send` or `effect_assumed` |

## Recovery

A claim lasts two minutes. When it expires, the request is taken back:

- **An `attempt` row exists** (the intent was written, so the request may have been sent): the
  request goes to `needs_resolution` with the reason `claim_lost_after_intent` and `audit_owed` set.
  It waits for an operator. The attempt's result stays empty, so a late result can still be stored.
- **No `attempt` row**: the request goes back to `retry_wait`, due now, with the reason
  `claim_lost_before_intent`. Nothing was sent.

A request never goes back to `pending`, and a claim is never extended. If a settle arrives after
the claim was lost, or the sender knows it is no longer the leader, or the settle statement fails,
the sender stores the result on the `attempt` row as a late result (insert-only) and changes nothing
else. The request is left to expire and is reclaimed as ambiguous. A stale or leaderless settle is
counted in `stale_settlements_total`; a settle that failed with a store error is not.

## Audit

| Action | When |
|---|---|
| `outbound.request.send_intent` | before the intent insert, once per send that gets that far (not for a `claim_too_short` hold) |
| `outbound.request.outcome` | after a settle |
| `outbound.request.authorization_revoked` | a send-time denial (`denied`) or a hold (`held`; held requests are audited too, throttled to at most one row per connection and reason every 5 minutes; the refusal counter is never throttled) |
| `outbound_connection.credential.binding_mismatch` | a credential sealed for another destination (at most one row per connection every 5 minutes) |

The principal of the first three rows is `system:outbound-sender`. Rows hold ids, pack and definition names, the attempt
number and fixed reason names. They never hold a variable value, a caller key, a credential, the
wire key or any text the vendor sent. If the outcome audit row cannot be stored after a settle, the
request is not touched and never sent again: `audit_owed` stays set.

## Known limits

- **A send in flight is not stopped.** Pausing or deleting a connection lands for the next request,
  not the current one (up to 30 seconds). The transport has no cancel.
- **A delayed former leader can still finish an HTTP request.** The fence and the attempt token stop
  it from changing any state; they cannot stop a request it already sent.
- **`Retry-After` is not honoured** and an ambiguous send is never repeated, whatever its class.
- A request that ends `dead` or `expired` keeps its caller key: to try again the submitter uses a new
  key.
- Request variables are kept in plain text in the queue until retention arrives.
- One request at a time on one thread, so a send in flight delays every request behind it.
- **Real-socket cases are not tested here.** A 503, a reset before the first byte and an oversized
  success body are covered by the transport tests and the PR 1.7 plan, not by this PR, whose tests
  run the sender over fakes.

## For the operator

- **Network flows**: one outbound HTTPS connection per send, from the server to the connection's
  host and port. Addresses are vetted on every resolve: loopback, private, link-local, metadata and
  other non-public ranges are refused. Only `https` is used.
- **Proxy**: the transport does not use an HTTP proxy.
- **Trust store**: the server's TLS client uses the operating system's trust store (the transport's
  `ca_cert_path` is empty).
- **Headers**: the transport sets no `User-Agent`.
- **Shutdown**: stopping the server can wait for a send in flight, designed to be about 31 seconds (the 30
  second deadline plus the transport's drain wait). That bound is not asserted on every path, and
  local work such as a CA bundle load can add to it. The transport cannot cancel. The sender thread is
  joined before the request and connection stores are closed.
- **Key trouble**: a credential that cannot be decrypted holds its requests (they are retried every
  minute until they expire) and writes one audit row per connection every 5 minutes. A stored key
  that no longer matches its connection (tamper) ends the request `dead`.
- **Metrics**: [metrics](user-manual/metrics.md) lists the `yuzu_server_outbound_*` series this adds.
