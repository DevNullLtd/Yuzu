# Outbound sender, part 1: claim, send intent, settle and recovery

The server holds a durable queue of outbound requests ([outbound requests](outbound-requests.md)).
The sender takes one request at a time off that queue on the leader, repeats every check that was
only advisory at submit time, opens the credential, renders the request, writes a durable record
that it is about to send, sends it once through the outbound transport, and records what came
back. If the server stops or loses leadership partway, the next leader recovers the request without
repeating a mutation whose send may already have started (an ambiguous send is never repeated; a
read that failed, a not-sent or a throttled answer is sent again, see "What a result does").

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
| 1 | The job runs on the leader only (`outbound_request.deliver`, its own thread). Each tick expires requests past their time, reclaims expired claims, then claims, each step handling at most 20 requests per tick. |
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
| The submitter is no longer permitted (it no longer holds the Administrator role, or its account is deactivated) | denial `submitter_not_permitted` |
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
| The render refuses the stored variables | denial `render_fault`; the request's reason is `render_<fault name>`, or `render_bad_variables` when the stored variables cannot be read back |
| The request cannot be prepared, or the credential does not fit its header | denial `prepare_failed`, `inject_failed` |
| The claim has no room left for a whole send (checked before the intent) | hold `claim_too_short` |
| The intent audit row could not be stored | hold `audit_unavailable` |
| An exception before the intent (nothing was sent) | hold `internal_error` |

The submitter check in this release is "the principal still holds the Administrator role on an
active account"; the first release of the engine is administrator-only. A grant row survives a
deactivation, so the account must also be active (the same active-only account check that sign-in
sessions use); a federated principal id, which has no local account row, is answered by the grant
alone. It fails closed: when the grant or the account state cannot be read the request is held, not
sent. The check reads the RBAC grant row, not the `role` column of the account, so it gives the same answer whether RBAC enforcement is on or off: a role-column change that leaves the grant row in place does not stop a queued send, so remove the grant. The principal is looked up byte for byte as a `user` principal id. A principal with no
Administrator grant row is denied, whether or not RBAC enforcement is on: a legacy administrator
account that has no grant row is denied too. PR 1.8 replaces this check with
`OutboundRequest:Execute`.

## What a result does

This release uses one conservative table for every guarantee class. A mutation whose send may have
taken effect (`ambiguous` or `effect_assumed`) is never repeated. A not-sent or definite no-effect
answer, a throttled answer and a read that failed are sent again after the hold.

| Result | New state | Reason |
|---|---|---|
| Delivered | `delivered` | `delivered` |
| Rejected or authentication failed by the vendor | `dead` | `rejected_by_vendor` |
| Not sent, a definite no-effect answer, throttled, or a read that failed | `retry_wait`, 60 seconds | `not_sent` or `no_effect`; the attempt's result says `not_sent`, `no_effect`, `throttled` or, for a read whose send may have landed, `read_failed` |
| Ambiguous, or an effect assumed | `needs_resolution` | `ambiguous_send` or `effect_assumed`; `sender_exception` when the sender threw after the intent (treated as an ambiguous send) |

## Recovery

A claim lasts two minutes. When it expires, the request is taken back:

- **An `attempt` row exists** (the intent was written, so the request may have been sent): the
  request goes to `needs_resolution` with the reason `claim_lost_after_intent` and `audit_owed` set.
  It waits for an operator, but no operator action to resolve it ships before PR 1.9 (see the known
  limits). The attempt's result stays empty, so a late result can still be stored.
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
request keeps the state the settle gave it (an ambiguous send is never repeated; a request that
settled to `retry_wait` is still sent again) and `audit_owed` stays set.

## Known limits

- **`audit_owed` is advisory in this release.** It is one flag per request, not one per attempt: a
  later attempt's outcome audit row clears the flag even when an earlier attempt's row was never
  stored. The flag is set by a settle, by a denial release and by a reclaim to `needs_resolution`.
  The `attempt` rows keep every outcome (the `result` column), and the PR 1.7 reconciler must work
  from the attempt rows, not from the flag.
- **Nothing drains `audit_owed` yet.** The gauge never falls on its own: only a stored outcome row
  or denial row clears the flag for a request. The reconciler that pays the debt arrives with
  PR 1.7. An outcome row that is lost (the settle committed, then the response or the audit store
  failed) leaves the flag set until then. A sender audit row does not name the submitter: join it
  to the request record by request id.
- **Transient causes end a request dead.** A changed pack digest, a definition the pack no longer
  ships, a definition the connection no longer allows, a removed connection and a connection row
  that fails the write-time rules end the request `dead`, even when the cause is brief (for
  example a connection edited and edited back). This is the ruled table (spec Q1) and is kept in
  this release.
- **The checks and the send are not one step.** A pause, a role removal or a connection edit that
  lands after the pre-send checks and before the send does not stop that one send, which runs on
  the snapshot read before it.
- **A lost response to the intent insert ends `needs_resolution`.** If the attempt row commits but
  the answer is lost, the sender stops, nothing was sent, and the reclaim ends the request
  `needs_resolution` with `claim_lost_after_intent` (conservative: an attempt row means a send may
  have started).
- **Audit rows per attempt are not throttled.** Each send writes a `send_intent` and an outcome
  row. Only the pre-send holds are throttled. A vendor that keeps throttling (429), or keeps failing a read, therefore
  gets two audit rows and an `attempt` row per request for each 60 second retry, until the
  request expires. No retention applies to attempt rows until PR 1.10.
- **No alert rule and no operator action or inspection query ship with this release.** The
  metrics and the audit rows are the only signals. The cancel and resolve actions for a stuck or
  `needs_resolution` request are planned for PR 1.9. Nothing can submit a request yet, so the
  series stay 0.
- **A send in flight is not stopped.** Pausing or deleting a connection lands for the next request,
  not the current one (up to 30 seconds). The transport has no cancel.
- **A delayed former leader can still finish an HTTP request.** The fence and the attempt token stop
  it from changing any state; they cannot stop a request it already sent.
- **`Retry-After` is not honoured** and an ambiguous send is never repeated, whatever its class.
- A request that ends `dead` or `expired` keeps its caller key: to try again the submitter uses a new
  key.
- Request variables are kept in plain text in the queue until retention arrives. The `attempt`
  rows (one per send intent, including each retry of a not-sent answer) are kept too: they have no
  retention until PR 1.10.
- One request at a time on one thread, so a send in flight delays every request behind it.
- **Real-socket cases are not tested here.** A 503, a reset before the first byte and an oversized
  success body are covered by the transport tests and the PR 1.7 plan, not by this PR, whose tests
  run the sender over fakes.

## Lifetimes

What the sender and its wiring borrow, and what is cleared or joined before the owner goes
(`server.cpp`, `stop()`; the seam gate checks 15 and 16 cover the order of the joins and resets).

| Borrower | Borrows | Ended by |
|---|---|---|
| The sender thread | the sender, both outbound stores, the audit store, the elector, the transport | joined first, before the sender and the stores are reset |
| The binding-mismatch sink on the connection store | `ServerImpl this` and the audit throttle | cleared with the store still alive, before the store is reset |
| The `SecretCodec` decrypt-failure audit hook (set in `server.cpp` for the connection credential) | the audit throttle and `ServerImpl this` | cleared before the codec is destroyed (the hook is set to empty, then the codec is reset) |
| The submitter authority and the sender backend | the auth manager and the stores | reset after the sender, which uses them |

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
- **Restoring a backup or promoting a lagging standby**: the rule that an ambiguous send is never
  repeated lives in the database (the attempt row and the request state). After a restore to a point
  before a send, or a failover to an asynchronous standby that lacks the last commits, a request that
  was already sent can come back queued and be sent again. Stop every replica before a restore and
  keep them stopped until the restored queue has been inspected (the pause flag is stored in the
  database, so a restore reverts it and pausing the connections first does not help). Expect requests
  sent after the backup point to be sent again and check the vendor side. Synchronous commit applies
  to failover only: it lowers the chance that a standby lacks the last commits, and does nothing for
  a restore. Nothing can submit a
  request before PR 1.8, so this matters from that release; it is a prerequisite to settle there.
- **Upgrading a fleet**: until PR 1.7 and 1.8, upgrade all replicas together or drain the queue
  first. A replica whose pack digest or definition set differs becomes the leader, ends every queued
  request of that pack `dead` (a changed digest or a definition change is a denial), and the caller
  key of a dead request stays bound.
- **Key trouble**: a credential that cannot be decrypted holds its requests (they are retried every
  minute until they expire) and writes one audit row per connection every 5 minutes. A stored key
  that no longer matches its connection (tamper) ends the request `dead`.
- **Metrics**: [metrics](user-manual/metrics.md) lists the `yuzu_server_outbound_*` series this adds.
