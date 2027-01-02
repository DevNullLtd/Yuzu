# Outbound requests

An administrator can submit an outbound request, or many in one call, over REST or MCP, read the queue back, cancel a
request, resolve one whose outcome is unknown, and send a `dead` one again. A request
is a call to a configured [outbound connection](outbound-connections.md) that the server's sender
sends. The Integrations page lists the requests held in `needs_resolution` and resolves them (see
[the panel](outbound-connections.md#panel)); submit, cancel, replay and preview are REST and MCP only. The rules of
the queue are described for developers in [`docs/outbound-requests.md`](../outbound-requests.md).

## Who can submit

- A **local** administrator: a user who holds `OutboundRequest:Execute` (given to the Administrator
  role only). The list and get of the requests the account submitted need `OutboundRequest:Read`. Over REST a browser session needs MFA
  step-up for the submit.
- Not a user who signed in through SAML or OIDC, not a token owned by such a user, not an engine
  principal and not a service-scoped token. If your administrators use single sign-on, create a
  separate local administrator account for outbound requests.
- **An API token can submit without MFA and without an approval.** Protect an API token that holds
  `OutboundRequest:Execute` like an administrator credential.
- Over MCP, `submit_outbound_request` and `submit_outbound_request_batch` need an approval ticket (supervised tier): a second
  administrator with MFA approves it. The approval covers the submit, not the send. Operator-tier
  tokens cannot submit. A refusal known before the approval is used does not use it up; one the
  submit makes afterwards (for example the queue filled meanwhile) does, and a retry with the same
  caller key answers the stored request if one was made.

- **The send-time check.** The sender repeats the submitter check just before it sends. With RBAC
  enforcement on, the submitter must still hold `OutboundRequest:Execute`. With RBAC enforcement
  off, the account's stored role must still be admin (an `Administrator` grant does not count). A
  temporary elevation counts in neither case, so a request that was accepted only because of one ends
  `dead`. Either way the account must be active. A submitter who no longer passes ends the
  queued request `dead` (`submitter_not_permitted`). With enforcement on, removing the account's
  `OutboundRequest:Execute` grant (its `Administrator` assignment) or deactivating the account
  stops its queued requests; changing the account role alone does not, because the check reads
  the grant. With enforcement off, demoting the account from admin or deactivating it stops them.
  Turning enforcement on creates no grants: a queued request from an admin account that holds no
  `OutboundRequest:Execute` grant ends `dead` the next time the sender claims it. A check that
  cannot be completed holds the request instead of sending it, and so does a missing grant while
  the stored RBAC setting, read with the grant, is not on.

## Who can read

- **`OutboundRequest:Read`** reads the requests the account submitted. Ownership is the account name
  stored when the request was submitted. A request id that belongs to another submitter answers as an
  unknown id does (`404`; not found on MCP).
- **`OutboundRequest:Read` with `OutboundRequestAll:Read`** reads every submitter's requests.
- **`OutboundConnection:Read` with `OutboundRequestAll:Read`** shows the connection health read and
  the Integrations page's **Outbound connections** section, whose counts and held requests cover
  every submitter's requests.
- Only the Administrator role holds these as shipped. A role meant to see every submitter's
  requests, connection health or the outbound settings panel needs `OutboundRequestAll:Read`.
- The one permission that cancel, resolve and replay check is `OutboundRequest:Write`, whoever
  submitted the request.
  A role that resolves or replays another submitter's request also needs `OutboundRequest:Read` and
  `OutboundRequestAll:Read` to read the attempt number that both calls take.
- A preview needs `OutboundRequest:Write` and shows the requests the account submitted, or every
  submitter's with `OutboundRequestAll:Read`. Another submitter's id answers as an unknown id does.
- From the answers of cancel, resolve and replay, a holder of `OutboundRequest:Write` can learn whether another submitter's request exists, the state it is in, its attempt number, its generation and why an action was refused. They show no variable, URL, header or body.
- A federated account or an engine principal cannot submit, so with the own read alone its list is
  empty. It needs `OutboundRequestAll:Read` to read other submitters' requests.
- **Giving a custom role the wider read.** No route, tool or page edits a custom role's permissions.
  Adding `OutboundRequestAll:Read` is a direct database write to the role followed by a restart of every
  server, and the write leaves no audit row. The statement and the check are under "Custom Roles" in
  [RBAC](rbac.md#custom-roles-planned). If the first start of this build could not write the Administrator
  grant, restart that server and then every other server; a grant recorded as revoked is not added again
  and is restored with the same statement. See [upgrading](upgrading.md#behaviour-change-outbound-request-reads-cover-the-callers-own-requests-and-outboundrequestallread-covers-every-submitters).
- A scope that cannot be decided answers `503` with a retry hint and no request is read: the
  authorization store cannot be read, this server cannot confirm whether RBAC enforcement is on, or, with
  RBAC off, the role of the token's owner cannot be read. With RBAC off and the account store failing, the first permission check of the route can answer `403` before the scope is decided.
- With RBAC enforcement off, only administrators read, and they read all.
- The check that decides whose requests are shown writes no audit row, for any caller. A caller refused
  `OutboundRequest:Read` gets the standard `auth.permission_required` denied row.
- An account that is deleted and created again under the same name reads the earlier account's
  requests.

## Submit and read

| Call | MCP twin | Permission |
|---|---|---|
| `POST /api/v1/outbound/requests` | `submit_outbound_request` | `OutboundRequest:Execute` |
| `POST /api/v1/outbound/requests/batch` | `submit_outbound_request_batch` | `OutboundRequest:Execute` |
| `GET /api/v1/outbound/requests` | `list_outbound_requests` | `OutboundRequest:Read` (own requests; every submitter's with `OutboundRequestAll:Read`) |
| `GET /api/v1/outbound/requests/{id}` | `get_outbound_request` | `OutboundRequest:Read` (own requests; every submitter's with `OutboundRequestAll:Read`) |
| `POST /api/v1/outbound/requests/{id}/cancel` | `cancel_outbound_request` | `OutboundRequest:Write` |
| `POST /api/v1/outbound/requests/{id}/resolve` | `resolve_outbound_request` | `OutboundRequest:Write` |
| `POST /api/v1/outbound/requests/{id}/replay` | `replay_outbound_request` | `OutboundRequest:Write` |
| `GET /api/v1/outbound/requests/{id}/preview` | `preview_outbound_request` | `OutboundRequest:Write` (own requests; every submitter's with `OutboundRequestAll:Read`) |

Fields, states, answers and retry hints are in [REST API](rest-api.md#outbound-requests). The
body is `connection_id`, `pack`, `definition_id`, `variables` (string values) and optionally
`caller_key`, `ordering_key` and `ttl_seconds` (an `ordering_key` needs a `caller_key`). A caller key makes a repeated submit safe to repeat; it is not a
complete duplicate guard (a fresh key queues a second request). A `429` (queue full) and a `503`
carry `Retry-After`; a queue held by stuck requests needs an operator, not a retry. A `503` with
`outcome_unknown` means the request may be queued: repeat it with the same caller key only.

## Submitting many requests at once

`POST /api/v1/outbound/requests/batch` (MCP: `submit_outbound_request_batch`) queues up to 100 requests over
REST, or 25 over MCP, in one call. Each one becomes an ordinary request, sent, retried, cancelled and read
as any other, and each gets its own answer. It is **not one transaction**: the items are queued one at
a time, in order, and a request that was queued stays queued whatever happens to a later one.

The body is `items`, a list of the same objects a single submit takes (`connection_id`, `pack`,
`definition_id`, `variables`, and optionally `ordering_key`), and optionally `ttl_seconds`, one lifetime for
every item (up to 7 days over REST, up to 24 hours over MCP, 24 hours by default). Every item is queued with the
lifetime left when the batch starts, so an item queued late ends later than the first by the time the batch had run
(15 seconds at most, plus that item's own waits). Every item needs a
`caller_key`, because a lost or part-finished call is safe to send again only when every item has one.
An item holds no `ttl_seconds`. The limits:

- 1 to 100 items over REST, 1 to 25 over MCP.
- A REST body of at most 1 MiB (`413` above it). The names and values of all the variables of all the items
  together are at most 1 MiB on both surfaces (`batch_too_large`, which only MCP can meet).
- No two items with the same connection id, definition id and caller key, even when their payloads are
  equal. The same key on another connection or another definition is allowed.
- The queue limits are those of single submits (10,000 requests, 64 MiB, 2,500 for one submitter), checked
  for each item. A batch gets no extra room.

A call that breaks one of these shape rules is refused whole with `400` and a message that names the item
(`item 7: ...`), and nothing is queued. The same holds for a name or value over a length limit in one item,
where a single submit refuses only itself.

**The answer** is `200` with the counts `queued`, `existing`, `refused`, `not_attempted` and `unknown`, and
one entry for each item, in order. Read the entry of each item, not the status alone.

| `result` | Meaning |
|---|---|
| `queued` | a new request; the entry holds its `request_id` and `state` |
| `existing` | the same caller key and payload was stored already; the entry holds that request in whatever state it is in now (it can be `expired`, `cancelled` or `dead`) |
| `refused` | the item was refused for its own fault (bad variables, a paused connection, a key used for another payload and so on); the entry holds the `reason`, `message` and `remediation` a single submit gives. The next item is tried |
| `not_attempted` | this call did not queue the item; the entry holds the `reason` and, when waiting helps, `retry_after_ms`. An earlier call may have stored it |
| `unknown` | the commit of the item was lost, so it may or may not be queued; send the batch again |

**What stops a batch.** A fault of the item itself only refuses that item. A fault of the server (the queue is full,
the store or the audit store is busy or down, a stored connection row that cannot be decoded) stops the batch: the
item that met it and every item after it
are `not_attempted` with the error's name as the reason, so a hundred items do not each wait out a store
timeout. A lost commit makes its item `unknown` and stops the batch. So does the time limit: no item is
started once the batch has run 15 seconds (`batch_time_limit`), but the first item is always started. So does a
stopping server (`server_stopping`, no retry hint). After a stop every later item carries the reason of the stop,
keyed items too. If
the very first item meets a server fault, or the call's first audit row cannot be stored, nothing has a
result and the call is answered as a single submit would answer that error (over REST `429` or `503`, over MCP an
internal error, with the same retry hint).

**Ordering keys.** Items are queued in list order. While the batch goes on, if an item with an `ordering_key` was
refused or held, every later item with the same connection and ordering key is `not_attempted`
(`earlier_item_not_queued`), and no other item. `existing` counts as queued, in whatever state it is now. Without
this a later update could be sent without the request before it.

**Sending it again.** Send the same batch again after a stop, a lost answer or a fault, with the same payloads and
the same caller keys, never new keys. Stored items answer `existing`, and the rest are tried. A paused or deleted
connection refuses even an item that is stored, as for a single submit, so resume the connection first. Over MCP that
refuses the whole repeat, because every item is checked before an approval is made or used. An item stored under
another version of its pack answers `refused` `key_conflict` (over MCP that refuses the whole repeat). The
request is stored, so read it, and do not give it a new key unless it ended without being delivered.

**Over MCP** one approval covers all the items. The approver reads the number of items and the lifetime,
and for each item the connection id, the pack, the definition id, whether an ordering key was given, the name
and length in bytes of each variable, and the payload digest: never a value or a key. The approval is bound
to the payload digest, the caller key and the ordering key of every item, to their order and to the lifetime,
so a call that differs in any of them needs a new approval. A batch whose text would be over 16 KiB is
refused before an approval is made (`batch_too_large_to_approve`): 25 usual items fit, and six of the largest
legal items (32 variables each, with long names). Every item is checked before an approval is made and again before it is used.
If an item would be refused, the call is refused naming the first such item (`item 3: ...`); `queue_full` names
no item when each has room alone but all of them together do not. A store fault or a full queue met at an item names
that item, but is not its fault. No approval is made or spent. A stopping server refuses the call the same way (an internal error,
`server_stopping`, retry after 5 seconds). If every item is stored already, the call answers
with those requests and needs no approval. **An approval is spent when the batch starts, even when it then stops
part way** (the queue filled, the store failed, the 15 second limit, a stopping server): send the batch again with a new
approval.

**Audit.** Each item that passes the service's checks writes the `outbound.request.submit` rows of a single
submit, marked with its place (`item=3/40`). The call writes two `outbound.request.submit_batch` rows:
`attempted` before the first item, and `success` (every item `queued` or `existing`) or `failure` (anything
else) after the last, with the counts and, when the batch stopped, ` stopped=<reason> at=<i>/<total>`. **A `failure`
on the call's row does not mean that nothing was queued**: read the entries. An `attempted` row without a
closing row means that the batch still runs, that the server process ended during it, or that the closing row could not be
stored: the audit trail does not show the outcome. Over MCP the call also writes
`mcp.submit_outbound_request_batch`, which says `success` whenever the call was answered with results. A repeat whose
items are all stored writes only that row over MCP, and both batch rows over REST. See the [audit log](audit-log.md)
for the rows of an item.

`audit_persisted: false` (over REST also `Sec-Audit-Failed: true`) says that a row owed for the call was not
stored: the opening row, the closing row or the `success` row of an item. A lost `failure` row of an item does not set
it. It is also reported when the call is answered with an error (over REST on the `429` or `503`, over MCP in the
error). Rows are joined by the correlation id; no batch id is kept on a request.

**Rate limit.** The server's per-address API rate limit counts a batch call once, however many items it
holds. The queue limits also bound the submitter.

### After a stopped batch or a lost answer

A client that lost the answer, or a batch that stopped, leaves some items stored. To find out which:

1. Send the same payload with the same caller keys, never new keys. Read `state` of each `existing` entry.
2. `key_conflict` after the pack changed means the request is stored: find it by the `request_id` of an earlier
   answer, or in the list by its connection, pack, definition and creation time. Read it, and leave the item out of
   the repeat. Give it a new key only when the request ended without being delivered.
3. A paused connection refuses a repeat: resume it first, or leave out the items of a deleted connection. Over MCP a repeat needs a new approval.
4. A closed client connection or a proxy time-out does not stop a batch. Read the answer of the repeat before sending
   newer work on the same ordering key, and set a proxy time-out of at least 60 seconds.
5. When repeats stop at the same place (the stored items use up the 15 seconds), or at an item whose connection row
   is damaged, leave out the items that the last answer showed as `queued` or `existing`, and
   those of the damaged connection, and repair that connection.
6. For the record of what happened, read the audit rows: the `attempted` row of the call, the item rows (`item=N/M`)
   and the closing row, joined by the correlation id. If the answer was lost, find the `attempted` row by the submitter
   and the time.

## Ordering requests with an ordering key

Give requests an `ordering_key` (1 to 128 characters of letters, digits and `. _ : -`, the same rule as
a caller key) when they must reach the vendor in the order you queued them, for example a create followed
by an update of one record. Over MCP the argument is optional and the approval ticket shows only that a key
was given, never its value.

- **The guarantee.** Yuzu does not start sending a keyed request until every earlier request with the same
  key, from the same account and on the same connection, has ended (`delivered`, `cancelled`, `expired` or
  `abandoned`). A request that ended `dead`, and one in `needs_resolution`, holds the key until an operator
  acts (a `dead` one is cancelled, or replayed and then ends; a class C request in `needs_resolution` is also released when its own check marks it `delivered`), so a later request is not sent ahead of a failed or unknown one. A request that passes its lifetime
  and ends `expired`, never sent, also releases the key: the next request of the key is then sent. The
  lifetime you chose is the bound on how long a request can hold up the ones behind it.
- **What it does not promise.** Arrival order at the vendor is not promised while an earlier attempt may
  still be in flight (its outcome unknown). Two accounts' requests for one record are not ordered against
  each other, because the key belongs to one account and one connection. Requests without an ordering key
  are not ordered at all.
- **An ordering key needs a caller key.** Over MCP the caller key is mandatory. Over REST a body with an
  ordering key and no caller key is refused `400` `ordering_key_needs_caller_key`. With a caller key, if the
  answer to a submit is lost and you submit it again, the repeat answers the request already stored instead of
  queuing a second one behind later requests of the key.
- **The order is the order requests were stored.** A request's place is taken when its submit is stored.
  Over MCP that is when the approved submit is stored, so the send order of a key is the order the
  submits were approved, not the order they were proposed: if the approver approves the second ticket
  first, the second request is sent first.
- **The key belongs to the submitting account.** Tokens minted by one account share its keys, so two
  integrations that use one account's tokens and the same ordering key on one connection are ordered
  against each other (and one can hold up the other). A different account never shares the key.
- **Waiting requests still expire.** A request held back by its key keeps its own lifetime (24 hours by
  default, at most 7 days) and ends `expired`, never sent, when it passes. A key that stays blocked loses
  its later requests.
- **A different ordering key is a different payload.** Repeating a caller key with another ordering key (or
  with none, or with one where there was none) is refused as `key_conflict`. A bad ordering key is refused
  as `bad_ordering_key`.
- **What you see.** The single get of a request shows `has_ordering_key` (never the key) and, while the
  request is held back by its key, `blocked_by`: the id of the earlier request that holds it. See the
  [operator runbook](../outbound-runbook.md#a-key-is-blocked) to find and release it.

## Cancel and resolve

- **Cancel** ends a queued request (`pending` or `retry_wait`; one in `retry_wait` may already have been
  attempted) that is not being sent. A request that is being sent cannot be cancelled; wait for the
  attempt to finish. Cancel also ends a `dead` request that has an ordering key, even though the vendor
  may already have received it: that releases the key, so the requests waiting behind it can be sent. A
  `dead` request without an ordering key cannot be cancelled. To resubmit work whose earlier request
  ended `dead` with an ordering key, cancel that request first (or replay it): a new request on the same
  key queues behind it. Before you resubmit, search the vendor for the record, unless
  [the request shows that nothing was sent](../outbound-runbook.md#when-to-search-the-vendor-first).
- **Resolve** acts on a request in `needs_resolution` (the outcome is unknown). Choose `delivered`
  (you found the record in the vendor; give its reference if you have it), `send_again` or `abandon`.
  The vendor may have done only part of the work: see
  [how to decide](../outbound-runbook.md#how-to-decide-delivered-or-not-delivered).
  Every resolve names the attempt number you read (`expected_attempt_no`), so a request that has moved
  on since you looked is refused, not changed.
- **A started job waits for you.** A pack can say that a call only starts a job at the vendor. When the
  vendor's answer says so, the request waits in `needs_resolution` as for any unclear send, and Yuzu never
  marks it `delivered` itself. The server does not poll and does not follow a link the vendor returns, and it
  keeps no reference to the job. Look at the job at the vendor before you choose. If it is running,
  wait. `send_again` can start a second job, so choose it only when the vendor has no job or its job failed
  and changed nothing. See [how to
  decide](../outbound-runbook.md#how-to-decide-delivered-or-not-delivered).
- **A class C request checks first.** A request of a pack that declares guarantee class C
  (`probe_reconcile`) whose send was unclear waits in `needs_resolution` while the server asks the
  vendor for the record itself with the pack's check request (a read sent after the pack's settle
  delay and sent again while it gets no usable answer; the check ends at the latest one hour after that delay). The single get shows a `check`
  object (`open`, `deadline_ms`, `duplicate_found`) and the panel says "checking". **Nothing is sent
  again automatically.** While the check is open, `send_again` is refused (`409` `check_open`);
  `delivered` and `abandon` still work and close the check, except while a check is being sent: the
  request is then `sending` and they are refused `wrong_state` until the send ends. A check that finds one row marks the
  request `delivered`. A check that finds none ends and leaves the request for you: it says only
  that the check did not find a record this account can see, never that no record exists (the account
  may not be able to see it, above all after the connection's credential changed, and a vendor may
  index slowly). A check that finds more than one row ends with `duplicate_found` set and
  `send_again` is refused (`409` `duplicate_found`), and so is a `replay` of a `dead` request; read the
  vendor's records and mark a request in `needs_resolution` `delivered` or `abandon` it. Each check raises the attempt number, so a resolve that names
  an attempt read before a check ran is answered `attempt_mismatch`: read the request again. The steps
  are in the [operator runbook](../outbound-runbook.md#a-request-waits-for-its-check). A late answer that
  found more than one row also sets `duplicate_found` (a `send_again` or a `replay` accepted before it arrived is not
  withdrawn, and a `replay` of that resend is refused if it ends `dead`); a late single match stays on the attempt, so after
  `probe_timed_out` read the attempts and search the vendor before you send again. No shipped pack uses
  class C today, so the ServiceNow pack's requests wait for you after an unclear send.
- **A delivered class C request that was sent more than once is looked at again.** After a `send_again`
  or a `replay` the request carries a new key for each generation, so the vendor can hold a record for
  each. An hour after such a request is `delivered`, the server reads the vendor once more for every
  generation and adds up the records. It only reads, and nothing else about the request changes. When it
  finds more than one record the single get shows `check` with `open` false and `duplicate_found` true;
  search the vendor by the reference or the record, keep one and close the other there (the steps are in
  the [operator runbook](../outbound-runbook.md#a-delivered-request-is-flagged-as-a-possible-duplicate)).
  A request with no such flag may still have a duplicate: a look that found at most one record, or that
  got no usable answer in seven days, leaves nothing on the request, and a request sent once
  is not looked at. A look is made only when the sender has nothing else to
  send or check.
- **Sending again can deliver the request twice.** If the first attempt reached the vendor, the
  vendor may already have acted on it. You must confirm this (`confirm_duplicate_risk: true`), and a
  browser session needs MFA step-up. Over MCP the call is held for an approval ticket (supervised
  tier); operator-tier tokens cannot cancel, resolve or replay.
- The **Resolve** button of the [Outbound connections panel](outbound-connections.md#panel) makes the
  same call, with the same permission, MFA step-up and duplicate-risk confirmation; the panel has no
  Cancel, Replay or Preview button.
- Yuzu does not check your "delivered": the request is marked as resolved by an operator.
- A request can still owe the audit row for its earlier attempt (`audit_pending`). Cancel, resolve and
  replay then write that row first and change the request after it; if the row cannot be stored,
  nothing is changed and the call answers `503`, so retry it. The same happens while the audit store
  cannot take rows: cancel, resolve and replay answer `503` and change nothing until it is back (see the
  [operator runbook](../outbound-runbook.md#the-audit-trail-is-behind)).
- A `503` `outcome_unknown` from cancel, resolve or replay is different: the commit failed, so it is not
  known whether the change was made, and it carries no `Retry-After`. Read the request before you decide:
  its state, reason and generation show whether the change was made. The same call can then be made again;
  it answers a repeat when the change was made and the request has not moved on.
- A request in `retry_wait` that still owes its audit row (`audit_pending`) is not tried again until
  that row is stored: at least until the server's audit reconciler runs after the request has been
  unchanged for 10 seconds (it runs every 30 seconds), and for as long as the audit store cannot take
  the row. A request with an ordering key held this way holds its key, so the later requests of the
  key wait as well, and show it as their `blocked_by`. Nothing is sent twice. The alert
  `YuzuOutboundAuditOwedStale` fires once the oldest owed row has been waiting for more than 5
  minutes for a further 5 minutes, so about 10 minutes after the row was first owed (see the [operator
  runbook](../outbound-runbook.md#an-owed-audit-row-is-holding-retries)). So while the audit store
  is down, a request that needs a retry and whose outcome row could not be stored is not retried,
  and it ends `expired` if the outage outlasts its lifetime.
- A request in `needs_resolution` holds a queue slot until you act. Nothing sends it again automatically, and nothing moves it on except the check of a class C request, which marks it delivered when it finds one row.
  A request in `needs_resolution` or `dead` with an ordering key also holds the later requests of its key.
- A cancelled, abandoned, dead or expired request keeps its caller key; to send the same payload again
  after an `expired`, `cancelled` or `abandoned` one, use a new key. A `dead` one can be replayed (below).

How to decide, with the ServiceNow walk-through, is in the [operator runbook](../outbound-runbook.md).
Each action is audited as `outbound.request.cancel`, `outbound.request.resolve` or
`outbound.request.replay`; the note you may add and the reference you give are not shown in logs or
metrics, and the reference is not written to the audit row.

## Preview and replay

- **Replay** sends a request in `dead` again, as the same request. It goes back to `pending` with a new
  generation, so the vendor sees a new idempotency key, and a full default lifetime (24 hours). It keeps
  its submitter, its caller key, its variables and, if it has one, its ordering key and its place in the
  key's order. It needs no duplicate-risk confirmation, because Yuzu treats a `dead` request as
  having had no effect in its current generation. Yuzu does not check that the vendor created nothing before it
  answered: search the vendor for the record before you replay, or before you submit the work again, unless
  [the request shows that nothing was sent](../outbound-runbook.md#when-to-search-the-vendor-first). A replay needs MFA step-up on a browser session and, over MCP, an approval ticket
  (supervised tier). It counts toward the queue limits as a submit does. The check that refuses a replay
  as `effect_unknown` covers only the attempt of the latest claim. If an operator sent the request again
  before (its `generation` is above 1 after a `send_again`), read the earlier attempts in the audit rows of
  the request and search the vendor before you replay. Also check that the work was not submitted again
  under a new caller key.
- **Resume a paused connection first.** A replay is accepted on a paused connection, and the answer does
  not say that the request is held. A replayed request waits at most its 24 hour lifetime: if the
  connection is still paused then, the request ends `expired`, cannot be replayed and, if it has an
  ordering key, releases the key. A pause after the preview does not change the token.
- **Preview first.** `GET /api/v1/outbound/requests/{id}/preview` (MCP `preview_outbound_request`) shows
  what the next send would be: method, URL, headers and body, the generation, and a `preview_token`. A
  replay must carry that token and the attempt number you read (`expected_attempt_no`). A change to the request or its connection's revision since the preview makes the replay `preview_stale`; read the preview again. Pausing or resuming the connection does not. A pack that changed makes the preview itself `not_replayable`.
  Over MCP the preview needs its own approval ticket (supervised tier), so one replay costs two approvals.
  `send_again` accepts the token too, optionally. The preview runs the sender's connection and pack checks and renders the request; it does not run the submitter's re-authorisation, spacing, the circuit breaker, quota, the credential, the client key or the transport checks, so a send of a request that passes can still be refused or held.
- **What a preview hides.** Personal values are replaced by a stand-in and listed by name in `masked`;
  there is no way to show them. The header that would carry the credential is listed by name with the
  value `[credential]`. A preview opens no credential and reads no client key, sends nothing and writes no `outbound.request.*` audit row, except the `outbound.request.preview` denied row
  that an engine principal's refused call writes. Over MCP the generic `mcp.preview_outbound_request`
  row is written as for any MCP call, and over REST a refused permission writes the standard
  `auth.permission_required` row (`auth.approval_required` for a supervised MCP-tier token). It needs
  `OutboundRequest:Write`, because it shows rendered values the read views never show, and
  `OutboundRequestAll:Read` as well for a request that another account submitted.
- **What a replay refuses.** A request that is not `dead` (`wrong_state`); one whose variables were removed
  30 days after it ended (`payload_expired`); one whose latest claim's attempt may have reached the vendor
  (`effect_unknown`; earlier attempts are not checked); one for which a check found more than one row
  (`duplicate_found`); one that fails a check the preview runs, for example because its connection was removed or
  its pack changed (`not_replayable`, naming the cause); a full queue (`queue_full`).
- A replay sends the stored variables: it cannot correct them. To send different values, submit a new
  request with a new caller key (cancel a keyed `dead` request first, because a new request on its key
  queues behind it). A request that cannot be corrected, such as one whose connection was deleted or whose
  pack changed, is handled the same way. No count limit is set on the replays of one request:
  stop when the vendor's refusal is permanent.

The steps are in the [operator runbook](../outbound-runbook.md#a-dead-request-is-to-be-sent-again).

## What you will see

- The server creates the Postgres schema `outbound_request_store` at start-up and refuses to start
  if it cannot open it.
- `/metrics` shows `yuzu_server_outbound_requests_total{state}`,
  `yuzu_server_outbound_queue_depth{state}`, `yuzu_server_outbound_queue_bytes` and
  `yuzu_server_outbound_submit_refused_total{reason}`, the backlog gauges
  `yuzu_server_outbound_needs_resolution` and
  `yuzu_server_outbound_needs_resolution_oldest_age_seconds` (both leave out requests whose check is
  open), `yuzu_server_outbound_probes_open` and the counter
  `yuzu_server_outbound_probes_total{finding}` (see [metrics](metrics.md)), and the
  retention series `yuzu_server_outbound_retention_passes_total{target,result}`,
  `yuzu_server_outbound_retention_deleted_total{target}`,
  `yuzu_server_outbound_retention_payloads_dropped_total`,
  `yuzu_server_outbound_retention_declines_total{target,reason}`, `yuzu_server_outbound_tombstones`
  and the gauge `yuzu_server_outbound_retention_payloads_overdue` (ended requests that still hold
  their variable values more than 31 days after they ended; 0 when retention keeps up).
- The audit actions `outbound.request.submit`, `outbound.request.submit_batch`, `outbound.request.cancel`, `outbound.request.resolve` and `outbound.request.replay` are written for each submit, batch, cancel, resolve and replay (see [audit log](audit-log.md)).
- Reads write no `outbound.request.*` row.
- A read shows `audit_pending`: the audit row for the latest finished attempt is not yet confirmed.
  It is advisory, not a delivery state.

## When a vendor throttles

A throttled answer puts the request in `retry_wait` with the reason `throttled`; it is tried again
after the larger of the retry backoff and the wait the vendor states. A wait longer than the
request's remaining life or longer than 72 hours, whichever is shorter, or an answer that arrives
after the request's own expiry, ends it `dead` with the reason `throttle_beyond_horizon`.

The throttle also holds the connection's quota group (every connection with the same `quota_group`;
a connection with none is its own group) for the same time, never more than 72 hours. Requests of a
held connection stay queued in `pending` or `retry_wait` and are tried when the hold ends, unless
they expire first. Nothing is written for them while they wait, so a queue that is not moving behind
a throttled vendor is not stuck and needs no action; `cancel` still works on it. The rise of
`yuzu_server_outbound_throttled_total` and `yuzu_server_outbound_quota_group_holds_total` shows that
the vendor is throttling, and `yuzu_server_outbound_quota_deferred_total{reason}` counts the claims
given back by a hold or a budget (see [metrics](metrics.md)). The holds are kept in memory on the
leader and are dropped by a restart or a change of leader. The
[runbook](../outbound-runbook.md) has the detail.

## When a connection's client key or certificate cannot be used

A connection can present a client certificate ([TLS trust
settings](outbound-connections.md#client-certificate-and-key-file)). Only the server that leads sends. When
the key file cannot be used on the leader, or reading it takes longer than 5 seconds (the leader reads one key at a time, so while a read is stalled every connection with a client certificate is held), or our certificate is out
of date, the request is held with the reason `client_key_unavailable` or `client_certificate_expired`. If the
leader lacks the file, everything of that connection holds; a server that lacks it shows that when it takes over.

A first send that is held sent nothing, so there is nothing to resolve and no duplicate risk: the request stays
in `retry_wait` and is tried again every 60 seconds until it is delivered or expires, and `cancel` works. A
request that was already unclear is different. Its read-only check is held instead: the request stays
`needs_resolution`, its earlier send may have taken effect, and when the check's deadline passes it ends
`probe_timed_out` and an operator decides. Read the attempts and search the vendor before you send again. A look
at a delivered request is put off by at least 15 minutes, not 60 seconds. An operator puts the key file right
on the leader, or replaces the connection with a valid certificate; the
[runbook](../outbound-runbook.md#a-client-key-or-certificate-is-held-or-refused) has the steps. The alert
`YuzuOutboundClientKeyHeld` fires while either hold reason rises.

If the vendor refuses our certificate, the result depends on the TLS version and on whether the request only
reads. A vendor that asks for the certificate during the first handshake refuses before any request byte
under TLS 1.2, and a mutation is tried again as "not sent"; a vendor that asks later (renegotiation) can refuse
after the request was sent, and that send is unclear. Under TLS 1.3 the refusal arrives after our side of the
handshake has finished, when the request may have been written: a mutation is `needs_resolution` with
`ambiguous_send`, a class C request has its check, and any other waits for you. A request that only reads is
`retry_wait` with `read_failed` under both versions and is tried again.

## Limits

- A read that asks about a started job (a job poll) cannot be submitted, whatever the connection allows.
- Requests waiting for an operator hold queue slots until an operator cancels, resolves or abandons them (a class C request whose check marks it `delivered` is released without one).
- Revoking a token does not recall requests it already queued.
- A batch is not one transaction, and an approval of a batch over MCP is spent even when the batch stops part
  way (see [Submitting many requests at once](#submitting-many-requests-at-once)).
- A pack change after a request is queued ends the request `dead`; resubmitting with the same
  caller key then conflicts: read the first request's state before using a new key, or the vendor can get
  a second record. If the list does not hold it (an ended request is kept for 180 days), search the vendor
  for the record first. A `dead`, `expired`, `cancelled` or `abandoned` request keeps its caller key
  for 210 days after it ended (see "Data kept").
- A `dead` request with an ordering key keeps its row until an operator cancels it, or replays it and it then ends, and counts toward its
  submitter's own queue cap (2,500) until then. It does not count toward the global request cap or the
  body-byte cap, so one submitter's unreleased keyed `dead` requests fill only that submitter's own cap.
  The worst case for one submitter is 2,500 held rows, each holding variable values of up to 262,144
  bytes: up to 625 MiB of variable values.
- One outbound pack ships ([ServiceNow](../outbound-servicenow-pack.md): create an incident, or create a
  normal change request; only normal changes are supported). Data leaves only when an account holding `OutboundConnection:Write`
  creates a connection that allows one of its definitions and a local account holding
  `OutboundRequest:Execute` (an Administrator by default) submits a request for it.
- Any caller allowed to submit (see the rules at the top of this page) can submit against every
  definition the connection allows,
  with the connection's service account rights. Today only the connection's allowed-definitions list
  narrows that; a finer submit scope is planned.

## Data kept

A request keeps its variable values in Postgres in clear text until they are removed. A request that
has ended (delivered, dead without an ordering key, cancelled, expired or abandoned) loses its variable values 30 days after
it ended, at the first successful hourly pass after day 30 that reaches it. A declined pass, a failed pass,
a backlog above one hour's cap, or a request another transaction holds at that moment (the pass skips it and takes it on a later one) can make the removal later; the gauge `yuzu_server_outbound_retention_payloads_overdue`
and the alert `YuzuOutboundRetentionPayloadsOverdue` (a sample rule) show it when it is more than a
day late. Its other fields (its state, outcome, reason, vendor reference, submitter, token id, caller
key, connection, definition and payload digest) and its attempt records are kept until the request is
deleted, 180 days after it ended. A request whose variable values were removed cannot be sent again.
A request that has not ended is never changed or deleted, however old; a `dead` request that has an
ordering key counts as not ended until an operator cancels it, or replays it and it then ends, and keeps its variable
values and its row until then. So the variable values of a held request cannot be erased before its key
is released: cancel the request, and the 30 and 180 day windows run from the cancel (or from the end of
its replay). No alert reports the age of a held
key. For a request submitted with
a caller key, a small record (the key, the payload digest, the final state and reason, the vendor
reference and the request id) is kept for another 30 days after the request is deleted, so a repeat
of the same key and payload within 210 days of the request ending returns the original answer.
The digest is a SHA-256 with no secret key, over the pack, its version and digest, the definition,
the connection, the registry version the pack states and the values, and the ordering key when the request has one. A reader of the database or of a backup who
already holds a candidate set of values can check whether it matches, so for a short or guessable
value the digest is not a pseudonym. This is a design limit: keep database and backup access to the
people who may see the values themselves. Keying the digest is tracked in #10961.
A request id stays readable until the request is deleted and then answers not found. No sooner than
210 days after the request ended the same caller key is free again; the hourly pass, a declined pass
or a backlog can make it later.

Removed values and deleted rows remain in database backups and write-ahead log until those expire,
and PostgreSQL keeps the earlier version of an updated row until vacuum reclaims it, so your backup
policy applies. No route or tool deletes a single request before its 180 days have passed. A caller key is stored in the clear; do not put personal data in one. Credentials are never
stored in a request. Reads never return the variables.

Three passes run every hour on every replica: one removes variable values, one deletes requests and
one deletes dedup records. Each pass handles up to 1,000 requests (5,000 dedup records) at a time, up
to 240 times an hour or 5 minutes, whichever comes first. The sender is paced per
connection and has no fixed hourly rate, and requests also end without a send (expiry, denial,
operator cancel), so the limit is not a bound on how fast requests end. If values fall behind for any reason, the overdue gauge
and its alert are the signal. When a pass has no stored clock reading, or after the server was stopped
for a day or more with requests then due, the first pass can decline with a warning in the log and
change nothing; the next pass runs, or the one after it when every ended request (one whose audit
row is written) is already old enough to change. There is nothing to configure and no switch.
