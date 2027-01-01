# Outbound requests

A request is one outbound call the server has agreed to make: which request definition (from a
shipped pack, [`outbound-pack-format.md`](outbound-pack-format.md)) to send, to which
[connection](outbound-connections.md), with which variable values. The server holds requests in
Postgres (schema `outbound_request_store`, [ADR-0078](adr/0078-outbound-request-store.md)) and
queues them through one door, the enqueue service.

An administrator submits a request over REST (`POST /api/v1/outbound/requests`) or MCP
(`submit_outbound_request`), submits many in one call ([Batch submit](#batch-submit)), cancels or resolves one ([Cancel and resolve](#cancel-and-resolve)), sends a `dead` one again ([Replay and preview](#replay-and-preview)), and reads requests back over `GET /api/v1/outbound/requests` and the
two MCP read tools. The sender takes a queued request, repeats the checks below and sends it
([outbound sender](outbound-sender.md)). This page describes how to submit, what a queued request
is, and the rules the queue keeps.

## States

| State | Meaning |
|---|---|
| `pending` | queued, not yet claimed |
| `sending` | claimed by the sender: it holds an attempt token and a claim that ends two minutes after it began |
| `retry_wait` | not sent or not delivered; waits to be tried again (the sender moves a request here, [outbound sender](outbound-sender.md)). While its outcome audit row is still owed (`audit_pending`) the sender does not claim it again; it waits until that row is stored |
| `needs_resolution` | the outcome is unknown; the sender puts a request here. It never expires. A request of a class C mutation (`probe_reconcile`) waits here with an open **check**: the sender looks for its record itself, and the single get shows a `check` object until the check ends. A check that finds one row marks the request `delivered`; every other request in this state, and a class C request whose check ended without a row, waits for an operator to move it on (resolve, below) ([The check of an unclear class C send](#the-check-of-an-unclear-class-c-send)). A request whose check is open and before its deadline is waiting for the sender, not held for an operator |
| `delivered`, `dead` | finished (the sender settles a request into one of these). An operator can send a `dead` request again ([Replay and preview](#replay-and-preview)) |
| `cancelled`, `abandoned` | finished by an operator: `cancelled` from `pending` or `retry_wait` (not being sent) or from a `dead` request that has an ordering key, `abandoned` from `needs_resolution` |
| `expired` | finished undelivered: it ran out of life before it was delivered |

A new request is `pending`, and the store's `expire_due` turns a `pending` or `retry_wait` request whose
expiry has passed into `expired` with the reason `expired_unsent` (a request whose outcome audit row is still owed keeps the stored reason of that outcome); the sender's tick calls it. A request that is `sending` never expires: its attempt
finishes first. An operator makes the moves in [Cancel and resolve](#cancel-and-resolve) and [Replay and preview](#replay-and-preview). The sender ([outbound sender](outbound-sender.md)) makes the other moves: it claims a
request (`sending`), settles it, releases an unsent claim and reclaims an expired one. The full table of allowed moves is in
`outbound_request.hpp` and is checked by a test over every pair of states. A request submitted with an
ordering key can also wait in `pending` or `retry_wait` for an earlier request of its key (see [Ordering
key](#ordering-key)); a `dead` request that has an ordering key is moved on by an operator, who cancels it
(which releases the key) or sends it again (it is then sent in its place, and holds the key until it ends).

## How to submit

Who can submit: a **local** administrator, that is a user with `OutboundRequest:Execute` (seeded to
the Administrator role only, by `RbacStore::seed_defaults` in `server/core/src/rbac_store.cpp`). A
user who signed in through SAML or OIDC (their id contains a colon) cannot submit over REST or MCP.
Neither can a token owned by one, nor an engine principal. The sender also refuses to send a queued
request whose submitter is such a principal: it ends it `dead` with the reason
`submitter_not_permitted` and one audit row. A missing `OutboundRequest:Execute` grant that is not
confirmed (the stored RBAC setting, read with the grant, is not on) holds the request instead. The
workaround is a separate local administrator account used for outbound requests. Service-scoped
tokens are refused.

**REST.** `POST /api/v1/outbound/requests` with a JSON body. Variable values are strings on the wire.

| Field | Required | Meaning |
|---|---|---|
| `connection_id` | yes | the id of the [connection](outbound-connections.md) to send through, a positive integer |
| `pack` | yes | the pack name |
| `definition_id` | yes | the request definition in that pack; it must be on the connection's allowed list |
| `variables` | yes | an object of string values, as the definition declares them (at most the definition's limit; may be empty) |
| `caller_key` | no, but required when `ordering_key` is sent | 1 to 128 characters of letters, digits and `. _ : -` (see below) |
| `ordering_key` | no | 1 to 128 characters of letters, digits and `. _ : -`: requests that share it are sent in the order they were queued (see [Ordering key](#ordering-key)) |
| `ttl_seconds` | no | lifetime in seconds as an integer, 1 second to 7 days (default 24 hours) |

The body is parsed strictly: an unknown key, a duplicate key, a value of the wrong type or a body
over 1 MiB (`413`) is refused. The submit needs MFA step-up on a browser session. An API token can submit
without MFA and without an approval, as for connections: protect an API token that holds
`OutboundRequest:Execute` like an administrator credential.

**MCP.** `submit_outbound_request` takes the same fields (including the optional `ordering_key`) plus a mandatory `caller_key`, and the
call is held for an approval ticket (supervised tier). The ticket approves the submit, not the
send; a re-call without the approval id returns the pending ticket for the same arguments, or mints a new one. The ticket names the connection, pack,
definition, the lifetime, that a caller key was given, whether an ordering key was given (`ordering_key:
present`, never its value), and the name and length of each variable, never a value. The lifetime of an MCP submit defaults to, and is at most, 24 hours, counted from the creation of the
ticket; a larger value is refused, not shortened. The approver must hold
`OutboundRequest:Execute` and, because an approver cannot be the requester, a second administrator
with MFA is needed. A call that would be refused anyway (paused connection, queue full, audit
store down, key conflict, unknown definition, bad variables) is refused before a ticket is made,
and again before the approval is used, so a refusal does not use up an approval. An approval
older than the lifetime asked for is refused the same way. The checks are advisory: the submit
decides again, and a refusal it makes after the approval is consumed (the queue filled, the caller
key was taken by a concurrent request, the connection was paused, the audit store failed) does use
the approval up; retry with the same caller key, which answers the stored request if one was made.
A lost commit (`outcome_unknown`) writes a `failure` audit row although the request may exist; the
same caller key answers it. The ordering key is part of what the approval is bound to: an approval
requested for one ordering key cannot be used for another. A request's place in its key's order is
taken when the submit itself is stored, after the approval is used, not when the ticket was created.
Operator-tier tokens cannot submit; a supervised tier token that calls the REST submit is refused with
a `403` that names the MCP tool; operator and readonly tier tokens are refused by the tier policy.

**Many at once.** `POST /api/v1/outbound/requests/batch` and the MCP tool `submit_outbound_request_batch` queue up
to 100 (REST) or 25 (MCP) requests in one call, each an ordinary request with its own answer. The rules
are in [Batch submit](#batch-submit); the checks, the caller key and the ordering key below apply to
each item.

**Reading.** `GET /api/v1/outbound/requests` lists newest first, 100 at most per page, with the
filters `state` and `connection_id`, a `limit` (default 50) and a cursor made of the creation
time in milliseconds and the id. `GET /api/v1/outbound/requests/{id}` returns one request. `list_outbound_requests` and
`get_outbound_request` are the MCP twins. All reads need `OutboundRequest:Read` (Administrator
only by default) and are snapshots, not live. A caller with `OutboundRequest:Read` reads the requests
they submitted; ownership is the account name stored at submit. A caller who also holds
`OutboundRequestAll:Read` (Administrator only by default) reads every submitter's requests. With RBAC
enforcement off, administrators read all. The get answers another submitter's id exactly as it
answers an unknown id (`404`, not found), and the `422` unreadable-row answer is given only for a
row the caller may read. The scope is part of the store's `get`, `list`, `head_of` and `attempts_for` queries, so a
hidden row is not read. A scope that cannot be decided answers `503` with a retry hint and no row is read: the authorization store cannot be read, this server cannot confirm whether RBAC enforcement is on (the stored setting, read with the grant, is not on), or, with RBAC off, the role of the token's owner cannot be read. With RBAC off and the account store failing, the first permission check of the route can answer `403` before the scope is decided. The
check that decides the scope writes no audit row. The per-connection health read and the
Integrations panel show every submitter's queue counts, so they need `OutboundRequestAll:Read` as
well as `OutboundConnection:Read`. An account deleted and created again under the same name reads the
requests of the earlier account.

**Acting.** The one permission that cancel, resolve and replay check is `OutboundRequest:Write`, whoever
submitted the request. The preview checks `OutboundRequest:Write` too, and it has the scope of a read: a
caller previews the requests they submitted, and every submitter's with `OutboundRequestAll:Read`; another
submitter's id answers as an unknown id, and a scope that cannot be decided answers `503`. A role that
resolves or replays another submitter's request also needs `OutboundRequest:Read` and
`OutboundRequestAll:Read` to read the attempt number that both calls take, and a replay needs the token of
a preview. From the answers of cancel, resolve and replay, a holder of `OutboundRequest:Write` can learn whether another submitter's request exists, the state it is in, its attempt number, its generation and why an action was refused. They show no variable, URL, header or body.

What a list entry shows: id, connection id and slug, pack, definition, state, outcome, a neutral
outcome reason, the attempt number, the created, updated, expiry and next-attempt times in
milliseconds since the epoch (`created_at_ms` and so on) and whether a vendor reference is held. A
single get adds the submitter, the generation, the pack version, whether a caller key was given,
whether an ordering key was given (`has_ordering_key`), the id of the request that holds this one back
(`blocked_by`, present only while an earlier request of the same ordering key keeps this one from
being sent), the first 16 characters of the payload digest, the `audit_pending` flag, the `check` object
(below, present only while a check is open, or after a check or a duplicate look found more than one
record) and the vendor reference (`external_ref`, which is untrusted vendor data: show it as text
only). It never shows the variables, the caller key, the ordering key, the attempt token or vendor
text. The credential reasons (unavailable, mismatch, missing) are all shown as one neutral reason,
`credential_problem`; a check that was refused for one of them shows `probe_credential_problem`.

`attempt_no` counts every claim by the sender, including claims given back for pacing and every
check of a class C request (see [the check](#the-check-of-an-unclear-class-c-send)). A connection whose circuit breaker is open is normally not claimed, so its queued requests keep their `attempt_no` (see [outbound circuit breaker](outbound-circuit-breaker.md)).
`audit_pending` means the audit row for the latest finished attempt is not yet confirmed; rows for
earlier attempts may be missing. It is advisory and is not a delivery state.

### Answers

| Status | Meaning | Retry |
|---|---|---|
| `202` | queued (`existing: false`) | |
| `200` | the same caller key and payload returned the first request (`existing: true`), from the request itself or, after it was deleted, from its dedup record (see [Retention](#retention)) | |
| `400` | a caller fault: a malformed body (`bad_body`), a bad query, unknown definition, bad variables, bad key, bad ordering key (`bad_ordering_key`), an ordering key without a caller key (`ordering_key_needs_caller_key`), bad lifetime, unknown connection (a reason token says which) | fix the request |
| `413` | the body is over 1 MiB | |
| `403` | the caller lacks `OutboundRequest:Execute`, is a federated principal (`federated_principal`), or is a lower-tier token | |
| `404` | no such request (get); a request that was deleted by retention also answers `404` | |
| `409` | the caller key was used with a different payload (an ordering key that differs counts as a different payload), the connection is paused, the definition is not on the connection's list, or it is a check request or a job poll, which no connection setting makes submittable | for a used key, read the stored request first (it can be this one, stored under another version of its pack) and use a new key only for a different request or when it ended without being delivered; otherwise fix the connection; a check request and a job poll cannot be submitted |
| `429` | the queue is full | `Retry-After: 30` and `retry_after_ms: 30000`, a fixed value |
| `503` | the audit store or the request store is unavailable, or the store is busy | `Retry-After: 5`, `retry_after_ms: 5000`, a fixed value |
| `503` `outcome_unknown` | the commit was lost: the request may or may not be queued; the audit row is `failure` although the request may exist | no hint: repeat with the same caller key only |

A queue held by stuck rows (requests waiting for an operator) needs an operator, not a retry. A
submit whose success audit row could not be stored still answers `202` or `200`, with
`audit_persisted: false`; the request is queued and the missing row is repaired later: the
reconciler writes an `outbound.request.submit` `success` row for it (`reconciled=true`, with the
submitter named), whatever state the request has reached by then, once it is no longer sending. This repair is for a new request
only: the lost row of an `existing: true` re-post is not repaired, and the first submit's own row
stands for that request.

Every `429`, and every `503` in the table except `outcome_unknown`, carries the `Retry-After`
header and the same value in the body (a `503` answered because a gate is not wired carries none); the MCP
tools carry `retry_after_ms` on a store fault, and a caller fault is an invalid-params error.

## What a submit checks

The enqueue service refuses a submit, and stores nothing, when:

1. the request store or the connection store is not open;
2. the submitter is empty or over 256 bytes, the caller key or the ordering key is not 1 to 128
   characters of letters, digits and `. _ : -`, or the lifetime is not between one second and 7 days (default 24 hours);
3. no loaded pack has the definition (`unknown_definition`), or the definition is a check request, a
   read that declares `matches` (the probe of a `probe_reconcile` mutation, see the [pack
   format](outbound-pack-format.md#class-c-probe_reconcile-and-its-check-request)), or a job poll, a read
   that holds a job reference (see the [pack format](outbound-pack-format.md#jobs-a-mutation-that-starts-a-job)).
   Either is refused as `definition_not_allowed` before the connection is read, whatever the connection allows:
   no submitter queues one, and the sender refuses a queued one of either kind itself (`definition_not_allowed`, before it opens the credential). It sends the check of a `probe_reconcile`
   mutation of unclear outcome only as that mutation's own check ([the check of an unclear send](#the-check-of-an-unclear-class-c-send));
4. the connection does not exist (a connection store failure is an error, never "no such
   connection"), is paused, or does not allow the definition;
5. the variables are refused by the definition, or the rendered request would be over the size
   limit. The request is rendered once to find out, with a placeholder in place of the key that a
   receiver-dedup or probe-reconcile definition sends; the rendered bytes are discarded;
6. the audit store cannot store the `attempted` row. No row, no queued request.

Every one of these checks is advisory. A connection can be paused, changed or deleted after the
check, so the sender repeats checks 3 to 5 on the claimed request ([outbound
sender](outbound-sender.md#what-is-checked-at-send-time)). Nothing here opens a credential.

## Caller key and deduplication

A caller key is optional over REST, unless the submit carries an ordering key (then it is required), and mandatory over MCP. It is scoped to the submitter, the connection and the definition, so two
submitters can use the same key, and one cannot learn that another used it. A request with a key
is bound to its payload: the pack name, version and a SHA-256 of the pack document, the definition,
the connection, the registry version the pack states, the canonical variable bytes and, when one was given, the ordering key.

- The submit checks above run first. If they pass, the same key and the same payload returns the
  first request, with `existing`, whatever its state, and even when the queue is full. A repeat submit is
  therefore refused, like any new submit, when its connection has been paused or deleted, or when
  its definition has been removed from the connection's list or from the build, since the request
  was accepted.
- The same key and another payload is refused as `key_conflict`. The ordering key is part of the payload:
  the same caller key with a different ordering key, or with an ordering key where the first request had
  none (or none where it had one), is a `key_conflict`, never a silent return of the first request under
  its first ordering key. A request without an ordering key has the digest it had before the ordering key
  existed.
- A pack edited without a version bump is another pack (its digest differs), so a key does not
  return a request made against the old text.
- A finished request keeps its key: to try again after `expired`, `cancelled` or `abandoned`, use a new
  key. A `dead` request can also be sent again as the same request ([Replay and preview](#replay-and-preview)),
  which keeps its caller key. The key is held for the dedup horizon of 210 days after the request ended (see
  [Retention](#retention)); no sooner than 210 days after the request ended the key is free again. The
  hourly cadence, a declined pass or a backlog can make it later.
- A caller key is **not a complete duplicate guard**: a new key for the same payload queues a second
  request, and after a pack upgrade the same key with the same variables is a conflict.
- Over MCP the key is looked up, read-only, before a ticket is made: the same key and payload
  answers with the existing request and no ticket, and a different payload answers `key_conflict`.
- A retry after `outcome_unknown` or a timeout must use the same key.

## Ordering key

An ordering key is optional on a submit (REST and MCP), 1 to 128 characters of letters, digits and
`. _ : -`, the same rule as a caller key. A submit that carries one must carry a caller key too: over REST a
body with an ordering key and no caller key is refused `400` `ordering_key_needs_caller_key`, and over MCP the
caller key is always required. Without the caller key a repeat of a submit whose answer was lost could not
find the first request, and would queue a copy behind later requests of the key. Use one when requests about the same record must reach the
vendor in the order they were queued, for example a create followed by an update of one record. A
request without an ordering key is not ordered against anything.

**The guarantee.** Yuzu does not start sending a keyed request until every earlier request with the same
key, on the same connection and from the same submitter, has ended. A request has ended when it is
`delivered`, `cancelled`, `expired` or `abandoned`. A request in `pending`, `sending`, `retry_wait`,
`needs_resolution` or `dead` has not ended for this purpose: `dead` and `needs_resolution` hold the key
until an operator acts (see below) or the check of a class C request finds the record and marks it
`delivered`, so a later request is not sent ahead of an earlier one that failed or
whose outcome is unknown. An earlier request that passes its expiry unsent ends `expired` and releases the
key, so the next request of the key is then sent: the expiry is the bound the submitter chose for how long
a request may wait. "Earlier" means queued earlier: a request's place is taken when its submit is stored,
under the same lock that keeps the queue cap, so the order is the order of the commits. Over MCP the
place is taken when the approved submit is stored, not when the ticket was created. The guarantee holds
while the places the server hands out stay above the places already stored. The server keeps that true
at start and on every keyed submit, but an operator who restores the request table or sets the ordering
sequence back must stop every replica first (see [the runbook](outbound-runbook.md)).

**What it does not promise.**

- **No arrival-order promise at the vendor while an earlier attempt may still be in flight.** When an
  earlier attempt's outcome is unknown (a timeout or a reset after the bytes were written, or a claim
  that expired), Yuzu cannot know whether the vendor is still working on it. The request waits in
  `needs_resolution` and holds the key, but the vendor can still act on the earlier call late. Yuzu
  orders when it starts sends; it cannot order what the vendor does with a call it did not see finish.
- **Two submitters are not ordered against each other.** A key belongs to one connection and one
  submitter (the account that submitted, not an approver). Two administrators queuing requests for one
  record with the same key are independent, and so are the same key on two connections. This is a design
  limit: it is what stops one account from holding up another account's requests by queuing a request
  that ends `dead`.
- **A request that waits can run out of life.** A blocked request keeps its own lifetime. If the request
  ahead holds the key until the later request's expiry passes, the later request ends `expired` and is
  never sent. A key that stays blocked for longer than the requests' lifetimes (24 hours by default, at most
  7 days) loses its later requests. Choose the lifetime for the requests of an ordered key with that in mind.
- It does not make different keys fair to each other. The sender still sends one request at a time per
  connection and claims the oldest due request whose key is free.

**A `dead` request holds the key.** A keyed request that ends `dead` keeps its place and blocks every
later request of its key, because the order cannot be kept by skipping a request that did not happen.
An operator releases the key by cancelling the `dead` request (see [Cancel and
resolve](#cancel-and-resolve)), or sends it again (see [Replay and preview](#replay-and-preview)): a
replayed request keeps its place in the order of its key, so it is sent before the requests queued after
it. A replayed request holds the key until it ends, and if it ends `expired` (for example because its
connection stayed paused for its whole lifetime) the key is released and the later requests are sent
without it. A cancelled request keeps its outcome and its audit trail, and the later requests of the key
are then sent.
A `needs_resolution` request holds its key until it is resolved: by an operator, or by its own check marking it `delivered`. A request whose check is open holds it too. `send_again` keeps its place, so it is
sent before the requests queued after it.

**What an operator sees.** The single get shows `has_ordering_key` (the key itself is never returned,
as for the caller key) and, for a request that is waiting because of its key, `blocked_by`: the id of
the earliest request ahead of it that has not ended. It is always a request of the same submitter. A
request that is the head of its key, or that can be sent, has no `blocked_by`. Follow `blocked_by` to the
request that needs an operator ([runbook](outbound-runbook.md#a-key-is-blocked)).

A request in `retry_wait` that still owes its outcome audit row is not claimed until the row is stored
(the sender's own write, the reconciler, or an operator's cancel or resolve, which writes it first).
That request has no `blocked_by` of its own for this reason: the single get shows `audit_pending`, and
the later requests of its key show it as their `blocked_by`, as they would any earlier request of the
key. The wait is at least until the reconciler's first pass after the request has been unchanged for
10 seconds (passes run every 30 seconds), and lasts as long as the audit store cannot take the row
([runbook](outbound-runbook.md#an-owed-audit-row-is-holding-retries)).

**Whose key it is.** The key belongs to the submitting account: a token acts as the account that minted it,
so every token of one account shares that account's keys, and two integrations that use one account's tokens
share them too. That is a design choice; use separate accounts where two integrations must not share a key.

**Digest and refusal.** The ordering key is part of the payload the caller key is bound to (see
[Caller key and deduplication](#caller-key-and-deduplication)). A bad ordering key is refused as
`bad_ordering_key` (`400` over REST, an invalid-params error over MCP) with a fixed message that never
repeats the value. The live `success` row of a submit says whether a key was given (`ordered=true` or
`ordered=false`), never its value; the `attempted` and `failure` rows and a row the reconciler writes later
do not carry it.

## Batch submit

`POST /api/v1/outbound/requests/batch` (REST) and the MCP tool `submit_outbound_request_batch` queue up to
100 requests (REST) or 25 (MCP) in one call. Each item becomes an ordinary request: the sender sends,
retries and ends it like any other, and an operator cancels, resolves, replays and reads it like any
other. Each item has its own result.

A batch is **not one transaction.** It submits its items one at a time, in list order, through the same
enqueue service as a single submit, and each item takes the queue lock by itself, so another
submitter's request can be queued between two items. An item that was queued stays queued whatever
happens to a later one, and nothing is undone.

**The call.**

| Field | Required | Meaning |
|---|---|---|
| `items` | yes | 1 to 100 objects over REST, 1 to 25 over MCP. An item has the fields of a single MCP submit: `connection_id`, `pack`, `definition_id`, `variables` (strings), `caller_key` and, optionally, `ordering_key`, with the same value rules, except that a value or name over a length limit refuses the whole call at the shape check, where a single submit refuses only itself. An item holds neither `ttl_seconds` nor `approval_id` |
| `ttl_seconds` | no | one lifetime for every item, 1 second up to 7 days over REST (default 24 hours) and up to 24 hours over MCP (default 24 hours, counted from the creation of the approval). Every item is queued with the lifetime left when the batch starts, so an item queued late in the batch ends later than the first by the time the batch had run (15 seconds at most, plus that item's own waits) |
| `approval_id` | MCP only | the approval of the ticket, as for a single MCP submit; over REST it is an unknown field |

`caller_key` is required in every item on both surfaces, although a single REST submit may leave it out:
the safe answer to a lost or part-finished call is to send the same batch again, and that needs a key
for each item.

| Limit | Value |
|---|---|
| Items | 100 over REST, 25 over MCP (a person reads every item before approving a batch) |
| REST body | 1 MiB (`413` above it) |
| Names and values of all variables of all items | 1 MiB, on both surfaces |
| Structural JSON values of a REST body | 5,000 (a single submit body: 1,000) |
| Time | no item is started once the batch has run 15 seconds, and the first item is always started |
| Approval text over MCP | 16 KiB |

**Two steps.** First the whole call is read for shape. A fault refuses the call whole and nothing is queued. The
faults are: a malformed body, an unknown field, a missing `items`, no item or too many (`too_many_items`), an item
a single MCP submit would refuse, a `ttl_seconds` or `approval_id` inside an item, a lifetime out of range, more
than 1 MiB of variable names and values (`batch_too_large`, which only MCP can meet: a REST body is capped at 1 MiB,
so its variables cannot be over 1 MiB), or two items with the same connection id, definition id
and caller key (`duplicate_caller_key`, refused even when the two payloads are equal; the pack is not compared,
because the store keys a caller key by connection and definition id). The `reason` is a closed token
(`bad_arguments`, `bad_variables`, `bad_caller_key`, `bad_ordering_key`, `bad_ttl`, `too_many_items`,
`batch_too_large` or `duplicate_caller_key`, and over REST `bad_body`) and the message is fixed text, which starts
"item N: " when it names an item (counted from 1); neither holds a value or a key. Three of the messages name the
call: "the call takes only items, ttl_seconds and, over MCP, approval_id", "the call holds more items than it may
(100 over REST, 25 over MCP)" and "ttl_seconds is above the longest lifetime of this call (7 days over REST, 24 hours
over MCP)". Over REST the answer is `400` and the route writes one `denied` row under
`outbound.request.submit_batch` (target id `new`, the reason in the detail) and counts one refusal under
`bad_request`. A body over 1 MiB is answered `413`: it writes no row and is only counted. Over MCP the approval gate
refuses the call before a ticket is made (see below). The same caller key on another connection or another
definition is allowed, and equal payloads under different keys queue twice, as for single submits.

Then the items are submitted in order. A submit that fails does so exactly as a single submit does, with
the refusal of that error.

**The answer.** `200` with the counts `queued`, `existing`, `refused`, `not_attempted` and `unknown`, one
entry in `items` for each item in order, and `audit_persisted: false` only when an audit row owed for the call
was not stored: the opening row, the closing row or the `success` row of an item (over REST `Sec-Audit-Failed: true`
too). A lost `failure` row of an item does not set it. When the call is answered with an error (the first item met a
server fault, or the opening row was not stored), a row of the call that was not stored is
reported too: REST sets `Sec-Audit-Failed: true` on the `429` or `503`, and MCP puts `audit_persisted: false` in the error. Each entry has a `result`:

| `result` | The entry also holds |
|---|---|
| `queued` | `request_id`, `state`: a new request |
| `existing` | `request_id`, `state`: the same caller key and payload returned a stored request (see [Caller key and deduplication](#caller-key-and-deduplication)) |
| `refused` | `reason`, `message` and, when the refusal has one, `remediation`: the refusal a single submit gives for that error (the item's own fault) |
| `not_attempted` | `reason` and, when waiting helps, `retry_after_ms`: this call did not queue the item. An earlier call may have stored it, so send again with the same caller key, never a new one |
| `unknown` | `reason` `outcome_unknown`, `message`, `remediation`: the commit was lost, so the item may or may not be queued (a submit that throws reads the same way); send the batch again with the same caller keys |

**What stops a batch.**

- **A fault of the item itself** refuses that item and the next one is tried. These are the refusals of a
  single submit that are answered `400`, `404` or `409`: bad variables, a bad key, an unknown connection or
  definition, a paused connection, a definition the connection does not allow, a key used for another
  payload.
- **A fault of the server stops the batch**: a full queue, a busy or unavailable store, an audit store
  that cannot take a row, a stored connection row that cannot be decoded. The item that met it and every later item is `not_attempted`
  with the name of the error as its `reason` and the same retry hint as a single submit (`429`: 30
  seconds, `503`: 5 seconds). Otherwise 100 items could each wait out a 2 to 5 second store timeout.
- **A lost commit** (`outcome_unknown`) makes that item `unknown` and stops the batch: every later item is
  `not_attempted` with the reason `outcome_unknown` and no retry hint. A submit that throws is treated the
  same way, because it may have committed first.
- **The time limit.** Time is checked before each item. When the batch has run 15 seconds, every item
  not yet started is `not_attempted` with the reason `batch_time_limit`. One item can run past the limit
  by its own store timeouts.
- **A stopping server.** Before each item but the first, the runner asks whether the server is stopping. When
  it is, or when the question cannot be answered, that item and every later one is `not_attempted` with the
  reason `server_stopping` and no retry hint. The question is asked before the clock is read.
- **An earlier item with the same ordering key** that was not queued (see below). This is a hold, not a stop.

After a stop, every later item carries the reason of the stop, keyed items too. The reason
`earlier_item_not_queued` appears only while the batch goes on.

A stop is recorded twice: the closing row of the call ends its detail with ` stopped=<reason> at=<i>/<total>`
(the reason is `batch_time_limit`, `server_stopping` or the name of the server fault, `outcome_unknown`
included, and `i` is the place of the item at which the batch stopped), and one WARN line in the server log says the same with
the correlation id. A held item is not a stop and is not recorded there.

When the first item meets a server fault, or the audit row that opens the call cannot be stored, no
item has a result and the call is answered as a single submit would answer that error: `429` or `503` with
the same retry hint, and a lost commit of the first item as `503` `outcome_unknown` with no hint, so a simple client backs
off correctly (a lost commit of a later item is an `unknown` entry in a `200`). Once any item has a result (queued, existing, refused or unknown), the answer is `200`
with every entry. A batch whose items were all refused for their own faults is `200` too. A call whose opening row
was not stored reached no item and is not counted as a refusal in
`yuzu_server_outbound_submit_refused_total`; a refusal of the first item is counted by the service.

**Ordering keys.** Items are queued in list order. While the batch goes on, when an item that has an ordering key
was refused or held, every later item with the same connection and ordering key is
`not_attempted` with the reason `earlier_item_not_queued`, and no other item is held back. `queued` and
`existing` both count as queued for this: an `existing` request is held in whatever state it is now, so it can be
`expired`, `cancelled` or `dead`, and a later item of its ordering key is queued all the same. Read its `state`. Otherwise a later update could be sent without the request
before it, and the caller cannot step in between the items as they can between single calls. The order
the sender uses is the order the items were stored, as for single submits ([Ordering key](#ordering-key)).

**Sending the same batch again** is safe: a stored item answers `existing`, and the others are tried. Send the
same payloads with the same caller keys, never new keys: a `not_attempted` item may have been stored by an earlier call,
and a new key would queue it a second time.
Limits that carry over from a single submit:

- The checks run before the key lookup, so when a connection was paused or deleted since the first call, even an
  item that is stored is refused. Over MCP every item is checked before a ticket is minted or used, so one such item
  refuses the whole repeat until the connection runs again.
- A caller key is held for the dedup horizon after its request ended ([Retention](#retention)).
- The payload digest covers the pack version, the pack digest and the registry version. An item stored under
  another version of the pack answers `refused` with `key_conflict` in a repeat, and over MCP that refuses the whole
  repeat. The request is stored: find it by the `request_id` of an earlier answer, or in the list by its connection,
  pack, definition and creation time. Read it, and do not give the item a new key unless the request ended without
  being delivered. Leave the item out of the repeat.

More points for a repeat:

- **Stops at the same place.** When the items already stored use up the 15 seconds, each repeat stops at the same
  place. Send only the items not stored yet, or smaller batches.
- **A lost answer.** A closed client connection or a proxy time-out does not stop a batch: it goes on queueing.
  Repeat that batch and read its answer before sending newer work on the same ordering key. Set a proxy time-out of
  at least 60 seconds: the 15 second limit is checked between items, and the item in hand and the audit rows have
  waits of their own.
- **A damaged connection row.** A stored connection row that cannot be decoded is a server fault, so it stops the batch
  at that item on every repeat. Send the batch without that connection's items and repair the connection.

**Room in the queue.** The caps of [The queue cap](#the-queue-cap) are checked for each item when it is
stored, and a batch gets no extra room: when the queue fills, the item that meets the cap and the items after
it are `not_attempted` with the reason `queue_full`. A queue held full by requests that need an operator
does not clear by waiting. Throttle budgets and the pace of the sender are not changed: they act when a
request is sent, not when it is queued, so a large batch for one connection waits behind that connection's
own pace.

**The API rate limit.** The per-source-address limit of the REST API (`--rate-limit`) is charged once for
each HTTP request, before the route runs, so one batch call is one charge however many items it holds.
The queue caps above, and the 2,500 requests of one submitter, also bound what a submitter can queue.
A batch holds one web worker for as long as it runs.

**Over MCP: one approval for the whole batch.** `submit_outbound_request_batch` is held for an approval ticket
at the supervised tier, as `submit_outbound_request` is, and the approval is spent by the one call that
uses it. A call that does not come through the approval gate is refused with a
permission error (the reason `approval_required` is in the audit row). The approver must hold `OutboundRequest:Execute`, as for a single submit, and cannot be the requester.

- **What the approver reads.** The number of items and the lifetime, then for each item the connection id,
  the pack, the definition id, whether an ordering key was given (never its value), the name and the length
  in bytes of each variable, and the payload digest. Never a value or a key. A pack, definition or variable name is cut at 48
  bytes. The text starts with its own heading, so a batch ticket is never taken for the ticket of a single
  submit, nor the reverse.
- **What the approval is bound to.** The payload digest, the caller key and the ordering key of every
  item, the order of the items, and the lifetime. A re-call that differs in any of them does not match the
  ticket, is answered `request_changed` and spends nothing. One approval covers all the items and is spent when
  the batch starts (see below).
- **The text is never cut short.** A batch whose text is over 16 KiB is refused, before a ticket is
  minted, as `batch_too_large_to_approve`. A usual item takes a few hundred bytes, so 25 of them fit; the largest
  legal item (32 variables with long names) takes about 2.4 KiB, so six of them fit and seven do not.
- **Checks before a ticket is minted, and again before it is used,** in this order: the tool is wired, the
  caller is not a federated principal, the arguments have the right shape, and every item is checked
  without writing, as a single submit is. A refusal that belongs to an item names the first such item
  ("item N: ") and mints or spends no approval. When every item is already stored, the call is answered
  with those requests (`existing`) and needs no ticket. Otherwise the queue is asked for room for the
  new items together (`queue_full` names no item when each has room alone but all of them together do not), then the text is built and its length checked. The checks are advisory: the runner
  decides again for each item. A store fault or a full queue met at an item names that item, but is not
  its fault.
- **A stopping server.** The gate asks whether the server is stopping before each item and again before the approval
  text is built. When it is, the call is refused as an internal error with the reason `server_stopping`, the message
  "the server is stopping" and `retry_after_ms` 5000. No approval is created or spent.
- **An approval is spent even when the batch stops part way.** After the ticket is used, a later fault (the
  queue filled, a store fault, the 15 second limit, a stopping server) can leave part of the batch unqueued. That approval
  is spent: send the same batch again with a new approval, and the stored items answer `existing`.
- **The lifetime** is counted from the creation of the approval, as for a single submit; an approval older
  than the lifetime asked for is refused before it is used.

**Audit.** Each item that passes the checks of the service writes the rows of a single submit,
`outbound.request.submit` `attempted` and then `success` or `failure`, with `item=3/40` (its place and the number of
items) in the detail after the surface, token and approval ids. No `attempted` row, no queued request. An item that the
service refuses before its `attempted` row writes no row of its own, and nor does an item not attempted, with one
exception: the item that met a server fault while being stored can have written its own `attempted` and `failure`
rows although it is answered `not_attempted`. Later items write none. The call writes two
rows of its own, `outbound.request.submit_batch` with the target id `batch`: `attempted` before the first item
(`items=`, `surface=` and, when there are any, `token=` and `approval=`), and after the last item a closing `success`
(every item `queued` or `existing`) or `failure` (anything else) with `items=`, `queued=`, `existing=`, `refused=`,
`not_attempted=` and `unknown=`, followed by ` stopped=<reason> at=<i>/<total>` when the batch stopped (see above).
When the first row cannot be stored, no item is submitted. When the first item
meets a server fault the closing `failure` row is also written. A `failure` on the closing row does not mean that
nothing was queued: read the entries of the answer, or the requests. The correlation id joins the rows of one call;
no batch id is stored on a request. An `attempted` row of the call without a closing
row has three causes: the batch still runs, the server process died during it, or the closing row could not be stored
(the answer then says so). For the last two the row stays alone and the audit
trail does not show the outcome. A lost
`success` row of an item is repaired later as for a single submit; the repaired row carries no item place and no
approval id, and the correlation id is the system's own (the `attempted` row of the item has them).

Over MCP the call also writes the generic row `mcp.submit_outbound_request_batch`. It says `success` whenever the call
was answered with results, even when the closing batch row says `failure`. A repeat whose items are all stored is
answered in the approval gate: only the `mcp.submit_outbound_request_batch` row is written, and no
`outbound.request.submit_batch` row. The same repeat over REST writes both batch rows.

No variable value, caller key or ordering key reaches an audit row, a log line, an answer or an approval text.

## Cancel and resolve

Two operator actions end or move a request. Both need `OutboundRequest:Write` (Administrator only by
default). An engine principal, a service-scoped token and an MCP operator-tier or read-only
token are refused. A browser session also needs MFA step-up. The steps an operator
follows are in the [operator runbook](outbound-runbook.md). Sending a `dead` request again is a third
action, described in [Replay and preview](#replay-and-preview).

Unlike a submit, cancel and resolve do not refuse a federated principal: one that holds
`OutboundRequest:Write` may act. The audit row records the principal as given.

**Cancel.** `POST /api/v1/outbound/requests/{id}/cancel` (MCP `cancel_outbound_request`) ends a
`pending` or `retry_wait` request as `cancelled` (reason `operator_cancelled`). It also ends a `dead`
request that has an ordering key as `cancelled`, with the same reason: this releases the key (see
[Ordering key](#ordering-key)), keeps the request's `outcome` and the audit trail of the failure, and lets
the later requests of the key be sent. A `dead` request without an ordering key blocks nothing and is
still refused. A request that is `sending` is refused with `409` `in_flight`: its attempt finishes first.
Any other state is `409` `wrong_state`, naming the current state. Cancelling never calls the vendor.

A cancel ends the request only in the state and attempt number of the read it makes the change from (the one
it made when the call began, or a fresh one for the second change),
and never while the sender's own outcome row for it is still owed: that row is stored first, so the
sender's record of the attempt is not replaced by an operator cancel. A `dead` request that another
operator replayed while one cancel call was running is `pending` again, and that call is refused
`wrong_state` naming `pending`: it does not end the replay. This holds inside one call only. A cancel that
is made after the replay, for example from an approval ticket that was made while the request was `dead`,
reads a queued request and ends it, and the replay is not sent. A cancel that matched nothing is read
again and is tried once more only when that read shows a request it can still end, under the rule given
with the repeats below.

**Resolve.** `POST /api/v1/outbound/requests/{id}/resolve` (MCP `resolve_outbound_request`) acts on a
`needs_resolution` request. The body is strict JSON (an unknown or repeated key is refused):

| Field | Required | Meaning |
|---|---|---|
| `action` | yes | `delivered`, `send_again` or `abandon` |
| `expected_attempt_no` | yes | the attempt number the operator read in the request view; a different current value is `409` `attempt_mismatch` and nothing changes |
| `external_ref` | no | `delivered` only: the vendor's reference to the record, at most 256 bytes |
| `confirm_duplicate_risk` | `send_again` only | must be `true` (see below), otherwise `422` `duplicate_risk_unconfirmed` and nothing changes |
| `preview_token` | no | `send_again` only: the token of the preview just read (see [Replay and preview](#replay-and-preview)); a mismatch is `409` `preview_stale` and nothing changes |
| `note` | no | free text, at most 256 bytes; stored in the audit row only |

- `delivered`: the request ends `delivered` with reason `operator_delivered`, and `external_ref` if given.
  An ordering key it held is released. It is allowed while a check waits and closes the check.
- `send_again`: the request returns to `pending` with its generation raised by one, so the wire key the
  vendor sees changes. It gets a fresh lifetime of the default length (the original lifetime is not
  kept), its attempt number keeps counting, and it keeps its original submitter, whose permission is
  checked at send time as for any request. Reason `operator_resend`. It is refused `409` `check_open`
  while the request's check is open and `409` `duplicate_found` after the check found more than one row
  (see [the check](#the-check-of-an-unclear-class-c-send)); the request's `accepted_actions` then list
  `delivered` and `abandon` only. A `replay` of a `dead` request is refused `409` `duplicate_found` for
  the same finding.
- `abandon`: the request ends `abandoned` with reason `operator_abandoned`, which frees its queue slot
  and, if the request has an ordering key, releases the key. It is allowed while a check waits and
  closes the check.

**Sending again can deliver the request twice.** If the first attempt reached the vendor, the vendor
may already have acted on it, and a second send is a second effect. Yuzu cannot tell. The guard is
the explicit `confirm_duplicate_risk`, MFA step-up (REST) or an approval ticket (MCP), and that the
request is in `needs_resolution`.

The MCP approval ticket of `cancel_outbound_request` and `resolve_outbound_request` shows the request
id, the action, `expected_attempt_no` and `confirm_duplicate_risk`. It shows `note` and `external_ref`
only as present or absent with a length in bytes, never their text; the ticket binds their exact bytes
by a SHA-256 digest, so a call that changes either does not use the approval.

A repeat of an action that already took effect on the request (same end state) answers `200` and changes
nothing; a different action on a finished request is `409` `wrong_state`. These routes and the replay
route write the audit row `attempted` before the change (no row, no change: `503`) and the outcome row
after. The store refuses every one of the five changes (cancel, `delivered`, `send_again`, `abandon`,
replay) while the request still owes the sender's outcome row for its earlier attempt. So when it owes
that row, the row is written between the two (from the state and reason before the change) and its flag
is cleared first; if it cannot be stored, nothing changes (`503`). If the change then applies nothing,
the request is read again and the change is tried once more, never more than twice in all, but only
when the request is still the one the operator read: its generation is the one first read (only an
operator's replay or send again raises it, so a request at another generation is another operator's
work, which a cancel must not end and a preview token does not name). Then, when the request owes its
row after all (the sender settled it in between), that row is written and the change is tried once more,
and when it is not owed but still meets the conditions of the action (a cancel: `pending`, `retry_wait`
or `dead`; a replay: `dead` with the attempt number the caller saw; a resolve: `needs_resolution` with
that attempt number), the sender having set and cleared the flag in between, the change is tried once
more. Any other answer is given from that fresh read. When the second change is made from a read that
shows another state or attempt number than the first, the outcome audit row carries `changed_from` and
`changed_attempt_no`, the state and attempt number that read showed; its `from` and `attempt_no` stay
what the first read saw. A cancel of a request that is `sending` is `409` `in_flight`, whether or not it
owes a row. While the audit store cannot take rows, these routes answer `503` and change nothing. None
of them opens a credential, resolves a name or sends.

The one `503` that does not promise that nothing changed is `outcome_unknown`. It answers any of the
five changes when the database's commit of a change that matched failed, so it is not known whether the
change was made. It carries no `Retry-After` header and its `retry_after_ms` is `null` (over MCP it is an internal error
whose `retry_after_ms` is `null`), the server does not retry it or read the request again, and the outcome audit row
is `failure` with `reason=outcome_unknown`. Read the
request: its state, reason and generation show whether the change was made. The same call can then be
made again; it answers a repeat when the change was made and the request has not moved on. A supervised MCP
token needs a new approval for the second call, because the first one used its ticket. Read the request
again just before you repeat a cancel: if the first one was not made and another operator replayed the
request since, the second one ends the replayed request.

The get view lists the actions a request accepts (`accepted_actions`, by the request's state and, for `needs_resolution`, its check: a
`dead` request whose variables were removed still lists `replay`, and the replay is then refused
`payload_expired`) and marks a request an operator
ended or moved (`resolved_by_operator`). For a request in `needs_resolution` it also lists the attempts
(number, when the send started, result, when it settled, and whether a result arrived late). A row the
server cannot parse answers `422` `unreadable_row` instead of a server fault, but only when the
request's classifying columns still read and the caller may read the request. A get whose query fails,
or whose classifying columns do not read either, answers `503` with a retry hint and no `unreadable_row`
text. Cancel and abandon read only the row's classifying columns and work on such a
row, except when it still owes its sender audit row: the server must then read the whole record to write that
row and answers `503` with a retry hint until the row is readable or the audit debt is cleared (a known limit;
the mitigation is to contact the administrator of the platform).

## The check of an unclear class C send

A mutation whose pack declares guarantee class C (`probe_reconcile`) names a check request. When its
send is unclear (an ambiguous answer, an exception after the intent, or a claim lost after the
intent), the request goes to `needs_resolution` with an **open check**. After the declaration's
settle delay the sender sends the check (a GET that looks for the record carrying the request's wire
key) and reads the answer; the steps are in [the sender](outbound-sender.md#the-automatic-check-of-a-class-c-request).
Nothing here sends the mutation again, and no state of a request with an open check is `pending`,
`retry_wait` or `dead`.

The single get (REST and MCP) carries a `check` object only while a check is open, or after a check or
the duplicate look of a delivered request ([below](#the-duplicate-look-of-a-delivered-request)) found
more than one record:

| Field | Meaning |
|---|---|
| `open` | a check is open: the request is in `needs_resolution` and the check waits for its time or for its next try. While the check is being sent the request's state is `sending` and the `check` object shows `open` as true |
| `deadline_ms` | present while the check is open: when it ends if it has no usable answer, in milliseconds since the epoch. Fixed when the unclear send is recorded (the settle delay plus one hour) and never moved |
| `duplicate_found` | an earlier check found more than one row for the request's key, or the duplicate look of a delivered request found more than one record across its generations; `send_again` and `replay` are then refused: `409` `duplicate_found` for a request in `needs_resolution` or `dead`, `409` `wrong_state` for a delivered one |

An open check can be read on the single get (REST and MCP), on the `yuzu_server_outbound_probes_open`
gauge and on the Outbound connections panel (the "checking" count and the mark on a held row). It cannot be
read on the list rows, which carry no `check`, and the connection health read (REST and MCP) counts a
request with an open check inside `needs_resolution` without saying so: read the single get of each request
to tell. `outcome_reason` shows the stage: `probe_retry` (the last answer
decided nothing; the check asks again), `probe_found` or `probe_found_reference_unknown` (the request
is `delivered`), `probe_found_none` (the check did not find a record this account can see),
`probe_found_many` (the check found more than one row), `probe_timed_out` (the deadline passed
without a usable answer; it can also mean that no check was sent, for example while no leader ran, the
connection was paused or its circuit open, so read the attempts), `probe_lost` (a check was lost before it ended), or `probe_` plus the refusal's
name (the check ended before it was sent; a refusal for a credential fault shows as the one reason
`probe_credential_problem`). The reason of the unclear send itself (`ambiguous_send`,
`sender_exception`, `claim_lost_after_intent`) shows until the first check settles.

**What an operator can do.** While the check is open and the request waits in `needs_resolution`,
`delivered` and `abandon` stay allowed and either one closes the check; `send_again` and its preview
are refused `409` `check_open`. Between the check's deadline and the sweep that ends it, the counts treat
the request as held, while the single get still shows `check.open` true and `send_again` answers
`check_open`; `delivered` and `abandon` work. While the check is being sent the request is `sending`, and `delivered`
and `abandon` are refused `409` `wrong_state` until the send ends. When the
check ended without finding a row the request waits for an operator as any `needs_resolution`
request does. When the deadline passes with an audit row still owed for the unclear send, the request keeps
that send's reason (`ambiguous_send`, `sender_exception` or `claim_lost_after_intent`); the only trace of the
timeout is then a count in the server log, with no audit row and no metric of its own. A finding of `none` says only that the check did not find a record this account can
see; it is never proof that none exists, and the mutation is never sent again automatically. When the check
found more than one row, `send_again` is refused `409` `duplicate_found`, and so is a `replay` of a
`dead` request: read the vendor's records, then mark a request in `needs_resolution` `delivered` or
`abandon` it. A `dead` request lists `cancel` only, and only when it has an ordering key. The refusals
write no change. Each
check raises the request's attempt number, so a resolve that names an attempt read before a check
is answered `409` `attempt_mismatch`: read the request again. The runbook has the steps
([a request waits for its check](outbound-runbook.md#a-request-waits-for-its-check)).

**A finding that arrives late.** A check's answer is stored on the request only when its settle takes
effect. When the settle is stale (leadership was lost) or fails, the answer is kept on the attempt as a late
result. A late `probe_found_many` also sets `duplicate_found` on the request and changes nothing else on
it: its state, reason and times stay as the sweep or the reclaim left them, so a request can show
`probe_timed_out` with `duplicate_found` true, and `send_again` is refused as above. The refusal holds for
a finding that was recorded. A `send_again` or a `replay` accepted before the late result arrived, and the resend it
queued, are not withdrawn; if that resend ends `dead`, a `replay` of it is refused `409`
`duplicate_found` and the vendor can hold two records, so search it first. If the late write itself fails,
nothing records the finding. A late
single match stays on the attempt only: it does not mark the request `delivered`. So after
`probe_timed_out`, read the attempts for a late result and search the vendor before you send again.

Cancel does not match a request in `needs_resolution`; expiry and replay do not touch it, with or
without a check, and retention keeps its row and variables at any age. A request with an open check in `needs_resolution` before its deadline counts in
`yuzu_server_outbound_probes_open` and is left out of
`yuzu_server_outbound_needs_resolution` and its oldest-age gauge; a check past its deadline that the sweep
has not yet ended counts as held, with its age taken from the deadline. A check that is due (its next time
has passed, before its deadline) counts in `yuzu_server_outbound_oldest_due_age_seconds` as a queued
request does, from its due time. The queue depth gauge
`yuzu_server_outbound_queue_depth{state="needs_resolution"}` counts every request in the state. A check
that is being sent is in the state `sending`: it is in neither `yuzu_server_outbound_probes_open` nor
`yuzu_server_outbound_needs_resolution`, and the queue depth gauge counts it under `sending`.

## The duplicate look of a delivered request

An operator's `send_again` and `replay` raise the request's `generation`, and each generation sends
its own wire key, so a request can leave one record at the vendor for each generation it was sent in.
A check covers one generation. For a class C request that was sent more than once and ends
`delivered`, the sender therefore reads the vendor once more, an hour after the delivery, once for
each generation, and adds up the records. Two or more set `duplicate_found`. It only reads: the
state, the reason, the reference, `updated_at` and the audit flag of the request do not change, and
nothing is sent again, merged or deleted. The steps are in [the
sender](outbound-sender.md#the-duplicate-look-of-a-delivered-class-c-request) and the rules of what
it finds in [the delivery contract](outbound-delivery-contract.md#the-duplicate-look).

What you see on the single get (REST and MCP) of a delivered request:

- `check` is absent when no duplicate was found, whatever the look came to otherwise: a look that
  ended `clear` (at most one record seen; not proof that no other exists) or `not_checked` (no
  usable answer within seven days of the delivery, or a refusal) leaves nothing on the request. Its
  trace is the audit row `outbound.request.duplicate_check` and the counter
  `yuzu_server_outbound_duplicate_checks_total{result}`.
- `check` is `{"open": false, "duplicate_found": true}` when it found more than one record. The
  request stays `delivered`; no action is offered for it. There is no field that names the records:
  search the vendor by the request's reference (when it has one) or by the record it was meant to
  create, keep one record and close the other there. The runbook has the steps ([a delivered request
  is flagged as a possible
  duplicate](outbound-runbook.md#a-delivered-request-is-flagged-as-a-possible-duplicate)).
- The list rows carry no `check`.

Limits: only `delivered` requests of class C whose mutation was sent at least twice are looked at, and
there is one look for each request. A look is made only on a sender pass that found nothing to send
or check, so a server that is never idle neither looks nor ends a look until it is; a look past
seven days then ends as `not_checked`. No shipped pack is class C.

## Replay and preview

An operator can send a `dead` request again, and can see before doing so what the next send would be.
Both need `OutboundRequest:Write` (Administrator only by default). An engine principal, a service-scoped
token and an MCP operator-tier or read-only token are refused. Over MCP a supervised-tier token needs an
approval ticket for both tools, as for cancel and resolve. A browser session also needs MFA step-up for the
replay; the preview is a read and has no step-up, but it needs `Write` and not `Read` because it shows
rendered values that the read views never show. The steps an operator follows are in the
[operator runbook](outbound-runbook.md#a-dead-request-is-to-be-sent-again).

**Preview.** `GET /api/v1/outbound/requests/{id}/preview` (MCP `preview_outbound_request`) shows what the
next send of a `dead` or `needs_resolution` request would be, as the sender would build it now: `method`,
`url` (`https`, the connection's host and port, then the path and query), `headers`, `content_type`,
`body`, the `next_generation` the send would carry, the `guarantee` class of the definition, `paused` (the
connection is paused, so the request would wait; see the paused connection below), `masked` and a
`preview_token`. A preview opens no
credential, resolves no name and sends nothing, and it writes no `outbound.request.*` audit row of its own (see [Audit](#audit)).

- **Personal values are masked.** A variable whose data class is personal is replaced by a stand-in of its
  type (`[personal]` for a string, `0` for an integer, `false` for a boolean), and `masked` lists the
  names. There is no way to show the value. When a variable's own bounds refuse its stand-in, the preview
  sets `body_shown` to `false`, leaves `body` empty and shows the method and the host only.
- **The credential is never shown.** The header that would carry the connection's credential is listed
  by name with the value `[credential]` and `credential: true`. The preview never reads the credential.
- **The preview runs the sender's connection and pack checks, not all of the sender's checks.** It runs, in
  this order (the sender's order for the steps they share): the payload is still held, the connection
  exists, the connection allows the definition, the definition and its pack are still shipped, the pack is
  unchanged, the connection is still valid for the definition, the stored variables decode, and the request
  renders and is prepared. It does not run the submitter's re-authorisation (a submitter who is no longer
  permitted, a federated submitter, an authority that cannot be asked), the connection's spacing, the
  circuit breaker, quota admission, opening the credential, the fence or the transport's checks, so a
  preview that passes can still be refused or held when the sender sends. A preview that fails answers `payload_expired` (the variables were removed when retention ended) or `not_replayable`,
  whose remediation names one fixed refusal token: `connection_removed`, `definition_not_allowed`,
  `definition_not_shipped`, `pack_changed`, `connection_invalid`, `render_fault` or `prepare_failed`. A
  paused connection is not a refusal. A request in another state is `409` `wrong_state`. A request in `needs_resolution` whose check is open is refused
  `409` `check_open`, and a request in `needs_resolution` or `dead` whose check found more than one row is
  refused `409` `duplicate_found`. These answers, `wrong_state` included, are given only for a request the
  caller's scope admits: another submitter's id is `404` whatever its state or its check, and no read of its
  state, check or payload comes before that answer.
- **The token.** `preview_token` is 32 hexadecimal characters. It binds a confirmation to what the next
  send depends on: the request id, its attempt number, the next generation, the digest of its variables,
  the pack digest stored on the request and the connection's id and revision. It changes when the
  request's attempt number or generation or the connection's revision changes, and it is never derived
  from a rendered value. Pausing or resuming the connection does not change it, so a pause after the
  preview leaves the token valid. A pack that changed after the request was submitted does not change it
  either: the preview is refused as `not_replayable` (`pack_changed`) instead.

**Replay.** `POST /api/v1/outbound/requests/{id}/replay` (MCP `replay_outbound_request`) acts on a `dead`
request. The body is strict JSON, at most 4 KiB (an unknown or repeated key is refused):

| Field | Required | Meaning |
|---|---|---|
| `expected_attempt_no` | yes | the attempt number the operator read in the request view; a different current value is `409` `attempt_mismatch` and nothing changes |
| `preview_token` | yes | the token of the preview the operator just read; a request or a connection's revision that changed since the preview is `409` `preview_stale` (a changed pack is `422` `not_replayable`, not `preview_stale`) |
| `note` | no | free text, at most 256 bytes; stored in the audit row only |

A replay moves the request from `dead` back to `pending`, reason `operator_replayed`:

- **A new generation, so a new idempotency key.** The generation is raised by one, so the wire key the
  vendor sees changes. The attempt number keeps counting.
- **A full default lifetime** (24 hours) from now; the lifetime the request was submitted with is not kept.
- **The same request.** It keeps its submitter (whose permission is checked at send time, as for any
  request), its caller key, its payload and its ordering key. It keeps its place in the order of its key, so
  it is sent before the requests queued after it.
- **No duplicate-risk confirmation.** Yuzu treats a `dead` request as having had no effect in its current
  generation: the sender ends a request `dead` when a send-time check refused it, when it reads the
  vendor's answer as a rejection, or when a throttle outlasted its life, and every send whose outcome it
  reads as unknown goes to `needs_resolution`, which has its own action (`send_again`, with
  `confirm_duplicate_risk`). Yuzu does not check that the vendor created nothing before it
  answered, so search the vendor for the record before the replay, unless
  [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first). The preview token is the confirmation. As a second
  guard, a replay is refused as `effect_unknown` when the attempt of the request's latest claim (the attempt
  row whose number is the request's own attempt number) has no settled result, arrived late, or ended
  `ambiguous` or by an exception. A claim that a check refused before the send writes no attempt row, so an
  earlier row, one that a send again already settled, does not count and the replay goes ahead.
  **That check covers only the attempt of the latest claim.** When an operator sent the request again
  earlier (its `generation` is above 1 and the audit trail shows an `outbound.request.resolve` with
  `send_again`), an attempt of an earlier claim may have reached the vendor, and the replay does not see
  it. Before such a replay, read the earlier attempts in the audit rows of the request
  (`outbound.request.resolve` and `outbound.request.outcome`) and search the vendor for the record.
- **The queue caps apply.** A replay adds a queued request as a submit does, so it is refused as
  `queue_full` (`429`, retry after 30 seconds) when the global count, the byte total or its submitter's
  count would pass the cap. A keyed `dead` request already counts toward its submitter's count (see [The
  queue cap](#the-queue-cap)), so a replay does not count it a second time there.
- **A paused connection does not refuse a replay, but the request waits only as long as its lifetime.** A replayed
  request waits while its connection is paused, and it has its 24 hour lifetime. If the connection is
  still paused when that ends, the request ends `expired`, cannot be replayed and releases its ordering
  key, so the requests queued behind it are then sent without it. Resume the connection first, then
  replay. Pausing after the preview does not change the token, so the replay is accepted and the answer
  does not say that the request is held.
- **An owed sender row is written first.** A `dead` request that still owes the sender's outcome row
  gets that row stored and its flag cleared before the replay, as for the other actions (see the
  repeats of [Cancel and resolve](#cancel-and-resolve)).

The refusals of a replay, in the order they are made (the first that applies is the answer):

| Answer | Status | When |
|---|---|---|
| `bad_request`, `bad_body` | `400` | a malformed id, body, attempt number, token or note: the request is not read and nothing changes (a malformed body writes one `denied` row) |
| `not_found` | `404` | no such request |
| `wrong_state` | `409` | the request is not `dead` |
| `duplicate_found` | `409` | a check found more than one row for the request, even when a `send_again` was accepted before the finding arrived |
| `attempt_mismatch` | `409` | `expected_attempt_no` is not the request's current attempt number |
| `payload_expired` | `409` | the request's variables were removed 30 days after it ended; submit a new request, but first search the vendor for the record unless [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first) |
| `effect_unknown` | `409` | the attempt of the request's latest claim may have reached the vendor (an attempt of an earlier claim is not checked) |
| `not_replayable` | `422` | the preview would be refused (a fixed refusal token is named) |
| `preview_stale` | `409` | the token no longer matches the request or its connection's revision |
| `queue_full` | `429` | a queue cap would be passed; `Retry-After: 30` |
| `unavailable` | `503` | the request store or the audit store is unavailable: nothing was changed; `Retry-After: 5` |
| `outcome_unknown` | `503` | the commit of the replay failed: it is not known whether the request was replayed; no `Retry-After`. Read the request (its state, reason and generation show whether it was), then make the same call again |

A repeat of a replay that already took effect (the request is `pending` with the reason
`operator_replayed` and the attempt number the caller sent) answers `200` with `repeat: true` and
changes nothing, even though its token is now stale. A reply that is lost can be followed by `wrong_state`
or `attempt_mismatch` instead, once the sender has claimed the request: the replay was made, so read the
request before deciding. A request that ends `dead` again after a replay can be previewed and replayed
again, after a search of the vendor for the record. No count limit is set on the replays of one request (only the range of the generation counter ends
them), and each one raises the generation and
adds audit rows, so stop when the vendor's refusal is permanent. The attempt number keeps counting too,
and the wait before a retry grows with it (see [Backoff](outbound-sender.md#backoff-and-retry-after)): from
the ninth attempt, the longest possible wait after a send that did not go out is already 15 minutes, so a
replayed request can wait that long for its next try, and the requests of its key wait with it.

A request whose variables were removed cannot be replayed. A `dead` request that has no ordering key
loses its variables 30 days after it ended; one that has an ordering key keeps them until an operator
cancels it, or replays it and it then ends.

What cannot be corrected by a replay needs a new submit with a new caller key: a deleted connection (a
recreated one has another id, so the request never matches it), a pack that changed (only a build that
ships the original pack bytes clears it), variables that were wrong, and a request whose variables were
removed. A request that has an ordering key still holds the key, so a new request on that key queues behind
it: cancel the `dead` request first. Search the vendor for the record before the
new submit too, unless [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first). Before a replay,
check that the work was not already submitted again under a new caller key and delivered: a replay of the
old request would send it a second time, and the replay does not look for that.

When the replay of a keyed `dead` request is refused `queue_full` because the requests queued behind its
key use up the global count or the byte cap, waiting does not help: cancel one of the waiting requests, or
let them expire.

`send_again` on a `needs_resolution` request also accepts the preview token (optional, REST and MCP). When
it is given it is checked the same way: a mismatch is `409` `preview_stale`, and a request that fails a
check the preview runs (for example its connection was deleted or its pack changed) is `422`
`not_replayable` with the refusal token; when it is absent nothing is checked, and `confirm_duplicate_risk`
is still required.

The MCP approval ticket of `replay_outbound_request` shows the request id, the action `replay`,
`expected_attempt_no`, `note` as absent or present with a length in bytes, and the token only as
present or absent, never their text; the
ticket binds their exact bytes by a SHA-256 digest, so a call that changes either does not use the
approval. The ticket of `preview_outbound_request` shows the request id and the action `preview`. A token
goes stale when the connection is edited while a replay ticket waits for its approval: the replay is then
refused `preview_stale` after the ticket is spent, and the preview and the replay each need a new
approval.

## The queue cap

One global cap, plus a bound of 2,500 queued requests per submitter (one submitter cannot take the whole queue): at most 10,000 requests in `pending`, `sending`,
`retry_wait` or `needs_resolution`, holding at most 64 MiB of rendered body bytes. A `dead` request that
has an ordering key and has not been released also counts toward its own submitter's 2,500, and toward
neither the 10,000 nor the 64 MiB: it keeps the key blocked, so a submitter is not allowed to pile
them up without limit, but it is not work the sender still has to do, so it does not take room from
other submitters. A `dead` request without an ordering key counts toward none of the three. A submit
over the cap is refused as `queue_full` (retry after 30 seconds), and so is a replay of a `dead` request
that would pass a cap (a replay adds a queued request as a submit does; a keyed `dead` request already
counts toward its submitter's cap and is not counted twice). A request waiting for an operator
holds capacity until an operator cancels, resolves or abandons it (a class C request whose check marks it `delivered` is released without one). An unreleased keyed
`dead` request holds its submitter's share until an operator cancels it, or replays it and it then ends. A request that waits behind its
key counts like any other queued request. A design limit: one submitter's unreleased keyed `dead`
requests fill only that submitter's own cap, so the submitter is then refused `queue_full` until an
operator releases some; the total number of such rows is bounded per submitter, not globally. The worst
case is up to 2,500 held rows for each submitter, each holding variable values of up to 262,144 bytes
(`kMaxVariablesBytes`), which is up to 625 MiB of variable values for one submitter.
The cap check and the insert run under one advisory lock,
so the cap is never exceeded by concurrent submits; the cost is that submits take turns, which is
acceptable for the rate of an administrator-only queue. A submit that cannot get the lock or run
its statements within 2 and 5 seconds is refused as `busy`. A batch submit checks these caps for each item
as it is stored, and gets no extra room (see [Batch submit](#batch-submit)); the MCP pre-check of a batch
asks for room for all its new items together, and the lock is not held between items.

## Retention

Ended requests lose their variable values first and are deleted later; requests that have not ended
are never changed or deleted. A `dead` request that has an ordering key counts as not ended here until an
operator releases it (see below).

- **Windows.** All three are counted from the moment the request ended (the last update of the row,
  which for an ended request is the moment it ended). A request that an operator replayed is not ended
  while it is sent again, so its windows restart at its last end; no count limit is set on replays, and
  a request that is replayed again and again keeps its personal variable values until 30 days after the
  last time it ended:

  | After the request ended | What happens |
  |---|---|
  | 30 days | its variable values are removed |
  | 180 days | the request and its attempt records are deleted |
  | 210 days | the dedup record of a keyed request is deleted (it is written at day 180 and kept 30 days) |

- **Variable values are removed at 30 days.** A request in `delivered`, `dead` (without an ordering key),
  `cancelled`, `expired` or `abandoned` has its variable values replaced by an empty value 30 days after it ended, and the
  time of the removal is recorded on the row. Nothing else on the row changes: its state, outcome,
  reason, vendor reference, submitter, token id, caller key, connection, definition, payload digest and
  attempt records stay until the row is deleted. The removal does not restart the 180 days. REST
  and MCP do not return the variable values. A request whose values were removed
  cannot be sent again: the store refuses to move it back to a queued state.
- **What is deleted, and when.** The same ended states are deleted 180 days after they ended,
  together with their attempt records.
- **A keyed `dead` request keeps its row and its values.** A `dead` request that has an ordering key
  holds its key, so retention neither removes its variable values nor deletes it, at any age, until an
  operator cancels it, or replays it and it then ends. Once cancelled it is `cancelled`, ended, and its 30
  and 180 day windows run from the moment it was cancelled (after a replay, from the moment the replayed
  request ended). The values stay because a replay of the `dead` request
  needs them, and the row stays because deleting it would let the later requests of its key
  overtake a request that never happened. A `dead` request without an ordering key is removed and deleted
  like the other ended states. A request submitted without an ordering key is retained like any other.
- **What is never changed or deleted.** A request in `pending`, `sending`, `retry_wait` or
  `needs_resolution`, and a `dead` request with an ordering key that no operator has cancelled, keeps its variable values and its row, however old, so a request waiting for an
  operator can still be sent. An ended request whose audit row is still owed (`audit_pending`) has its
  variable values removed at 30 days like any other, but its row is not deleted until the audit row is
  stored and the flag is cleared.
- **Dedup record.** When a request that was submitted with a caller key is deleted, the database
  keeps a small record in the same transaction: the namespace, the caller key, the payload digest, the
  final state and reason, the vendor reference and the request id. It holds no variable values,
  submitter, token id or connection id. The record is kept for another 30 days and then deleted. A
  request without a caller key leaves no record.
- **Dedup horizon.** A keyed request answers a repeat of its key by the request itself for 180 days
  after it ended, whether or not its variable values were removed, and by its dedup record for 30 days
  after that: 210 days in all. The same key and payload returns the original request id and final
  state (`200`, `existing: true`); the same key and another payload is `key_conflict`. These answers
  do not depend on the queue cap. The horizon covers the longest receiver dedup window a pack may
  declare (30 days). After it, the same key and payload queue a new request.
- **Reads.** A request id stays readable on `GET /api/v1/outbound/requests/{id}` and
  `get_outbound_request`, and stays in the list, until the request is deleted at 180 days; a request
  whose values were removed reads with the same fields as any other ended request. A request id that was
  deleted answers `404` and not found, and the list does not hold it. A repeat submit with the caller key
  returns that id and its final state. The dedup record is not readable by id.
- **How it runs.** Three passes run every hour on every replica, in this order: one removes variable
  values, one deletes requests and one deletes dedup records. They run through the shared clock guard
  ([clock-guarded retention](clock-guarded-retention.md), which records the part-by-part decisions in
  its adoption register), each with its own stored clock reading. Each pass takes a database advisory
  lock first, so one replica runs it at a time, and reads the database clock in the statement; no
  server clock value is used. A statement changes at most 1,000 requests (removing values or
  deleting) or deletes at most 5,000 dedup records. Each hour a replica runs the statements of each
  kind in a row until one changes fewer than that cap, the server is stopping, 240 statements have
  run, or 5 minutes have passed since the first statement of that pass (checked between
  statements, so a statement that has started is not cut short). A backlog the bounds do not cover
  drains over later hours. A pass that finds an implausible clock declines and changes nothing (see
  below).
- **The ceiling, as a design statement.** Each hour a pass changes at most 240 statements of 1,000
  requests (240,000 requests), or fewer when the 5 minute budget is spent first; this holds for each
  of the two request passes. The sender runs at most 4 workers and paces each connection at 250 ms
  between sends, so its rate is bounded by those workers and by how quickly each vendor answers,
  not by a fixed figure; requests to many connections can together end faster than that ceiling.
  A request also ends without a send, by expiry in the sender's housekeeping pass (at most 20
  requests per pass), by denial, or by operator cancel, so the ceiling is not a bound on every way
  a request ends. This is arithmetic from the constants, not a measurement. The gauge
  `yuzu_server_outbound_retention_payloads_overdue` is the signal if values fall behind for any
  reason, such as a slow database, a failing pass or a high rate of ended requests: it counts ended requests that still hold their variable values more
  than 31 days after they ended, and the sample alert `YuzuOutboundRetentionPayloadsOverdue` reads
  it (see the [runbook](outbound-runbook.md#variable-values-are-overdue)).
- **A first or quiet pass can decline.** The guard declines a pass, with one warning in the log
  naming the pass and the reason, when it has no stored clock reading and rows are already old enough
  to change, when a day or more has passed since the previous pass and rows are due (a server that
  was stopped), when the stored reading is ahead of the database clock or unusable (the clock stepped
  back), or when every dated row is old enough to change (for example after a quiet 30 days for the
  pass that removes values). The next pass with the same facts runs; after a backward step or an
  unusable stored reading the guard replaces the stored reading with the current one and the next
  pass runs. This is expected, not an alarm. A first pass with no stored clock reading is counted as `declined_bootstrap`, unless every
  dated row is old enough: then the would-wipe check ranks first and it is counted as
  `declined_clock`. Each decline is also counted by reason (see the metrics below).
- **Delete and dedup record are one step.** The dedup record is written by a database trigger in the
  same statement and transaction as the delete, so a pass that fails keeps both the request and its
  attempt records, and a pass that succeeds has written the record. The pass is one transaction. A pass
  that removes values is one transaction too: when it fails, no request loses its values.
- **No switch.** The windows are fixed in the build: there is no setting to change them or to turn the
  prune off.

## Timestamps

Every timestamp is written by Postgres (`now()`). No server clock value is bound into a statement.

## Known limits

- **A started job waits for an operator.** A mutation whose pack declares a `job` can end with an answer that
  says only that the vendor started a job. The server does not poll and does not follow a link the vendor
  returns. The request goes to `needs_resolution` as for any unclear send, and the sender never marks it
  `delivered`. The vendor holds a job: look at it before you choose `send_again`, because sending again can
  start a second one ([how to decide](outbound-runbook.md#how-to-decide-delivered-or-not-delivered)).
- **Variable values are kept for 30 days after the request ended, the rest of the request for 180.** A
  request that has ended (delivered, dead without an ordering key, cancelled, expired or abandoned) has its variable values
  removed 30 days after it ended and is deleted, with its attempt records, 180 days after it ended.
  Until then the request keeps its submitter, token id, caller key, connection, definition, outcome,
  reason, vendor reference and payload digest. A request that has not ended keeps everything,
  however old. For a request submitted with a caller key, a small record (the key, the payload digest,
  the final state and reason, the vendor reference and the request id) is kept for another 30 days, so
  a repeat of the same key and payload within 210 days of the request ending returns the
  original answer. A request id read after deletion answers not found. Variables can hold
  `Personal`-class values, and they are not encrypted at rest. A credential is never in them: it is
  injected at send time.
- **A request whose values were removed cannot be sent again.** The store refuses to move it back to a
  queued state.
- **A forward jump of the database clock can shorten the dedup horizon.** Every window is measured
  on the Postgres server's clock. If that clock steps forward by more than the window and stays
  there, the prune first declines with a warning in the log (counted as `declined_clock`), then
  accepts the new time and removes variable values, deletes requests and deletes dedup records by it, so a repeat of a caller key
  after that can queue a second request instead of returning the original answer. This is the
  shared clock guard's design for every store that uses it. Keep the database host's clock
  synchronised, and treat a `declined_clock` warning as a prompt to check that clock before the
  next hourly pass.
- **Backups and logs outlive the delete.** A deleted row, and the variable values of a request
  whose values were removed, remain in database backups and in the write-ahead log until those
  expire, and PostgreSQL keeps the earlier version of an updated row until vacuum reclaims it; the
  deployment's backup policy applies.
- **There is no earlier delete.** No route or tool deletes a single request before its 180 days
  have passed; the windows are fixed in the build.
- **A caller key is stored in the clear**, on the request and then on its dedup record. A caller key
  must not carry personal data.
- **The payload digest has no secret key.** It is a SHA-256 over the pack, its version and digest,
  the definition, the connection, the registry version the pack states and the values, and the ordering key when
  the request has one, and it is kept on the request and on its dedup record. A reader of the database or of a backup who already holds a candidate set
  of values can check whether it matches, so for a short or guessable value the digest is not a
  pseudonym. Keep database and backup access to the people who may see the values themselves.
  Keying the digest is tracked in #10961.
- **Attempt records go with the request,** 180 days after it ended. The audit store keeps the `outbound.request.*` audit rows on
  its own retention.
- **A request whose audit row stays owed is not deleted.** If the reconciler can never store the row,
  the request is kept beyond 180 days, without its variable values; the
  `yuzu_server_outbound_audit_owed` gauge shows it.
- **The ended-state depth gauges are not updated on every event.** The queue depth gauges for the
  four queued states and the queue bytes are read from the database after each change to a request. The gauges
  for the five ended states are read from the database about every 30 seconds on each replica and once
  when an hourly run of request statements ends after it deleted requests.
- **Queued requests of a deleted connection** are not removed with it (there is no foreign key
  between the two stores). The sender ends each as `dead` with the reason `connection_removed`.
- **Submit checks are advisory** (above).
- **A batch is not one transaction.** Its items are stored one at a time, so another submitter's request
  can be queued between two items, a fault part way leaves the earlier items queued, and an approval
  over MCP is spent even when the batch stops part way. A paused or deleted connection refuses even an
  item that is already stored, so over MCP it refuses the whole repeat of a batch until the connection
  runs again. A `failure` on the closing row of the call does not mean that nothing was queued. See
  [Batch submit](#batch-submit).
- **Nothing is sent unless an administrator sets it up.** One outbound pack ships
  ([ServiceNow](outbound-servicenow-pack.md): create an incident, or create a normal change request). Data leaves only when an account holding `OutboundConnection:Write` creates a
  connection that allows one of its definitions and a local account holding `OutboundRequest:Execute`
  (an Administrator by default) submits a request for it.
- **Requests waiting for an operator hold queue slots** until an operator acts. Nothing expires a
  `needs_resolution` request, and nothing resolves one except the sender's check of a class C request:
  the check only reads, marks the request `delivered` when it finds one row and otherwise leaves it to
  the operator. The gauges
  `yuzu_server_outbound_needs_resolution` and
  `yuzu_server_outbound_needs_resolution_oldest_age_seconds` show the backlog of requests held for an
  operator; a request whose check is open and before its deadline is counted in
  `yuzu_server_outbound_probes_open` instead.
- **Revoking a token does not recall its queued requests.** The row records the id of the token
  that submitted it, for the audit trail only; the send-time check is on the submitting user.
- **A pack change after a request is queued ends it `dead`** (`pack_changed`). A resubmit with the
  same caller key is then a key conflict: read the first request's state before using a new key, or the
  vendor can get a second record. If the list does not hold it (an ended request is kept for 180 days),
  search the vendor for the record first.
- **Local administrators only.** A federated principal cannot submit (see How to submit).
- **A caller key is not a complete duplicate guard** (see above).
- **A `dead`, `expired`, `cancelled` or `abandoned` request keeps its caller key** for the 210 days of
  the dedup horizon. To try the same payload again after an `expired`, `cancelled` or `abandoned` one, the
  submitter uses a new caller key: a repeat of the old key returns the first request. A `dead` one can
  also be replayed as the same request while it still holds its variables.
- **Replay is for a `dead` request that still holds its variables.** An `expired`, `cancelled` or
  `abandoned` request is tried again by a new submit with a new caller key. A `dead` request without an
  ordering key loses its variables 30 days after it ended and can then no longer be replayed
  (`payload_expired`). A replay sends with a new idempotency key and never asks for a duplicate-risk
  confirmation, because Yuzu treats a `dead` request as having had no effect in its current generation (a
  reading of the vendor's answers, so search the vendor first unless
  [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first)); a vendor that may have
  acted on an earlier send is the case of `needs_resolution` and `send_again`, and a request whose latest
  claim's attempt may have had an effect is refused as `effect_unknown`. That check does not look at the
  attempts of earlier claims: when an operator sent the request again earlier, an earlier attempt may have
  reached the vendor and a replay does not rule it out. A replay is one request at a time: there
  is no bulk replay, no count limit on the replays of one request, and the variables cannot be
  corrected before it. Replaying a request whose work was already submitted again under a new caller key
  sends it a second time.
- **A preview shows the request as the next send would render it now.** It does not promise that the
  send will succeed, and a pack, a connection or a vendor that changes after the preview can end the
  request `dead` again. The replay uses the connection as it is when the request is sent, not as it was
  at the preview: the token is checked when the replay is made, so an edit made while the request waits
  (for example on a paused connection) can send it to a host nobody previewed. The preview masks personal values with no way to show them, and names the
  credential header without a value.
- **An ordering key can be blocked for a long time.** A keyed `dead` or `needs_resolution` request holds
  its key until an operator acts (or, for a class C request, until its check marks it `delivered`), with no limit of age, and each keyed `dead` request counts toward its
  submitter's own queue cap. Requests queued behind it keep their own lifetime and end `expired` when it passes. No
  metric or alert in this release reports a blocked key: a request held back for its key is still due,
  so it counts in `yuzu_server_outbound_oldest_due_age_seconds`, and when nothing else is claimed the
  sample alert `YuzuOutboundSenderStalled` can fire (see the [runbook](outbound-runbook.md#a-key-is-blocked)).
- **Ordering holds within one connection and one submitter.** Two submitters, two connections or two
  keys are not ordered against each other, and a key promises no arrival order at the vendor while an
  earlier attempt may still be in flight (see [Ordering key](#ordering-key)).
- **An operator's "delivered" is not verified.** Yuzu records the operator's word and marks the request
  as resolved by an operator.
- **Sending again can deliver the request twice** (see Cancel and resolve).

## Audit

Cancel, resolve and replay write `outbound.request.cancel`, `outbound.request.resolve` and
`outbound.request.replay` rows. A body that does not parse writes one `denied` row and nothing else.
Otherwise the service writes an `attempted` row first (if it cannot be stored, nothing changes and the
call answers `503`). A request that still owes the sender's outcome row then also gets that row (a
system row marked `reconciled=true`) before the change. The outcome row follows, one of:

- `success` when the change was applied;
- `denied` when the request is refused because of what it is or what the caller sent: `wrong_state`,
  `attempt_mismatch`, `in_flight`, `check_open` (a `send_again`) and `duplicate_found` (a `send_again` or a replay), each when refused on the
  second read (below), and, for a replay, `payload_expired`, `effect_unknown`,
  `not_replayable` (with the fixed refusal token) and `preview_stale`, with the reason (a `send_again`
  that carries a preview token can be refused `preview_stale` or `not_replayable` too);
- `failure` when the store fails, when the sender's owed row could not be written (nothing changed), or
  when a replay is refused as `queue_full` (the row names `reason=queue_full`). When the store's commit of a
  change that matched failed, the row is `failure` with `reason=outcome_unknown`: the change may or may not
  have been made, and the answer is `503` `outcome_unknown` (see [Cancel and resolve](#cancel-and-resolve)).
  The audit store uses the same database, so this row can be lost too. That loss is not counted in
  `yuzu_server_outbound_audit_failures_total`, only in the server-wide
  `yuzu_server_audit_emit_failed_total`. An `attempted` row with no outcome row means that the outcome is
  unknown. A repeat that finds the change made when it first reads the request writes no row (one that finds
  it only after its own `attempted` row ends with a `success` row marked `repeat=true`), so read the request
  itself to see whether the change was made.

A request that does not exist when it is first read (`not_found`), a request store that is not open, a repeat of an action
that already took effect when the request is first read (see the repeats under Cancel and resolve) and a `send_again` or replay refused on that first read as `check_open` or `duplicate_found` write no row. A `send_again` or replay that is refused as one of those only on the second read, because the check opened or found more than one row in between, writes the `attempted` row and then a `denied` row with the reason.
The detail names the request id, generation, the states before and after, the attempt number, the surface
and the note; it holds whether a reference was given and its length, never the reference. A replay's row
names the same fields and never the preview token. A preview served over REST writes no audit row by design:
the preview masks personal values and never opens the credential, and any other value is shown in clear to
a `Write` holder who submitted the request or holds `OutboundRequestAll:Read`. A preview writes no `outbound.request.*` audit row, except the `outbound.request.preview` denied row that an engine principal's refused call writes. The system also writes the rows it writes for any call: over MCP the generic `mcp.preview_outbound_request` row, and over REST the standard `auth.permission_required` denied row when the permission gate refuses the caller (`auth.approval_required` for a supervised MCP-tier token). A failure to store the outcome row after the change is counted in
`yuzu_server_outbound_audit_failures_total` and does not undo the change.

The REST and MCP surfaces, not the service, refuse a federated principal (an id containing a
colon).

A submit writes `outbound.request.submit` rows: `attempted` first, then `success` or `failure`.
The detail names the connection id, pack, definition and the first 16
characters of the payload digest, the surface (`rest` or `mcp`), the id of the API token and the approval id when there are any, and, on
success, the state, whether the request already existed, whether a caller key was given (`keyed`) and whether an ordering key was given (`ordered=true` or `ordered=false`, never the key). Only the live `success` row carries `ordered`: the `attempted` and `failure` rows and a row the reconciler writes later do not. The principal on the row is cut to 128 bytes. A submit refused before it is stored by the route (a federated principal, a malformed body) writes one `denied` row. It never holds a
variable value or the caller key (only whether there was one).

A batch writes the rows of a submit for each item that passes the checks of the service, marked with the
item's place (`item=3/40`), and two rows of its own, `outbound.request.submit_batch` with the target id
`batch`: `attempted` before the first item and a closing `success` or `failure` after the last, with the number
of items and the counts of the five results, and, when the batch stopped, ` stopped=<reason> at=<i>/<total>`. A `failure` on the closing row means that at least one item was
neither queued nor already stored; it does not mean that nothing was queued. A call refused before any item
(a federated principal, a malformed body) writes one `denied` row under the same action. See
[Batch submit](#batch-submit).

A list or get writes no `outbound.request.*` row. The check that decides whose requests a list, a get or
a preview shows writes no audit row for any caller, because it only chooses whose requests are shown: a caller without
`OutboundRequestAll:Read` gets their own requests. A caller refused `OutboundRequest:Read` (or, for a
preview, `OutboundRequest:Write`) gets the standard `auth.permission_required` denied row.

## Start-up and observability

The server refuses to start if it cannot migrate the schema or if a table, column, column type, the
unique anchor, the `id` default, the `audit_owed` index, the dedup record table and its primary key,
the retention index, the payload column, its constraint and its index, the ordering key columns, their
constraints, their sequence and their indexes, the check columns, their four checks and their partial
index, the five duplicate look columns, their four checks and their partial index, the cascade from
a request to its attempt records or the trigger that writes the dedup record (present, enabled,
before each delete of a row) is missing: a store opened without the trigger would delete requests
without their dedup records. Metrics (no label names a connection, pack or definition):
`yuzu_server_outbound_requests_total{state}`, `yuzu_server_outbound_queue_depth{state}`,
`yuzu_server_outbound_queue_bytes` and `yuzu_server_outbound_submit_refused_total{reason}`, plus the
gauges `yuzu_server_outbound_needs_resolution` and
`yuzu_server_outbound_needs_resolution_oldest_age_seconds` (both leave out requests whose check is
open and before its deadline), the gauge `yuzu_server_outbound_probes_open` (requests in
`needs_resolution` whose check is open and before its deadline) and the gauge
`yuzu_server_outbound_oldest_due_age_seconds` (seconds the oldest due, unexpired `pending` or
`retry_wait` request, or check that is due and before its deadline, has waited, 0 when none; it is
how a sender that is not claiming shows) and the counter
`yuzu_server_outbound_operator_actions_total{action,result}` (`action` is `cancel`, `delivered`,
`send_again`, `abandon`, `replay` or `preview`). The queue depth gauges and the four gauges above
are read from the database every 30 seconds on each replica, and so are the depth gauges of the five
ended states (see Known limits) and the gauge `yuzu_server_outbound_retention_payloads_overdue`
(below). A read of the store that fails (`get`, `list_by_state`, `count_queue`) is counted in
`yuzu_server_outbound_request_read_degrade_total{reason}` (`store_not_open`, `pool_acquire_timeout`
or `query_error`, pre-seeded at 0). `/health` and `/readyz` report the store as
`outbound_request_store`.

Retention is counted per replica, with no label that names a request, key, connection or pack. All
series are created at 0 at start-up.

- `yuzu_server_outbound_retention_passes_total{target,result}`: `target` is `payload` (the pass that
  removes variable values), `request` or `tombstone` (the dedup records); `result` is `deleted` (rows
  deleted or, for `payload`, rows whose values were removed), `nothing_due`, `declined_clock` (a clock
  anomaly),
  `declined_bootstrap` (no stored clock reading yet, and some dated row not yet due; counted apart
  so it does not read as a clock alarm; a first pass with no reading where every dated row is due
  is `declined_clock`), `skipped_lock`, `lock_held` or `error`.
- `yuzu_server_outbound_retention_deleted_total{target}`: rows deleted.
- `yuzu_server_outbound_retention_payloads_dropped_total`: requests whose variable values were
  removed.
- `yuzu_server_outbound_retention_payloads_overdue`: a gauge of ended requests that still hold
  their variable values more than 31 days after they ended (the 30-day window plus one day of
  slack), read about every 30 seconds on each replica from the database and created at 0. A healthy
  deployment reads 0; a value that stays above 0 means the `payload` pass is behind or failing (see
  the runbook).
- `yuzu_server_outbound_retention_declines_total{target,reason}`: passes the clock guard declined, by
  `reason`: `no_anchor` (no stored clock reading yet), `wipe` (every dated row was due), `step` (a day
  or more since the previous pass) or `bad_state` (the stored reading was ahead of the database clock
  or unusable). The three targets and four reasons are created at 0. It tells a quiet table
  (`wipe`) from a clock stepping back (`bad_state`).
- `yuzu_server_outbound_tombstones`: dedup records held, read after each dedup-record pass.

Four sample alert rules cover retention (see the [runbook](outbound-runbook.md#alerts-and-what-to-do)): three read the pass counter (`YuzuOutboundRetentionPassFailed`, `YuzuOutboundRetentionDeclined` and `YuzuOutboundRetentionLockHeld`) and one, `YuzuOutboundRetentionPayloadsOverdue`, reads the payloads overdue gauge. No rule reads the deleted counter, the payloads dropped counter, the declines counter or the tombstones gauge. When the hourly run of request statements ends after it deleted requests, the
`yuzu_server_outbound_queue_depth{state}` gauges for the ended states are read once from the database and fall.
