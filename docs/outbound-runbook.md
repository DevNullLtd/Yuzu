# Outbound requests: operator runbook

For the administrator who looks after the outbound queue. It says what each state means, what you
can do about it, how to decide when a request is stuck in `needs_resolution`, what that looks
like for the one pack in this release (ServiceNow, which runs as guarantee class D), and what to
do when one of the [outbound alerts](#alerts-and-what-to-do) fires.

Background: [outbound requests](outbound-requests.md), [outbound sender](outbound-sender.md),
[connections](outbound-connections.md), [the ServiceNow pack](outbound-servicenow-pack.md). The operator actions are
`POST /api/v1/outbound/requests/{id}/cancel`, `POST /api/v1/outbound/requests/{id}/resolve` and
`POST /api/v1/outbound/requests/{id}/replay`, with the MCP tools `cancel_outbound_request`,
`resolve_outbound_request` and `replay_outbound_request`; `GET /api/v1/outbound/requests/{id}/preview`
(MCP `preview_outbound_request`) shows what the next send would be.

## What your account needs to read and to act

- **`OutboundRequest:Read`** lists and gets the requests your account submitted. It shows no other
  submitter's request, so an empty list does not mean nothing happened. Another submitter's id
  answers `404`, as an unknown id does.
- **`OutboundRequest:Read` with `OutboundRequestAll:Read`** lists and gets every submitter's
  requests. Every step below that lists or reads requests assumes this pair.
- **`OutboundConnection:Read` with `OutboundRequestAll:Read`** shows the connection health read and
  the Outbound connections panel of the Integrations page.
- **Acting on another submitter's request.** `resolve` and `replay` take the `attempt_no` that
  the get shows, so a role that resolves or replays another submitter's request needs
  `OutboundRequest:Read` and `OutboundRequestAll:Read` besides `OutboundRequest:Write`, the one
  permission those calls check. A preview of another submitter's request needs `OutboundRequest:Write`
  and `OutboundRequestAll:Read`; without the second it answers `404`.
- Only the Administrator role holds these as shipped. How to give them to another role is under
  [Who to ask](#who-to-ask).

## The rule to remember

**Sending a request again can deliver it twice.** If the first attempt reached the vendor, the
vendor may already have acted on it, and a second send is a second effect (a second ticket, a second
record). Yuzu cannot tell. For a request whose pack declares a way to look the record up (guarantee class C), the
server asks the vendor itself ([a request waits for its check](#a-request-waits-for-its-check)), but it
never sends the request again by itself, and a check that finds nothing is not proof that nothing
exists. For every other pack the server has no way to look, so the decision is yours, and it asks you
to confirm it each time. This is the case of a request in `needs_resolution`. Yuzu treats a `dead`
request as having had no effect in its current generation, so sending it again
([replay](#a-dead-request-is-to-be-sent-again)) asks for no such confirmation. That rests on how Yuzu
reads the vendor's answers: search the vendor for the record before you replay the request or submit the
work again, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first). It does not cover an earlier generation either: if an operator sent the request again before,
read the earlier attempts first.

## What each state means, and what you can do

| State | Meaning | Your action |
|---|---|---|
| `pending` | queued, not yet claimed | `cancel` if it should not be sent |
| `sending` | the sender holds it and is sending now | none. `cancel` is refused (`in_flight`); wait for the attempt to finish |
| `retry_wait` | not sent or not delivered; the sender will try again | `cancel` if it should not be tried again. Otherwise wait, and fix the cause (a paused connection, a refused credential, a client key or certificate that cannot be used: see [A client key or certificate is held or refused](#a-client-key-or-certificate-is-held-or-refused), a token endpoint that is down or refuses the client, a vendor that keeps failing: see "When a connection's breaker is open"). A vendor throttle or a quota group hold needs no fix: see "When the vendor throttles". A request whose server log line reads `reason destination_resolver_busy`, or `destination refused`, needs the fix in [A destination is refused](#a-destination-is-refused) or [This server's own addresses cannot be read](#this-servers-own-addresses-cannot-be-read). The reason `destination_resolver_busy` is also logged when the resolver pool was full; only the interface cause is accompanied by the warning that the network interfaces could not be read. A `pending` or `retry_wait` request behind an open breaker keeps its state until the breaker closes |
| `needs_resolution` | the outcome is unknown: the request may or may not have reached the vendor, or the vendor answered and the pack's conditions could not be read from the answer or call it unclear | decide, then `resolve` (below). The one thing that moves it on without you is the sender's check of a class C request, which marks it `delivered` when it finds one row; every other request in this state waits for you. If it has an ordering key, the later requests of the key wait until it is resolved. A request that shows a `check` object (class C) is waiting for the sender's check: see [a request waits for its check](#a-request-waits-for-its-check). `send_again` is refused for it until the check ends |
| `delivered` | finished: sent, or marked delivered by an operator | none, unless the single get shows `check.duplicate_found` true: see [a delivered request is flagged as a possible duplicate](#a-delivered-request-is-flagged-as-a-possible-duplicate) |
| `dead` | finished: refused by the vendor or ended by a send-time check | `preview`, then `replay` it to send it again as the same request ([A `dead` request is to be sent again](#a-dead-request-is-to-be-sent-again)), or leave it. A `replay` is refused `409` `duplicate_found` when a check found more than one row for the request ([a request waits for its check](#a-request-waits-for-its-check)). Or submit a new request with a new caller key. Search the vendor for the record before either, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first). A `dead` request that has an ordering key still holds its key: `replay` it (it is then sent in its place and holds the key until it ends), or `cancel` it to release the key and let the later requests be sent ([A key is blocked](#a-key-is-blocked)) |
| `expired` | finished undelivered: it ran out of life before it was delivered | none. Submit again with a new caller key, but first search the vendor for the record unless [the request shows that nothing was sent](#when-to-search-the-vendor-first) |
| `cancelled` | finished: an operator cancelled it while it was queued and not being sent, or released it from `dead` with an ordering key | none |
| `abandoned` | finished: an operator decided it was not delivered and should not be sent again | none |

A cancelled, abandoned, dead or expired request keeps its caller key. Submitting the same key and
payload again returns that finished request, not a new one. To send the same payload again after an
`expired`, `cancelled` or `abandoned` request, use a new caller key; a `dead` request can instead be
replayed as the same request.

A `dead` request can be sent again as the same request: see [A `dead` request is to be sent
again](#a-dead-request-is-to-be-sent-again).

A request submitted with an ordering key is sent only after every earlier request of its key (same
connection, same submitter) has ended, and a `dead` or `needs_resolution` request holds its key until you
act (a class C request whose check marks it `delivered` releases it without you). See [A key is blocked](#a-key-is-blocked).

## When the vendor throttles

A throttled answer (HTTP `429`, or a Retry-After on an answer that otherwise had no effect) puts the
request in `retry_wait` with the reason `throttled`. It is due again after the larger of the retry
backoff and the wait the vendor states. If the vendor's wait is longer than the request's
remaining life or longer than 72 hours, whichever is shorter, or the answer came after the
request's own expiry, the request ends `dead` with the reason `throttle_beyond_horizon`.

The throttle also holds the connection's **quota group**: every connection with the same
`quota_group` (a connection with none is its own group) for the same time, never more than 72 hours.
What that looks like:

- The requests of a held connection are left alone. They stay in `pending` or `retry_wait` with the
  due time they had, nothing is written for them, and their attempt count does not move, until the
  hold ends. This is not a stuck queue, and there is no cause to fix. Because they stay due, they
  count toward `yuzu_server_outbound_oldest_due_age_seconds`, so `YuzuOutboundSenderStalled` can fire
  during a hold that lasts longer than the alert's threshold when nothing else is claimed (see "The
  sender is not claiming").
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

After five consecutive failed sends to one connection (the vendor is unreachable, times out, resets,
answers 5xx, or fails the connection's TLS settings), the sender stops sending that connection's queued requests for 30 seconds, then
sends one request (or makes the read of one duplicate look) to test the vendor. A failed test
doubles the wait, up to 240 seconds. The queued requests stay `pending` or `retry_wait`, with their
attempt number and reason as they were, and no audit or `attempt` row is written for them. A
throttle answer (429) does not count. A token endpoint that is down or refuses the client does not
count either: that is a hold before anything is sent to the vendor.

What you see: the gauge `yuzu_server_outbound_circuit_connections{state="open"}` above 0, the
`warn` log line "circuit open" with the connection id, and an `outbound.request.circuit_opened` audit
row unless the same connection already wrote one in the last 5 minutes. The age of the oldest due
request does not show it. The gauge counts a circuit as `open` until
the connection's next claim, or the next duplicate look on it, finds its wait over, so a connection
with nothing queued can keep it above 0. The log line is not throttled and shows each time the
circuit opened. What to do:

1. Find the connection from the audit row or the log line, and check the vendor. In the Outbound
   connections panel of the Integrations page (it needs `OutboundConnection:Read` and
   `OutboundRequestAll:Read`) the connection's state reads **Circuit open**, with the
   seconds until the next test. The panel shows the leader's breaker: on a replica that is not the
   leader it reads **Not available on this replica**, so use the leader's panel or the leader's gauge
   `yuzu_server_outbound_circuit_connections{state}` (0 on any other replica). The leader is the
   replica where `yuzu_server_leader_is_leader` reads 1.
2. Fix the cause (the vendor's outage, the network path, the connection's host, or its TLS settings: see
   [A vendor's certificate is refused](#a-vendors-certificate-is-refused)). Nothing needs
   resetting: the next test that gets an answer closes the breaker (`outbound.request.circuit_closed`)
   and the queue is sent at the connection's usual pace. There is no manual reset, and pausing,
   resuming or editing the connection does not reset the breaker.
3. A request that is still queued when its own expiry passes ends `expired`, and until then it holds
   a queue slot. A long outage can fill the queue, and new submits are then refused.
4. The test is a real request, or the read of a duplicate look. If a request that is the test ends
   with an ambiguous answer (a timeout or a reset after the request may have been written) it waits
   in `needs_resolution` for you like any ambiguous send; at the longest wait that is at most about
   360 tests a day. A restart or a change of leader starts the breaker closed, so up to five more
   requests can go to a vendor that was already failing.
5. A check of a class C request counts toward the breaker as a send does. A vendor whose search fails or
   times out while its writes work can therefore open the circuit and stop that connection's sends too.

See [outbound circuit breaker](outbound-circuit-breaker.md).

## Why a request waits in needs_resolution

The sender writes a durable record before it sends (the send intent). If the answer is lost or
unclear after that point (a timeout or a reset after bytes were written, a server error the pack
treats as ambiguous, a worker that threw, or a claim that expired after the intent), the request
waits here. So does one whose answer arrived, a 2xx included, when the pack's conditions could not be
read from it or a rule of the pack calls it unclear, for example because only part of the work was
done; the request does not show that this is why. In every case the request cannot be repeated safely
and cannot be called failed. It waits for you.

A request of a class C pack does not wait for you at once: it waits for the sender's own check first
([a request waits for its check](#a-request-waits-for-its-check)). Everything below applies to it
once its check has ended without delivering it.

Two things to know:

- A request in `needs_resolution` **holds queue capacity** until you act (or, for a class C request, until its check marks it `delivered`). The queue has one global
  cap. If the backlog grows, new submits are refused with `429`. The metrics
  `yuzu_server_outbound_needs_resolution` (how many) and
  `yuzu_server_outbound_needs_resolution_oldest_age_seconds` (how long the oldest has waited) show it;
  both leave out a request whose check is open and before its deadline, which is counted in
  `yuzu_server_outbound_probes_open` instead. Nothing expires these, and nothing sends
  one again.
- The audit row for the sender's own outcome may still be owed (`audit_pending` in the view). The
  store refuses every operator change (cancel, delivered, send again, abandon and replay) of a request
  that still owes that row. So when you cancel, resolve or replay such a request, the server first
  writes that owed row for the earlier attempt (marked `reconciled=true`, with the state and reason the
  request had before your action), clears the flag and then makes your change. If the change finds
  nothing to change, the server reads the request again. It tries the change once more only when the
  request still has the generation it had when you acted (only another operator's replay or send again
  raises it) and either owed its row after all (it writes that row first) or still met the conditions
  of your action (the sender set and cleared the flag in between); it never tries more than twice. The trail then reads: your
  `attempted` row, the sender's owed row for the earlier attempt, then your outcome row. If the owed
  row cannot be stored, nothing is changed and the call answers `503`: retry it, and if it repeats see
  [The audit trail is behind](#the-audit-trail-is-behind). A request that is `sending` is never
  cancelled: once your `attempted` row is stored, the answer is `in_flight`, not `503` (with the audit
  store down, the `attempted` write fails first and the answer is `503`).

## How to decide: delivered or not delivered

Do not guess. Look at the vendor first.

1. Get the request: `GET /api/v1/outbound/requests/{id}` (another submitter's request needs
   `OutboundRequestAll:Read`). For a request in
   `needs_resolution` it lists the attempts: attempt number, when the send was started, the result,
   when it was settled, and whether a result arrived late (after the claim was lost). Only the REST get
   lists them; the MCP tool `get_outbound_request` does not. Note the latest `attempt_no`: you need it to
   resolve (the MCP get shows it too).
2. Look in the vendor for the record the request would have created. Use the vendor's own search,
   with whatever identifies the request in its content. A reference Yuzu held, if any, is in
   `external_ref`; it is untrusted vendor text.
3. Decide:

| What you found | Action | Result |
|---|---|---|
| The record exists | `resolve` with `action: "delivered"`, and the vendor's reference as `external_ref` if you have it | `delivered`, reason `operator_delivered`. Marked as resolved by an operator |
| The record exists, but only part of the work was done | Finish the rest at the vendor, or submit the rest as a new request with a new caller key. Then `resolve` with `action: "delivered"`. A new request with the same ordering key is sent only after you resolve this one. Do not send the whole request again | `delivered`, reason `operator_delivered` |
| No record, and you are sure the request never took effect | `resolve` with `action: "send_again"` and `confirm_duplicate_risk: true` | `pending` with a new generation (a new wire key); the sender sends it again. Refused while a check is open (`check_open`) and after a check found more than one row (`duplicate_found`) |
| No record, and it should not be sent at all | `resolve` with `action: "abandon"` | `abandoned`, reason `operator_abandoned`. Frees the queue slot |
| You cannot tell | wait, or abandon | Waiting costs queue capacity only. Send again only if you accept a possible duplicate |

Yuzu does not verify your answer. "Delivered" is your word, and the view and the audit row say it was
resolved by an operator.

In the panel, the **Held requests** table of the Outbound connections section on the Integrations page
(it needs `OutboundConnection:Read` and `OutboundRequestAll:Read`)
lists each request waiting here, oldest first, with a **Resolve** button that opens the same three
choices. A resolve needs the same fresh second factor as the REST call (an account with an enrolled factor
is asked for its code in the dialog; an OIDC account is sent to its provider; a SAML session is
refused; an account with no factor enrolled passes), **Send again** is allowed only
after you answer **Yes, I accept the risk** to the duplicate-risk question in the same dialog, and the call names the
attempt the screen shows, so a request that has moved on since the page loaded is refused with
`attempt_mismatch`: refresh and read it again. The panel is a snapshot when loaded.

## A request waits for its check

A request of a class C pack (a pack that declares guarantee class `probe_reconcile`, with a check
request) whose send was unclear is `needs_resolution` and, in the single get, shows a `check` object:
`open: true`, `deadline_ms` (when the check ends if it has no usable answer: the pack's settle delay
plus one hour after the unclear send) and `duplicate_found: false`. The Held requests table says
"checking" for it and the Outbound connections table counts it under "checking", not "held". It is
not waiting for you yet: the sender sends a read of its own (the check request) after the settle
delay and reads the vendor's answer. A read that gets no usable answer is sent again, until the deadline. **Nothing is sent again automatically**; the check is a GET.

**Where to see it.** The single get (REST and MCP) shows the `check` object, the Outbound connections
panel shows the "checking" count and a mark on the held row, and the gauge
`yuzu_server_outbound_probes_open` counts such requests. The request lists (REST and MCP) and the
connection health read do not show it: there a request with an open check looks like any other
`needs_resolution` request, so read its single get before you act on a row from a list. The alerts for
requests waiting for an operator do not count a request whose check is open and before its deadline.

What you can do meanwhile: wait, or resolve it as `delivered` or `abandon` (either closes the check).
`send_again` and its preview are refused `409` `check_open` until the check ends. Between a check's
deadline and the sweep that ends it, the counts treat the request as held, while the single get still
shows `check.open` true and `send_again` answers `check_open`; `delivered` and `abandon` work. While a check is
being sent the request is `sending`, not `needs_resolution`: `delivered` and `abandon` are then refused
`wrong_state`, the request is not in `yuzu_server_outbound_probes_open` and the panel does not count it
under "checking"; read it again after the send ends (a send's claim lasts two minutes at most).

What the check decides, as the reason `outcome_reason` shows:

| Reason | What it means | What to do |
|---|---|---|
| `probe_retry` | the last answer decided nothing (the vendor failed, refused the credential, throttled, or answered something that is not a complete list); the check asks again until its deadline | wait, and fix the cause (see the credential, circuit, throttle and [TLS settings](#a-vendors-certificate-is-refused) sections: a refused certificate, pin or version floor gives this reason too). Nothing needs resolving yet. A refused credential (`401`) on the check holds the connection for 15 minutes, as it does for a send, and the check is asked again as the hold ends, so a vendor that accepts the send but refuses the check slows that connection's other sends until the deadline |
| `probe_found` | the check found one row: the request is `delivered`, with its reference when the pack reads one. A pack whose check asks the vendor for only one row would read two records as one, which is why the pack format asks for a limit of at least two (documented, not enforced) | none |
| `probe_found_reference_unknown` | the check found one row, but its reference could not be read: `delivered`, and the audit row is `recorded`, not `success` | none; look the record up if you need its reference |
| `probe_found_none` | the check **did not find a record this account can see**; the request waits for you | judge it (below) |
| `probe_found_many` | the check found more than one row for the request's key; `duplicate_found` is true and `send_again` and `replay` are refused (`409` `duplicate_found`) | read the vendor's records, then resolve as `delivered` (with the reference you choose) or `abandon`; close the extra records at the vendor |
| `probe_timed_out` | the deadline passed with no usable answer; the request waits for you. It can also mean that no check was sent at all (no leader, a paused connection, an open circuit, a held quota group, a client key that could not be used or a client certificate that is out of date, or an audit row still owed kept it from being claimed, or its destination was refused or this server's own addresses could not be read, until the deadline) | read the attempts: a check that ran has a result starting `probe_`, and a late answer is on its attempt (see "A finding that arrives late" below). Then as a request that waits for an operator, below |
| `probe_lost` | a check was lost before it ended (the server stopped or lost leadership mid-check); the check is still open and tried again | wait |
| `probe_` and a refusal's name (for example `probe_connection_removed`) | the check was refused before it was sent (a send-time check, see [outbound sender](outbound-sender.md#what-is-checked-at-send-time)); it ended and the request waits for you. A refusal for a credential fault (unavailable, mismatch or missing) shows as the one reason `probe_credential_problem` | fix the cause, then judge it |

**How to judge `probe_found_none`.** It is never proof that the record does not exist. It says the
check, made with the connection's credential, did not see one. Three common reasons it is empty
although the record exists: the vendor indexes slowly (try the vendor's own search again later, and
consider a longer settle delay in the pack); the account the connection uses cannot see the record,
which is the case above all when **the connection's credential changed between the send and the
check** (the new account may lack the right to read what the old one created); and the vendor
answered an empty first page with a link to a later page. To judge the credential:

1. Read the connection (`GET /api/v1/outbound/connections/{id}`) and note its `updated_at` (seconds).
   Read the request's attempts (REST get) and note when the unclear send started. The attempts list does
   not mark a check: a check's result text starts with `probe_` (after an exception it is `exception`, and
   a lost check has no result, as a lost send has none). The audit row `send_intent` of a check ends
   ` probe=true`; the intent row without it is the unclear send.
2. A connection `updated_at` earlier than that send means it has not been replaced, promoted, paused
   or resumed since, so the credential is the one that sent the request. Later than the send, or equal
   to its second, means it may have changed: a promote (`outbound.connection.credential.promote` in the
   audit log) puts a new credential in use; a replace (`outbound.connection.update`) can carry one too, or
   point the connection at another host or path prefix, where the
   check looks and may find none; and a pause or resume (`outbound.connection.pause`,
   `outbound.connection.resume`) moves `updated_at` too, so the date alone does not say which.
3. If the credential or the host may have changed, look in the vendor yourself, with an account that can read
   what the request would have created, before you send again.

Then decide as in [How to decide](#how-to-decide-delivered-or-not-delivered). The check looks only at
the current generation of the request: after an earlier `send_again`, a record of an earlier
generation is not looked for by the check, so read the earlier attempts too. (A request that ends
`delivered` after more than one send is read once more for every generation, see [a delivered request
is flagged as a possible duplicate](#a-delivered-request-is-flagged-as-a-possible-duplicate).)

**The attempt number.** Each check is a claim and raises the request's attempt number. A resolve
that names the attempt you read before a check ran is answered `attempt_mismatch` and changes
nothing: read the request again and resolve at the new number. While the connection is paused, each
hold of a check (about a minute) is a claim too, so the number keeps rising until the check ends and a
resolve approved some minutes after you read the request can be refused `attempt_mismatch`.

**While the audit store cannot take rows**, a request that owes its outcome audit row is not checked again until the row is stored ([The audit trail is behind](#the-audit-trail-is-behind)); the deadline does not move meanwhile, so a check can reach its deadline without ever having been sent.

**The check ends at its deadline whatever happens**, even with the connection paused, its circuit
open or its quota held: the request then waits for you with `probe_timed_out`. A check that was
already being sent at the deadline finishes first. One reason is kept when the check ends: the reason of
the unclear send itself (`ambiguous_send`, `sender_exception` or `claim_lost_after_intent`) while its
audit row is still owed. The check's own reasons `probe_retry` and `probe_lost` are not kept: a check
that ends at its deadline shows `probe_timed_out`, and the audit row it owes is written with that
reason. While the kept reason shows, no audit row and no metric records the timeout itself: the owed row
is the one for the unclear send, and only a count in the server log ("check(s) ended at their time
limit") says checks ended. The age of the request, in the gauges and alerts of a request waiting for an
operator, runs from the end of its check, or from its deadline while the sweep has not yet ended it.

**A finding that arrives late.** A check's answer reaches the request only when its settle takes effect.
If leadership was lost or the write failed, the answer is kept on the attempt as a late result. A late
`probe_found_many` also sets `duplicate_found` on the request (nothing else on it changes), so
`send_again` is refused even when the request shows `probe_timed_out`. That refusal holds for a
finding that was recorded: a `send_again` or a `replay` accepted before the late result arrived, and the resend it queued,
are not withdrawn. If that resend ends `dead`, a `replay` of it is refused `409` `duplicate_found` too, so
search the vendor for the extra record. If the late write itself fails nothing records the finding. A late single match
stays on the attempt and does not mark the request `delivered`: after `probe_timed_out`, read the attempts
for a late result and search the vendor before you send again.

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

## A delivered request is flagged as a possible duplicate

A class C request can leave two records at the vendor when it was sent more than once: after an
unclear send an operator's `send_again` (or a `replay`) sends it with a new generation, and so with a
new key, and the first send may have taken effect after all. For such a request that ends `delivered`,
the sender reads the vendor once more, an hour after the delivery and once for each generation, and
adds up the records it sees. **It only reads.** Nothing is sent again, merged or deleted, and the
request's state, reason and reference do not change.

**How you find out.** The single get (REST and MCP) of the `delivered` request shows
`check: {"open": false, "duplicate_found": true}`. A request that was not flagged shows no `check`,
and the request lists never show it. The audit trail has the rows `outbound.request.duplicate_check`
for the request (the result `recorded` and `result=duplicate`, with the `generations` read and the
`rows` seen), and the counter `yuzu_server_outbound_duplicate_checks_total{result="duplicate"}` rises.
There is no alert for it. The server log has one error line with the request id and the connection id.
To find the requests a look flagged, read
`GET /api/v1/audit?action=outbound.request.duplicate_check&limit=1000` (it needs `AuditLog:Read`) and
keep the rows whose detail holds `result=duplicate`. The answer holds 100 rows unless you ask for
more, and 1,000 at most, so narrow it with `since` and page with `offset` (10,000 at most) until a
page is not full.
To be told of a new one, add a rule of your own on
`increase(yuzu_server_outbound_duplicate_checks_total{result="duplicate"}[1h]) > 0`. The flag is set
once and never cleared. No action is offered for the request: it is finished.

**What to do.**

1. Read the request: `GET /api/v1/outbound/requests/{id}`. Note the `generation` (above 1: an
   operator sent it again; at 1 the sender may have retried it, or a check found the second record
   after a single send) and the `external_ref` when it has one. The flag can also come from the late
   finding of a check (see "A finding that arrives late" above); only a look writes
   `outbound.request.duplicate_check` rows, so the audit trail tells which.
2. Search the vendor, with an account that can see what the request would have created, by the
   reference, or by the record the request describes. The vendor may hold two records for it.
3. Keep one record, and close or delete the other at the vendor: Yuzu does not close it for you.
   When the request has an `external_ref`, keep the record it names unless you have a reason not to:
   Yuzu keeps that reference.
4. If you cannot tell which to keep, ask the owner of the record in the vendor system.

**What a look does not say.** Nothing on the request or in the metrics shows that a look is still to
come. It is due an hour after the delivery and is over by seven days after it, or on the first idle
pass after that. A look that ended `clear` or `not_checked` leaves nothing on the request, and
neither is proof that there is no duplicate: the account may not see a record, and the vendor may
index slowly. The look is made once for each request, an hour or more after the delivery. It is made
only for a request sent more than once (a request sent once is not looked at), only while it is
`delivered`, and only on a sender pass that found nothing to send or check, so on a server that is
never idle it waits until it is. A look that cannot get a usable answer is tried again, at least 15
minutes later each time, and ends as `not_checked` seven days after the delivery. No shipped pack is
class C.

## A key is blocked

A request submitted with an ordering key ([outbound requests](outbound-requests.md#ordering-key)) is sent
only after every earlier request of the same connection, submitter and key has ended. It waits in
`pending` or `retry_wait` until then. The guarantee has limits you should know when you act:

- `dead` and `needs_resolution` are not ended for ordering. They hold the key until an operator acts, at
  any age (a `dead` one is cancelled, or replayed and then ends; a `needs_resolution` one is resolved, by an operator or, for a class C request, by its check marking it `delivered`),
  and retention does not delete a keyed `dead` request.
- Yuzu does not promise the vendor sees the calls in order while an earlier attempt may still be in
  flight: a request in `needs_resolution` may have reached the vendor, and the vendor may still act on it
  after you resolve it and a later request is sent.
- Two submitters' requests for one record are not ordered against each other.
- A head in `retry_wait` that still owes its outcome audit row is not claimed until that row is stored
  (see [An owed audit row is holding retries](#an-owed-audit-row-is-holding-retries)). It has no
  `blocked_by`: the single get shows `audit_pending`, and the later requests of the key show it as
  their `blocked_by`. The wait is at least until the reconciler's first pass after the request has been
  unchanged for 10 seconds (passes run every 30 seconds), and lasts while the audit store cannot take
  the row.
- A request at the head of a key that is still `pending` or `retry_wait` when its lifetime ends becomes
  `expired`, never sent. That releases the key, and the next request of the key is sent at the sender's
  next pass; the lifetime the submitter chose is the bound on how long a request can hold up the ones
  behind it. A head that is `dead` or in `needs_resolution` does not expire and keeps holding the key.
- A waiting request keeps its own lifetime. A key that stays blocked loses its later requests when they
  expire (`expired`, never sent): act on the head before that, or submit the later requests again.

**Find what blocks a request.**

1. `GET /api/v1/outbound/requests/{id}` (or `get_outbound_request`; another submitter's request needs
   `OutboundRequestAll:Read`) for the request that is not moving.
   `has_ordering_key` is `true`, and `blocked_by` is the id of the earliest earlier request of its key
   that has not ended. Only a waiting request has `blocked_by`; a request that is the head of its key has
   none.
2. Read the request named by `blocked_by`. Its state says what to do:

   | State of the request that blocks | What it means | What releases the key |
   |---|---|---|
   | `pending`, `retry_wait` | it is not being sent now: it is waiting its turn, or out a backoff, a hold or an open breaker (a `retry_wait` request has been tried before) | nothing to do: it is sent first (see the other sections for what holds a connection; a `retry_wait` request with `audit_pending` set waits for its audit row, see [An owed audit row is holding retries](#an-owed-audit-row-is-holding-retries)), or `cancel` it if it should not be sent |
   | `sending` | being sent now | nothing: wait for the attempt to finish |
   | `needs_resolution` | the outcome is unknown | decide and `resolve` it (`delivered` or `abandon` releases the key; `send_again` keeps its place and is sent before the requests behind it) |
   | `dead` | it was refused by the vendor or ended by a send-time check, and the order cannot skip it | `cancel` it (below), or `replay` it to send it again in its place, after the vendor search that [the replay steps](#a-dead-request-is-to-be-sent-again) ask for (refused `409` `duplicate_found` when a check found more than one row for it): the key stays held until the replayed request ends |

3. To find keyed `dead` requests that may be blocking, list `GET /api/v1/outbound/requests?state=dead`
   (every submitter's requests need `OutboundRequestAll:Read`) and read each one: only the single get shows `has_ordering_key`, and `accepted_actions` is `["cancel", "replay"]` for
   a keyed `dead` request (and `["replay"]` for an unkeyed one); when a check found more than one row for it, `replay` is not listed. A request that is waiting past its due
   time with nothing else wrong is usually this. A blocked request is still due, so it counts in
   `yuzu_server_outbound_oldest_due_age_seconds`, and `YuzuOutboundSenderStalled` can fire when nothing else
   is being claimed. No metric or alert names a blocked key in this release.

**Send a `dead` head again.** `replay` it ([A `dead` request is to be sent
again](#a-dead-request-is-to-be-sent-again)). It goes back to `pending` with a new generation and keeps
its place, so it is sent before the requests behind it, and they follow it.

**Release a `dead` head.** `POST /api/v1/outbound/requests/{id}/cancel` (or `cancel_outbound_request`) on
the `dead` request. It moves to `cancelled` with the reason `operator_cancelled`; its `outcome` and the
audit rows of the original failure stay. A `dead` request without an ordering key is still refused
(`wrong_state`): it blocks nothing. The same permission and step-up apply as for any cancel:
`OutboundRequest:Write`, MFA step-up on a browser session, and over MCP an approval ticket from a second
administrator. The call is audited as `outbound.request.cancel`.

**A cancel needs the audit store.** It writes its `attempted` audit row before it changes anything, and
when the dead head still owes the sender's outcome row it writes that row too (see [Why a request waits
in needs_resolution](#why-a-request-waits-in-needs_resolution)). While the audit store cannot take
rows, the cancel answers `503` and changes nothing, so a keyed `dead` head cannot be released and its
key stays blocked until the audit store is back. Restore the audit store first, then cancel the head
(see [The audit trail is behind](#the-audit-trail-is-behind)); the alert is `YuzuOutboundAuditOwed`.

**What happens next.** The sender sends the next waiting request of the key at its next pass, in the order
the requests were queued; each of them is sent only after the one before it has ended. A cancelled
request is not sent and is not repeated, so decide first whether the work it asked for still matters: if
it does, submit it again with a new caller key, and it will queue behind the requests already waiting. Search
the vendor for the record before you submit the work again, unless
[the request shows that nothing was sent](#when-to-search-the-vendor-first) (the cancel replaces the
reason with `operator_cancelled` and keeps `outcome`, `attempt_no` and `generation`).
If you need the work done before the requests that waited, cancel those waiting requests too and submit
them again in the order you want.

A keyed `dead` request that nobody releases keeps its row and its variable values at any age and counts
toward its submitter's own queue cap (2,500) and toward neither the global 10,000 nor the 64 MiB, so
release them: a submitter with many unreleased keyed `dead` requests will see `queue_full` refusals for
its own submits, and other submitters are not affected by them. The worst case is bounded per submitter,
not globally: up to 2,500 held rows for each submitter, each holding variable values of up to 262,144
bytes, which is up to 625 MiB of variable values for one submitter. A submitter is a local account that
holds `OutboundRequest:Execute`, so the number of submitters is small. No metric or alert reports the
age of a held key. The variable values of a held request are never removed while its key is held; after
the cancel, the 30 and 180 day retention windows run from the cancel.

**A new request does not clear a held key.** A request submitted with the same ordering key, from the
same account and on the same connection, queues behind the `dead` head and waits for it. To make the
work go out, replay the `dead` head, or cancel it first and submit the work again. Search
the vendor for the record before either, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first).
Submitting another request is not the fix for a keyed `dead` head.

**A removed connection.** The sender ends a request for a removed connection as `dead` when it claims it.
For each keyed request that is claimed this way the `dead` request holds its key, and the next waiting
request of the key is claimed after you cancel it and ends `dead` the same way, so clearing a key
whose connection is gone takes one cancel for each waiting request of the key; waiting requests that
you leave expire unsent.

**A leader change.** A request that was being sent when its claim ran out (for example when the leader
stopped) moves to `needs_resolution` if the send had started, and to `retry_wait` if it had not. If
it was the head of a key and moved to `needs_resolution`, it holds the key: the requests behind it wait
for your decision and end `expired` unsent if no one acts before their lifetime ends. No alert names a
held key.

## Cancel

`cancel` ends a `pending` or `retry_wait` request that is not being sent (one in `retry_wait` may already
have been attempted), and releases a `dead` request that has an ordering key (the vendor may already have
received it) ([A key is blocked](#a-key-is-blocked)). It is refused for a request
that is `sending` (`in_flight`: the attempt finishes first; if it hangs, the claim expires and the
request goes to `needs_resolution`, where you can abandon it) and for any other state (`wrong_state`,
with the current state), including a `dead` request that has no ordering key. Cancelling does not call
the vendor.

A cancel writes its `attempted` audit row first, and the sender's owed outcome row too when the request
still owes it, so while the audit store cannot take rows the cancel answers `503` and changes nothing.
The `503` then comes from the audit store, not from the vendor or the request store. During such an
outage a cancel cannot be relied on to stop a delivery, because a request that does not owe a row
may be sent before the audit store is back (a `retry_wait` request that owes one is not claimed; the sender needs its own `send_intent` audit row to send, so a full outage stops
sending as well; a partial or intermittent one may not). Restore the audit store, then cancel: see
[The audit trail is behind](#the-audit-trail-is-behind) and the alert `YuzuOutboundAuditOwed`.

## A `dead` request is to be sent again

Yuzu treats a `dead` request as having had no effect in its current generation: a send-time
check refused it, the vendor's answer was read as a rejection, or a throttle outlasted its life. Once the cause is
fixed you can send it again as the same request. It keeps its caller key, its submitter and, if it has
one, its ordering key and its place in the key's order.

1. Read the request: `GET /api/v1/outbound/requests/{id}` (another submitter's request needs
   `OutboundRequestAll:Read`). Note `attempt_no`, the reason, `generation`
   and that `accepted_actions` lists `replay`. That list is by the request's state alone: it still lists
   `replay` for a `dead` request whose variables were removed, which is then refused (`payload_expired`).
   A request that is not `dead` is refused (`wrong_state`). If `generation` is above 1 an operator sent the
   request again before: see the check below.
2. Fix the cause first. The reason says what it was: a pack or definition that is no longer allowed or
   shipped, a pack that changed, a removed or invalid connection, a submitter who is no longer permitted, a credential
   that is missing or was sealed for another destination, CA bundle or key pins, a vendor that rejected the payload (a
   replay sends the same variables: it cannot correct them, so submit a new request for that, after you
   have searched the vendor for the record).
3. Search the vendor for the record, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first). If the record is there, do not replay the request and do not submit the work
   again. The text after these steps says why.
4. Preview it: `GET /api/v1/outbound/requests/{id}/preview` (or `preview_outbound_request`). Read what the
   next send would be: the method, URL, headers and body, with personal values replaced by a stand-in
   (`masked` names them) and the credential header named as `[credential]`. `next_generation` is the
   generation it would send with, so the vendor sees a new idempotency key. `paused: true` means the
   connection is paused and the request would wait. If the preview is refused as `not_replayable`, its
   remediation names the check that failed (for example `connection_removed` or `pack_changed`):
   fix that and preview again. A refusal that cannot be corrected (a deleted connection, which a new
   one never matches, or a pack that changed) means a new request: submit it, and cancel a keyed `dead`
   request first, because a new request on its key queues behind it. `payload_expired` means the
   variables were removed 30 days after the request ended: submit a new request, after the search of step 3. Over MCP the preview
   needs `OutboundRequest:Write` and its own approval ticket, so one replay costs two approvals. If the
   connection is paused, resume it before the replay (see below).
5. Replay it: `POST /api/v1/outbound/requests/{id}/replay` with `expected_attempt_no` (the `attempt_no`
   you read) and `preview_token` (from the preview), or `replay_outbound_request`. It needs
   `OutboundRequest:Write`, MFA step-up on a browser session and, over MCP, an approval ticket from a second
   administrator. The request is `pending` with the generation raised by one and a full default
   lifetime (24 hours).

There is no duplicate-risk confirmation, because Yuzu treats a `dead` request as having had no effect in
its current generation. Yuzu does not check that the vendor created nothing before it answered: search
the vendor for the record before you replay, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first). The server refuses the replay when the attempt of the latest
claim is recorded as one that may have had an effect.
**It does not look at the attempts of earlier claims.** If an operator sent the request again before
(`generation` above 1, and `outbound.request.resolve` rows with `send_again` in the audit trail for the
request), an attempt of an earlier claim may have reached the vendor, and a late result may show that the
vendor acted. Read the earlier attempts in the audit rows of the request (`outbound.request.resolve` and
`outbound.request.outcome`) and search the vendor for the record before you replay. Check also that the
work was not submitted again under a new caller key and delivered: a replay of the old request would send
it a second time.

### When to search the vendor first

Search the vendor for the record before you replay a request or submit its work again, unless the request
shows that nothing was sent. It shows that only when all four are true:

- `attempt_no` is 0 or 1;
- `generation` is 1;
- `outcome` is absent or `not_sent`;
- `state` is not `sending`, `needs_resolution`, `delivered` or `abandoned`.

If `state` is `delivered`, do not submit the work again (a pack page can name an exception, such as a
[redirect from a wrong path](outbound-servicenow-pack.md#known-limits)). If you cannot read the request, search.
Search also after a restored backup or a promoted lagging standby: the request can then show less than was
sent (see [the sender's operator notes](outbound-sender.md#for-the-operator)).
`outcome` shows only the last settled attempt: a request that the vendor throttled, that then could not be
sent, and that a send-time check then refused reads `not_sent` with `attempt_no` 3. `generation` matters because a claim that was lost after the send started leaves no
`outcome`: if an operator then used `send_again` and the request was cancelled or expired before the next
claim, `attempt_no` is still 1, but the vendor may have the record. `state` matters because an operator can
resolve such a request as `delivered`, and that writes no `outcome` either. `attempt_no` also counts claims that sent
nothing, and a replay raises `generation` too, so the rule sometimes asks for a search that was not needed.
The `outbound.request.outcome` audit rows of the request can show what each attempt did, but a missing row
does not show that nothing was sent. A cancel replaces the reason and keeps `outcome`, `attempt_no` and
`generation`. A search that finds nothing is not proof that the record is not there.

### Pauses and refusals

**A paused connection.** A replay is accepted on a paused connection (the preview shows `paused: true`, and
a pause after the preview does not change the token), and the answer does not say that the request is
held. The request waits at most its 24 hour lifetime. If the connection is still paused when that
ends, the request ends `expired`, cannot be replayed and, if it has an ordering key, releases the key, so
the requests behind it are sent without it. Resume the connection first, then replay.

| Answer | What to do |
|---|---|
| `effect_unknown` | the attempt of the latest claim may have reached the vendor. Do not replay: look at the vendor, then submit a new request if it is needed (cancel a keyed `dead` request first) |
| `duplicate_found` | a check found more than one row for the request, and a `send_again` was accepted before the finding arrived. Do not replay: look at the vendor, close the extra records, then submit a new request with a new caller key if it is needed (cancel a keyed `dead` request first). The request lists no `replay` among its `accepted_actions` |
| `preview_stale` | the request or its connection's revision changed since the preview. Preview again and use the new token. A pack that changed is `not_replayable` (`pack_changed`), not this answer |
| `attempt_mismatch` | the request moved on. Read it again |
| `queue_full` | a queue cap would be passed. Retry after the wait given, or free capacity ([The queue is filling](#the-queue-is-filling)). For a keyed `dead` request whose followers fill the cap, waiting does not help: cancel one of the waiting requests |
| `payload_expired`, `not_replayable`, `wrong_state` | as above: submit a new request (cancel a keyed `dead` request first), fix what is named, or nothing to do |
| `outcome_unknown` | `503`, no `Retry-After`: the commit failed and it is not known whether the replay was made. Read the request: `pending` with the reason `operator_replayed` and a generation one higher means it was. Then make the same call again (a supervised MCP token needs a new approval for it). If the sender has already claimed the request, see the paragraph below |

A repeat of a replay that already took effect answers `200` with `repeat: true` and changes nothing. If
the reply to a replay was lost, a retry can answer `wrong_state` or `attempt_mismatch` instead once the
sender has claimed the request (for example the state is `sending`, `retry_wait` or `delivered`): the replay was made,
so read the request before you decide. If the request ends `dead` again the cause was not fixed: read its
reason, fix it and follow the steps again from the first, the vendor search included. No count limit is set on replays; stop when the vendor's
refusal is permanent. The rows `outbound.request.replay` in the audit trail show each replay and who made
it.

`send_again` on a `needs_resolution` request accepts the same `preview_token`, optionally: it
makes the call refused as `preview_stale` if the request or its connection's revision changed
since the preview, and as `not_replayable` if the preview would be refused (for example its pack changed).
It does not remove the duplicate-risk confirmation.

## Repeating a call

A repeat of an action that already took effect (the request is already `cancelled`, or already
resolved the same way) answers `200` and changes nothing, so a retried HTTP call is safe. A
different action on a finished request is refused with `wrong_state`. After a `503` `outcome_unknown`
read the request first, then repeat the call: it answers a repeat when the change was made and the
request has not moved on. A supervised MCP token needs a new approval for the repeat, because the first
call used its ticket. Read the request again just before you repeat a cancel: if the first one was not made
and another operator replayed the request since, the second one ends the replayed request.

## A batch stopped, or its answer was lost

A batch is not one transaction, so a part of it can be queued when the call ends badly. Three signs say to
look: an `unknown` item in the answer (its commit was lost), an `outbound.request.submit_batch` `attempted` row with
no closing row (the batch still runs, the server process ended during it, or the closing row could not be stored, so the
audit trail does not show the outcome), and a closing `failure` row
while some items are queued. When a batch stopped, its closing row ends with ` stopped=<reason> at=<i>/<total>`, and the
server log has one warning that starts with `outbound_submit_batch: a batch ended early` and holds the correlation id.
The correlation id joins the rows; for a lost answer, find the `attempted` row by the submitter and the time. Send the same batch again with the same
caller keys. The steps are in
[After a stopped batch or a lost answer](user-manual/outbound-requests.md#after-a-stopped-batch-or-a-lost-answer).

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

The pack format can declare a check request for a class C pack, but this pack does not use it, so no
check answers step 4 for you. It is manual. For a pack that does declare one, see [a request waits
for its check](#a-request-waits-for-its-check).

## The token endpoint refuses or is down

This applies to a connection whose `auth_scheme` is `oauth2_client_credentials`
([connections](outbound-connections.md#oauth-20-client-credentials)). Before a request is sent, Yuzu
needs an access token from the connection's token endpoint. When it cannot get one, **nothing is sent
to the destination**, the request is not ambiguous, and it has no `attempt` row: it stays `retry_wait`
(with the claim given back) until the token call works or the request expires. You do not need to
`resolve` it. Nothing was sent, so there is no duplicate risk.

**A request that was already unclear is different.** When the automatic check of an unclear
class C send cannot get the token it needs, the check is held instead of the request: it stays `needs_resolution`, its
earlier send may have taken effect, and when the check's deadline passes it ends `probe_timed_out` and waits
for you ([a request waits for its check](#a-request-waits-for-its-check)). The duplicate look of a delivered
request is put off by at least 15 minutes and the request stays `delivered`.

| Hold | What it means | What to do |
|---|---|---|
| `token_unavailable` | the token endpoint was unreachable, timed out, answered `5xx`, `408`, `425` or `429`, or answered `200` with something that is not a usable token (not JSON, no `access_token`, a `token_type` other than bearer, a bad `expires_in`), a `2xx` other than `200`, or a redirect; or the token host was refused as a destination (see [a destination is refused](#a-destination-is-refused)) | Check that the endpoint is up and the token host, port and path are right. Yuzu retries after a random backoff wait whose ceiling starts at 5 seconds and doubles up to 15 minutes; when the endpoint answered `5xx`, `408`, `425` or `429` with a `Retry-After`, the wait is at least that long. Nothing to resolve |
| `token_refused` | the token endpoint answered `401`, `403` or another `4xx` (except `408`, `425` and `429`) to the client, and the answer was complete | The client id, the client secret, the client authentication style (`basic` or `form`), the scope or an extra field is wrong, or the vendor's policy refuses this client. Fix the connection (replace it with the right credential or settings). Replacing the connection does not clear the hold the sender placed on it for this fault, so the fixed connection is used once that hold ends, up to 15 minutes later. A hold that a `Retry-After` set on `token_unavailable` is not cleared by a replace either. Yuzu waits 15 minutes between calls while the endpoint keeps refusing. A stored credential that the connection's `client_auth` cannot send (for example a client id or secret with a character `basic` does not allow) gives `token_refused` and the same 15-minute hold with no token call, so it adds nothing to `token_fetches_total` |

**A `401` can be a policy and not a wrong password.** Some vendors answer `401` with the same body
for a wrong password and for an access policy that blocks the client, so Yuzu decides on the status
and ignores the vendor's error text. When the credential is right and the refusal persists, look at
the vendor's access policies, authentication profiles and which APIs the client is allowed to call.
On ServiceNow see [use OAuth with ServiceNow](outbound-servicenow-pack.md#use-oauth-with-servicenow).

Where to look:

- `yuzu_server_outbound_authorization_refused_total{reason="token_unavailable"}` and
  `{reason="token_refused"}` count the holds; `yuzu_server_outbound_token_fetches_total{result}`
  counts the token calls by `ok`, `refused`, `unavailable` and `invalid_response`;
  `yuzu_server_outbound_token_cache_total{result}` and `yuzu_server_outbound_tokens_cached` show
  cache use. See [metrics](user-manual/metrics.md).
- The audit log has one `outbound.request.token_fetch` row per token call (failures are throttled to
  one per connection and result per window): the connection id, the result and the status class.
  No token, client id, secret or vendor text is recorded, and none is logged.
- A queue of requests behind a failing token endpoint makes one token call, not one per request: the
  connection is held for the wait and the other requests are given back unsent.

A token that was accepted and then refused with a `401` (a revoked token, or one the vendor expired
early) is dropped, and a request whose pack rule declares that `401` as `auth_failed` is tried again
after about a second with a new token. If the new token is refused too, the request waits 15 minutes
as for any refused credential ([outbound sender](outbound-sender.md#a-rejected-token)).

## A vendor's certificate is refused

This applies to a connection that holds [TLS trust settings](outbound-connections.md#tls-trust-settings): a
CA bundle, key pins or a version floor. A CA bundle helps only for a vendor at a public address whose chain
ends in a root that is not in the server's trust store: the destination rules (public addresses only, no
private-network approval, no proxy) hold whatever the settings say, so a vendor on an internal address stays
unreachable. When the vendor's TLS server fails the settings, **no byte of the request is sent**, the result
is "not sent", and the refusal adds no duplicate risk. A request that is sent for the first time or
tried again stays `retry_wait` with the reason `not_sent` and you do not need to `resolve` it. It is tried
again after a backoff (1 second up to 15 minutes, with jitter), and ends `expired` at its own expiry (24 hours
by default) if the cause persists. There is no cap on the number of attempts, and each attempt writes an
`attempt` row with the result `not_sent`.

**A request that was already unclear is different.** The automatic check of an unclear class C send is a read
that the same settings refuse. The request stays in `needs_resolution` with the reason `probe_retry`; the
check asks again until its deadline, then the request shows `probe_timed_out` and waits for you (see [a request
waits for its check](#a-request-waits-for-its-check)). The earlier send may have taken effect, so
the refusal does not settle it: repair the cause first, then judge it as usual. The duplicate look of a
delivered request is deferred and the request stays `delivered`.

**First step: read the connection** with `GET /api/v1/outbound/connections/{id}`. `tls.ca_certificates` shows
each certificate's `sha256` and `not_after`, and `tls.spki_pins` the pins. The MCP reads show only whether a
custom CA is set, the number of pins, the floor, whether a client certificate is set and its `not_after` (not its
key name or its `sha256`), so they cannot do this step.

What fails, and what to check:

| Cause | What to check |
|---|---|
| The vendor's chain does not end in the connection's CA bundle (`ca_pem`) | The bundle is the only trust for this connection, so it must hold the root that the vendor's chain ends in. The vendor may have moved to another authority. Compare `tls.ca_certificates` with the vendor's published root; an expired root (`not_after` in the past) refuses every send |
| The vendor's certificate has no matching pin | The vendor renewed with a new key. A pin is the key, not the certificate. Make the new pin ([how](outbound-connections.md#tls-trust-settings)) and check it against the vendor |
| The host name does not match, or the certificate is expired | These checks run whatever the bundle and the pins say. Fix them at the vendor |
| The vendor offers less than the connection's floor | `min_version` is `"1.3"` and the vendor speaks TLS 1.2. Lower the floor to `"1.2"` or ask the vendor |
| The settings cannot be applied | The TLS library could not load the stored bundle or set the floor. The request is not sent, and the settings are never dropped to reach the vendor on weaker terms. If the connection reads, replace its `tls` with a bundle that loads, with the credential. If the read itself fails, see [A connection's TLS settings cannot be read](#a-connections-tls-settings-cannot-be-read) |
| Our client certificate and key cannot be put on the connection | The key file loaded, but the TLS library could not use the pair. The attempt is not sent: it is `retry_wait` with `not_sent`, on the normal backoff. Replace the connection with a certificate and key that work, as in [A client key or certificate is held or refused](#a-client-key-or-certificate-is-held-or-refused) |

**To change the bundle or the pins**, send one replace (`PUT`) that carries the whole `tls` object and the
credential. Leave out `tls.ca_certificates`: it is only in the read. A change to either the bundle or the
pins needs the credential in the same call (`400` `credential_required` otherwise), and drops a staged next
credential: stage it again afterwards. So add the vendor's next key to the pins before the vendor uses it,
while you hold the credential, not during the outage. A change of the floor alone needs neither. The same
certificates in another order, or one of them twice, count as a change of the bundle (the pins are sorted, so
their order does not). Requests that were waiting are tried again at
their next due time with the new settings, so a repair needs no other action. A request that ended `expired`
meanwhile is submitted again with a new caller key. A send that is on the wire when the replace commits
finishes on the settings it started with.

**A rotation without refusals.** Ask the vendor for the new certificate before it goes live. Add its pin
beside the current one in one replace, wait for the vendor to switch, then remove the old pin in another.
With one pin and no spare, a renewal that changes the key refuses every send until you replace the pin.
The same holds for a CA: put the old and the new root in one bundle and replace it, wait for the vendor to
switch, then replace the bundle with the new root alone. Each of the two steps needs the credential.

**Set up and check a bundle.** Run these from the Yuzu server's network position: another network can reach
a different server. They were tried with OpenSSL 3 on certificates made for the purpose; the output words
differ between versions.

1. Get the root. The chain a server sends normally leaves its root out: `openssl s_client -connect HOST:443
   -servername HOST -showcerts </dev/null` lists the server's certificate and its intermediates. Take the
   root from the vendor's published trust page, and check its fingerprint
   (`openssl x509 -in ca.pem -noout -subject -enddate -fingerprint -sha256`) against a second source.
   Look at the end date and at the key size (`openssl x509 -in ca.pem -noout -text | grep Public-Key`).
2. Verify before you save: `openssl s_client -connect HOST:443 -servername HOST -CAfile ca.pem
   -verify_return_error -verify_hostname HOST </dev/null 2>&1 | grep -E 'Verification|Verify return'`
   must say `Verification: OK` and `Verify return code: 0 (ok)`. For a bundle of several roots, put them all
   in `ca.pem`. Yuzu accepts some bundles that this test refuses (below), so a bundle that is saved is not
   a bundle that works.
3. Create or replace the connection with `tls.ca_pem` (the pin steps are in the
   [user manual](user-manual/outbound-connections.md#tls-trust-settings)).
4. Confirm after saving. Read the connection and compare each `ca_certificates[].sha256` with the hex digits of
   `openssl x509 -in ca.pem -outform DER | openssl dgst -sha256 -hex`, and look at `not_after`. That command
   reads only the first certificate of a file, so give it each root of a bundle in a file of its own. Then send one
   request through the connection: it must be delivered, and `retry_wait` with `not_sent` and a growing attempts count
   means the settings refuse the vendor.

A bundle is accepted when it holds only certificate authority certificates, whatever else is true of them, so
these are saved and then refuse every send: an intermediate certificate alone (the chain must end in a
self-signed root), an expired root (expiry is not judged when a bundle is saved), and a root whose key
OpenSSL finds too weak (a 1024-bit RSA key, for one). A certificate that
OpenSSL does not treat as a certificate authority is refused when you save it, a server's own self-signed
certificate included: one marked `CA:FALSE`, or a version 3 certificate with neither `CA:TRUE` nor the
`keyCertSign` key usage. A pin is exactly the Base64 text of the key's SHA-256, 44 characters
ending in `=`: not the `sha256//` form of curl and not hex.

**What you see.**

- The request list shows `retry_wait` with `not_sent`, and the attempts count grows.
- With a pin that matches none, the server log carries a fixed warning with the connection's host for each
  address tried; with settings that cannot be applied it carries one. No certificate text, pin or error text is logged. A refusal by the
  chain, the host name or the floor logs only the ordinary line for a send that was not sent, so read the
  connection and test the vendor (above) to tell the causes apart.
- The refusals count toward the connection's circuit breaker, as for any TLS failure: five in a row open
  it for 30 seconds (see [When a connection's breaker is open](#when-a-connections-breaker-is-open)). Settings
  that cannot be applied count for nothing.
- For `oauth2_client_credentials`, a refusal at the token endpoint is a `token_unavailable` hold (see
  [the token endpoint](#the-token-endpoint-refuses-or-is-down)). The token endpoint at the connection's own
  host and port uses the same settings; at another host or port it uses the version floor only, so a bundle
  or a pin does not protect the client secret there, and a token endpoint whose chain ends only in the
  connection's bundle stays `token_unavailable` at another host or port.
- A direct database edit of the bundle or the pins of a connection that has a credential is refused
  `credential_mismatch` on the next send. That is a denial: each request the sender claims ends `dead` and
  needs a `replay`. Pause the connection first to hold them, then see [Before you send the credential
  again](#before-you-send-the-credential-again). With scheme `none` the edit is not detected.

**Limits, and what to check on a schedule.**

- Nothing warns before a certificate in a bundle expires: no metric, alert, log line or audit row. Once the
  root has expired every send is refused, the queue fills with `retry_wait` requests, and the alert
  for it is `YuzuOutboundRequestExpiredUnsent` when they reach their expiry, 24 hours later by default
  (`YuzuOutboundQueueNearCap` fires sooner if they fill the queue). Read each
  connection that has a bundle on a schedule (monthly, and well before a renewal) and look at the earliest
  `tls.ca_certificates[].not_after`.
- A pin is the key of the server's own certificate. It does not replace a revocation check, and none is
  made: a revoked certificate with the pinned key is accepted.
- The settings narrow what the connection accepts, except that a bundle replaces the system trust store, so
  a server that the system store would refuse is accepted if the bundle trusts it. Keep the bundle to the
  root the vendor needs.

### Before you send the credential again

A sealed credential is bound to the connection's host, port, path prefix, key header, token endpoint and, when
it has either, its CA bundle and pins. When one of them was changed outside the API, the credential is refused
(`credential_mismatch` on a send, `current_unusable` on a stage, `next_unusable` on a promote or a test), and
the way out is a replace with the credential. **That replace seals the credential to the `tls` you send. A
bundle or a pin that someone else set sends it to a server of their choosing.** So check the CA bundle and
the pins, as well as the host and the token endpoint, before you send the credential again, and never copy
`tls` from the row in doubt. In this order:

1. **Pause the connection.** A paused connection holds its requests; an unpaused one ends each request it
   claims `dead`, and each needs a `replay` afterwards. The pause writes an `outbound.connection.pause` audit row
   whose detail carries the stored settings as `tls=ca:<n>,pins:<n>,min:<v>,trust:<16 hex digits>`. A pause
   answered `503` may not have happened. Read the connection and see `paused` true before step 2 and again before
   step 4: a colleague's resume does not move the `revision`, so nothing else tells you.
2. **Compare** that `trust:` value with the one in the `tls=` of the last `success` row of
   `outbound.connection.create` or `outbound.connection.update` for the same `target_id`. `trust:` is a digest
   of the bundle and the pins. If they differ, the settings in the row are not the ones that were written, and `ca:` and
   `pins:` can show how (after a [repair](#a-connections-tls-settings-cannot-be-read) it means that the settings you
   put back are not the ones the credential was sealed with). If they
   agree, the bundle and the pins are as they were written, and the cause is another field. The floor
   (`min:`) is not in `trust:`, so compare it by eye, and so are the client certificate, its dates and the key name
   (`client_cert:`, `client_cert_not_after:`, `client_key:`): compare those by eye too. The comparison is only as good as the audit rows: whoever
   can edit the database can edit them, and a row that was not stored (`Sec-Audit-Failed`) or has
   passed audit retention cannot be compared.
3. **Take `tls` from a trusted source:** the vendor's published root, your own record of the pins, or the
   change record that set them. Not from the connection's current row and not from its read.
4. **Replace** the connection with that `tls` and the credential. The success row of the replace carries the
   new `tls=` and, as `tls_before=`, the value that was in the row.
5. **Resume** the connection. Replay what ended `dead`.

### A connection's TLS settings cannot be read

A row of `connection_tls` that is not in the form the server writes (a bundle that does not equal its canonical
text, a pin list that is not canonical, or settings that fail the write rules) is a failed read, never an
empty answer. A client certificate chain is the exception to the last part: a chain that is in canonical form
but that the write rules refuse (key type or size, client use, order or signature) is read by its form, the
connection is listed and described, and only that connection's loads are held, with the log cause
`unsupported`. A chain that is not in canonical form is a failed read. It comes from a direct database edit (line ends changed in a bundle, for one) or, rarely, from a
TLS library whose view of a stored certificate changed.

What you see:

- The server log has one ERROR line per read, `outbound_connection_store: connection <id> has an unreadable
  TLS row`, and `yuzu_server_outbound_connection_read_degrade_total{reason="query_error"}` rises.
- `GET /api/v1/outbound/connections` and `.../health` fail with `503` (the MCP list and health tools fail
  too) for **every** connection, because they read all of them in one statement.
- Requests of this connection are held as `store_unavailable`; other connections send as usual.
- `GET`, `PUT`, `DELETE` and pause of this connection fail too, and so does a replace, because each reads the
  connection first. A replace with a corrected bundle cannot repair it.
- No alert watches for this. The first one is `YuzuOutboundRequestExpiredUnsent`, when the held requests
  expire.

**Repair: put known-good settings back, in canonical form.** Never only delete the row from `connection_tls`:
the connection would then read as having no settings. Its sealed credential is bound to the old digest, so
every send is refused `credential_mismatch`, and a replace with the credential, which is then allowed to leave
out `tls`, would seal the credential to the system trust store with no pins.

1. Create a temporary connection with `POST /api/v1/outbound/connections`: scheme `none`, no allowed
   definitions (so nothing can be sent through it), a new slug, the same host as the broken connection, and
   `tls` set to the settings you know to be right (from a trusted source, as above). If the broken connection
   has a client certificate, include `client_cert_pem` and `client_key` too: the five columns copied in step 3
   hold them, and a temporary connection without them would copy an empty pair over the broken row and drop
   the client certificate.
2. Read it and check that its `tls` is what you meant. The server has put it in canonical form. Its
   `outbound.connection.create` audit row carries the `trust:` value of these settings: compare it, and
   `min:`, `client_cert:` and `client_key:` by eye, with the last `success` create or update row of the broken connection. If they agree, these are
   the settings the credential was sealed with.
3. As the database administrator, in one transaction, keep a copy of the broken row, pause the connection and
   copy the five settings columns onto it. The pause comes first because the held requests are tried again as
   soon as the row can be read. Run the statements one at a time: the `SELECT` must show the settings that cannot
   be read (note its `paused`), and each `UPDATE` must report one row. If not, run `ROLLBACK;` in place of
   `COMMIT;`:

   ```sql
   BEGIN;
   SELECT c.paused, t.* FROM outbound_connection_store.connection_tls AS t
     JOIN outbound_connection_store.connection AS c ON c.id = t.connection_id
    WHERE c.slug = '<broken slug>';
   UPDATE outbound_connection_store.connection SET paused = true WHERE slug = '<broken slug>';
   UPDATE outbound_connection_store.connection_tls AS broken
      SET ca_pem = good.ca_pem, spki_pins = good.spki_pins, min_version = good.min_version,
          client_cert_pem = good.client_cert_pem, client_key = good.client_key
     FROM outbound_connection_store.connection_tls AS good,
          outbound_connection_store.connection AS b,
          outbound_connection_store.connection AS g
    WHERE broken.connection_id = b.id AND b.slug = '<broken slug>'
      AND good.connection_id = g.id AND g.slug = '<temporary slug>';
   COMMIT;
   ```

4. Read the broken connection: it is paused, and its `tls` is that of the temporary one. If the values of
   step 2 agreed, go on. If they did not, or could not be compared, replace the connection with this `tls` and
   the credential, as in [Before you send the credential again](#before-you-send-the-credential-again).
5. Resume the connection, unless it was paused before the repair for a reason that still holds. Then send
   one request through it and see it delivered. Replay what ended `dead`.
6. Delete the temporary connection (`DELETE`); its settings row goes with it.

A direct database change leaves no audit row. Put in the change record who did it and when, the ids of both
connections, the row you kept and the `trust:` values; the create and delete rows of the temporary connection
are the audit rows that go with it.

## A client key or certificate is held or refused

This applies to a connection whose [TLS settings](outbound-connections.md#tls-trust-settings) name a client
certificate (`tls.client_cert_pem` and `tls.client_key`). The key is a file that you put in the folder
`outbound-client-keys` inside the server's CA folder (`--ca-dir`; the default CA folder when the flag is not given), on every server that can send: Yuzu never creates,
writes or deletes anything there. Read the rules in [the client certificate and key
file](outbound-connections.md#client-certificate-and-key-file) first.

**Only the server that leads sends.** The gauge `yuzu_server_leader_is_leader` is 1 on it. If the leader lacks
the key file, or cannot use it, every request of that connection is held. If another server lacks it, nothing
shows until that server takes over, and then the holds start. A successful create or replace checks the key
only on the server that answered it, so it says nothing about the leader or the others. Compare the files on
every server before you decide that the fault is the connection's.

**The key folder belongs on local disk.** A read that a stalled disk or share does not answer is given up after 5
seconds, the requests that need the key are held, and every other load is refused at once until the read
returns. One read is outstanding at a time on a server, so while a read is stalled every connection with a
client certificate is held and connections without one are not affected. The server log has one warning for
each such load: `outbound_client_identity: key <name> unavailable: timeout` (search the log for `unavailable:
timeout`). To recover:

1. Find out whether the disk or share answers. `stat` or `ls` on the folder can hang too, so run them with a
   time limit, for example `timeout -s KILL 10 stat <folder>`; a command that is killed at the limit, or that does
   not come back at all, shows that the folder is not answering.
2. Bring the disk or share back (remount it, repair the network path or move the folder to local disk).
3. When the stalled read returns, nothing else is needed on the server: the slot is free, the next load reads
   the file again, and the held requests are tried again within a minute. A result that arrives late is
   dropped. Send one request through each connection that names a client certificate and see it delivered. If the old
   disk or share never answers (you moved the folder away from it, for one), the stalled read does not return and
   every load stays refused as `timeout`: restart the server.
4. A restart of the server does not wait for the stalled read, because nothing joins it. A thread blocked in
   the kernel on a hard-mounted share cannot be interrupted, so the operating system, not Yuzu, may keep the
   process from ending until the share answers; a restart can therefore also hang while the share is stuck. If the
   process does not end, the share has to answer or the host has to be restarted.

**A hold is not a send.** The two holds below stop a request before the audit row that announces a send. A
request that is sent for the first time, or tried again after a result that was not sent, goes nowhere: no
byte reaches the vendor, no `attempt` row is written, and nothing is ambiguous. It stays
`retry_wait`, is tried again every 60 seconds and ends `expired` at its own expiry (24 hours by default) if the
cause stays. You do not `resolve` it, and there is no duplicate risk. The sender reads the key file for every
attempt, so a repair needs no restart.

**A request that was already unclear is different.** The automatic check of an unclear class C send is a read
that needs the same key, and it is held instead. The request stays `needs_resolution`, its earlier send may have
taken effect, and the check is tried again every 60 seconds. When the check's deadline passes the request
ends `probe_timed_out` and waits for you: repair the cause, then judge it as in [a request waits for its
check](#a-request-waits-for-its-check). The duplicate look of a delivered request is put off by at least 15
minutes, not 60 seconds, and the request stays `delivered`.

| Hold | What it means | What to do |
|---|---|---|
| `client_key_unavailable` | the leader could not use the key file `<client_key>.key`: it is missing, the folder or the file is unsafe, it is too large (over 1 MiB), unreadable, not read within 5 seconds (`timeout`: see "The key folder belongs on local disk" above), protected by a passphrase, not a supported key, or does not match the first certificate of `client_cert_pem`; or the TLS library will not use the pair; or a stored certificate chain is one that the write rules refuse | Read the connection and note `tls.client_key`. On **the server that leads** check: the file is there under that exact name; `stat -c '%U %a %h'` on it prints the account the server runs as, a mode with no permission for group or others (`600` or `400` is usual), and `1` (a backup made with `cp -al` gives a second link, and the file is then `unsafe`: remove the extra link); it is a regular file and not a link; the folder is owned by that account or by root, no one else can write to it, and that account can list and enter it (for example mode `755` when root owns it); the key has no passphrase; its public key is that of the certificate (`openssl pkey -in <file> -pubout \| openssl sha256` equals `openssl x509 -in cert.pem -noout -pubkey \| openssl sha256`); and the key itself is sound: `openssl pkey -in <file> -check -noout` prints `Key is valid`. A key whose public part is intact but whose private part is damaged passes the comparison and fails this check (it prints `Key is invalid` and exits with a nonzero status). A container secret mount that is a link, or is group-readable, or has another owner is refused: copy the file with `install -m 0600 -o <account>`. Never overwrite a key file in place under a certificate that names the old key. The server log has one warning for each failed load, with the key's name and one fixed cause word (`missing`, `unsafe`, `too_large`, `unreadable`, `not_a_key`, `mismatch`, `unsupported`, `expired`, `timeout` or `unusable`); no path and no library text. A chain with an intermediate whose RSA key is under 2048 bits reads `unusable`: ask the vendor or the issuer for a chain that the TLS library accepts. A chain in which a certificate that is not self-signed carries a SHA-1 or MD5 signature is refused at the write as `400` `bad_body` naming `tls.client_cert_pem`; a stored one reads `unsupported` |
| `client_certificate_expired` | the time of the attempt is outside the validity of our own certificate: it has expired, or it is not yet valid. This is judged before the key file is opened | Read the connection: `tls.client_certificate.not_after` (and `not_before`). Replace the connection with a valid certificate, with its key named as in the rotation steps below; the replace needs no credential. A certificate that is not yet valid holds until its start time. The server log has one warning for each such hold, with the key's name and the cause word `expired` |

Where to look: `yuzu_server_outbound_authorization_refused_total{reason="client_key_unavailable"}` and
`{reason="client_certificate_expired"}` count the holds, and the audit log has the held row of
`outbound.request.authorization_revoked`, at most one per connection and reason every 5 minutes. The alert
`YuzuOutboundClientKeyHeld` fires when either counter rose in the last 10 minutes. A held send or a held check
of an unclear send is counted and is tried again every minute, so the counter keeps rising while requests of
the connection are queued and the fault lasts. A duplicate look, a test of a staged credential and a create or
replace are not counted, and a paused or idle connection produces nothing, so a quiet alert does not show
that the fault is repaired: send one request through the connection and see it delivered. For an `oauth2_client_credentials`
connection whose token endpoint is at the connection's own host and port, a token call that cannot load the key gives
the same two holds, and writes no `outbound.request.token_fetch` row and sets no wait for the connection. A
token endpoint at another host or port is called without the client certificate. If the vendor's token
endpoint at the connection's own host refuses our certificate, the token call fails as a TLS failure and shows
as `token_unavailable` (see [the token endpoint refuses or is down](#the-token-endpoint-refuses-or-is-down)),
not as one of these holds: check what the vendor registered for our certificate.

**A create or a replace is refused `400` `bad_client_key`.** The server that took the call could not use the
pair. The text says either that the client certificate is out of date (it has expired or is not yet valid) or
that "the client key cannot be used: it is missing, unsafe, protected by a passphrase, not a supported key, not
the key of the certificate, not usable by the TLS library with this certificate, or not read in time". Nothing
was stored. The server that answered logs the cause word as a warning: `outbound_client_identity: key <name>
unavailable: <cause>` (search the log for `outbound_client_identity: key`), with `<cause>` one of the words
listed above. Check the same things as above on that server, and note that every server that can send needs
the file too.

**Every replace that names a certificate needs a pair that loads.** A connection whose certificate has expired
cannot be edited by a replace until the replace carries a valid pair, whatever else you meant to change. Pause,
resume and delete do not load the pair and work. Deleting a connection leaves its key file on disk: remove it
yourself.

**The vendor refuses our certificate.** The certificate and the key are always put on the connection. The
vendor receives the certificate only when it asks for one and accepts its key type and signature type. If it
does not ask, or accepts neither, the request is sent without a certificate and nothing in Yuzu reports that:
the vendor's own answer is then the only sign. What happens when the vendor refuses depends on the TLS version
and on whether the request only reads.

- Under **TLS 1.2** a vendor that asks for the certificate during the first handshake refuses before any
  request byte is written: a mutation is `retry_wait` with `not_sent` and is tried again at the backoff, with
  no cap on attempts, until it is delivered or expires. No `resolve` is needed. A vendor that asks later, by
  renegotiating, can refuse after the request was sent, and that send is unclear, as under TLS 1.3. Under
  TLS 1.2 our certificate (not the key) can be read on the network path; `min_version` `"1.3"` hides it.
- Under **TLS 1.3** the refusal arrives after our side of the handshake has finished, when the request may
  have been written. The sender cannot say a mutation was not sent: it is `needs_resolution` with
  `ambiguous_send`. A class C request has its check; any other waits for you, so decide it as in [How to
  decide](#how-to-decide-delivered-or-not-delivered), and nothing is sent again automatically. Repair the cause
  first, or every request will end the same way.
- A request that only reads is `retry_wait` with `read_failed` under both versions and is tried again at the
  backoff. No `resolve` is needed.

The checks before a send remove the common causes of a refusal (an expired certificate, a missing key, a key
that does not match, a pair the TLS library will not use). What remains is on the vendor's side: it does not
know our certificate or the CA that issued it, it has withdrawn it, or it expects another chain. Compare
`tls.client_certificate.sha256` with what the vendor registered, and check that `client_cert_pem` holds our
certificate first and then the intermediates the vendor needs.

**When a vendor withdraws our certificate, pause first.** Under TLS 1.3 each mutation that the vendor refuses
is unclear, and each is followed by a check or a decision of yours; with a full queue, that is many. Pause the
connection before you repair, so that nothing more is sent into the refusal, then replace the certificate (or
settle with the vendor), check one request through, and resume. Decide the requests that are already unclear as in
[How to decide](#how-to-decide-delivered-or-not-delivered).

**Rotation without refusals.** Never overwrite a key file in place: the certificate would stop matching and
every request would hold. Use a new name.

1. Ask the vendor to accept the old and the new certificate for the time of the change.
2. Put the new key in `outbound-client-keys` under a new name on **every** server that can send, with the
   owner and mode above, and check it with `stat` and `openssl pkey -in <file> -check -noout`.
3. Send one replace that states the whole `tls` object with the new `client_cert_pem` and `client_key`. It
   needs no credential and keeps a staged one. A `400` `bad_client_key` means the server that took the call
   cannot use the pair.
4. Sends that are already on the wire finish on the old pair; the next attempt uses the new one. Send one
   request through the connection and see it delivered.
5. After the vendor has stopped using the old certificate, delete the old key file from every server. A file
   deleted before then holds a request that read the old row for about 60 seconds, after which it goes out on the
   new pair.

**Evidence to keep.** Yuzu writes nothing when a key file is placed, rotated or removed, so keep your own
record for each: the key's name, who did it and when, which servers, the owner and mode you set (the output of
`stat -c '%U %a %h'` on each), the SHA-256 of the certificate (`tls.client_certificate.sha256`, also in the
`client_cert:` part of the audit detail of the create or replace), and, for a retired key, the date it was deleted
from each server. A key that you removed may be in a backup of the CA folder: say how long those backups
are kept, and treat the key as exposed for that time.

**After a restore of the CA folder.** A copy that does not keep owner and mode (a plain `cp` or `rsync` without
`-a`, or a restore as another account) makes every key file `unsafe`. Check each server that can send: the folder
`outbound-client-keys` and each `<name>.key` in it with `stat -c '%U %a %h'`, then send one request through each
connection that names a client certificate. A restore can also bring back a key you retired.

**Expiry.** Nothing warns before our client certificate expires: no metric, alert, log line or audit row. Read
each connection that has one on a schedule and look at `tls.client_certificate.not_after` (the MCP reads show
it as `tls.client_certificate_not_after`). Only our own certificate's dates are judged by Yuzu, not those of
the intermediates in the chain. When the date passes, the holds start and `YuzuOutboundClientKeyHeld` fires.

**What the key is, and is not.** The key is a plain PEM file protected by its owner and mode and by the
disk and backup controls you apply to the CA folder. Yuzu supports no hardware key or vault, never sends a key
over the API, and does not encrypt the file.

## A destination is refused

Every call to a connection's destination (a send, a token request, the test of a staged credential, the
check of a class C request and the duplicate look of a delivered one) judges every address the host name resolves to. A destination that is not a
public address, or that is one of this server's own addresses, is refused. Nothing is sent, so there is no
duplicate risk. What each call shows:

- A send: the request returns to `retry_wait` with the reason `not_sent`, is tried again after a backoff, and
  ends `expired` at its own expiry (24 hours by default) if the cause stays. There is nothing to `resolve`.
- A token request, when the token host is refused: the token call counts as `unavailable` in
  `yuzu_server_outbound_token_fetches_total`, and the request waits with the hold `token_unavailable` (see
  [the token endpoint section](#the-token-endpoint-refuses-or-is-down)). There is nothing to `resolve`.
- A credential test, when the token host is refused: the result is `unavailable`. It is not tried again:
  repeat the test once the cause is fixed.
- A check of a class C request: the check uses the same transport, so it is not sent. It is tried again
  until its deadline (the pack's settle delay plus one hour after the unclear send). If the cause stays
  until then, the check ends and the request waits for an operator: see
  [a request waits for its check](#a-request-waits-for-its-check). This is the one case here where a
  request waits for you.
- The duplicate look of a delivered request: nothing is read and no duplicate is found or ruled out. The look
  is put off by at least 15 minutes and tried again until seven days after the delivery, when it ends as
  `not_checked`. Each try writes one `attempted` row of `outbound.request.duplicate_check`. The request stays
  `delivered`.

The server log has one warning for each host in five minutes, in the form `destination refused (<class>);
nothing was sent`. It names the host as the log shows it, never an address. The class tells the cause:

| Class in the log | What it means |
|---|---|
| `own-address` | the host is, or resolves to, a public address of this server: an address of one of its network interfaces, a numeric listen address, or an IPv6 address that holds one. An address of this server that is not public is logged as its own class, for example `private` |
| `cloud-metadata` | the host is, or resolves to, a cloud metadata address other than `169.254.169.254`, which is logged as `link-local` in all its forms |
| `loopback`, `private`, `carrier-grade-nat`, `unique-local`, `link-local`, `non-global`, `unspecified`, `multicast`, `reserved` | the host is, or resolves to, an address that is not public |

What to do:

1. Resolve the name from the server host, with the resolver the server uses, and compare the answer with the class in the log. A vendor name that resolves to this server or to a proxy on it is refused as `own-address` when that address is public, and as the class of the address when it is not: the vendor name must resolve to the vendor's public address from the server. A name that answers an internal address for the server only (split-horizon DNS, a hosts file entry) is refused as the class of that address.
2. Fix the name resolution, or replace the connection with the host the vendor publishes. A replace that changes the host or the token host needs the credential again.
3. Nothing needs resetting: the next send judges the addresses again.

There is no switch and no way to approve a private network or a proxy. A vendor that can be reached only through
a private address or a proxy cannot be used.

## This server's own addresses cannot be read

Every call to a connection's destination first checks that the destination is not this server itself. The
server's own addresses are every unicast address of every local network interface, which it reads for each
call, and each listen option (`--listen`, `--management`, `--web-address`, `--gateway-upstream`) whose host is
a numeric address that is not the all-zero address. No name is looked up: a listen name adds nothing. The
server reads them once for each call, after the destination has passed its class checks. If the interfaces
cannot be read, or the read gives no address, it sends nothing. The cause is always the interface read.

What you see:

- A send: the request returns to `retry_wait` with the reason `not_sent`. The server log has one warning for
  each host in five minutes: "this server's network interfaces could not be read", and the line for the
  send reads `outcome not_sent reason destination_resolver_busy`. The vendor was not contacted, so there is no
  duplicate risk and nothing to resolve. The next try waits the usual backoff, which can reach 15 minutes,
  so a send can start up to 15 minutes after the cause is fixed. The request ends `expired` at its own
  expiry (24 hours by default) if the cause stays.
- A token request: the request waits as for `token_unavailable` (see above), and the token call counts as
  `unavailable` in `yuzu_server_outbound_token_fetches_total`.
- A credential test: the result is `unavailable`. It is not tried again: repeat the test.
- A write of a connection (create, or a replace that changes the host or the token host): `503` with `reason`
  `own_addresses_unavailable` and the text "this server's own addresses could not be determined", with
  `retry_after_ms` 5000. The write stores nothing and writes one `failure` audit row, and the log has one
  warning for the connection in five minutes, that this server's network interfaces could not be read. Repeat the call.
- A check of a class C request: the check is sent through the same transport, so it is not sent. It ends at
  its deadline (the pack's settle delay plus one hour after the unclear send) with `probe_timed_out`, and the
  request then waits for an operator: see [a request waits for its check](#a-request-waits-for-its-check).
- The duplicate look of a delivered request: nothing is read and no duplicate is found or ruled out. The look
  is put off by at least 15 minutes and tried again until seven days after the delivery, when it ends as
  `not_checked`. Each try writes one `attempted` row of `outbound.request.duplicate_check`. The request stays
  `delivered`.
- The circuit breaker does not count any of these, so it does not open for this cause.
- CRL source registration uses the same reader and answers a retryable `503` (see the [server
  administration manual](user-manual/server-admin.md#registering-a-crl-source)).

No shipped alert names this cause. The signs are the log warning above, requests in `retry_wait` whose
attempts grow while the vendor is up, and, for CRL source registration, the counter
`yuzu_server_revocation_source_degrade_total{reason="own_addresses_unavailable"}`.

What to do:

1. Find the cause on the server host. A restricted container or sandbox that does not let the process list
   its network interfaces is the usual one, as is a host whose interfaces hold no address.
2. Fix it. Nothing needs resetting. The next call reads the addresses again.

Limits. The check knows every unicast address of every local network interface and each numeric listen
address. An address the kernel accepts only through a local route is known only if it is a numeric listen
address. A listen name whose address is on no interface is not known; give the numeric address instead. The
check does not know a translated public address, a load balancer in front of the server, the container host,
another Yuzu server in a highly available deployment, the database or the gateway. A NAT64 prefix that was not
declared with `--oidc-nat64-prefix` is not recognised either.

## A vendor secret is to be changed

Change a connection's secret with a staged credential, not a replace. When the vendor accepts both secrets,
no send fails; a send that races the promote waits 60 seconds. The calls are in the
[user manual](user-manual/outbound-connections.md#rotating-a-credential) and the rules in
[outbound connections](outbound-connections.md#credential-rotation). Steps:

1. Create the new secret at the vendor and leave the old one valid. Read the connection and note
   `revision` and `next_revision`.
2. **Stage** the new secret. No send changes. If you stage the wrong one, stage again or **discard** it.
3. **Test** it if you want to (optional, `oauth2_client_credentials` only; see [Testing the staged
   credential](user-manual/outbound-connections.md#testing-the-staged-credential)). The answer is `200` with a
   `result` and a `status_class`; a promote needs no pass.
4. Make sure that the secret you staged is the new one: a test also passes when it is the one already in use, and
   Yuzu never shows a secret. Compare the value you sent in the stage with the new one in the vendor's console or
   your vault (a vendor's sign-in log may name the secret a test used). If you are not sure, stage again. Then
   **promote** once the vendor accepts both secrets, with the `next_revision` the stage reply carries. A send
   on the wire finishes on the old secret; the next send uses the new one. A send that read the connection
   just before the promote is held for 60 seconds (`connection_changed`), not failed, and goes out on the new
   secret.
5. Watch the first sends: `yuzu_server_outbound_retries_total{reason="auth_failed"}` and the connection's
   requests. Only when they succeed, revoke the old secret at the vendor.
   After the revoke, sends can keep working for a while on a token the vendor already issued, so a send that
   works just after it proves nothing. Promote before you revoke.

What to expect and what to do when it goes wrong:

| Situation | What happens | Do |
|---|---|---|
| The vendor allows one secret at a time | the old secret stops when the new one is made, so a send before the promote is refused `401`; the connection and its requests are held for up to 15 minutes, and a promote releases neither | pause the connection and wait until its `sending` count is 0, stage, change the secret at the vendor, test it if you want to (it works while the connection is paused and sends no request), check that the value you staged is the new secret (step 4 above), promote, then resume. A paused connection's requests are held and tried again every 60 seconds with no send; a request still ends `expired` at its own expiry, and a new submit is refused `409`. A hold already in place is not released by the pause |
| The vendor already refused the old secret before the promote (no overlap) | requests that met the `401`, and those queued behind them, keep retry times up to 15 minutes out, and the leader holds the connection for as long; a promote releases neither | wait for the time to pass, or cancel a request that must not wait. A request still ends `expired` at its own expiry |
| A send that was on the wire at the promote is refused `401` | the vendor can refuse the old secret on a send that left before the promote; the hold above follows, although the new credential works. A token call refused for the old client secret (`token_refused`) holds the same way | wait, or cancel what must not wait |
| The wrong secret was promoted | the vendor's `401` holds the connection and its requests 15 minutes at a time | stage the right secret and promote it; requests held meanwhile follow the row above |
| The secret leaked | the old secret is still valid at the vendor until you revoke it | in this order: stage the new one, compare the value you sent with the new one in the vendor's console or your vault, promote, then revoke the old one at the vendor straight away. Do not wait for the first sends. For a vendor that allows one secret at a time, use the pause steps of the first row. A send on the wire at that moment can meet a `401` and be held up to 15 minutes. If the leaked secret is the staged one, discard it, then stage a new one. Tokens already issued may stay valid. The old sealed value stays in dead row versions, the write-ahead log and backups |
| A test answers `result` `ok` | the token endpoint issued a token the sender would accept for this client id and secret | `ok` covers the sign-in only. It does not show that the resource API accepts the token, that the client has the permissions or sees the records, or that the connection's other settings let a send go out: promote, then watch the first sends. The vendor keeps the test token valid until it expires |
| A test answers `refused` (`status_class` `4xx`) | the token endpoint refused this client id and secret, or the vendor's policy refuses the client | check the client id, the secret, the client authentication style (`basic` or `form`), the scope and the extra fields on the connection and at the vendor, then stage again. A vendor can refuse a new secret until it has spread it: wait and test again before you stage another. A wrong secret is a failed login at the vendor: repeated tests can trip a lockout that also hits live sends, so the limits (one per connection per 60 seconds) stand. Do not promote it |
| A test answers `unavailable` (`status_class` `5xx` or `none`, a `4xx` of `408`, `425` or `429`, a `2xx` that came encoded, or any class when the answer was cut short or over 1 MiB) | the endpoint was unreachable or slow, the destination was refused at call time, this server's own addresses could not be read, the endpoint said to try later, or its answer was encoded, cut short or over the transport's 1 MiB body cap | check the endpoint, the token host, port and path, then test again after the minute. This says nothing about the secret. The reply does not say which cause it was: when `status_class` is `none`, the server's info log has one line, `OutboundTransport: send to <host>: outcome ... reason ...`, with the transport's outcome and reason. Treat a `4xx` here as a possible throttle; the vendor's sign-in log shows which it was. After a `429`, wait for the vendor's own time before you test again; the reply shows only the class, and a test inside the vendor's wait can extend the throttle |
| A test answers `invalid_response` | the endpoint answered with a status the other results do not cover (a redirect, which is never followed, or a `2xx` other than `200`), or with a `200` whose body is not a token the sender accepts. A vendor that answers `200` with an error body for a refused secret reads this way too | check that the token host, port and path name the token endpoint, and the client id, the secret and the client authentication style |
| `429 test_too_soon` or `503 test_busy` on a test | this connection was tested in the last 60 seconds or is being tested; or two tests are running in the server | wait for the time in `Retry-After`: the time left of the minute once the earlier call has started, and 10 seconds before that or for `test_busy`. A restart clears the limits |
| `503 test_failed` on a test | an unexpected error ended the test. Nothing stored changed | wait 60 seconds (`Retry-After: 60`), because the call may have been made and the minute may be used, then test again. The server log has one warning line for it with the connection id and no error text, and the audit log has a `failure` row with `reason=test_failed` |
| The reply of a test did not arrive | the call may have been made | find the `outbound.connection.credential.test` rows of this test in the audit log: match the time and the `next_revision` you sent in the `attempted` row, because the last rows can belong to an earlier test. With auditing on, no such `attempted` row means that no call was made. The outcome row with the same `cid` holds the answer in `test_result` and `status_class`, or a `reason=` when the test gave no result. An `attempted` row alone means that the result is not recorded: treat the minute as used, wait for it to pass and test again |
| `409 test_not_supported` on a test | the connection's scheme is not `oauth2_client_credentials` | there is no token endpoint to ask; promote a staged credential of such a connection without a test |
| The vendor cancels earlier tokens when it issues one, and you tested | the next live send meets a `401`: it is tried again after about a second with a new token if a pack rule declares that `401` as `auth_failed` and the sender's token had been accepted before; otherwise the connection is held for up to 15 minutes | pause the connection, wait until its `sending` count is 0, test, then promote before you resume. Pausing alone does not avoid the `401`: the sender keeps a cached token, until it expires, while paused, and a resume without a promote still meets the `401` while that token is cached. Or accept that one send may be refused |
| `409 next_unusable` on a promote or a test | the staged credential is damaged, sealed for another destination, CA bundle or set of key pins, or fails the write rules (a scope, a token path or the value of an extra field that holds the staged secret, for example) | first rule out a KEK rotation this server did not see (two rows down): a discard drops a healthy staged credential. Then check the connection's host, token endpoint, CA bundle and key pins (the last two against a trusted source, before the credential is sent again: [how](#before-you-send-the-credential-again)), and stage it again or discard it; the current credential is untouched |
| `409 current_unusable` on a stage | the current credential is missing, does not open, or was sealed for another destination, CA bundle or set of key pins than the connection names; nothing was staged | first rule out a KEK rotation this server did not see (next row): a replace drops a healthy staged credential. Then check the host, the token endpoint, the CA bundle and the key pins (the last two against a trusted source, before the credential is sent again: [how](#before-you-send-the-credential-again)), and replace the connection with its credential (`PUT`). A stage does not repair a damaged current credential; a promote of a credential staged earlier does when the current one is missing or does not open |
| `409 next_unusable` or `current_unusable` for a healthy credential | another server did not see a KEK rotation (see below) | make sure that server's keys directory holds the new `secrets-kek-v<N>.key`, restart that server, then try again |
| `409 changed` | another call moved `revision` or `next_revision`, or a replace dropped the staged credential | read the connection and decide again. If your own promote's reply was lost and nothing else changed the connection, `has_next_credential` is `false` and `revision` is one higher than the one you sent: the promote was applied, do not repeat it |
| `503` | a KEK rotation or re-wrap is running (a test is not refused for this), or the store or the audit log is unavailable. A lost commit reply is also a `503` and an audit `failure` row for a change that may have been applied | read the connection first. The call was not applied if the number it moves (`next_revision`, and `revision` for a promote) is still the one you sent; then retry. A test moves no number and changes nothing stored: retry it |
| A request in `needs_resolution` | a promote does not send it again; `send_again` makes a new wire key and still asks for the duplicate-risk confirmation. While its check is open `send_again` is refused (`check_open`), and a check held by a pause ends at its own time limit, not as `expired` | resolve it as usual ([How to decide](#how-to-decide-delivered-or-not-delivered)) |

The reply of a stage, promote or discard holds the numbers that call committed. The reply of a test holds the
numbers it tested, a `result` and a `status_class`, and a test changes neither number. When another call changed
the connection first, or it could not be read back, it holds only `id`, `revision` and `next_revision`. The success row of the audit log
carries `new_revision` and `new_next_revision`, and a promote is linked to its stage by the stage's
`new_next_revision`, which is the promote's `next_revision`.

**After a KEK rotation,** first make sure that the keys directory of every other server that shares the
database holds the new `secrets-kek-v<N>.key` (a server that cannot find it does not start), then restart those
servers, before you create a connection, replace a credential, stage or promote.
A server loads its key versions when it starts. Until it is restarted: (a) a promote made on a server that knows
the new version seals the current credential under it, and this server cannot open it, so its sends are held
(`credential_unavailable`, tried again every minute); (b) a create, or a replace with a credential, made on this
server seals under the old version after the re-wrap finished, which keeps that version in use, while a stage or
promote on it is normally refused; (c) a stage on one server and a promote or a test
on the other can answer `next_unusable` for a healthy credential, and a stage can answer `current_unusable`;
staging again does not help until both agree. Its decrypt failure reads `kek_unresolvable`, as a missing key
file does too, so check first whether that server was restarted after the rotation.

The old secret is not kept in the connection row after a promote. Keep it in your own vault until the first
sends on the new one succeed: to go back, stage it and promote it. A discarded staged credential, and one
dropped by a replace, are gone from the row the same way. Dead row versions, the write-ahead log and
database backups hold the removed sealed value until they are removed and for as long as its key version
exists. After you restore a backup of the CA folder, also check the client key files, their owner and mode (see [A client key or certificate is held or refused](#a-client-key-or-certificate-is-held-or-refused)). After you restore a backup, check each connection's current credential with the vendor: a restore
to a point before a promote brings back the old secret, whose sends are refused `401` if the vendor has revoked it. Do not use a `revision`
or `next_revision` read before the restore: read the connection again.
Revoking a client secret at the vendor may not revoke the tokens the vendor already issued. No shipped definition
looks a record up; a lookup made after a credential change would not prove that a request was not applied if
an empty answer came back, because the new credential may belong to a vendor account that cannot see the first
account's records.

## Alerts and what to do

These alerts are shipped in `docs/prometheus/yuzu-alerts.yml` (the group `yuzu-outbound`) and fire
only when that rules file is loaded into Prometheus and an Alertmanager routes them; nothing in the
repository does either for you. Without the rules file, the metrics in
[metrics](user-manual/metrics.md) and the request list are the only signals. The thresholds are
starting points: change them in your copy of the file if your traffic differs.

A request that ends `dead` is not sent again by itself: read it, decide, and either replay it (see
[A `dead` request is to be sent again](#a-dead-request-is-to-be-sent-again)) or submit a new request with a new
caller key if it should still happen. Search the vendor for the record before
either, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first). If the `dead` request has an ordering key, replay or
cancel it first: a new request on the same key queues behind it ([A key is blocked](#a-key-is-blocked)). Every alert is a count or a gauge over all replicas of one
server job; none names a request, a connection or a submitter. Read the requests themselves for
the detail: `GET /api/v1/outbound/requests?state=<state>` (or `list_outbound_requests`), then
`GET /api/v1/outbound/requests/{id}`. The list holds every submitter's requests only for a reader
with `OutboundRequestAll:Read` (administrators hold it). Without it the list holds only your own
requests, and an empty list does not mean nothing happened.

| Alert | Severity | Fires when | Section |
|---|---|---|---|
| `YuzuOutboundRequestDead` | warning | a request ended `dead` in the last 15 minutes | [A request ended dead](#a-request-ended-dead) |
| `YuzuOutboundRequestExpiredUnsent` | warning | a request ended `expired` in the last 15 minutes | [A request ended dead](#a-request-ended-dead) |
| `YuzuOutboundNeedsResolution` | info | the number of requests held in `needs_resolution` for an operator (a request whose check is open and before its deadline is not counted) stayed between 1 and 99 for 30 minutes, and the oldest has not waited over 4 hours | [Requests waiting for an operator](#requests-waiting-for-an-operator) |
| `YuzuOutboundNeedsResolutionBacklog` | warning | 100 or more requests held in `needs_resolution` for an operator for 10 minutes | [Requests waiting for an operator](#requests-waiting-for-an-operator) |
| `YuzuOutboundNeedsResolutionOverdue` | critical | the oldest `needs_resolution` request held for an operator has waited over 4 hours (for 5 minutes) | [Requests waiting for an operator](#requests-waiting-for-an-operator) |
| `YuzuOutboundQueueNearCap` | critical | more than 8,000 requests held (80 percent of the global cap of 10,000) on one replica for 10 minutes | [The queue is filling](#the-queue-is-filling) |
| `YuzuOutboundSubmitsRefusedQueueFull` | warning | a submit was refused as `queue_full` in the last 10 minutes | [The queue is filling](#the-queue-is-filling) |
| `YuzuOutboundSenderStalled` | critical | work has been due for over 5 minutes and nothing was claimed in 5 minutes (for 5 minutes) | [The sender is not claiming](#the-sender-is-not-claiming) |
| `YuzuOutboundAuditOwed` | warning | the leader has owed an outcome audit row for 15 minutes | [The audit trail is behind](#the-audit-trail-is-behind) |
| `YuzuOutboundAuditOwedStale` | warning | the oldest owed outcome audit row (not being sent) is over 5 minutes old on the leader, for 5 minutes | [An owed audit row is holding retries](#an-owed-audit-row-is-holding-retries) |
| `YuzuOutboundCredentialRefused` | warning | a credential was refused or could not be opened in the last 30 minutes | [A credential was refused](#a-credential-was-refused) |
| `YuzuOutboundClientKeyHeld` | warning | requests were held as `client_key_unavailable` or `client_certificate_expired` in the last 10 minutes | [A client key or certificate is held or refused](#a-client-key-or-certificate-is-held-or-refused) |
| `YuzuOutboundRetentionPassFailed` | warning | a retention pass ended `error` in the last hour | [Retention is not deleting](#retention-is-not-deleting) |
| `YuzuOutboundRetentionDeclined` | info | a retention pass was declined by the clock guard or for want of a clock reading in the last 24 hours | [Retention is not deleting](#retention-is-not-deleting) |
| `YuzuOutboundRetentionPayloadsOverdue` | warning | ended requests still hold their variable values more than 31 days after they ended, for 6 hours | [Variable values are overdue](#variable-values-are-overdue) |
| `YuzuOutboundRetentionLockHeld` | warning | passes of one target ended `lock_held` at least five times in 6 hours, summed over replicas (with one blocked replica, nearly every hourly pass of that target on it) | [Retention is waiting on a locked row](#retention-is-waiting-on-a-locked-row) |
| `YuzuOutboundStoredPackMismatch` | warning | on one server, at least one shipped pack has no stored version equal to the server's copy, as found when that server started, for 5 minutes | [A stored pack differs from the server's copy](#a-stored-pack-differs-from-the-servers-copy) |

The counters behind the alerts that count events are created at 0 at start-up. An event in the
first scrape interval after a restart is therefore not seen by them; the alerts that read a gauge
(the `needs_resolution` ones, the queue depth, the audit debt, the due age, the overdue variable values and the stored pack mismatch) do not have that gap.

### A request ended dead

`YuzuOutboundRequestDead` and `YuzuOutboundRequestExpiredUnsent`.

- **Meaning.** A request ended `dead` (the vendor refused it, a throttle outlasted its life, its
  pack or definition changed, its submitter lost the right to send, or its credential was refused as sealed
  for other settings than the connection holds: [A credential was refused](#a-credential-was-refused)) or
  `expired` (it ran
  out of life before it was delivered: it was never sent, or it was tried without effect and was
  waiting for another try). Neither state is sent again by itself (an operator can replay a `dead` request) and no other alert reports the request
  itself: the action its submitter asked for did not happen through this request (if an operator used
  `send_again` on it, an earlier attempt may have taken effect).
- **Read.** `GET /api/v1/outbound/requests?state=dead` (or `state=expired`), with
  `OutboundRequestAll:Read` to see every submitter's. The reason is on the
  request. The alert does not split by reason; the request read is where the reason is. An `expired` request writes no audit row of its own when it
  ends (see [What the audit trail records](#what-the-audit-trail-records)).
- **Do.** Decide whether the action still matters. If it does, search the vendor for the
  record first, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first): Yuzu does not check
  that the vendor created nothing before it answered. If the record is there, do not send the
  work again. Otherwise fix the cause (a missing credential, a definition that is no longer allowed, a
  vendor that rejects the payload) and then `replay` a `dead` request when its cause did not depend on the payload, or submit a new request with a
  new caller key (for a `dead` request that has an ordering key, `cancel` it first: the new request
  would queue behind it). A request that expired usually means the sender could not
  send for its whole life: check [The sender is not claiming](#the-sender-is-not-claiming) and the
  connection (paused, held after a refused credential, refused by its TLS settings: see [A vendor's
  certificate is refused](#a-vendors-certificate-is-refused), whose first step reads the connection, or held
  for a client key or certificate: see [A client key or certificate is held or
  refused](#a-client-key-or-certificate-is-held-or-refused)). Before you submit again, look at the
  request's `generation` and `attempt_no`. If `generation` is above 1, an operator sent it again
  earlier. If that was a `send_again` after an unknown outcome (the audit rows show
  `outbound.request.resolve`), an earlier attempt may have reached the vendor, so search the vendor for the record first
  (see [How to decide: delivered or not
  delivered](#how-to-decide-delivered-or-not-delivered)). The audit rows for the request id
  (`outbound.request.resolve`, `outbound.request.replay`, `outbound.request.outcome`) show the earlier
  attempts. A replay of a `dead` request asks for no confirmation and checks only the attempt of the
  latest claim, so the same search applies before you replay a request whose `generation` is above 1 after
  a `send_again`, and before you replay any other request, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first).
  A `dead` request can also be sent again as the same request: [A `dead` request is to be sent
  again](#a-dead-request-is-to-be-sent-again).
  If the `dead` request has an ordering key (`has_ordering_key` on the single get), it also holds the
  later requests of its key until you `cancel` it, or `replay` it and it then ends, and it is never deleted before that: see [A key is
  blocked](#a-key-is-blocked).
- **Resolves** 15 minutes after the last such request. One alert covers a burst.

The server also logs one warning, with the number of requests only, each time a pass ends requests
as `expired`; it names no request, connection or vendor text. Use it with the request list to find
when it began.

### Requests waiting for an operator

`YuzuOutboundNeedsResolution`, `YuzuOutboundNeedsResolutionBacklog` and
`YuzuOutboundNeedsResolutionOverdue`.

- **Meaning.** This is the designed behaviour for the one pack in this release (class D): an
  ambiguous send waits for you. A class C request waits for the sender's check first and counts here
  only once its check has ended (see [Why a request waits in
  needs_resolution](#why-a-request-waits-in-needs_resolution)). The first alert tells you there is
  work (1 to 99 waiting, and the oldest has not waited over 4 hours). The backlog alert replaces it at 100 or more and says many are waiting at once, which usually means the vendor was
  failing or slow for a while. For a pack with conditions it can also mean that the vendor changed its
  answers: if the vendor has the records, pause the connection and check the pack's conditions (see [the limits to plan
  for](outbound-pack-format.md#conditions-when)). The overdue alert says the oldest has waited over 4 hours: a possible
  duplicate or lost action is ageing, and the request holds queue capacity. While the oldest has waited over 4 hours, the first alert does not fire.
- **Read.** `GET /api/v1/outbound/requests?state=needs_resolution`, or the Held requests table in the
  Outbound connections panel (the first 100); both need `OutboundRequestAll:Read` to show every
  submitter's requests, and the panel also needs `OutboundConnection:Read`. The gauges
  `yuzu_server_outbound_needs_resolution` and
  `yuzu_server_outbound_needs_resolution_oldest_age_seconds` (both leave out requests whose check is
  open and before its deadline; `yuzu_server_outbound_probes_open` counts those, and
  `yuzu_server_outbound_probes_total{finding}` counts what each check came to). A check past its
  deadline that the sweep has not ended counts here as held, its age taken from the deadline. The list and
  the health read do not show which requests have an open check (see [a request waits for its
  check](#a-request-waits-for-its-check)): open the single get of a request to see its `check`.
- **Do.** Decide each request as in [How to decide: delivered or not
  delivered](#how-to-decide-delivered-or-not-delivered). For a large backlog, check the vendor's
  status first and search the vendor for each request's own record: the cause is often one outage, and the right answer is often the same for the
  whole run of requests, but each one is still resolved by its own call.
- Nothing expires these requests, and nothing resolves one except the sender's check of a class C
  request, which marks it `delivered` when it finds one row. A class C request whose check found
  `none` or more than one row waits here with its check closed.
- A request in `needs_resolution` that has an ordering key also holds the later requests of its key, so
  they wait for your decision too (see [A key is blocked](#a-key-is-blocked)).

### The queue is filling

`YuzuOutboundQueueNearCap` and `YuzuOutboundSubmitsRefusedQueueFull`.

- **Meaning.** The queue holds at most 10,000 requests in the states `pending`, `sending`,
  `retry_wait` and `needs_resolution`, and 2,500 per submitter (a `dead` request with an unreleased
  ordering key counts toward its submitter's 2,500 only, not toward the 10,000 or the byte cap),
  holding at most 64 MiB of rendered
  body bytes. The near-cap alert fires above 8,000 requests on one replica's reading of the table.
  The refused alert does not see a refusal by the MCP approval gate, which is not counted.
  It fires when any other submit was refused as `queue_full` (the global request cap, one
  submitter's cap, or the 64 MiB body-byte cap, which can be reached with fewer requests); the
  submitter cap shows only in this counter, because no metric carries a submitter.
- **Read.** `yuzu_server_outbound_queue_depth{state}`; `GET /api/v1/outbound/requests?state=...`
  (with `OutboundRequestAll:Read`, so that it shows every submitter's requests) for
  the state that holds the most. Each replica refreshes the depth gauges every 30 seconds, so the
  reading is at most that stale.
- **Do.** A large `needs_resolution` count is the usual cause: decide each one (see above). Do not abandon
  a request only to free queue space: an abandoned request is never sent, and waiting costs queue
  capacity only.
  A large `pending` or `retry_wait` count with a working sender means more is being submitted than
  the sender can send (one request is in flight per connection, with a minimum interval between
  sends); look at the submitter, or at a paused or credential-held connection. A refused submit is not queued: the submitter retries after the
  `queue_full` answer's wait. A burst of replays can be the cause: each replay adds a queued request, and
  a replay refused `queue_full` is counted only in `yuzu_server_outbound_operator_actions_total`, not in the
  refused-submit counter. If one submitter alone is refused, look for its `dead` requests with an
  ordering key: they count toward its 2,500 until an operator cancels them, or replays them and they then end, so the wait the answer names
  does not end the refusal (see [A key is blocked](#a-key-is-blocked)).

### The sender is not claiming

`YuzuOutboundSenderStalled`.

- **Meaning.** Requests have been due for over 5 minutes and no request has been claimed in
  5 minutes. A healthy sender claims within seconds, and a long backlog that drains slowly still
  claims, so a backlog alone does not fire this. A missing leader, a stopped sender thread or a
  store that cannot be written does. It can overlap `YuzuLeaderNoLeader`: that alert says why, this
  one says the effect.
- **Not shown by the panel.** The panel, the health read and the MCP tool describe the breaker and
  the stored counts only: `ok` and **Circuit closed** say nothing about whether the sender is running
  or a quota group is holding a connection. A `pending` count that keeps growing while `sending`
  stays at 0 is the cue to check this alert.
- **Read first.** Is there a leader? `yuzu_server_leader_is_leader` (one replica should read 1) and
  `YuzuLeaderNoLeader`; see [leader election metrics and
  alerts](user-manual/server-admin.md#leader-election-metrics-and-alerts-ha-ws-11). Then the
  gauge `yuzu_server_outbound_oldest_due_age_seconds` (seconds the oldest due, unexpired
  `pending` or `retry_wait` request, or check that is due and before its deadline, has waited, 0 when
  none) and the server log of the leader. A check that nobody claims or ends (a stopped sender with only
  checks waiting) raises this alert through that gauge.
  Another cause is a `retry_wait` request, or a due check, that still owes its outcome audit row: it is due and
  counts in that gauge, but the claim skips it until the row is stored (`audit_pending` on its
  single get, and `YuzuOutboundAuditOwedStale`; see [An owed audit row is holding
  retries](#an-owed-audit-row-is-holding-retries)).
- **Do.** Restore leadership or the store first. The sender then claims again by itself; a
  request whose life ran out meanwhile ends `expired` (see above). A request is not counted while its connection is paused or
  held after a refused credential (it is dated in the future), so those do not raise this alert.
  During a quota group hold the queued requests of the held connections stay due, so they count
  toward the oldest due age. If nothing else is claimed, this alert can fire during a hold that lasts
  longer than its threshold. To tell the two apart, check that `yuzu_server_outbound_throttled_total`
  and `yuzu_server_outbound_quota_group_holds_total` have risen and that the hold ends within 72 hours
  (see "When the vendor throttles"). A request held back by its ordering key is also due and also counts
  toward the oldest due age, until the key is released or the waiting request expires: when the age rises and nothing else is
  claimed, check whether the request that is not moving has a `blocked_by` (see [A key is
  blocked](#a-key-is-blocked)). A `retry_wait` request, or a due check, that owes its outcome audit row is also due
  and counts toward the oldest due age while the claim skips it, so an audit store outage with
  nothing else to send can fire this alert with that as its only cause: check `audit_pending` on
  the request that is not moving and `YuzuOutboundAuditOwedStale`, and repair the audit store (see
  [An owed audit row is holding retries](#an-owed-audit-row-is-holding-retries)).

### The audit trail is behind

`YuzuOutboundAuditOwed`.

- **Meaning.** A request's outcome audit row could not be stored and has been owed for 15
  minutes, so the reconciler (which retries every 30 seconds) is failing: the audit store is
  unavailable or refusing. The owed row does not cause a second send: any request that is not
  `retry_wait` is not sent again, and a request whose settle left it in `retry_wait` is retried only
  after its row is stored (see [An owed audit row is holding
  retries](#an-owed-audit-row-is-holding-retries)). The audit trail is incomplete until the row is
  written.
- **Read.** `yuzu_server_outbound_audit_owed`, read from the leader's replica only (the gauge is
  written by the leader's sender and holds its last value on a replica that is no longer leader),
  and `yuzu_server_outbound_audit_reconciled_total{result}`.
- **Do.** Repair the audit store. The reconciler writes the owed rows on its next pass.
  If `yuzu_server_outbound_audit_reconciled_total{result="skipped"}` rises while the audit store is
  healthy, the reconciler cannot build the row of a request, and the request stays owed. When the
  stored columns give no outcome to record, the reconciler's warning `request <id> has no outcome to
  record; skipped` names the request id; when the row is one the server cannot read, the store logs
  that an owed request row is not what the schema promises, without an id. Ask the server
  administrator.
- **Operator actions wait for the audit store.** While the audit store cannot take rows, `cancel`,
  `resolve` and `replay` answer `503` and change nothing, because each writes its `attempted` row first (and the
  sender's owed row, for a request that owes it). The sender is not stopped by that refusal: where
  it can still store its own rows it keeps sending the requests that do not owe a row (a `retry_wait`
  request that owes its row waits, see [An owed audit row is holding
  retries](#an-owed-audit-row-is-holding-retries)), so a cancel cannot be relied on to stop a
  delivery in that window, and a keyed `dead` head cannot be released, so its key stays blocked. Restore the
  audit store first, then act on the requests (see [A key is blocked](#a-key-is-blocked)).

### An owed audit row is holding retries

`YuzuOutboundAuditOwedStale`.

- **Meaning.** The oldest request whose outcome audit row is owed, and that is not being sent, has
  been unchanged for more than 5 minutes, for 5 minutes in a row. The sender does not claim a
  `retry_wait` request that owes its row, so the retry of such a request is waiting until the row is
  stored, and a request with an ordering key holds its key, as any earlier request of the key does:
  the later requests of the key wait too. Nothing is sent twice and no request is left in
  `sending`. The reconciler normally stores the row on its first pass after the request has been
  unchanged for 10 seconds (passes run every 30 seconds), so a wait of this length means the audit
  store cannot take the row, or the reconciler cannot build it (see below). A request in another
  state that owes its row (a `needs_resolution` or `dead` one, for example) raises the alert too; for
  it only the audit row is late, and the retry wait applies to `retry_wait` requests only.
- **Read.** `yuzu_server_outbound_audit_owed_oldest_seconds`, read from the leader's replica only:
  the age in seconds of the oldest owed request that is not `sending` (a `pending` one is counted
  too), 0 when there is none; if the store read fails the gauge keeps its last value. On the single
  get of the waiting request `audit_pending` is `true`; the later requests of its key show it as
  their `blocked_by`. Also `yuzu_server_outbound_audit_owed` and
  `yuzu_server_outbound_audit_reconciled_total{result}`.
- **Do.** Repair the audit store first, as in [The audit trail is
  behind](#the-audit-trail-is-behind). When the row is stored the request is claimed at the sender's
  next pass; nothing needs to be done to the request. A cancel or resolve of it writes the owed row
  first, so it also waits for the audit store (`503`, nothing changed, while it is down). A replay of it
  is refused (`wrong_state`), because only a `dead` request can be replayed.
- **How long a backlog takes to clear.** The reconciler stores at most 100 owed rows in a pass and
  a pass runs every 30 seconds, about 200 rows a minute. After an audit store outage that left
  many owed requests, the retries of the last of them wait for that long even once the audit store
  is healthy again; the age gauge falls as the backlog drains.
- **A row the reconciler cannot build.** If
  `yuzu_server_outbound_audit_reconciled_total{result="skipped"}` rises while the audit store is
  healthy, the reconciler counts the request as `skipped` and the request stays owed. When its
  stored columns give no outcome to record, the warning `request <id> has no outcome to record;
  skipped` names it; a row the checked parser refuses is logged by the store without its request id.
  This arises only from a hand edit of the database or a restore that breaks the schema: no
  operation of the server produces such a row. The reconciler skips it on every pass and it stays
  among the first rows of its page, so 100 or more of them stop the reconciler storing any other
  owed row. Every owed `retry_wait` request then waits for its row until it expires, and its
  ordering key stays held until then. The skipped counter rises on every pass, the reconciler's
  warning names each such request whose columns give no outcome, and the oldest-owed gauge and
  `YuzuOutboundAuditOwedStale` show the wait. The claim guard holds such a request back only when it
  is `retry_wait`; a `pending` one is still claimed and clears itself (below). A cancel or resolve
  of it (or a replay of a `dead` one) answers `503` too, because the row they must write first cannot be built, so a held
  `retry_wait` request ends `expired` at its lifetime, which releases its key. Ask the server
  administrator, who repairs or removes the rows.
- **A `pending` request that carries the flag.** Nothing in the server leaves a `pending` request
  owed, so this is a hand edit or a restore too. The request needs nothing done to it: the claim
  takes it, and the row its settle stores describes that later attempt (the earlier attempt gets no
  row of its own); if it expires first, the reconciler stores the row for the expiry. Until then a
  cancel of it answers `503`, because the reconciler cannot build a row from a `pending` request.

### A credential was refused

`YuzuOutboundCredentialRefused`.

- **Meaning.** One of four things in the last 30 minutes: the vendor refused the credential (a
  refused credential holds that connection for 15 minutes, and its requests wait in `retry_wait`),
  a sealed credential could not be opened (its requests are tried again every minute until they
  expire), no sealed value was stored for a scheme that needs one (its requests end `dead`), or a
  sealed credential was sealed for a different destination, CA bundle or set of key pins than the
  connection names. The last is the one that can mean a tampered or mis-restored connection. For a send its requests end `dead`. The automatic check of an
  unclear send that meets one of the last two ends instead, and its request waits in `needs_resolution` with
  `probe_credential_problem`. A duplicate look that meets one of the last two ends as `not_checked`, and its
  request stays `delivered`.
  The same mismatch is counted when a **stage** opens the current credential or a **promote** or a **test** opens the
  staged one: no request is involved, the stage, promote or test answers `409` and nothing is changed. The
  `credential_unavailable` counter counts the unopened and the missing case, and a connection whose trust
  settings could not be checked (a digest that cannot be computed), for a send, the automatic check of an
  unclear send and the duplicate look of a delivered request only; a stage,
  a promote and a test do not move it.
- **Read.** `yuzu_server_outbound_retries_total{reason="auth_failed"}`,
  `yuzu_server_outbound_credential_unavailable_total` and
  `yuzu_server_outbound_credential_binding_mismatch_total` tell which; the connection's own record
  tells which connection. The `outbound_connection.credential.binding_mismatch` audit row names the
  column: `credential` is a send, its automatic check, a duplicate look or a stage, `next_credential` a promote
  or a test. Tell a send from a stage by the
  audit log: a stage that was refused has an `outbound.connection.credential.stage` `failure` row with
  `reason=current_unusable`, and a refused promote an `outbound.connection.credential.promote` or `.test` `failure`
  row with `reason=next_unusable`; a send has neither. A stage row does not rule out sends: a send and a stage
  share one mismatch row per column and connection every 5 minutes on each server process, so also read
  `yuzu_server_outbound_authorization_refused_total`, which only sends move. A `secret.decrypt_failure` row for
  `outbound_connection_store` comes from a send, its automatic check, a duplicate look, a stage (current credential), a promote
  or a test (staged one) or a re-wrap, and its `column` says which credential. A test moves none of the sender's counters, except
  that a staged value that does not decrypt moves the decrypt failure counter, and one sealed for another
  destination moves the mismatch counter; look in the audit log for a
  recent `outbound.connection.credential.test` row for the connection. A `refused` result of a test is not a
  hold on the connection. After a test at a vendor that cancels earlier tokens the credential itself may be
  fine: the `401` is the cancelled token (see [A vendor secret is to be changed](#a-vendor-secret-is-to-be-changed)).
- **Do.** Correct the credential on the connection, or the destination it is bound to: replace the
  connection with its credential. **Before you do, check the CA bundle and the key pins as well as the host
  and the token endpoint** against a trusted source, and never copy `tls` from the row in doubt: the replace
  seals the credential to whatever `tls` it carries (see [Before you send the credential
  again](#before-you-send-the-credential-again)). For a staged credential that is bound elsewhere, make the
  same check, then stage it again or discard it. To change a working secret, stage and promote it
  ([A vendor secret is to be changed](#a-vendor-secret-is-to-be-changed)).
  Held requests are sent again when the hold ends or the credential opens, unless they expire first.

### Retention is not deleting

`YuzuOutboundRetentionPassFailed` and `YuzuOutboundRetentionDeclined`.

- **Meaning.** One of the three retention passes (`payload`, which removes the variable values of
  ended requests; `request`, which deletes ended requests; `tombstone`, which deletes dedup records)
  ended `error` (it rolled back and nothing was changed), or the clock guard declined it
  (`declined_clock`, or `declined_bootstrap` when there was no stored clock reading yet). A declined
  pass changes nothing and the next identical pass runs. A decline is expected on a first pass that
  finds requests already due with no stored clock reading, and on a quiet table: when no request has
  ended for 30 days, every request that still holds its variable values is already due, so the
  `payload` pass declines once (`wipe`) and the next hour's pass runs. A decline that repeats hour
  after hour, or one with the reason `bad_state`, means the clock readings look wrong (see Read).
- **Read.** `yuzu_server_outbound_retention_passes_total{target,result}`,
  `yuzu_server_outbound_retention_deleted_total{target}`,
  `yuzu_server_outbound_retention_payloads_dropped_total`,
  `yuzu_server_outbound_retention_declines_total{target,reason}` and
  `yuzu_server_outbound_tombstones`; the server log of the replica that counted it, which names the
  pass and the reason of each decline. The `reason` tells what the guard saw:
  - `no_anchor`: no stored clock reading while requests are due. Expected only on a first pass
    that finds requests already due. On a fresh database the first passes find nothing due, store
    the reading and do not decline, so a later `no_anchor` means the stored reading was lost.
  - `wipe`: every dated row was due at once, as after a quiet table. Expected once, then the next
    pass runs.
  - `step`: a day or more passed since the previous pass while rows were due. Expected after the
    server was stopped for a day or more.
  - `bad_state`: the stored clock reading was ahead of the database clock or unusable (the clock
    stepped back).
- **A forward jump of the database clock.** A `step` decline followed by a `wipe` decline in the
  next hour, with no server stop before them, is the signature of the database host's clock
  jumping forward by about the window or more. The pass after those two acts on the new time: the
  `payload` pass removes the variable values of requests that are not yet 30 days old by their
  real age, and that cannot be undone (the `request` and `tombstone` passes delete likewise). If
  you see this pair and the host clock is wrong, fix the clock, or stop the server replicas, before
  the next pass; restore from a backup taken before the jump if values were already removed. A
  `step` decline after the server was stopped for a day or more is expected.
- **Do.** For `error`, read the log for the cause (a lock wait is counted as `lock_held`, not as
  `error`; see [Retention is waiting on a locked row](#retention-is-waiting-on-a-locked-row)). For a
  decline, check the database host's clock and the time since the last pass. Until retention runs
  again, ended requests stay in the table and keep their variable values; that costs storage and
  keeps personal values longer, not queue capacity.
- **If the server will not start with a schema refusal.** The server checks the request store at
  start and refuses to start, naming the cause in the log, when the `payload_dropped_at` column is
  missing, the check `request_payload_drop_needs_end` is missing or not validated, the index
  `request_payload_drop_idx` is missing, invalid or not partial, or one of the other objects of the
  store (the dedup record table, its trigger, the cascade, the retention index, the six check columns, the
  four checks `request_probe_times_together`, `request_probe_open_state`, `request_probe_claim_state` and
  `request_probe_delay_state`, the five duplicate look columns, their checks
  `request_effect_sends_nonneg`, `request_dup_generation_positive`, `request_dup_rows_nonneg` and
  `request_dup_result_known`, or the indexes `request_probe_idx` and `request_duplicate_look_idx`)
  is missing. Nothing is repaired for you. Restore the database from a backup, or recreate the named
  object with the definition its migration gives it (the migration texts are in the source,
  `server/core/src/outbound_request_store.cpp`; migrations 4 to 7), then start the server again. No
  migration has a down-migration (see [upgrading](user-manual/upgrading.md)).
- **Before a restore of the request table alone, or a manual change of the ordering sequence.** Stop every
  server replica first, restore, then start the replicas. The sequence `request_ordering_seq` is owned by
  the column `request.ordering_seq`, but a table-only restore can still leave it behind the numbers the
  restored requests hold. At each start the server moves the sequence forward so that the next number is
  greater than every stored one, and logs one warning, `the ordering sequence was behind the stored
  requests and was moved forward`, with the next number before and after. A replica that is still running
  while the table is restored, or while the sequence is set back, has a second guard: a keyed submit takes
  as its position the larger of the sequence's next number and one more than the highest stored number, so
  it can neither collide with a stored position nor take a place before a stored request. When the second
  number was the larger, the submit moves the sequence forward in the same transaction and logs one
  warning, `the ordering sequence was behind the stored requests while serving and was moved forward`,
  with the number the sequence handed out and the position the request took (the next number follows
  that position). That warning is the sign that it happened. The guard reads the
  requests that are committed when a submit runs; it does not see rows a restore has not yet committed,
  and it does not renumber requests that were stored earlier. It does not replace stopping the replicas.
  At start the repair waits up to about 15 seconds for the enqueue lock. If the lock is still held, or the
  repair statement fails, the server does not start and the log names the failed step (`ordering sequence
  lock failed` for the lock); fix the cause, which for the lock is usually a long-running session that
  holds the enqueue lock, and start again. A service manager that stops restarting a unit after repeated
  failures needs its failed state cleared before the next start (for example `systemctl reset-failed`).
- **The server does not start with an ordering number at the largest value.** When at least one keyed
  request is stored, the store refuses to open, and so the server does not start, if the sequence has
  handed out the largest number a position can hold (the log says `the ordering sequence has handed out
  the largest number it holds and has no next number`) or if a stored request holds that number (`a
  stored request holds the largest ordering number, so the sequence cannot be moved past it`). Neither
  happens in normal use: it takes a manual change of the sequence or a restored row at the largest
  number. Nothing is repaired for you. Stop every server replica first. For the sequence, set it back
  with `SELECT setval('outbound_request_store.request_ordering_seq', 1, false);` run by the database
  role that owns it (or one that holds `UPDATE` on it): at the next start the server moves it forward
  past the highest stored position, as described above. For a stored position at the largest number,
  resetting the sequence is not enough: a database administrator must renumber that request's position
  (`ordering_seq`) to a free smaller number, which changes its order within its key, so decide first
  where in its key the request should go (and set the sequence back as well if it is at the largest
  number too). Then start the replicas again.
- **The server's role must be able to move the ordering sequence.** The migration creates the sequence in
  the schema `outbound_request_store`, so the role that ran it owns it. A server that connects as a
  different role needs `USAGE`, `SELECT` and `UPDATE` on it, for example `GRANT USAGE, SELECT, UPDATE ON SEQUENCE
  outbound_request_store.request_ordering_seq TO <role>;` (a submit needs `USAGE`; moving the sequence
  needs `UPDATE`; the start-time check reads it, which needs `SELECT`). The server's DSN must also reach the read-write primary: a read-only session, such as
  a standby, cannot move the sequence, so a start that finds it behind refuses to open, and a keyed
  submit that finds it behind fails and is answered as a database error.

### Variable values are overdue

`YuzuOutboundRetentionPayloadsOverdue`.

- **Meaning.** The gauge `yuzu_server_outbound_retention_payloads_overdue` counts ended requests
  that still hold variable values more than 31 days after they ended: the 30-day window plus one day
  for the hourly pass to reach them. In a healthy deployment it is 0. The alert fires when it has
  been above 0 for 6 hours. The values are kept longer than promised, and nothing else is wrong with
  the requests. The gauge is read from the database, so every replica reports the same figure.
- **Read.** The `payload` series of `yuzu_server_outbound_retention_passes_total{target,result}` and
  of `yuzu_server_outbound_retention_declines_total{target,reason}`, and
  `yuzu_server_outbound_retention_payloads_dropped_total`, on every replica; the server log. If
  `payloads_dropped_total` is rising and the gauge is falling, a backlog is draining and needs no
  action (for example after the server was stopped for days). If passes end `error`, `lock_held` or
  a repeated decline, go to the section for that result. If no replica is running at all, nothing
  removes values.
- **Do.** Fix the cause the series name. A pass drains up to 240 statements of 1,000 requests each
  hour, in at most 5 minutes (checked between statements, so a statement that has started is not cut
  short). That is a design bound, not a measurement. The sender runs at most 4 workers and paces
  each connection at 250 ms between sends, so its rate is bounded by those workers and by how
  quickly each vendor answers, not by a fixed figure, and requests also end without a send (expiry
  by the sender's housekeeping pass, at most 20 requests per pass, denial and operator cancel); the
  drain ceiling is therefore not a bound on how fast requests end. If values fall behind for any
  reason (a slow database, a failing pass, a high rate of ended requests), the overdue gauge and
  this alert are the signal.

### Retention is waiting on a locked row

`YuzuOutboundRetentionLockHeld`.

- **Meaning.** A retention pass ended `lock_held`: a statement of the pass waited for a row lock
  that another transaction held, ran out the pool's lock wait, and the pass rolled back whole. The
  `payload` pass selects its batch with `FOR UPDATE SKIP LOCKED`, so a request row that another
  transaction holds is skipped and taken on a later pass; a locked request row does not produce this
  result for that pass. The `request` and `tombstone` passes have no such skip and wait on a locked
  row. One occasional `lock_held`, for example while another replica's pass overlaps, is not an
  alarm: the alert fires only when passes of one target end `lock_held` at least five times in 6
  hours. A drain ends at its first failed pass, so one replica records at most one such result an
  hour for a target. The rule sums over replicas, so that per-hour reasoning holds per replica: with
  one blocked replica, five in 6 hours means nearly every hourly pass of that target on it is
  blocked for the same reason, and with several blocked replicas the alert fires sooner (for example
  two replicas blocked three times each in 6 hours).
- **Read.** `yuzu_server_outbound_retention_passes_total{target,result="lock_held"}` by `target`;
  the server log line of the replica that counted it, which names the stage and how long the lock
  was held. In the database, `pg_stat_activity` and `pg_locks` show the transaction holding the
  lock (look for a session idle in transaction on the `request` table).
- **Do.** End or fix the session that holds the lock (an operator's open transaction, a long
  report or a stuck migration job). The next hourly pass then runs. Until it does, the pass that
  was blocked changes nothing, and values and requests stay in the table.

### A stored pack differs from the server's copy

`YuzuOutboundStoredPackMismatch`.

- **Meaning.** At start the server records each shipped pack in its database. For this server the
  database has no stored version equal to the server's copy of at least one pack: the row of that
  name and version holds other bytes, or the server's bytes are stored under another entry. The
  gauge `yuzu_server_outbound_stored_pack_mismatch` counts such packs as found when the server
  started; it is set once, so it falls to 0 only on a start that finds none, and a replica that
  has not been restarted keeps its value. The alert reads each replica separately. The causes are a
  pack file whose bytes were changed without raising its `version`, and a row that was changed in
  the database outside the server. **Sends do not change because of the stored row**: the sender,
  the connection checks and the replay preview use the server's copy. A changed pack does change
  them: a request records the pack's digest when it is queued, and if the pack in the server has
  another digest when it is about to be sent, the request ends `dead` with `pack_changed` and is
  not sent. A check of an earlier send ends in the same case with `probe_pack_changed`, and the
  request stays in `needs_resolution` (see [A request ended dead](#a-request-ended-dead)).
- **Read.** The server log at start has one error line for each such pack, naming the pack, its
  version, the server's digest and the stored digest. Two different digests mean the stored bytes
  differ from the server's. Two equal digests mean the bytes under that digest differ, which only
  a change made in the database outside the server can produce. A stored digest of `none` means no
  shipped row has that name and version and the same bytes are stored under another entry. To see
  the stored row and the build that recorded it, run as a database role that can read the schema:

  ```sql
  SELECT version, encode(digest, 'hex') AS digest, recorded_build, recorded_at, source_ref
    FROM outbound_pack_store.pack WHERE source = 'shipped' AND name = '<pack name>';
  ```

  For a stored digest of `none`, find the entry that holds the bytes:
  `SELECT source, name, version FROM outbound_pack_store.pack WHERE digest = decode('<server digest>', 'hex');`

  Without SQL, an account with `OutboundPack:Read` (`Administrator` by default) sees the same through the
  server: `GET /api/v1/outbound/packs` lists every stored version with its `name`, `version`, `digest`,
  `recorded_build` and `recorded_at`, and a digest in the list that is not the server's digest in the log line
  is the mismatch. `GET /api/v1/outbound/packs/{id}/content` returns the stored bytes of one version; their
  SHA-256 is its `digest`, so `sha256sum` of the file shows what the database holds. The MCP tool
  `list_outbound_packs` shows the same list (without `source_ref` and `recorded_by`). The reads change nothing.
- **Do.** No send needs stopping. A stored version cannot be edited or removed through the server,
  and the database refuses it; do not switch the protections off (the one change this runbook gives is [the
  erasure of an account name](#erasing-the-name-of-the-account-that-imported-a-pack)). A restore of the whole database is
  not a remedy: it returns every store in that database (requests and their dedup records, audit
  rows, accounts, certificates) to the state of the backup, and a request that was already sent can
  then be sent again.
  1. The mismatch can wait. Until the cause is gone the alert stays on. If you accept that, silence
     the alert for a fixed period (for example 30 days) and set a date to look again. Report the log
     line, with both digests, to the project.
  2. A build whose pack file has a higher `version` stores the new version beside the old one, and
     its start reports 0. Install it on this database only if the notes of that release support
     that. Installing it also changes the pack the sender uses, so every request
     still to be sent for that pack ends `dead` (`pack_changed`). Let the requests of
     that pack finish first:
     - Stop the callers that submit requests for that pack. Do not pause the connection: a paused
       connection holds its requests until they end `expired`, unsent.
     - List `GET /api/v1/outbound/requests?state=<state>` (or `list_outbound_requests`) for `pending`,
       `sending` and `retry_wait`, and wait until none names the pack. Use a role with
       `OutboundRequestAll:Read`, or the list shows only your own requests, and read every page.
     - List `needs_resolution` too. Those wait for a check or for you: let an open check end, and
       resolve the others. A request resolved with `send_again` waits to be sent again, so read all
       four lists once more before you install.

     A `dead` request keeps its caller key: to send the same payload again, use a new one.
  3. In an evaluation or test database that holds nothing you need, create a new database and
     start the server on it.
  Each replica clears its own value when it restarts and finds no mismatch.

### A stored pack reads as damaged

`GET /api/v1/outbound/packs`, `GET /api/v1/outbound/packs/{id}` or `GET /api/v1/outbound/packs/{id}/content`
answers `500` with the reason `damaged`. The MCP tools `list_outbound_packs` and `get_outbound_pack` answer an
internal error with the message `the stored pack does not match its record` and no retry hint; that text does not
hold the word `damaged`, which is the `reason` of the audit row `mcp.<tool>` (outcome `failure`).

- **Meaning.** The rows of a stored version do not agree with each other. That is one of these: the bytes do not
  match the digest stored with them; the bytes parse as a pack and the pack's name, version, pack format or
  registry version differ from the columns stored beside them; or the definition rows differ from the pack's own
  definitions in count, order, id, effect or guarantee class. The list and one version answer `damaged` when a
  row has a value that this store never writes (an id below 1, which only the list shows, a `source` that is neither `shipped` nor `imported`,
  a version, pack format, registry version or size below 1, a digest that is not 64 hexadecimal characters, or a
  recording time that is not an ordinary date); one such row makes the whole list answer `damaged`. The server writes the bytes, the digest and the definition rows in one
  transaction from one pack, and the database refuses an UPDATE, a DELETE and a digest that is not the SHA-256 of
  the bytes. It does not refuse an INSERT, so a definition row that someone adds to a version makes it
  `damaged`, with no protection switched off. The answer shows that the rows disagree, not why: a change made in
  the database outside the server is one cause, and a restore or a storage fault can leave the same state. A
  server never gives a partial answer for such a version: it does not show the bytes, the list of definitions or
  the digest as if they were sound. A version whose bytes do not parse as a pack is another case: its get answers
  `200` with `readable` `false` and the parser's fault, and it is not `damaged`.
- **Read.** The server log has one error line for what a read found. For a difference in the name, version, pack
  format, registry version or definition rows it is `Outbound packs: pack <id>: damaged, the <part> differs from the
  stored record`, with the part named (`name`, `version`, `pack format`, `registry version` or `definition rows`) and no
  value. When the bytes do not match the digest it is `OutboundPackStore: pack <id>: the stored bytes have digest
  <hex> and the stored digest is <hex>`. For a row with a value this store never writes, the line is
  `OutboundPackStore: <list or get>: a stored row is not what this table's writer makes (id <id>, column <name>)`: the id of the
  row as the database gave it and the name of the column (`id`, `source`, `version`, `pack_format`,
  `registry_version`, `digest`, `size_bytes` or `recorded_at`), not the value. The log is therefore the first place to
  look, because the list can be the thing that answers `damaged`. To open each version you need its `id`, which the
  list cannot give then; read the ids from the
  database, as a role that can read the schema:

  ```sql
  SELECT id, name, version FROM outbound_pack_store.pack ORDER BY id;
  ```

  Open each by `GET /api/v1/outbound/packs/{id}`: the one that answers `damaged` is the one to report. A row with an
  id below 1 cannot be opened by its id (the route answers `404`): the log line and this query find it. A shipped
  version that has other bytes than the server's copy is counted by
  `yuzu_server_outbound_stored_pack_mismatch` and logged at start (see [A stored pack differs from the server's
  copy](#a-stored-pack-differs-from-the-servers-copy)). The digest in the list is the digest as stored: the list
  does not read the bytes, so it shows no sign of a version that `get` calls `damaged`.
- **What no read check shows.** An answer that is not an error is not proof that a row is unaltered. This is the
  one list of what the checks cover; the other pages link here.
  - *Checked on every read of one version:* the row's values (as for the list, next); the bytes against the stored
    digest; and, when the bytes parse as a pack, the pack's name, version, pack format and registry version
    against the stored columns, and its definitions against the stored definition rows (count, order, id, effect
    and guarantee class).
  - *Checked on every list read:* each row's values: an id, version, pack format, registry version and size of 1 or
    more, a `source` of `shipped` or `imported`, a digest of 64 hexadecimal characters and a recording time in the
    ordinary form. The list does not read the bytes or the definition rows.
  - *Checked at start:* for each pack this build ships, the stored bytes and digest against the server's copy
    (`yuzu_server_outbound_stored_pack_mismatch`). An imported version is compared with nothing at start.
  - *Not checked:* the columns `source_ref`, `recorded_by` and `recorded_build`; in `source` and `recorded_at` any
    value inside what the reads accept (`shipped` or `imported`, an ordinary date: a value outside answers
    `damaged`); the `position` numbers of the definition rows (only their order is compared); a version whose bytes
    do not parse (none of its name, version, pack format, registry version or definition rows is compared, see the
    registry bullet below); a definition row whose pack does not exist, which no read shows and the start check does
    not look for (the query of step 1 of the foreign-key repair below finds it: run it before the first start after
    any restore of this schema); a pack that was removed together with all of its definitions, which no read shows,
    except sometimes as a gap in the ids that the query above lists (a removed pack does not always leave a gap, and
    other causes leave one); a whole consistent version added by SQL INSERT, which the database does not refuse and
    which, with `source` `shipped`, reads as sound; row-level security forced on `pack` by its owner, which
    makes the reads show fewer rows or none (the list answers `200` with fewer packs, or `total` 0, and an id
    answers `404`; forced on `definition` alone, one version
    reads as `damaged` and the list shows 0 definitions; step 1 of the foreign-key repair below says how
    to take it off); and `content` changed together with its `digest` to another valid pack with the same name,
    version, registry version and definition rows. For changed `content` and `digest`, a version that this build
    ships is compared at start: watch `yuzu_server_outbound_stored_pack_mismatch` and the alert
    `YuzuOutboundStoredPackMismatch`. For an older version, or an added one that claims to be shipped, there are two ways to compare its
    digest with the one it was shipped with: the digest that the start log of the build that shipped it showed
    (`OutboundPackStore: pack <name> version <n> recorded, digest <hex>`), or `tests/outbound_pack_digests.json` in
    the repository of that release (check first that it lists the name and version, then compare its `sha256`).
    Compare it with the digest in `GET /api/v1/outbound/packs`. A version that neither source shows has no such
    check.
- **A version with an old registry version.** The parser accepts the registry versions from a lowest one to
  the server's own ([which ones](outbound-pack-format.md#caps-and-versions)). When a stored version states a number below the lowest, the sound bytes are refused
  with the fault `registry_version_too_old` and the version reads `readable` `false`. That is expected, not damage. Such a
  version is not compared: none of its name, version, pack format, registry version or definition rows is checked
  against the pack, so a change there shows in no read. To check it by hand, read its definition rows and compare them with the bytes of
  `GET /api/v1/outbound/packs/{id}/content`:

  ```sql
  SELECT definition_id, position, effect, guarantee_class
    FROM outbound_pack_store.definition WHERE pack_id = <id> ORDER BY position;
  ```
- **Do.** No send needs stopping: the sender, the connection checks and the replay preview use the packs in the
  server, not the stored copy. Do not edit the row or switch a protection off, except as the foreign-key repair
  below says. Report the `id`, the name, the version, the digest as the list shows it, the build and the time to the project, with no row content. The
  choices to repair are those of a mismatch: a build whose pack file has a higher `version` stores the new
  version beside the old one, and a new database holds nothing you need in an evaluation or test setup. A
  restore of the whole database is not a remedy (see the warning in that section). A row with a value that this
  store never writes keeps the list at `damaged` for as long as it is
  among the newest 1000. A higher `version` does not change
  that, so for such a row the choices are a new database in an evaluation or test setup, or the report above. The
  other versions can be read by their id.

A `503` from the same routes (`store_unavailable`) means the server has no database connection for the read, a
read failed, an answer had a shape the server does not accept, or the server's own parser failed while it
checked the bytes (a fault of the server, not of the pack; the log line is `Outbound packs: pack <id>: the stored
bytes could not be checked, a fault of this server`). The row `outbound_pack_store` in `/readyz` is
the state at start and does not change while the server runs (a store that cannot open stops the start), so it
cannot show this. The signals that are live
are `pg_reachable` in `/readyz` (`/readyz` answers 503 and lists `pg_reachable` in `failed_stores` when PostgreSQL is
unreachable), the pool
metrics `yuzu_pg_pool_in_use`, `yuzu_pg_pool_waiters` and `yuzu_pg_acquire_timeout_total`, and the `OutboundPackStore:`
lines of the server log. The reads have no counter of their own for a failed or damaged read: the log lines are the
signal. Repeat the read, and if it keeps failing read the log.

## The server refuses to start on the pack store

The server checks the pack store at every start and records each shipped pack in it. When that
fails, the log has a line that begins `OutboundPackStore:` or `PgMigrationRunner:`, and then
`[PG] Refusing to start: outbound pack store migration/open failed` or `[PG] Refusing to start: a
shipped outbound pack could not be recorded`. Read the first line of the failure, not the last. Stop
every replica before you repair a database object. A stored pack that differs from the server's copy
does not refuse the start (see [A stored pack
differs](#a-stored-pack-differs-from-the-servers-copy)). One start reports one kind of difference only: the check
reads the columns, then the keys and checks, then the triggers, then the foreign-key triggers, and stops at the first
kind that fails, so a database that was altered in several kinds needs one repaired start for each.

**Triggers.** The store has four triggers that refuse changes: `pack_no_change` and `pack_no_truncate`
on `pack`, `definition_no_change` and `definition_no_truncate` on `definition`. The log lines are
`OutboundPackStore: missing or altered (triggers): <text>` for one it expects and does not find, and
`OutboundPackStore: found but not expected (triggers): <text>` for one it finds and does not expect.
The text is `<table>:<name>:<type>:<state>:<guard>`: the type is 27 (UPDATE and DELETE) or 34
(TRUNCATE) for the store's own, the state is `O` on, `D` switched off, `A` always or `R` replica
sessions only, and the guard is `true` when the trigger calls the store's own, unaltered function and has no `WHEN`
condition and no column list (a trigger limited to some columns, `UPDATE OF <columns>`, would let an update
of any other column pass, so its guard is `false`). Repair as the
role that owns the tables, with every replica stopped, and put a name with capital letters in double
quotes:

- **One of the four names is found with state `D`, `A` or `R`:**
  `ALTER TABLE outbound_pack_store.<table> ENABLE TRIGGER <name>;`. Find out who switched it off:
  rows could be changed while it was off, and the comparison at start covers only the bytes and
  digest of the versions this server ships.
- **Another name is found with the guard `true`, and one of the four is missing:** it was renamed.
  `ALTER TRIGGER <name> ON outbound_pack_store.<table> RENAME TO <the missing name>;`.
- **Another name is found with the guard `false`, or while none of the four is missing:** someone added it. Find out who uses it first (it can
  belong to a database audit tool), then `DROP TRIGGER <name> ON outbound_pack_store.<table>;`. The
  server does not start while it is there. Never drop one of the four.
- **One of the four is missing and was not renamed, or is found with state `O` and the guard `false`:** it is
  missing or changed (a `WHEN` condition, a column list or another function). Read "a missing or changed
  part" in the table. For a trigger that is limited to some columns or has a `WHEN` condition there is a
  narrower repair than a restore: with every replica stopped, as the role that owns the tables, replace it
  (`DROP TRIGGER <name> ON outbound_pack_store.<table>;` then, for `pack_no_change` or `definition_no_change`,
  `CREATE TRIGGER <name> BEFORE UPDATE OR DELETE ON outbound_pack_store.<table> FOR EACH ROW EXECUTE FUNCTION outbound_pack_store.pack_store_refuse_change();`
  and, for `pack_no_truncate` or `definition_no_truncate`, `CREATE TRIGGER <name> BEFORE TRUNCATE ON
  outbound_pack_store.<table> FOR EACH STATEMENT EXECUTE FUNCTION outbound_pack_store.pack_store_refuse_change();`),
  start one server, and then open every stored version (`GET /api/v1/outbound/packs/{id}`): rows that were
  changed while the trigger was limited can read as `damaged`. Other changes show in no read check: the
  columns `source_ref`, `recorded_by` and `recorded_build`, a `source` or `recorded_at` changed to another value
  that the store accepts, and `content` changed together
  with its `digest` to another valid pack of the same name, version and definition rows. [What no read check
  shows](#a-stored-pack-reads-as-damaged) is the one list of them, with the check that works for the last. Decide, with whoever owns the
  database, whether that is acceptable; if it is not, restore.

**Foreign-key triggers.** The foreign key from `definition` to `pack` runs through four triggers that the
database makes itself and the schema check reads: on `definition` the checks `RI_FKey_check_ins` and
`RI_FKey_check_upd`, on `pack` the checks `RI_FKey_noaction_del` and `RI_FKey_noaction_upd`. The log lines are
`OutboundPackStore: missing or altered (foreign key triggers): <table>:<function>:O` for one it expects and does not find in the
ordinary state, and `OutboundPackStore: found but not expected (foreign key triggers): <table>:<function>:<state>`
for one it finds in another state (`D` switched off, `A` always, `R` replica sessions only) or an extra one that runs
one of the database's own foreign-key functions. With one of them switched off, a definition row could be written for a pack that does not
exist, or a pack could be removed from under its definitions. The database lets only a superuser switch these
triggers back on, so the repair is the table owner's: it drops the foreign key and adds it again, which makes the
four triggers anew. To see them, find them by the constraint they belong to (read only):

```sql
SELECT g.tgname, t.relname, p.proname, g.tgenabled
  FROM pg_trigger g JOIN pg_class t ON t.oid = g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid
  WHERE g.tgconstraint = (SELECT oid FROM pg_constraint
                           WHERE conname = 'definition_pack_id_fkey'
                             AND conrelid = 'outbound_pack_store.definition'::regclass);
```

With every replica stopped, and before any start, as the role that owns the tables, in one `psql` session for
steps 1 to 4:

1. Look for definition rows whose pack does not exist (read only):

   ```sql
   SET row_security = off;
   SELECT d.* FROM outbound_pack_store.definition d
     LEFT JOIN outbound_pack_store.pack p ON p.id = d.pack_id WHERE p.id IS NULL;
   ```

   `SET row_security = off;` lasts for the session. With row-level security forced on `pack`, the owner's query
   would see no pack, every definition row would look like an orphan, and the delete in step 3 would take sound
   rows; with this setting PostgreSQL answers an error instead (`query would be affected by row-level security
   policy`). If you get that error, row-level security is forced on a table, which the server never does: find out
   who set it, take it off as the owner with `ALTER TABLE outbound_pack_store.<table> NO FORCE ROW LEVEL SECURITY;`
   for the table that the error names, and run this step again. If the query returns no row, go to step 4. A row here is
   a definition that was written while the key was not checked, or whose pack was removed. Note the number of
   rows, `<n>`. Do not start a server first: the next pack that the server stores can take that `pack_id`, and its
   version would then read as `damaged` for good.
2. Keep a copy of the rows. This block is only the copy:

   ```sql
   \copy (SELECT d.* FROM outbound_pack_store.definition d LEFT JOIN outbound_pack_store.pack p ON p.id = d.pack_id WHERE p.id IS NULL ORDER BY d.pack_id, d.position) TO 'definition-orphans.csv' WITH (FORMAT csv, HEADER)
   ```

   Go on only when `psql` prints `COPY <n>`, with `<n>` the number of rows that step 1 showed. Any other answer, an
   error such as `Permission denied` (the directory that `psql` runs in must be writable) or another number, means
   there is no good copy: do not go on, make the cause good and run the block again. Never run it a second time
   over a good copy: it replaces the file, and after step 3 the file would hold no row.
3. Remove exactly those rows and repair the key in one transaction. This is the one place where a protection is
   switched off, and the transaction switches it on again. Paste this block, which has no `COMMIT`:

   ```sql
   BEGIN;
   SET LOCAL row_security = off;
   ALTER TABLE outbound_pack_store.definition DISABLE TRIGGER definition_no_change;
   DELETE FROM outbound_pack_store.definition d
     WHERE NOT EXISTS (SELECT 1 FROM outbound_pack_store.pack p WHERE p.id = d.pack_id);
   ALTER TABLE outbound_pack_store.definition ENABLE TRIGGER definition_no_change;
   ALTER TABLE outbound_pack_store.definition DROP CONSTRAINT definition_pack_id_fkey,
     ADD CONSTRAINT definition_pack_id_fkey FOREIGN KEY (pack_id) REFERENCES outbound_pack_store.pack (id);
   ```

   Read the answers. The `DELETE` must show `DELETE <n>`, the same `<n>` as in step 1, and no statement may show an
   error. Then enter this line on its own:

   ```sql
   COMMIT;
   ```

   Otherwise enter `ROLLBACK;`: nothing is changed, and the copy of step 2 stays. After the `COMMIT` that copy is
   the only record of the rows; go to step 5.
4. With no such row, the key repair alone. The `ALTER TABLE` is one statement, so a failure undoes all of it and the table is
   never left without its key:

   ```sql
   SET row_security = off;
   ALTER TABLE outbound_pack_store.definition DROP CONSTRAINT definition_pack_id_fkey,
     ADD CONSTRAINT definition_pack_id_fkey FOREIGN KEY (pack_id) REFERENCES outbound_pack_store.pack (id);
   ```

   When a definition row has no pack it fails, with the detail `Key (pack_id)=(<n>) is not present in table
   "pack"`: go back to step 1.
5. Start one server. The next start proves that `definition_no_change` and the four foreign-key triggers are on.
   Then open every stored version (`GET /api/v1/outbound/packs/{id}`; the ids are in `SELECT id, name, version FROM
   outbound_pack_store.pack ORDER BY id;`) and report one that reads as `damaged`. That checks the rows that are
   there. No check shows a pack that was removed together with all of its definitions, except sometimes as a gap
   in those ids (a removed pack does not always leave one), and the row changes that [what no read check
   shows](#a-stored-pack-reads-as-damaged) lists.

Find out who switched the triggers off: rows could be written or removed while they were off. A key trigger that
runs a function of another schema leaves its expected row missing and is refused; the repair above makes the four
anew. A key trigger whose row is missing from the catalogue is not repaired this way: the statement fails (`could
not find tuple for trigger`) and changes nothing, so use the restore row of the table. The check reads only the key
triggers whose function is the database's own (`pg_catalog`): an extra trigger on the key that runs another
function is not seen while the four are present. A database in which the foreign key itself is gone or altered
needs the restore described in the table.

**Identity and defaults.** The check reads each column's identity and default. The log line is
`OutboundPackStore: missing or altered (columns): <table>.<column> <type> not null ...`, and it names the text the
column should have: `pack.id bigint not null identity always`, `pack.recorded_at timestamp with time zone not
null default now()`, or the plain text of any other column (`pack.name text not null`), which then has an
identity or a default that it should not have. Repair as the role that owns the tables, with every replica
stopped (`\d outbound_pack_store.pack` in `psql` shows what the column is):

- **`pack.id` is not an identity column:** read the number the identity starts with. It is the highest id in
  `pack` or `pack_id` in `definition`, plus one, so that a definition row that has no pack cannot hold an id that the
  next pack takes, and it is 1 when both tables are empty:

  ```sql
  SELECT GREATEST((SELECT COALESCE(MAX(id), 0) FROM outbound_pack_store.pack),
                  (SELECT COALESCE(MAX(pack_id), 0) FROM outbound_pack_store.definition)) + 1 AS start_with;
  ```

  Then `ALTER TABLE outbound_pack_store.pack ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (START WITH
  <start_with>);`. A column that has a default, as a serial column has, needs the default dropped first, and the
  sequence of that default dropped with it (the column's default in `\d outbound_pack_store.pack` names it), or
  that sequence stays beside the identity's and `pg_get_serial_sequence` can answer the old one:
  `BEGIN; ALTER TABLE outbound_pack_store.pack ALTER COLUMN id DROP DEFAULT; DROP SEQUENCE
  outbound_pack_store.<old sequence>; ALTER TABLE outbound_pack_store.pack ALTER COLUMN id ADD GENERATED ALWAYS AS
  IDENTITY (START WITH <start_with>); COMMIT;`. An identity that is `by default` shows the same line:
  `ALTER TABLE outbound_pack_store.pack ALTER COLUMN id SET GENERATED ALWAYS;`.
- **`recorded_at` has lost its default, or has another one:** `ALTER TABLE outbound_pack_store.pack ALTER COLUMN
  recorded_at SET DEFAULT now();`. A row stored while the default was another one holds the time that default
  gave, not the database clock, and nothing marks it; compare `recorded_at` of the newest rows in
  `GET /api/v1/outbound/packs` with the time you know the server started.
- **Any other column has a default or an identity:** `ALTER TABLE outbound_pack_store.<table> ALTER COLUMN <column> DROP DEFAULT;`
  or `... DROP IDENTITY;`.

| Log line | Cause | Action |
|---|---|---|
| `OutboundPackStore: missing or altered (columns)` or `(keys and checks)`, or a trigger line that its own repair above sends to a restore (the identity and default lines and the foreign-key triggers have their own repairs above) | A missing or changed part. The check reads the columns (with their identity and default), then the keys and checks, then the triggers, then the foreign-key triggers, and stops at the first kind that fails | The server repairs nothing. This needs a restore of the database from a backup made before the damage: read [restoring the database for the pack store](#restoring-the-database-for-the-pack-store) first |
| A `PgMigrationRunner:` line that names `outbound_pack_store` and says `is at version 0 in schema_meta but its schema already contains tables` | The migration record does not fit the tables | As the row above |
| A `PgMigrationRunner:` line that names `outbound_pack_store` and says it `recorded migration v1` with another SHA-256, or that a recorded hash `is not a lowercase SHA-256` | The recorded migration is not the one this build has, or the record is damaged | Change nothing in the database until you have read, and then follow, [the section on a recorded migration that differs](user-manual/upgrading.md#behaviour-change-a-postgres-store-refuses-to-open-when-its-recorded-migration-differs-from-this-build-the-server-stops-except-for-three-stores) |
| Any other `PgMigrationRunner:` line that names `outbound_pack_store` (most end in the PostgreSQL message), or `OutboundPackStore: schema migration failed` with no such line before it | The schema could not be created, or its record could not be read: a lock wait, a timeout, a lost connection, or a role that lacks a privilege (it needs `CREATE` on the database at every start) | Clear the cause the message gives. With no message, treat it as a lost connection. Then start the server |
| An `OutboundPackStore:` line with `no database connection`, `the schema cannot be read`, `begin failed`, `isolation level failed`, `look-up failed`, `pack insert failed`, `definition insert failed` or `commit failed`; most end in the PostgreSQL message | No connection, a statement timeout (30 seconds by default), a lock wait (10 seconds by default), or another error the message names. `definition insert failed` with no message means that something in the database dropped a definition row, for example a rule. `definition insert failed` with a duplicate-key message on a `definition` constraint means a definition row that has no pack and sits at the id the next pack takes | Find the session that holds the lock (`pg_stat_activity`, `pg_locks`) or end the outage, then start the server. A lock held by DDL, a restore or `VACUUM FULL` is released when that work ends. For a duplicate-key message, run the orphan query of step 1 of the foreign-key repair above, with every replica stopped. For any other error, clear the cause the message gives; remove a rule that someone added. An import writes some of these lines too, on a server that runs: its lock wait is 3 seconds and no start is needed ([imports](#when-every-import-answers-store_unavailable)) |
| `OutboundPackStore: <pack> <version>: the insert stored no row, and no row holds this version or these bytes; check that the sequence of pack.id is not behind the stored ids` | The sequence of `pack.id` is behind the stored ids, as after a restore of the table's rows without its sequence | `SELECT setval(pg_get_serial_sequence('outbound_pack_store.pack', 'id'), GREATEST((SELECT COALESCE(MAX(id), 0) FROM outbound_pack_store.pack), (SELECT COALESCE(MAX(pack_id), 0) FROM outbound_pack_store.definition)) + 1, false);` as the role that owns the sequence (it counts the definition rows too and works on empty tables), then start the server. Each refused start uses one id, so a small gap also closes by itself after some starts |
| `OutboundPackStore: <pack> <version>: the insert returned a bad id`, or `the stored row differs from the one just written` | The sequence of `pack.id` gives a value below 1, or something in the database changes a row as it is written | For the id, the `setval` of the row above. For the row, find what changes the row (a trigger added while the server was starting) and remove it |
| `OutboundPackStore: <pack> <version>: <any other text>` | An unexpected error inside the server | Start the server again. If the line returns, report it to the project |

If the unit stops after the failures (`start-limit-hit`: three starts in 60 seconds), fix the cause
first, then clear the state with `systemctl reset-failed yuzu-server` and start it again. The
trigger and `setval` statements above change no stored pack; run them with every replica stopped.

### Restoring the database for the pack store

A restore ([server administration](user-manual/server-admin.md#backing-up-postgresql-state)) returns
every store in the database to the state of the backup. For outbound requests that is a danger: a
request that was sent after the backup is waiting again, and until its lifetime ends (24 hours by
default, at most 7 days) the sender sends it a second time. A request that was cancelled after the
backup is waiting again too. A request that was accepted after the backup is gone, and its caller key
with it, so a caller that submits it again can send it twice. Accounts, roles and certificates that
were removed or revoked after the backup return, and the audit rows since then are lost. So:

1. Stop every replica and keep them all stopped until step 3 is done. Do not start one to look.
2. Restore a backup that was made before the damage, with its `--ca-dir`.
3. Before you start a server, note which connections are paused, then pause them all in the
   restored database, as a role that can write to it (the restore put each pause flag back to its
   value in the backup):

   ```sql
   SELECT id, paused FROM outbound_connection_store.connection ORDER BY id;
   UPDATE outbound_connection_store.connection SET paused = TRUE;
   ```

   This direct change writes no audit row, so record it yourself.
4. Start the server. It sends no request on a paused connection. First remove or revoke again every
   account, role, token, certificate and connection that was removed or revoked after the backup.
5. List the requests in `pending`, `sending`, `retry_wait` and `needs_resolution`, with a role that
   has `OutboundRequestAll:Read` and reading every page, and search the vendor for each one. Cancel or resolve those the vendor already has, those that were cancelled
   after the backup, and those you cannot account for. Read the lists again until no request is
   `sending` and every request left is one you want sent.
6. Resume only the connections that should send. Keep paused those that were paused in the backup
   and those that were paused after it. The audit rows since the backup are lost with the restore, so
   ask the operators, or use a copy of the audit trail kept elsewhere.

## Importing a pack

An administrator stores a pack file with `POST /api/v1/outbound/packs` ([the REST
reference](user-manual/rest-api.md#outbound-packs), [what a pack decides](outbound-pack-format.md#importing-a-pack)).
The caller must be an active local account that holds the `Administrator` role directly (while RBAC is on, an active OIDC
account with the same direct grant also passes); an administrator's API token
passes the MFA step, so a program can import with one. An imported pack is a record: no send, connection check or replay
preview uses it, and a connection cannot name it. So an import that went wrong has not sent anything. What it leaves is a
stored file that no route removes.

### An import was refused, or its answer was lost

Read `error.reason` of the answer, and the `outbound.pack.import` rows of the [audit log](user-manual/audit-log.md), which name the reason (the rows of a refused credential or administrator hold a fixed text instead) and never hold free text from the file. A refusal has no `error.reason` in some cases: read the status
and the header as the table says.

Every `503` of an import except `outcome_unknown` means: this request stored nothing. If an earlier request with the same
file had no clear answer, that one may have stored it: send the same file again. A `401` or `403` on that second try does not
settle it either: sign in again, or read the list.

| Answer | What it means and what to do |
|---|---|
| `400` `invalid_sha256`, `invalid_origin` | The query is wrong. Give `sha256` once as 64 hex digits and `origin` once as 1 to 200 printable ASCII characters, percent-encoded (`+`, `&`, `#`, `%` and the space need it) |
| `400` `digest_mismatch` | The SHA-256 of the body is not the one you gave. The answer and the audit row show both. The usual cause is a client that changed the bytes: send the file with `curl --data-binary`, never `-d`, and work the digest out from the same file |
| `400` `invalid_pack` | The parser refused the file. The answer and the audit row name the parser's fault, and the place in the file when there is one (JSON that cannot be read, a file that is not a JSON object and an unknown key at the top level have none, for example), never a value. Correct the file and import it again |
| `401` | No valid credential, or the MFA proof of the session is too old (the answer then names the step-up). Sign in again, or give a fresh proof |
| `400` `name_reserved` | The name does not start with `custom_`. Rename the pack so that it does |
| `403` `not_administrator` | The caller does not hold the `Administrator` role itself: a role held through a group, an elevated session, a custom role and, while RBAC is off, an OIDC session are refused. Import with an account that holds the grant itself. At a site that signs in with OIDC only and has RBAC off, a grant alone does not help. Import with a local administrator (under `--auth-mode=sso-only` that is the break-glass account, while it is armed and if it holds `role=admin`), or turn RBAC enforcement on by the procedure in [Enabling RBAC](user-manual/rbac.md#enabling-rbac): that needs a local administrator too and changes access for every account |
| `403`, no `error.reason` | A service-scoped token, an MCP-tier token, an engine principal or a SAML session (the MFA step-up check refuses it), or a caller without `OutboundPack:Write`, or a cross-site cookie write. Each refusal has its own message. An engine principal is refused by the central step-up check and leaves an `mfa.step_up.required` row, not an `outbound.pack.import` row |
| `409` `version_exists` | Another file with this name and version is stored. The answer gives its digest. Nothing was overwritten. Give your file a higher `version` |
| `409` `pack_limit` | 200 imported versions are stored. See [The 200 limit](#the-200-limit-and-no-removal) |
| `411` | The request gave no `Content-Length` (a chunked body). Send the file with `curl --data-binary @<file>` and the header `Content-Type: application/octet-stream` |
| `413`, `415` | The body is over 256 KiB or holds more than 20,000 JSON values, or its `Content-Type` is not `application/octet-stream` or `application/json` |
| `500` `damaged` | A stored row does not agree with itself: the row just written, read back, or the row already stored for this file or for this name and version. This request stored nothing. Do not send it again until you have read the server log (the line names the digest of the file, or the id of the row when a column holds a value this store never writes) and `GET /api/v1/outbound/packs` |
| `503` `check_failed` | This request stored nothing. A fault of the server's own digest or parser: if it repeats, read the server log. Send the request again |
| `503` `store_unavailable` | This request stored nothing. The import had no turn within 4 seconds on this server, no database connection within 4 seconds, no database lock within 3 seconds, or a statement failed. Send the same file again; if it repeats, see [When every import answers `store_unavailable`](#when-every-import-answers-store_unavailable) |
| `503` `administrator_unavailable` | This request stored nothing. The authorization store could not say whether the caller is an administrator. Send the same file again |
| `503` `outcome_unknown` | The answer to the database's commit was lost, or the server failed while it built the answer after the commit, so the pack may or may not be stored. **Send the same file again.** If it was stored the answer is `200` with `already_stored` `true` and the row of the first import; if it was not, this call stores it. Nothing is stored twice |
| `503`, no `error.reason`, the header `Sec-Audit-Failed` | The `attempted` audit row could not be written, so this request stored nothing. Send the same file again when the audit log is available. A `503` with this header and the reason `outcome_unknown` means that the result row was lost as well |
| `503`, no `error.reason`, no `Sec-Audit-Failed` | Read the message. `service unavailable` means that the import is not wired in this server, a fault that lasts until the server restarts. Any other message comes from the check of the session or from the MFA step-up check, and names its cause; it can hold a `retry_after_ms`, and then a later try can pass. This request stored nothing |
| `200` or `201` with the header `Sec-Audit-Failed` and `audit_persisted` `false` | The pack is stored; its result row was not written. Record the import yourself |

An import whose answer never reached you (a dropped connection, a timeout) is the same case: send the same file
again. The parser reads the file before the store is asked: if it refuses the file, the answer is
`invalid_pack` even when the bytes are already stored. Then read `GET /api/v1/outbound/packs` and compare `digest`
with the SHA-256 of your file; `recorded_by` and `recorded_at` on the row tell you whether your request stored it. Bear in
mind that the list answers `500` (`damaged`) when any one row holds a value this store never writes: then send the file again
instead, which answers for that file alone.

An `attempted` row with no result row means the outcome was not recorded: the request stopped, or the answer was lost.
No metric counts imports, and the audit rows are the only record: look for `attempted` rows without a result row, joined by the
correlation id (`cid=`), and settle each with the list and the digest.

### When every import answers `store_unavailable`

Imports on one server take turns, so a stuck import holds at most one database connection of its server. Every other
import waits at most 4 seconds for its turn, 4 seconds for a connection and 3 seconds for the database lock that the
imports of all servers share, then answers `store_unavailable`. (While a synchronous standby is missing an import can wait longer, because its `attempted` audit row
waits for the standby too.) The server log has a line `OutboundPackStore: import <digest>:`
that names the cause: no turn, no free connection, the lock (`import lock failed`) or a failed statement. Four failures
are logged without the prefix `import <digest>:`: `begin failed`, `lock timeout failed`, `import look-up failed` and
`definition insert failed`. One stuck holder of the database lock
fails every import on every server. An import that waits for its turn holds one request thread for up to 4 seconds: stop a
script that keeps sending imports before you look further.

Find the holder and the waiters of the import lock (this query was run on PostgreSQL 18 on a throwaway database):

```sql
WITH k AS (SELECT hashtextextended('outbound_pack_store:import',0) AS key)
SELECT l.pid, l.granted, a.state, a.xact_start, now()-a.xact_start AS open_for,
       a.wait_event_type, a.wait_event, left(a.query,60)
  FROM pg_locks l JOIN pg_stat_activity a USING (pid), k
 WHERE l.locktype='advisory'
   AND l.classid=((k.key>>32)&4294967295)::oid AND l.objid=(k.key&4294967295)::oid AND l.objsubid=1
   AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
 ORDER BY l.granted DESC, a.xact_start;
```

Run it in Yuzu's own database: it shows that database only. The row with `granted` `t` is the holder. Read its state before you end it:

- **No row, one server alone answers `store_unavailable`, and its log says `another import on this server holds the turn`**: an import on
  that server waits for a database host that is gone. Import through another server. In a test the wait ended after about 2
  minutes when the network to the database was cut, and had not ended after 150 seconds when the database was frozen: if it does not end, restart that server.

- **`idle in transaction`**: its server stopped or vanished between two statements (a paused or lost host, a partition).
  With PostgreSQL's defaults nothing ends such a session soon: `idle_in_transaction_session_timeout` is 0 (off), and the
  first keepalive goes out after the operating system's time, 2 hours on Linux. `SELECT pg_terminate_backend(<pid>)` rolls its import back; that import stored nothing, and the next import can take the lock.
- **`wait_event` `SyncRep`**: the commit is waiting for a synchronous standby. PostgreSQL has
  already committed on its own side. Ending the session keeps the pack on this server, and it may be missing on the standby. A wait for a standby has no time
  limit from the server's statement timeout. Bring the standby back ([high-availability PostgreSQL](user-manual/ha-postgres.md)
  says when writes stall) rather than ending the session. After a failover, read `GET /api/v1/outbound/packs` and import the
  file again if its row is missing; the same file is stored once.
- **An erasure block left open** ([below](#erasing-the-name-of-the-account-that-imported-a-pack)): the table is locked for writes until
  the session commits or rolls back, and imports fail at the table's lock. That session does not hold the import lock, so the
  query above does not show it: look in `pg_stat_activity` for a session that is `idle in transaction` with a `query` from the block. The same lock stops a server start that has a new shipped
  pack to record. End the block with `ROLLBACK;` in that session, or end the session, which rolls it back. Type `COMMIT;` only if you ran the block and made both checks that follow it: a commit can leave the guard trigger off.

After you end a holder, the answers of earlier imports remain unclear: send each of those files again, or read the list.

### A pack that was imported holds a password

Change the password, key or token at the vendor. Do not wait for anything in Yuzu to remove it: no route removes an imported pack,
the text of a file is not scanned for a secret, and a database backup keeps the bytes. Every administrator who can
read the packs (`OutboundPack:Read`) can read the file from `GET /api/v1/outbound/packs/{id}/content`, and a database
backup taken since the import holds it as well. Treat the old secret as disclosed to them. Then import the corrected file
under a higher `version`, so that the stored list has a file that holds no secret beside it. The file with the secret
is stored for good, and the corrected file uses one of the 200.

The `origin` text is a second permanent free-text field. It is stored for good, shown to every reader of the packs, copied
into the `outbound.pack.import` audit rows (kept for the audit retention period, 365 days by default) and sent in the URL,
where a proxy may log it. Put no secret and no person's name in it; give a change number. If one was put there, change
the secret at the vendor, treat the audit rows and any proxy log as holding it, and see the next sections for what a database
administrator can erase.

### The 200 limit, and no removal

At most 200 imported versions are stored, counted across every name. The 201st import is refused `409` `pack_limit`.
Nothing in the product removes an imported version or raises the limit, the database refuses a `DELETE` and a `TRUNCATE` on the
tables, and the limit has no setting. So a production database that reaches 200 cannot import another version, and every correction of a file uses another of the 200. Import a release, not every build of a pipeline, and do not let a script loop over
an administrator's API token. Do not switch
the triggers off to remove a row: the one change this page gives for the tables is the erasure of an account name and an origin
below.

Count what is stored with the entries of `GET /api/v1/outbound/packs` whose `source` is `imported` (`total` counts the shipped
versions as well; the list holds at most 1000 entries and `truncated` says when it holds fewer):

```bash
curl -sS -H "Authorization: Bearer $YUZU_TOKEN" "$YUZU_URL/api/v1/outbound/packs" \
  | jq '[.data.packs[] | select(.source == "imported")] | length'
```

When an import that adds a pack brings the number stored to 160 or more, the server writes one WARNING line to its log with the
number stored of the 200.

### Restore, failover and the ids of packs

A restore to a backup taken before an import, or a standby that lacked its last transactions when it was promoted, loses that
import together with its audit rows, because both are in the one database. The same file is stored once, so the rule is: list the
packs, then send each file that is missing again. The new row may take the id that the lost one had, so two `success` rows in an
audit trail kept elsewhere can name one id and two digests: the digest in the row tells them apart.

A restore of a backup that holds an account name brings `recorded_by` back; run the erasure again. If a restore of the table's rows
left the sequence of `pack.id` behind the stored ids, imports answer `store_unavailable` and the log shows a duplicate key on
`pack_pkey`. Each try uses one id, so it ends by itself; the `setval` statement in the table of start-up lines above (the row about
the sequence of `pack.id`) ends it at once. Run it with every replica stopped.

### Erasing the name of the account that imported a pack

The column `recorded_by` of an imported pack holds the account name of the administrator who imported it. That is
personal data. The row cannot be changed through the server, so it stays after the audit row of the import has
expired. Erasing it is a change made by a database administrator who owns the table, as the personal-data
redaction of the access review tables is: follow the procedure in [Periodic access
reviews](auth-architecture.md#periodic-access-reviews-soc-2-cc62) (item 4, "Deliberate no-prune"), which also says to
re-verify that the guard triggers are enabled again. Yuzu writes no audit row for it. Keep a change record of your own:
who ran it, which rows (the ids you read first), when, and the ticket that asked for it.

**What holds the name, and what this erases.**

- `outbound_pack_store.pack.recorded_by`, for each imported version: erased below.
- The `principal` of the audit rows `outbound.pack.import` (and the login, session and other rows of the same account): the
  audit store has no guard triggers and keeps rows for the audit retention period (365 days by default). Erase or
  export them as your audit policy says.
- `source_ref` of the version holds the text the importer typed as `origin`. If it names a person, it is free text in the
  same row: the statement below does not change it. `source_ref` has no check beyond `NOT NULL`, so a database administrator can
  set it in the same `UPDATE` (add `source_ref = 'erased'` to the `SET` list); that variant was not tried. The `origin` is
  also in the audit rows.
- The file's own bytes hold whatever its author wrote, and cannot be erased.
- **A database backup keeps a copy of all of this.** Erasing the live row does not change a backup, and a restore of a
  backup brings the name back. Follow the backup retention of your site.

**The statement.** The migration of the store (`migration_v1_sql` in `server/core/src/outbound_pack_store.cpp`)
makes the schema `outbound_pack_store`, the table `pack`, and on it two guard triggers: `pack_no_change` (a row
trigger, `BEFORE UPDATE OR DELETE`) and `pack_no_truncate` (a statement trigger, `BEFORE TRUNCATE`), both running
`pack_store_refuse_change()`. `definition` has `definition_no_change` and `definition_no_truncate`. Only `pack_no_change`
stands in the way of the update. A check on the table, `pack_recorded_by_matches_source`, requires `recorded_by` to
be non-empty for an `imported` row, so the name is replaced by a fixed word and not by an empty text. Run it as the
role that owns the table, in a `psql` session, in one transaction, and replace `<account name>` with the account's name
(double any single quote in it). Do not run it while a server with a new shipped pack is starting, and before you begin set a
limit so that a transaction you forget is ended by the database (for example
`SET idle_in_transaction_session_timeout = '10min';`; this setting is not part of the block that was tried). Read the rows first:

```sql
SELECT id, name, version, recorded_by, recorded_at
  FROM outbound_pack_store.pack WHERE source = 'imported' AND recorded_by = '<account name>' ORDER BY id;
```

```sql
BEGIN;
ALTER TABLE outbound_pack_store.pack DISABLE TRIGGER pack_no_change;
UPDATE outbound_pack_store.pack
   SET recorded_by = 'erased'
 WHERE source = 'imported' AND recorded_by = '<account name>';
ALTER TABLE outbound_pack_store.pack ENABLE TRIGGER pack_no_change;
SELECT tgname, tgenabled FROM pg_trigger
 WHERE tgrelid = 'outbound_pack_store.pack'::regclass AND NOT tgisinternal ORDER BY tgname;
```

The block ends at the `SELECT`, and the transaction remains open. Check that the `UPDATE` reported the number of rows you
read, and that the `SELECT` shows exactly two triggers, `pack_no_change` and `pack_no_truncate`, both with `tgenabled` `O`.
If both are so, type `COMMIT;`. If either is not, type `ROLLBACK;`. The `ALTER TABLE` takes a lock that makes every other
session's write to the table wait until the end of the transaction, so an import, or a server start that records a new shipped
pack, fails while you check; plain reads are not blocked (measured). The trigger is on again before the commit. The server's
start check refuses a start when a guard trigger is not in its ordinary state (`O`), so a session that commits with a trigger
left off stops the next start.

**What was tried.** The block was tried on PostgreSQL 18 on a throwaway database, on a table, its constraints and its two guard
triggers rebuilt from the migration: the `UPDATE` reported the rows, both triggers were `O` afterwards, `recorded_by` read
`erased`, and a later `UPDATE` outside the block was refused again. The server's start check after it was not tried, and
neither was the `definition` table. Read the rows again afterwards: `recorded_by` reads `erased` and the list answers `200`.

## What the audit trail records

Each operator action (cancel, resolve and replay) writes an `attempted` audit row first; if that row
cannot be stored, nothing changes and the call answers `503`. If the request still owes the sender's
outcome row, that row is written next (and the call answers `503` with nothing changed if it cannot be).
After the change it writes the outcome row. The rows name the
action, the request id, the generation, the state before and after, the attempt number and the
operator. The free-text `note` you may add goes to the audit row only. The vendor reference is never
written to the audit row (only whether one was given and its length), and neither is the preview token of a
replay. A `send_again` or replay refused as `check_open` or `duplicate_found` on the first read of
the request writes no row; one refused only on the second read writes `attempted` and then a
`denied` row. The sender's duplicate look of a delivered request writes
`outbound.request.duplicate_check` rows of its own (see [a delivered request is flagged as a
possible duplicate](#a-delivered-request-is-flagged-as-a-possible-duplicate)). A replay refused as
`wrong_state`, `attempt_mismatch`, `payload_expired`, `effect_unknown`, `not_replayable` (with the
refusal) or `preview_stale` writes an `attempted` row and then a `denied` row with the reason. A
replay refused as `queue_full` writes `attempted` and then a `failure` row (`reason=queue_full`). An
action whose commit failed after its statement matched writes a `failure` row with
`reason=outcome_unknown`, and the call answers `503` `outcome_unknown`: read the request to see
whether the change was made, then make the same call again. A request that does not exist when it is
first read, a request store that is not open, and a repeat of an action that already took effect
when the request is first read write no row; a malformed body writes one `denied` row. A preview
writes no `outbound.request.*` audit row, except the `outbound.request.preview` denied row that an
engine principal's refused call writes. The system also writes the rows it writes for any call: over
MCP the generic `mcp.preview_outbound_request` row, and over REST the standard
`auth.permission_required` denied row when the permission gate refuses the caller
(`auth.approval_required` for a supervised MCP-tier token). See the [audit
log](user-manual/audit-log.md).

An import of a pack writes `outbound.pack.import` rows: an `attempted` row before the pack is stored and a row for the result
(`success`, `denied` for a refusal of the caller's credential or authority or of the file, `failure` for a fault of the server).
The rows name the pack's name, version, digest, size, registry version, number of definitions and the origin as the importer
stated it, and whether the version was already stored. When the answer cannot be built after the `success` row was written, the
server answers `503` `outcome_unknown` and a `failure` row with `outcome=unknown` and the same `cid` follows: the pack is stored. A refusal of the file or the store names its reason, with both digests
of a mismatch, the stored digest of a clash, or the parser's fault code and place. They hold no free text from the file: only
the pack's name, version and registry version, counts and digests, and the origin. The rows of a service-scoped, MCP-tier or
administrator refusal hold a fixed text and no reason; an engine principal leaves an `mfa.step_up.required` row instead. The reads of the stored packs write no row on REST ([audit
log](user-manual/audit-log.md)).

Ending a request as `expired` writes no audit row of its own; the count is logged. What stays for an
expired request is its record in the store, whose variable values are removed 30 days after it ended
and which is deleted 180 days after it ended (with its attempt records; a request whose audit row is
still owed is kept until it is written), and the audit rows already written for it (its submit row,
and the rows of any attempt that was made).

## Who to ask

- **A request answers `404` that you know exists**: with `OutboundRequest:Read` alone you read the
  requests you submitted. Reading every submitter's requests, the connection health and the
  Integrations panel needs `OutboundRequestAll:Read`, which only the Administrator role holds as
  shipped. A list that shows fewer requests than you expect, or none, has the same cause.
- **Giving a role the wider read.** No route, tool or page edits the permissions of a custom
  role. Adding `OutboundRequestAll:Read` to one is a direct database write to the role, followed by a
  restart of every server, and the write leaves no audit row. An added grant row shows at once for a list or
  get; the health read, the panel and engine principals need the restart. The statement and the check are
  under "Custom Roles" in the [RBAC guide](user-manual/rbac.md#custom-roles-planned). If the Administrator
  role itself lacks the grant, restart that server and then every other server: the start-up seed adds
  it again unless it was recorded as revoked, and a server that already answered "no grant" keeps that
  answer for the health read, the panel and engine principals until it restarts. A grant recorded as
  revoked is restored with the same statement, using `Administrator` as the role.
- **Cannot act (`403`)**: you need `OutboundRequest:Write`, which only the Administrator role
  holds by default. No other permission is checked, but to resolve or replay another submitter's request
  you also need `OutboundRequest:Read` and `OutboundRequestAll:Read` to read the `attempt_no` that both
  calls take. An engine principal, a service-scoped token and an MCP operator-tier or read-only
  token cannot resolve or cancel. Ask the administrator who manages roles.
- **Cannot decide**: ask the owner of the ticket or record in the vendor system.
- **Rows that do not clear, repeated `503`s, `unreadable_row`**: ask the server administrator;
  the logs name the request id. A get answers `503` with a retry hint when the store cannot be
  read, so repeat it. It answers `422` `unreadable_row` only for a stored row that cannot be
  parsed: cancel or abandon still reaches such a row by id, except while it owes the sender's audit row.
- **Repeated `503`s on a list, a get or a preview (an internal error with `retry_after_ms` on MCP) that are not a store outage**: the stored RBAC setting may not read
  as on (turned off elsewhere and not yet adopted here, or missing or non-canonical), or the token owner's
  role may not be readable. Read `GET /api/v1/rbac/enforcement` on each server (`unconfirmed` reports that
  server's cached view, so it can read `false` while the stored setting is not on; compare `enabled` between
  servers), `yuzu_server_rbac_read_degrade_total` by `reason`, `yuzu_server_rbac_breaker_open`, the
  `YuzuRbacReadDegraded` alert and `yuzu_auth_get_user_role_store_error_total`. If the `503`s continue after
  a database promotion or restore, follow "RBAC after a restore or promotion" in
  [Server administration](user-manual/server-admin.md#backing-up-postgresql-state): it sets enforcement before the restart. The scope
  check writes no audit row for any caller; the server log says `outbound request read scope could not
  be resolved` with `reason=authority_unconfirmed`, at most one line in 60 seconds for each reason on each server.
  It names no route and no account. `reason=unwired` is a server defect, not a store fault: report it.
- **A request that stays held with `authority_unavailable`** (counted under that reason in
  `yuzu_server_outbound_authorization_refused_total`): the sender could not confirm that its submitter may
  still send. Read `GET /api/v1/rbac/enforcement` on each server (`unconfirmed` reports that server's cached
  view, so it can read `false`; compare `enabled` between servers), check `yuzu_server_rbac_breaker_open` and
  the `YuzuRbacReadDegraded` alert, and repair what they point to: the stored `rbac_enabled` setting, or the
  store that holds the account and its grants. If the hold continues after a database promotion or restore,
  follow "RBAC after a restore or promotion" in
  [Server administration](user-manual/server-admin.md#backing-up-postgresql-state). The request is tried again
  once the check answers, and it still expires at its own expiry time, so a long hold ends it `expired`.

## Known limits

- Yuzu cannot verify an operator's "delivered" or "not delivered".
- Sending again accepts a possible duplicate (class D). For a class C request the sender's duplicate
  look may flag one after the request is delivered; it is only a flag, and a clear look is not proof
  (see [a delivered request is flagged as a possible
  duplicate](#a-delivered-request-is-flagged-as-a-possible-duplicate)).
- A request that still owes the sender's outcome row when you cancel, resolve or replay it gets that
  row written first, so the owed row is written after your `attempted` row and before your outcome row.
  The sender itself (which may only just have settled the request and not yet stored its own row) or
  the background reconciler can write the same row at the same moment, which leaves two rows for one
  attempt. Your cancel, resolve or replay does not wait for the reconciler's minimum age, so when the sender
  was only a moment behind, two rows are the usual result. The row your action writes is marked
  `reconciled=true`; the duplicate is over-recording, not a lost row and not a second send.
- While the audit store cannot take rows, `cancel`, `resolve` and `replay` answer `503` and change nothing. The
  sender is not stopped by that refusal and, while it can store its own rows, keeps sending the
  requests that do not owe a row (a `retry_wait` request that owes its row waits), so a
  cancel cannot be relied on to stop a delivery in that window, and a keyed `dead` head cannot be
  released. Restore the audit store first (alert `YuzuOutboundAuditOwed`; see [The audit trail is
  behind](#the-audit-trail-is-behind)).
- Cancel and abandon read only the row's classifying columns, so they work on a row the normal read
  cannot parse (`422` `unreadable_row`). The exception is a row that still owes its sender audit row:
  the server must read the whole record to write that row, so the call answers `503` with a retry
  hint until the row is readable or the audit debt is cleared. Mitigation: contact the administrator
  of the platform.
- A cancelled, abandoned, dead or expired request keeps its caller key; a retry as a new request needs
  a new key (a `dead` request can instead be replayed as the same request). Search the
  vendor for the record before either, unless [the request shows that nothing was sent](#when-to-search-the-vendor-first).
- A `503` `outcome_unknown` from `cancel`, `resolve` or `replay` means the commit failed and it is not
  known whether the change was made. It has no `Retry-After`, the server does not retry it, and it is not
  the `503` of an audit or request store that is down (that one changed nothing). Read the request: its
  state, reason and generation show whether the change was made. The same call can then be made again; it
  answers a repeat when the change was made and the request has not moved on (see [Repeating a
  call](#repeating-a-call) for the approval it needs over MCP and for a repeated cancel).
- A replay works on a `dead` request that still holds its variables: a `dead` request without an
  ordering key loses them 30 days after it ended (`payload_expired`), and one that has an ordering key
  keeps them until an operator cancels it, or replays it and it then ends. A replay sends the stored variables, so it cannot correct
  them. A request whose latest claim's attempt may have reached the vendor is refused (`effect_unknown`);
  the check does not cover the attempts of earlier claims, so after an earlier `send_again` read those
  attempts and search the vendor first. Search it first for each request of a backlog,
  unless [the request shows that nothing was sent](#when-to-search-the-vendor-first): Yuzu does not check that the vendor created
  nothing before it answered. There is no bulk replay and no count limit on the replays of
  one request. A replay on a paused connection waits at most the request's 24 hour lifetime, then the
  request ends `expired`: resume the connection first. After an outage, replay a large `dead` backlog
  in batches. Check that the connection is unpaused, then replay one request first: when nothing is queued
  on the connection an open breaker stays open, and that request is the test. It is a real send, so an
  ambiguous answer leaves it in `needs_resolution`. Wait until the connection reads **Circuit
  closed** in the Outbound connections panel, then replay the rest. Keep each batch
  under the queue headroom (a replay adds a queued request to the global count and the byte total, and to
  its submitter's count unless the request holds an ordering key, which already counts there), and small
  enough to be sent within 24 hours at the connection's pace, because a replayed request that is not sent
  by then ends `expired` and cannot be replayed. Watch `yuzu_server_outbound_queue_depth`.
- A preview is what the next send would be now. It does not promise success: it does not run the
  submitter's re-authorisation, spacing, the circuit breaker, quota, the credential or the transport
  checks, so a send can still be refused or held. It never shows a personal value or the credential.
- A key holds back later requests of the same connection and submitter only, and promises no arrival
  order at the vendor while an earlier attempt may still be in flight (the vendor can act on a request
  whose outcome was unknown after you resolve it). Two submitters' requests are not ordered against each
  other.
- An unreleased keyed `dead` request keeps its row and variable values until an operator cancels it, or replays it and it then ends, and
  holds its own submitter's share of the queue cap (not the global count or byte cap); one submitter's
  unreleased keyed `dead` requests fill only that submitter's own cap.
- A key held by a `dead` or `needs_resolution` request has no metric or alert of its own in this
  release; use the single get (`blocked_by`). A key held by a `retry_wait` request that owes its audit
  row raises `YuzuOutboundAuditOwedStale` once the oldest owed row has been unchanged for over 5
  minutes, for 5 minutes in a row.
- A `retry_wait` request that owes its outcome audit row is not retried until the row is stored: at
  least until the reconciler's first pass after it has been unchanged for 10 seconds (passes run every
  30 seconds), and while the audit store cannot take the row. A `pending` request that already has the
  flag set is still claimed, and its earlier attempt then gets no row of its own; no statement of the
  store leaves a pending request owed, so this applies only to a row set that way by hand or restored with
  the flag set. The oldest-owed-age gauge counts such a row, so the alert shows it. Such a request
  clears itself at its next claim or at its expiry, with nothing to do to it, and a cancel of it
  answers `503` until then.
- A row the reconciler cannot build (only by a hand edit or a restore that breaks the schema) is
  skipped on every pass and stays first in its page, so 100 or more of them stop the reconciler
  storing any other owed row, and the owed `retry_wait` requests are then held until they expire.
  The reconciler's warning names a request whose stored columns give no outcome to record. A row
  the checked parser refuses shows in
  `yuzu_server_outbound_audit_reconciled_total{result="skipped"}`, the owed-row gauges and the
  store's error log, none of which names the request.
- `needs_resolution` requests hold queue capacity until an operator acts. Nothing expires them, and
  nothing resolves one except the check of a class C request, which marks a request `delivered` when
  it finds one row and otherwise leaves the decision to you. Its finding of none is not proof that no record
  exists, and nothing is sent again by it.
- Client certificate (see [A client key or certificate is held or refused](#a-client-key-or-certificate-is-held-or-refused)):
  the key is a file you put on every server that can send, and only the server that leads sends; nothing warns
  before our certificate expires, and `YuzuOutboundClientKeyHeld` fires only once the holds
  `client_key_unavailable` and `client_certificate_expired` have started; the vendor receives the certificate
  only when it asks for one, and nothing reports a vendor that does not; a token endpoint at another host or
  port is called without it; a direct database edit of the certificate or the key name is not detected,
  because the credential is not bound to them; the key is a plain file protected by its owner and mode.
- TLS trust settings (see [A vendor's certificate is refused](#a-vendors-certificate-is-refused)): nothing
  warns before a certificate in a bundle expires, and an expired bundle refuses every send until its requests
  expire; a pin is the server's own key and is no substitute for a revocation check, and none is made; a
  bundle replaces the system trust store for its connection; a token endpoint at another host or port gets
  the version floor only; a connection whose settings row cannot be read makes the list and health reads fail
  for every connection until it is repaired in the database.
- The MCP step-up table is data only; the approval ticket is the control for the MCP tools.
- An imported pack is stored for good and is not checked by Yuzu beyond its shape (see [what a pack
  decides](outbound-pack-format.md#importing-a-pack)). No route removes one, at most 200 are stored, and the account
  name of the importer is kept in the row until a database administrator erases it ([how](#erasing-the-name-of-the-account-that-imported-a-pack)).
