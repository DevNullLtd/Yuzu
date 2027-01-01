# Outbound sender: claim, send intent, settle, recovery, retries and the audit reconciler

The server holds a durable queue of outbound requests ([outbound requests](outbound-requests.md)).
The sender takes one request at a time off that queue on the leader, repeats every check that was
only advisory at submit time, opens the credential, renders the request, writes a durable record
that it is about to send, sends it once through the outbound transport, and records what came
back. If the server stops or loses leadership partway, the next leader recovers the request without
repeating a mutation whose send may already have started (an ambiguous send is never repeated; a
read that failed, a not-sent, a refused-credential or a throttled answer waits and is sent again,
see "What a result does"). For a mutation whose pack declares guarantee class C, the sender also asks
the vendor whether the record exists, with the pack's check request: see "The automatic check of a
class C request". That check is a read; it never sends the mutation again.

Requests reach the queue through the submit surface ([outbound requests](outbound-requests.md)).
The sender only sends what was submitted there. One outbound pack ships
([ServiceNow](outbound-servicenow-pack.md)), so data leaves only when an account holding `OutboundConnection:Write` creates a
connection that allows one of its definitions and a local account holding `OutboundRequest:Execute`
(an Administrator by default) submits a request for it.

Five things build on that claim and recovery: at most one request is `sending` per connection (the
read of a duplicate look holds no claim and can overlap it) and a small pool of workers serves the
queue, a request that was not sent waits a backoff (and a vendor's `Retry-After`) before the next
attempt, a minimum interval is kept between the sends to one connection, a throttle answer holds
every connection of its quota group and a budget the vendor declares in headers is kept ([quota
groups](outbound-quota-groups.md)), and a reconciler writes the outcome audit row that a failure
left missing. There is no automatic re-send of a request whose send may have taken effect, whatever
its guarantee class (known limits below).

## One attempt

The order is fixed. Nothing before step 8 writes a byte to the request's destination (the one
earlier network call is the token call of an OAuth connection in step 5, to the token endpoint), and
every refusal before step 8 leaves no `attempt` row. The table describes the send of a request. The
check of a class C request (a claim whose request waits in `needs_resolution`) goes through the same
steps with the differences listed in "The automatic check of a class C request".

| Step | What happens |
|---|---|
| 1 | The job runs on the leader only (`outbound_request.deliver`, its own thread, which runs four workers). One worker's pass expires requests past their time (when any ended `expired`, the server logs one warning with their number and nothing else: no id, connection or vendor text) and reclaims expired claims; every worker then claims, each pass handling at most 20 requests. The worker that does the housekeeping also makes a duplicate look, but only when its own claim attempted nothing (see "The duplicate look of a delivered class C request"). |
| 2 | **Claim**: one statement picks the request that is due first, of two kinds that share one order by due time (so neither starves the other): the oldest due `pending` or `retry_wait` request, to be sent (a `retry_wait` request that still owes its outcome audit row is skipped until the row is stored, see "The audit reconciler"), or a `needs_resolution` request whose check is due, to be checked (it owes no audit row; see "The automatic check of a class C request"). The request must be on a connection that has nothing `sending`, that is not one the sender names as held (see "Quota groups") and whose circuit is not open (see "Circuit breaker"); a request with an ordering key to be sent also has no earlier request of its key still `pending`, `sending`, `retry_wait`, `needs_resolution` or `dead` (see "Ordering within a key"; a check is a read by the head itself and is not held back by that rule). The statement moves the request to `sending`, gives it a new attempt token and a claim that ends two minutes later, and returns it. The statement carries the leader epoch fence, so a former leader claims nothing. See "One request in flight per connection". |
| 2a | **Spacing**: when the connection is inside its minimum interval, or is held after a refused credential (see "Spacing"), the claim is given back unsent: the request goes to `retry_wait` with the reason `paced` (the stored reason is kept when an audit row is still owed, which with the claim guard applies to a `pending` request that carries the flag, see "The audit reconciler"), due when the wait ends (rounded up to whole seconds, at least one). No audit row, no `attempt` row, nothing read or sent. |
| 2b | **Circuit breaker**: when the connection's breaker is open, or half-open with its one test already in flight, the claim is given back unsent like step 2a (`retry_wait`, reason `paced`, due when the wait ends, at least one second). No audit row, no `attempt` row, nothing read or sent. A connection whose breaker is open is normally not claimed at all, so this is the rare case (see "Circuit breaker"). When the wait has ended and no test is in flight, this request becomes the test and the attempt goes on. |
| 3 | **Reauthorise** on one snapshot of the connection (below). |
| 4 | **Re-validate** the connection row: host, port, path prefix and scheme are judged again, because rows are not re-validated when read. The URL is always built `https`. |
| 4a | **Quota admission**: the connection's quota group (its `quota_group`, or the connection alone when it has none) may be held by a throttle answer, or the pack's declared budget may be used up for the current window, or the first answer of a declared pack may still be awaited (see "Quota groups"). Then the claim is given back unsent, as in step 2a: `retry_wait`, the reason `paced`, due when the wait ends (rounded up to whole seconds, at least one); no audit row, no `attempt` row, no credential opened. Otherwise, for a pack that declares a budget, one unit of it is reserved for this attempt. |
| 5 | **Open the credential** on that snapshot. A scheme `none` connection has none. A connection with the scheme `oauth2_client_credentials` asks for an access token instead (after the quota admission, so a token fault gives the reserved unit back): a cached one when the cache holds a fresh token for exactly this row, otherwise one fetched from the token endpoint, which opens the credential (the client id and secret) to do it. See "OAuth access tokens". |
| 6 | **Render** from the request's stored variables, the connection's path prefix and a wire key derived from the request id and generation. A render fault is terminal. |
| 7 | **Prepare and inject**: the transport request is built and the credential header added (for an OAuth connection, `Authorization: Bearer` with the access token). The transport still vets every resolved address. |
| 8 | **Claim room, then send intent**: first the claim must have room for a whole send (the send deadline, the transport's drain wait and a margin must all fit before the claim ends); if not, the request is held (`claim_too_short`): the claim is released to `retry_wait` and the throttled held row (`outbound.request.authorization_revoked`, result `held`) is written, but no `send_intent` audit row and no `attempt` row. Then the audit row `outbound.request.send_intent` is written first (if it cannot be stored, nothing is sent), then the `attempt` row. The insert checks the token, the claim's expiry and the epoch; zero rows means no send. |
| 9 | **Pre-send recheck**: still leader, no stop request, and the claim still has room for a whole send, by the same arithmetic as the check before step 8 (the clock moves between the two). This is stricter than the spec, which only needs the claim to be live: a request that starts late is held, not sent. The narrow case where the room runs out only after the intent was written is not a hold: the `attempt` row exists, so the claim expires and the request ends `needs_resolution`. |
| 10 | **Send** with a 30 second deadline. The unit reserved in step 4a counts as spent from here on; only a transport answer of not sent gives it back. |
| 11 | **Wipe** the injected header value as soon as the send returns. The next attempt rebuilds and injects again from scratch. |
| 12 | **Classify** the result and map it to a state and a wait (below). For a definite answer of a pack that declares budget headers they are read here; then the holds are applied: a throttle holds the quota group, a refused credential holds the connection (see "Quota groups" and "Spacing"). |
| 13 | **Settle**: the new state, the attempt's result and `audit_owed` are written in one transaction. A settle that cannot run, or is stale, writes only the late result to the `attempt` row and counts `stale_settlements_total`; this includes a sender that knows it has lost leadership. A late finding of more than one row also sets `duplicate_found` on the request. |
| 14 | **Outcome audit** row `outbound.request.outcome`, then the `audit_owed` flag is cleared, only while the request still holds the reason the row was written for. If the row cannot be stored, or the request's reason changed meanwhile (the sweep ended a check), the flag stays and the reconciler writes the row for the reason the request holds. |

**The client identity.** When the connection's TLS settings name a client certificate, the sender loads the
key file and builds the identity for the attempt after the credential step (step 5) and before the audit row
that announces a send (step 8). It covers a send, the automatic check of a class C request and the duplicate
look. The validity of our own certificate is judged first, before the file is opened. Nothing is cached: each
attempt reads the file again, uses the key for that attempt and frees it. The read of the file has a bound of 5
seconds, as the token call has 10 and the send 30: it runs on a worker that the sender waits for, only one read
is outstanding on a server, and while one has not returned every other load is refused at once, so a stalled
disk holds every connection with a client certificate (connections without one are not affected) and does not
park the sender's workers. A failure is a hold
(`client_key_unavailable` or `client_certificate_expired`, in the table below), so no `send_intent` or
`attempt` row is written and nothing reaches the vendor for a first send. The certificate and the key are
always put on the connection; the vendor receives the certificate only when it asks for one and accepts its key
type and signature type, and a request to a vendor that does not is sent without it, with nothing in Yuzu
reporting that. Only the server that leads sends, so a key file that is missing on the leader holds every
request of the connection, and one that is missing on another server shows when that server takes over.

An exception after step 8 is treated as an ambiguous send, never as "not sent".

## What is checked at send time

Every row below is checked on the claimed request, not trusted from submit time. For a send, a **hold** puts the
request back to `retry_wait` for 60 seconds and tries again until it expires (a fixed wait, not the
backoff below). For a send, a **denial** ends it
`dead` with an audit row `outbound.request.authorization_revoked`. The check of a class C request is
held and denied by the same rows, with other outcomes: see "What each exit before the send does".

| Check | Outcome |
|---|---|
| The submitter is no longer permitted (it no longer holds `OutboundRequest:Execute`, or with RBAC enforcement off its account is no longer admin; its account is deactivated; or it is a federated principal) | denial `submitter_not_permitted` |
| The submitter check could not be answered | hold `authority_unavailable` |
| The connection no longer exists | denial `connection_removed` |
| The connection could not be read | hold `store_unavailable` |
| The connection is **paused** | hold `connection_paused` (the credential is not opened; resume works) |
| The connection does not allow the definition, or the definition is a check request or a job poll (a read that no submitter queues) | denial `definition_not_allowed`, decided before the credential is opened |
| No loaded pack has the definition | denial `definition_not_shipped` |
| The pack digest is not the one the request was made against | denial `pack_changed` |
| The connection row fails the write-time rules | denial `connection_invalid` |
| The row changed between the read and the credential open | hold `connection_changed` |
| The credential was sealed for another destination, or for another CA bundle or set of pins than the row holds (tamper) | denial `credential_mismatch` |
| No sealed credential on a scheme that needs one | denial `credential_missing` |
| The credential cannot be decrypted (the key may recover), or the trust settings it is bound to cannot be checked | hold `credential_unavailable` |
| OAuth: the token endpoint is down, answered with a transient status, or answered with something that is not a usable token | hold `token_unavailable` |
| OAuth: the token endpoint refused the client (`401`, `403` or another `4xx`) | hold `token_refused` |
| The connection names a client certificate, and the key file cannot be used on this server (missing, unsafe, too large, unreadable, protected by a passphrase, not a supported key, not matching the certificate, not read within 5 seconds, or a pair that the TLS library will not use) | hold `client_key_unavailable` |
| The connection names a client certificate, and the time of the attempt is outside the validity of our own certificate (expired, or not yet valid) | hold `client_certificate_expired` |
| The render refuses the stored variables | denial `render_fault`; the request's reason is `render_<fault name>`, or `render_bad_variables` when the stored variables cannot be read back |
| The request cannot be prepared, or the credential does not fit its header | denial `prepare_failed`, `inject_failed` |
| The claim has no room left for a whole send (checked before the intent) | hold `claim_too_short` |
| The intent audit row could not be stored | hold `audit_unavailable` |
| An exception before the intent (nothing was sent) | hold `internal_error` |

A promote, a replace or any other write that moves the connection's `revision` between the read and the
credential open ends in the `connection_changed` hold: the request waits 60 seconds, is read again and
opens the credential of the new revision. No attempt row is written. Staging or discarding a next credential
does not move the revision and holds nothing; a send that already holds an OAuth token opens no credential and
goes out with that token ([credential rotation](outbound-connections.md#credential-rotation)).

The submitter check is "the submitter still holds `OutboundRequest:Execute` (with RBAC enforcement
off, its account's role is still admin) and, for a local user, has an active account". A grant row survives a deactivation, so the local account must also still exist
and be active. A submitter whose id contains a colon
(a federated principal, which has no local account row) is refused without asking: the request ends
`dead` with `submitter_not_permitted` and one audit row, and the same goes for an empty submitter.
The submit surface never stores such a row; the rule covers one that reached the queue another way.
The check fails closed: when the grant or the account state cannot be read, the request is held
(`authority_unavailable`), not sent. With RBAC enforcement on, the
`OutboundRequest:Execute` grant is read together with the stored RBAC setting in one database statement,
without the permission cache. A found grant permits; a missing grant counts as a denial only when that
stored setting is on, and otherwise the request is held. With enforcement off, nothing grants the securable, so
the check falls back to the local account's stored role, which must be admin and which
`AuthManager::holds_local_admin_role` reads (not the `Administrator` grant row, and not a temporary
elevation of the submitter's session); a role read that fails holds the request, and an account that
does not exist ends it `dead`. When the enforcement state itself cannot be confirmed (a degraded
view), the request is held. Removing the grant (enforcement on) or demoting the account from admin (enforcement off)
while a request is queued stops its send: it ends `dead`. The
principal is looked up byte for byte as a `user` principal id. The decision is in
`outbound_submitter_authority.hpp`.

## What a result does

One table for every guarantee class. The MVP pack is class D (the effect cannot be looked up), and a
class A (receiver dedup) request is handled the same way: there is no automatic re-send in this
release. A class C (`probe_reconcile`) mutation with an unclear outcome goes to `needs_resolution`
with an open check, and the sender asks the vendor for the record itself (see "The automatic check
of a class C request"); it never sends the mutation again. The table below is for the send.

| Result | New state | Reason | Next attempt |
|---|---|---|---|
| Delivered | `delivered` | `delivered` | none. The vendor's reference, when the definition extracts one, is stored (at most 256 bytes; a longer one is not stored). |
| A success whose effect is assumed (a definition with a `job` never has one: see the next row): a 2xx or a redirect that no rule of the definition matched, a 2xx whose body could not be read for a rule that has a `pointer`, when no rule for that status has conditions, a success whose reference could not be read, or a 2xx the transport did not see complete (a body too large, cut short or not identity-encoded) | `delivered` | `delivered_reference_unknown` | none. The effect almost certainly happened, so waiting for an operator would invite a duplicate. The outcome audit row is `recorded`, not `success`, and says `has_ref=false`. |
| Rejected by the vendor | `dead` | `rejected_by_vendor` | none |
| The vendor refused the credential (401) | `retry_wait` | `auth_failed` | 15 minutes, and the connection is held for the same time (see "Spacing"). A rotated or wrong credential is an operator's fix, so the request waits (its own expiry still bounds it) and the requests queued behind it are not all burned on one bad credential. The one exception, an OAuth token the vendor stopped accepting, is described in "A rejected token". |
| The vendor asked to slow down (a throttled answer, or a Retry-After on a no-effect answer) | `retry_wait` | `throttled` | the larger of the backoff and the vendor's `Retry-After`; the quota group is held for that time. See "Backoff and Retry-After" and "Quota groups". |
| A throttle whose stated wait is longer than the request's life, or a throttle after the request's own expiry | `dead` | `throttle_beyond_horizon` | none for the request. The quota group is still held, for the larger of the backoff and the vendor's stated wait, at most 72 hours, so the requests queued behind it respect it. |
| Not sent (nothing reached the vendor), or a definite no-effect answer | `retry_wait` | `not_sent` or `no_effect` | backoff |
| A read that failed | `retry_wait` | `read_failed` | backoff |
| Ambiguous (a timeout or reset after bytes were written, a 5xx by default, an answer a rule marks ambiguous, an answer the conditions of a rule cannot be read from, a 2xx included, or a 2xx whose body cannot be read when a rule for that status has conditions; for a definition with a `job`, also an answer a `job_started` rule decided, a success that would be assumed and a 2xx the transport did not see complete) | `needs_resolution` | `ambiguous_send` | none. Waits for an operator; never repeated. For a class C mutation the same state carries an open check, which the sender sends after the settle delay; the request waits for an operator once the check ends without a row. |
| The sender threw after the intent | `needs_resolution` | `sender_exception` | none (treated as an ambiguous send; a class C mutation gets its open check as above) |

**A started job.** The server does not poll. When a `job_started` rule of the pack decides the answer to a
mutation (see the [pack format](outbound-pack-format.md#jobs-a-mutation-that-starts-a-job)), the sender
settles it as the ambiguous send of the row above: `needs_resolution`, reason `ambiguous_send`, never
`delivered`. The request keeps its queue slot and its ordering key until an operator resolves it. The
sender stores no job reference and sends no read that asks about the job. The attempt record
(result `ambiguous`) and the outcome audit row (reason `ambiguous_send`, `has_ref=false`) are those of any
unclear send. A read that holds a job
reference cannot be submitted: the enqueue service refuses it as `definition_not_allowed`, and the sender
refuses a stored request that names one the same way (the request ends `dead`), before it opens the
credential.

**TLS trust settings.** Every request the sender prepares for a connection (a send, the automatic check of a
class C request and the duplicate look) carries the connection's TLS settings, and so does every call to
its token endpoint (the token endpoint gets them by the table in [TLS trust
settings](outbound-connections.md#tls-trust-settings)). A certificate that fails the connection's CA bundle,
the host name or a pin, a server below the connection's version floor, and settings that cannot be applied,
each end the attempt as not sent: no request byte reaches the vendor. A send goes to `retry_wait` with
the reason `not_sent` and the backoff below, with no cap on attempts. A vendor's refusal of our client
certificate depends on the TLS version and on whether the request only reads. Under TLS 1.2 a vendor that
asks for the certificate during the first handshake refuses before any request byte is written, so a mutation
is not sent: `retry_wait` with `not_sent`; a vendor that asks later, by renegotiating, can refuse after the
request was written, and that send is ambiguous. Under TLS 1.3 the refusal
arrives after our side of the handshake has finished, when the request may have been written, so a mutation is
ambiguous: `needs_resolution` with `ambiguous_send`, a check for a class C request and an operator for any
other, and no send again by the sender. A request that only reads goes to `retry_wait` with `read_failed` under
both versions and is tried again. The automatic check of an unclear class C
request is a read refused the same way: it is a failed read, so the request stays in `needs_resolution`, the
check asks again (`probe_retry`) and, when its deadline passes, the request shows `probe_timed_out` and waits for an
operator, as for any check that never gets an answer. The refusal sends nothing, but it settles nothing about
the earlier send either. The duplicate look is deferred and the request stays `delivered`. The circuit breaker counts a
refused certificate or version as a failure, as for any other TLS failure, and settings that cannot be applied
as neither. A TLS refusal at a token endpoint is a `token_unavailable` hold.

The attempt's own result text names what happened: `delivered`, `rejected`, `auth_failed`,
`throttled`, `not_sent`, `no_effect`, `read_failed`, `delivered_reference_unknown`, `ambiguous` or
`exception`.

A stale settle (another leader owns the request) changes nothing, including the retry and throttle
counters.

## The automatic check of a class C request

A mutation whose pack declares guarantee class C (`probe_reconcile`, see [the pack
format](outbound-pack-format.md#class-c-probe_reconcile-and-its-check-request)) names a check
request: a GET that finds the record carrying the request's wire key. When the send of such a
mutation is unclear (an ambiguous answer, an exception after the intent, or a claim lost after the
intent), the request goes to `needs_resolution` as for any other class, and its check opens. The
request is then **waiting for its check**, not held for an operator, until the check ends.

THE rule of this section: no statement moves a request with an open check to `pending`,
`retry_wait` or `dead`. The check is a read, so nothing here sends the mutation again, and a
request with an open check is never claimed as a send.

### Timeline

1. The unclear send settles with the reason `ambiguous_send` or `sender_exception` (a lost claim:
   `claim_lost_after_intent`), and the store records two times on the database's clock: the check is
   due after the declaration's settle delay (1 second to 1 hour), and its **deadline** is the settle
   delay plus one hour (`kProbeLimit`, 3,600 seconds). The deadline is fixed here and never extended.
   While the check is open the request view carries a `check` object (below).
2. When the check is due, the claim hands the request out again as a check. The claim is the same
   kind of claim as a send's (two minutes, one request in flight per connection, the same fence and
   exclusions). A request that still owes its outcome audit row is not claimed as a check until the
   row is stored: every settle of a send or a check sets the flag, so the next check follows the
   stored row (the sender writes it at once, otherwise the reconciler does), and the deadline does
   not move while the row is owed. A connection that has a request `sending` is not given a check; a connection whose
   quota group is held, whose circuit is open or that is paused waits as for a send.
3. After its claim (step 2) the check runs steps 2a to 14 of "One attempt" with the differences in the next section, writes
   its own `send_intent` row (` probe=true`) and an `attempt` row, sends the check request once,
   and settles by the table below.
4. At the deadline the check ends whatever state its connection is in (see "Housekeeping").

Each check takes a claim, so **each check raises the request's attempt number**. An operator who read
the request before a check and resolves it afterwards, naming the earlier attempt, is answered
`attempt_mismatch`: read the request again and resolve at the new number.

### How a check differs from a send

- The allow check and the digest check are made on the **mutation's** definition. The definition
  rendered and sent is the pack member the mutation's `probe` names; if it is gone, is not a
  read that declares `matches`, or the mutation is not class C, the check is refused as
  `definition_not_shipped`. The row re-validation lists both definitions.
- It is rendered with **no variables**: the key reaches the check only through the key filter. The
  wire key is `derive_wire_key(id, generation)`, the same value the mutation carried, so the check
  looks for exactly what was sent. It covers the current generation only; a delivered request that
  was sent more than once is read once more for every generation by the duplicate look (below).
- The quota scope uses the check's own definition id. Pacing, the quota group, the circuit breaker
  and the OAuth token feedback apply to a check as to a send, and its result counts for the breaker
  as any answer does.
- A check ignores the request's own expiry (a request in `needs_resolution` does not expire); its
  limit is the deadline, which is also the horizon handed to the answer reader.
- **A check request is never sent as a request of its own.** A queued request whose definition is a
  check request or the poll of a job is refused at send time as `definition_not_allowed`.

### What each exit before the send does

Every exit before the send gives the claim back to `needs_resolution` with the check still open and
the same deadline, or leaves it to expire and be reclaimed there, never to `retry_wait` or `dead`:

| Exit | What happens to a check |
|---|---|
| A hold of "What is checked at send time" (paused connection, authority unavailable, credential, token or client key unavailable, a client certificate out of date, quota or circuit wait, spacing, `claim_too_short`, `audit_unavailable`, `internal_error`) | back to `needs_resolution`, due again after the hold (60 seconds for a send-time hold, the wait for spacing, quota and circuit); the check stays open and the reason and any owed audit row are unchanged |
| A denial of "What is checked at send time" (the submitter or the definition not allowed, the connection gone, the pack changed, a render, prepare or inject fault, a mismatched credential) | the check **ends**: the request stays in `needs_resolution` for an operator with the reason `probe_` plus the refusal's name (for example `probe_connection_removed`), `audit_owed` set, and a ` disposition=denied` row with ` probe=true` |
| An exception before the intent | back to `needs_resolution`, check open |
| An exception after the intent | the check asks again after 60 seconds (`probe_retry`) |
| The claim is lost (the server stops, or the sender loses leadership) | reclaimed to `needs_resolution` with the check still open and due now; if the check's intent row exists the reason is `probe_lost` and an audit row is owed |

### What a check's answer does

The answer is read by `evaluate_probe` through `classify_probe_result`: only a complete, consistent
`Definite` transport answer reaches it, and every other result (not sent, ambiguous, a result cut
short or over the body cap, a result that disagrees with itself) is a failed read with no finding.

| The answer | New state | Reason | Next |
|---|---|---|---|
| One row carries the key | `delivered`, the row's reference stored when declared and read | `probe_found`, or `probe_found_reference_unknown` when a reference was declared and could not be read or is over the 256 byte bound | the check ends. The outcome audit row is `recorded` rather than `success` for `probe_found_reference_unknown`. |
| No row | `needs_resolution`, check closed | `probe_found_none` | the check ends and an operator decides. The check is not asked again. |
| More than one row | `needs_resolution`, check closed, `duplicate_found` set | `probe_found_many` | the check ends and an operator decides. `send_again` and `replay` are refused. The sender logs one error line with the ids and counts the finding. When the settle is stale or fails, the same finding is kept as a late result and still sets `duplicate_found` (below). |
| A failed read, an undecidable answer (a status other than 200, a body that is not usable, a condition of a rule that is in doubt, a row that does not carry the key, a bare object, an `error` field the pack's rules call rejected, a 404 or 204), a `401`, a throttle | `needs_resolution`, check open | `probe_retry` | asked again after the backoff of the checks made so far (5 seconds doubling to 15 minutes, as "Backoff and Retry-After"), raised to a vendor's `Retry-After`. A `401` (a refused credential) is asked again after 15 minutes and holds the connection for the same time; a throttle is asked again after the backoff or the vendor's wait and holds the quota group as for a send. The deadline does not move: the next check is never due after it, and a check due at or after it is never sent. |

The attempt row of a check keeps the reason as its result text (for example `probe_found_none`),
except after an exception, where the result text is `exception` and the reason is `probe_retry`; the
attempts list of the request shows each check's outcome. A check is never `dead` and never
`retry_wait`, whatever it reads. An answer other than a complete
list never states a finding, so a vendor that ignores the filter and answers other requests' rows
gives `probe_retry`, not `none`.

**A finding that arrives late.** A check's answer reaches the request only when its settle takes effect.
When the settle is stale (leadership was lost) or fails, the answer is stored on the attempt as a late
result, and the request is left as it is (reclaimed or swept, usually `probe_timed_out`). A late
`probe_found_many` also sets `duplicate_found` on the request, in the same transaction and only when the
attempt took the late result, and changes nothing else on it: no state, reason, time or audit flag.
`send_again` and `replay` are then refused, as for a finding that settled. The refusal holds for a
recorded finding: a `send_again` or a `replay` accepted before the late result arrived, and the resend it queued, are
not withdrawn (the sender sends it as any queued request; if it ends `dead`, a `replay` of it is refused
`duplicate_found`), and if the late write itself fails, nothing records the finding. A late single match stays on
the attempt only: it does not mark the request `delivered`, so an operator who finds `probe_timed_out`
reads the attempts and the vendor before sending again.

**A finding of none says only that the check did not find a record this account can see.** It is
not proof that no record exists. The account the connection uses may not be able to read the record
(above all after the connection's credential changed between the send and the check), the vendor may
index slowly, or the first page may be empty beside a link to a next page. Whatever the cause, the
request is held for an operator and **nothing is sent again automatically**. The check closes at its
first `none` and does not look again; only the duplicate look of a request that ends `delivered`
reads once more (below). See the [runbook](outbound-runbook.md#a-request-waits-for-its-check)
for how to judge it.

### Housekeeping and the deadline

Each housekeeping pass (leader only) expires requests, reclaims expired claims, then ends the
overdue checks, **before** any claim and whatever state the request's connection is in (paused,
circuit open, quota held or removed). A request whose check reaches its deadline has its check closed,
the reason `probe_timed_out` and `audit_owed` set, and waits in `needs_resolution` for an operator.
A request that already owed its outcome audit row keeps its reason when that reason is not the
check's own: `ambiguous_send`, `sender_exception` and `claim_lost_after_intent` stay, so the row still
owed is written for the unclear send. The check's own reasons `probe_retry` and `probe_lost` are not
kept: they become `probe_timed_out`, and the audit row the request owes is written with it. So during
an audit outage the limit still holds, and a reason that says the check is open is never shown for a
check that has ended. A failure of the sweep is
logged as a warning and tried again at the next pass. One pass ends at most 20 overdue checks
(`kMaxClaimsPerTick`), oldest deadline first; more are ended at the next pass. When the kept reason shows
(the request still owes the row for the unclear send), no audit row and no metric records that its
check timed out: the owed row is the one for the unclear send, and the only trace of the timeout is the
cleared check and a count in the server log. A check that was never sent can also reach its deadline:
while an outcome audit row is owed, a check is not claimed, and a paused connection, an open circuit,
a held quota group, a client key that cannot be used, a client certificate that is out of date or a
missing leader hold it as well. A check whose destination is refused, or that finds this server's own
addresses unreadable, is not sent either. So `probe_timed_out` does not prove that a check ran. Until the sweep ends a check past its deadline, the request counts as held in the needs-resolution
gauges (its age taken from the deadline) and not as open in `yuzu_server_outbound_probes_open`.
With no leader nothing sweeps; `delivered` and
`abandon` do not need the sweep and still work.

### What an operator can do

While a check is open and the request waits in `needs_resolution`, `delivered` and `abandon` are
allowed, and either one closes the check. While a check is being sent the request is `sending`:
`delivered` and `abandon` are refused `wrong_state`, and the request is in neither
`yuzu_server_outbound_probes_open` nor the Outbound connections panel's "checking" figure. `send_again` and its preview are refused with `check_open`; after a check found more than one
row they are refused with `duplicate_found`, and so are `replay` and its preview of a `dead` request
([outbound requests](outbound-requests.md#the-check-of-an-unclear-class-c-send)). `cancel` does not match a
request in `needs_resolution`, and `expire_due` and `replay_dead` do not touch it, with or without a
check.

### Limits

- A check covers the generation the request carried when it was sent. After `send_again` an earlier
  generation's late record is not looked for by the check; the duplicate look of a delivered request
  reads every generation (below).
- "None" is a statement about one moment and one account (above); a vendor that indexes slowly needs
  a longer settle delay.
- A request with an ordering key holds its key while its check is open, as it does in
  `needs_resolution` for an operator.
- Checks cannot starve sends: the claim orders both kinds by their due time. A check is one read per
  unclear send plus its retries, with the backoff above, bounded by the deadline.
- Housekeeping needs a leader; with none, an overdue check ends at the next pass of the next leader.
- A refused credential (`401`) on the check holds the connection for 15 minutes, as it does for a send,
  and the check is due again as the hold ends: a vendor that accepts the mutation but refuses the check
  leaves that connection's other sends only the gaps between the holds until the deadline.
- A check's read counts toward the connection's circuit breaker as a send does. A vendor whose search
  times out or answers 5xx while its writes work can open the circuit and stop that connection's sends.
- A paused connection holds a check for about 60 seconds at a time, and each hold is a claim that raises
  the attempt number, so a resolve approved minutes after it was read can be answered `attempt_mismatch`
  until the check ends.
- The check reads the connection as it is when the check runs. A connection replaced to point at another
  host or path prefix is checked there, and the answer can be none.
- The state of an open check can be read on the single get (REST and MCP), the panel and the
  `yuzu_server_outbound_probes_open` gauge. The request lists and the connection health read do not carry
  it (the health read counts the request inside `needs_resolution`).

## The duplicate look of a delivered class C request

A class C request can leave two records at the vendor. An operator's `send_again` and `replay` each
raise the generation by one, and the wire key is derived from the request id and the generation, so
two sends of one request carry two different keys. A check covers one generation and ends at its
first finding. After the request is `delivered`, the sender looks once more, for every generation.
The look **only reads**. What it finds and what it does not are in [the delivery
contract](outbound-delivery-contract.md#the-duplicate-look); this section is how the sender makes it.

THE rules of this section: a look never sends a mutation; it never calls `settle`, `release_unsent`,
`record_send_intent`, `record_late_result` or `mark_audit_written`; it never moves a request; and a
finding is audited before it is stored.

### Who is looked at, and when

The store gives the sender the delivered request whose look is due first (`next_duplicate_look`): the
request is `delivered`, its definition is class C, its mutation was sent at least twice (the
store counts a send when it records the intent for a mutation, and takes it back when the settle
stores `not_sent`; a `not_sent` that arrives late, after the claim was lost, stays counted and costs
at most one more look; an automatic retry after any other result counts, a check does not, and
neither does a send of another guarantee class), no duplicate is recorded and no look has finished.
The look is due one hour after the delivery (`kDuplicateLookDelay`), or at the time a step set. It
is ended without a read seven days after the delivery (`kDuplicateLookLimit`). The row is chosen and
read under the epoch fence, on the database's clock, and nothing is claimed: each write is guarded
by its own statement.

The housekeeping worker makes the look. In each pass it expires requests, reclaims expired claims
and ends overdue checks, then claims. Only when the claim loop attempted nothing does it
make one duplicate pass; the other workers never look, and the pass's return value does not count
looks. So a look is made only when the claim before it returned no request (a claim that failed
counts as none). A look can still delay a later send of its connection, by the holds and waits it
feeds (see the limits below).

### The budget

- At most one vendor read for looks every 10 seconds (`kDuplicateLookInterval`) for one sender,
  by an injected steady clock. Only the leader's sender looks, and a new leader starts its own
  interval. While the interval has not passed, a look that is past its end may still end; nothing is
  read.
- One pass examines at most 20 due looks (`kMaxLooksPerPass`) and stops after the first vendor read,
  when the sender is stopping or is no longer the leader, after a store call that failed, when a
  step was refused (`false`), and after an audit row that could not be stored.
- A connection that the claim loop leaves out is not read for: a throttled quota group and an open
  circuit (one function builds that list for both), and a request that is `sending` (the store's own
  condition in both statements). A look that is past its end is
  still given and ended, whatever its connection: nothing is read for it.

### How a look is made

A look runs the same steps as a send and a check, in the same order: pacing, the circuit breaker,
the submitter's permission, the connection, paused, the allow list, the pack digest, the definition,
the connection's re-validation, the quota group, the credential or the token, and the render. The
check request is rendered with **no variables** and the wire key of the look's generation. Then it
takes the fence and the time check, writes an `attempted` audit row, and sends the check request. If
the `attempted` row cannot be stored, nothing is read. On every exit before the
read, an exception included, the quota ticket and the circuit permit are given back.
Once the read starts, its quota unit is spent (it is given back only when the transport reports that
nothing was sent and the pack declares budget headers, as for a send), its result goes to the
breaker and the spacing of the connection runs from its end. A look's read counts in the status
class and circuit signal metrics, in the quota observations and group holds, and its token calls in
the token metrics and the `outbound.request.token_fetch` rows, as a send's do. It is not counted in
the in-flight gauge, or in the refusal, release, throttled or outcome metrics of requests.

| Exit | What the look does |
|---|---|
| A hold of "What is checked at send time" (spacing, quota or circuit wait, a paused connection, a token endpoint that is down, an authority that cannot be decided, a credential that is unavailable, a client key that cannot be used or a client certificate that is out of date) | nothing is read; the step is deferred, and the look is tried again after at least 15 minutes (the store waits a quarter of the time since the delivery once that is longer, and never past the seven days). A wait shorter than 15 minutes, such as the spacing, also costs 15 minutes |
| An exception | before the read, the quota ticket and the permit are returned; in the read, the unit stays spent and the breaker counts a failure. Deferred as a hold |
| A denial of "What is checked at send time" (the submitter refused, the connection or the definition gone, the pack changed, a key that cannot be derived) | an `outbound.request.duplicate_check` row (result `recorded`, detail ` result=not_checked` and ` reason=` the refusal's name), then the look ends as `not_checked` |
| The look is past its end | the same row with ` reason=timed_out`, then it ends as `not_checked`, with no read |
| A lost fence, or a failed store call | nothing further is done; the next leader or the next pass repeats the step |
| The answer | classified by `classify_probe_result` with the look's end as the horizon; none is 0 rows, one is 1 and many is 2, added to the rows of the generations before. The pacer, the breaker and the holds take the signals a check's answer gives (a `429`, a `Retry-After`, a `401`), and no answer sets a state |

After a read: with the total at 2 or more the look ends as `duplicate`; otherwise, when the generation
read is the request's current one, it ends as `clear`; otherwise it goes on to the next generation,
due at once. An answer that decided nothing defers the step as above. The final row is audited
**before** the store step; when the audit row cannot be stored, nothing is stored and the look is
repeated. After a crash between the audit row and the store step the step is repeated: possibly one
more read with its `attempted` row, and a second final row. The audit row is then the record of the
finding: if no later read gives a usable answer, the look ends `not_checked`, the flag is not set,
and only the `duplicate` row names the duplicate. A crash just after the store step keeps the flag
and the row but loses the count and the error line. While the store step keeps failing, the final
row is written again each time the look is made: on each pass for a look that ends without a read,
after a new read for a `clear` or a `duplicate`. A step names its generation, and the store ignores
a step for another generation, so a repeat does no harm.

The store step changes only the look's own columns and, for `duplicate`, sets `duplicate_found`. It
never changes the request's state, reason, reference, `updated_at` or `audit_owed`, so retention is
not extended and the reconciler never rebuilds a row for a look.

### Audit, metric and log

- Audit: the action `outbound.request.duplicate_check`. The result is `attempted` before a read,
  `success` when the look ends `clear`, and `recorded` when it ends `duplicate` or `not_checked`. The
  detail is the base detail of the other rows of the sender plus, separated by spaces,
  `result=<clear|duplicate|not_checked>` (`none` on the `attempted` row), `generations=<n>` (the
  generations with an answer so far: the one just read is counted on a `clear` or `duplicate` row,
  and not on an `attempted` or `not_checked` row), `rows=<n>` (the rows seen in them) and
  `reason=<name>` (`none` when clear, `duplicate_found`, `timed_out` or a refusal's name). It never
  holds a key, a body, a reference or a token. `audit_owed` is not used.
- Metric: `yuzu_server_outbound_duplicate_checks_total{result}`, with `result` one of `clear`,
  `duplicate`, `undecided` and `not_checked`. The three final labels count only when the store step
  answered true; `undecided` counts a vendor read that gave no finding.
- Log: one error line for each duplicate, with the request id and the connection id.

### Limits

- A look runs only on a pass that found nothing to send or check. A server that is never idle neither
  makes a look nor ends one until it is idle; a look past its seven days then ends as `not_checked`.
- `clear` and `not_checked` are not proof that no duplicate exists: the account may not see a record.
- Only a request sent more than once, and only while it is `delivered`, is looked at; there is one
  look for each request.
- A read that hangs holds the housekeeping worker, and so the expiry of requests, the reclaim of
  claims and the end of overdue checks, for up to the 30 second send deadline, as any send holds its
  worker. A request that arrives just after the look was chosen can overlap it by one read.
- On an OAuth connection a look can also call the token endpoint (10 seconds at most for a call). A
  call that fails holds the look and the pass goes on to the next one, so a pass over many
  connections whose token endpoints hang can hold the worker for up to 20 such calls. The 10 second
  interval does not count them.
- A refused credential (`401`) on a look holds its connection for 15 minutes, as it does for a
  check, and the look asks again after that. While the vendor accepts the sends but refuses the
  read, those holds delay the connection's sends, and a request with a short life can expire unsent.
- A look's read counts toward the circuit breaker. Reads that fail can open the circuit and stop the
  connection's sends, and a look can be the test of a half-open circuit, so a read that works can
  close it.
- The look reads the connection as it is at that time. A connection replaced to point at another
  host or path prefix is read there, and the look can end `clear`.
- A look that is held leaves no count and no row until it ends, and no metric shows the looks that
  are due. A look whose next try falls at its seven days ends without that read.
- A check's finding that arrives while a look is made can leave a `clear` row on a request whose
  `duplicate_found` is set. The flag is right.
- A change of the pack, a removed submitter or a database clock that jumps seven days ahead ends every
  look it reaches as `not_checked`, for good.
- No shipped pack is class C, so with the shipped pack no look is made.

## OAuth access tokens

A connection with the scheme `oauth2_client_credentials` sends `Authorization: Bearer <access token>`.
The token comes from an in-memory cache kept per connection in the sender
([connections](outbound-connections.md#oauth-20-client-credentials) lists the request and the answer
rules). In step 5:

- **A hit** needs a token that is still fresh (its life less a margin of 2 minutes, or a quarter of
  its life when that is shorter) and a fingerprint of the connection row that equals the one taken
  when the token was fetched: the connection's id, revision, host, port, path prefix, token host,
  token port, token path, scheme and TLS settings (CA bundle, pins, version floor, client certificate and key name). A hit skips the credential open. Any update moves the revision,
  and a row edited directly in the database moves a covered field, so either drops the token, wipes
  it and sends the next attempt through the credential open and its destination check.
- **A miss** makes the token call outside any lock. Another request for the same connection that
  needs a token meanwhile waits (at most 15 seconds) for that call and takes its result, so one
  call serves them; a waiter that times out is held and never starts a call of its own.
- **The token is acquired before the send-intent**, never between the intent and the send. The token
  call is bounded by a 10 second deadline; the claim's own room check (step 8) still decides whether
  the claim can carry the send.
- The token is copied into the request's `Authorization` header at step 7 and wiped with the rest of
  the header at step 11. The cached copy is held in a wiping buffer and is wiped when its entry is
  dropped and when the sender is destroyed.

### A token call that fails

A failed token call is a hold before the claim reaches the intent: nothing is sent to the
destination, no `attempt` row is written, and the claim is released unsent after the usual 60 seconds
as for any hold. The connection is also held in the spacing table for the token's own wait, so the
requests queued behind it are given back by the spacer without a read, and the token endpoint is not
called once per request. The cache keeps the failure and its next allowed time: a later request
inside that time gets the stored answer and makes no call. This describes a first send or a send tried
again. The check of an already unclear send is held the same way, but its request stays `needs_resolution`
and its earlier send may have taken effect; the look of a delivered request is put off by at least 15 minutes.

| Token endpoint answer | Hold | Wait |
|---|---|---|
| unreachable, timeout, reset, TLS failure, an answer of any status cut short or over the 1 MiB cap, `5xx`, `408`, `425`, `429` | `token_unavailable` | backoff (5 seconds doubling to 15 minutes, with jitter), raised to the endpoint's `Retry-After` when a complete answer gave one |
| `200` with a body that is not a usable token, a `3xx` or a `1xx` | `token_unavailable` | the same backoff |
| a complete `401`, `403` or any other `4xx` | `token_refused` | 15 minutes |
| the credential cannot be opened | the existing hold or denial for it (`credential_unavailable`, `credential_mismatch` and so on) | as for those |
| the connection names a client certificate, its token endpoint is at the connection's own host and port, and the key cannot be used or the certificate is out of date | `client_key_unavailable` or `client_certificate_expired` | 60 seconds as for any send-time hold: no `outbound.request.token_fetch` row is written and the connection is not held in the spacing table |

The status of a complete answer decides; the `error` and `error_description` of the endpoint are never read for a
decision, and they, the answer's body and its headers are never put in a log line, a metric label,
an audit row or an error text. A fixed fault name and the status class are all that is recorded.

### A rejected token

For an OAuth connection, when the contract outcome of the response to a send is `auth_failed`
**decided by a rule of the pack** (a `401` that no rule decided keeps the 15-minute hold above):

- If the token had been **accepted before** (an earlier response with that token was complete and
  its outcome was not `auth_failed`) and it is still the cached one, the token is dropped and the request goes to
  `retry_wait` with the reason `auth_failed` for one second, with no hold on the connection. The
  next attempt fetches a new token.
- If the token was **never accepted** (it is new), it is dropped and the usual 15-minute wait and
  connection hold apply.

So a token that the destination stops accepting costs at most one early retry; a connection whose
token endpoint hands out tokens that the API always refuses (an access policy, or a scope that does
not cover the API) retries once and then waits 15 minutes. The retry is a whole new attempt with its
own send-intent audit row and `attempt` row, under the same wire key; nothing inside one attempt is
sent twice, and no ambiguity rule changes. A `401` after a mutation is read as "the vendor did not
act", as for every scheme and guarantee class; the early retry shortens the wait for such a
request, it adds no new kind of repeat. A response that was not complete never reaches this rule.

## Backoff and Retry-After

The wait before the next attempt of a request that was not sent is capped exponential backoff with
full jitter: a random whole number of seconds from 0 to
`min(15 minutes, 5 seconds * 2^(attempt - 1))`, where a draw of 0 is raised to one second, so the
wait is at least one second. The attempt number is the request's attempt counter, which counts every
claim: a claim given back for spacing or held by a send-time check counts too, so the ceiling can grow
a little faster than the number of sends.
There is no attempt cap: a request that keeps failing before it is sent is ended by its own expiry
(24 hours by default), never by a count.

A vendor's `Retry-After` (seconds or an HTTP date) is a floor: the wait is the larger of the backoff
and the vendor's stated time. It is never a ceiling, and a stated time above the 15 minute cap is
honoured whole. The stated time is read from every response, whatever its status. When a throttled
answer carries no readable `Retry-After` and its pack declares a reset header, the time that header
gives is used in its place (see "Quota groups").

The vendor's stated time can be longer than the request's remaining life (the evaluator holds the
life at 72 hours at most). Then the request ends `dead` with the reason `throttle_beyond_horizon`
instead of waiting for a send that could not happen. A throttled answer that arrives at or after the
request's own expiry ends the same way (the Retry-After reader states a horizon of 0 at expiry, and
a date at or before now as a delay of 0, so the sender checks the expiry itself).

The delay is handed to the database as a number of seconds and the next attempt time is computed
there (`now()` plus the delay); no process clock value reaches a timestamp column.

## One request in flight per connection, and the pool

The server runs four sender workers. The claim takes a short transaction under a claim lock (a
database advisory lock, not the enqueue lock) and refuses a request whose connection already has a
request `sending`; without the lock two workers could both pass that check. So the queued requests
of one connection hold at most one worker (a duplicate look is made without a claim, by the
housekeeping worker), one backlog cannot take every worker, and two connections are served side by
side. There is no other fairness mechanism: when there are more connections than workers and they
differ in speed, a slow vendor can still hold workers.

The check counts every `sending` request, including one whose claim has expired and is waiting for
reclaim: its former sender may still be sending, so the connection is used again only after reclaim
has resolved it (the delayed-former-sender limit below is unchanged).

A claim that waits on the claim lock past its bound ends that pass with a logged warning (the
worker tries again on its next pass).

## Ordering within a key

A request submitted with an ordering key ([outbound requests](outbound-requests.md#ordering-key)) is not
claimed while any earlier request of the same connection, the same submitter and the same key is
`pending`, `sending`, `retry_wait`, `needs_resolution` or `dead`. The check is part of the claim statement
and runs under the claim lock, so two workers cannot both pass it. Earlier means a smaller position
number, taken when the request was stored under the enqueue lock, so the order is the order in which the
submits committed. A request without an ordering key is not checked and is claimed exactly as before.

- **Only the ended states release a key.** A key is free for the next request once the earlier ones are
  `delivered`, `cancelled`, `expired` or `abandoned`. `dead` and `needs_resolution` hold it until an
  operator acts: a `dead` request is released by cancelling it, or sent in its place by replaying it (it then holds the
  key until it ends), a `needs_resolution`
  request by resolving it (or, for a class C request, by its own check marking it `delivered`; an open check holds the key too) ([operator runbook](outbound-runbook.md#a-key-is-blocked)). An operator's `send_again` returns the request to
  `pending` with the position it had, so it is sent before the requests queued after it.
- **A request that is not sent yet holds the key too.** A `retry_wait` request waits out its backoff, and
  the later requests of its key wait with it. A held connection, an open circuit breaker or a quota group
  hold that keeps the head back therefore keeps its key's later requests back, and a later request never
  jumps ahead of its head.
- **A waiting request still expires.** A blocked request is a normal `pending` or `retry_wait` request:
  when its own expiry passes, `expire_due` ends it `expired`, and the requests after it then wait on the
  head, not on it. A key that stays blocked loses its later requests at their lifetime (24 hours by
  default).
- **No arrival-order promise at the vendor.** The claim orders when sends start. While an earlier attempt's
  outcome is unknown (a send that may still be in flight, or whose claim expired), the vendor may act on it
  after a later request has been sent, once an operator has resolved or abandoned the earlier one. That
  residual is the delayed-former-sender limit below, not something the key removes.
- **One scope, not two submitters.** Requests of two submitters with the same key are independent: one
  account cannot hold up another account's requests.

## Spacing

The sender keeps, in memory and per connection, when the last send ended and until when the
connection is held (a failed token call also holds the connection, see "A token call that fails"). A send waits at least 250 milliseconds after the previous send to the same
connection, and the connection is held after a refused credential (15 minutes). A request that
arrives at a connection that is still waiting is given back unsent (step 2a). A throttle answer
holds the connection's quota group (next section).

This state is lost on a restart or a change of leader, and it is not shared between replicas. The
database is the truth for what was sent; spacing only reduces load on a vendor. The table is
bounded (4096 connections): when it is full of live entries a connection not yet tracked is simply
not spaced.

## Quota groups

Every connection belongs to a quota group: the text of its `quota_group` field, or the connection
alone when the field is empty. Connections with the same text share one group, whatever their host.
The sender keeps, in memory, the groups' holds and, for a pack that declares budget headers, the
budgets learned from them ([quota groups](outbound-quota-groups.md) has the rules; this section is
what the sender does with them).

- **A throttle holds the group.** A throttled answer (or a Retry-After on a no-effect answer) holds
  every connection of the group for the wait the request gets: the larger of the backoff and the
  vendor's stated time. A hold only ever extends: a later answer asking for less changes nothing.
  When the request itself ends (`throttle_beyond_horizon`) the group is still held, for the
  same wait, at most 72 hours. A refused credential does not hold the group; it holds the connection (see
  "Spacing").
- **The claim leaves out held connections.** Before each claim the sender names the connections
  whose quota group a throttle answer holds, and the claim statement does not pick them (a
  connection with no `quota_group` is its own group, so its own throttle counts). Such a connection
  is neither claimed nor given back, and its attempt counter does not move; its requests wait in
  the queue until the hold ends. Only a hold left by a throttle answer leaves a connection out: a
  connection held after a refused credential, or waiting on a used-up or not yet learned budget, is
  still claimed and given back (step 2a, step 4a).
- **Admission, step 4a.** A claim for a connection of a held group, or of a group whose declared
  budget is used up, is given back unsent. `yuzu_server_outbound_quota_deferred_total` counts it by
  reason: `group_held`, `budget_exhausted` or `learning`. A pack that declares no budget headers
  has no budget: only a hold can defer its claims.
- **Learning.** For a pack that declares budget headers, one send at a time is in flight until the
  first answer is read; the claims that meet it wait one second (`learning`). An answer that
  carries none of the declared headers lifts the restriction for that group (and definition, when the pack keeps
  its budget per definition); a declared header that is present but unreadable changes nothing that
  was learned.
- **The unit.** A claim of a pack that declares a budget, once admitted, reserves one unit of it.
  The unit is given back on every exit before the send (a refusal, a hold, a lost claim, an exception) and when the send was
  not made (the transport answers not sent). It is spent when the send may have reached the vendor,
  including an ambiguous send, and the next window or answer corrects the count.
- **Reading the answer.** Only a definite answer is read, and only the headers its pack names.
  `yuzu_server_outbound_quota_observations_total` counts each read by result: `budget` (some field
  was readable), `none` (no declared header was present) or `unreadable` (a declared header was
  present but none could be read: a duplicate, an empty, oversized or garbled value). Header text
  is never logged, audited or used as a label.
- **A reset header as a delay.** A throttled answer that carries no readable Retry-After, from a
  pack that declares a reset header, is treated as a Retry-After of that time: a time longer than the request's life (at most 72
  hours) ends the request `dead` with the reason `throttle_beyond_horizon`, and a shorter one is a
  floor under the wait. The group is held for the same time, at most 72 hours.
- **A throttled answer and the budget.** A throttled answer from a pack that declares budget headers
  and carries a readable reset header marks the budget used up until that reset, at most 72 hours,
  whether or not the answer also carries a Retry-After and whatever remaining count it states.
- **Counters.** `yuzu_server_outbound_quota_group_holds_total` counts the throttle answers that
  called for a group hold, including one that changes nothing because it asks for less than the
  current hold or because the table of holds is full. No quota series carries a connection, group, pack or definition label.

The quota state is kept in memory on the leader. After a restart or a change of leader the first
answers learn each window again, and a request can meet one more throttle answer before the group is
held again. A vendor's reset time is read against the server's clock; a difference of a few seconds
moves the end of a window by that much. A fault in the quota engine after the send is logged and does
not change how the request settles. A fault before the send (in admission or in noting the group)
leaves the request unsent and held as an internal error.

## Circuit breaker

The sender keeps, in memory and per connection, a circuit breaker. Five consecutive failed sends to
one connection (a failure before any byte was written, a timeout or a reset after the request may
have been written, or a 5xx answer that was not read as a throttle), each within 300 seconds of the
one before, open it. While it is open the claim leaves that connection's queued requests unclaimed,
so they get no attempt number, no due-time rewrite and no audit or `attempt` row. After 30 seconds
(a failed test doubles the wait, up to 240 seconds) one request is claimed, or one look read, as the
test and nothing else is sent to that connection until the test has a result; a success closes the
breaker. A throttle answer (429, or any answer read as a throttle) counts for nothing, and so does a
failed token call of an OAuth connection: it stops the send before it starts (step 5, after the
check), so a test that meets it frees its slot unresolved. A `401` counts as a success, as for every
scheme. The check sits at step 2b, before anything is read, so nothing is sent while the breaker is
open.

A pause, a resume or an edit does not reset the breaker. While the breaker is open and its wait has not ended, the breaker answers first; once the wait has ended, a pause wins over it. The state is lost
on a restart or a change of leader (the new leader starts closed), and a request's own expiry still
ends it `expired` while it waits. The breaker is checked once per claim and never held across a send
or a store call. If it fails itself, the send goes ahead as if there were no breaker. The page
[outbound circuit breaker](outbound-circuit-breaker.md) has the signal table, the constants, the
metrics, the audit rows (`outbound.request.circuit_opened` and `outbound.request.circuit_closed`)
and the known limits.

## The audit reconciler

An outcome audit row can be missing: the audit store was down, or the process stopped between the
settle and the audit write. The request then keeps `audit_owed`. A reconciler, a leader-only job
(`outbound_request.audit_reconcile`, its own thread), passes every 30 seconds:

- it reads up to 100 requests whose `audit_owed` flag is set, oldest first, leaving alone a request
  that is `sending` (a new attempt owns it) and one that changed in the last 10 seconds (the
  sender is probably still writing its own row);
- for each it writes `outbound.request.outcome` built only from the request's stored columns (the
  request id, the connection id, pack, definition, attempt number, state, reason, and whether a
  reference is held), with `reconciled=true`, then clears the flag;
- it stops at the first audit write that fails, or the first flag clear that fails, and tries again
  at the next pass;
- it never changes a request's state and never sends: it holds no transport, so no path from an
  audit failure leads to a second send.

An operator cancel, resolve or replay of a request that owes its row does not wait for the reconciler: it
writes the same row itself, first, and clears the flag (see [Cancel and
resolve](outbound-requests.md#cancel-and-resolve)); the store refuses every operator change while the
row is owed.

It is **at least once**: a stop between the audit write and the flag clear writes the row again at
the next pass. The second row has the same attempt number and `reconciled=true`, so a reader can
tell. Making it exactly once would need the audit store and the request store in one transaction,
which they are not. A request whose stored columns cannot be built into a row (no reason, a state
with no outcome, a row the checked parser refuses) is counted as skipped and left alone: it is never
deleted and its flag is never cleared. Only a hand edit of the database or a restore that breaks the
schema makes such a request, and each one stays among the first rows of its page on every pass: 100
or more of them stop the reconciler storing any other owed row, so the owed `retry_wait` requests
are held until they expire. The reconciler's warning names a request whose stored columns give no
outcome to record. A row the checked parser refuses shows in
`yuzu_server_outbound_audit_reconciled_total{result="skipped"}`, the owed-row gauges and the store's
error log, none of which names the request. A request that was given back for a denial writes its
outcome row through the same path, so its row reads `outbound.request.outcome` with the state
`dead`.

**A request that owes its row is not retried until the row is stored.** The claim statement skips a
`retry_wait` request whose `audit_owed` flag is set. The row is stored by the sender's own write, by
the reconciler, or by an operator cancel or resolve, which writes it first (a replay of it is refused,
because only a `dead` request can be replayed); a request that is still in `retry_wait` is then
claimed as usual. When the sender's own write failed, the retry therefore waits for the reconciler's
first pass after the request has been unchanged for 10 seconds (passes run every 30 seconds), and for
as long as the audit store cannot take the row. A request with an ordering key held this way holds
its key, as any earlier request of the key does. Nothing is sent twice, and no request is left
`sending`: a request that is `sending` always leaves it (settle, release or reclaim). The wait shows
as `audit_pending` on the single get of the request (and `blocked_by` on the later requests of a held
key), in `yuzu_server_outbound_audit_owed_oldest_seconds` and in the alert `YuzuOutboundAuditOwedStale`.

An expiry of such a request (it becomes `expired`) keeps the stored reason while the flag is set, so
the reconciler writes one row for the attempt that ended in `retry_wait`, from the stored columns,
with that attempt's number. A later claim that ends `dead` or `needs_resolution` writes its own
reason, and the row describes that outcome. The sender never claims a delivered or dead request, and it claims a
`needs_resolution` request only as the check of a class C mutation while its check is open (see "The
automatic check of a class C request"); the row of a check is built by the same function as the
sender's row. Only an operator can move a `dead` request (replay) or a `needs_resolution` request
(`send_again`, refused while a check is open) back to `pending`, as a new generation, and the store does not match either
change while the request owes its row, so the row is written first. These rows are therefore exact,
and no send and no state change follows from the reconciler. The `attempt` rows keep every attempt's
result.

The flag is one boolean per request, and the guard above covers `retry_wait` only: a `pending`
request that already has the flag set is still claimed, because a `pending` request has no outcome
row that could be built. No statement of the store leaves a pending request owed (the resolve
changes and the replay do not match a request that owes its row), so this applies only to a row set
that way by hand or restored with the flag set. Such a request is claimed, and the later
attempt's settle replaces the earlier attempt's stored outcome, so the earlier attempt gets no row of
its own (the reconciler reports a `pending` request that owes a row as `skipped`). The request
clears itself at that claim or at its expiry, with nothing to do to it, and a cancel of it answers
`503` until then.

## Recovery

A claim lasts two minutes. When it expires, the request is taken back:

- **An `attempt` row exists** (the intent was written, so the request may have been sent): the
  request goes to `needs_resolution` with the reason `claim_lost_after_intent` and `audit_owed` set.
  It waits for an operator, who resolves it ([operator runbook](outbound-runbook.md)). The attempt's result stays empty, so a late result can still be stored.
  For a class C mutation the settle delay is stored with the intent, and the reclaim opens the
  request's check as a settle would: it waits for its check first, not for an operator.
- **The claim was a check** (the request is `needs_resolution` with its check open): the request goes
  back to `needs_resolution` with the check still open and due now, whether or not the check's intent
  row exists (a check is a read, so losing it is harmless). If the check's intent row exists, the reason
  is `probe_lost` and an audit row is owed; otherwise the reason is unchanged. The reclaim counts it in
  `yuzu_server_outbound_reclaimed_total{kind="check"}`.
- **No `attempt` row**: the request goes back to `retry_wait`, due now, with the reason
  `claim_lost_before_intent` (the stored reason is kept when an audit row is still owed; with the claim
  guard that applies to a request claimed from `pending` with the flag set, since a `retry_wait`
  request that owes its row is not claimed). Nothing was sent.

A request never goes back to `pending`, and a claim is never extended. A check's lost claim never goes
to `retry_wait`. If a settle arrives after
the claim was lost, or the sender knows it is no longer the leader, or the settle statement fails,
the sender stores the result on the `attempt` row as a late result (insert-only). A late finding of more
than one row also sets `duplicate_found` on the request and changes nothing else on it. The request is
left to expire and be reclaimed: a send whose intent was written as `claim_lost_after_intent`, a check as
`probe_lost` (or with its reason kept, when the check had no intent). A stale or leaderless settle is
counted in `stale_settlements_total`; a settle that failed with a store error is not.

## Audit

| Action | When |
|---|---|
| `outbound.request.send_intent` | before the intent insert, once per send or check that gets that far (not for a `claim_too_short` hold). The row of a check ends ` probe=true`. |
| `outbound.request.outcome` | after a settle, by the sender, or later by the reconciler (`reconciled=true`). The result is `success` for a clean delivery and `recorded` for everything else, including a delivery whose reference could not be read. The detail carries `has_ref=true` or `has_ref=false`, never the reference. The row of a check carries ` probe=true` and, when its reason records a finding, ` finding=none`, ` finding=one` or ` finding=many` (derived from the stored reason, so the sender's row and the reconciler's agree); a delivery by a check whose reference could not be read (`probe_found_reference_unknown`) is `recorded`, not `success`. |
| `outbound.request.authorization_revoked` | a send-time denial (`denied`) or a hold (`held`; held requests are audited too, throttled to at most one row per connection and reason every 5 minutes, the holds `client_key_unavailable` and `client_certificate_expired` included; the refusal counter is never throttled). For a check the detail ends ` probe=true`, and a denial names the reason `probe_` plus the refusal's name. |
| `outbound_connection.credential.binding_mismatch` | a credential sealed for another destination, CA bundle or set of pins (at most one row per connection and column every 5 minutes on each server process) |
| `outbound.request.circuit_opened` | a connection's circuit breaker opened, including a re-open after a failed test (at most one row per connection every 5 minutes; see "Circuit breaker") |
| `outbound.request.circuit_closed` | a test (a request, or the read of a look) succeeded and the circuit breaker closed (at most one row per connection every 5 minutes, counted apart from the opened rows) |
| `outbound.request.token_fetch` | one row per token call of an OAuth connection, written best effort and never blocking a send. The detail is `connection=<id> result=<ok\|refused\|unavailable\|invalid_response> status_class=<2xx\|3xx\|4xx\|5xx\|none>`. A failure row is throttled like a held row (one per connection and result per window); a success is not, since it happens once per token life |
| `outbound.request.duplicate_check` | the duplicate look of a delivered class C request (see "The duplicate look"): `attempted` before each read; `success` when the look ends `clear`; `recorded` when it ends `duplicate` or `not_checked` (a refusal or the end of its seven days). The detail carries `result=`, `generations=`, `rows=` and `reason=`. Written before the store step that records the finding. |

The detail is `key=value` pairs separated by one space. The principal of the first three rows, of
the two circuit breaker rows, of the token-fetch row and of the duplicate-check row is
`system:outbound-sender`. Rows hold ids, pack and definition names, the attempt number and fixed
reason names. They never hold a variable value, a caller key, a credential, the wire key or any text
the vendor sent. If the outcome audit row cannot be stored after a settle, the request keeps the
state the settle gave it (an ambiguous send is never repeated; a request that settled to
`retry_wait` is sent again once its row is stored) and `audit_owed` stays set.

## Known limits

- **A blocked key holds its later requests back.** A `dead` or `needs_resolution` request with an ordering
  key blocks every later request of that key, at any age: a `dead` one until an operator cancels it, or replays it and it then ends, a
  `needs_resolution` one until an operator resolves it or, for a class C request, its check marks it
  `delivered` (the key is held while its check is open as well; the check ends by itself at its
  deadline at the latest). The
  held requests are still due, so they count in `yuzu_server_outbound_oldest_due_age_seconds`, and when
  nothing else is claimed they can raise `YuzuOutboundSenderStalled`. They end `expired` at their lifetime.
  No metric or alert names a blocked key in this release.
- **No re-send of a request that may have taken effect.** An ambiguous answer is never sent again by
  the sender, whatever the guarantee class: the class A re-send inside the vendor's dedup window is
  not built, the lookup class B needs is not built, and the check that class C declares, like the
  duplicate look of a delivered request, is a read: after it an operator still decides (see "The
  automatic check of a class C request" and "The duplicate look of a delivered class C request"). A
  finding of none is not proof that no record exists. Resending after a lost reply on 404, 410 or
  412 (a vendor that answers a repeat with those) is part of that later work. An operator resolves a
  `needs_resolution` request ([operator runbook](outbound-runbook.md)).
- **A throttle holds a whole quota group for up to 72 hours.** The wait is the larger of the backoff and the
  vendor's stated time, so one throttle answer from the vendor delays every connection that shares
  the group; see "Quota groups".
- **A refused credential holds the connection for 15 minutes.** A request that gets a 401 waits in
  `retry_wait` (its own expiry still bounds it) and the whole connection is held for the same time,
  so a wrong or rotated credential delays every request queued behind it until an operator fixes it
  or the hold ends; see "Spacing". The hold does not compare the revision the send used, so a `401` for the old
  secret on a send that was on the wire at a promote holds the connection too, and a promote releases no hold
  ([credential rotation](outbound-connections.md#credential-rotation)).
- **A token is cached per process and per connection.** After a restart or a change of leader the
  first request of each OAuth connection makes one token call; a former leader's tokens stay in its
  memory until its cache drops or evicts them or it stops. Two connections with the same client credentials fetch
  separately. The cache is bounded to 1000 connections.
- **A token that the vendor stops accepting waits at most one early retry** ("A rejected token").
- **Spacing, holds, budgets and the circuit breaker are memory only.** After a restart or a handover
  a queued request can get one more throttle answer, and up to five more sends can go to a vendor
  the former leader had found failing; see "Spacing", "Quota groups" and "Circuit breaker".
- **The reconciler can write a second row** (at least once), and a request holds one flag, not one
  per attempt. A `retry_wait` request that owes its row is not claimed until the row is stored, so
  its retry waits at least for the reconciler's first pass after the request has been unchanged for
  10 seconds (passes run every 30 seconds), and for as long as the row cannot be stored; a keyed
  request held this way holds its key. A `pending` request that already has the flag set is still
  claimed and its earlier attempt gets no row of its own; no statement of the store leaves a pending
  request owed. See "The audit reconciler".
- **The attempt counter counts every claim.** A claim given back for spacing, for the quota group or
  held by a send-time check counts, so the counter can run ahead of the number of sends; see
  "Backoff and Retry-After".
- **A long queue behind one held connection or group is claimed and given back repeatedly.** Each
  claim is returned unsent (`paced`) until the hold ends; no vendor traffic results, but the store
  does the work each time. The claim leaves out the connections whose quota group a throttle answer
  holds (see "Quota groups"): such a connection is neither claimed nor given back, and its attempt
  counter does not move. A connection held after a refused credential, or waiting on a budget, is not
  left out. The sender learns a connection's group from an attempt it made since it started, so the
  first claim of a connection after a restart or a change of leader can still be given back once, and
  a connection moved to another group stays left out of claims until the hold of the group it was
  last attempted in ends, at most 72 hours. The sender's table of connections lives as long as
  the sender (one per server process), holds at most 4096 connections and is never cleared or
  evicted; a connection beyond that is never left out.
- **Fairness inside a quota group is by age.** The claim is oldest first across the group's
  connections; no connection gets a share of its own.
- **Transient causes end a request `dead`.** A changed pack digest, a definition the pack no longer
  ships, a definition the connection no longer allows, a removed connection and a connection row
  that fails the write-time rules end the request `dead`, even when the cause is brief (for
  example a connection edited and edited back). This is the approved table and is kept in
  this release.
- **The checks and the send are not one step.** A pause, a role removal or a connection edit that
  lands after the pre-send checks and before the send does not stop that one send, which runs on
  the snapshot read before it.
- **A lost response to the intent insert ends `needs_resolution`.** If the attempt row commits but
  the answer is lost, the sender stops, nothing was sent, and the reclaim ends the request
  `needs_resolution` with `claim_lost_after_intent` (conservative: an attempt row means a send may
  have started).
- **Audit rows per attempt are not throttled.** Each send writes a `send_intent` and an outcome
  row. Only the pre-send holds are throttled. A vendor that keeps failing therefore gets two audit
  rows and an `attempt` row per request for each retry until the request expires. The `attempt`
  rows are deleted with their request, 180 days after it ended (see [outbound
  requests](outbound-requests.md#retention)); the audit rows stay on the audit store's retention.
- **Alert rules are samples.** `docs/prometheus/yuzu-alerts.yml` carries a group `yuzu-outbound`
  (dead and expired requests, requests waiting for an operator, a filling queue, a sender that is
  not claiming, an owed audit row, an owed audit row that is holding retries, a refused credential,
  requests held for a client key or certificate, retention, a stored pack that differs from the server's copy); the three needs-resolution alerts leave out requests whose check is open and before its deadline; it fires only when an operator
  loads that file and routes the alerts, and the [runbook](outbound-runbook.md#alerts-and-what-to-do)
  says what to do for each. Without it the metrics and the audit rows are the signals; an
  operator cancels, resolves or replays a stuck, `needs_resolution` or `dead` request through the REST
  routes or MCP tools described in [outbound requests](outbound-requests.md#cancel-and-resolve) and
  [Replay and preview](outbound-requests.md#replay-and-preview). A request waiting for an operator holds queue slots until then.
- **A send in flight is not stopped.** Pausing or deleting a connection lands for the next request,
  not the current one (up to 30 seconds). The transport has no cancel.
- **A delayed former leader can still finish an HTTP request.** The fence and the attempt token stop
  it from changing any state; they cannot stop a request it already sent.
- A request that ends `dead` or `expired` keeps its caller key: to try again the submitter uses a new
  key. Search the vendor for the record first, unless
  [the request shows that nothing was sent](outbound-runbook.md#when-to-search-the-vendor-first).
- Request variables are kept in plain text in the queue until they are removed. A request that has
  ended has its variable values removed 30 days after it ended and is deleted 180 days after it
  ended, with its `attempt` rows (one per send intent, including each retry of a not-sent answer); a
  request that has not ended is never changed or deleted, and a `dead` request that has an ordering
  key counts as not ended until an operator cancels it, or replays it and it then ends, so its payload
  is erased only after that; there is no age alert for a held key
  ([outbound requests](outbound-requests.md#retention)).
- **Real-socket cases beyond the transport tests are not covered.** The sender's tests run it over a
  scripted transport and the real request store; the transport's own tests use a fake vendor.

## Lifetimes

What the sender and its wiring borrow, and what is cleared or joined before the owner goes
(`server.cpp`, `stop()`; the seam gate checks 15 to 17 cover the order of the joins and resets).

| Borrower | Borrows | Ended by |
|---|---|---|
| The sender thread (and the workers it starts) | the sender, both outbound stores, the audit store, the elector, the transport | the workers are joined by `run()` itself before it returns; the sender thread is joined first, before the sender and the stores are reset |
| The reconciler thread | the reconciler, the request store, the audit store, the elector | joined beside the sender thread, before the reconciler and the stores are reset |
| The binding-mismatch sink on the connection store | `ServerImpl this` and the audit throttle | cleared with the store still alive, before the store is reset |
| The `SecretCodec` decrypt-failure audit hook (set in `server.cpp` for the connection credential) | the audit throttle and `ServerImpl this` | cleared before the codec is destroyed (the hook is set to empty, then the codec is reset) |
| The OAuth token source (inside the sender) | the transport, the connection store's credential open, the clock and the metrics registry | owned by the sender and destroyed with it, which wipes every cached token; it runs before the stores are reset |
| The submitter authority and the sender backend | the auth manager and the stores | reset after the sender, which uses them |

## For the operator

- **Network flows**: one outbound HTTPS connection per send, from the server to the connection's
  host and port; an OAuth connection also calls its token endpoint (its token host and port, which
  may differ) once per token life. Addresses are vetted on every resolve: loopback, private, link-local, metadata and
  other non-public ranges are refused, and so is every address of this server itself. When the
  server cannot read its own addresses, nothing is sent and the request waits for its next try
  ([operator runbook](outbound-runbook.md#this-servers-own-addresses-cannot-be-read)). Only `https` is used.
- **Proxy**: the transport does not use an HTTP proxy.
- **Trust store**: the server's TLS client uses the operating system's trust store (the transport's
  `ca_cert_path` is empty), unless the connection holds a CA bundle, which is then the only trust for it
  ([TLS trust settings](outbound-connections.md#tls-trust-settings)). A connection can also present a client
  certificate, whose key is a file in the CA folder's `outbound-client-keys` folder.
- **Headers**: the transport sets no `User-Agent`.
- **Shutdown**: stopping the server can wait for the sends in flight, designed to be about 31 seconds (the 30
  second deadline plus the transport's drain wait; all workers send at the same time, so the wait is
  not longer for more of them). That bound is not asserted on every path, and
  local work such as a CA bundle load can add to it. The transport cannot cancel. Every worker is
  joined before the sender thread returns, and the sender and reconciler threads are joined before the
  request and connection stores are closed.
- **Restoring a backup or promoting a lagging standby**: the rule that an ambiguous send is never
  repeated lives in the database (the attempt row and the request state). After a restore to a point
  before a send, or a failover to an asynchronous standby that lacks the last commits, a request that
  was already sent can come back queued and be sent again. Stop every replica before a restore and
  keep them stopped until the restored queue has been inspected (the pause flag is stored in the
  database, so a restore reverts it and pausing the connections first does not help; pause them in the
  restored database before you start a server, as in
  [the runbook](outbound-runbook.md#restoring-the-database-for-the-pack-store)). Expect requests
  sent after the backup point to be sent again and check the vendor side. Synchronous commit applies
  to failover only: it lowers the chance that a standby lacks the last commits, and does nothing for
  a restore. Requests can be
  submitted from this release, so this matters now.
- **Upgrading a fleet**: the deployment contract is a hard cutover (a fresh deployment; no
  in-place, rolling or mixed-version upgrade), so this page gives no drain procedure. A replica whose pack digest or definition set differs becomes the leader, ends every queued
  request of that pack `dead` (a changed digest or a definition change is a denial), and the caller
  key of a dead request stays bound.
- **Key trouble**: a credential that cannot be decrypted holds its requests (they are retried every
  minute until they expire) and writes one audit row per distinct failure every 5 minutes on each server process. A vendor that
  refuses the credential (401) holds the connection for 15 minutes. A stored key
  that no longer matches its connection (tamper) ends the request `dead`.
- **OAuth token endpoint trouble**: requests wait with the holds `token_unavailable` or
  `token_refused`; see [the operator runbook](outbound-runbook.md#the-token-endpoint-refuses-or-is-down).
- **Client key trouble**: requests of a connection that names a client certificate wait with the holds
  `client_key_unavailable` or `client_certificate_expired`; see [the operator
  runbook](outbound-runbook.md#a-client-key-or-certificate-is-held-or-refused). The key files are put in
  `outbound-client-keys` in the CA folder by the operator, on every server that can send.
- **Metrics**: [metrics](user-manual/metrics.md) lists the `yuzu_server_outbound_*` series this adds,
  including the three quota series, `yuzu_server_outbound_probes_total{finding}` (what each check
  came to: `none`, `one`, `many` or `undecided`, counted once its settle took effect) and the gauge
  `yuzu_server_outbound_probes_open` (requests in `needs_resolution` whose check is open and before its
  deadline; a check being sent is `sending` and is not counted) and
  `yuzu_server_outbound_duplicate_checks_total{result}` (what each duplicate look came to: `clear`,
  `duplicate`, `not_checked` or `undecided`).
