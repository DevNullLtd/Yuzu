# ADR-0079: Outbound sender part 1: claim, send intent, settle and recovery

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
- **Date:** 2026-12-19
- **Authors:** jcass931 (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner. The decisions below were ruled between 2026-12-17 and 2026-12-19.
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
   departs from the gold plan for pause only (it says `dead`); with replay deferred, a dead request
   cannot be sent again under its key. The pre-send recheck is also stricter than the spec: the whole
   send must fit in the claim. This is checked before the send intent is written, so a request that starts late is held (`claim_too_short`, back to `retry_wait`, no attempt row), not sent. The same check runs again after the intent because the clock moves between the two; if it fails then, the attempt row already exists and the request ends `needs_resolution` through reclaim (the narrow case).
5. **`audit_owed` is set by the settle statement, by a denial release and by a reclaim to
   `needs_resolution`, and cleared after the audit row for that outcome is stored.** An audit
   failure after an effect never causes a send that the settle would not have caused: the request
   keeps the state the settle gave it. The flag is one boolean per request, not per attempt, so a
   later attempt's stored audit row clears an earlier attempt's debt. It is therefore **advisory**
   in 1.6 (owner ruling, 2026-12-19, no schema change): `attempt.result` keeps every outcome, and
   the 1.7 reconciler must work from the attempt rows, not from the flag.
6. **One thread, one request at a time.** The sender has its own job thread
   (`outbound_request.deliver`, `FencedLeaderOnly`) so a send does not stall the schedule thread.
7. **The 1.6 result table is one conservative table for every guarantee class.** An ambiguous or
   effect-assumed send is never repeated by it; a not-sent, no-effect, throttled or failed-read
   answer is sent again after the hold. `Retry-After` and class A re-send wait for part 2.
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

## Accepted limits (owner, 2026-12-19)

Each is recorded in `docs/outbound-sender.md`, "Known limits".

- **No consumer of `audit_owed` until the 1.7 reconciler.** The gauge never falls on its own; a lost
  outcome audit row leaves its flag set until then.
- **Transient causes end a request `dead`.** A changed pack digest, a definition no longer shipped
  or allowed, a removed connection and an invalid connection row are denials (spec Q1). A rolling
  upgrade to a different pack digest therefore ends queued requests of that pack: upgrade all
  replicas together or drain the queue first until 1.7/1.8.
- **A check-to-send window.** A pause, role removal or edit that lands after the pre-send checks does
  not stop that one send; this follows from the transport having no cancel.
- **A lost response to the intent insert ends `needs_resolution`.** The attempt row is committed and
  nothing was sent; reclaim is conservative (an attempt row means a send may have started).
- **Per-attempt audit rows are not throttled** (only the pre-send holds are). Under a long vendor
  outage this writes a `send_intent` row, an outcome row and an `attempt` row per retry; attempt
  rows have no retention until PR 1.10. This will be a follow-up issue, not code in 1.6.
- **The decrypt-failure audit row is throttled per detail** (5 minutes) by the sender hook, while
  ADR-0010 Decision 3 audits every decrypt failure. The counters are not throttled. See the note in
  ADR-0010.
