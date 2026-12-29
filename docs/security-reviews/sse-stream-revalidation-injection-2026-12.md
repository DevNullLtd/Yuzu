# Design record: session injection for SSE stream rechecks (#7815)

Written with the documentation commit of the change that makes the three execution SSE streams
(`GET /api/v1/events`, `GET /sse/executions/{id}`, `GET /events`) revalidate the caller's authority while
open. The user-facing rule, the bound and the close protocol are in
`docs/executions-history-ladder.md` ("SSE stream revalidation and lifetime"); this note records one
design decision inside it and the controls that pin it.

## Provenance and limits (read before relying on it)

- Written from the delivery plan and the rulings recorded against it (decision "Q9: option 1"), before
  the governance run on the change. It is an author record, not an independent review. The
  `security-guardian` sign-off the ruling requires is a governance deliverable, not a fact stated here.
- The function and type names below were checked against the code on the branch (`AuthRoutes::stream_authorities`,
  `AuthRoutes::read_stream_scope`, `AuthRoutes::fleet_read_for_stream_recheck`, `AuditProbeScope::stream_recheck` and `injected_session`,
  `AuthRoutes::audit_log`); recheck them at governance time, because a rename changes the names and not
  the argument.

## The problem

A recheck must answer "would a fresh request with this credential be admitted with the same fleet-read
scope?" without being a request (one stale RBAC view case differs; see "Residual risks"). The only thing that answers it is `require_fleet_read`, which
authenticates through `require_auth(req)`, re-runs the RBAC, management-group and (for a service-scoped
token) tag reads, and renders a refusal into a response and an audit row. A recheck needs the same answer
and none of the side effects: it must not slide a cookie session's idle window, must not render, and must
not write the gate's denial row once per stream per tick.

## What the injection is

`AuthRoutes::probe_fleet_read` already runs `require_fleet_read` unchanged under a thread-local
`AuditProbeScope`, against a scratch response; `require_auth` records the session the gate authenticated
into that scope, and `audit_log` consults it. The change extends that scope with two things, both private
to `auth_routes.cpp`:

1. a **pre-resolved session**, which `require_auth` returns instead of resolving the request, and
2. a **stream-recheck marker**, which makes `audit_log` withhold every row (denied or failure, for every
   caller class) while it is set.

A new entry point, `AuthRoutes::stream_authorities`, validates the credential once per recheck (always
through the authoritative read; a cookie session through the non-touching session mode) and builds the
session it resolved. For each permission pair it then calls a private helper,
`AuthRoutes::read_stream_scope`, which calls `AuthRoutes::fleet_read_for_stream_recheck`; that opens the
scope with that session and the marker set and calls the unchanged `require_fleet_read`. Each answer
carries the credential verdict together with the visible set or the gate failure. The scope restores the
outer one on exit. `AuthRoutes::stream_authority` is the single-pair wrapper over the same entry point.

The answer also names the credential that was read (`stream_attach::credential_id`). The stream's watch
compares it with the credential of the session admitted at attach and treats a different one as revoked,
or as unknown when a session cookie on the request could not be read.

## Why the gate is not edited instead

The alternative (option 2 in the ruling) splits `require_fleet_read` into a decision part and a render
part. That rewrites about 370 lines of the authorization chokepoint, roughly fourteen audit-and-render
branches, to avoid one controlled seam. Leaving the gate untouched means:

- the topology-floor site and every branch order inside it are inherited, not copied (a copy is how a
  second chokepoint drifts);
- `tests/test_execution_owner_key_tripwire.py` CHECK 8 and the route-block checks in
  `test_response_execution_scope_authz.cpp` stay green by construction, because the file they read is not
  in the diff;
- a future change to what the gate admits changes what keeps a stream open, with no second edit.

The cost is ambient thread-local state read by `require_auth`. That is the risk the controls below exist
for.

## Suppressed rows, and who compensates

Today `audit_log` withholds a probe's denial row only for an interactive cookie sign-in, because a token
caller's denial row must never be withheld (the rule in the comment on `AuditProbeScope`). A recheck
withholds **every** row `audit_log` is asked to write while the marker is set, for every caller class,
`failure` rows such as "authorization invariant violated" included (the gate's log line and counters are
unchanged). The reasons: after a revoke the gate's `make_audit_event` has no
principal to name, and with a degraded store it would write one row per stream per tick.

The compensating evidence is the close row. A server-initiated close for `credential_revoked`,
`authority_changed` or `auth_unavailable` attempts exactly one row, best-effort (`api.v1.events.close`,
`execution.live_close` or `events.stream.close`) under the principal, role and class the stream attached
with, because that identity is the only one that is still known. The comment on `AuditProbeScope` is
amended in the same change so the rule it states and the rule the code follows agree. The rule for every
**other** probe is unchanged.

An `auth_unavailable` or `lifetime_expired` close sends `stream-renew` as its final frame, so the legacy htmx client reconnects instead of stopping. The `auth_unavailable` close is still audited (best-effort); a `lifetime_expired` close and a client disconnect write no row and are counted. A stream that stays
open writes no row: nothing was denied.

## Who may set the marker

The marker and the injected session are set in exactly one function, `fleet_read_for_stream_recheck`
(whose only caller is `read_stream_scope`), and the scope
type stays file-local to `auth_routes.cpp`, so no request handler, route file or test seam can construct
it. A request never reaches the mechanism: the session it carries is built by the function from a
credential it has just validated, never read from the request, a header or a cookie value. The marker is
required for `require_auth` to return an injected session at all; a scope with a session and no marker is
ignored. The scope is RAII and restores the previous scope on every exit including an exception.

## What pins it

| Control | What it catches |
|---|---|
| Unit test: after `stream_authority` returns, `require_auth` on the same thread resolves its request again | the scope leaking into the next request on a reused worker thread. Restoring an ENCLOSING scope has no test: the type is file-local, and it rests on the destructor |
| Lexical tripwire: `require_auth` reads the injected session only under the marker, and the marker is set in exactly one function | a second setter, or an injected session read without the marker |
| Unit tests on the real gate for `/api/v1/events` and `/sse/executions/{id}` (revoked token, ended session, grant removed, retag, RBAC toggled, elevation lapsed, scope grown) | a gate branch that stops closing the stream |
| `GET /events`: close cases against a scripted recheck, and one token-revoke case on the production recheck. It has no elevation-lapse, grant-removal or retag case of its own | the legacy route not acting on a verdict, or not being wired to the gate |
| Unit test: N rechecks of a cookie stream do not move `last_activity_at` or call `touch_activity`; control: a normal request does | a regression that makes a recheck count as activity |
| Unit tests on the real gate with only the session store failing (plain and elevated cookie), and with it healthy | a cached session resetting the outage grace, or a healthy store read as unconfirmed |
| Unit test: the close row names the attach-time principal after the credential is gone, and a failing audit sink still closes and counts | the compensating evidence being lost |
| Unit test: an unwired recheck seam answers `503` at attach on all three routes | a stream with no recheck |
| The existing route-block tripwires and CHECK 8, unedited | the gate or the per-event classifier being bypassed |

The lexical tripwires match source text, so a call kept in a block but made unreachable passes them. The
behavioural tests above are the real control; the lexical ones only catch deletion. This is stated in
their headers.

## Residual risks

- Thread-local ambient state is a weaker shape than an explicit parameter. It is acceptable only while the
  scope stays file-local and single-setter; a second setter is a security decision.
- A recheck re-runs the gate's reads on every tick. The 10 s interval is chosen for the revocation
  bound; a measurement on a proxy route put 128 streams at about 1 % of one core. The real recheck path
  and cookie and service-scoped credentials were not measured when this was written.
- The session cache serves ordinary requests for up to 30 s after its generation poll starts failing.
  A recheck does not count that as confirmation: a cookie answered from the cache more than 5 s after
  the last successful poll (`kSessionConfirmationFreshness`) is `kValidStale`, which the watch rides
  like an unreadable store, measured from that poll (#7815 UP-7, fixed in this change on the owner's ruling of
  2026-12-13). Before this, the two windows added to about 65 s. The MCP stream pump and the workflow
  step boundary still take a cached session as `kValid`.
- MFA proof age is not an input to `require_fleet_read`, so a stream does not close when a proof ages out.
  This is the same answer a fresh request gets.
- One case where a recheck does not take the gate's answer as a fresh request would (the sec-8
  exception to the RBAC enforcement-label rule). `read_stream_scope` samples the label before and after
  the gate. If either sample is stale, a `Forbidden` becomes `Degraded` and a narrowed admit is marked:
  equal to the attach-time scope it confirms the stream, different it is not acted on. It adds no admit
  at attach and never widens an open stream. It can continue a stream, with its attach-time scope, for up
  to the outage grace: about 40 s from the last good RBAC refresh (the 5 s stale bound, the 30 s grace
  and up to 5 s of jitter). A view that goes stale and recovers inside one gate call is still missed. The
  owner was told of this exception on 2026-12-13 and approved it on 2026-12-14 (Sign-off, below).
- Role changes reach a stream today only where they change the gate's answer; a change to the role the
  session derives from the account is picked up when the session lifecycle fixes (#7879) land, through the
  same session read.

## Owner rulings

This section records rulings, not reviews. The owner's one approval and sign-off are under Sign-off
below; neither is a code review or a merge approval of the change.

2026-12-12 (all the delivery plan's recommendations approved, except Q8):

| Ruling | Decision |
|---|---|
| Q1 | A periodic recheck plus a 30 minute lifetime cap. |
| Q2 | A session check that does not count as activity may be added to the existing validation functions. |
| Q3 | The `stream-closed` frame is approved, with no drawer notice in this change (to be corrected by the owner if the notice was meant). |
| Q4 | A 10 s tick with jitter and a 30 s outage grace. |
| Q5 | #3788 is closed as well, with a comment naming what remains. |
| Q6 | A stream lives only while a fresh request with the same credential would be accepted with the same scope; the owning-account check is out of scope. |
| Q7 | Three audit actions, one per surface; only server-initiated closes are audited and the rest counted; fixed constants, no new flag. |
| Q8 | One pull request. |
| Q9 | The validated session is injected through the existing probe, with a `security-guardian` sign-off on the suppressed denial rows and tests that a request cannot reach the mechanism. |
| Q10 | This change lands first, after the region list is sent to the RBAC work; if that batch is about to start, wait for #7879. |
| Q11 | `sse-close="stream-closed"` on the legacy `/events` markup, confirmed in a real browser before merge. |
| Q11b | A lifetime close sends `stream-renew`, so the htmx client reconnects. |

2026-12-13:

- R1: an `auth_unavailable` close is also sent as `stream-renew`; only `credential_revoked` and
  `authority_changed` send `stream-closed`.
- R2: blocking and medium findings are fixed.
- R3: close rows lost in a database outage are documented as best-effort, with no retry queue.
- UP-7 is fixed in this pull request (relayed by the coordinating session; recorded in the run ledger).
- Sanitizers are to be run on the stream tests (relayed by the coordinating session; this record holds
  no result).

2026-12-13, a later questions window (relayed by the coordinating session):

- The executions drawer shows "Live updates unavailable." when it gives up after the retry limit.
- An open stream keeps closing at once when the first unreadable answer follows a stall of more than
  30 s (UP-4).

The owner accepted these as left over:

- under unbroken output the dashboard results table may duplicate or miss rows (the "Live updates were
  missed" banner stays);
- drops that do not concern the shown results can still cause a re-read;
- each reconnect cycle writes audit rows;
- events still pending when access is lost are not delivered;
- a close is audited before the browser receives it;
- there is no last permission check when the outage grace expires;
- an out-parameter style point in the code.

## Sign-off

2026-12-14, Dave Rae (owner):

- approved the sec-8 exception described above: after a stale RBAC view an open stream may continue
  with its attach-time scope for up to the outage grace, about 40 s;
- signed off this design record, as it stood at commit `2699f97fab`.

Nothing else in this record was put to the owner for approval on that date.
