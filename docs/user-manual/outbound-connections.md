# Outbound connections

An outbound connection is one HTTPS destination the server may send requests to, with the
authentication it uses and the request definitions that may be sent through it. **Requests are submitted
separately** ([outbound requests](outbound-requests.md)). This page covers administering connections. The Integrations page of the dashboard has an
[Outbound connections panel](#panel) that shows each connection's queue and circuit breaker and the
requests held for an operator. For a ServiceNow
connection (host, authentication and which definitions to allow), see
[the ServiceNow pack](../outbound-servicenow-pack.md).

## Permissions

The securable is `OutboundConnection`. Only the `Administrator` role holds it by default; a custom
role may be granted it, and there is no further administrator check.

| Operation | Allows |
|---|---|
| `Read` | list and read connections, and read their health (REST and MCP). With RBAC disabled this read needs an administrator session |
| `Write` | create, replace, pause, resume |
| `Delete` | delete |

The health read and the panel also need `OutboundRequest:Read`, because the queue counts cover every
submitter's requests; it too is held by `Administrator` by default.

A `Write` holder cannot read a stored credential, and cannot move one to another destination without
supplying it again. A `Write` holder can widen the allowed definitions of a connection that already
holds a credential.

A service-scoped API token is refused. An MCP-tier token can read over REST or MCP and is refused
`403` on every write. **Over REST an MCP-tier token gets the fuller view** (path prefix, header name,
`has_credential`, `revision`), not the narrower MCP projection; neither carries a secret or a user
name. This is accepted: the read is gated by the same permission as the MCP tools.

## REST

Base path `/api/v1/outbound/connections`. Errors use the standard A4 envelope; responses are
`Cache-Control: no-store, private`.

| Call | Does |
|---|---|
| `GET /api/v1/outbound/connections` | list all (at most 1000, not paged) |
| `GET /api/v1/outbound/connections/{id}` | one connection |
| `GET /api/v1/outbound/connections/health` | the health of every connection (see [Health](#health)) |
| `POST /api/v1/outbound/connections` | create (`201`, `Location`) |
| `PUT /api/v1/outbound/connections/{id}` | replace |
| `DELETE /api/v1/outbound/connections/{id}` | delete |
| `POST /api/v1/outbound/connections/{id}/pause` | set the pause flag |
| `POST /api/v1/outbound/connections/{id}/resume` | clear it |

Every write needs MFA step-up for a session with an enrolled factor. **An API token is not asked for
MFA** (as on every step-up route), so an administrator's API token can write a connection and its
credential with no second factor. A cookie session's write must be same-site.

A create or replace body is at most 96 KiB and needs a `Content-Length` (`411` without one). Pause
and resume have no body and must still send `Content-Length: 0`.

### Fields

| Field | Create | Replace |
|---|---|---|
| `slug` | required | required, unchanged |
| `host` | required | required |
| `port` | default 443 | required |
| `path_prefix` | default `""` | required |
| `auth_scheme` (`none`, `basic`, `bearer_static`, `api_key_header`, `oauth2_client_credentials`) | required | required |
| `api_key_header` | required for `api_key_header`, otherwise absent | same |
| `oauth` (object, see below) | required for `oauth2_client_credentials`, otherwise absent | same |
| `allowed_definitions` (list of `{pack, definition_id}`) | default `[]` | required |
| `quota_group` | default `""` | optional; leaving it out sets it to `""` |
| `revision` | not accepted | required |
| `credential` (`{secret, user?}`) | required unless `none`; for `oauth2_client_credentials` `user` is the client id and is required | optional |

Unknown fields and duplicate keys are refused. The rules for each value are in
[outbound-connections.md](../outbound-connections.md). Example:

```json
{
  "slug": "ticketing",
  "host": "api.example.com",
  "path_prefix": "/v1",
  "auth_scheme": "bearer_static",
  "allowed_definitions": [],
  "credential": { "secret": "..." }
}
```

The credential is write-only. A replace that omits it keeps the stored one, which is allowed only
when host, port, path prefix, scheme and key header (and, for `oauth2_client_credentials`, the token
host, token port and token path) are unchanged and, for `oauth2_client_credentials`, `client_auth`
does not move to `basic`; `none` drops it.

### OAuth 2.0 client credentials

With `auth_scheme` `oauth2_client_credentials`, Yuzu fetches an access token from a token endpoint
and sends it as a bearer token ([how it works](../outbound-connections.md#oauth-20-client-credentials)).
The client id is the credential's `user` and the client secret its `secret`. The `oauth` object
names the token endpoint:

| `oauth` key | Rule |
|---|---|
| `token_path` | required; a path that starts with `/`, no query, at most 1024 bytes |
| `token_host` | optional; default the connection's `host`. The stored value is always explicit |
| `token_port` | optional; default 443 |
| `client_auth` | required; `basic` or `form` |
| `scope` | optional; space-separated scope tokens, at most 256 bytes |
| `extra_fields` | optional; at most 8 `{name, value}` pairs of public constants, sent as extra form fields |

Unknown keys inside `oauth` are refused, as is an `oauth` object on any other scheme or a missing
one on this scheme. With `basic`, the client id and secret may hold only `A-Z a-z 0-9 - . _ ~`; use
`form` for any other character. **Extra fields are stored and returned in the clear: never put a
secret in one.** The names the server reserves are listed in
[outbound-connections.md](../outbound-connections.md#oauth-20-client-credentials).

```json
{
  "slug": "ticketing_oauth",
  "host": "api.example.com",
  "auth_scheme": "oauth2_client_credentials",
  "oauth": {
    "token_path": "/oauth/token",
    "client_auth": "basic",
    "scope": "tickets.write"
  },
  "allowed_definitions": [],
  "credential": { "user": "client-id", "secret": "..." }
}
```

A read and a write reply return the same `oauth` object (with explicit `token_host` and
`token_port`) for this scheme. They never return the client id, the client secret or an access
token. Yuzu makes no token call when a connection is created or changed; the first token call is
made when a request for the connection is first sent, so a wrong client id or token path shows as a
held request ([runbook](../outbound-runbook.md#the-token-endpoint-refuses-or-is-down)), not as an
error on the write.

`quota_group` names the vendor account that connections share. It is empty (the connection stands
alone) or a lower-case letter followed by up to 63 lower-case letters, digits or underscores; any
other text is refused `400` (`bad_quota_group`). Connections with the same non-empty text are one
group: a throttle answer on any of them holds all of them, and a request budget that a pack declares
is counted for the group ([quota groups](../outbound-quota-groups.md)). Changing it does not touch the
credential and moves the revision like any other replace. Limits to know when you set a group:

- A hold lasts as long as the larger of the retry backoff and the wait the vendor states, and never
  more than 72 hours. Requests of a held connection stay queued and are tried once the hold ends,
  unless they expire first.
- The holds, and any budget the server has learned, are kept in memory on the leader only. After a
  restart or a change of leader the first answers learn them again, and one more throttle answer can
  come before the group is held again.
- A connection moved to another group (or to none) by a replace stays out of claims until the hold
  of its old group ends, at most 72 hours.
- The ServiceNow pack that ships with the server declares no budget headers, so a group of its
  connections has only the throttle hold and no request budget.

A read and a write reply return `id`, `slug`, `host`, `port`, `path_prefix`, `auth_scheme`,
`api_key_header`, `quota_group` (`""` when none), `oauth` (for `oauth2_client_credentials` only),
`has_credential`, `paused`, `revision`,
`allowed_definitions` (each with
`available`, false once this build no longer ships it), `created_at` and `updated_at` (seconds since
the epoch). No secret, user name or sealed value is returned. If a write was stored but cannot be
read back, `data` holds only `id`.

`revision` moves with each replace. A replace that states a stale one is refused `409`; read the
connection again. Pause and resume do not move it.

A connection that allows a class C mutation (a pack's `probe_reconcile` definition) also authorises that
mutation's check request: the check need not be listed, and it is sent with the connection's credential to
the connection's host. A check request cannot be submitted as a request of its own, whatever the connection
allows.

### The host check

When a connection is created, or a replace changes its host (or, for `oauth2_client_credentials`, its
token host), the host must be public:

- an IP literal is judged as written;
- a DNS name is looked up once (at most three seconds, at most four such lookups at a time) and is
  refused if any answer is not public, or if it does not resolve. The reply does not say which
  address or class was refused.

A server with no working name resolution cannot create a connection to a named host. A replace that
keeps the host (and the token host), and pause, resume and delete, look nothing up. **The check is advisory**: it catches
mistakes and obvious internal names when a connection is written. A name can resolve differently
later; a sender must judge every address again when it sends.

### Errors

| Status | When |
|---|---|
| `400` | a bad body or value, an unknown definition, a changed slug, a missing credential, a refused destination, `oauth` settings that do not fit the scheme or fail their rules |
| `401` | not authenticated, or MFA step-up required |
| `403` | missing permission, service-scoped or MCP-tier token, cross-site cookie write |
| `404` | no such connection |
| `409` | slug taken, connection limit reached, or a stale `revision` |
| `411` / `413` | no declared body length / body over 96 KiB |
| `503` | store unavailable or failed, a KEK operation running during a credential write, the audit log unavailable, or too many host lookups in progress; retry. After a failed store write, read the connection to see whether it was applied |

### Health

`GET /api/v1/outbound/connections/health` answers, for every connection, its `id`, `slug`, `origin`,
`auth_scheme` (the scheme's name only), `paused`, `quota_group`, the queue depth (`pending`, `sending`,
`retry_wait`, `needs_resolution` and their `total`; `needs_resolution` counts every request in that state, the ones whose check is open included), its circuit (`state`, `failures`,
`retry_in_seconds`) and one `health` word, with the list's `total` and `circuit_known`. It needs
`OutboundConnection:Read` and `OutboundRequest:Read`, writes no audit row and is a snapshot of the
moment it is read. The panel, this route and the MCP tool read the same figures. The number of requests
whose check is open on each connection is shown on the panel only: this route, the MCP tool and the request
list do not carry it. The gauge `yuzu_server_outbound_probes_open` counts them across all connections, and a
request's single get shows its own `check`.

`health` is the first that applies of `paused`, `circuit_open`, `circuit_half_open` and
`needs_resolution` (a request is held for an operator: a request in `needs_resolution` whose automatic check is open and before its deadline is waiting for the server, not for you, and does not count), else `ok`. **The circuit state is the leader replica's.** The
circuit breaker lives in the memory of the replica that is the leader and nothing is stored, so on any
other replica `circuit_known` is `false`, every `circuit` is `{"state": "unavailable"}` and `health` is
`unknown`, unless the connection is paused or holds a request, which are stored facts and are right on
every replica. A figure that cannot be read (the connection list or the counts) fails the whole read
with `503` rather than show a zero it did not read. `ok` says only that the connection is not paused,
its circuit is not open or half-open and no request is held; it says nothing about whether the sender
is running or a quota group is holding the connection back. A `pending` count that keeps growing
while `sending` stays at 0 is the cue: see "The sender is not claiming" in
[the runbook](../outbound-runbook.md) and the alert `YuzuOutboundSenderStalled`. The origin carries no
path prefix; no credential, key reference or header value is returned. How the figures are built is in
[outbound-connections.md](../outbound-connections.md#health-and-the-panel).

## Panel

The Integrations page has an **Outbound connections** section. It needs an administrator session and
both `OutboundConnection:Read` and `OutboundRequest:Read`; without them the fragment is refused with
`403`, the section keeps showing "Loading..." and the page shows the server's error message once as a
notice. It loads when the page opens and on **Refresh**, and it refreshes after an action that
succeeded or whose outcome is left open (see below). It never refreshes on a timer: **it is a snapshot
when loaded**, so Refresh before you act on a figure.

**Connections.** One row per connection: its slug and origin (scheme, host and port), the
authentication scheme's name (never a credential or a header value), its quota group, a state, the
four queue counts (pending, sending, retry wait, needs resolution) and a **Pause** or **Resume**
button. The state shows **Paused** when the connection is paused, and beside it the circuit:
**Circuit closed** (with "N failures" when a failure run is going), **Circuit half-open**, or
**Circuit open** with the seconds until the next test. A connection with held requests shows a
"N held" badge.

**The circuit is the leader's.** The circuit breaker lives in the memory of the leader replica. When
the page is served by a replica that does not believe it holds leadership, the state reads **Not
available on this replica** (the panel shows no health word; the `health` of the REST route and the MCP
tool is `unknown` unless the connection is paused or holds a request); the leader replica shows the circuit. A replica
that has just lost leadership keeps answering from its old table until its next leadership check
notices the loss; with the one replica supported today there is no such second replica. A paused
connection and its held requests are still shown on every replica. After a
change of leader the new leader starts with every circuit closed (see
[the circuit breaker](../outbound-circuit-breaker.md#leadership-and-restarts)).

**Held requests.** The requests waiting in `needs_resolution`, oldest first, at most 100 (a note says
when more exist; list them with `GET /api/v1/outbound/requests?state=needs_resolution`). Each row
shows its connection, pack and definition, request id, attempt number, the fixed reason, how long it
has waited and a **Resolve** button. A request whose automatic check (class C) is open says
"checking" beside its reason and the sentence for a check's reason (for example "the check did not
find a record this account can see"); **Send again** is refused for it until the check ends. In the
connections table the needs-resolution cell reads "N held" for the requests waiting for you and "N
checking" for those whose check is open and before its deadline (a check past its deadline that the
sweep has not yet ended counts as held). No shipped pack uses class C today, so no request of the
ServiceNow pack shows "checking". The vendor's reference, the submitter, the caller key and the
variables are never shown. A read that fails shows a box that says it is not an empty list; the other
table still loads.

**Actions.** Each button is a call from the browser to the REST route of the same name, so the
route's own permission, MFA step-up, same-site check and audit rows all apply; the panel adds no
write route and writes no audit row of its own.

- **Pause** and **Resume** ask for confirmation, then call `POST
  /api/v1/outbound/connections/{id}/pause` or `.../resume` (`OutboundConnection:Write`).
- **Resolve** opens a dialog with the three actions of [the runbook](../outbound-runbook.md): check the
  vendor first, because Yuzu cannot verify your answer. **Delivered** records that the vendor applied
  the request (an optional vendor reference goes with it). **Abandon** ends it without sending.
  **Send again** queues it for another attempt and **can create a duplicate**: the dialog sends
  `confirm_duplicate_risk` only after you answer **Yes, I accept the risk** to the duplicate-risk
  question in the same dialog. The call
  names the attempt number the screen shows, so a request that has moved on since the page loaded is
  refused (`attempt_mismatch`) and the dialog shows the server's sentence (`OutboundRequest:Write`).
- **MFA step-up.** Pause, resume and resolve need a fresh second factor like every write on these
  routes. An account with an enrolled factor is asked for its code in a dialog and the action is
  then sent once. An account that signed in through an OpenID provider is sent to its provider and
  must repeat the action afterwards. A session that cannot be asked for a second factor (a SAML
  session) is refused with the server's own message. An account with no factor enrolled passes, as
  over REST.
- **Same-site.** A cookie-session write must be same-site, as for every write on these routes.
- **A missing `Write`.** The panel shows the buttons to every account that can open it. When RBAC
  enforcement is on and an administrator's roles hold the `Read` but not the matching `Write`
  (`OutboundConnection:Write` for Pause and Resume, `OutboundRequest:Write` for Resolve), the route
  answers `403` when the button is pressed.
- **An outcome left open.** When a reply does not say whether the change was made (no answer, `404`,
  `409` or a server error), the panel says so, refreshes the list once and does not send the action a
  second time. A successful reply that carries `Sec-Audit-Failed` is reported as "The change was
  made, but its audit record could not be saved." A `503` that carries it means the change was not
  made (the first audit row could not be stored); the panel shows it as an outcome that is not
  certain, with a refresh.

## MCP

`list_outbound_connections`, `get_outbound_connection` and `list_outbound_connection_health` only.
The first two return `id`, `slug`, `paused`, `auth_scheme` (which may be `oauth2_client_credentials`),
`origin` (scheme, host and port), `quota_group` and `allowed_definitions`. No path prefix, header
name, `has_credential`, token endpoint or credential. `list_outbound_connection_health` takes no
arguments and answers the same body as the health route: per connection the queue depth, the
circuit and one health word (see [Health](#health)); it needs `OutboundConnection:Read` and
`OutboundRequest:Read`, and the circuit is the leader's and reads `unavailable` on another replica.
MCP has no tool that creates, changes, pauses or deletes
a connection (recorded in the ADR-1005 exception ledger).

## Audit

Writes are audited as `outbound.connection.create`, `.update`, `.delete`, `.pause` and `.resume`
(`target_type` `OutboundConnection`): an `attempted` row first (if it cannot be stored, `503` and no
change), then `success`, `denied` or `failure`. A request refused for its body, values,
destination or id before that writes one `denied` or `failure` row; the permission, same-site and
step-up gates write their own rows, and a `413` or a store that is not open writes none. The detail
of an attempted or success row holds the correlation id, slug, destination origin with a
fingerprint of the full URL, scheme name, whether the credential was set, kept or absent, the number
of definitions, the quota group (`quota_group=<name>`, empty when there is none) and, on a replace, up to eight added and eight removed. For an
`oauth2_client_credentials` connection it also holds the token endpoint's origin with a fingerprint
of its full URL and the client authentication style. It never holds a secret, a user name, the path
prefix in clear, a scope or an extra field. If a success row is lost the reply keeps its status, with
`Sec-Audit-Failed: true` and `audit_persisted: false`. Successful REST reads write no row; each MCP
call writes its `mcp.<tool>` row.

## Known limits

- Public HTTPS destinations only; no private-network approval and no proxy.
- The host check at write time is advisory, as above.
- No MCP create or replace, and API tokens skip MFA.
- The circuit state in the health read and the panel is the leader's, a snapshot of the moment it is
  read; another replica shows it as unavailable. See [Panel](#panel).
- No test call. Requests are submitted through [outbound requests](outbound-requests.md). This
  includes the token call of an `oauth2_client_credentials` connection, which is made when a request
  is first sent.
- OAuth access tokens are held in the server's memory only, per connection and per process; a
  restart or a change of leader costs one token call per connection (see
  [OAuth 2.0 client credentials](../outbound-connections.md#oauth-20-client-credentials)).
- **The plaintext credential stays in memory after a write.** A create or replace body arrives as
  the HTTP library's request buffer, which the server does not wipe, and the JSON parser may have
  copied it while reading. The server copies the user name and secret into wiping buffers and zeroes
  the parsed `credential` strings, but cannot wipe the library's buffer. Anyone who can read this
  process's memory can read a credential written recently.
