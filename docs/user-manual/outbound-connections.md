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
| `Write` | create, replace, pause, resume, and stage, promote, discard or test a next credential |
| `Delete` | delete |

The health read and the panel also need `OutboundRequestAll:Read`, because the queue counts cover every
submitter's requests; it too is held by `Administrator` by default. A role meant to see connection
health or the panel needs both reads.

A `Write` holder cannot read a stored credential (the current or the staged one), and cannot move one to
another destination without supplying it again. A stage is refused unless the current credential opens and
is sealed for the destination the connection names, so a row whose destination was edited in the database,
and no longer matches its sealed credential, cannot be given a new secret through a stage. A promote makes the staged credential current for the destination it was sealed for
only. A `Write` holder can widen the allowed definitions of a connection that already holds a credential.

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
| `POST /api/v1/outbound/connections/{id}/credential/stage` | seal a next credential beside the current one ([Rotating a credential](#rotating-a-credential)) |
| `POST /api/v1/outbound/connections/{id}/credential/promote` | make the staged credential the current one |
| `POST /api/v1/outbound/connections/{id}/credential/discard` | remove the staged credential |
| `POST /api/v1/outbound/connections/{id}/credential/test` | ask the token endpoint for one token with the staged OAuth credential ([Testing the staged credential](#testing-the-staged-credential)) |

Every write, and a test of a staged credential, needs MFA step-up for a session with an enrolled factor. **An API token is not asked for
MFA** (as on every step-up route), so an administrator's API token can write a connection and its
credential with no second factor. A cookie session's write must be same-site.

A create, replace, stage, promote, discard or test body is at most 96 KiB and needs a `Content-Length` (`411` without
one). Pause and resume have no body and must still send `Content-Length: 0`.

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
| `tls` (object or `null`, see [TLS trust settings](#tls-trust-settings)) | optional; left out means none | required when the connection has TLS settings: the object, or `null` to remove them |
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
does not move to `basic`; `none` drops it. It is also allowed only when the CA bundle and the pins of `tls` equal the stored ones.

### Finding the definitions of a pack

`allowed_definitions` names each definition by pack name and definition id. To see which
names exist, read the stored packs: `GET /api/v1/outbound/packs` lists every stored version with its name
and version, and `GET /api/v1/outbound/packs/{id}` lists the definitions of one version, with each
definition's `id`, `effect`, `guarantee_class`, method, path and variables. The MCP tools
`list_outbound_packs` and `get_outbound_pack` give the same without the request path and the source
text. For a pack with `source` `shipped`, use the pack's `name` as `pack` and the definition's `id` as `definition_id`; a pack with `source` `imported` cannot be used (see below). The reads need
`OutboundPack:Read` (`Administrator` only by default), see [RBAC](rbac.md) and [the REST
reference](rest-api.md#outbound-packs).

The stored list shows every version this database holds, and it does not mark the one the running server ships.
The server's own version of a pack is the one named in the start log line `OutboundPackStore: pack <name> version <n>
recorded` (or `already recorded`, with its digest): the stored version with that name, version and digest is the
one in use. A connection can allow only a definition of a pack the server ships, and a version the server does not
ship cannot be sent from, so the stored list is not a list of what a connection may allow. An imported pack (`source`
`imported`, shown as `imported, not checked by Yuzu`) is stored but cannot be named in the allowed list: a definition of a
pack that is not among the packs that ship with the server is refused as an unknown definition, and nothing sends from an
imported pack ([how a pack is imported](../outbound-pack-format.md#importing-a-pack)). Each allowed definition in a connection read shows
`available`. The stored bytes are not used for sending. A version that reads
`readable` `false`, for example one that states a registry version below the lowest one that the server accepts, shows its definition ids from the
stored rows only. `recorded_at` and `recorded_build` are the time and the build with which this database first
recorded the version, not when it was first shipped. An answer of `damaged` means the rows of the version do not
agree, and an answer that is not an error is not proof that a row is unaltered: see [the runbook](../outbound-runbook.md#a-stored-pack-reads-as-damaged).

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
| `scope` | optional; space-separated scope tokens, at most 256 bytes. Stored and returned in the clear: never put a secret in it |
| `extra_fields` | optional; at most 8 `{name, value}` pairs of public constants, sent as extra form fields |

Unknown keys inside `oauth` are refused, as is an `oauth` object on any other scheme or a missing
one on this scheme. With `basic`, the client id and secret may hold only `A-Z a-z 0-9 - . _ ~`; use
`form` for any other character. **The scope, the token path and the extra fields are stored and returned in the
clear: never put a secret in one.** A scope, a token path or the value of an extra field that equals or
contains the client secret is refused (`400`, `bad_oauth`) when the request carries the credential and the
secret is 8 bytes or longer. The client id is not compared, so a token
path that holds a tenant or client id is accepted. The names the server reserves are listed in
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
made when a request for the connection is first sent (or when an administrator tests a staged
credential), so a wrong client id or token path shows as a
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
`tls` (`null` when none), `has_credential`, `has_next_credential`, `next_staged_at` (seconds since the epoch, `null` when nothing is
staged), `next_revision` (an integer from 0), `paused`, `revision`,
`allowed_definitions` (each with
`available`, false once this build no longer ships it), `created_at` and `updated_at` (seconds since
the epoch). No secret, user name or sealed value is returned. If a write was stored but cannot be
read back, `data` holds only `id`.

The reply of a stage, promote or discard holds the numbers that call committed. It is the connection as
read after the call, when that read succeeded and both numbers in it are the ones the call committed.
Otherwise (the read failed, or another call changed the connection between the commit and the read) `data`
holds only `id`, `revision` and `next_revision`, with the numbers the call committed. A reply never carries
another call's numbers. The reply of a test is different: see
[Testing the staged credential](#testing-the-staged-credential).

`revision` moves with each replace and each promote. A replace that states a stale one is refused `409`; read the
connection again. Pause, resume, stage, discard and test do not move it. `next_revision` moves with each stage, discard and
promote, and with each replace that drops a staged credential; no call moves it back. A test moves neither number. After the database is
restored from a backup, read the connection again: both numbers are the backup's.

### Rotating a credential

When the vendor accepts both secrets for a while, rotate in five steps, with an optional test, and no send fails. All
the calls need `OutboundConnection:Write` and a fresh MFA proof for a session with an enrolled factor, and
they work on a paused connection. A stage, promote or discard answers with the numbers it committed (see the
reply under [Fields](#fields)); a test answers with a result. A body that does not parse is refused `400` before the id is looked up; a body that
parses for an id that does not exist is `404`.

1. **Read the connection.** Note `revision` and `next_revision`.
2. **Stage the new secret.** `POST /api/v1/outbound/connections/{id}/credential/stage` with
   `{"revision": <revision>, "next_revision": <next_revision>, "credential": {"user": "...", "secret": "..."}}`
   (`user` as in the [fields table](#fields): the client id for `oauth2_client_credentials`, optional for
   `basic`, absent for the header schemes). The credential is checked by the rules of a create; one the
   scheme does not take, or that fails them, answers `400` before the numbers are compared. A stage then
   opens the current credential and needs it to be sealed for the destination the connection names
   (`409` `current_unusable`, nothing staged, if it is not). The connection shows
   `has_next_credential: true` and `next_staged_at`. Staging changes no send: requests keep going out on
   the current credential. Staging again overwrites the staged one.
3. **Make the vendor accept the new secret** (most vendors accept both for a while). For an
   `oauth2_client_credentials` connection you can then **test** the staged credential
   ([Testing the staged credential](#testing-the-staged-credential)); it is optional, and the promote does not
   need it.
4. **Promote,** once you have made sure that the secret you staged is the new one: a test also passes when it is
   the one already in use, and Yuzu never shows a secret. Compare the value you sent in the stage with the new one
   in the vendor's console or your vault. A vendor whose sign-in log names the secret that was used shows it for
   the test too. If you are not sure, stage again. Then `POST /api/v1/outbound/connections/{id}/credential/promote` with
   `{"revision": <revision>, "next_revision": <the next_revision the stage reply carries>}`. The staged
   credential becomes the current one and the stored old one is overwritten. A send already on the wire
   finishes on the old secret; the next send uses the new one. A send that read the connection just before
   the promote is held for 60 seconds and goes out on the new one (it is not failed, and no attempt row is
   written).
5. **Watch the first sends, then revoke the old secret at the vendor.** The old secret is not kept in the
   row after the promote; keep it in your own vault until the first sends on the new one have succeeded,
   because going back means staging it again and promoting it. Revoking a client secret may not revoke tokens the vendor already issued: sends can keep working for a
   while on a cached token, so a send that works just after the revoke proves nothing. Promote before you
   revoke.

`POST .../credential/discard` with `{"next_revision": <number>}` removes a staged credential that
should not be promoted.

**A vendor that allows one secret at a time.** The old secret stops working when the new one is made, so a
send between that change and the promote is refused `401`, and the refusal holds the connection for 15
minutes; the promote does not release the hold. Keep sends off the vendor for that time instead:

1. Pause the connection and wait until its `sending` count is 0 ([health](#health)). A pause does not stop a
   send that is already on the wire.
2. Stage the new secret.
3. Make the change at the vendor.
4. Optionally test the staged credential (OAuth only). It works on the paused connection: it asks the token
   endpoint for a token and sends no request.
5. Check that the value you staged is the new secret (step 4 of the rotation above says how), promote, then resume. Resume only
   after the promote: a resume without a promote still meets the `401`
   while the sender holds the old token.

While the connection is paused its queued requests are held, not failed: each is looked at again every 60
seconds, no attempt row is written and nothing reaches the vendor, so no `401` is met. A request still ends
`expired` at its own expiry, and a new submit for a paused connection is refused `409`. After the resume the
requests go out on the new secret. For `oauth2_client_credentials` the first send after the resume asks the
token endpoint with the new client secret, and a refusal there (`token_refused`) holds the connection for 15
minutes too. A hold that is already in place is not released by a pause, a resume or a promote.

**If the secret has leaked,** do not wait for the first sends: stage the new
one, check that the value you staged is the new secret (step 4 says how), promote, and revoke the old one at the
vendor straight after. For a vendor that allows one secret at a time, use the pause steps
above ([runbook](../outbound-runbook.md#a-vendor-secret-is-to-be-changed)).

| Answer | Meaning |
|---|---|
| `409` `changed` | the `revision` or `next_revision` stated is not the row's: another call moved it. Read the connection again |
| `409` `next_missing` | nothing is staged ("no staged credential") |
| `409` `next_unusable` | promote and test: the staged credential cannot be used ("the staged credential cannot be used; stage it again"): it is damaged, sealed for another destination, CA bundle or set of pins, or fails the rules. One answer for every cause. If the encryption key was rotated on another server, first make sure this server's keys directory holds the new `secrets-kek-v<N>.key`, restart this server, then try again: a discard would drop a healthy staged credential. Otherwise check the connection's host, token endpoint, CA bundle and key pins, the last two against a trusted source before you send the credential again ([how](../outbound-runbook.md#before-you-send-the-credential-again)), then stage the credential again or discard it |
| `409` `test_not_supported` | test only: the connection's scheme is not `oauth2_client_credentials`, so there is no token endpoint to ask |
| `429` `test_too_soon` | test only: this connection was tested in the last 60 seconds or is being tested; wait for the time in `Retry-After` |
| `503` `test_busy` | test only: two tests are running; try again after the time in `Retry-After` (10 seconds) |
| `503` `test_failed` | test only: an unexpected error ended the test; nothing stored changed. The call may have been made and the minute may be used, so wait 60 seconds (`Retry-After: 60`). No detail is given; the audit log has a `failure` row and the server log one warning line with the connection id |
| `409` `current_unusable` | stage only: the current credential is missing, does not open, or was sealed for another destination, CA bundle or set of pins than the connection names, so nothing was staged. One answer for the three causes. If the encryption key was rotated on another server, first make sure this server's keys directory holds the new `secrets-kek-v<N>.key`, restart this server and stage again: a replace would drop a healthy staged credential. Otherwise check the host, the token endpoint, the CA bundle and the key pins, the last two against a trusted source before you send the credential again ([how](../outbound-runbook.md#before-you-send-the-credential-again)), then replace the connection with its credential (`PUT`). A stage does not repair a damaged current credential; a promote of a credential staged earlier does when the current one is missing or does not open |
| `400` | a body that does not parse, an unknown key, a `next_revision` that is not an integer from 0, a credential the scheme does not take or fails its rules |
| `503` | a KEK rotation or re-wrap is running (stage and promote only: a discard and a test seal nothing), the store is unavailable or the audit log is unavailable: retry |

`error.reason` of each `400`, `404`, `409` and `429` refusal in this list, and of a `503` for the store, a KEK operation or the test limit, holds its token (`changed`, `next_missing`, `next_unusable`,
`current_unusable`, `test_not_supported`, `test_too_soon`, `test_busy`, `test_failed`, `bad_body`, `store_unavailable` and the others of the audit rows), so a client need not
read the text. The `503` for an unavailable audit log, and the answers of the sign-in, token-type, permission,
cross-site and MFA checks and of the body-size check that runs before the route (`411`, `413`), have no such token.

What an operator should know:

- **A replace can drop the staged credential.** A replace that keeps the stored credential keeps the staged
  one. A replace that carries a credential, or moves the connection to `none`, discards the staged credential and
  writes `staged_credential=dropped` in its audit row; a change of destination or scheme needs the credential
  again, so it takes that form. The reply of the replace does not say so, and a stage does not move `revision`,
  so a replace made from an earlier read can drop a credential another administrator staged since: read
  `has_next_credential` first. A stage or promote that states the earlier `next_revision` answers `changed`.
- **A reply that did not arrive.** Read the connection before you repeat a call. A stage moves
  `next_revision`, a promote moves `revision` and `next_revision`, and a discard moves `next_revision`. If the
  number you sent is still the connection's, the call was not applied and sending it again is safe. If it has
  moved, the call, or another call, was applied. Where a credential was already staged,
  `has_next_credential` is `true` either way, so only the number tells. Staging again changes no send, but it
  replaces whatever is staged, another administrator's credential included. A `503`
  can follow a commit whose reply was lost, and the audit log then shows `failure` for a change that was
  committed. A promote that was applied and is sent again answers `409` `changed`. A test changes nothing and
  moves no number, so reading the connection does not show it: if its reply was lost, look for its
  `outbound.connection.credential.test` rows in the audit log, by the time and the `next_revision` you sent in the
  `attempted` row. The outcome row with the same `cid` holds the answer in `test_result`. With auditing on, no
  such `attempted` row means that no call was made.
- **Linking a promote to its stage.** The success row of a stage carries `new_next_revision`; a promote that
  acts on that staged credential states the same number as `next_revision`.
- **A wrong promote.** The vendor's `401` holds the connection for 15 minutes at a time, and requests
  already held keep their retry times, up to 15 minutes out; a promote does not release them, and a
  request still ends `expired` at its own expiry ([runbook](../outbound-runbook.md#a-credential-was-refused)).
  Stage the right secret and promote it.
- **A send that was on the wire at the promote.** The vendor can refuse the old secret on a send that left
  before the promote and is judged after it. That `401` holds the connection for up to 15 minutes, although
  the new credential works. A token endpoint that refuses the old client secret during a promote holds it the
  same way.
- **Several servers and a KEK rotation.** A server process loads its key versions when it starts. After a
  KEK rotation made through one server, first make sure that the keys directory of every other server that
  shares the database holds the new `secrets-kek-v<N>.key` (a server that cannot find it does not start), then
  restart those servers, before you create a connection, replace a credential, stage or promote. Until then: (a) a promote made on a server that knows the new version seals the
  current credential under it, and a server that has not seen the rotation cannot open it, so its sends are
  held; (b) a create, or a replace with a credential, made on a server that has not seen the rotation seals
  under the old version after the re-wrap finished, which keeps that version in use, while a stage or promote
  there is normally refused; (c) a stage made on one server and a promote or a test
  made on the other can answer `next_unusable` for a healthy credential, and a stage can answer
  `current_unusable`. Staging again does not help until the servers agree. The decrypt failure on such a
  server reads `kek_unresolvable`, which a missing key file also causes: check first whether that server
  was restarted after the rotation. The wider gap is tracked in #10580.
- **The old secret in backups.** After a promote the old sealed value is not in the row, and a discarded
  staged credential, or one dropped by a replace, is gone from it too. Dead row versions, the write-ahead
  log and database backups hold the removed value, still sealed, until they are removed and for as long as
  the key version that sealed it exists. After you restore a backup, check each connection's current credential with the vendor: a
  restore to a point before a promote brings back a secret the vendor may have revoked, and its sends are
  refused `401`. Do not use a `revision` or `next_revision` read before the restore: read the connection again.
- **No MCP tool.** MCP never stages, promotes, discards or tests. From an MCP client, call these REST routes
  with an ordinary API token that holds `OutboundConnection:Write`, not with the token of the MCP session: a
  service-scoped or MCP-tier token gets `403`.

### Testing the staged credential

For an `oauth2_client_credentials` connection, `POST /api/v1/outbound/connections/{id}/credential/test` with
`{"revision": <revision>, "next_revision": <next_revision>}` (the numbers you read, as for a promote) opens
the staged credential, asks the connection's token endpoint for one token exactly as a send would, wipes the
buffers that hold the token at the end of the call ([Known limits](#known-limits)) and answers. Nothing stored changes, and a promote does not look at the result. Any other scheme is
refused `409` `test_not_supported`.

A test that ran always answers `200`, whatever the token endpoint said:

```json
{"data": {"id": 7, "revision": 4, "next_revision": 9, "result": "refused", "status_class": "4xx"}}
```

| `result` | Meaning |
|---|---|
| `ok` | the token endpoint issued a token the sender would accept |
| `refused` | a `4xx` other than `408`, `425` and `429`: the endpoint refused this client |
| `unavailable` | no definite answer (unreachable, slow, the destination refused at call time, or this server's own addresses could not be read), `408`, `425`, `429` or `5xx`, a `2xx` that came with a content encoding, or an answer of any status that was cut short or was over the transport's 1 MiB body cap |
| `invalid_response` | any other status, or a `200` whose body the token rules refuse (one over 16 KiB, for example). A vendor that answers `200` with an error body for a refused secret reads this way too |

`status_class` is `2xx`, `3xx`, `4xx`, `5xx` or `none` (no answer, or a status outside 200 to 599). The reply holds the numbers that
were tested and nothing the endpoint said: no token, lifetime, scope, exact status, text or header.

**What a pass shows, and what it does not.** `ok` shows that the endpoint accepted this client id and secret and
answered in the form the sender uses. It does not show that the resource API accepts the token, that the new
client has the same permissions or sees the same records, or that the secret stays valid. It covers the
sign-in only: it does not check that the connection's other settings let a send go out.

**What a test does at the vendor.**

- It asks for a real token. Yuzu discards it and does not ask the vendor to revoke it, so it stays valid there
  until it expires.
- A wrong secret is a failed login at the vendor. In a normal rotation the client id is the live one, so
  repeated failures can trip a lockout that also hits live sends. That is why a test is limited. The vendor's
  sign-in log shows the test as a client credentials sign-in from the server's address. Each server has its own
  limit, so several servers can each make one call a minute, and all of them count against a lockout rule.
- A new secret can be refused until the vendor has spread it. Wait and test again before you stage another.
- After a `429` from the vendor, wait for the vendor's own time before you test again. The reply shows only the
  class (`status_class`), so treat `unavailable` with `4xx` as a possible throttle; the vendor's sign-in log shows
  which it was. The reply does not show the vendor's wait time, and a test inside it can extend the throttle.
- A vendor that cancels earlier tokens when it issues a new one can disturb a live send. The test does not touch
  the token the sender holds, so the next send meets a `401`. A pause alone does not avoid it while that token is
  cached: pause, wait until
  `sending` is 0, test, then promote before you resume, because a resume without a promote still meets the
  `401` while the old token is cached. If that token had been accepted before and a rule
  of the pack declares the `401` as `auth_failed`, the request is tried again after about a second with a new
  token; otherwise the connection is held for up to 15 minutes ([runbook](../outbound-runbook.md#a-credential-was-refused)).
  The first token call after a promote does the same.

**Limits.** One test per connection in 60 seconds, counted from the start of the call (staging again does not
reset it), and two tests at once in the whole server. A test refused for the first is `429` `test_too_soon`, for
the second `503` `test_busy`; both carry `Retry-After` and `error.retry_after_ms` with the time to wait. For `test_too_soon` it is the time
left of the minute once the earlier call has started, and 10 seconds before that; for `test_busy` it is 10
seconds. A test that ended before the call was made (a `next_unusable` answer, for example) does not use up the
minute. An unexpected error during a test answers `503` `test_failed` with no detail, a `failure` audit row and
one warning line in the server log that holds the connection id and no error text; it carries
`Retry-After: 60` and `error.retry_after_ms` of 60000, because the minute is used up when the call had been started. The
limits are held in the memory of one server process: a restart clears them, another server has its own, and
deleting a connection and creating it again starts a new count. A test is not counted in the send or token-fetch
metrics, and it does not touch the sender's cached tokens, failure memory, holds or circuit breaker.

**A paused connection.** A test runs on a paused connection. It calls the token endpoint; no request is sent and
the connection stays paused. This is the one exception to "a paused connection sends nothing".

**Answers before the call.** `409` `changed` (a number is not the row's), `409` `next_missing` (nothing is staged),
`409` `next_unusable` (the staged credential does not open, is sealed for another destination, CA bundle or set of pins, fails the write
rules or cannot be sent under the connection's client authentication; one answer for every cause, as for a
promote, and no call is made), `503` (the store or the audit log is unavailable, or the server is stopping).

A connection that allows a class C mutation (a pack's `probe_reconcile` definition) also authorises that
mutation's check request: the check need not be listed, and it is sent with the connection's credential to
the connection's host. A check request cannot be submitted as a request of its own, whatever the connection
allows.

### The host check

When a connection is created, or a replace changes its host (or, for `oauth2_client_credentials`, its
token host), the host must be public:

- an IP literal is judged as written;
- a DNS name with a label of more than 63 bytes is refused as `bad_host` (`400`);
- a DNS name is looked up once (at most three seconds, at most four such lookups at a time) and is
  refused if any answer is not public, or if it does not resolve. The reply does not say which
  address or class was refused;
- an address that is one of this server's own, or an IPv6 address that holds one (IPv4-mapped, SIIT,
  IPv4-compatible, 6to4, the well-known NAT64 prefix or a declared prefix), is refused. The answer
  is `400` with the text "destination refused: the host must be a public address that is not one
  of this server's own"; for the token host the text says "the token host must be" in place of
  "the host must be";
- an IPv6 address is also judged by the IPv4 address it holds under each NAT64 prefix declared with
  `--oidc-nat64-prefix` (see [Authentication](authentication.md#network-and-trust)), and refused
  if any of them is not public. A declared prefix can only refuse. An outbound connection learns
  no prefix by itself, so without that option none is applied.

The cloud metadata addresses are refused with no switch: `169.254.169.254`, `100.100.100.200`,
`168.63.129.16`, `192.0.0.192`, all of `fd00:ec2::/32`, `fd20:ce::254` and `fd00:c1::a9fe:a9fe`.

This server's own addresses are every unicast address of every local network interface, read for
each check, and each listen option whose host is a numeric address that is not the all-zero
address. No name is looked up for them: a listen host that is a name or a gRPC URI adds nothing.
If the interfaces cannot be read, or give no address, the host check answers `503` with `reason`
`own_addresses_unavailable` and the text "this server's own addresses could not be determined". It
stores nothing and writes one `failure` audit row. The answer is retryable: `error.retry_after_ms`
is 5000 and there is no `Retry-After` header. It applies to the host and to the token host. The
three-second limit above covers the name lookup only; the interface read is a local call outside
it.

A server with no working name resolution cannot create a connection to a named host. A replace that
keeps the host (and the token host), and pause, resume and delete, look nothing up. **The check is advisory**: it catches
mistakes and obvious internal names when a connection is written. A name can resolve differently
later; a sender must judge every address again when it sends, and does, by the same rules,
including this server's own addresses.

**What the checks do not know.** A NAT64 prefix that was not declared is not recognised, so an
address behind it is judged as the plain IPv6 address it is. An address the kernel accepts only
through a local route, and that is on no interface, is known only if it is a numeric listen address.
A listen name whose address is on no interface is not known; give the numeric address instead.
The own-address check does not know a translated public address, a load balancer in front of this
server, the container host, another Yuzu server in a highly available deployment, the database or
the gateway.

### TLS trust settings

A connection can name the certificate authorities it trusts, the server keys it accepts, the lowest TLS
version it speaks and the client certificate it presents, with any authentication scheme, `none` included. The rules, the limits and how a send
uses them are in [outbound-connections.md](../outbound-connections.md#tls-trust-settings). Only publicly
addressed destinations are admitted, whatever the settings say, so a bundle is for a vendor at a public address
whose chain ends in a root that is not in the server's trust store. A vendor on an internal address stays
unreachable: there is no private-network approval and no proxy. In short:

| `tls` key | Rule |
|---|---|
| `ca_pem` | optional; PEM text of up to 12 certificate authority certificates, 24 KiB at most. For this connection it is the only trust: the operating system's trust store is not used, so it must hold the root the vendor's chain ends in |
| `spki_pins` | optional; up to 8 pins. A pin is the Base64 SHA-256 of the server certificate's public key (44 characters, ending in `=`). The server's own certificate must match one of them, in addition to passing the chain and host name checks. A pin of an intermediate or of the root never matches |
| `min_version` | optional; `"1.2"` (the default) or `"1.3"` |
| `client_cert_pem` | optional, together with `client_key`; PEM text of our certificate for this vendor, then its intermediates: certificate blocks only, with no text between them (no `Bag Attributes` lines, no key), at most 4 certificates, 12 KiB. See [the client certificate and key file](#client-certificate-and-key-file) |
| `client_key` | optional, together with `client_cert_pem`; the **name** of a key file in the server's `outbound-client-keys` folder: 1 to 64 characters of `a-z`, `0-9`, `_` and `-`, the first a letter or a digit (so `vendor_a` and `a1` are names, `Vendor-A`, `_a` and `-a` are not). Never a path and never the key |

Each key is optional and at least one must differ from its default: an object that sets nothing is `400`
`bad_tls`. Unknown keys, a wrong type, a bundle, a pin or a client certificate that fails its rules and one of
`client_cert_pem` and `client_key` without the other are `400` with fixed text that names the key and the rule. The settings are public: they are returned in full and are not a
secret.

```json
{
  "slug": "ticketing",
  "host": "api.example.com",
  "auth_scheme": "bearer_static",
  "tls": {
    "ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "spki_pins": ["iiKoMHlGHi/SU24O9zKWqKdGbESgB6Sybz6iBJS5sqA="],
    "min_version": "1.3"
  },
  "allowed_definitions": [],
  "credential": { "secret": "..." }
}
```

**Make a pin.**

```
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | openssl base64
```

Check the value against a second source before you use it: the command reads whatever answers when you run
it, so run it from the Yuzu server's network position. A pin is exactly this Base64 text, 44 characters ending
in `=`: not the `sha256//` form that curl takes and not hex. Put a body with the certificate text on one line
with `jq -n --rawfile ca ca.pem '{ca_pem: $ca}'`.

**Check a bundle before you save it, and after.** The chain a server sends normally leaves its root out, so
take the root from the vendor's published trust page and check its fingerprint against a second source. Then,
from the server's network position, `openssl s_client -connect api.example.com:443 -servername api.example.com
-CAfile ca.pem -verify_return_error -verify_hostname api.example.com </dev/null` must end with `Verify return
code: 0 (ok)`. Yuzu accepts a bundle that holds only certificate authority certificates and does not test it
against the vendor, so these are saved and then refuse every send: an intermediate certificate alone (the
chain must end in a self-signed root), an expired root, and a root whose key OpenSSL finds too weak. A certificate that
OpenSSL does not treat as a certificate authority, such as a server's own self-signed certificate marked
`CA:FALSE`, is refused when you save it. After saving, read the connection and compare each `ca_certificates[].sha256` with `openssl
x509 -in ca.pem -outform DER | openssl dgst -sha256 -hex` (it reads the first certificate of a file, so use one file for each root), then send one request through it. The steps, and what
to do when it is refused, are in the [runbook](../outbound-runbook.md#a-vendors-certificate-is-refused).

**Keep a spare pin.** A pin is the key, not the certificate. A vendor that renews with the same key keeps
the pin. A vendor that renews with a new key presents a key that matches no pin you hold, and every send is
refused until you change the pins. Get the new certificate before the renewal, add its pin beside the current
one, and remove the old pin once the vendor has switched. A CA is changed the same way: the old and the new root in
one bundle, then the new root alone once the vendor has switched.

**To change the bundle or the pins,** send one replace with the whole `tls` object and the credential:

- A change to the bundle or the pins, added, removed or altered, needs the credential in the same replace:
  without it the answer is `400` `credential_required`. With it, a staged next credential is dropped
  (`staged_credential=dropped` in the audit row), exactly as for a change of host. Why: the sealed
  credential is bound to the bundle and the pins, so that nobody who may edit a connection but does not know
  the credential can send it to a server of their own choosing. So add the vendor's next key to the pins
  before the vendor uses it, while you hold the credential, and stage the next credential again afterwards.
  The same certificates in another order, or one of them twice, are a change of the bundle (the pins are
  sorted, so their order is not). Leave `ca_certificates` out of the `tls` you send: it is only in the read.
- An edit of the bundle or the pins made outside the API (directly in the database) is refused
  `credential_mismatch` on the next send, and each request the sender claims then ends `dead` and needs a
  `replay`. Pause the connection first, and read [what to check before the credential is sent
  again](../outbound-runbook.md#before-you-send-the-credential-again).
- A change of `min_version` alone, or of the client certificate or its key name alone, keeps the stored
  credential and a staged one.
- A replace that leaves out `tls` on a connection that has settings is refused `409` `tls_required`:
  send the object, or `"tls": null` to remove the settings. Sending `null` for a connection that has a
  bundle or pins is a change to them, so it needs the credential too (not for scheme `none`).
- With scheme `none` there is no credential, so nothing needs sending and nothing is sealed: an edit made
  directly in the database to the settings of such a connection is not detected. The floor is not sealed on
  any scheme.

**For an `oauth2_client_credentials` connection** the token call uses all the settings, our client
certificate included, when the token host and port are the connection's, and only the floor otherwise (public
trust store, no pin, no client certificate). A change to any TLS setting drops the cached token, and the test
of a staged credential follows the same rule.

**What a refusal looks like.** A vendor certificate that fails the bundle, the host name or a pin, a server
below the floor, or settings that cannot be applied ends the attempt before any request byte is written. The
request is `retry_wait` with the reason `not_sent`, tried again after a backoff of up to 15 minutes, without
a limit on the number of attempts, until it is delivered or expires; it never reaches `needs_resolution`
for this cause, except that the automatic check of an unclear class C request is a read refused the same way and
leaves the request in `needs_resolution` (`probe_retry`, then `probe_timed_out` and an operator). A pin that matches none logs a fixed warning with the connection's host for each address tried, and settings that cannot be applied log one. Nothing from the certificate is logged. See
[the runbook](../outbound-runbook.md#a-vendors-certificate-is-refused).

**What the refusals say.**

| Answer | `error.reason` | Text |
|---|---|---|
| `409` | `tls_required` | the connection has TLS settings and the body does not state them (hint: send tls with the settings to keep, or null to remove them) |
| `400` | `bad_tls` | tls settings are not valid: set a CA bundle, a pin, a client certificate or min_version 1.3, or send null |
| `400` | `bad_body` | fixed text that starts `tls.ca_pem`, `tls.spki_pins`, `tls.min_version`, `tls.client_cert_pem` or `tls.client_key` (for a wrong shape of the whole object, `tls must be null or an object ...`) and never holds a value |
| `400` | `bad_client_key` | a create or replace names a client certificate and this server cannot use it: fixed text that says either that the certificate is out of date (expired or not yet valid) or that the key cannot be used (missing, unsafe, protected by a passphrase, not a supported key, not the key of the certificate, not usable by the TLS library with this certificate, such as a chain with an RSA key under 2048 bits in an intermediate, or not read in time); a key that is too large or cannot be read gets the same text. The server that answered writes the cause word of the refusal (see the table under "When it holds") to its log. A certificate that is not allowed for client use, one with a weak or unsupported key, and a chain in which a certificate that is not self-signed carries a SHA-1 or MD5 signature are `400` `bad_body` naming `tls.client_cert_pem` instead |
| `409` | `client_key_unavailable`, `client_certificate_expired` | the test of a staged credential, for a connection that names a client certificate and whose token endpoint is at its own host and port: the key cannot be used, or the certificate is out of date. Nobody is contacted |

**What a read shows.** `tls` is `null`, or `{ca_pem, ca_certificates, spki_pins, min_version, client_cert_pem,
client_certificate, client_key}`, where `ca_certificates` holds each certificate's `sha256` (lower-case hex of
the DER) and `not_after` (seconds since the epoch), and `client_certificate` is `null` or `{sha256,
not_before, not_after}` for our own certificate, in the same forms. `ca_pem`, `client_cert_pem` and the pins are
returned as stored: canonical, one block per certificate, pins sorted. `client_key` is the key's name; it is
empty when there is no client certificate. `ca_certificates` and `client_certificate` are read-only: send back the
`tls` you read without them (a body that carries either is `400` `bad_body`). The MCP read shows `tls` as `null`
or `{custom_ca, spki_pins, min_version, client_certificate, client_certificate_not_after}`: booleans, a count,
the floor and the expiry as an integer or `null`, with no certificate, no pin and no key name, so the
certificates, the pins and the key name are read over REST.

### Client certificate and key file

A vendor that wants to know who is calling can ask for a client certificate. Put our certificate for it in
`tls.client_cert_pem` and the name of its private key file in `tls.client_key`. The rules, what each check
does and what the holds mean are in [outbound-connections.md](../outbound-connections.md#client-certificate-and-key-file);
this section is what you do.

**What the vendor receives.** Yuzu puts the certificate and the key on every connection to the vendor. The
vendor receives the certificate only when it asks for one and accepts the key type and signature type. A
vendor that does not ask, or asks for types that exclude our key, gets the request without the certificate,
and nothing in Yuzu reports that. A request is never sent when the identity could not be put on the connection. Ask the vendor to confirm that it requires a certificate and which key
types it accepts.

**Where the key goes.** One file per key, named `<name>.key`, in the folder `outbound-client-keys` inside the
server's CA folder (`--ca-dir`; the default CA folder when the flag is not given, `/etc/yuzu/certs` in the
shipped Docker Compose files). Yuzu never creates that folder and never writes, copies or deletes anything in
it: you put the files there, on **every server that can send**, under the same name. The name is 1 to 64
characters of `a-z`, `0-9`, `_` and `-`, and the first is a letter or a digit. The key must be an
unencrypted PEM private key (RSA of at least 2048 bits, EC on P-256, P-384 or P-521, or Ed25519) that matches
the first certificate of `client_cert_pem`. A key with a passphrase is refused, and Yuzu never asks for one.

Only the server that leads sends. If the leader lacks the key file, everything of that connection holds. If
another server lacks it, that shows when it takes over the lead. A successful create or replace checks only
the server that answered it, so it says nothing about the others. The gauge `yuzu_server_leader_is_leader`
is `1` on the leader (see [metrics](metrics.md)). Keep the key folder on local disk: a read of the key file
that takes longer than 5 seconds is given up, and the requests that need the key hold until it is read in time. A server reads one key at a time: while a read is stalled, every connection with a client certificate is held until it returns, and connections without one are not affected.

**Owner and mode.** The file must be a regular file owned by the account the server runs as, with no
permission for group or others, one hard link, and a size from 1 byte to 1 MiB. The folder must be owned by
that account or by root, must not be writable by group or others, and the server's account must be able to
list and enter it: `0700` when the server's account owns it, for example `0755` when root owns it. A link as
the folder or as the file, a hard link, a group-readable file or a file of another owner is refused, so a
container secret mount or a bind mount that presents one of those does not work: copy the file instead (a link
higher in the `--ca-dir` path is not checked). With `SERVER_USER` the account the server runs as (the group
may be any group you choose), and the folder and the file as `CA_DIR/outbound-client-keys/<name>.key`:

```
install -d -m 0700 -o SERVER_USER -g SERVER_GROUP "$CA_DIR/outbound-client-keys"
install -m 0600 -o SERVER_USER -g SERVER_GROUP vendor_a.key "$CA_DIR/outbound-client-keys/vendor_a.key"
stat -c '%U %a %h' "$CA_DIR/outbound-client-keys/vendor_a.key"
```

`install` writes a new regular file, so it also turns a mounted secret into a file that passes. `stat` must
print the account, a mode with no permission for group or others (`600` or `400` is usual) and `1`. To take the
passphrase off a key, write the plain key to a temporary file that only you can read, install it as above and
delete the temporary file: `(umask 077; openssl pkey -in protected.key -out plain.key)` asks for the
passphrase once.

**In a container.** The shipped Docker Compose files keep `/etc/yuzu/certs` on a named volume (`server-certs`
in `docker-compose.yml`, `certs` in the reference files) and the service is called `server`. The server runs as
an unprivileged account and the chiselled server image has no shell. Do not mount that volume into another
container to place the file: put the file in through the server container, with a tar that carries the numeric
owner and the modes, streamed to `docker cp`. This needs GNU tar and `vendor_a.key` in the current folder, and
nothing is written to disk but the key file you already have:

```
KEY=vendor_a
SERVER_CONTAINER=$(docker compose ps -q server)
# the uid and gid of the server's account, `yuzu`, from the image's own account list
OWNER=$(docker cp "$SERVER_CONTAINER":/etc/passwd - | tar -xOf - | awk -F: '$1 == "yuzu" {print $3 ":" $4}')
# one tar on a pipe: the folder (0700) and the key file (0600), both with that owner
[ -n "$OWNER" ] && tar -cf - --no-recursion --numeric-owner --owner="${OWNER%:*}" --group="${OWNER#*:}" --mode='u=rwX,go=' \
  --transform="s,^\.\$,outbound-client-keys,;s,^$KEY\.key\$,outbound-client-keys/$KEY.key," . "$KEY.key" \
  | docker cp - "$SERVER_CONTAINER":/etc/yuzu/certs
# read the owner and the mode back
docker cp "$SERVER_CONTAINER":/etc/yuzu/certs/outbound-client-keys/"$KEY".key - | tar --numeric-owner -tvf -
```

The key goes through the pipe only: no copy of it, and no tar of it, is written to a file. Do not add `-a` to
`docker cp`: it replaces the owner in the tar with the account the container starts as. The last command prints one
line such as `-rw------- 1000/1000 1704 ... vendor_a.key`: a regular file (`-`), mode `0600` and the server's
owner. A file extracted from a tar is a new regular file with one hard link, and `docker cp` does not show the
link count. If your deployment runs the container as another account (`user:` in the compose file), or the image has no
account `yuzu`, set `OWNER` to that uid and gid yourself, for example `OWNER=1000:1000`. Then delete the key file
you started from, `rm "$KEY.key"`, and keep the key in the place where
you keep your secrets. `/etc/yuzu/certs` must be a volume or a bind mount, or the key is gone when the container is
created again. A server with its own volume needs its own copy (in a compose file with a second server, use that
service's name in the second line); servers that share one volume need it
once. A replace that names the key, answered without `bad_client_key`, is the check that this server can use it.

**Get both files from a `.pfx`.** A `.pfx` (PKCS#12) file holds the certificate, its intermediates and the key.
`openssl pkcs12` prints `Bag Attributes` and `subject=` lines between the blocks, and Yuzu refuses a
`client_cert_pem` that holds any text between the blocks, so write the blocks alone. The key goes through
`openssl pkey`, which writes the key block only:

```
read -rs PFX_PASS; export PFX_PASS    # the passphrase of the .pfx, typed once
(umask 077
openssl pkcs12 -in client.pfx -nocerts -nodes -passin env:PFX_PASS | openssl pkey -out vendor_a.key
openssl pkcs12 -in client.pfx -clcerts -nokeys -passin env:PFX_PASS | openssl x509 -out client.pem
openssl pkcs12 -in client.pfx -cacerts -nokeys -passin env:PFX_PASS \
  | awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{p=0}' >> client.pem)
unset PFX_PASS
```

`client.pem` is our certificate, then the intermediates, and `vendor_a.key` is the key to install as above. Check
that `grep -c 'Bag Attributes' client.pem vendor_a.key` prints `0` for both files, and that
`client.pem` holds at most 4 certificates with ours first and each later one signing the one before (a bundle
in another order is refused as such; reorder the blocks). With OpenSSL 3, add `-legacy` to each `openssl pkcs12` command for a file that uses an old
cipher. `jq -n --rawfile c client.pem '{tls: {client_cert_pem: $c, client_key: "vendor_a"}}'` prints the `tls`
member of the body: add it to the other members that the create or replace needs.

**Check before you save, and after.** Make sure the certificate and the key go together:
`openssl x509 -in client.pem -noout -pubkey | openssl sha256` and `openssl pkey -in vendor_a.key -pubout |
openssl sha256` print the same value. Save the connection: a refusal is `400` `bad_client_key` and nothing is
stored. A chain in which a certificate that is not self-signed carries a SHA-1 or MD5 signature is refused as
`400` `bad_body` naming `tls.client_cert_pem`, like a weak or unsupported key in our certificate. A pair not usable by the TLS
library with this certificate, such as an intermediate with an RSA key under 2048 bits, is `400` `bad_client_key`. Read the connection and compare
`tls.client_certificate.sha256` with `openssl x509 -in client.pem -outform DER | openssl dgst -sha256 -hex`,
look at `not_after`, and send one request. A saved connection whose chain the write rules refuse is listed
and described, its requests hold, and no other connection is affected.

**Who can read the key.** The key is a plain PEM file, protected by its owner and mode only: disk encryption is
yours to provide. Yuzu supports no hardware module and no secret store for this key. The key is never sent
over the API and never read over it: no route or tool accepts it or returns it, and the read shows only its
name. Anyone who is root on the server, or the account the server runs as, can read the file. Anyone who may
write connections can point a connection at any key file in this folder by its name, but cannot read it, and a
signature made in a handshake is good for that one connection only, so naming a wrong host does not give the key
away. Even so, a writer can make a connection use any key in the folder, so treat the right to write
connections as the right to use every key there, and give each vendor its own key. Any container that mounts the
same volume and runs with the same numeric user id, or as root, can read the key too, so give the volume to no other
container than those that need it. Under TLS 1.2 our
certificate (not the key) can be read on the network path, and a server that is not the vendor can see it
before it is refused. `min_version` `"1.3"` hides it from the network path, not from a server that is
connected to. Nobody on the network sees the key, and nobody but the vendor sees any request byte.

**Rotate a certificate or a key.** Never overwrite a key file in place: the certificate would stop matching
and every request would hold as `client_key_unavailable`. Use a new name.

1. Get the new certificate and the new private key. Ask the vendor to accept both the old and the new
   certificate for the time of the change.
2. Put the new key in the folder under a new name (for example `vendor_a_2`), with the owner and mode above, on
   **every** server that can send. Check it with `stat` (in a container, with the last command above).
3. Send one replace (`PUT`) that states the whole `tls` object with the new `client_cert_pem` and the new
   `client_key`. It needs no credential and keeps a staged one. A refusal `400` `bad_client_key` means this
   server cannot use the pair; nothing was stored.
4. Sends that are already on the wire finish on the old pair, and the next attempt of every request uses the
   new one. Send one request through the connection and see it delivered. If the leader has no copy of the
   new file, everything of the connection holds as `client_key_unavailable` until it has one; another server
   without it shows that when it takes over.
5. When the vendor has stopped using the old certificate, delete the old file from every server. If you delete
   it before then, a request that read the old row is held for about 60 seconds and then goes out on the new pair.

**Remove the certificate.** Send a replace that states `tls` with `client_cert_pem` and `client_key` both
empty (`""`), keeping the other members you want. When nothing else is set, send `"tls": null`: an object whose
members are all at their defaults is `400` `bad_tls`. Requests go out without a certificate from the next
attempt. The key file stays in the folder until you delete it from every server.

**Every replace that names a certificate needs a pair that loads.** A replace is judged on the pair it names,
so a certificate that has expired, or a key file that is missing, blocks an unrelated edit of that connection
(a new host, for example) with `400` `bad_client_key`. Pause, resume and delete work. To change something else on
such a connection, fix the key file, name a new pair in the same replace, or remove the certificate.

**When it holds.** A key that cannot be used holds the request as `client_key_unavailable`, and a certificate
that is out of date or not yet valid holds it as `client_certificate_expired`. Both reasons are counted in
`yuzu_server_outbound_authorization_refused_total{reason}`, and the alert `YuzuOutboundClientKeyHeld` (a sample
rule in `docs/prometheus/yuzu-alerts.yml`) fires (severity warning) when either count has risen in the last 10 minutes. A first send that
is held sent nothing, so there is nothing to resolve: it is tried again every 60 seconds until it is delivered or
expires, the file is put right with no restart, and an expired certificate is replaced with a valid one. A
request whose earlier send was already unclear is different. Its read-only check is held instead: it stays
in `needs_resolution`, its earlier send may have taken effect, and if the hold lasts until the check's deadline
the request ends `probe_timed_out` and an operator decides (see [outbound requests](outbound-requests.md)).
A look at a delivered request is put off by at least 15 minutes, not 60 seconds. The server log line of a hold
holds the key's name and one cause word, never a path:

| Cause | Meaning |
|---|---|
| `missing` | the folder or the file is not there |
| `unsafe` | a link, a file or folder with the wrong owner or mode, a hard link, a file that is not regular, or a folder others can write |
| `too_large` | the file is over 1 MiB |
| `unreadable` | the file is empty, changed while it was read, or cannot be listed, opened or read |
| `not_a_key` | the file is not an unencrypted PEM private key (a passphrase counts) |
| `mismatch` | the key is not the key of the first certificate |
| `unsupported` | the stored settings do not name a usable certificate and key name |
| `unusable` | the pair is not usable by the TLS library with this certificate |
| `expired` | our certificate is expired or not yet valid |
| `timeout` | reading the key took longer than 5 seconds, or an earlier read is not finished (a server reads one key at a time, so every connection with a client certificate is refused at once while one read is stalled) |

See [the runbook](../outbound-runbook.md#a-client-key-or-certificate-is-held-or-refused) for the steps.

**A vendor that refuses our certificate.** When the vendor asks for the certificate during the first handshake,
under TLS 1.2 its refusal comes before any request byte is written and a mutation is "not sent": it waits in
`retry_wait` and is tried again. A vendor that asks later (renegotiation) can refuse after the request was
sent, and that send is unclear. Under TLS 1.3 the refusal arrives after our side of the handshake has finished,
when the request may have been written, so Yuzu cannot say a mutation was not sent: it goes to
`needs_resolution` as `ambiguous_send`. A class C request has its check, any other waits for you, and nothing
is sent again automatically. A request that only reads goes to `retry_wait` as `read_failed` under both
versions and is tried again. Both sides use the highest version they share. The checks made before a send
remove the common causes (an expired certificate, a missing or non-matching key).

**Expiry.** Nothing warns you before our client certificate expires; the alert `YuzuOutboundClientKeyHeld`
fires after the first hold, not before. Read each connection on a schedule and renew well before the date
(`tls.client_certificate.not_after` over REST, `tls.client_certificate_not_after` over MCP). This lists each
connection's certificate end date, soonest first, with an API token that holds `OutboundConnection:Read`:

```
curl -sS -H "Authorization: Bearer $YUZU_TOKEN" "$YUZU_URL/api/v1/outbound/connections" \
  | jq -r '.data.connections[] | select(.tls.client_certificate != null)
           | [.slug, (.tls.client_certificate.not_after | todate)] | @tsv' | sort -k2
```

To list only those that end within 30 days, add `--argjson limit "$(date -d '+30 days' +%s)"` to `jq` and
`and .tls.client_certificate.not_after < $limit` to the `select`. Only our own certificate's dates are judged;
an intermediate that expires is not noticed by Yuzu.

### Errors

`error.reason` holds a closed token for the cause (for example `bad_body`, `slug_taken`, `not_found`,
`changed` or `store_unavailable`, the token of the audit row) on every refusal that a connection route makes
itself, reads included. It is absent from the answers of the sign-in, token-type, permission, cross-site and MFA
checks and of the body-size check that runs before the route, and from a `503` for an unavailable audit log or a service that is
not configured.

| Status | When |
|---|---|
| `400` | a bad body or value, an unknown definition, a changed slug, a missing credential, a refused destination, `oauth` settings that do not fit the scheme or fail their rules, `tls` settings that fail theirs, or a change to the CA bundle or the pins with no credential (`credential_required`), or a client certificate that this server cannot use (`bad_client_key`) |
| `401` | not authenticated, or MFA step-up required |
| `403` | missing permission, service-scoped or MCP-tier token, cross-site cookie write |
| `404` | no such connection |
| `409` | slug taken, connection limit reached, a stale `revision` or `next_revision` (`changed`), no staged credential to promote, discard or test (`next_missing`), a staged credential that cannot be used (`next_unusable`), on a stage, a current credential that cannot be used (`current_unusable`), or, on a test, a scheme with no token endpoint (`test_not_supported`), or, on a replace, a body that leaves out `tls` for a connection that has TLS settings (`tls_required`), or, on a test, a client key that cannot be used or a client certificate that is out of date (`client_key_unavailable`, `client_certificate_expired`) |
| `411` / `413` | no declared body length / body over 96 KiB |
| `429` | a test of this connection ran in the last 60 seconds or is running (`test_too_soon`) |
| `503` | store unavailable or failed, a KEK operation running during a credential write (create, replace with a credential, stage or promote), the audit log unavailable, too many host lookups in progress, this server's own addresses could not be determined (`own_addresses_unavailable`; a create, or a replace that changes the host or token host), two tests already running (`test_busy`), a test that ended in an unexpected error (`test_failed`), or a server that is stopping; retry after the time in `Retry-After` when the answer carries one. After a failed store write, read the connection to see whether it was applied |

### Health

`GET /api/v1/outbound/connections/health` answers, for every connection, its `id`, `slug`, `origin`,
`auth_scheme` (the scheme's name only), `paused`, `quota_group`, the queue depth (`pending`, `sending`,
`retry_wait`, `needs_resolution` and their `total`; `needs_resolution` counts every request in that state, the ones whose check is open included), its circuit (`state`, `failures`,
`retry_in_seconds`) and one `health` word, with the list's `total` and `circuit_known`. It needs
`OutboundConnection:Read` and `OutboundRequestAll:Read`, writes no audit row and is a snapshot of the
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
both `OutboundConnection:Read` and `OutboundRequestAll:Read`; without them the fragment is refused with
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
when more exist; list them with `GET /api/v1/outbound/requests?state=needs_resolution`, which shows every submitter's requests only with `OutboundRequestAll:Read`). Each row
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

`list_outbound_connections`, `get_outbound_connection` and `list_outbound_connection_health` only. (The stored packs have their own two read tools, `list_outbound_packs` and `get_outbound_pack`; see [Finding the definitions of a pack](#finding-the-definitions-of-a-pack).)
The first two return `id`, `slug`, `paused`, `auth_scheme` (which may be `oauth2_client_credentials`),
`origin` (scheme, host and port), `quota_group`, `tls` (`null`, or `{custom_ca, spki_pins, min_version, client_certificate, client_certificate_not_after}`:
whether a custom CA bundle is set, the number of pins, the floor, whether a client certificate is set and its
expiry as an integer or `null`, never a certificate, a pin or a key name) and
`allowed_definitions`. No path prefix, header name, `has_credential`, token endpoint or credential. `list_outbound_connection_health` takes no
arguments and answers the same body as the health route: per connection the queue depth, the
circuit and one health word (see [Health](#health)); it needs `OutboundConnection:Read` and
`OutboundRequestAll:Read`, and the circuit is the leader's and reads `unavailable` on another replica.
MCP has no tool that creates, changes, pauses or deletes
a connection, or stages, promotes, discards or tests a credential (recorded in the ADR-1005 exception ledger). The MCP
projection does not show the staged credential.

## Audit

Writes are audited as `outbound.connection.create`, `.update`, `.delete`, `.pause`, `.resume` and
`outbound.connection.credential.stage`, `.promote`, `.discard` and `.test` (`target_type` `OutboundConnection`): an `attempted` row first (if it cannot be stored, `503` and no
change), then `success`, `denied` or `failure`. A request refused for its body, values,
destination or id before that writes one `denied` or `failure` row, and so does a replace without
`tls` when the revision it states is not the current one (`changed`) or the connection has TLS settings (`tls_required`); the permission, same-site and
step-up gates write their own rows, and a `413` or a store that is not open writes none. The detail
of an attempted or success row holds the correlation id, slug, destination origin with a
fingerprint of the full URL, scheme name, whether the credential was set, kept, removed (a delete of a connection that held one) or absent (`credential=set`, `kept`, `removed` or `none`), the number
of definitions, the quota group (`quota_group=<name>`, empty when there is none), the TLS settings (`tls=none`, or
`tls=ca:<certificates>,pins:<pins>,min:<version>,trust:<first 16 hex digits of the trust digest>`, or
`tls=...,trust:unknown` when the digest cannot be computed; with a client certificate the word also
carries `client_cert:<first 16 hex digits of its SHA-256>,client_key:<name>,client_cert_not_after:<seconds since the epoch>`,
which the `trust:` digest does not cover; a
replace that changes them adds the value before the replace as `tls_before=...`; the words come after the
authentication fields and before `credential=`, separated by one space) and, on a replace, up to eight added and eight removed. The delete, pause and resume rows carry the same `tls=` for the connection as it was. For an
`oauth2_client_credentials` connection it also holds the token endpoint's origin with a fingerprint
of its full URL and the client authentication style. It never holds a secret, a user name, the path
prefix in clear, a scope, an extra field, a certificate or a pin. The detail of a stage, promote or discard row holds the correlation id, slug,
authentication scheme, `revision` (not on a discard) and `next_revision`, which are the numbers the caller
stated, and never the credential's user name or a secret. The success row adds `new_revision` and
`new_next_revision`, the numbers that call committed. A promote is linked to its stage by the stage's
`new_next_revision`, which is the promote's `next_revision`; a discard or another stage in between moves it.
A replace that dropped a staged credential adds `staged_credential=dropped` to its success row. A stage
refused for its current credential writes a `failure` row with `reason=current_unusable`. If a success row is lost the reply keeps its status, with
`Sec-Audit-Failed: true` and `audit_persisted: false`. Successful REST reads write no row; each MCP
call writes its `mcp.<tool>` row.

A test of a staged credential writes `outbound.connection.credential.test` rows with the detail of a promote
(correlation id, slug, scheme, the two numbers the caller stated). A test refused before the `attempted` row (a body or an
id that does not fit, a scheme with no token endpoint, a stale number, nothing staged, or a limit) writes that
one row alone: `denied`, or `failure` for `test_busy` or a store error, which are not caller faults. An
oversized body (`413`) and a store that is not open write none. Otherwise the `attempted`
row comes first (if it cannot be stored, `503` and no call) and an outcome row follows: `success` only for the
result `ok`, and `failure` for `refused`, `unavailable` and `invalid_response`, for `test_failed`, and for a
store error or a stopping server; a number that changed after the route read the connection is a `denied` row.
The outcome row of a test that ran holds the same detail and adds ` test_result=<result> status_class=<class>`, both
fixed names, never a status code or any text from the token endpoint; any other outcome row holds the correlation
id, the `reason=` and the slug only. A staged credential that cannot be used writes a `failure` row
with `reason=next_unusable`, and a client key that cannot be used or a client certificate that is out of date writes one with
`reason=client_key_unavailable` or `reason=client_certificate_expired`; neither makes a call or uses up any part of the minute. The rows name the connection, not the
endpoint. To find the endpoint that was asked, read the `success` row of the last `create` or `update`
with the same `target_id` that was written before the test's `attempted` row (by audit id): it holds the scheme
and host of the token endpoint and a fingerprint of its full URL. The row
stays after a delete, until the audit retention removes it. If a later `update` before the test has an
`attempted` row but no `success` or `denied` row, or a `failure` row with `reason=db_error`, that change may
have been applied, and if it was, the test asked the endpoint that its `attempted` row names. The `attempted`
row of a `create` has the `target_id` `new` and holds the slug; use it when the `success` row of the `create`
was not stored, and skip an `attempted` row whose outcome row, with the same `cid`, is `denied` (a refused
`create` with the same slug).

If the outcome row is lost the reply keeps its `200`, with `Sec-Audit-Failed: true` and `audit_persisted: false`;
for a refusal after the `attempted` row only the header shows the loss. An `attempted` row with no outcome row
means that the result is not recorded and the call may have been made: treat the minute as used, then test again.

## Known limits

- Public HTTPS destinations only; no private-network approval and no proxy.
- TLS settings are a CA bundle, pins and a version floor for one connection. Pins and the floor narrow what is
  accepted; a bundle replaces the server's trust store for the connection, so a server the store would refuse
  is accepted when the bundle trusts it. Revocation (CRL, OCSP) is not checked: a pin is the server's own
  key and is no substitute. An edit made directly in the database to the settings of a `none` connection is
  not detected, and an edit to the client certificate or the key name is not detected on any scheme, because
  the sealed credential is not bound to them.
- The client key is a file you put on every server that can send: Yuzu does not create it, copy it or delete
  it. Only the leader sends, so a server without the file shows that when it takes over the lead. The key is a
  plain file protected by its owner and mode: no hardware key, no secret store, and Yuzu never sends or reads it
  over the API. Nothing warns before our client certificate expires; the alert `YuzuOutboundClientKeyHeld` fires
  after the first hold, and `tls.client_certificate.not_after` is read on a schedule. The vendor receives the
  certificate only when it asks for one, and nothing in Yuzu reports that it did not. A token endpoint at
  another host or port is called without the client certificate.
- Nothing warns before a certificate in a bundle expires: no metric, alert or log line. An expired bundle
  refuses every send, and the queued requests end `expired` after their lifetime (24 hours by default). Read
  each connection that has a bundle on a schedule and look at `tls.ca_certificates[].not_after` (the
  [runbook](../outbound-runbook.md#a-vendors-certificate-is-refused) says how).
- A token endpoint at another host or port than the connection's gets the version floor only, so the bundle
  and the pins do not protect the client secret there.
- The host check at write time is advisory, as above.
- A NAT64 prefix that was not declared is not recognised, and the own-address check does not
  know an address the kernel accepts only through a local route (unless it is a numeric listen
  address), a listen name whose address is on no interface (give the numeric address instead), a
  translated public address, a load balancer, the container host, another replica, the database or
  the gateway ([The host check](#the-host-check)).
- No MCP create, replace or credential stage, promote, discard or test, and API tokens skip MFA.
- The circuit state in the health read and the panel is the leader's, a snapshot of the moment it is
  read; another replica shows it as unavailable. See [Panel](#panel).
- A request is sent only through [outbound requests](outbound-requests.md). The one call made without a
  request is the test of a staged `oauth2_client_credentials` credential, which asks the token endpoint for a
  token; no other scheme and no current credential can be tested. The token call of such a connection is
  otherwise made when a request is first sent.
- OAuth access tokens are held in the server's memory only, per connection and per process; a
  restart or a change of leader costs one token call per connection (see
  [OAuth 2.0 client credentials](../outbound-connections.md#oauth-20-client-credentials)).
- A staged credential is tried against the vendor only when you test it (OAuth only), and a pass shows less
  than a working send does (see [Testing the staged credential](#testing-the-staged-credential)). A promote
  needs no pass. There is no expiry for a staged credential and no automatic promotion or fallback between the
  two credentials.
- The limits of a test are in the memory of one server process; a restart clears them.
- Yuzu holds an access token in a wiping buffer. A test wipes it at the end of the call; a send keeps its token in
  memory for the next sends and wipes it when it is dropped. Working copies made on the way, in its transport and inside the HTTP, TLS and JSON libraries, are not wiped.
- **The plaintext credential stays in memory after a write.** A create, replace or stage body arrives as
  the HTTP library's request buffer, which the server does not wipe, and the JSON parser may have
  copied it while reading. The server copies the user name and secret into wiping buffers and zeroes
  the parsed `credential` strings, but cannot wipe the library's buffer. Anyone who can read this
  process's memory can read a credential written recently.
