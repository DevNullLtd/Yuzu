# Outbound connections

A connection is one destination the server may send outbound requests to: where it is, how the
server authenticates, and which request definitions (from the shipped packs,
[`outbound-pack-format.md`](outbound-pack-format.md)) may use it. The server stores connections in
Postgres (schema `outbound_connection_store`, [ADR-0077](adr/0077-outbound-connection-store.md)).

Requests are submitted over REST and MCP; queued requests are described in
[`outbound-requests.md`](outbound-requests.md). Connections are administered over REST, and read over MCP
([user manual](user-manual/outbound-connections.md)); the Integrations page has an Outbound connections
panel ([panel](user-manual/outbound-connections.md#panel)), which shows each connection and the requests
held for an operator.

## Fields

| Field | Rule |
|---|---|
| slug | `[a-z][a-z0-9_]{0,63}`; unique; cannot be changed |
| host | a lower-case DNS name (labels of `a-z 0-9 - _`, each at most 63 bytes, no trailing dot) or an IP literal without brackets; at most 253 bytes |
| port | 1 to 65535 (default 443) |
| path prefix | empty, `/`, or a canonical path such as `/a/b`, a trailing `/` allowed (the rules of the path encoder); at most 1024 bytes |
| authentication | `none`, `basic`, `bearer_static`, `api_key_header` or `oauth2_client_credentials` |
| key header | `api_key_header` only: a request header name (letters, digits and `-`) that is not reserved, or `X-Api-Key`; at most 256 bytes |
| OAuth settings | `oauth2_client_credentials` only, and required for it: the token endpoint (host, port, path), the client authentication style, an optional scope and optional extra form fields; see [OAuth 2.0 client credentials](#oauth-20-client-credentials) |
| TLS settings | optional `tls` object: a CA bundle that is the only trust for this connection, key pins, a TLS version floor, and a client certificate with the name of its key file; see [TLS trust settings](#tls-trust-settings) |
| staged credential | optional, write-only, never returned: a second sealed credential that waits for a promote (see [Credential rotation](#credential-rotation)); the connection read shows only `has_next_credential`, `next_staged_at` and `next_revision` |
| allowed definitions | (pack name, definition id) pairs from the shipped packs, each once, at most 256; an empty list allows nothing. A definition of an imported pack cannot be named: it is refused as an unknown definition, because only the packs that ship with the server are in the catalogue that connections and sends use. `GET /api/v1/outbound/packs/{id}` lists the definition ids of a stored pack version (see [Reading the stored copies](outbound-pack-format.md#reading-the-stored-copies)) |
| quota group | empty (the default), or `[a-z][a-z0-9_]{0,63}`; connections with the same non-empty group share one request budget and one throttle pause |
| paused | a pause flag (stored). While it is set the sender sends nothing for the connection |

A key header that equals, ignoring case, a header or the key carrier header of an allowed
definition is refused. The store holds at most 1000 connections; every write transaction of the store sets the
isolation level READ COMMITTED first, so the cap does not depend on the database's default.

Each connection has a revision. An update states the revision it read and is refused as `changed`
when another update has committed since. Pausing does not move it, and neither does staging,
discarding or testing a credential; a promote does. A connection also has a staged-credential number,
`next_revision` (see [Credential rotation](#credential-rotation)).

The allowed list and the pause flag are stored data. The sender checks both on the claimed request,
on one snapshot of the row: a paused connection holds its requests and its credential is not opened,
and a definition the connection does not allow ends the request ([outbound
sender](outbound-sender.md#what-is-checked-at-send-time)). For a class C mutation the sender also
sends its check request on the same connection: a connection that allows the mutation authorises its
check, the allow check is made on the mutation's definition, and the connection's list need not name
the `probe`. A paused connection holds its checks too (the check waits and its time limit still runs);
a connection removed ends the check ([the automatic check](outbound-sender.md#the-automatic-check-of-a-class-c-request)).
The duplicate look of a delivered class C request reads on the same connection in the same way: a
paused connection defers it, and a connection removed ends it as `not_checked` ([the duplicate
look](outbound-sender.md#the-duplicate-look-of-a-delivered-class-c-request)).

## Quota groups

A quota group names the vendor account that connections share. Every connection with the same
non-empty `quota_group` belongs to one group: a throttle answer on any of them pauses all of them,
and a request budget a pack declares is counted for the group, or for each definition when the
pack says so ([quota groups](outbound-quota-groups.md)). An empty group means the connection stands alone.

- The text is stated by an administrator and is never worked out from the host or the port: two
  accounts on one host stay apart, and two hosts of one account are joined by giving them the same
  text.
- It is optional on create and on replace. A replace without the key sets it to empty.
- A change of group changes only the load: it does not touch the credential, so it needs no new
  credential and does not count as a change of destination. It moves the revision like any other
  update.
- It is written through the same create and replace routes, under the same permission and the same
  MFA rules, as every other field. There is no separate permission. The admin audit row of a create
  or an update carries `quota_group=<name>`, so a change of group shows in the trail.
- A value that is not empty and is not an identifier of the slug form is refused with
  `bad_quota_group` (HTTP 400).
- REST reads return the field, and so do the MCP reads `list_outbound_connections` and
  `get_outbound_connection`. MCP cannot set it.

## Destination rules

Every connection is `https`. There is no scheme field and no switch for cleartext.

The destination must be a public address. The same rules apply to the token endpoint of an
`oauth2_client_credentials` connection (its token host and port):

- An IP literal is judged when the connection is written. Loopback, private (RFC 1918),
  carrier-grade NAT, unique-local, link-local, cloud metadata, multicast, reserved and the other
  non-global addresses are refused, including the IPv4-mapped, NAT64 and 6to4 forms of them.
- A numeric spelling that the operating system would read as an address (`2852039166`, `127.1`,
  `0xa9fea9fe`) is refused.
- The cloud metadata addresses are refused, with no switch: `169.254.169.254` (in the link-local
  block), `100.100.100.200`, `168.63.129.16`, `192.0.0.192`, the whole `fd00:ec2::/32` block,
  `fd20:ce::254` and `fd00:c1::a9fe:a9fe`. The rest of `192.0.0.0/24` and of `fc00::/7` are refused
  as non-public.
- An IPv6 address is also judged by the IPv4 address it holds under each NAT64 prefix declared with
  `--oidc-nat64-prefix`. It must be accepted by its own class and by every one of those
  embedded addresses. A declared prefix can only refuse; it never permits an address. An outbound
  connection learns no prefix by itself: without `--oidc-nat64-prefix` none is known.
- This server's own addresses are refused. They are every unicast address of every local network
  interface, read each time, and each listen option whose host is a numeric address that is not
  the all-zero address (`--listen`, `--management`, `--web-address`, `--gateway-upstream`). No
  name is looked up: a listen host that is a name or a gRPC URI (`dns:`, `unix:`) adds nothing. An
  IPv6 address that holds an own address (IPv4-mapped, SIIT, IPv4-compatible, 6to4, the well-known
  NAT64 prefix or a declared prefix) is refused too.
- If the interfaces cannot be read, or the read gives no address, this server's own addresses are
  unknown. Unknown is never read as empty.
- The store does not look a DNS name up. The REST surface does when it creates a connection or
  changes its host or, for a client-credentials connection, its token host, and refuses a name with any non-public answer or none
  ([user manual](user-manual/outbound-connections.md#the-host-check)). That check is advisory: the
  tier of a connection (`DestinationPolicy::public_only`) is the one a sender must vet every
  resolved address under, at send time.
- The same rules apply to every call to the destination: a send, a token request, the test of a
  staged credential, the check of a class C request, the duplicate look of a delivered request and
  the check made when a connection is written. A send or a token request
  that finds the own addresses unknown sends nothing and ends `not_sent`; the request is tried
  again. A credential test answers `unavailable` and the operator repeats it. A
  check of a class C request is not sent and is tried again until its deadline. A duplicate look
  reads nothing and is put off; the request stays `delivered`. A write answers `503`
  (`own_addresses_unavailable`).
- The time limit on the name lookup does not cover the interface read. That read is a local call
  to the operating system.

There is no way to approve a private network. There is no proxy support.

Known limits:

- A NAT64 prefix that nobody declared cannot be recognised. On a network with its own NAT64
  prefix inside `2000::/3` that is not declared, an address that translates to a private IPv4
  destination classifies as public.
- An address the kernel accepts only through a local route, and that is on no interface, is known
  only if it is itself a numeric listen address. A listen name whose address is on no interface is
  not known; give the numeric address instead.
- The own-address check knows every unicast address of every local network interface and each
  numeric listen address. It does not know a translated public address, a load balancer in front
  of the server, the container host, another replica, the database or the gateway. A destination
  on one of those is judged only by its class.

## Credentials

A connection read returns neither the credential nor its sealed form. A credential, and a staged credential, is sealed with the server's envelope encryption (ADR-0010) before it
is stored, under the server's key-encryption key, and key rotation and re-wrap cover both
([server administration](user-manual/server-admin.md#key-management-secrets-kek)). The user name of
`basic` is sealed with the secret.

| Authentication | User name | Secret |
|---|---|---|
| `none` | none | none |
| `basic` | may be empty, no `:`, at most 256 bytes | not empty, at most 4096 bytes |
| `bearer_static`, `api_key_header` | must be empty | visible ASCII (`0x21` to `0x7E`), not empty, at most 4096 bytes |
| `oauth2_client_credentials` | the client id: visible ASCII, no `:`, 1 to 256 bytes | the client secret: visible ASCII, 1 to 4096 bytes |

The header value a credential becomes is at most 4096 bytes (`kMaxHeaderValueBytes`), which limits
a `bearer_static` secret to 4089 bytes, an `api_key_header` secret to 4096, and a `basic` user, `:`
and secret to 3066 bytes together.

The sealed value also carries the destination it was stored for: host, port, path prefix,
authentication and key header (and, for `oauth2_client_credentials`, the token host, token port and
token path), and, when the connection's TLS settings hold a CA bundle or a pin, a digest of that bundle
and of the pins ([TLS trust settings](#tls-trust-settings)), so that a sender can refuse a row that was
changed directly in the database. The sender opens the credential for one send (`open_credential`) and refuses when the sealed
destination is not the row's: that is audited as `outbound_connection.credential.binding_mismatch`
(the connection id and the column, `credential` or `next_credential`) and counted, and the request ends
`dead` (for the automatic check of an unclear send, the check ends and the request stays in
`needs_resolution`; a duplicate look ends as `not_checked` and the request stays `delivered`). A stage opens the current credential, and a promote and a test the staged one, by the same check, and report
a mismatch the same way. So that the sealed destination
is the row's own, **a change to any of those five, to the token host, port or path of an
OAuth connection, or to the CA bundle or the pins, needs the credential again** (a change to `none` drops the
credential). A change
to the allowed list alone keeps the stored one. So does a change to the TLS version floor alone, to the client
certificate or its key name, to an OAuth connection's scope or extra fields, and of its client authentication style to `form`; these decide
how the secret is sent and not where. A change of the client authentication style to `basic` needs the
credential again, because `basic` takes only unreserved characters in the client id and the secret
and the stored values are not judged against that rule without being sent.
The scope is stored and returned in the clear and is checked against the secret, as is the token path (see
[OAuth 2.0 client credentials](#oauth-20-client-credentials)).

A credential is written under the same database lock a KEK rotation or re-wrap holds, whether it is
created, replaced, staged or promoted (discarding a staged credential seals nothing and takes no
part in it, and neither does a test of it, which only opens it). A write that
starts while one is running is refused at once with `store_unavailable`; nothing is stored, and it
can be retried when the operation is over. A rotation or re-wrap asked for while a credential is
being written is answered busy (`409`), and the KEK status shows the lock as held for that moment.
A credential write that waits for another write (the lock that makes creates take turns, or the
row it changes) gives up after 2 seconds with `store_unavailable`, so a waiting write cannot keep a
rotation or re-wrap answered busy. The same answer is given when the wait for a new id, or for the row of a
pause, resume or delete, runs out. A replace that carries a credential reads the row first and refuses a
missing connection, a stale revision or a changed slug before it seals anything; the check under the row lock
still decides. A writer whose transaction goes idle is cut off after 15
seconds, or after the connection's own idle-in-transaction setting when that is shorter; either
releases the lock. This covers the server process that runs the rotation; another server process keeps its own view of the
key versions, so after a rotation make sure every other server's keys directory holds the new key
file and restart it before you stage or promote
([Key rotation](#credential-rotation)).

A stored definition that a later server build no longer ships stays in the connection's list. The
catalogue does not find it (a sender must refuse it), and an update of the connection is refused
until the entry is dropped from the list (pause and remove still work). It does not stop the server
from starting.

## Credential rotation

A connection holds one current credential and may hold one staged credential beside it. Staging
loads the next secret while the current one keeps serving; promoting makes the staged one current in
one step. The operator stages the new secret, has the vendor accept both, promotes, and only then
revokes the old secret at the vendor. A vendor that does not accept both has its own procedure
([user manual](user-manual/outbound-connections.md#rotating-a-credential)). Stage, promote, discard and test are REST calls under the
connection's path ([user manual](user-manual/outbound-connections.md#rotating-a-credential)); MCP has no
tool for them and never handles a credential.

| Call | Body | Effect |
|---|---|---|
| `POST .../{id}/credential/stage` | `revision`, `next_revision`, `credential` | seals `credential` as the staged one; a staged credential that is already there is overwritten |
| `POST .../{id}/credential/promote` | `revision`, `next_revision` | the staged credential becomes the current one, in one statement |
| `POST .../{id}/credential/discard` | `next_revision` | removes the staged credential |
| `POST .../{id}/credential/test` | `revision`, `next_revision` | asks the token endpoint for one token with the staged credential and answers with a fixed result; `oauth2_client_credentials` only; changes nothing that is stored |

- **The caller's numbers are compared.** Each call states the `revision` and `next_revision` it read
  (discard states only `next_revision`; a test states both, as a promote does). A number that differs from the row's is refused `changed`
  (`409`), even when the row is otherwise as the caller expects. `next_revision` starts at 0 and
  moves on every stage, every discard, every promote and every update that clears a staged
  credential. No call moves it back, so a caller cannot act on a staged credential other than the one
  it read: stage, discard and stage again gives a different number. A database restored from a backup
  goes back to earlier numbers (see the design limits below). Over REST a credential that the
  scheme does not take, or that fails its rules, answers `400` before the numbers are compared.
- **The numbers in the reply are the ones the call committed.** The store reads them from the call's own
  `UPDATE` in the same transaction, so a later write by another call cannot change them. The reply is the
  connection as read afterwards when that read succeeded and still carries both numbers; otherwise it holds
  only `id`, `revision` and `next_revision`. Each success audit row adds `new_revision` and
  `new_next_revision`; a promote is linked to its stage by the stage's `new_next_revision`, which is the
  promote's `next_revision`. `error.reason` carries the closed token that the audit row carries.
- **Staging changes no send.** It does not move `revision`, so no request is held, no cached OAuth
  token is dropped and no replay preview goes stale. `open_credential` compares the specification,
  the pause flag and `revision` only.
- **What is staged.** The same rules as a create apply to the credential (the user name and secret
  limits of the [table above](#credentials), and for `oauth2_client_credentials` the client id and the
  `basic` character rule). A connection with the scheme `none` takes no credential and is refused.
  The staged credential is sealed for the destination the row names (the host, port, path
  prefix, scheme, key header, for OAuth the token endpoint and, when set, the CA bundle and pins), under the name of its own column, so a
  blob cannot be moved from one column to the other: a promote opens it and seals it again as the
  current credential.
- **A stage checks the current credential first.** After the numbers and the credential rules, and before
  anything is written, the stage opens the current credential by the sequence a send uses and drops it at
  once. It is refused `current_unusable` (`409`, "the current credential cannot be used for the destination
  this connection names; nothing was staged", an audit `failure` row) when the current credential is missing,
  does not open or was sealed for another destination, CA bundle or set of pins than the row names: one answer for the three causes,
  so the answer is no oracle on a damaged or edited row. The body of a stage does not state the destination,
  so this check is what keeps a stage from sealing a new secret for a destination the current credential was
  not sealed for. The recovery is a replace with its credential (`PUT`), which states the destination and the
  credential together; rule out a missed key rotation first (see Key rotation below), because a replace drops a
  healthy staged credential. Check the CA bundle and the key pins, as well as the host and the token endpoint,
  against a trusted source before you send the credential again: the replace seals it to the `tls` it carries
  (see [the runbook](outbound-runbook.md#before-you-send-the-credential-again)). A stage does not repair a damaged current credential; a promote of a credential
  staged earlier does when the current one is missing or does not open, because it overwrites it. A binding
  mismatch is reported as for a send ([Credentials](#credentials)), a failure to decrypt writes the codec's
  own `secret.decrypt_failure` row, and the unavailable counter
  `yuzu_server_outbound_credential_unavailable_total` counts sends, the automatic check of an
  unclear send and the duplicate look of a delivered request only, so a stage does not move it. A stage
  on a server that has not seen a KEK rotation made through another can be refused the same way (see Key
  rotation below).
- **Promote.** It reads the connection, opens the staged credential, checks that it is still sealed
  for the connection's destination at that revision and checks it against the write rules again. Any
  failure is one answer, `next_unusable` (`409`, "the staged credential cannot be used; stage it
  again"), whatever the cause (rule out a missed key rotation before a discard, and check the host, the token endpoint, the CA bundle and the key pins before the credential is sent again), so the answer is no oracle on a damaged or edited row; the current
  credential is untouched. A promote does not open the current credential: a staged value is bound to the
  destination it was sealed for, so a row edited after the stage is refused here, and a current credential
  damaged after the stage must not block the promote that overwrites it. The codec's own signals still fire: a staged blob that fails its tag check
  writes the throttled `secret.decrypt_failure` audit row and counts
  `yuzu_server_secret_decrypt_failures_total{store="outbound_connection_store"}`, and a binding mismatch
  writes `outbound_connection.credential.binding_mismatch` (with the column, `next_credential`) and is
  counted as one. A promote does not count `yuzu_server_outbound_credential_unavailable_total`, whose help
  text is about sends. A promote that passes writes the new current credential, clears the staged
  one and moves `revision` and `next_revision` in one `UPDATE`, so a connection is never half promoted.
  With nothing staged the answer is `next_missing` (`409`, "no staged credential"); a staged credential
  is the one that `next_staged_at` shows, so one whose sealed value is missing from its column is
  `next_unusable`, audited like any other decrypt failure. The plaintext of
  the staged credential is held in a wiping buffer and wiped on every path.
- **Test.** `POST .../{id}/credential/test` with `revision` and `next_revision` is for an administrator who
  is about to promote a staged credential on an `oauth2_client_credentials` connection. It opens the staged
  credential, asks the connection's token endpoint for one token, wipes the buffers that hold the token at the end of the call and answers. (Working copies in
  the transport and inside the HTTP, TLS and JSON libraries are not wiped.) The call is
  the one a send makes: the same code builds the request, the same address check judges the destination at
  call time, no redirect is followed, there is one call and no retry, and the deadline is 10 seconds. It
  changes nothing that is stored: `revision`, `next_revision` and both credential columns stay as they were.
  It does not hold an OAuth token source, so it reads and changes none of the sender's cached tokens,
  failure memory, holds, quota group or circuit breaker, and it is not counted in the send or token-fetch
  metrics (it writes no `outbound.request.token_fetch` row either; its own rows are in the
  [audit](user-manual/outbound-connections.md#audit)).
  - **Answers before the call.** Any other scheme: `409` `test_not_supported`. A number that differs from the
    row's: `409` `changed`. Nothing staged: `409` `next_missing`. A staged credential that does not open, is
    sealed for another destination, CA bundle or set of pins than the row names, fails the write rules or cannot be sent under the
    client authentication style: `409` `next_unusable`, one answer for every cause, as for a promote, with no
    call made and no part of the minute used. A connection whose token endpoint is at its own host and port and which names a
    client certificate loads its key and certificate before the call: a key that cannot be used or a certificate that is out of date
    answers `409` `client_key_unavailable` or `client_certificate_expired`, and nobody is contacted. The store is asked before the body is read, as for the other credential routes. A server that is stopping, an unavailable store or a lost
    `attempted` audit row: `503` and no call.
  - **The answer of a test that ran** is always `200`, whatever the token endpoint said. `data` holds
    `id`, `revision` and `next_revision` (the numbers that were tested), `result` and `status_class`, and
    nothing else, except `audit_persisted: false` when the outcome audit row could not be stored.

    | `result` | Meaning |
    |---|---|
    | `ok` | the token endpoint answered `200` with a token the sender would accept: `access_token`, `token_type` bearer and, when present, a valid `expires_in` |
    | `refused` | a `4xx` other than `408`, `425` and `429` |
    | `unavailable` | no definite answer (unreachable, slow, the destination refused at call time, or this server's own addresses could not be read), `408`, `425`, `429` or `5xx`, a `2xx` that came with a content encoding, or an answer of any status that was cut short or was over the transport's 1 MiB body cap |
    | `invalid_response` | any other status, or a `200` the token rules refuse |

    `status_class` is `2xx`, `3xx`, `4xx`, `5xx` or `none` (no answer, or a status outside 200 to 599). The reply never holds the token, its
    lifetime or scope, the client id or secret, the exact status, any text or header from the endpoint, a
    resolved address or which rule an answer failed.
  - **What a pass shows.** The endpoint accepted this client id and secret and issued a token in the form the
    sender uses. It does not show that the resource accepts the token, that the new client has the same
    permissions or sees the same records, or that the secret stays valid. It covers the sign-in only: it does not
    check that the connection's other settings let a send go out. A promote does not need a pass and does not
    look at any result.
  - **Limits.** One call per connection in 60 seconds, counted from the start of the call, so staging again
    does not reset it; and at most 2 tests at once in the server, because each holds an HTTP worker for up to
    about 10 seconds. A test refused for either is `429` `test_too_soon` (this connection was tested in the
    last minute or is being tested) or `503` `test_busy` (two are running), with a `Retry-After` header and
    `error.retry_after_ms` that carry the time to wait: for `test_too_soon` the time left of the minute once the
    earlier call has started, and 10 seconds before that; for `test_busy` 10 seconds. A test that ended before it
    made the call (for example `next_unusable`) does not use up the minute. An unexpected error during a test
    answers `503` `test_failed` (no detail) with `Retry-After: 60` and `error.retry_after_ms` of 60000, a `failure`
    audit row and one warning line in the server log with the connection id and no error text; the place is
    given back, and the minute is used up when the call had been started. The limits are in the
    memory of one server process: a restart clears them, a second server has its own, and deleting and
    creating a connection again starts a new count.
  - **At the vendor.** A test asks for a real token. Yuzu discards it and does not ask the vendor to revoke
    it, so it stays valid there until it expires. A wrong secret is a failed login at the vendor, and in a
    normal rotation the client id is the live one, so repeated failures can trip a lockout that also hits
    live sends: that is why the limits exist. A vendor that cancels earlier tokens when it issues a new one
    can disturb a live send: the test does not touch the token the sender holds, so the next send meets a
    `401`. A pause alone does not avoid it: the sender keeps a cached token, until it expires, while the connection is paused, so promote
    before you resume. If the sender's token had been accepted before and a rule of the pack declares that `401` as
    `auth_failed`, the request is tried again after about a second with a new token; otherwise the hold of up
    to 15 minutes applies ([outbound sender](outbound-sender.md#a-rejected-token)). The first token call after
    a promote has the same effect.
  - **Paused connection.** A test runs on a paused connection. It calls the token endpoint; no request is sent
    and the connection stays paused. This is the one exception to "a paused connection sends nothing", and it
    is when a test is worth most (see the procedure for a vendor that allows one secret at a time below).
- **The old credential is not kept.** The promote overwrites it in the same statement. To go back,
  stage the old secret and promote it. After a promote the sealed old value is not in the row, but dead row
  versions, the write-ahead log and database backups still hold it, sealed, until they are
  removed and for as long as the key version that sealed it exists; revoking it at the vendor is what ends its use. Keep the old secret
  in your own vault until the first sends on the new one have succeeded.
- **Paused connections.** Stage, promote, discard and test work on a paused connection, as a replace does.
- **No expiry.** A staged credential waits until it is promoted, discarded or dropped by an update;
  `next_staged_at` shows when it was staged.
- **A replace.** A replace that keeps the stored credential keeps the staged one. A replace that
  carries a credential, or that moves the connection to `none`, discards the staged credential,
  moves `next_revision` and says so in its success audit row (`staged_credential=dropped`). Its reply does
  not say so, and a stage does not move `revision`, so a replace made from an earlier read can drop a
  credential another administrator has staged since. A change
  of host, port, path prefix, scheme, key header, token endpoint, CA bundle or pins, or of `client_auth` to `basic`,
  needs the credential again ([Credentials](#credentials)), so it takes the discarding form. A change
  to the allowed list, the quota group, the TLS version floor alone, the client certificate or its key name, an OAuth scope or extra fields, or a move of `client_auth` to
  `form` keeps the staged credential.
- **No MCP tool and no approval.** Stage, promote, discard and test need `OutboundConnection:Write` and a
  fresh MFA proof on a session with an enrolled factor, as every connection write does; an API
  token is not asked for one. There is no second approver. From an MCP client, call these REST routes with an
  ordinary API token that holds `OutboundConnection:Write`, not with the token of the MCP session: a service-scoped
  or MCP-tier token gets `403`.

**What the sender does.** The sender opens the credential per send, so a send that is already on the wire
finishes on the credential it started with. A send that read the connection before a promote and opens
the credential after it finds the revision moved: the request is held as `connection_changed` and
tried again after 60 seconds on the new credential. That hold is not a failure and writes no
attempt row. For an `oauth2_client_credentials` connection a send that already holds a token opens no
credential and goes out with that token; the promote moves the revision, so the cached token is not
reused for the next send, which asks the token endpoint with the new client secret.

**What to expect from the vendor.**

- Promote while the vendor accepts both secrets: no request fails. Promote after the vendor already
  refuses the old secret: requests that met the `401`, and those queued behind them, keep retry
  times up to 15 minutes out (those times are stored with the request) and the leader keeps the
  connection spaced for as long, and a promote does not release either; the requests go out when the
  time passes, unless they expire first.
- Promote of a wrong secret: the vendor's `401` holds the connection and its requests for 15
  minutes at a time. A held request still ends `expired` at its own expiry. Stage and promote the
  right secret.
- A send that was on the wire with the old secret when the promote committed can be refused by the vendor
  after it. The hold of a `401` is placed without comparing the revision that was sent, so the connection
  is held for up to 15 minutes although the new credential works. The same holds for a token call that was
  in flight: a refusal of the old client secret (`token_refused`) holds the connection 15 minutes. The
  hold is in the leader's memory and each held request keeps a stored retry time; a promote releases
  neither.
- A vendor that allows one secret at a time refuses every send between its own change and the promote. Pause
  the connection first, so nothing is sent in that time: a paused connection's requests are given back
  unsent and tried again every 60 seconds with no attempt row, and a hold already in place is not released
  by the pause ([user manual](user-manual/outbound-connections.md#rotating-a-credential)). A test of the
  staged credential can be made in that time; it asks the token endpoint for a token and sends no request.
- A request whose outcome is unknown (`needs_resolution`) is not sent again by a promote. `send_again`
  makes a new wire key and asks for the duplicate-risk confirmation.
- Revoking a client secret at the vendor may not revoke tokens that vendor already issued; they
  can stay valid until they expire.
- No shipped definition looks a record up. When a lookup is made with a changed credential, it may be
  answered by a different vendor account that cannot see the first account's records, so an empty
  answer after a credential change is not proof that a request was not applied.

**Key rotation.** The staged column is registered with the secret codec next to the current one, so
a KEK rotation and its re-wrap cover both, and the check that an old key version is still in use
(and the codec's retire guard, which no route exposes) counts both columns. Stage and promote are refused at once with `store_unavailable` (`503`) while a
KEK rotation or re-wrap runs, like every credential write. A re-wrap that stops half way leaves
both columns holding a mix of key versions, each of which opens under its own version, and a
second re-wrap resumes. A staged blob that is malformed (too short, or an unknown format byte) is
skipped and counted by the re-wrap; any other damage to it (a failed tag check, a key version that
cannot be resolved) stops the re-wrap with an error, as it does for the current credential, until
the staged credential is discarded or staged again (neither opens it). To find the staged credential
that stops a re-wrap, read the connections for `has_next_credential`, or take the column and the
connection id (as hex) from the `secret.decrypt_failure` audit row for `outbound_connection_store`.
The `secret.decrypt_failure` row also comes from a stage (the current credential), from a promote and from a
test (the staged one); its `column` says which. A test only opens a credential, so it is not refused while a
KEK rotation or re-wrap runs.

A server process loads its key versions when it starts and does not learn of a rotation made through
another. After a rotation, first make sure that the keys directory of every other server that shares the
database holds the new `secrets-kek-v<N>.key` (a server that cannot find it does not start), then restart those
servers, before you create a connection, replace a credential, stage or promote.
Until then: (a) a promote made on a server that knows the new version seals the current credential under
it, and a server that has not seen the rotation cannot open it, so its sends are held; (b) a create, or a
replace with a credential, made on a server that has not seen the rotation seals under the old version after
the re-wrap finished, which keeps that version in use, while a stage or promote there is normally refused; (c) a stage made on one server and a promote or a test made on the other
can answer `next_unusable` for a healthy staged credential, and a stage can answer `current_unusable`, and
staging again does not help until both servers agree. This is the known gap tracked in #10580; this
document makes no claim that it is closed.

**A reply that did not arrive.** A commit whose reply was lost leaves the store error `db_error` (`503`) and
an audit `failure` row for a change that may have been applied. Read the connection and compare the number
the call would have moved with the one sent: `next_revision` for a stage, a promote and a discard, and
`revision` for a promote. A number that has not moved means the call was not applied, and sending it
again is safe. Where a credential was already staged `has_next_credential` is `true` either way, so only
the number tells. Staging again changes no send, but it replaces whatever is staged, another
administrator's credential included. A promote that was applied and is sent again answers
`409` `changed`.

Design limits: a staged credential is tried against the vendor only when an administrator tests it, a
promote needs no pass and does not look at one, and a pass shows less than a working send does (see Test
above). There is no automatic promotion, expiry or fallback between the two credentials. The sealed staged
credential has the same backup and key-retention exposure as the current one (see
[Credentials](#credentials)). A discarded staged credential, and one dropped by a replace, leave their
sealed value in dead row versions, the write-ahead log and backups in the same way. After a restore, check
each connection's current credential with the vendor: a restore to a point before a promote brings back the
old secret. A restore also brings back earlier values of `revision` and `next_revision`: do not use numbers
read before it, read the connection again. Stop every server before the restore, because each holds OAuth
tokens in memory. The seal ties a credential to its destination, not to a point
in time, so an earlier credential that comes back with its own destination opens as usual.

## OAuth 2.0 client credentials

A connection can authenticate with the OAuth 2.0 client credentials grant. Yuzu asks the token
endpoint you name for an access token, keeps it in memory only, asks again shortly before it
expires, and sends it as a bearer token. The client secret is sealed with the other connection
credentials and is sent only to the token endpoint named on the connection. No pack names an
authentication scheme, a token endpoint or a credential: the endpoint belongs to the connection.

The credential carries the client id as `user` and the client secret as `secret`. The OAuth
settings are:

| Setting | Rule |
|---|---|
| token host | the rules of `host` (a public IP literal or a DNS name). On a create or replace body it defaults to the connection's own host, and the default is stored, so a stored row always holds an explicit value. It may differ from `host` |
| token port | 1 to 65535 (default 443) |
| token path | a canonical path that starts with `/`, with no query, at most 1024 bytes; independent of the path prefix |
| client authentication | `basic` (the client id and secret in an `Authorization: Basic` header) or `form` (both in the request body) |
| scope | empty, or space-separated scope tokens: visible ASCII, no `"` or `\`, at most 256 bytes. Sent as the `scope` form field when set. Stored and returned in the clear: never put a secret in it |
| extra fields | at most 8 name and value pairs, sent as extra form fields. Constants only (see below) |

The token endpoint is always `https`. Its host is judged like the connection's host when the
connection is written, and the REST surface looks a DNS name up on a create or a change of the token
host ([user manual](user-manual/outbound-connections.md#the-host-check)). The transport vets every
address again on every token call, never follows a redirect and does not decompress the answer.

**Client authentication and the credential.** With `basic`, both the client id and the secret must
hold unreserved characters only (`A-Z a-z 0-9 - . _ ~`), so the form-encoded and the raw reading of
the header (RFC 6749 section 2.3.1) are the same text. A client id or secret with any other
character must use `form`, where both are percent-encoded.

**Extra fields** are public constants, stored and returned in the clear: do not put a secret in one.
A name is 1 to 64 bytes of `A-Z a-z 0-9 . _ -`, with no repeat (two names that differ only in letter case count as a repeat); a value is 0 to 256 bytes of visible
ASCII and spaces. These names are refused: `grant_type`, `client_id`, `client_secret`, `scope`,
`refresh_token`, `code`, `username`, `password`, `assertion`, `client_assertion`,
`client_assertion_type` and `redirect_uri`, and any name that contains `secret`, `password`,
`token`, `authorization`, `bearer`, `api_key` or `apikey` in any letter case. When the client
secret is 8 bytes or longer, a scope, a token path or an extra field value that equals or contains it is refused
(`400` `bad_oauth`) if the request carries the credential; a shorter secret is not compared (a replace that keeps the stored credential does
not read it, so it makes no such check). The comparison is byte for byte, so an encoded copy of the
secret is not caught: the check catches a mistake and guarantees nothing. The client id is not
compared, so a token path that holds a tenant or client id is accepted. A staged
credential whose secret is held in the stored scope, token path or an extra field value is refused by a promote and by
a test as `next_unusable`. Settings sent with another
authentication scheme, or missing with this one, are refused.

**The token request** is `POST` to `https://<token host>:<token port><token path>` with
`Content-Type: application/x-www-form-urlencoded` and `Accept: application/json`. The body is
`grant_type=client_credentials`, then `scope` when set, then, for `form`, `client_id` and
`client_secret`, then the extra fields in stored order. The access token is never put in a query
string. A token call has a deadline of 10 seconds. The test of a staged credential makes this request
([Credential rotation](#credential-rotation)).

**The token answer** is accepted only when it is HTTP 200 with a body of at most 16 KiB that is
strict JSON (no duplicate key) with an object at the top level, holding:

- `access_token`: a string of 1 to 4089 bytes, each byte visible ASCII (4089 so that `Bearer ` and
  the token fit the 4096-byte header limit above);
- `token_type`: `bearer`, in any letter case. Any other type is refused, so a token of another type is
  never sent as a bearer token;
- `expires_in`: optional, a whole number of seconds from 1 to 86400. A missing value means 300
  seconds; a value that is not a whole number or is out of range refuses the answer.

Every other member of the answer (`scope`, `refresh_token`, `instance_url`, `id`, `signature` and
anything else) is ignored and never stored or logged. Refresh tokens are not used.

**How long a token is used.** The lifetime is counted from before the request was sent, so network
time shortens it and never lengthens it. A cached token is reused until its lifetime less a margin
has passed, and a token fetched for an attempt is used for that attempt whatever its lifetime; the margin is 2 minutes, or a quarter of the lifetime when that is shorter (for an
`expires_in` of 1799 seconds, a new token is fetched from 1679 seconds on).

**Memory only.** The access token is held in a wiping buffer in the sender's memory, per connection,
and is never written to the database, a log, an audit row, a metric or a reply. Two requests for the
same connection that need a token at the same moment make one token call. A token is dropped when
the connection is changed, when the row no longer matches what the cache saw (a direct database
edit; the next send then opens the credential again and its destination check applies). When the
connection is deleted, its token is dropped when the sender next meets a request for the removed
connection, or when the cache bound evicts it; every drop wipes the token, and the process wipes
every cached token when it stops. Every string value of the parsed answer is zeroed
as well, on success and on every refusal (a duplicate key and trailing bytes included); object keys and the working
buffers of the JSON library are not, and neither are the copies the HTTP and TLS libraries make. The same holds
for the token of a test.

**What a failed token call does.** The request is held, nothing is sent to the destination, and no
`attempt` row is written. The wait depends on the answer ([outbound sender](outbound-sender.md#a-token-call-that-fails)):
a transport failure, a timeout, an answer that was cut short, a `5xx`, `408`, `425` or `429` waits for a
backoff (and for `Retry-After` when a complete answer gave one); an answer the rules above refuse waits
for the backoff alone; a complete `401`, `403` or any other `4xx` is a refused client and waits 15
minutes. The decision never uses the `error` text or description the endpoint sent, and none of that
text is logged or audited.

**A `401` from the destination.** A rule of the pack that declares the connection's `401` as
`auth_failed` lets Yuzu drop a token the destination had accepted before and retry with a new one
after about a second; see [outbound sender](outbound-sender.md#a-rejected-token). Otherwise the
15-minute hold applies.

Design limits:

- The token cache is per process and per connection. A restarted process, or a newly elected
  leader, starts with no tokens and makes one token call per connection when its first request is
  tried. Two connections that hold the same client credentials each fetch their own token.
- The token host may differ from the connection's host, but the connection's own host is always the
  destination of the request. An address the token endpoint returns (for example an `instance_url`)
  never selects a destination: name the vendor's own host on the connection.
- Extra fields are not secret.
- An answer with no `expires_in` is given an assumed life of 300 seconds, so a token endpoint that
  omits it costs one extra call every 5 minutes.

## TLS trust settings

A connection can carry a `tls` object that sets which certificate authorities the server trusts, which
server keys it accepts, the lowest TLS version it speaks and the client certificate it presents, for that
connection. It works with every authentication scheme, `none` included. A connection without it uses the
operating system's trust store, accepts any server key, speaks TLS 1.2 or higher and presents no client
certificate. Pins and the version floor only narrow what is accepted. A CA bundle **replaces** the trust store for the connection: a server that the store would
refuse is accepted when the bundle trusts it, so give a connection the narrowest bundle that holds the
vendor's root. No setting allows a version below TLS 1.2. The destination rules above hold whatever the
settings say: only publicly addressed destinations are admitted, so a bundle is for a vendor at a public
address whose chain ends in a root outside the system store, and a vendor on an internal address stays
unreachable.

| Member | Rule |
|---|---|
| `ca_pem` | optional. PEM text of the certificate authorities this connection trusts: only certificate blocks, each one a certificate authority, at most 24 KiB and 12 certificates. Anything else is refused: other text between or after the blocks, another kind of PEM block (a private key, for one), a certificate with bytes after its DER. White space around the blocks is accepted. A refusal does not repeat the text. It is stored and returned in canonical form: the same certificates in the same order, one block each, nothing between them. Expiry is not judged when it is written; a send judges it |
| `spki_pins` | optional. At most 8 pins, each the Base64 text of the SHA-256 of the server certificate's DER SubjectPublicKeyInfo: 44 characters ending in one `=`, in the one canonical spelling. No repeats. They are stored and returned sorted |
| `min_version` | optional, `"1.2"` (the default) or `"1.3"`: the lowest TLS version a send accepts |
| `client_cert_pem` | optional, and set together with `client_key` or not at all. PEM text of our own certificate for this vendor, then its intermediates, ours first: only certificate blocks, at most 4 certificates and 12 KiB. The first one must be allowed for client use and hold an RSA key of at least 2048 bits, an EC key on P-256, P-384 or P-521, or an Ed25519 key. Each later one must be a certificate authority and must have issued the one before it. Anything else is refused: other text between or after the blocks, another kind of PEM block (a private key, for one, which is refused without being repeated), a certificate with bytes after its DER. It is stored and returned in canonical form, as the bundle is. The text rules do not judge dates: see [the client certificate and key file](#client-certificate-and-key-file) |
| `client_key` | optional, and set together with `client_cert_pem` or not at all. The **name** of a key file on the server: 1 to 64 characters of `a-z`, `0-9`, `_` and `-`, the first a letter or a digit. Never a path and never the key itself |

Every member is optional and at least one must differ from its default (no bundle, no pins, `"1.2"`, no client certificate);
an object that sets nothing (`{}`, or only the default floor) is refused `400` `bad_tls`. No settings is
`tls` left out on a create, or `"tls": null`. Unknown keys inside `tls` are refused. A fault in the
members, or one of `client_cert_pem` and `client_key` without the other, is refused `400` with fixed text
that names the member and the rule and never repeats a value.

**What a send does with them.**

- **A CA bundle is the only trust.** For this connection the bundle takes the place of the operating
  system's trust store. The vendor's certificate chain must end in a certificate of the bundle, so the
  bundle must hold the root that the vendor's chain ends in. A server that a public authority signed, and
  that the bundle does not hold, is refused.
- **The usual checks are made.** The chain, its dates and the host name of the connection are checked
  with the bundle as the trust anchors. A pin or a bundle is never a way round them.
- **A pin is checked in addition.** The server's own certificate, the first of its chain, must have a
  public key whose SHA-256 is one of the pins. A pin judges that certificate only: the pin of an
  intermediate or of the root never matches. A renewal that keeps the key keeps the pin; a renewal with a
  new key needs the new pin.
- **The floor.** A server that cannot speak the floor's version is refused. `"1.3"` refuses a TLS 1.2
  server.
- **The client certificate is offered, not trusted.** The certificate, its intermediates and the key are
  always put on the connection. The vendor receives the certificate only when it asks for one and accepts its
  key type and signature type; then the connection proves it holds the key. A vendor that does not ask, or
  that accepts neither, gets the request without a client certificate, and nothing in Yuzu reports that. A
  request is never sent when the identity could not be put on the connection. The
  vendor's own certificate is judged by the bundle, the host name and the pins: our certificate changes
  nothing about who is trusted.
- **A refusal is "not sent".** A certificate that fails the bundle, the host name or a pin, and a
  server below the floor, end the attempt before any byte of the request is written (the vendor sees the
  start of the handshake, never the request or its credential). Settings that cannot be applied, for
  example a stored bundle that cannot be loaded, also end it, and are never dropped to reach the vendor
  on weaker terms. The request is handled as for any other result that was not sent ([outbound
  sender](outbound-sender.md#what-a-result-does)): `retry_wait` with the reason `not_sent`, a backoff from
  1 second to at most 15 minutes, no cap on attempts, until it is delivered or expires (24 hours by
  default). A request that expires this way ends `expired`. A refusal by the bundle, the host name, a pin
  or the floor counts as a failure for the [circuit breaker](outbound-circuit-breaker.md); settings that
  cannot be applied do not count either way. A pin that matches none logs a
  fixed warning with the connection's host for each address tried, and settings that cannot be applied log one; no certificate text, pin or error text is logged. For what to do, see [the operator
  runbook](outbound-runbook.md#a-vendors-certificate-is-refused).
- **Only `https` is used,** so the settings apply to every send.
- **Our key or certificate cannot be used: held, not sent.** See [the client certificate and key
  file](#client-certificate-and-key-file).

**The credential is bound to the bundle and the pins.** When a connection holds a bundle or a pin, the
sealed credential also holds a digest of both, so a row whose bundle or pins differ from the sealed ones
is refused as `credential_mismatch` in either direction, whether something was added to the row or taken
from it. The digest is of the bundle and the pins; the version floor is not part of it. A connection with a
floor only, or with no settings, seals what a connection without settings seals. A digest that cannot be computed is an
error, never "no digest": a send is held as `credential_unavailable`. Why: someone who may edit a connection but does not know the
credential could otherwise name a bundle of their own and read the credential at a server that the bundle
trusts. So **a change to the bundle or the pins (added, removed or altered) needs the credential in the
same replace** (`400` `credential_required`), and a staged next credential is dropped, exactly as for a
change of host. A change of the floor alone does not. With scheme `none` there is no credential, so nothing
is needed and nothing is sealed: an edit made directly in the database to the bundle, the pins or the floor of
a `none` connection is not detected. The floor is not sealed on any scheme, so a direct edit to it is not
detected.

**A replace must state the settings.** A replace that leaves out `tls` for a connection that has settings
is refused `409` `tls_required`: send the settings, or `"tls": null` to remove them. A create may leave it
out. The refusal is made before the replace is tried against the store, and only for a replace whose
`revision` is the connection's: a stale `revision` is answered `changed`, whether or not the body states
`tls`.

**The token endpoint.** For `oauth2_client_credentials` the token call uses these settings by this table
(`token_endpoint_tls`):

| Token host and port | Settings used for the token call |
|---|---|
| the connection's host and port | all of them: bundle, pins, floor and client certificate |
| any other host or port | the floor only; the operating system's trust store, no pin, no client certificate. Nothing at all when the floor is the default |

The cached token is dropped when any TLS setting of the connection changes (they are part of the
connection's fingerprint), and the [test of a staged
credential](#credential-rotation) uses the same table on the connection it read.

**What a read shows.** The settings are public data: they are not a secret, and the REST read returns
them in full. `tls` is `null`, or `{ca_pem, ca_certificates, spki_pins, min_version, client_cert_pem,
client_certificate, client_key}`, where `ca_certificates` lists, for each certificate of the bundle, its
`sha256` (lower-case hex of the DER certificate) and `not_after` (seconds since the epoch); `client_cert_pem`
is our chain as stored (empty when none); `client_certificate` is `null` or `{sha256, not_before, not_after}`
for our own certificate, the first of the chain, with the same forms; and `client_key` is the key's name (empty
when none). The MCP read projection shows `tls` as `null`, or `{custom_ca, spki_pins, min_version,
client_certificate, client_certificate_not_after}` with `custom_ca` a boolean, `spki_pins` a count,
`client_certificate` a boolean and `client_certificate_not_after` an integer or `null`: no certificate, no pin
and no key name. `ca_certificates` and `client_certificate` are read-only: a `tls` sent back with either is
refused `400` `bad_body`, so leave both out of a replace. The audit detail of a create, replace, delete, pause or resume carries `tls=none`, or
`tls=ca:<certificates>,pins:<pins>,min:<version>,trust:<first 16 hex digits of the trust digest>` (`trust:unknown`
when the digest cannot be computed), after the authentication fields and before `credential=`. When the
settings name a client certificate, the word also carries
`client_cert:<first 16 hex digits of its SHA-256>,client_key:<name>,client_cert_not_after:<seconds since the epoch>`;
the `trust:` digest does not cover them. A
replace that changes the settings adds the value before the replace as `tls_before=...`; no certificate text and no pin is audited.

**How to make a pin.** Take the server's own certificate, then hash its public key:

```
openssl s_client -connect api.example.com:443 -servername api.example.com </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | openssl base64
```

From a certificate file, `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform DER |
openssl dgst -sha256 -binary | openssl base64` gives the same value. The result is 44 characters ending in
`=`. Check it against a second source (the vendor, or a second network path) before you rely on it:
the command reads whatever answers at the moment you run it.

**Keep a spare pin.** A vendor that renews its certificate with a new key presents a key that matches no
pin you hold, and every send is refused until the pins are changed. Ask the vendor for the new
certificate ahead of the renewal, add its pin beside the current one in one replace, and remove the old
pin after the renewal. A set of one pin is allowed.

**To change the bundle or the pins.** Send one replace that states the whole `tls` object (without
`ca_certificates`) and the credential. The change takes effect for the next send; a send already on the wire
finishes on the old settings. Add the new pin before the vendor switches and take the old one away afterwards,
so that no send is refused in between. Because the replace needs the credential and drops a staged one, add
the vendor's next key while you hold the credential, and stage the next credential again afterwards. The
same certificates in another order, or one of them twice, are a change of the bundle (the canonical text keeps
their order and their repeats); the pins are sorted, so their order is not. A CA rotation puts the old and the
new root in one bundle, then replaces it with the new root alone; each step needs the credential.

**An edit outside the API.** A bundle or pins changed directly in the database make the credential refuse
(`credential_mismatch`, a denial): each request the sender claims ends `dead` and needs a `replay`, so pause the
connection first. Before the credential is sent again, check the bundle and the pins against a trusted source
([the runbook](outbound-runbook.md#before-you-send-the-credential-again)). A settings row that is not in the
form the store writes fails the connection's read and, with it, every list and health read until it is repaired
in the database ([the runbook](outbound-runbook.md#a-connections-tls-settings-cannot-be-read)).

### Client certificate and key file

Some vendors accept a request only from a client that proves who it is with a certificate. `client_cert_pem`
holds our certificate for the vendor and `client_key` the name of the file that holds its private key. The
database holds the certificate and the name; it never holds the key, and no route, read, log line, audit row,
metric or error carries the key, its path or the TLS library's error text. A log line or a reply may carry the
key's name and the certificate's SHA-256 and dates.

**The key folder.** The key files are in the folder `outbound-client-keys` inside the server's CA folder
(`--ca-dir`; the default CA folder when the flag is not given), one file per key, named `<client_key>.key`. This folder is not the CA folder itself, which holds
the CA root key and the keys that encrypt the stored secrets: a connection can name only a file in this one.

- **You put the files there.** Yuzu never creates the folder, and never writes, copies or deletes a file in
  it. Deleting a connection leaves its key file where it is.
- **Put the folder on local disk.** A read that a stalled disk or network share does not answer is given up
  after 5 seconds, and the requests that need the key are held until the folder answers.
- **Every server that can send needs the file,** under the same name. Only the server that leads sends (the
  gauge `yuzu_server_leader_is_leader` is 1 on it). If the leader lacks the file, every request of that
  connection is held. If another server lacks it, that shows when that server takes over. A create or a
  replace is checked only on the server that answered it, so it says nothing about the other servers or about
  the leader.
- **The folder is in the CA folder's backup,** not in a database dump. A key file that you removed may
  be in a backup of the CA folder.

**What is checked each time a key is read.** The checks are made on the folder and on the opened file, not on
a path that could change between a check and the read:

| Checked | Rule |
|---|---|
| The folder | opened without following a link (links higher in the `--ca-dir` path are not checked); owned by the account the server runs as or by root; no write permission for group or others; the server's account can list it and enter it (for example mode `0755` when root owns it) |
| The file | opened without following a link; a regular file; owned by the account the server runs as; no permission for group or others (mode `0600` or `0400` is usual); exactly one hard link; from 1 byte to 1 MiB |
| The content | one PEM private key with no passphrase, of a type listed above, whose public key is the one in the first certificate of `client_cert_pem` |

A link as the folder or as the file, a hard link, a file that is group-readable, owned by another account or in a folder others can write
to is refused, and nothing is read from it. A folder that the server's account cannot list and enter is refused as
unreadable, though it passes the other checks. A key with a passphrase is refused, and Yuzu never asks for the
passphrase. Some container secret mounts present a file that fails these rules (a link, a group-readable
mode, another owner): copy the file to a regular file with the right owner and mode in the folder. A backup
made with hard links (`cp -al`) gives the key file a second link, and the file is then refused as unsafe
until the extra link is removed. The commands to set the owner and mode are in the [user
manual](user-manual/outbound-connections.md#client-certificate-and-key-file).

**When a key is read.** A write that names a client certificate reads the key once. After that the key is read
for every attempt that uses it: a send, the automatic check of an unclear class C send, the duplicate look of
a delivered request, a call to a token endpoint at the connection's own host and port, and a test of a staged
credential for such an endpoint. Nothing is cached, so a corrected file is used by the next attempt and no
restart is needed. The key is read into a wiping buffer, parsed, used for that one attempt and freed after it.
Copies that the TLS library makes while it works are not wiped by Yuzu.

The read is bounded. It runs on a worker thread that the caller waits for, for at most 5 seconds, and only one
read of the key folder is outstanding at a time on a server. While a read is stalled, every connection with a
client certificate is held until it returns; connections without one are not affected. A read that does not answer in time ends that load with the
cause `timeout`, and while it has not returned every other load is refused at once with the same cause, so a
queue of requests for one key does not hold the sender's workers. A result that arrives late is wiped and
dropped, and the next load works as soon as the read returns. Nothing waits for the worker when the server
stops.

**What a write checks.** A create or a replace whose settings name a client certificate loads the key and the
certificate once, on the server that takes the call, before anything is stored and before the host is looked
up. The certificate's dates are judged first, before the file is opened, then the file, then the pair is put
on a scratch TLS context to see that the TLS library will use it. A failure is `400`
`bad_client_key` with fixed text that says either that the certificate is out of date (it has expired or is not
yet valid) or that "the client key cannot be used: it is missing, unsafe, protected by a passphrase, not a
supported key, not the key of the certificate, not usable by the TLS library with this certificate, or not read
in time". A pair the TLS library will not use is, for one, a chain with an intermediate whose RSA key is under
2048 bits. A key that is too large or cannot be read is reported with the same key text. A
certificate that is not allowed for client use, or whose key type is not supported, is refused earlier, by the
rules for the text, as `400` `bad_body`; so is a chain in which a certificate that is not self-signed carries a
SHA-1 or MD5 signature, and the refusal names `tls.client_cert_pem`. A missing folder is `bad_client_key` like a missing file. Nothing is
stored. The check is made on the server that answered the call only.

Every replace whose settings name a client certificate makes this check, so an expired certificate blocks an
unrelated edit of the connection until the pair is replaced. Pause, resume and delete do not check it and work.
A stored certificate chain that the write rules refuse does not
make the connection unreadable: it is listed and described, and its requests are held as
`client_key_unavailable` while every other connection goes on.

**What a send does with an unusable key or certificate.** After the credential step and before the audit row
that announces a send, the sender loads the key and the certificate for the attempt, and the same holds for the
check and the look. If it cannot, a request that is sent for the first time or tried again is held for 60
seconds, as for any other hold, and tried again until it is delivered or expires. Nothing went out and no
`attempt` row is written, so there is nothing to resolve.

A request that was already unclear is different. Its automatic check of a class C send is held instead: the
request stays `needs_resolution`, its earlier send may have taken effect, and the check is tried again every
60 seconds. When the check's deadline passes the request ends `probe_timed_out` and an operator decides, as in
[a request waits for its check](outbound-runbook.md#a-request-waits-for-its-check). The duplicate look of a
delivered request is put off by at least 15 minutes, not 60 seconds, and the request stays `delivered`.

| Hold | Cause | Clears when |
|---|---|---|
| `client_key_unavailable` | the key file is missing, unsafe, too large, unreadable, protected by a passphrase, not a supported key, or does not match the certificate; or the file was not read within 5 seconds (`timeout`); or the TLS library will not use the pair (`unusable`); or a stored certificate chain is one that the write rules refuse (`unsupported`) | the file is put right on this server, or the connection is given a pair that loads: the next attempt reads it again |
| `client_certificate_expired` | the time of the attempt is outside the validity of our own certificate: it has expired, or it is not yet valid. Judged before the file is opened | a replace gives the connection a certificate that is valid |

Only the server that leads sends, so these holds are made on the leader. The server log has one warning for
each failed load, with the key's name and one cause word: `missing`, `unsafe`, `too_large`, `unreadable`,
`not_a_key`, `mismatch`, `unsupported`, `expired`, `timeout` or `unusable`.

The two holds are counted and audited as the other holds are
([metrics](user-manual/metrics.md), [audit](user-manual/audit-log.md)): the counter
`yuzu_server_outbound_authorization_refused_total` has the reasons `client_key_unavailable` and
`client_certificate_expired`, and the held row of `outbound.request.authorization_revoked` is written at most
once per connection and reason every 5 minutes. The alert `YuzuOutboundClientKeyHeld` fires while either
counter rises ([runbook](outbound-runbook.md#a-client-key-or-certificate-is-held-or-refused)). A token call that cannot load the key (the connection is
`oauth2_client_credentials` and its token endpoint is at the connection's host and port) gives the same two
holds, and writes no `outbound.request.token_fetch` row and sets no wait for the connection.

**When the vendor refuses our certificate.** The result depends on the TLS version of the connection and on
whether the request only reads.

- **TLS 1.2.** A vendor that asks for the certificate during the first handshake refuses before any request
  byte is written, and a mutation is "not sent": `retry_wait` with the reason `not_sent`, as for any refusal
  in this section. A vendor that asks later, by renegotiating, can refuse after the request was written, and
  that send is unclear: the result is the same as under TLS 1.3 below.
- **TLS 1.3.** The vendor's refusal arrives after our side of the handshake has finished, by which time the
  request may have been written. Yuzu cannot say that a mutation was not sent, so the result is unclear: it
  goes to `needs_resolution` with the reason `ambiguous_send`. A class C request has its check, as for any
  unclear send; any other request waits for an operator ([what a result
  does](outbound-sender.md#what-a-result-does)). Nothing is sent again by Yuzu.
- **A request that only reads** goes to `retry_wait` with the reason `read_failed` under both versions and is
  tried again.

Both sides use the highest version they share, so a vendor that speaks TLS 1.3 is spoken to in TLS 1.3, and a
connection whose `min_version` is `"1.3"` always is. The checks before a send (the dates, the key file, the
match with the certificate, the use of the pair by the TLS library) remove the common causes of a refusal; a
certificate that the vendor does not know, or has withdrawn, remains one.

**What a wrong server can learn.** The TLS library checks the vendor's certificate after the handshake, so a
server that is not the vendor, and is refused for that, can see our client certificate first. It never sees
the key or any byte of the request. Under TLS 1.2 our certificate also crosses the network unencrypted, so a
party on the path can read it; under TLS 1.3 it is encrypted, and `min_version` `"1.3"` keeps a connection
off TLS 1.2. A signature made in a handshake is good for that one connection only, so
naming a wrong host on a connection does not give the key away.

**Who can read the key.** Anyone who is root on the server, or who is the account the server runs as, can read
the file. Anyone who may write connections (`OutboundConnection:Write`) can point a connection at any key file
in this folder by its name, but cannot read it. A write that names a key tells its writer only whether the
name works with the certificate they gave. Even so, a writer can make a connection use any key in the folder,
so treat the right to write connections as the right to use every key there, and give each vendor its own key.
On a connection with the scheme `none` the certificate is the only proof of who we are, so a writer can
create such a connection, copy it or change its host without entering a secret.

**What is and is not bound to the credential.** The sealed credential is not bound to the client certificate
or the key name: they decide what the connection shows to the vendor, not who receives the credential, so a
change of them keeps the stored credential and a staged one, and a cached OAuth token is dropped. With no
bundle and no pin, a connection seals its credential as one without settings does, so an edit made directly in
the database to the certificate or the key name is not detected on any scheme.

Known limits of the TLS settings:

- Revocation (CRL, OCSP) is not checked. A pin is of the server's own key and is no substitute: a revoked
  certificate with the pinned key is accepted.
- Nothing warns before a certificate in a bundle expires (no metric, alert or log line). Expiry is judged by
  each send, so an expired bundle refuses every send and the queued requests end `expired` after their
  lifetime. Read `tls.ca_certificates[].not_after` on a schedule.
- A pin is the key, not the certificate, so a renewed certificate with the same key matches.
- A server that the bundle trusts and that holds a matching key is trusted, whatever else it is. A bundle
  that holds a broad root widens the set of servers that can pass; give a connection the narrowest
  bundle that holds the vendor's root.
- Nothing warns before our client certificate expires (no metric, alert or log line): the read shows the dates
  of our own certificate (`client_certificate.not_after`), and once it is past, every send is held as
  `client_certificate_expired` until the connection is replaced, and the alert `YuzuOutboundClientKeyHeld`
  fires. Read it on a schedule. Only our own
  certificate's dates are judged: an intermediate that expires is not noticed by Yuzu, and the vendor may refuse it.
- Hardware keys are not supported: the key is a file. Keys cannot be sent over the API, and Yuzu makes no
  certificate signing request.
- The bundle, the pins and the client certificate apply to the connection's host and, for OAuth, to a token
  endpoint at the same host and port. A token endpoint at another host or port gets the floor only, so one
  that needs a client certificate cannot be used from another host or port.

## Start-up and observability

The server refuses to start if it cannot open the schema, read its four tables (`connection`,
`connection_definition`, `connection_oauth` and `connection_tls`) with every column it uses, register the two credential columns (`credential` and `next_credential`) or initialise the secret codec. `/health` and `/readyz` report the store as
`outbound_connection_store`. A failed read is counted in
`yuzu_server_outbound_connection_read_degrade_total{reason}`. The store's secret codec is wired to
the same audit event and counter as the other secret stores
(`yuzu_server_secret_decrypt_failures_total{store="outbound_connection_store"}`); in this release
only a KEK re-wrap processes these values.

## Health and the panel

The per-connection health read (`GET /api/v1/outbound/connections/health`, the MCP tool
`list_outbound_connection_health` and the Integrations page's Outbound connections panel) counts every
submitter's requests, so each needs `OutboundConnection:Read` and `OutboundRequestAll:Read`. It is
built by one function from three sources, so the three surfaces cannot disagree: the connection list, the
queue counts and the circuit breaker's snapshot.

- **Queue counts.** One grouped read of the queued states (`pending`, `sending`, `retry_wait`,
  `needs_resolution`) per connection, bounded by the global queue cap. The row types `QueueDepth` and
  `ConnectionQueueCounts` are declared in `outbound_request_types.hpp`. A connection with no queued
  request has four zeros; a count row for a connection that is not in the list is ignored; a count
  that cannot be read fails the whole read (`503`), so no connection shows a zero it did not read.
  `needs_resolution` counts every request in that state, and `checking` (not a key of the health
  body) is the part whose check of an unclear class C send is open and before its deadline: those requests wait for the
  sender, not for an operator.
- **Circuit.** The breaker's `snapshot(epoch, now)` lists the tracked connections: their state, their
  failure count and the seconds until a test. The breaker lives in the leader's memory (see
  [the circuit breaker](outbound-circuit-breaker.md#leadership-and-restarts)), so the server reads it
  only while this replica believes it holds leadership, with the leader epoch; a snapshot for any
  other epoch is empty. A replica that has just lost leadership still answers from its old table
  until its next leadership check notices the loss; more than one server replica is not supported
  today. The snapshot is not `noexcept`: the server calls it inside a try block, and a throw is
  answered as an unavailable circuit, never as a closed one.
- **Health word.** The first that applies of `paused`, `circuit_open`, `circuit_half_open` and
  `needs_resolution` (at least one request is held for an operator: `needs_resolution` less the requests whose check is open and before its deadline is above zero), else `ok`. When this replica does not believe it
  holds leadership the circuit is **unavailable** and the word is `unknown`, unless an earlier rule applied: a pause and a
  held request are stored facts and are right on every replica. `ok` is never reported without a
  circuit that was read.

The origin shown is scheme, host and port only. The authentication scheme's name is shown; no
credential, key reference, header name or path prefix is. The panel itself is described in the
[user manual](user-manual/outbound-connections.md#panel).
