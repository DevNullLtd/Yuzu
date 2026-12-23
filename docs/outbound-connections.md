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
| host | a lower-case DNS name (labels of `a-z 0-9 - _`, no trailing dot) or an IP literal without brackets; at most 253 bytes |
| port | 1 to 65535 (default 443) |
| path prefix | empty, `/`, or a canonical path such as `/a/b`, a trailing `/` allowed (the rules of the path encoder); at most 1024 bytes |
| authentication | `none`, `basic`, `bearer_static` or `api_key_header` |
| key header | `api_key_header` only: a request header name (letters, digits and `-`) that is not reserved, or `X-Api-Key`; at most 256 bytes |
| allowed definitions | (pack name, definition id) pairs from the shipped packs, each once, at most 256; an empty list allows nothing |
| quota group | empty (the default), or `[a-z][a-z0-9_]{0,63}`; connections with the same non-empty group share one request budget and one throttle pause |
| paused | a pause flag (stored; nothing reads it yet) |

A key header that equals, ignoring case, a header or the key carrier header of an allowed
definition is refused. The store holds at most 1000 connections.

Each connection has a revision. An update states the revision it read and is refused as `changed`
when another update has committed since. Pausing does not move it.

The allowed list and the pause flag are stored data. The sender checks both on the claimed request,
on one snapshot of the row: a paused connection holds its requests and its credential is not opened,
and a definition the connection does not allow ends the request ([outbound
sender](outbound-sender.md#what-is-checked-at-send-time)). 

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

The destination must be a public address:

- An IP literal is judged when the connection is written. Loopback, private (RFC 1918),
  carrier-grade NAT, unique-local, link-local, cloud metadata, multicast, reserved and the other
  non-global addresses are refused, including the IPv4-mapped, NAT64 and 6to4 forms of them.
- A numeric spelling that the operating system would read as an address (`2852039166`, `127.1`,
  `0xa9fea9fe`) is refused.
- The store does not look a DNS name up. The REST surface does when it creates a connection or
  changes its host, and refuses a name with any non-public answer or none
  ([user manual](user-manual/outbound-connections.md#the-host-check)). That check is advisory: the
  tier of a connection (`DestinationPolicy::public_only`) is the one a sender must vet every
  resolved address under, at send time.

There is no way to approve a private network. There is no proxy support.

Known limit: on a network with its own NAT64 prefix inside `2000::/3`, an address that translates
to a private IPv4 destination classifies as public, because this guard is not told the prefix.

## Credentials

A connection read returns neither the credential nor its sealed form. A credential is sealed with the server's envelope encryption (ADR-0010) before it
is stored, under the server's key-encryption key, and key rotation and re-wrap cover it
([server administration](user-manual/server-admin.md#key-management-secrets-kek)). The user name of
`basic` is sealed with the secret.

| Authentication | User name | Secret |
|---|---|---|
| `none` | none | none |
| `basic` | may be empty, no `:`, at most 256 bytes | not empty, at most 4096 bytes |
| `bearer_static`, `api_key_header` | must be empty | visible ASCII (`0x21` to `0x7E`), not empty, at most 4096 bytes |

The header value a credential becomes is at most 4096 bytes (`kMaxHeaderValueBytes`), which limits
a `bearer_static` secret to 4089 bytes, an `api_key_header` secret to 4096, and a `basic` user, `:`
and secret to 3066 bytes together.

The sealed value also carries the destination it was stored for: host, port, path prefix,
authentication and key header, so that a sender can refuse a row that was changed directly in the
database. The sender opens the credential for one send (`open_credential`) and refuses when the sealed
destination is not the row's: that is audited as `outbound_connection.credential.binding_mismatch`
(the connection id only) and counted, and the request ends `dead`. So that the sealed destination
is the row's own, **a change to any of those five needs the credential again** (a change to `none`
drops the credential). A change to the allowed list alone keeps the stored one.

A credential is written under the same database lock a KEK rotation or re-wrap holds. A write that
starts while one is running is refused at once with `store_unavailable`; nothing is stored, and it
can be retried when the operation is over. A rotation or re-wrap asked for while a credential is
being written is answered busy (`409`), and the KEK status shows the lock as held for that moment.
A credential write that waits for another write (the lock that makes creates take turns, or the
row it changes) gives up after 2 seconds with `store_unavailable`, so a waiting write cannot keep a
rotation or re-wrap answered busy. A writer whose transaction goes idle is cut off after 15
seconds, or after the connection's own idle-in-transaction setting when that is shorter; either
releases the lock. This covers the server process that runs the rotation; another server process keeps its own view of the
key versions.

A stored definition that a later server build no longer ships stays in the connection's list. The
catalogue does not find it (a sender must refuse it), and an update of the connection is refused
until the entry is dropped from the list (pause and remove still work). It does not stop the server
from starting.

## Start-up and observability

The server refuses to start if it cannot open the schema, read both of its tables with every column
it uses, register the credential column or initialise the secret codec. `/health` and `/readyz` report the store as
`outbound_connection_store`. A failed read is counted in
`yuzu_server_outbound_connection_read_degrade_total{reason}`. The store's secret codec is wired to
the same audit event and counter as the other secret stores
(`yuzu_server_secret_decrypt_failures_total{store="outbound_connection_store"}`); in this release
only a KEK re-wrap processes these values.

## Health and the panel

The per-connection health read (`GET /api/v1/outbound/connections/health`, the MCP tool
`list_outbound_connection_health` and the Integrations page's Outbound connections panel) is built by
one function from three sources, so the three surfaces cannot disagree: the connection list, the
queue counts and the circuit breaker's snapshot.

- **Queue counts.** One grouped read of the queued states (`pending`, `sending`, `retry_wait`,
  `needs_resolution`) per connection, bounded by the global queue cap. The row types `QueueDepth` and
  `ConnectionQueueCounts` are declared in `outbound_request_types.hpp`. A connection with no queued
  request has four zeros; a count row for a connection that is not in the list is ignored; a count
  that cannot be read fails the whole read (`503`), so no connection shows a zero it did not read.
- **Circuit.** The breaker's `snapshot(epoch, now)` lists the tracked connections: their state, their
  failure count and the seconds until a test. The breaker lives in the leader's memory (see
  [the circuit breaker](outbound-circuit-breaker.md#leadership-and-restarts)), so the server reads it
  only while this replica believes it holds leadership, with the leader epoch; a snapshot for any
  other epoch is empty. A replica that has just lost leadership still answers from its old table
  until its next leadership check notices the loss; more than one server replica is not supported
  today. The snapshot is not `noexcept`: the server calls it inside a try block, and a throw is
  answered as an unavailable circuit, never as a closed one.
- **Health word.** The first that applies of `paused`, `circuit_open`, `circuit_half_open` and
  `needs_resolution` (at least one request is held), else `ok`. When this replica does not believe it
  holds leadership the circuit is **unavailable** and the word is `unknown`, unless an earlier rule applied: a pause and a
  held request are stored facts and are right on every replica. `ok` is never reported without a
  circuit that was read.

The origin shown is scheme, host and port only. The authentication scheme's name is shown; no
credential, key reference, header name or path prefix is. The panel itself is described in the
[user manual](user-manual/outbound-connections.md#panel).
