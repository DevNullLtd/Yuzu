# Outbound connections

A connection is one destination the server may send outbound requests to: where it is, how the
server authenticates, and which request definitions (from the shipped packs,
[`outbound-pack-format.md`](outbound-pack-format.md)) may use it. The server stores connections in
Postgres (schema `outbound_connection_store`, [ADR-0077](adr/0077-outbound-connection-store.md)).

Nothing sends a request yet, and there is no REST, MCP or dashboard surface to create or read a
connection yet. The store, its rules and its place in the server start are what exists today.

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
| paused | a pause flag |

A key header that equals, ignoring case, a header or the key carrier header of an allowed
definition is refused. The store holds at most 1000 connections.

## Destination rules

Every connection is `https`. There is no scheme field and no switch for cleartext.

The destination must be a public address:

- An IP literal is judged when the connection is written. Loopback, private (RFC 1918),
  carrier-grade NAT, unique-local, link-local, cloud metadata, multicast, reserved and the other
  non-global addresses are refused, including the IPv4-mapped, NAT64 and 6to4 forms of them.
- A numeric spelling that the operating system would read as an address (`2852039166`, `127.1`,
  `0xa9fea9fe`) is refused.
- A DNS name is not looked up when the connection is written. The tier of a connection
  (`DestinationPolicy::public_only`) is the one a sender must vet every resolved address under;
  a name with any non-public answer is refused.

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
authentication and key header. The server refuses to open it when the row no longer matches, so a
change made directly in the database does not send the credential somewhere else. It follows that
**a change to any of those five needs the credential again** (a change to `none` drops the
credential). A change to the allowed list alone keeps the stored one.

A stored definition that a later server build no longer ships stays in the connection's list. The
catalogue does not find it, so a sender must refuse it, and an update of the connection is refused
until the entry is dropped from the list (pause and remove still work). It does not stop the server
from starting.

## Start-up and observability

The server refuses to start if it cannot open the schema, register the credential column or
initialise the secret codec. `/healthz` and `/readyz` report the store as
`outbound_connection_store`. A failed read is counted in
`yuzu_server_outbound_connection_read_degrade_total{reason}`, and a credential that fails to
decrypt is audited and counted like any other secret
(`yuzu_server_secret_decrypt_failures_total{store="outbound_connection_store"}`). A credential that
decrypts but was sealed for another destination is logged as a warning with the connection id and
audited as `outbound_connection.credential.binding_mismatch`
([audit log](user-manual/audit-log.md)).
