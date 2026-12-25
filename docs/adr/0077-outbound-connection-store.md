# ADR-0077: Outbound connection store on PostgreSQL, with the credential bound to its destination

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
- **Date:** 2026-12-16
- **Authors:** jcass931 (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner. The decisions below were ruled on 2026-12-16.
- **Related:** ADR-0006/0007/0008 (substrate), ADR-0009 (fresh start by default), ADR-0010 (secrets
  envelope), ADR-0012 (store contract), ADR-0036 (errors are never an empty answer);
  `docs/outbound-connections.md`, `docs/outbound-delivery-contract.md`,
  `docs/postgres-store-playbook.md`; issue #9381.

## Context

The outbound REST engine needs a stored destination for its requests: where to send, how to
authenticate, and which request definitions may use it. The credential must be recoverable as
plaintext at send time, so it is an ADR-0010 secret column. The destination is chosen by an
administrator, so it must not let the server be pointed at internal addresses.

## Decision

1. **A new store, born on Postgres.** `OutboundConnectionStore`, schema
   `outbound_connection_store` (the schema is named after the store class, as the playbook asks).
   Three tables: `connection`, `connection_definition` and `connection_oauth` (foreign keys,
   `ON DELETE CASCADE`). `connection_oauth` holds the token endpoint, client authentication style,
   scope and extra form fields of a connection of scheme `oauth2_client_credentials`: it has a row
   for that scheme and for no other, written and read in the same transaction and statement as the
   connection. No backfill: there is no earlier store.
2. **Posture: authoritative and fail-closed.** A migration, registration or codec initialisation
   failure refuses the server start. A read that fails is an error, never "not found" or an empty
   list. Reads use a 2 s bounded acquire and writes 4 s.
3. **Secrets.** Its own `SecretCodec` over the shared key provider; the column
   `connection.credential` is registered before `init()`, the id is allocated before sealing, a
   failed seal writes nothing, and the codec is enrolled in KEK rotate, re-wrap, status and the
   decrypt-failure metric. `auth_scheme` is the flag independent of the column (a CHECK ties
   them).
4. **The credential is sealed with its destination.** The sealed plaintext is a version byte then
   length-prefixed bound fields, then user and secret. Version 1 binds five fields (host, port,
   path prefix, scheme name, key header name); version 2, used by `oauth2_client_credentials`
   because its secret also goes to the token endpoint, binds eight (those five and the token host,
   token port and token path). ADR-0010's authenticated data already stops a blob moving between
   rows; the destination lets a sender refuse a row that was edited to redirect the credential, by
   comparing the bound fields with the row. A change of destination needs the credential again.
5. **Destinations are public `https` only.** A new address tier, `DestinationPolicy::public_only`,
   allows only the public class. There is no scheme column, no cleartext switch, no private-network
   approval and no proxy.
6. **The API-key header may be `X-Api-Key`.** A definition still cannot set any reserved header,
   this one included.
7. **A definition no longer shipped stays in the row**, for a sender to refuse; it does not fail
   the boot.
8. **One destination per connection** and a pause flag; no roles, no separate enabled flag.
9. **Updates are optimistic.** A row carries a revision; an update states the one it read and is
   refused when it has moved.
10. **A credential is sealed under the KEK operation lock.** `create` and `update` with a
    credential (a write that seals nothing does not) try the advisory
    lock that the rotate and re-wrap routes hold (`kek_op_lock.hpp`), shared and for the
    transaction, before any other lock, and seal inside it. A write commits before a rotation starts
    or seals after it ends, so no row is left on an old key by a race. A write that finds the lock
    taken is refused at once and never waits: waiting writers would each hold a pool connection that
    the KEK operation needs for its audit rows. The costs: a database connection is held while the
    codec seals, the store depends on the server's lock key, a write during a rotation or re-wrap
    fails, a rotation or re-wrap asked for during a write is answered busy (writes that keep
    overlapping can keep it busy), and `GET .../kek/status` shows the lock as held for that moment.
    The transaction bounds its own idle time (15 s, or a stricter setting of the connection), so a
    writer that died or froze does not keep the lock, and the time it waits for the create lock or
    the connection's row (2 s, or a stricter `lock_timeout`), so a write waiting on another write
    cannot keep a rotation or re-wrap answered busy. A try-lock for those two was rejected: it
    would refuse creates that only take turns. Sealing before the transaction and sealing
    again after the commit was rejected: a lost commit reply, a crash or a failed second write left
    the row on the old key. This covers one server process.

## Consequences

- An operator changing a host must have the credential at hand.
- A private or on-premises receiver cannot be a connection destination. A later decision would add
  an explicit approval, not loosen this tier.
- A network-specific NAT64 prefix inside `2000::/3` is not seen by the guard (accepted for now).
- Nothing is enforced at send time by this change. The sender, when it arrives, must check the
  allowed list and the pause flag, compare the sealed destination with the row (auditing a
  mismatch, and a missing blob as ADR-0010 asks), vet every resolved address under the connection's
  tier, and join before the store is destroyed.
