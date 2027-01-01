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
   Four tables: `connection`, `connection_definition`, `connection_oauth` and `connection_tls`
   (foreign keys, `ON DELETE CASCADE`; `connection_tls` is decision 13). `connection_oauth` holds the token endpoint, client authentication style,
   scope and extra form fields of a connection of scheme `oauth2_client_credentials`: it has a row
   for that scheme and for no other, written and read in the same transaction and statement as the
   connection. No backfill: there is no earlier store.
2. **Posture: authoritative and fail-closed.** A migration, registration or codec initialisation
   failure refuses the server start. A read that fails is an error, never "not found" or an empty
   list. Reads use a 2 s bounded acquire and writes 4 s.
3. **Secrets.** Its own `SecretCodec` over the shared key provider; two columns are registered
   before `init()`, `connection.credential` and `connection.next_credential` (decision 11), the id
   is allocated before sealing, a failed seal writes nothing, and the codec is enrolled in KEK
   rotate, re-wrap, status and the decrypt-failure metric. A registration that fails keeps the
   store closed. `auth_scheme` is the flag independent of `credential` and `next_staged_at` the
   flag independent of `next_credential` (a CHECK ties each pair). The store holds at most 1000
   connections, so the second column adds a small, bounded scan to a re-wrap.
4. **The credential is sealed with its destination.** The sealed plaintext is a version byte then
   length-prefixed bound fields, then user and secret. Version 1 binds five fields (host, port,
   path prefix, scheme name, key header name); version 2, used by `oauth2_client_credentials`
   because its secret also goes to the token endpoint, binds eight (those five and the token host,
   token port and token path). ADR-0010's authenticated data already stops a blob moving between
   rows; the destination lets a sender refuse a row that was edited to redirect the credential, by
   comparing the bound fields with the row. A change of destination needs the credential again.
5. **Destinations are public `https` only.** A new address tier, `DestinationPolicy::public_only`,
   allows only the public class. There is no scheme column, no cleartext switch, no private-network
   approval and no proxy. A connection also refuses this server's own addresses: every unicast address of
   every local network interface, read for each call, and each numeric listen address. No name is
   looked up for them. The check fails closed: when the interfaces cannot be read, nothing is sent
   and a write answers `503`. It covers the replica that sends, so it does not know another
   replica. A connection also judges an IPv6 address by the IPv4 address it holds under each
   declared NAT64 prefix, where a prefix can only refuse.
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
11. **A next credential can be staged beside the current one.** Schema version 4 adds
    `connection.next_credential` (a `SecretCodec` envelope, never plaintext), `next_staged_at` and
    `next_revision`, with CHECKs that tie the first two together and refuse a staged credential on
    scheme `none`. The column is registered as a second column of the store's codec, so re-wrap
    covers it and the codec's retire guard counts it; an unregistered column would leave a staged
    credential on a key version that a retire could destroy. The staged plaintext has the layout
    and destination binding of the current one, sealed under its own column's authenticated data,
    so a blob cannot be moved between the columns: a promote opens it, checks the binding against
    the row, validates it again and seals it as `credential`. `stage`, `promote` and `discard`
    take the numbers the caller read (`revision`, `next_revision`) and compare those, not the
    numbers of a fresh read; a stale number is `changed`. Each returns the two numbers its own
    `UPDATE` committed, read with `RETURNING` in the same transaction, and the reply and the success
    audit row carry those, never numbers read by a later statement. Staging and discarding do not move
    `revision`, so no send is held, no OAuth token dropped and no preview made stale; a promote
    and an update that drops a staged credential do. `next_revision` moves on every change of the
    staged credential and no call moves it back (a restored database does). A promote overwrites the current credential in one
    statement; the old value is not kept. Any failure to open or accept the staged credential at
    promote is one answer, `next_unusable`, whatever the cause. A stage seals the new secret for the
    destination the row names and its body does not state one, so it first opens the current
    credential by the sequence a send uses and requires it to be sealed for that destination; a
    missing credential, one that does not open and one sealed elsewhere are one answer,
    `current_unusable`, and nothing is staged. The recovery is a replace, which states the
    destination and the credential together. A promote opens no current credential: a staged value
    is bound to the destination it was sealed for, so an edited row is refused there, and a current
    credential damaged after the stage must not block the promote that overwrites it. A re-wrap skips a
    staged blob that is malformed and stops on any other damage to it, as it does for `credential`;
    `stage` and `discard` never open that blob, so either clears the damage. Stage and promote take
    the KEK operation lock as decision 10 describes; discard seals nothing and does not. An update that keeps the
    stored credential keeps the staged one, and an update that carries a credential, or moves the
    connection to `none`, drops it and says so in its audit row. Stage, promote and discard are REST only, under
    `OutboundConnection:Write` and MFA step-up, with no second approver and no expiry.
12. **A staged OAuth credential can be tested.** `open_next` reads the connection by flag, opens the staged
    blob, checks its binding against the row and validates it as a promote does, and writes nothing, holds no
    database connection while the codec works and takes no KEK operation lock. A separate trial component calls
    the connection's token endpoint once with it, through the call the sender uses and a transport of its own,
    and reports `ok`, `refused`, `unavailable` or `invalid_response` with a status class. It keeps no token and
    reads or changes none of the sender's token cache, failure memory, pacing or circuit breaker. It is limited
    to one call per connection per minute and two at once, in the memory of one process, so no column or table
    is added. Nothing is stored; the audit log holds the result. A promote needs no pass.
13. **A connection can hold TLS trust settings, and the credential is bound to part of them.** Schema
    version 5 adds `connection_tls`: `connection_id` (the key, `ON DELETE CASCADE`), `ca_pem` and
    `spki_pins` (one comma-joined text, which Base64 never contains) as `TEXT NOT NULL DEFAULT ''`,
    and `min_version`, a CHECK that it is `1.2` or `1.3`. A second CHECK refuses a row of defaults.
    A row exists exactly when the connection has settings: `create` and `update` write or replace the
    row in the transaction that writes the connection (an update deletes the row and inserts the new
    one), and a connection with no settings has none. The settings are read in the statement that
    reads the connection; the join repeats a connection's columns on each of its allowed definitions,
    so the CA bundle and the pins come back on the first row of the connection only. A row that is
    not in the canonical form the store writes (a bundle or pin list that does not equal its
    canonical form, or settings `validate_tls` refuses) is a read failure, as a bad `connection_oauth`
    row is, and the schema probe reads the table's columns at start. The row holds public data and
    no secret.

    The sealed credential binds the CA bundle and the pins, and not the version floor. A bundle or a
    pin decides which server receives the credential, as the host does, so an administrator who may
    edit a connection but does not hold the credential could otherwise name a bundle of their own.
    When the settings narrow trust (a bundle or a pin), the plaintext uses layout 3 (layout 1 and the
    digest) or layout 4 (layout 2 and the digest): the same fields, then the SHA-256 digest of the
    bundle and the pins, each written with its length. Settings that do not narrow trust, and no
    settings, use layouts 1 and 2. A row whose bundle or pins differ from the sealed ones, whether they were added to the
    row or removed from it, is a binding mismatch (a layout that differs from the row's is refused
    like any other), for the current and the staged credential. The answer depends on the operation: a
    send is denied `credential_mismatch`, a stage answers `current_unusable` and a promote or a test answers
    `next_unusable`. A digest that cannot be computed
    refuses: a seal fails, and an open never goes on without it (`credential_unavailable` for a send,
    `next_unusable` for a staged credential).
    The floor only narrows what a send accepts and does not change who receives the credential, so it
    is not bound and a change of it keeps the credential.

    An update that keeps the stored credential compares the stored bundle and pins with the new ones
    under the row lock, as it compares the host: a difference needs the credential again, and a staged
    credential is dropped exactly as for a change of host. Limit: with scheme `none` there is no
    credential, so nothing is sealed and an edit made directly in the database to the settings of such
    a connection is not detected; an edit to the floor is not detected on any scheme.

14. **A connection can present a client certificate, and its private key is a file on the server.** Schema
    version 6 adds two columns to `connection_tls`, both `TEXT NOT NULL DEFAULT ''`: `client_cert_pem` (our
    certificate, then its intermediates, in canonical form) and `client_key` (the name of the key file, never a
    path and never the key). A CHECK keeps the two both empty or both set, and the check that refused a row of
    defaults counts a row that holds only a client certificate as settings. The certificate text is read on the
    first row of the connection only, as the CA bundle is. The sealed credential's layout does not change.

    The key is one file per key, `<name>.key`, in the folder `outbound-client-keys` inside the server's CA
    folder, read through a `FileKeyProvider` of its own so that a connection can never name the CA root key or
    the keys that encrypt stored secrets. The operator puts the files there on every server that can send; the
    server never creates the folder and never writes, copies or deletes a file in it. A read is strict and is
    made on the opened file, not on its path: the folder is opened without following a link and is owned by the
    server's account or root with no write for group or others; the file is a regular file owned by the
    server's account with no permission for group or others, one hard link and a size of 1 byte to 1 MiB, and the
    folder can be listed and entered by that account. The read runs on a worker thread that the caller waits for
    at most 5 seconds, one read at a time on a server, so a stalled read holds every connection with a client
    certificate and none without one; a read that does not answer is a hold with the cause `timeout`, and
    nothing joins the worker. The bytes go straight into a wiping buffer and are parsed into one
    key for one attempt: nothing is cached, and a key that needs a passphrase is refused, because the loader
    answers every request for one with a refusal. Supported keys are RSA of at least 2048 bits, EC on P-256,
    P-384 or P-521, and Ed25519.

    The client certificate and the key name decide what the connection shows to the vendor and not who receives
    the credential, so the sealed credential is not bound to them, and a change of them keeps the stored
    credential and a staged one. They are part of the fingerprint of the connection, so a cached OAuth token is
    dropped when either changes. A token endpoint at the connection's own host and port gets the client
    certificate with the other settings, and any other host or port gets the floor only.

    A create or a replace that names a client certificate loads the identity once, before the store is written
    and before the host is looked up, and refuses `400` `bad_client_key` when the certificate is out of date or
    the key cannot be used: it is missing, unsafe, protected by a passphrase, not a supported key, not the key
    of the certificate, not usable by the TLS library with this certificate, or not read in time. Once the pair matches, it is put on a scratch client context, so a pair that the TLS
    library will not use (an intermediate with an RSA key under 2048 bits, for one) is refused at the write with
    the same answer. A chain in which a certificate that is not self-signed carries a SHA-1 or MD5 signature is
    refused earlier by the write rules, as `400` `bad_body` naming `tls.client_cert_pem`. A stored row is read
    by its form and not by the write policy, so a stored chain that the write rules refuse is listed and
    described, and only its own connection is held. The sender loads the pair
    for every attempt, after the credential step and before the audit row that announces a send. A key that
    cannot be used or a certificate that is out of date is a hold (`client_key_unavailable`,
    `client_certificate_expired`): a first send goes nowhere, so the cause is the server's and the request is not
    at fault. A request that was already unclear has its read-only check held instead, stays `needs_resolution`
    and ends `probe_timed_out` for an operator when its deadline passes. Only the server that leads sends.

    The certificate and the key are always put on the connection. The vendor receives the certificate only when
    it asks for one and accepts the key type and signature type; otherwise the request goes without it, and
    nothing in Yuzu reports that.

    A vendor's refusal of our certificate is "not sent" for a mutation under TLS 1.2 when the vendor asks for
    the certificate during the first handshake, because it comes before any request byte. A vendor that asks
    later, by renegotiating, and every refusal under TLS 1.3, can arrive after the request was written and are
    unclear. A request that only reads is a failed read under both versions and is tried again. Under TLS 1.2
    our certificate (not the key) can be read on the network path; `min_version` `"1.3"` hides it.

    *Known risks.* The vendor credential is not asked for again when the certificate or the key name changes,
    because they decide what the connection shows to the vendor and not who receives the credential. A
    connection with scheme `none` has no credential, so the certificate is its only authentication: a
    principal who can write connections can create such a connection, copy it or change its host without
    entering a secret. The key file is a plain PEM file protected by its owner and mode; it is not a Postgres
    column and carries no envelope, because ADR-0010 covers a secret that the database stores and this key
    never enters the database. Deleting a connection leaves the key file on disk, and a removed key may remain
    in a backup of the CA folder.

## Consequences

- An operator changing a host must have the credential at hand.
- A private or on-premises receiver cannot be a connection destination. A later decision would add
  an explicit approval, not loosen this tier.
- The sealed old credential stays in dead row versions, the write-ahead log and database backups,
  still sealed, until they are removed and for as long as its key version exists. Revoking it at
  the vendor ends its use.
- A server process loads its key versions when it starts. After a KEK rotation made through
  one server, another server that was not restarted can answer a healthy staged credential as
  unusable (`next_unusable`) and a healthy current credential as `current_unusable`; a promote made
  on a server that knows the new version seals under it, which a server that has not seen the
  rotation cannot open, so its sends are held; and a create, or a replace with a credential, made on a
  server that has not seen the rotation seals under the old version after the re-wrap finished, while a
  stage or promote there is normally refused. The remedy is to make sure every other server's keys
  directory holds the new key file and to restart it before any of these writes. The known gap is tracked in #10580.
- A `401` for the old secret that reaches a send already on the wire after a promote holds the
  connection for up to 15 minutes; the hold is not compared with the revision that was sent, and a
  promote releases no hold. Tracked in #10711.
- A test asks the vendor for a real token that stays valid there until it expires, and a wrong secret is a
  failed login at the vendor. A vendor that cancels earlier tokens when it issues one can disturb a live
  send; the limits above bound how often a test can do that. A pass does not show that the resource accepts the
  token.
- A staged credential has no expiry and no metric or alert; its time is shown over REST only
  (`next_staged_at`). Tracked in #10945. Stage, promote, discard and test are open to an API token with
  `OutboundConnection:Write`, which is not asked for MFA; this is accepted.
- A NAT64 prefix inside `2000::/3` that was not declared with `--oidc-nat64-prefix` is not recognised by the guard (accepted). A declared one can only refuse.
- Anyone who is root on the server, or the account the server runs as, can read a client key. Anyone who may
  write connections can point a connection at any key file in the folder by its name, but cannot read it; a
  signature made in a handshake is good for that one connection only. A server that is not the vendor can see
  our client certificate before it is refused; it never sees the key or any request byte.
- Nothing warns before our client certificate expires; the read shows its dates. Only our own certificate's
  dates are judged, not those of its intermediates. A direct database edit of the certificate or the key name
  is not detected, because the credential is not bound to them. Hardware keys, keys sent over the API and
  certificate signing requests are not supported.
- The store enforces nothing at send time. The sender checks the allowed list and the pause flag,
  compares the sealed destination with the row when it opens the credential (auditing a mismatch, and
  a missing blob as ADR-0010 asks), vets every resolved address under the connection's tier, and
  joins before the store is destroyed.
