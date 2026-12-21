# ADR-0078: Outbound request store and enqueue service on PostgreSQL

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
- **Date:** 2026-12-18
- **Authors:** jcass931 (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** the owner. The decisions below were ruled on 2026-12-17.
- **Related:** ADR-0006/0007/0008 (substrate), ADR-0012 (store contract), ADR-0036 (errors are never
  an empty answer), ADR-0077 (connection store); `docs/outbound-requests.md`,
  `docs/outbound-delivery-contract.md`; issue #9382.

## Context

The outbound REST engine needs a queue: a request must be held durably, bound to what was asked,
deduplicated by a caller's key, bounded in size, and expire if it is not sent. The sender (a later
PR) must be able to claim a request, record that it is about to send and settle the result without a
schema change.

## Decision

1. **A new store, born on Postgres.** `OutboundRequestStore`, schema `outbound_request_store`, tables
   `request` and `attempt`. Authoritative and fail-closed: a migration or probe failure refuses the
   server start, and a read that fails is an error, never "not found" or an empty list. The probe
   checks every column and its type, that each table is a table, the unique anchor, the `id` default
   and the `audit_owed` index, because the migration runner skips a version at or below the stored one.
2. **All timestamps are authored by Postgres.** No process clock value is bound into a statement,
   and the interface has no parameter that could carry one. Times are `timestamptz`; views expose
   milliseconds.
3. **The state machine is data.** Nine states and a table of allowed moves, one row per state, with a
   compile-time check that no state lacks a row. 1.5 makes `new -> pending` and
   `pending/retry_wait -> expired`; the other moves are listed for the PRs that make them. A claimed
   request does not expire.
4. **Deduplication.** `UNIQUE (namespace_key, caller_key)` is the anchor. The namespace is a SHA-256
   over submitter, connection id and definition id (length-prefixed), so keys never collide across
   submitters and one submitter cannot learn another's keys. The payload digest also covers the pack
   name, version, a SHA-256 of the pack document (`Pack::digest()`), the registry version and the
   canonical variable bytes. The same key and payload returns the first request, even when it is
   finished or the queue is full; another payload is `key_conflict`. A request with no key is never
   deduplicated.
5. **A global queue cap, no per-connection quota.** 10,000 requests and 64 MiB of rendered body bytes
   across `pending`, `sending`, `retry_wait` and `needs_resolution`. The cap check and the insert run
   under one transaction-scoped advisory lock, so concurrent submits cannot pass it. The cost is that
   submits take turns; acceptable for an administrator-only queue. The transaction bounds its lock
   wait (2 s), statement time (5 s) and idle time (5 s), each the stricter of ours and the
   connection's, and a wait that expires is `busy`.
6. **Expiry.** Default 24 hours, at most 7 days, set in SQL as `now() + ttl`. `expire_due` moves due
   `pending` and `retry_wait` rows to `expired` with the reason `expired_unsent` (or the stored reason while `audit_owed` is set, see ADR-0079) and skips locked rows.
7. **Submit checks are advisory.** The enqueue service refuses a missing or paused connection, a
   definition the connection does not allow or the build does not ship, and variables or a rendered
   size the renderer would refuse (one dry render with a placeholder key). The sender repeats every
   check on the claimed row. The service opens no credential.
8. **Audit first.** An `attempted` row is written before the request is stored; if it cannot be
   stored nothing is queued. A lost outcome row keeps the success and says so.
9. **Variables are stored as the canonical bytes**, in a `bytea` column (the bytes hold length
   prefixes, so they can hold NUL), so the digest and the stored value cannot drift and no JSON is
   parsed. They are kept in clear text until a retention release; the schema has no `dedup_tombstone`
   because request rows are the dedup record until then.
10. **No foreign key across stores.** A deleted connection leaves its requests; the sender ends them
    `dead` with the reason `connection_removed`.
11. **`audit_owed`** is in the schema from v1 and written `false` here. The design is that the sender
    sets it in the statement that settles a request (a denial release and a reclaim to
    `needs_resolution` also set it) and clears it once that attempt's outcome audit row is stored,
    so a failed audit write after an effect never causes a second send of that request. A request
    that settles to `retry_wait` is sent again by design. That is the sender's release, not this one.

## Consequences

- Nothing submits and nothing sends in this release; the service and `expire_due` have no
  production caller until the sender and the submit surface land.
- The queue is shown on `/health` and `/readyz` as `outbound_request_store` (boot state, as for
  the connection store), and failed reads are counted in
  `yuzu_server_outbound_request_read_degrade_total{reason}`.
- Request payloads stay in Postgres until retention lands (documented as a known limit).
