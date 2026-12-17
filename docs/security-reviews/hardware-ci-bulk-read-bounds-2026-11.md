# Bulk device-CI read: concurrency cap and page byte bound, residuals

**Date:** 2026-11-18
**Change:** `GET /api/v1/hardware-ci` and the MCP tool `list_hardware_ci_records`: a per-replica cap on
concurrent bulk reads (#7949), a byte bound on one response page (#7950) and the audit-outage read
amplification note (#7951). Commits on `fix/hardware-ci-bulk-read-bounds`: `915454b74b` (the cap),
`28e94b3b9a` (the byte bound), `547d449e1b` (audit rows, coverage and changelog), `eba2214145` (governance
round 1 fix), `cd9c5dea60` (round 2 fix; documentation, the triage and client guidance, and test hardening),
`22e73a667e` and `3a69da28d6` (round 2 follow-ups), `021f8f626d` (round 3: the slot is held through the audit
write of a served bulk page, #7951) and the round 4 commit (an MCP busy refusal writes no row, the bound wording
and hold-time figures corrected).
**Status:** implemented and governed, with five fix rounds (the round 4 commit 2175f94e96, the round 5 wording commit b29fa5985e) and a scoped re-review of the last range; not merged. The residuals below are recorded, not
accepted; residual 3 also records the owner's adjudication of it as pre-existing and out of scope.

**Supersession.** The subjects of `915454b74b` ("authz and audit keep a connection") and `28e94b3b9a`
("cannot grow without bound") overstate what the code does. The cap is not a reserve: it limits how many pool
connections bulk reads can hold, and authorization and the audit write can still be refused when other traffic
exhausts the pool (at pool 4 with cap 2 a connection remained for them, which is a property of that
configuration, not a guarantee). The byte bound limits the response, not the work: all `limit`+1 rows are read
and held before the page is cut. This record and the operator manual are authoritative where a commit subject
or an earlier changelog wording differs.

## What the cap does and does not do

`BulkReadSlots` (`server/core/src/bulk_read_slots.hpp`) is one counting semaphore per replica, shared by the
REST route and the MCP tool, with a fixed 500 ms wait and a hard maximum of 8. Unset, the cap is
`min(2, max(1, pool/4))`; an explicit value must be 1 to 8 (argument parsing) and at most `max(1, pool/2)`
(boot refusal). It limits how many pool connections bulk reads can hold, so a burst of bulk pages cannot
take more than half of the pool (the whole pool at pool size 1). It is not a reserve: at pool size 1 the cap is
the whole pool, and other traffic can still exhaust the pool. A fleet read over the cap is a retryable `503`
with no audit row on either transport (the busy counter is the record); point reads (`agent_id`) take no slot.

## What the byte bound does and does not do

A page ends once its device rows reach 4 MiB (REST) or 1 MiB (MCP, which emits the payload twice), keeping at
least one row; `page_bytes_capped: true` and the audit token ` byte_capped=1` appear only when it ended the
page. It bounds the response, not the work: all `limit`+1 rows (up to 1001, about 30 MB raw) are read and held
before the page is cut.

## Residuals recorded by this change (owner adjudication noted where given)

Recorded 2026-11-18. Each is a fact about the code as committed.

1. One caller can hold every slot, and the semaphore wait is not first-in-first-out, so a low-privilege
   `Inventory:Read` caller can starve the CMDB sync's bulk read. A per-principal limit is a follow-up (#8716).
2. Point reads (`agent_id`) are uncapped.
3. There is no audit-liveness breaker. The slot is held through the audit write of a served bulk page, so a
   locked audit table (migration DDL, `VACUUM FULL`) parks at most `cap` such writers (proved on a real pool in
   `test_hardware_ci_read_cap_pg.cpp`, with a control). The audit writes that hold no slot stay uncapped: point
   reads (`agent_id`), the failure row after a failed store read, the refusal rows (scope too wide, collation
   ordering unverified, MCP argument refusals) and every other audited route, so the same lock can still
   saturate the pool through them (a mechanism that predates this change), and at pool 1 (cap 1, the
   whole pool) one stalled audit write can leave authorization without a connection (at pool 2 it takes two: the one capped
   bulk writer plus one writer that holds no slot). A busy refusal writes no row on either
   transport. Owner adjudication: recorded as pre-existing and out of scope for this change (2026-11-18); the
   class-wide follow-up is #8714.
4. A slot is held for the whole store call and then the access-audit write(s). The store call: a pool acquire of up to 3 s
   (500 ms when the pool is saturated), up to 10 s to open a connection and the 5 s statement limit. Each audit
   write: a pool acquire of up to 4 s, up to 10 s to connect, the pool's 30 s statement limit and a 10 s lock
   wait. A DSN with its own `options=` (or `PGOPTIONS`) that names `statement_timeout` or `lock_timeout` replaces that injected timeout (the pool passes the one it does not name before the operator's text; before the device removals work a DSN with any `options` lost both) (connect
   timeout and keepalives are injected independently, and the store read keeps its own `SET LOCAL` 5 s limit), so
   a write parked on a lock holds its slot until the lock ends. Against a database whose process is frozen but whose host still acknowledges packets (verified with a paused
   container) no client-side limit fires at all, so a hold can exceed those sums. Recovery is passive. A bound on the hold is tracked in #8715.
5. A read waiting for a slot occupies an HTTP worker for up to 500 ms; the cap bounds connections, not workers (#8716).
6. The byte bound does not bound memory: a cap of 8 can transiently hold several hundred MB on one replica.
7. Busy refusals are counter-only on both transports (`yuzu_hardware_ci_read_busy_total{surface}`): no principal is
   attributed to a refusal flood (#8716).
8. No alert rule and no in-use gauge ship for the cap yet (#8717).
9. Retries are not rate limited, and the server adds no jitter to its `retry_after_ms` hint (#8716).
10. The cap is per replica; fleet capacity is replicas times the cap, and a balancer retry can land on a
    replica with free slots.
11. Chaos was run once against the real `yuzu-server` binary (see "Chaos run, 2026-11-24" below): an audit-table lock,
    a frozen database, a backend kill and a SIGTERM. It was one replica on Linux with the default pool of 16 and nothing
    else. A live multi-replica run, a database reached through a proxy that drops packets, and a degraded (slow, not
    frozen) database were not run.
12. ThreadSanitizer was not run on the new concurrency tests; the timing-based tests give lower bounds only (#8718).
13. A restart (SIGTERM) while a bulk read is parked in its audit write on a locked audit table can outlast the
    server's 15 s listener grace and end in a forced exit; any audited handler has the same exposure, so it
    predates this change and the slot hold does not lengthen the handler (#8715).
14. The real REST and MCP handlers are now run against a really locked audit table, at pool 4 (cap 2), pool 2
    (derived cap 1) and pool 1 (cap 1), in `test_mcp_tools_hardware.cpp` (tag `[pg][hardware][ci_page]`).
    Pool 4 and pool 2 keep a connection for authorization; pool 1 does not, and the test pins that as the
    documented behaviour of residual 3 (a change that reserves a connection should flip it). Still untested:
    a DSN carrying `options=` or `PGOPTIONS` that names a timeout (which replaces that injected timeout). The default
    pool of 16 and a database that is frozen but still acknowledging packets were run in the chaos run below.

## Chaos run, 2026-11-24

What ran: the production `yuzu-server` binary built from `9bb85be84b` (the tree later gained one whitespace-only
commit) against a throwaway `postgres:18.4-bookworm` container, one replica, default `--postgres-pool-size 16`
(the boot log reports a derived cap of 2), 40 seeded `device_ci` rows, requests as an admin API token with
`GET /api/v1/hardware-ci?limit=5`. The scripts were one-off and are not committed. The results are one run each,
not repeated, and are timings from one machine.

| Injection | Observed |
|---|---|
| `audit_store.audit_events` held under `ACCESS EXCLUSIVE` for 25 s, 12 parallel bulk walkers | 10 walkers were refused with 503 within 0.5 s and `yuzu_hardware_ci_read_busy_total{surface="rest"}` went from 0 to 10. The 2 slot holders answered 503 with `Sec-Audit-Failed: true` after 10 s. `/livez` and an authorization-only read (`GET /api/v1/tokens`) stayed fast, and `yuzu_pg_pool_in_use` read 1. |
| Same lock, a point read `GET /api/v1/hardware/agent-01` | It did not answer within the 8 s client timeout. This is residual 3, seen live: a point read takes no slot and its audit write parks on the lock. |
| Database frozen but still acknowledging packets (`docker pause`, 85 s in total), 7 walkers started before the freeze and 1 during it | `/livez` answered 200 throughout. The walk started during the freeze did not answer within the 60 s client timeout, so a busy refusal did not help there; the cause was not established. After the unpause the other 7 walkers answered 200, the first later bulk read answered 200 in 10 ms and the busy counter read 0 (no slot was leaked). |
| Every server backend terminated with `pg_terminate_backend` and no lock held | The first bulk read answered 503 in 27 ms and the next, 2 s later, answered 200. The authorization-only read answered 200 throughout. In an earlier run a 503 within 2 s of the kill coincided with the authorization store's circuit breaker being open; it was not examined further. |
| Audit lock held 12 s with 2 walkers holding slots, then released | Both answered 503 at 10 s. The first walk after the release answered 200 in 11 ms. |
| SIGTERM with 2 slots held on a locked audit table | The process exited 8.8 s after the signal, inside the 15 s listener grace. This is one sample and does not contradict residual 13: a hold that outlasts the grace was not constructed. |

What this does and does not show. No slot was leaked in any scenario, recovery needed no restart, and the audit
outage answered fail-closed, as the manual says. It does not show behaviour under a slow-but-live database, with
more than one replica, on macOS or Windows, or under ThreadSanitizer (residual 12 stands).

## Frozen by this change

The keyset SQL (`COLLATE "C"`), migration v4's index, the `h1` cursor prefix and the collation gate's single
read mapping (`device_ci_read_gate.hpp`) are unchanged; see
`docs/security-reviews/hardware-ci-bulk-read-collation-drift-2026-11-15.md`.

## Where to read more

Operator view and triage: `docs/user-manual/server-admin.md` "Bulk device-CI read concurrency". Client retry
rule: `docs/user-manual/rest-api.md` (`GET /api/v1/hardware-ci`). Counter: `docs/user-manual/metrics.md`.
