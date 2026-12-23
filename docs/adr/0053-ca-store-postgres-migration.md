---
status: accepted
date: 2026-08-18
owner: platform (Postgres substrate migration program)
deciders: parallel Wave 3 migration worker (batch 4), following the ladder assignment in
  `docs/postgres-migration-ladder.md` (Wave 3)
scope: server — `CaStore` (Yuzu internal CA inventory + lifecycle: root, issued-cert inventory,
  CRL version history), its cutover from SQLite to PostgreSQL, and its ADR-0009 backfill
builds-on: ADR-0006 (Postgres substrate), ADR-0007 (single-backend, no SQLite fallback),
  ADR-0008 (substrate architecture), ADR-0009 (per-store first-boot backfill cutover),
  ADR-0010 (secrets at rest), ADR-0012 (server Postgres store contract), ADR-0036
  (authoritative-read type-distinguishability program policy)
related: docs/postgres-migration-ladder.md (Wave 3); docs/pki-architecture.md (routed reference);
  docs/adr/0048-license-store-postgres-migration.md (the authoritative-with-backfill /
  IDENTITY-LIFECYCLE / kXxxDbErrorPrefix template this migration follows most closely)
---

# 0053 — `CaStore` Postgres migration (authoritative, PKI routed-concern, with backfill)

## Context

`CaStore` (`server/core/src/ca_store.{hpp,cpp}`) is the inventory + lifecycle store for Yuzu's
internal CA: the root certificate (metadata only — the private key lives behind `KeyProvider`,
never in this store), the issued-certificate inventory, and the CRL version history. It is a
Wave 3 store on `docs/postgres-migration-ladder.md`, listed there as "unblocked" ahead of its
Wave-3 siblings because it holds no envelope-encrypted secret column — `key_ref` is an opaque
`KeyProvider` reference, not key material, so `SecretCodec` is not involved (confirmed below).

This is a PKI routed-concern store (`.claude/routed-concerns.md`): the catastrophic invariants —
key-never-in-the-DB, the shared `sign_agent_csr` signer, and the revoked-status read path staying
fail-closed — are preserved unchanged by this migration; only the storage engine changes.

`CaStore` was previously SQLite (`ca.db`, tables `ca_root`, `ca_issued`, `ca_crl_versions`,
migrations v1–v5) guarded by a single connection mutex, with a second, coarser `crl_publish_mu_`
serialising CRL-number allocation. It is wired live in `server.cpp` (`ca_store_`), consumed by
`ca_routes.cpp` (the `/api/v1/ca/*` REST surface + the Settings CA panel), `mcp_server.cpp`
(`list_issued_certs`/`revoke_certificate`), and `default_certs.cpp` (first-boot bootstrap).

## Decision

**Migrate `CaStore` to PostgreSQL as schema `ca_store`, tables `ca_root`, `ca_issued`,
`ca_crl_versions`, with a standard ADR-0009 first-boot backfill.**

### Schema

Schema name `ca_store` (ADR-0008 Update naming rule). A single consolidated `v1` migration folds
in every column the SQLite store's five migrations (v1–v5) added incrementally — those existed
only to upgrade already-deployed local files; no Postgres database predates this schema, so there
is nothing to incrementally ALTER. The partial index `idx_ca_issued_status ON ca_issued(status)
WHERE status = 'revoked'` carries across as-is (Postgres supports partial indexes natively).
`ca_crl_versions.der` becomes `BYTEA` (was `BLOB`); every other column keeps its pre-migration
type and name unchanged (`TEXT`→`TEXT`, `INTEGER` epoch-seconds/count columns→`BIGINT`).
`serial_hex TEXT PRIMARY KEY` and `ca_root.id INTEGER PRIMARY KEY CHECK (id = 1)` are kept exactly
(pre-migration ID contracts, per the Wave 2/3 lesson).

A new table, `sqlite_backfill_source (fingerprint TEXT PRIMARY KEY, completed_at BIGINT NOT
NULL)`, is the backfill idempotency tracker — not part of the application data model.

### Secrets (ADR-0010) — resolves the Wave 3 "unblocked" note

**Asserted and unchanged by this migration: `key_ref` is the ONLY root-key-adjacent column, and
it is an opaque `KeyProvider` reference (a file path in Milestone 1), never the key itself.** No
column in any of the three tables holds secret material — `cert_pem` values are PUBLIC certs, not
keys. `SecretCodec` is therefore not involved; this store does not belong in a future secrets-seam
wave.

### Posture

**AUTHORITATIVE / fail-hard** (ADR-0012 §1), both construction and runtime — the database is the
source of truth for the revoked-certificate set. A silently-empty/-false read on `is_revoked` /
`list_revoked` would silently accept a certificate that should have been rejected, or publish a
CRL that omits a real revocation — exactly the fail-open shape ADR-0036 exists to close. Every
reader/mutator whose false/empty result could feed that class of decision returns
`std::expected<..., std::string>`, prefixed `kCaDbErrorPrefix` ("`db_error: `") on a genuine
DB/lease failure — **with one deliberate, documented exception: `is_revoked()`**.

#### `is_revoked()` stays a plain `bool`, fails closed to `true`

This is the mTLS-accept security gate (`ServerImpl::is_peer_cert_revoked`), on the per-heartbeat/
Subscribe/Register-reauth hot path. Rather than expose a third ("couldn't tell") state a caller
could accidentally fold into "not revoked," every degradation mode — a non-hex serial (pre-
existing), a lease timeout, a query error (both new failure modes a networked Postgres substrate
makes far more likely than a local SQLite file) — returns `true`: "treat as revoked, refuse."
This mirrors `ApiTokenStore::validate_token`'s existing hot-path-degrades-to-the-safe-answer
precedent (both are auth-gate reads with the same shape). The catastrophic-if-violated PKI
invariant this store's kickoff cited verbatim: *"Degrade → error → treat as revoked / refuse,
never silent-pass."*

**Operational consequence, stated explicitly:** during a sustained Postgres outage, every
heartbeat/Subscribe/Register-reauth is rejected fleet-wide, not just genuinely-revoked agents.
Since the return value alone cannot distinguish "the DB is down" from "a real mass-revocation
sweep," `is_revoked()` emits a distinct, explicit log line on every degraded-path return
(`CaStore::is_revoked: database unavailable ... this is a DEGRADED-DB rejection, NOT a real
revocation`) so an operator diagnosing mass rejection has the signal in hand without having to
infer it.

#### `list_revoked()` — type-distinguishable, and its callers must abort, never proceed on empty

`list_revoked()` feeds CRL construction (`publish_crl()`'s revoked-set) and the PR3 HIGH-2
re-issue-block guard (`sign_agent_csr`'s scan for an existing revoked, non-expired cert on the
requesting `agent_id`). A silently-empty read on either call site is dangerous in a DIFFERENT way
than `is_revoked`'s own degradation: it does not merely deny one request, it can (a) publish a CRL
that claims nobody is revoked when real revocations exist (un-revoking every cert in every cache
that trusts that CRL), or (b) let a revocation-bypass re-enrollment through — the exact bug class
HIGH-2 (#1239) closed. Both `server.cpp` call sites were updated to treat a `list_revoked()`
`unexpected` as an abort signal (refuse to publish / refuse to issue), never as "empty means
nothing is revoked."

#### Revocation-sweep tick — reads the revoked set once per tick, aborts on a degraded read

The ~15s tick that tears down any live Subscribe stream whose agent leaf has since been revoked
does **not** call the fail-closed `is_revoked()` once per live agent. `is_revoked()`'s
fail-closed-to-`true` shape is correct for a single bounded mTLS accept, but reused once per live
agent inside a sweep it turns a transient Postgres outage into "every enrolled agent was just
revoked" — every stream torn down, and a `session.cert_revoked` audit row written for each: a
durable false compliance record, not merely an availability blip. The sweep instead reads the
revoked-serial set **once per tick** via a dedicated, cheap, unlabeled read
(`CaStore::list_revoked_serials()` — same WHERE clause and partial index as `list_revoked()`, but
no `cert_pem`/`ORDER BY`, so it stays cheap independent of `list_revoked()`'s own growth) and
**aborts the sweep entirely** on a degraded read — logs, increments
`yuzu_server_ca_revocation_sweep_read_failures_total`, and leaves every live stream untouched
rather than treating a read failure as mass revocation. The per-request gate (`is_peer_cert_revoked`)
is unchanged — still fails closed for its own bounded accept — so an agent revoked immediately
before an outage keeps its live stream for the outage's duration (no *new* access is granted; the
sweep is defense-in-depth on top of the per-request gate, not the only enforcement point).
`list_revoked()` itself is deliberately left reading the full row set for its own two callers
(CRL publish, the reissue-block guard): both fail CLOSED and LOUD on a degraded read already (an
operator-visible enrollment failure / an aborted publish with its own failure counter), which is
a materially different risk than the sweep's original fail-OPEN-and-silent shape — fixing only the
sweep is neither an under- nor an over-fix.

#### Root-singleton first-boot race (the one genuinely new problem)

Under per-instance SQLite this race never existed — each server instance held its own local
`ca.db`. A shared Postgres substrate makes it possible for two instances to independently generate
CA root material (their own key, their own self-signed cert, their own three default leaves,
written to their own local cert directory via `FileKeyProvider`) and race to establish it as
canonical.

**Resolution — split the write API:**

- **`try_insert_root(root)`** — the NEW, race-safe first-boot entry point. `INSERT ... ON
  CONFLICT (id) DO NOTHING RETURNING ...`: at most one caller's row is ever inserted. Every
  caller, winner or loser, reads back the SAME row that is now canonical — the loser does **not**
  get told "you lost" as a bare boolean; it gets handed the actual winning `CaRoot`, and MUST
  compare its returned fingerprint against what it generated to learn which happened (never
  locally infer "I won" from anything but the returned value).
- **`set_root(root)`** — kept, unconditional REPLACE (`ON CONFLICT (id) DO UPDATE`), the
  pre-migration `INSERT OR REPLACE` contract verbatim. Used by the two callers that legitimately
  intend a replace: PR6 subordinate-CA import (`ServerImpl::import_subordinate_chain` — an
  explicit, single-writer, operator-triggered re-root of an ALREADY-established root) and test
  seeding. **Never called from first-boot generation** — porting `set_root`'s semantics onto that
  path (as a naive migration might) would have the RACE LOSER silently clobber the winner's root
  with its own, orphaning the winner's already-enrolled agents in the instant between — the
  precise wrong outcome kickoff flagged.

**The loser's side (`default_certs.cpp`):** a losing caller has already generated complete,
unusable key material (nobody else holds its private key). What this migration guarantees is
DB-level: **exactly one root is ever established**, and every other racer fails closed — it never
writes its own material as though it were authoritative, and never silently operates under, or
overwrites, a root it doesn't recognise. Multi-replica HA over one shared `ca_store` Postgres +
one shared `--ca-dir` volume is **not an officially supported deployment topology today** (see
"Self-heal" below); a single-instance-per-directory deployment never reaches this branch at all,
since `try_insert_root` only ever contends against itself in that shape. The real fix is tracked,
not this migration's job: `docs/adr/2002-high-availability-architecture.md` WS-6 ("PKI/CA HA")
plans moving the CA key off local disk entirely (a `SecretCodec` blob in Postgres) plus a durable
CRL-publication state machine — status `planned`, `docs/ha-delivery-matrix.md`. The self-heal
mechanism below is a stopgap that keeps a shared-directory topology safe in the meantime, not the
eventual architecture.

**Tested** (`try_insert_root — a losing caller reads back the winner, never clobbers it`,
`[ca_store][pg][root][security]`): two `try_insert_root` calls with distinct root material against
the same store — the second call returns the FIRST call's root verbatim (fingerprint and
`cert_pem`), and a subsequent `get_root()` confirms the stored row is still exactly the winner's.

#### Self-heal and the bootstrap advisory lock

An established install (`ca_store` already holds a root) whose on-disk default-cert set is
missing, incomplete, or corrupt — a crash mid-bootstrap, a bad partial restore, a lost volume
file — self-heals rather than requiring the heavyweight "clean re-root" operator runbook: if the
local CA key still resolves at the exact path `ca_store`'s root recorded, AND cryptographically
pairs with that root's cert (`pki::cert_matches_key`), this instance re-mints the three default
leaves under the SAME root. This is directory access to the material that minted the root, not a
standalone proof of instance identity — every process sharing the same cert directory (a shared
volume across HA replicas, or a self-heal resumer racing an original instance that is merely slow
rather than dead) satisfies it identically. Two mechanisms keep this safe under that ambiguity:

- **A Postgres session advisory lock** (`yuzu:default_certs_bootstrap`, non-blocking try + bounded
  retry) serializes every entry into the purge-and-regenerate critical section — both the normal
  winning-the-race path and the self-heal path route through the same lock, and re-validate
  (`try_use_existing_complete_set`) once inside it in case a sibling finished while this instance
  waited. A liveness round-trip on the lock-holding connection runs immediately before the
  completion marker is written, closing the gap where the connection dies mid-critical-section
  (killed, idle-reaped, network-blackholed) without the process dying — Postgres releases the
  session lock the instant that connection ends, and nothing else would otherwise notice.
- **Cert/key-pairing verification on every idempotent fast-path check** (not just chain
  verification) means a mismatched pair that lands on disk despite the lock — from any cause —
  self-heals on the very next boot instead of validating as intact forever.
- **The CA private key is written to disk only after a candidate is confirmed the sole winner** of
  `try_insert_root`'s CAS, never speculatively beforehand — multiple simultaneous candidates on a
  shared directory would otherwise all race to write the same well-known `default-ca.key` path,
  and whichever write lands last silently detaches the established root from its real private key
  regardless of which candidate actually won the CAS, permanently defeating every future self-heal
  attempt for that root.

**A losing racer polls the shared cert directory for the winner's complete set (UP-3)** for up to
15s before falling back to refusing boot — the winner's completion marker is written last, so a
partial/in-flight write is never adopted. This turns "needs a restart to pick up the winner's
certs" into "self-heals within the same boot attempt" for the common case; a winner that hasn't
finished within the window (contention, a slow Postgres) still falls back to the original
fail-closed-and-restart behavior, never a hang.

#### `has_root()` / `get_root()` split — two callers needed the typed channel, two did not

`get_root()` becomes `std::expected<std::optional<CaRoot>, std::string>`. A NEW `has_root()`
convenience collapses a degraded read to `false` — kept **only** for the two production call
sites genuinely safe with that collapse: a background CRL-freshness-sweep tick skipping
harmlessly, and the `/readyz` `ca_root` signal, where "can't prove a root exists" SHOULD read as
unhealthy anyway. Two other call sites needed the typed channel instead:

- `default_certs.cpp`'s B-2 guard ("never silently re-root a populated CA," #1238) calls
  `get_root()` directly and fails closed (refuses to proceed) on a genuine read error — collapsing
  this ONE call site's degraded read to "no root" would let a fresh CA generation proceed and
  silently re-root a fleet that already has one, precisely the danger B-2 exists to prevent.
- **`server.cpp`'s boot-time PKI wiring block** (the `run()` code that wires the per-agent cert
  signer, the revocation checker, and the peer-cert recognizer) was **initially left on
  `has_root()`** in this migration's first two commits — an oversight caught by adversarial review
  (Kimi + Codex, both independently, 2026-08-20), not by the author. `has_root()`'s collapse turns
  a transient Postgres lease/query failure at this ONE call site into "no root," which silently
  skips wiring the revocation checker for the rest of the process's life — no retry, no periodic
  re-check. A revoked Yuzu-issued agent cert would then pass `Register`/`Subscribe`/heartbeat
  unchecked until the next restart: a fail-open security regression, and exactly the ADR-0036
  reviewer test this store's OTHER read paths were built to satisfy ("could a silently-false read
  gate a downstream grant/enforce/skip decision? If yes, fail closed, never empty") — just missed
  on this one call site. **Fixed**: the block now calls `get_root()` directly; an `unexpected` sets
  `startup_failed_ = true` and returns from `run()` immediately — this call site runs BEFORE
  `BuildAndStart()`, so nothing is listening yet, matching the bare-`return`-on-failure precedent
  the TLS-credential checks a few dozen lines below already use at this same pre-`BuildAndStart`
  point in `run()` (no listener to tear down, unlike the later SCIM-boot-failure recheck, which
  fires AFTER `BuildAndStart()` and so needs the heavier `stop()` call to close what is already
  open). A genuinely-empty root (`nullopt` — operator brought their own certs) is unchanged: skip
  wiring, no signer, same pre-PKI contract as before.

### Write-path failure classification (#3097 precedent)

- **`record_issued`** — `std::expected<void, std::string>`. A PG unique-violation (SQLSTATE
  `23505`) on `ca_issued.serial_hex` is classified distinctly, prefixed `kCaDuplicateSerialPrefix`
  ("`duplicate_serial: `"), separate from `kCaDbErrorPrefix` — resolves the #1276 flake lead
  (kickoff item 2). **Finding:** `x509_ca` mints a random 128-bit serial per issuance
  (`x509_ca.hpp`), so a genuine production collision is astronomically unlikely; no repro of a
  real collision was found in this migration's test fixtures or in the current tree. The
  classification is real infrastructure regardless — a future caller can retry issuance with a
  freshly-minted serial on this specific error rather than treating it as an outage — but this
  narrows, rather than closes, #1276: the flake is more likely a test-fixture serial reuse than a
  live collision, and is left open for whoever last touched it to close or re-scope with this
  finding in hand.
- **`revoke`** — `std::expected<bool, std::string>`. `Ok(true)` = transitioned; `Ok(false)` = a
  genuine, successful business answer (unknown/already-revoked — audited `result=denied`, per
  `docs/pki-architecture.md`'s existing taxonomy); `unexpected` = a genuine DB/lease failure,
  audited `result=failure` and surfaced as REST 503 / MCP `kInternalError` — **never folded into
  `denied`**, which would falsely record a database outage as a rejected revoke attempt (a false
  compliance record). `ca_routes.cpp`'s `RevokeOutcome` enum gained a `StoreError` member
  alongside the existing `NotFound`/`RevokedCrlStale`/`RevokedCrlPublished`, mapped to 503 on both
  the REST and dashboard-wrapper revoke handlers; `mcp_server.cpp`'s `revoke_certificate` handler
  mirrors the same three-way split.
- **`next_crl_number`** — `std::expected<std::uint64_t, std::string>`. The pre-migration SQLite
  version silently returned `1` on ANY read error — safe by accident under SQLite (a stray `1`
  either collides loudly against `record_crl`'s duplicate-refusal once real CRLs exist, or is
  merely stale-but-harmless before any CRL has ever been published) but unsafe to carry forward
  once the table can hold real cross-boot history: `server.cpp`'s `publish_crl()` now aborts the
  whole publish attempt on a `next_crl_number` error rather than substituting a default.

### CRL version continuity (kickoff item 4 — stated explicitly)

The CRL sequence must not regress or fork across cutover. Three parts:

1. **Backfill resumes above the legacy max, never regresses to 1.** Legacy CRL rows are inserted
   into `ca_crl_versions` before the store ever computes `next_crl_number()` in steady state, so
   `MAX(version)+1` naturally resumes above the highest backfilled version — tested explicitly
   (`migrate_from_sqlite — full happy-path backfill`: after backfilling a CRL at version 1,
   `next_crl_number()` returns 2, never 1).
2. **A version collision is always loud, never a silent clobber** — unchanged by this migration:
   `record_crl` is a plain `INSERT` (never `ON CONFLICT ... DO UPDATE`), so a duplicate version is
   refused, not overwritten. This was already true under SQLite; it remains true under Postgres.
3. **Cross-instance CRL numbering remains a tracked, NOT-newly-introduced limitation.** The
   pre-migration `ca_store.hpp` already documented this exact gap for a hypothetical HA/multi-
   instance/DB-restore scenario (#1240 UP-4) — true durable cross-instance numbering (an
   auto-retry-on-conflict republish loop spanning the CA-key-load-and-sign step) is explicitly
   OUT OF SCOPE for this migration, which ports the persistence layer, not a new HA feature nobody
   asked for here. `server.cpp`'s `publish_crl()` keeps its existing shape: `next_crl_number()`
   and `record_crl()` as two separate, short-lived leases with NO lease held across the CA-key-
   load-and-sign step in between (unchanged — the correct "never hold a lease across disk/signing
   work" shape, ADR-0012 §2) under its own process-local `crl_publish_mu_` member (unrelated to
   `CaStore::publish_next_crl`'s own, differently-scoped mutex — see below).

### `CaStore::publish_next_crl` — kept, zero production callers (verified)

Grep across the whole tree (`.cpp`/`.hpp`, excluding its own definition and test file) finds no
call site outside `ca_store.{hpp,cpp}` and `test_ca_store.cpp`. `server.cpp`'s actual production
CRL-publish path (`publish_crl()`) reimplements the same allocate→build→record shape manually,
under its OWN `crl_publish_mu_` member, calling `next_crl_number()`/`list_revoked()`/`record_crl()`
directly rather than through this method's `CrlBuilder`-callback abstraction. Kept for API/test
parity (it is unit-tested and may be a future convenience surface); internally hardened to abort
(return `nullopt`, consume nothing) on a `next_crl_number()`/`list_revoked()` read failure rather
than silently building a CRL over a wrong number or a possibly-incomplete revoked set — the same
fix class as the production path's own hardening above, applied so the untested-in-production
method does not carry a latent version of the identical bug.

### Update (2026-09-23): cross-instance CRL numbering delivered by HA WS-6 slice 6.1

Point 3 above and the "zero production callers" section are superseded. `publish_next_crl` is now
the ONLY production CRL publish path: `server.cpp`'s `publish_crl()` loads the CA key, then calls
it with a pure signing callback. `ServerImpl::crl_publish_mu_` is removed; `CaStore`'s old mutex
is replaced by a bounded `std::timed_mutex` taken before the lease, so one process parks at most
one pool connection on the lock. `record_crl()` became `record_crl_for_test()` (test seeding
only), and `next_crl_number()` is a read-only peek. The method runs one transaction that sets a
transaction-scoped `lock_timeout`/`statement_timeout` (so the bound survives a DSN whose
`options=` names its own), takes `LOCK TABLE ca_store.ca_crl_versions IN SHARE ROW
EXCLUSIVE MODE`, re-checks `ca_root`'s fingerprint against the one the caller loaded (a
subordinate import in between returns `RootChanged`; the caller retries once), reads
`MAX(version)+1` and the revoked set on the same connection, signs, inserts and commits. The lock
serialises publishers across every replica sharing the database, so numbering is strictly
increasing with no duplicates, and a CRL never omits a revocation its predecessor carried.

**Migration v3** adds a nullable `ca_crl_versions.revoked_count` — how many revoked certs the CRL
was built from — with no backfill (NULL reads as "not covered"). `has_unpublished_revocations()`
compares it with the current revoked count in one statement, and the leader's freshness pass
republishes when they differ, so a revoke whose own publish failed reaches the CRL without a
second revoke. That comparison relies on the revoked set being append-only, so
`delete_issued_by()` now keeps revoked rows, and **migration v4** adds a `BEFORE DELETE OR
UPDATE` row trigger (`ca_issued_keep_revoked`) rejecting any change to a revoked row — the
guarantee holds against an older binary during a rolling upgrade, not just in this code — before this change, regenerating the default certs
deleted a revoked default leaf's row, which also made `is_revoked()` accept it again. The v3 DDL
runs under `SET LOCAL lock_timeout = '30s'`, and each publish also sets
`idle_in_transaction_session_timeout` so a frozen holder cannot keep the lock.

ADR-0012 §2(b) forbids holding a lease across "network, disk, or other external work". Loading
the key is disk work and happens before the lease is taken; signing a key already in memory is
in-process CPU work, so running it under the lease is not a departure from §2(b). A future
`KeyProvider` backed by a KMS, HSM or PKCS#11 would turn signing into network work under the lease
and needs a redesign (or an ADR-0012 exception) before it lands — the `CrlBuilder` "pure CPU work"
contract in `ca_store.hpp` is where that shows. Points 1 and 2 (no default number on a read
failure; no clobbering) still hold. Residual limits — point-in-time restore, async-failover commit
loss and the runbook clear of `ca_crl_versions` restart numbering at the surviving MAX+1 — are
listed in `docs/pki-architecture.md`. See ADR-2002 §8 "Update (2026-09-23)".

### Backfill (ADR-0009)

**Mandatory, three-table, fingerprint-verified** — extends `LicenseStore`'s (ADR-0048) two-table
canonicalization design to three: `ca_root`, `ca_issued`, `ca_crl_versions`. All three are created
together, atomically, by the pre-migration SQLite `CaStore`'s v1 migration — no version of the
shipped binary can produce a legacy file holding some-but-not-all of the three, so that shape
fails the whole backfill closed (the same corrupt/hand-edited-file bias as an unrecognised enum
value).

- **`ca_root` (0-or-1 row, singleton):** ALL-IDENTITY, per the kickoff's explicit classification —
  any mismatch against an already-established row fails the backfill closed. The insert uses the
  SAME `ON CONFLICT (id) DO NOTHING`-then-readback-and-compare shape as `try_insert_root()`, so it
  is race-safe against a concurrent `try_insert_root()` caller or a concurrent sibling backfill by
  construction (whichever INSERT lands first wins; everyone else reads back that row).
- **`ca_issued`:** IDENTITY (`subject`, `san`, `purpose`, `not_after`, `issued_at`, `issued_by`,
  `enrollment_request_id`, `cert_pem`, `issuer_fingerprint`, `issuer_key_id` — write-once at
  `record_issued()`, no other method mutates them) vs LIFECYCLE (`status`, `revocation_reason`,
  `revoked_at` — mutated only by `revoke()`). Direction resolved by a `cert_status_rank`
  (`active`=0 < `revoked`=1 terminal < unrecognised=2, rejected before ever reaching Postgres):
  Postgres strictly ahead (already revoked; the legacy snapshot predates it) is a benign
  WARNING-logged no-op, keeping Postgres's revoked state; **legacy strictly ahead, or both
  revoked but disagreeing on `revocation_reason`/`revoked_at`, fails the boot closed** — the
  kickoff's explicit instruction, verbatim: *"revoked-in-legacy/active-in-PG fails closed, never
  un-revoke."*
- **`ca_crl_versions`:** `version` is the natural conflict key. Byte-identical `der` at the same
  version is a benign no-op (the same CRL, backfilled twice); a DIFFERENT `der` under the SAME
  version is an RFC 5280 crlNumber fork and fails the boot closed — never silently pick a side.
- Every legacy `status` value is validated against the known enum set BEFORE it can reach
  Postgres (mirrors `LicenseStore`'s precedent for the identical class of exposure).
- Legacy files are read READ-ONLY and never deleted/moved — retained for the ADR-0009
  one-release rollback window.

### Observability

Three counters cover this store's failure/security-relevant surfaces, all boot-pre-seeded to 0 so
`increase(...) > 0` catches even the first occurrence rather than the series being entirely
absent from `/metrics` until it first fires: `yuzu_server_ca_crl_publish_failures_total`,
`yuzu_server_ca_reissue_blocked_total{reason="revoked_identity"}` (a revoked identity attempting
to re-provision — the control working as intended, not a failure, but worth an operator's
attention), and `yuzu_server_ca_revocation_sweep_read_failures_total`. A dedicated `yuzu-pki`
Prometheus alert group (`docs/prometheus/yuzu-alerts.yml`) covers all three
(`YuzuCaCrlPublishFailing`, `YuzuCaRevocationSweepReadFailing`, `YuzuCaReissueBlocked`). The
bootstrap advisory lock's connection-pool floor (effectively 2 even at the smallest deployment
size — the outer critical-section lease and its own nested per-call leases share one pool) is
documented in `server-admin.md`'s "Connection-pool sizing" section.

### `/readyz` / `/healthz`

Unchanged wiring — `has_root()` (now the fail-soft convenience, not the B-2 gate) already feeds
the existing `/readyz` `ca_root` signal (`server.cpp`); `is_open()` already joins the standard
store conjunction. No new wiring needed; the existing signal now correctly reflects a genuine
Postgres read failure as "unhealthy" rather than the pre-migration file-open check.

### Upgrade-test coverage — known gap, not unique to this store

`scripts/test/test-upgrade-stack.sh` carries exactly one store-specific data-survival assertion
(the original ADR-0009 generic-inventory pilot, `git log` shows no other touch to this file or
`test-fixtures-verify.sh`). None of the sibling Wave 2/3 migrations that followed it — LicenseStore
(ADR-0048), DeploymentStore, SoftwareDeploymentStore (ADR-0051) — added their own dedicated
previous-release-SQLite → new-release-Postgres assertion either; each relies on the harness's
generic `fixtures-verify` pass (asserts overall server health/migration success post-upgrade, not
per-store content). This migration follows that same precedent rather than being the first to
diverge from it: CA issued-cert + CRL history backfill is exercised by `test_ca_store.cpp`'s
dedicated `migrate_from_sqlite` suite (real legacy-schema fixtures, fingerprint verification,
idempotent-rerun) but not by the end-to-end upgrade harness. Closing this gap — for CaStore and
its siblings alike — is tracked as a follow-up on `docs/postgres-migration-ladder.md`, not solved
here.

## Considered and rejected

- **Folding `has_root()` entirely into `get_root()` and updating every call site to the typed
  form.** Rejected as unnecessary churn: the two remaining `has_root()` callers (a background
  sweep tick, `/readyz`) are demonstrably safe with a degraded-collapses-to-false read, and
  forcing them onto the richer type would add call-site verbosity with no behavioral benefit.
  Keeping `has_root()` as a documented, narrow convenience — with an explicit doc-comment warning
  against using it for a security-relevant gate — was judged clearer than either extreme
  (blanket-typed everywhere, or blanket-bool everywhere). That doc-comment warning existed from
  this migration's first commit; it just did not stop the author from missing one of its own
  call sites (see "Adversarial review" below) — a warning comment narrows the class of mistake, it
  does not substitute for checking every call site against it.
- **Solving cross-instance CRL numbering (auto-retry-on-conflict) as part of this migration.**
  (Since delivered by HA WS-6 slice 6.1 with a table lock rather than a retry loop — see "Update
  (2026-09-23)" above.) Rejected as scope creep beyond "migrate the persistence layer" — it is a pre-existing, already-
  tracked (#1240 UP-4) limitation this migration does not worsen (a collision was always refused
  loudly, never silently), and building the retry loop correctly requires re-running the CA-key-
  load-and-sign step, which crosses into `server.cpp`'s signing orchestration, not this store.
- **A single shared `kCaDuplicateSerialPrefix`/`kCaDbErrorPrefix` reused from another store's
  constants.** Rejected per the established Wave 2/3 precedent (ADR-0048's "Considered and
  rejected"): each store's error-prefix constants stay local so a future rename of one cannot
  silently affect another.

## Review History

This is a compact provenance record — what ran, what it found, what happened to it. Current
design truth lives in `## Decision` above, not here. Full structured findings (trigger/impact/
exposure/epistemic-status per this repo's derivation scheme, plus provenance and disposition) are
in the committed ledger: `governance.d/ca-store-postgres-migration.Hq3Wpm.jsonl` (53 findings,
15 review passes). Resource-ownership detail for the bootstrap-lock/first-boot-key custody
chain — a policy-floor artifact independent of this history, not process narrative — lives in its
own durable file: `docs/resource-ledgers/default-certs-bootstrap-lock.md`.

| # | Pass | Reviewers | Findings | What stood out |
|---|---|---|---|---|
| 1 | Adversarial review | Kimi K2.7 + Codex GPT-5.5 (external, independent, each compiling + running the real suite) | 1 HIGH fixed, 1 MEDIUM fixed, 1 LOW deferred (pre-existing) | Both models independently found the boot-time `has_root()`/`get_root()` regression before cross-examining each other — the strongest finding class this process produces |
| 2 | Gate 3 (domain-triggered) | architect, cpp-expert, cpp-safety, quality-engineer | 1 HIGH fixed, 2 SHOULD fixed, 3 deferred (bounded) | The unscoped inventory-purge race — a distinct first-boot defect the adversarial round missed |
| 3 | Gate 4 | happy-path, unhappy-path, consistency-auditor | 2 HIGH fixed, 1 SHOULD documented, 1 NICE deferred | UP-1 (sweep fail-closed-amplification, a false compliance record); UP-2 (a crash-recovery gap Gate 3's fix widened — superseded by pass 4) |
| 4 | Gate 8, round 1 | security-guardian + unhappy-path | 2 HIGH fixed, 1 NICE fixed | Both independently found UP-2's own self-heal fix had a concurrency gap — a static ownership proof, not a claim/CAS |
| 5 | Gate 8, cpp-safety domain re-review | cpp-safety | 1 SHOULD documented, 2 NICE fixed | The bootstrap lock's own pool-size floor |
| 6 | Gate 8, narrow closure re-verify | security-guardian + unhappy-path (independent re-reads, not the diff) | 1 NICE fixed | Confirmed pass 4's findings CLOSED — only the reporting domain signs off its own finding |
| 7 | Gate 5/6 | chaos-injector, compliance-officer, sre, enterprise-readiness, docs-writer, architect | 1 HIGH fixed, 1 MEDIUM documented, 3 SHOULD fixed, 4 SHOULD deferred, 4 NICE (mixed) | C5-1: a fencing-token gap in pass 4's own lock fix — lock-holding *connection* could die without the *process* dying |
| 8 | cpp-safety + security-guardian re-review of C5-1 fix | cpp-safety, security-guardian | 2 policy floors fixed, 1 NICE deferred (pre-existing) | A `const_cast`-then-write UB (cpp-safety's enumerated floor) + a missing Resource Ledger |
| 9 | cpp-expert gap-fill | cpp-expert | 3 NICE fixed | First review of the fix-round commits — routed-concerns' trigger is unconditional on any C++ change, this coverage cell had been empty |
| 10 | Post-governance follow-up (operator-directed) | claude, self-found | 1 SHOULD fixed | Two more metrics with CAPG-022's missing-boot-seed gap, same code region |
| 11 | UP-3 build (operator-directed) | claude, self-found | 1 HIGH/BLOCKING fixed (pre-existing) | The key-clobbering race: 7/8 pre-fix repro runs red, 0/15 post-fix |
| 12 | cpp-safety + security-guardian re-review of UP-3 fix | cpp-safety, security-guardian | 1 SHOULD, 1 policy floor fixed, 1 MEDIUM documented | Restructuring this round deleted the committed Resource Ledger with no replacement — floor, caught pre-push |
| 13 | cpp-safety closure re-verify | cpp-safety | 2 SHOULD fixed | Retry-guard presence-vs-count masking risk; unspecified-on-false output-parameter contract |
| 14 | Operator re-derivation, routed-concern catch-up | security-guardian, cpp-expert, docs-writer, cpp-safety | 1 SHOULD, 2 NICE fixed, 1 INFO deferred | Pass 13 itself had gone unrecorded — the gap this section exists to close |
| 15 | Re-verify of #3475's CI-flake fix (routed-concern) | cpp-safety | 1 NICE fixed | "each racer's" overstated it — one hits a primed pool connection |

**Notable process findings, not product findings.** Three overclaims caught and retracted
**before** being used as sign-off evidence — compliance-officer evaluated this as evidence of a
sound review process: (1) a regression test cited as closure for pass 4 didn't reliably reproduce
the pre-fix corruption (60 runs in a throwaway worktree; reframed onto the lock's ordering proof);
(2) a log line claimed "this instance provably minted it" after the nearby comment had already
been corrected away from that claim; (3) a Gate 8 finding asserted `upgrading.md` describes
multi-replica HA as supported, contradicting this ADR's own Decision section.

**Post-governance follow-up (operator-directed).** Two items sre's Gate 6 pass deferred (CA
metrics alert rules, the bootstrap lock's pool-size floor in the capacity doc) were fixed rather
than filed as issues — see "Observability" above.

**UP-3 (self-heal without a restart) and a pre-existing defect it surfaced.**
Consistency-auditor's Gate 4 pass deferred UP-3 as a larger, separately-scoped change; built here
on operator request. A losing racer now polls the shared cert directory for the winner's complete
set for up to 15s before falling back to the original refuse-and-restart behavior (see "Self-heal
and the bootstrap advisory lock" above). Building it surfaced an independent, pre-existing defect:
every first-boot candidate wrote its CA private key speculatively to the shared well-known
`default-ca.key` path *before* racing `try_insert_root`'s CAS, so whichever candidate's write
landed last silently detached the established root from its real private key regardless of which
candidate won — permanently defeating every future self-heal attempt for that root. Verified
empirically: a 6-racer test against one shared `TempDir` reproduced this on 7 of 8 runs before the
fix, 0 of 15 after. Fixed: the CA key is now written to disk only after a candidate is confirmed
the CAS's sole winner; `key_ref` itself is computed beforehand (a pure path calculation, no I/O).
Recorded as CAPG-043, pass 11, HIGH/BLOCKING (I1+I2, E4+E5), fixed.

**Pass 12 — cpp-safety + security-guardian domain re-review of this fix (2026-08-21).** One SHOULD
fixed (the poll loop now cross-checks the fingerprint of what it just validated, true by
construction but unasserted). One BLOCKING policy-floor fixed — this round's ADR restructuring had
deleted the bootstrap-lock chain's committed Resource Ledger with no replacement; moved to
`docs/resource-ledgers/default-certs-bootstrap-lock.md`, extended with this pass's own resource.
One MEDIUM documented, not fixed (sibling-refusal window; see that file). Findings:
`governance.d/ca-store-postgres-migration.Hq3Wpm.jsonl` pass 12.

**Pass 13 — cpp-safety closure re-verify.** Two SHOULD fixed: the racing-boot test's mixed-failure
retry guard checked presence, not count, of the known CAPG-042 refusal log line (could mask a
coincidental unrelated failure); the fingerprint-mismatch branch could leave `out` populated with
a validated-but-wrong-root set on the poll-timeout path — unreachable today, reset defensively and
documented anyway.

**Pass 14 — routed-concern catch-up, prompted by an operator re-derivation** ("has necessary
governance been run?"). `default_certs.{hpp,cpp}` unconditionally triggers security-guardian/
cpp-safety/docs-writer, and cpp-expert on any C++ change — neither pass 12's nor 13's fix commit
had run all four. All four PASS; docs-writer found pass 13 itself had gone unrecorded, fixed above.

**Self-caught, not a review finding: the new UP-3 test was itself scheduling-dependent.** A
subsequent full 10-shard suite run hit a legitimate, non-buggy scheduling outcome the test's
log-evidence assertions weren't tolerant of — all six racers' `get_root()` checks landed after
the winner had already committed, so all six correctly took the pre-existing UP-2 path and none
exercised this fix's new branch, failing `REQUIRE(logs.find("lost the first-boot CA-root
race")...)`. Not weakened (a soft check trades "sometimes red for a good reason" for "always
green regardless of whether it verifies anything," worse than an occasional red); instead
wrapped in a bounded retry of the whole scenario (fresh directory and store each attempt, up to 15
as of PR #3475's CI-flake fix, widened from 5), mirroring `test_mcp_stream_bridge.cpp`'s `#3357`
"quiesce before the experiment" shape — exceeding the bound is still a hard `REQUIRE` failure,
never a silent pass. A `std::latch` start-barrier was tried alongside the widened bound and
reverted — measured WORSE locally (13/15 failures): `PgPool` connects lazily, so a racer's real
work happens well after any barrier releases (pass 15 re-verify, table below).

## Consequences

- Every CA read/write now surfaces a genuine database error to its REST/MCP/dashboard caller as a
  503/`kInternalError`/error-panel instead of a silently-empty/-false SQLite-mutex-guarded result,
  EXCEPT `is_revoked()`, which deliberately keeps its bool/fail-closed-to-`true` shape by design
  (see above) — this is a live behavioral change for every already-wired CA surface, unlike
  `LicenseStore`'s dormant-store precedent.
- The first-boot CA-root race is now handled correctly for the first time — under SQLite it was
  structurally impossible (each instance had its own file), so there was never a "correct"
  behavior to preserve; this migration is establishing new, tested behavior, not porting existing
  behavior.
- `CaStore` moves from "SQLite, single-connection-mutex-serialized" to "Postgres, pool-concurrent"
  — matches every other migrated store's concurrency model.
- The legacy `ca.db` is retained for one release (ADR-0009 rollback window), then removed per the
  standard cadence.
- `#1276`'s flake lead is narrowed (see "Write-path failure classification" above) but not closed
  — a genuine production serial collision remains believed-negligible given random 128-bit
  serials, and this migration adds the typed-retry infrastructure without asserting the flake's
  root cause is fully diagnosed.

## Update (2026-09-03) — `migrate_from_sqlite()` retired

**Supersedes the "retained for one release" sentence above.** ADR-0009's fresh-start-by-default
amendment (2026-08-25) establishes that no production Yuzu fleet has ever run a pre-Postgres
build of any store — the mandatory, three-table, fingerprint-verified backfill this ADR designed
was real, working code that never had real legacy data to protect.

`CaStore::migrate_from_sqlite()` and its private helpers/types (`LegacyRootRow`, `LegacyIssuedRow`,
`LegacyCrlRow`, `sha256_hex`, `append_field`, `canonicalize_legacy`, `sqlite_table_exists`,
`safe`, `kSourcelessFingerprint`) are removed (`chore/retire-migrate-from-sqlite-batch-a`,
tracking issue #3623). `sqlite_backfill_source` — whose entire purpose was the backfill
idempotency marker — is dropped via a version-bumped `{2, "DROP TABLE IF EXISTS
sqlite_backfill_source;"}` migration, appended after the already-shipped v1 rather than editing
it in place: this store IS constructed in production, so v1 has actually run against real
dev/UAT databases. `server.cpp`'s boot path now runs `legacy_sqlite_probe::warn_if_legacy_rows`
over `ca_root`/`ca_issued`/`ca_crl_versions` instead of the backfill — WARN-only (never
refuse-boot) on a real legacy row found, same posture as every other store in this retirement
batch; the issued-cert/CRL evidence-chain concern the original mandatory backfill protected
against a real installation never having existed to trigger it.

## Update (2026-10-20) — migration v5: the `/crypto` dashboard indexes, built in the migration

Migration v5 (ADR-0070 D13, PRs #6190/#6184) adds three indexes to `ca_issued` for the
Yuzu-issued certificate counts and their keyset-paged list:
`idx_ca_issued_active_not_after (not_after, serial_hex) INCLUDE (issued_at, status) WHERE status = 'active'`,
`idx_ca_issued_revoked_at (revoked_at, serial_hex) INCLUDE (revocation_reason) WHERE revoked_at > 0`
and `idx_ca_issued_issued_at_serial (issued_at, serial_hex) INCLUDE (revoked_at, revocation_reason)`.
No column, constraint or trigger changes; the v4 append-only trigger is untouched.

**ADR-0008 and the transactional build.** ADR-0008's Update (2026-06-22) requires the
non-transactional migration kind for an index added to an already-large table *during a live rolling
upgrade*, and that kind is not built (#4432). v5 is a plain `CREATE INDEX IF NOT EXISTS` inside the
migration transaction instead. This rests on the maintainer's decision recorded for
`SoftwareInventoryStore` v7 (review 5394641495, 2026-10-02, in `docs/postgres-migration-ladder.md`):
a rolling upgrade is not supported at this stage, so a new version's first replica migrates before
the others start, and the rule's condition does not arise. It is also small: `ca_issued` grows by
about one row per enrolment or renewal, and the three builds measured 1.3 s at 250,000 rows and 8.6
s at 1,000,000 rows of about 2 KB each (PostgreSQL 18, one development host). The build holds a
SHARE lock on `ca_issued`, which blocks issuance and revocation writes but not reads: `is_revoked()`
and CRL construction are unaffected. `statement_timeout` is lifted for the build with `SET LOCAL`
(the `SoftwareInventoryStore` v7 precedent), because a cancelled boot migration leaves the server
refusing to start; `lock_timeout` still bounds the wait for the lock at 30 s. A second replica
started during the build waits on the per-store advisory lock under the pool's 10 s `lock_timeout`,
refuses to start, and finds v5 applied on restart (`docs/user-manual/upgrading.md`). This exception
ends at the first of two events: rolling upgrades become supported (the premise above no longer
holds), or #4432 delivers the non-transactional kind. After either, a new index on `ca_issued` uses
the non-transactional kind. The no-rolling-upgrade decision is recorded only in a review
(5394641495) and the migration ladder; it should become a durable ADR statement when it is next
revisited.

**The count statement's target scale (ADR-0070, "The CaStore count method").** `issuance_stats`
reads only the rows each count can match: active-status rows not past the widest expired window,
rows revoked within the widest revoked window, rows issued within the issued window, and the
52-week series grouped by week. Its cost therefore follows **live and recent certificates, not
the table's history**, which is never pruned. It is designed for a CA whose live certificates
(about one per enrolled agent, gateway and server) number up to about one million, within the 5 s
`statement_timeout` both dashboard reads run under. Measured locally: 0.17 s at 250,000 rows,
0.64 s at 1,000,000 rows (305,000 active), 0.33 s at 2,000,000 rows spread over ten years
(183,000 active). With the v5 indexes every group is an index range scan (EXPLAIN, 1,000,000
rows); the live group is index-only once `status` is included. The statement must stay
unnamed (`exec_params`): a generic plan turns the live group into a whole-table scan.

## Update (2026-11-17): schema v6, the agent re-registration identity read (WP01)

`ca_store` migration v6 adds `idx_ca_issued_agent_subject` on `ca_issued (subject, not_after) WHERE
purpose = 'agent'`. It backs `CaStore::agent_leaf_state(agent_id)` (and `revoke_older_agent_leaves`),
which `Register` and the gateway `ProxyRegister` call before re-admitting an already-enrolled agent id
(`docs/pki-architecture.md` "Re-registration proof (WP01)"). The read is unauthenticated-hot, and
`ca_issued` is never pruned, so a table scan was not acceptable (measured on 200,000 rows: 0.057 ms
with the index, 113.7 ms without). Like v5 the build uses a plain, transactional `CREATE INDEX` that
blocks `ca_issued` writers while it runs, the same accepted exception, with the same `lock_timeout` and
`statement_timeout = 0`; the non-transactional kind this ADR names for later indexes is not available
until #4432 delivers it (still open at this date). In a fresh deployment the table is empty when v6 runs, so nothing blocks; an existing database is outside the Deployment contract (hard cutover).

Two behaviours of the store are part of the contract: a leaf the server revokes as `reenrolled` (the
older leaf of an agent that re-enrolled with a single-use token) is lifecycle bookkeeping, written only
by system code (`revoke_older_agent_leaves`, one statement that revokes only leaves OLDER than the new
one by `(issued_at, serial_hex)`, never a newer one, and only when the new leaf is itself active, so concurrent re-enrolments never revoke each other's fresh leaf), is skipped by `agent_leaf_state` and `sign_agent_csr`'s revoked-identity guard, and is
counted in the superseded revocation bucket, never in "other". The revoked set stays append-only. A
return to an earlier build is not a supported path; `reenrolled` revocations are append-only and are
never undone.

The supersede is best effort (#8254): there is no durable "owed" marker, so a crash between issuance
and the revoke leaves the older leaf valid until it expires; `issued_at` has one-second resolution,
so on a same-second tie whose caller serial is the lower one both leaves stay live until the next
re-enrolment (never zero); and no lock surrounds issuance, only the revoke. Review by 2027-03-01.
An operator-revoked leaf cannot be cleared (#8255): an old revoked leaf of an id that also holds a
newer live leaf blocks renewal and token re-enrolment of that id until it expires.

## Update (2026-12-06): ML-DSA-65 keys, enrollment packages, and row size (ADR-0074, ADR-0077)

> **→ 2026-12-08:** ML-DSA is deferred (decided by Nathan Dornbrook on 2026-12-08; ADR-0074, "Update (2026-12-08): ML-DSA deferred; classical certificates, ML-KEM key exchange"). The key-type and row-size statements below are read through "Update (2026-12-08)" at the end of this ADR; the enrollment-package, leaf-copy and retention decisions stand. The text is kept as written.

Text below marked as the governance review's of 2026-12-06, to be confirmed at the wave 0 sign-off, was confirmed by Nathan Dornbrook on 2026-12-06 (ADR-0074, update of 2026-12-06, item 19, which says what the confirmation covers); the marker stays as provenance. The retention bullet was added afterwards. Nathan Dornbrook signed it off as of commit `b4ebf3fb9a` (ADR-0074, update of 2026-12-06, item 27); the signed batches and the 13-month metadata delete it now also states are his decisions of 2026-12-06 (decision 135; items 24 and 25), recorded here as the design of those items.

On 2026-12-06 Nathan Dornbrook made ML-DSA-65 mandatory for every certificate on a Yuzu gRPC hop and for the CAs that issue them (ADR-0074, update of 2026-12-06). What that means for this store, decided here as a plan for the slices that carry it, not yet built:

- **No schema change is needed for the key type.** `ca_root.algo` already records the issuing key's algorithm, `key_ref` stays opaque, `KeyProvider` holds PEM whatever the algorithm, and an ML-DSA key's SPKI SHA-256 is still the issuer key id, so pins and `fingerprint_sha256` keep their meaning.
- **`publish_next_crl` keeps its contract;** only the signer's key type changes. Every signing site must pass no digest for an ML-DSA key (ADR-0074 D7's update), which is code, not schema.
- **Enrollment package certificates (ADR-0077) are `ca_issued` rows with their own `purpose`,** so the revoked set and the CRL cover them, and the agent-only reads (`agent_leaf_state`, the `purpose = 'agent'` partial index) never count them. The purpose value and any migration land with slice S6.
- **The server's durable copy of each agent leaf** (ADR-0074 D2's update) is new state. A Yuzu-issued leaf is already in `ca_issued.cert_pem`; a leaf the Yuzu CA did not issue is not. Where that copy lives (this schema or another store), its retention and its failover requirement (ADR-0074 D13) are decided in slice S6, under the PKI routed-concern row.
- **Rows grow about tenfold.** An ML-DSA-65 agent leaf is about 7.6 KB as PEM (about 5.6 KB as DER), against about 0.7 KB for P-256. With 24-hour leaves (ADR-0074 D6) and the 13-month evidence window (ADR-0074 D5), that is roughly 0.6 TB of `cert_pem` per 100,000 agents over the window (an estimate). Wave 2's sizing of `ca_issued` uses these sizes, and decides whether to store DER. Today nothing prunes `ca_issued`, so without a prune the growth is unbounded; the `ca_issued_keep_revoked` trigger refuses both DELETE and UPDATE of a revoked row, so a move to DER applies to new rows only and a prune keeps every revoked row, and any prune is a clock-guarded-retention pass. The lapsed-id refusal of ADR-0077 section 2 reads the enrollment record, not these rows, so a prune of expired leaves cannot reopen it (governance review of 2026-12-06, to be confirmed at the wave 0 sign-off). The write rate (about two leaves per agent per day, plus the leaf copy and WAL) is an input to the same decision.
- **Retention of `ca_issued` (decided by Nathan Dornbrook on 2026-12-06; a design statement, not yet built).**
  - **What is dropped.** For a row whose `status` is not `revoked`, `cert_pem` is cleared to the empty string (the column is `NOT NULL DEFAULT ''`) 90 days after the row's `not_after`. The pass selects only rows whose `cert_pem` is not already empty, so it never rewrites a cleared row. The row itself stays, with its metadata: serial, subject, SAN, purpose, `issued_at` and `not_after`, status, issuance provenance and issuer columns. The rule covers leaf rows of every purpose (agent, gateway, server, and the enrollment-package purpose of ADR-0077, whose value S6 decides); the root and the issuing intermediates' certificates are not in this table's pass and are kept as ADR-0074 D5 requires.
  - **What is never touched.** A revoked row: not its PEM, not any other column, and it is never deleted. The `ca_issued_keep_revoked` trigger already refuses UPDATE as well as DELETE of a revoked row; the pass's own statement also excludes revoked rows (`status <> 'revoked'` in the same `UPDATE` that clears the PEM), so it never relies on the trigger to refuse it, and a refused row never aborts a pass. The PEM pass deletes no row, and the metadata delete below never deletes a revoked one, so the revoked set stays append-only and the PKI routed-concern row's "a prune must never delete a revoked row" holds.
  - **A revoke racing the pass.** A revoke that commits first takes the row out of the pass's `WHERE` clause. A revoke after the PEM was cleared still works, by serial: `is_revoked()`, `publish_next_crl` and the revoked set read the serial and status, never the PEM. Such a revoked row keeps an empty `cert_pem` for good, which is acceptable for a certificate already 90 days past its notAfter.
  - **What still works.** 90 days is longer than the 30-day renewal window of ADR-0074 D6, and the renewal class presents the leaf itself. The lapsed-id refusal of ADR-0077 section 2 reads the enrollment record, not these rows. `agent_leaf_state` reads the metadata columns, not the PEM. One existing reader does parse the PEM of revoked rows: the same-key sibling check in `default_certs.cpp` (`pki::issuer_key_id(r.cert_pem)` over `list_revoked()`), which would silently miss a row revoked after its PEM was cleared; the slice that builds the pass first moves that check onto the kept key or certificate record (whichever form is chosen below), falling back to the kept PEM where the record lacks it (a row revoked before the backfill); never onto the `issuer_key_id` column, which holds the issuing CA's key id, not the leaf's.
  - **What D5's 13-month window needs (derived from D5 by the governance review of 2026-12-06; Nathan Dornbrook may instead amend D5).** D5 keeps, for 13 months, the signing certificate's `ca_issued` record of every kept result and receipt, so that the signature can still be checked. Once the PEM is gone the record holds no public key, so, to keep D5's rule under the 90-day drop, the slice that builds the pass adds two metadata columns written at issuance and never cleared by it, and the pass does not merge without them (an entry condition of that slice): the certificate's SHA-256 fingerprint and its subject public key (an ML-DSA-65 public key is about 1.9 KB, against about 7.6 KB of PEM). With them a receipt's signature still verifies against the stored key; what is lost after 90 days is the certificate itself, so the CA's own signature over it can no longer be re-checked from the row, and an operator can no longer produce the exact certificate. For rows issued before the columns exist, a backfill computes both from the PEM and completes before the pass first runs (a row revoked before the backfill has neither column, so D5's verifier falls back to its kept PEM); it skips revoked rows, as the trigger requires of any backfill, and a revoked row keeps its PEM, so nothing is lost for it. **What this weakens, and how it is closed (decided by Nathan Dornbrook on 2026-12-06, decision 135):** while the PEM is kept, swapping a signing key in the record needs the CA's key, because the certificate carries the CA's signature; once only the fingerprint and public key remain, the binding of key to identity would rest on the database alone. The owner chose a CA-signed record, made as the signed daily issuance batch below, over keeping DER for 13 months or carrying the certificate with each result; the PEM pass does not merge before the batch job, and it clears only rows a signed batch lists.
  - **Signed daily issuance batches (decided by Nathan Dornbrook on 2026-12-06, decision 135; a design statement, not yet built).** The tamper evidence D5 needs once the PEM is gone is a CA-signed record, made as a daily batch. Once a day the CA signs one list of every certificate it issued that day (UTC, by `issued_at` on the database clock), plus any earlier row still unlisted. Each entry holds the serial, the certificate's SHA-256 fingerprint, the SHA-256 of its subject public key, the `agent_id` (empty for a non-agent purpose), the purpose, and the notBefore and notAfter. **Every entry is taken from the certificate, never from the row's columns:** the job parses the row's PEM, verifies the CA's signature on it up to the kept root, and computes each field from the certificate; a row whose PEM does not verify, or whose stored fingerprint or public key disagrees with its certificate, is not listed, is counted and logged, and keeps its PEM. So a database writer who inserts or alters a row before its batch is built cannot get anything CA-signed that the CA did not already sign in the certificate itself, and the backfill attests the certificates as found, verified the same way. Each batch also carries a sequence number (`UNIQUE`) and the SHA-256 of the previous batch's stored bytes, read in the same fenced transaction as the insert so two builds cannot fork the chain; the batches form one chain, and the prune leaves a tombstone per pruned batch (sequence number, day, hash, `max_not_after`, pruned-at), kept for good (it carries no `agent_id`; about one row a day, which the prune never removes and its cap does not count), so a verifier treats a tombstoned hole as expected only if the tombstone's `pruned_at` is past both its `max_not_after` plus the retention horizon and the latest `ca_issued_hold` hold-until it records, no live non-revoked row still names its day as `batch_day`, and its hash matches the batch-built audit row for that sequence number while that row is within the audit log's retention, and the exported copy (the authoritative long-term record) after it, and a hole without a tombstone, or a tombstone that fails any of those, as tampering; tombstones go to D5's export with the chain head (for the newest batches, up to the last exported chain head; a deletion after it shows as a sequence step back against that head at the next export, and as batch age on the alert below); each prune's audit row names the sequence range it pruned.
    - *Signature.* The CA signs the batch through a delegated batch signer, as OCSP does: a certificate issued by the issuing intermediate to a key held under `KeyProvider`, carrying a Yuzu-specific extended key usage for batch signing and no other, so the intermediate keeps its keyCertSign and cRLSign usage only and no verifier needs purpose checks turned off. The batch is a CMS SignedData with a Yuzu-specific content type, so it can never be parsed as a certificate or a CRL, and it carries the batch signer's certificate. **A verifier accepts a batch only if its signer certificate carries that extended key usage and was issued by one of Yuzu's issuing intermediates as kept for that period (the direct-issuer set, or the kept rotated set); it refuses every other signer, an agent, bootstrap, gateway or server leaf above all, since every installer and agent holds a key that chains to the root.** Signer and intermediate validity are judged at the batch's signing time, since both may have expired when a 13-month-old batch is checked. A CMS signing time is the signer's own claim, so batch signer certificates are issued only by a dedicated path (`sign_agent_csr` and the package path never emit the batch extended key usage), are short-lived (about 90 days), rotated under ADR-0074 D4's intermediate rotation rules, and kept, and a verifier checks a batch signer against its intermediate's CRL; a batch's signing time is trusted only where the batch sits in the chain at or before an exported chain head; if a batch signer's key is compromised and its certificate revoked, a batch it signed is trusted only where an export made before the compromise recorded a chain head at or past that batch's sequence number. The signed content also carries the batch's day and sequence number, which the verifier checks against the stored `day` and the row's `batch_day`, so a batch cannot be replayed into another day's slot.
    - *When.* The batch for a day is built one hour after the day ends, so a transaction that commits late still falls inside it. A row that is still missing is listed in the next day's batch, under its own `issued_at`; on its first run the job backfills, as one batch per `issued_at` day in the same shape, oldest first and a capped number of days per tick, every row issued before it existed whose PEM is still kept (a row whose PEM is already gone cannot be fingerprinted and is never cleared by the pass anyway). Each listed non-revoked row records the day of its batch (a `batch_day` metadata column, written by the batch job in the same transaction that stores the batch, and never cleared). That write carries `status <> 'revoked'` in its own statement, so a certificate revoked between issue and the build is still listed but gets no `batch_day`, and the trigger never aborts a batch; such a row keeps its PEM, which its verifier uses. The 90-day PEM pass clears only rows that a stored, signed batch lists, and only once that batch is at or before the last exported chain head: the export job, which the server schedules at least weekly, writes a `ca_export_head` row (sequence number, hash, exported-at, the destination's acknowledgement) only after the export is acknowledged, and the pass reads that row, declining with `no_external_head` otherwise. An unexported audit row never satisfies this gate. The row records the digest the destination returned, which the pass checks against the batch. The gate guards against a lagging export, not against a database writer: one who forged the row would only let the PEM pass clear rows whose batches are already signed, and the exported copies an auditor checks would still show the gap. There is no default destination: until one is configured the PEM pass declines and the head-age ticket fires, so an install configures it before enabling the pass; the never-configured case has its own `promtool` test in `tests/prometheus/yuzu-alerts.test.yml`. `yuzu_ca_export_head_age_seconds` tickets above 45 days, well before the 90-day PEM drop could be held up. An unlisted row keeps its PEM and is counted, so a missed or failed batch costs storage, never evidence.
    - *Who builds it.* One replica builds it: a `FencedLeaderOnly` job, classified through `background_job_class()` in `background_jobs.hpp` (no second list), whose write is `INSERT ... ON CONFLICT (day) DO NOTHING` carrying the leader epoch fence (`epoch_fence_sql()`), so a deposed leader's late write is refused and a day is stored once. Signatures are not deterministic, so the export always copies the bytes read back from the stored row, never a fresh signature. A signing failure retries. The two retention passes (the PEM clear and the metadata delete) and the batch prune are `FencedLeaderOnly` too, each also under its clock-guard advisory lock. A day with no issuance gets an empty signed batch, so a missing day is visible as a gap.
    - *Where it is kept.* Each batch is kept in a CA-schema table, `ca_issuance_batch` (day, content, signature, and `max_not_after`, the latest notAfter it lists, written with it and never rewritten). It is also written, as the same signed bytes, to D5's evidence export, so a copy exists outside the database. For each kept result or receipt, D5's export also carries the signer's public key and certificate chain (the leaf while its PEM is kept, else its stored public key, plus the issuing intermediate's certificate), and each export states the head of the batch chain (sequence number and hash) at export time, so a verifier outside the database needs nothing from it. Neither `ca_issued` nor its retention passes write that table. Batches are append-only: a migration may add a column, but no path rewrites a stored batch.
    - *How long.* Each batch is kept until the retention horizon below after its `max_not_after`, and never while a non-revoked row it lists still exists. That is at least D5's 13-month window, and for a package's year-long certificate about 26 months after issue. The prune is a clock-guarded-retention pass of its own, with the same seven parts as the metadata delete below (its implausibility bound longer than a package's year plus the horizon, and its cap covering the first prune). In D5's export the batch copies follow the export's own retention, which is at least the same.
    - *How verification works.* D5's verifier looks up the signing certificate's row by serial and finds its batch by `batch_day`. It checks the batch under the signer rule above (the batch extended key usage, issued by a kept issuing intermediate, not revoked), its signed day and sequence number against `day` and the row's `batch_day`, and its place in the chain (tombstones included). It then checks that the row's stored public key hashes to the listed public-key hash, and that the row's serial, `agent_id`, purpose and validity match the entry. Only then does it check the kept result's signature with that key. A mismatch, a missing batch or a bad signature fails the check and is reported, never treated as verified. A revoked row, which keeps its PEM for good and may carry no `batch_day`, is verified from its kept certificate instead, so a missing or pruned batch is not a failure for it. Outside the database, an auditor can do the same from the export's batches, the root certificate, and the result or receipt with its signer's public key or certificate.
    - *Observability (`docs/observability-conventions.md`).* `yuzu_ca_issuance_batch_last_success_timestamp_seconds`, `yuzu_ca_issuance_batch_failures_total`, `yuzu_ca_issued_unlisted_rows` (rows past 90 days whose PEM is kept because no batch lists them), `yuzu_ca_issued_pem_cleared_total`, `yuzu_ca_issued_rows_deleted_total`, `yuzu_ca_issued_holds`, `yuzu_ca_results_outside_d5_horizon_total`, `yuzu_ca_export_head_age_seconds` (ticket above 45 days; before the first acknowledged export it reports the age since the PEM pass first became eligible, so it grows and fires rather than being absent), `yuzu_ca_hold_replays_total`, `yuzu_ca_export_configured` (0 until a destination is configured and acknowledged once), and each pass's decline counter by reason (`no_external_head` among them); the outside-horizon count has no alert, being the stated edge, not a fault. One alert, modelled on `YuzuCaCrlPublishFailing`, fires when the last successful batch is older than about three days, with a long `for:`, as a ticket, not a page: the cost is storage and unsigned evidence that the next good run signs, not an outage. A second ticket alert fires when `yuzu_ca_issued_unlisted_rows` stays above zero for more than two days, with the verification-mismatch count (a possible tamper signal) kept apart from signing failures (operational); a `yuzu_ca_batch_signer_not_after_timestamp_seconds` gauge tickets 30 days before the batch signer expires. Its cases ship in `tests/prometheus/yuzu-alerts.test.yml`. The batch signer is rotated with an overlap, and every past signer certificate is kept for verification as the intermediates are; `ca_issuance_batch` and its tombstones are in the CA backup set, and a restore older than the newest exported chain head is detectable against that head. Each batch built and each batch pruned is an audit row (day, sequence number, entry count, and the batch's SHA-256), so the audit log, with its own retention and export, is a continuous record of chain heads independent of `ca_issuance_batch`; the export runs at least weekly on the server's own schedule, and the batch-built audit row is written in the same transaction as the batch (one pool, the same section 3 owner), so a batch never exists without its record; so the evidence of the evidence is itself kept; the slice carries an `sre` review.
    - *What it protects.* A database writer who substitutes a public key or edits a row can no longer make forged evidence verify without the CA's key. Deleting a whole batch shows as a hole without a valid tombstone, both in the database and in the export, up to the last exported or audited chain head; past that head the batch-age alert and the next export catch it.
  - **Metadata rows are deleted 13 months plus a 30-day margin after notAfter (decided by Nathan Dornbrook on 2026-12-06, decision 135).** A row whose `status` is not `revoked` is deleted once the retention horizon has passed since its `not_after`. The horizon is defined once, for this pass and the batch prune: `INTERVAL '13 months' + INTERVAL '30 days'`, the owner's 13 months plus a 30-day margin. D5's window runs 13 months from the kept result or receipt; a certificate signs results only while it is valid (past its notAfter an agent reaches only the renewal class, which carries no results), and the server records a result in the session that delivers it, so the last D5 expiry for a certificate falls before its notAfter plus 13 months, and the margin covers clock skew, month arithmetic, a late tick and a capped backlog. Late delivery never shortens D5's window. Each kept result records its signing certificate's serial and notAfter from the result's own signature, never from the delivering session's certificate. When a result arrives after that notAfter (an agent's outbox redelivering it after a renewal or a long absence), the server writes or extends a hold for that serial in `ca_issued_hold` (serial and hold-until only, no `agent_id`; one row per serial), but only for a result whose signature verifies against that serial's kept key, whose signing time is at or before the serial's notAfter, and only on the first receipt of that result id (a replay is deduplicated, counted and logged). Hold-until = `LEAST(GREATEST(existing, now() + the retention horizon), not_after + 2 × the retention horizon)` on the database clock: never moved earlier, and never past notAfter plus twice the horizon, by construction. The signing time is the signer's own claim, so the hold's bound rests on that cap and the first-receipt rule, never on the claimed time; and when the existing hold-until already equals or exceeds what a result would write, the server skips the signature check and the write, so each serial costs at most one verification once its cap is reached (`yuzu_ca_hold_verifications_total`, by outcome: verified, skipped, refused). The response store and the CA schema share one pool, so this runs through one ADR-0012 section 3 query owner, in the transaction that keeps the result, after locking the signing row, and the batch row that lists it, with `SELECT ... FOR KEY SHARE`; the hold has no foreign key, the locks are the guard. If the row is already gone (the agent was offline past the retention horizon), no hold is written: the result is stored marked as outside D5's verification horizon, counted (`yuzu_ca_results_outside_d5_horizon_total`) and logged, and never presented as verified evidence. The metadata delete and the batch prune each run in two statements in one transaction: first a locking read of their capped candidates (`SELECT ... FOR UPDATE SKIP LOCKED`), then the delete of those rows with `NOT EXISTS` a hold whose hold-until is past `now()`. Under read committed the second statement's snapshot sees every hold committed before the lock was taken, and no hold can commit on a locked row after it, so a committed hold always keeps its row and batch; a hold writer blocked behind the delete finds the row gone and takes the post-horizon path above, which is right, since the row was past the horizon with no live hold. A row skipped because it is locked waits for the next pass and is no anomaly; held rows use none of the cap, and a held backlog trips neither the would-wipe nor the anomaly counters. One live hold pins its whole batch (about 200,000 entries at 100,000 agents) until it lapses, a cost bounded by the hold dates. A result arriving later than the horizon after its signer's notAfter finds the row gone, or gets no extension past the cap, so its tail of D5's window is not verifiable; that edge needs an agent offline for over 14 months and is stated in ADR-0074 D5. The batch prune records in each tombstone the latest hold-until it saw for any serial the batch listed; lapsed holds are then deleted by the metadata delete pass, under its clock guard, once hold-until plus the margin has passed. The hold table is in the CA backup set, and a `yuzu_ca_issued_holds` gauge counts live holds. The slice's acceptance tests use a month-end notAfter (31 January): a result signed at notAfter minus one second still verifies 13 months after it was kept, both when delivered at once and when delivered 60 days later; a hold whose commit is interleaved between the delete's first and second statements keeps the row; and a result arriving after its row is gone is marked and counted, never verified. The statement excludes revoked rows (`status <> 'revoked'` in the `DELETE` itself), and the `ca_issued_keep_revoked` trigger refuses it anyway, so a revoked row is never deleted and the revoked set stays append-only (the PKI routed-concern row). This is the retention statement for `agent_id` in non-revoked metadata rows: 13 months plus a 30-day margin (the retention horizon) after notAfter, or later while a hold extends it (a result that arrived late). A revoked row keeps its `agent_id` for good, a residual bounded by the revocation rate. The batches above hold `agent_id` until their own end, about 26 months after issue, or longer while a hold is live (the list below). Where `agent_id` is kept, and until when: a non-revoked `ca_issued` row, until the later of the horizon after its notAfter and any live hold on it (a hold lasts at most about notAfter plus twice the horizon); a revoked row, for good, because the revoked set is append-only (the PKI routed concern: deleting or rewriting a revoked row un-revokes the certificate), an accepted residual (ADR-0074, Accepted risks, update of 2026-12-06); a signed batch, until the later of the horizon after its `max_not_after` and any live hold on a serial it lists (about 26 months after issue, or longer while a hold is live); D5's export copies, until the export's own retention, which wave 2 states with an upper bound no longer than the batches'; audit rows, under the audit log's retention. An erasure request for an agent's `agent_id` is answered by these ends: the records are security and control evidence kept for a stated period, not deleted early. A deleted row's serial is not reused: serials are random, and issuance refuses a serial already present. Every reader that a deleted row could affect sees only certificates already past the retention horizon after expiry: `agent_leaf_state` reads an id's newest leaf, the lapsed-id refusal reads the enrollment record, and `is_revoked()` and the CRL read revoked rows, which are never deleted. The delete is the only irreversible pass here, so its clock guard is stated now, not deferred: it uses the shared `pg::run_clock_guarded_prune`, never a hand copy; reads Postgres `now()` in SQL; keeps its anchor and anomaly state in a `retention_meta` row under `pg_try_advisory_xact_lock`; DECLINES on a missing anchor (part 6), since a row is not regenerable; refuses a cutoff that would delete more than its would-wipe bound of the non-revoked rows; uses an implausibility bound longer than the longest leaf lifetime (a package's year) plus the horizon; and caps each pass above the steady-state rate (about two rows per agent per day, about 200,000 a day per 100,000 agents) with a stated drain margin for a burst such as a mass re-enrollment. The slice that builds it records the numbers in that document's adoption register.
  - **The pass is clock-guarded.** Its cutoff is a wall clock (`now - 90 days` against `not_after`), and it destroys data that cannot be regenerated, so it follows `docs/clock-guarded-retention.md` although it is an `UPDATE`, not a `DELETE`: the failure it guards against, a wrong clock clearing everything at once, is the same. It reads the database clock; each pass records how many PEMs it cleared and each decline, as a metric and a log line (no audit row per certificate: the pass clears a copy, it does not change a certificate's standing); the cap is set above the steady-state rate of rows becoming eligible (about two per agent per day), with a stated margin, so a backlog drains rather than grows; its anchor and its anomaly state are shared rows under an ADR-0012 advisory lock, since several replicas run; every accepted pass is capped; a missing anchor declines, as `audit_store` does, because the PEM is not regenerable; and the would-wipe probe, its per-store implausibility bound (longer than the longest leaf lifetime, a package's year, plus the 90 days) and the cap's numbers are decided and recorded in that document's adoption register by the slice that builds it.
  - **Size.** At steady state about 91 days of PEM per agent leaf stream (24-hour leaves renewed twice a day): roughly 1.4 MB per agent, about 140 GB per 100,000 agents (an estimate), in place of the 0.6 TB over 13 months above. A revoked row keeps its PEM for good, a growth bounded by the revocation rate. The metadata rows, with the columns above about 2.3 KB each, are kept for 13 months plus a 30-day margin (the retention horizon) after notAfter and then deleted. That is about 14 months of rows at steady state, roughly 205 GB per 100,000 agents (an estimate), plus revoked rows for good. The signed batches are about 200 bytes per certificate, roughly 40 MB per 100,000 agents per day; since any day that lists a year-long package certificate is kept about 26 months, steady state is about 30 GB per 100,000 agents (an estimate). DER for new rows is still open (ADR-0074, update of 2026-12-06, Open points). The rows carry `agent_id` in the subject and SAN, which ADR-0074 (TLS version, item (2)) treats as personal data whose every store states its retention: that statement is the retention-horizon delete above.

## Update (2026-12-08): ML-DSA deferred; the CA keeps its classical algorithm (ADR-0074)

On 2026-12-08 Nathan Dornbrook dropped ML-DSA from the mandate until Microsoft supports it more widely, and kept ML-KEM (ADR-0074, "Update (2026-12-08): ML-DSA deferred; classical certificates, ML-KEM key exchange"). For this store:

- **The CA keeps the algorithm it issues with today.** The root, and the issuing intermediate of ADR-0074 D4 (P-384 as currently specified, pending the open point on its curve in ADR-0074's update of 2026-12-08), are ECDSA P-384 keys *(→ 2026-12-08, later: the intermediate's curve is decided, P-384; the P-256 intermediate is withdrawn; ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness")* (`ca_root.algo` = `EcP384` today, for the one CA record; the separate intermediate record that ADR-0074 D4's re-opened `ca_root` rule adds in wave 1 records its own `algo`), signing certificates and CRLs with ECDSA and SHA-384; every leaf is an ECDSA P-256 key *(→ 2026-12-08, later: agent leaves move to ECDSA P-384, pending a handshake-CPU measurement; ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness")* *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "After the measurement (2026-12-09)" below)* *(→ 2026-12-09: the server's and the gateway's leaves move to P-384 too; "Update (2026-12-09)" below)*. `publish_next_crl` and the single-signer rule are unchanged.
- **Crypto-agility.** Nothing in this store may assume a signature algorithm, so ML-DSA can return without a schema redesign: `algo` stays free text recording an extensible key type (`KeyAlgo` in code), `key_ref` stays opaque, the fingerprint and public-key columns and the signed batch entries of the update of 2026-12-06 are algorithm-neutral (hashes, and a public key column sized for an ML-DSA-65 key of about 1.95 KB, not only a P-256 one of 91 bytes), and the signing digest is chosen by key type, never key size (ADR-0074 S1).
- **Row sizes, re-estimated (estimates; ADR-0074's update of 2026-12-08 gives the basis).** An agent leaf is about 0.7 to 0.8 KB as PEM (about 0.5 to 0.6 KB as DER), not about 7.6 KB. Per 100,000 agents: every leaf's PEM kept 13 months with no prune, about 55 to 65 GB in place of about 0.6 TB; under the decided retention, about 13 to 15 GB of PEM (90 days after notAfter) in place of about 140 GB, about 35 to 40 GB of metadata rows (13 months plus 30 days) in place of about 205 GB, and about 30 GB of signed batches, unchanged. DER for new rows is still open and now matters about ten times less. These are row payload only, excluding indexes, tuple and TOAST overhead, bloat and WAL.
- **Unchanged:** the enrollment-package purpose, the server's leaf copy, the 90-day PEM pass, the signed daily batches, the metadata delete, the holds, the clock guards and the revoked set's append-only rule, all as decided on 2026-12-06 and 2026-12-07.

## Update (2026-12-08, later): no P-256 Yuzu CA key; agent leaves move to P-384 (ADR-0074)

Later on 2026-12-08 Nathan Dornbrook decided how Yuzu responds to a reported elliptic-curve weakness. A weakness in elliptic-curve cryptography found by AI models was reported in a joint OpenAI and Anthropic statement of 2026-12-05. These are reported claims, not facts: which curves are affected has not been disclosed, no public practical break of P-256 or Curve25519 exists, Chrome reportedly intends to stop trusting P-256 certificate-authority keys from 2027-03-15, Mozilla is reportedly evaluating the same, and an NSA advisory reportedly urges a faster move to post-quantum cryptography (sources and the uncertainty: ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness"). For this store:

- **No Yuzu CA key is P-256.** The root and the issuing intermediate are ECDSA P-384; the open point on the intermediate's curve is closed and the P-256 intermediate is withdrawn. `publish_next_crl`, the single-signer rule and the CRL's ECDSA P-384 signature are unchanged. Whether a customer's root in subordinate mode may be P-256 is open (ADR-0074). *(→ 2026-12-09: closed: it may, with a startup warning; "Update (2026-12-09)" below)*
- **Agent leaves move from ECDSA P-256 to ECDSA P-384,** pending a handshake-CPU measurement on rocky9 (queued) *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "After the measurement (2026-12-09)" below)*; whether gateway, server and management-port leaves move too is open *(→ 2026-12-09: closed: they move too; "Update (2026-12-09)" below)*. `ca_issued` has no key-type column and none is added: a leaf's curve is read from its stored certificate, and from the public-key column (its SubjectPublicKeyInfo carries the curve's OID) once the update of 2026-12-06 adds it, so P-256 and P-384 leaves can coexist during the move. A P-384 leaf adds about 30 bytes per stored leaf as DER (about 40 as PEM) and per public-key column (estimated): a few per cent of the 2026-12-08 row sizes, which otherwise stand.
- **Crypto-agility is essential:** a weakness in a deployed curve must be answerable by configuration and re-issuance, never a schema change. The update above's agility rules stand, and the key types the store's tests cover include P-384 leaves.
- **ML-DSA stays deferred,** with a revisit trigger: any official confirmation that the weakness affects P-256 or P-384, or Microsoft shipping broad ML-DSA support. The public-key column stays sized for an ML-DSA-65 key.

## Update (2026-12-09): every Yuzu-issued leaf on a gRPC hop moves to P-384; a customer root may be P-256 (ADR-0074)

On 2026-12-09 Nathan Dornbrook decided the three points that ADR-0074's later update of 2026-12-08 left open for him (ADR-0074, "Update (2026-12-09): elliptic-curve follow-ups"). Nothing in it is shipped. For this store:

- **The server's and the gateway's own leaves move from ECDSA P-256 to ECDSA P-384 with the agent leaves,** subject to the same handshake-CPU measurement on rocky9 (queued). *(→ 2026-12-09, after the measurement: it ran, and the owner then confirmed the move; "After the measurement (2026-12-09)" below)* The schema does not change: a leaf's curve is still read from its stored certificate, and from the public-key column once the update of 2026-12-06 adds it, and the update above's size figure for a P-384 leaf (about 30 bytes more as DER) applies to these leaves too. They are a few rows per install (the default leaves are recorded in `ca_issued` today), so the storage figures stand.
- **A customer's root in subordinate mode may be an ECDSA P-256 key,** with a loud startup warning in the server's and the gateway's logs that names the curve and the reason. The warning is not implemented; ADR-0074 records it as an owed follow-up (#10047). "No Yuzu CA key is P-256" is a rule about the keys Yuzu generates: `ca_root.algo` records the type of the Yuzu issuing key and stays `EcP384`. The store keeps the customer's chain as PEM (`ca_root.chain_pem`) and records no key type for it, so the server's warning is to read the curve from that chain, and from the CA files the server is configured with, and no column is added. The gateway has no `ca_store`: its warning is to read its own trust files (ADR-0074 lists the trust sources).
- **`SecP384r1MLKEM1024` is not adopted until it has been measured** next to `X25519MLKEM768`; a key-exchange group does not touch this store. *(→ 2026-12-09, after the measurement: decided: not the default group; it stays a configurable choice; "After the measurement (2026-12-09)" below)*

**Later on 2026-12-09** the owner answered the points that ADR-0074's update of 2026-12-09 put to him (ADR-0074, "Update (2026-12-09, later): the follow-ups confirmed"). For this store: the browser-facing HTTPS leaf (`default-https`, recorded in `ca_issued` today like the other two default leaves) moves to ECDSA P-384 with the other two default leaves, and code-signing certificates are not covered (whether their key-type floor drops P-256 is a separate decision, still open). The P-256 allowance covers a customer's own intermediates as well as the customer's root; `ca_root.chain_pem` holds all of them, and the warning (#10047) is to fire once for each P-256 CA certificate in a configured trust source. No schema change follows from any of this.

**After the measurement (2026-12-09)** the owner confirmed the move of the leaves to ECDSA P-384, so the condition above is discharged (measured: +0.36 to +0.42 ms of gateway CPU per reconnect, 6 to 7%, on the kTLS listener with `X25519MLKEM768`), and decided that `SecP384r1MLKEM1024` is not the default group: `X25519MLKEM768` stays the default and the larger group stays a configurable choice. The 60-second reconnect budget was not demonstrated by that measurement and is open (ADR-0074, "Update (2026-12-09, after the measurement): P-384 leaves confirmed, the reconnect budget open"). For this store nothing changes: the leaf's curve is still read from its stored certificate, and a key-exchange group does not touch it.

**Later on 2026-12-09** Nathan Dornbrook decided what "a configurable choice" means (ADR-0074, "Update (2026-12-09, after the measurement, later): one sentence on the reconnect budget, and what a configured group means"): a client is to offer only its configured group, with no fallback to another, and a listener is to accept a configured list of groups, which by default holds `X25519MLKEM768` alone. Moving an install to another group is done listener first: the new group is added to the list of every listener the clients connect to, then every client of those listeners is configured for it, then, once none of them offers the old group, the old group is removed from the lists. A client configured for a group that its listener does not list fails the handshake and does not fall back. The decision does not change the refusal of classical groups, nor that it starts at the flip (ADR-0074, item 3 of the update of 2026-12-06, and slice S8; ADR-0074's reading, to be confirmed). *(→ 2026-12-09, after the measurement, third decision: confirmed by Nathan Dornbrook on 2026-12-09, with the condition that a connection which completes on a classical group is to be counted and visible per hop before the flip; ADR-0074, "Update (2026-12-09, after the measurement, third decision)")* No such setting ships today. For this store nothing changes: a key-exchange group does not touch it.
