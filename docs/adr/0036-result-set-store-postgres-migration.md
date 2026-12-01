---
status: accepted
date: 2026-07-25
owner: platform (Postgres substrate migration program)
deciders: dev-team junior-developer implementation, following the ladder assignment in
  `docs/postgres-migration-ladder.md` (Wave 1)
scope: server — `ResultSetStore` (the scope-walking result-set primitive), its cutover from
  SQLite to PostgreSQL, and its ADR-0009 backfill
builds-on: ADR-0006 (Postgres substrate), ADR-0007 (single-backend, no SQLite fallback),
  ADR-0008 (substrate architecture), ADR-0009 (per-store first-boot backfill cutover),
  ADR-0012 (server Postgres store contract)
related: docs/postgres-migration-ladder.md (Wave 1 → Done); docs/scope-walking-design.md
  (the result-set primitive, lineage, and audit-chain semantics this store backs)
---

# 0036 — `ResultSetStore` Postgres migration (authoritative, with backfill)

## Context

`ResultSetStore` (`server/core/src/result_set_store.{hpp,cpp}`) is the persistence for
scope-walking (`docs/scope-walking-design.md`): named, TTL-bounded, lineage-tracked sets of
device IDs produced by a query, an action result, or operator curation. It is a Wave 1 store on
`docs/postgres-migration-ladder.md` ("inherently cross-store" — every scoped command dispatch
and the `/api/scope/estimate` preview resolve `from_result_set:` aliases against it, and it is a
future vuln-graph-scoring join input). It was previously a SQLite store (`result_sets.db`) with
a single global `shared_mutex` serializing every writer.

## Decision

**Migrate `ResultSetStore` to PostgreSQL as schema `result_set_store`, tables `result_sets` +
`result_set_members`, with a standard ADR-0009 first-boot backfill.**

### Schema

- Schema name `result_set_store` (ADR-0008 Update naming rule:
  `snake_case(FullClassName)` including the `Store` suffix).
- `result_sets` carries the existing columns unchanged in meaning and type mapping
  (`TEXT`→`TEXT`, `INTEGER` epoch columns→`BIGINT`, the `INTEGER` 0/1 `pinned` flag→`BOOLEAN`);
  the `CHECK (length(id) >= 5 AND substr(id,1,3) = 'rs_')` and `CHECK (ttl_at >= created_at)`
  constraints translate unchanged (Postgres `length`/`substr` are drop-in). `parent_id` keeps its
  self-referencing `REFERENCES result_sets(id) ON DELETE SET NULL`.
- `result_set_members` is unchanged in shape (`PRIMARY KEY (result_set_id, device_id)`,
  `REFERENCES result_sets(id) ON DELETE CASCADE` — cascade delete on `gc_sweep`/`delete_set` is
  preserved by the FK, not re-implemented in application code).
- A new table, `sqlite_backfill (id SMALLINT PRIMARY KEY CHECK (id = 1), completed_at BIGINT NOT
  NULL)`, is the backfill idempotency marker (see Backfill below) — it is not part of the
  application data model.
- No secrets. Every column is plain application data (device IDs, JSON payloads the operator or
  server itself authored, alias names) — no `SecretCodec` involvement.

### Posture

**AUTHORITATIVE / fail-hard** (ADR-0012 §1), both construction and runtime:

- **Construction fails closed**, same template as every other Postgres-backed store: a schema
  that cannot migrate/open sets `startup_failed_` in `server.cpp`.
- **The database IS the source of truth for scope-walking lineage.** There is no in-memory
  authoritative layer above this store (unlike `OfflineEndpointStore`'s durability-on-top
  relationship to `FleetTopologyStore`).
- **Authorization/targeting-relevant reads are type-distinguishable (2026-07-25, program policy —
  `docs/postgres-store-playbook.md` "Authoritative reads must be type-distinguishable", escalated
  to a MERGE-BLOCKER by the enterprise architect on first review of this ADR).** `get`, `contains`,
  `resolve_alias`, and `member_set_owned` return `std::expected<T, ResultSetError>` — a DB error is
  `std::unexpected(DbError)`, never an empty/false/nullopt value indistinguishable from a genuine
  "not found"/"not a member". This is not a theoretical hardening: `member_set_owned` backs
  `AgentRegistry::evaluate_scope`'s `from_result_set:` membership preload, and a `NOT
  from_result_set:<id>` scope resolves a missing preload entry to "no match" — which `NOT` then
  INVERTS to "matches every agent". Pre-fix, a transient Postgres blip during that preload came
  back as a silently-empty (but *present*) membership map, so a `NOT`-scoped command dispatch
  would have silently targeted the **entire connected fleet**. `evaluate_scope` itself returns
  `std::optional<std::vector<std::string>>` — `std::nullopt` on ANY preload failure, aborting the
  whole evaluation rather than proceeding with a partial map — and every dispatch call site
  (`server.cpp`'s raw/tracked/MCP command-dispatch closures, `scope_yaml.cpp`'s
  `resolve_scope_aliases`/`scope_refs_failing_owner_check`, the REST `load_owned`/
  `resolve_owned_parent` owner gates, the dashboard fragment routes' `rs_get_owned` helper) treats
  a `DbError`/`nullopt` as "abort — 503/404-as-503/deny", never as "0 matches" or "not owned".
  `tests/unit/server/test_scope_walking_authz.cpp`'s `[failclosed]` test drops the underlying
  Postgres table mid-test and asserts `evaluate_scope` returns `nullopt` rather than silently
  matching every registered agent under a `NOT` scope — the regression test for exactly this bug
  class. (`evaluate_scope`'s return type changed from `std::optional<...>`/`nullopt` to
  `std::expected<..., ScopeEvalError>` in the 2026-09-26 Update below — this paragraph describes
  the contract as it stood at this ADR's original writing, superseded but not wrong for its time.)
- `list_by_owner`, `members`, `lineage`, `count_for_owner`, `counts`, and `list_pending` remain
  plain-optional/container reads — their failure modes are deny-or-benign (an empty sidebar page,
  a short lineage breadcrumb, an under-counted gauge; none grants/targets/enforces/skips/inverts).
  Widening them is a legitimate mechanical follow-up (tracked, not blocking) rather than a security
  gap.
- **Mutators use `std::expected` already** (`create_materialized`, `create_pending`, `pin`,
  `unpin`, `delete_set`, `materialize`) and correctly surface `DbError` — these paths already
  meet the ADR-0012 bar.
- Bounded acquires throughout (`try_acquire_for`, 2 s reads / 4 s writes — slightly longer than
  `OfflineEndpointStore`'s fail-soft budget, per ADR-0012 §1's "authoritative stores may wait
  longer for a lease, but still bound the wait"). Construction and the one-time backfill use
  unbounded `acquire()`/`with_txn` per ADR-0012 §2(a) (boot is serial).

### 2026-07-26 hardening round (post-review)

A consolidated governance review of this migration surfaced four further findings, all
addressed in this same ADR/PR:

- **B1 — RAII for the backfill's SQLite handles (cpp-safety).** `migrate_from_sqlite`'s legacy
  connection and its two prepared statements now use RAII owners (a local `SqliteConnGuard` +
  the existing `SqliteStmt`, `sqlite_raii.hpp`) instead of manual `sqlite3_close`/
  `sqlite3_finalize` — an exception thrown mid read-loop (e.g. `std::bad_alloc` building a
  `ResultSet`/string) can no longer leak the connection or a statement.
- **B2 — the fail-open closure extends to the empty-principal case.** The DB-degrade fix above
  guarded `member_set_owned` returning an error; it did NOT guard the case where `rs_store` is
  wired but `principal` is empty (the preload's own `if (rs_store && !principal.empty())` guard
  skipped the preload entirely) — reachable on the tracked and MCP dispatch paths whenever the
  execution row's `dispatched_by` lookup misses, and structurally on the dashboard dispatch
  closure (no principal seam at all). `AgentRegistry::evaluate_scope` now aborts
  (`std::nullopt`) whenever the expression references a `from_result_set:` atom AND `principal`
  is empty — the identical fail-open shape as the DB-degrade case, but reachable with a
  perfectly healthy database. NARROW by construction: a scope with no `from_result_set:` atom
  is unaffected regardless of principal.
- **B3 — backfill boot-failure diagnosability (UP-1).** The legacy `SELECT ... FROM result_sets`
  now carries `ORDER BY created_at ASC, id ASC` so parent rows are always inserted before their
  children (the self-referencing `parent_id` FK is not deferrable). A row that still violates a
  Postgres constraint now aborts with a message naming the SPECIFIC offending row id/columns and
  a remediation hint (inspect/fix that row in the retained read-only legacy file, then restart —
  the marker was not stamped, so the next boot retries), not an opaque "backfill failed".
- **B4 — audit + metric on every abort path.** A new `scope.evaluation_aborted` audit event
  (`server.cpp`, sibling to the existing `instruction.scope_resolution_failed` per-ref forensic
  row) and a `yuzu_scope_eval_degraded_total{reason}` Prometheus counter
  (`reason` ∈ `db_degraded` | `principal_unresolved`) fire on every dispatch-path abort — the
  raw/tracked/MCP command-dispatch closures and the dashboard dispatch closure. Without this, an
  operator whose command was silently reduced to 0 targets by an abort had no distinguishable
  signal from a genuine "0 agents matched" (UP-12).

### Backfill (ADR-0009)

`migrate_from_sqlite(legacy_db_path)` is called once at server startup, immediately after
construction proves the schema is open, before the server serves. It is idempotent via a
dedicated `sqlite_backfill` marker row — **not** inferred from `result_sets` being empty, because
`gc_sweep` legitimately empties that table over the store's normal (TTL'd) lifetime, and a
row-count-based idempotency check would re-run the backfill (re-inserting stale/expired legacy
rows) on every boot after the fleet's live result sets happen to have all expired. When no legacy
file is present (fresh install), the method stamps the marker and returns `true` without further
work. When present, it reads `result_sets` (ordered `created_at, id ASC` — B3 above) +
`result_set_members` from the legacy SQLite file read-only via RAII handles (B1 above), and
inserts every row into Postgres inside **one** transaction (`ON CONFLICT DO NOTHING` on both
tables, so a legacy row that already exists in Postgres — e.g. a retried boot after a prior
partial failure this method's own transactionality should otherwise prevent — is inert) plus the
marker insert, all-or-nothing. Any error — legacy file open/read failure, insert failure — fails
the whole method closed (returns `false`) with a message naming the specific offending row and a
remediation hint (B3 above); `server.cpp` treats that identically to `!is_open()`: a fatal
startup error (`startup_failed_ = true`). This is the only fidelity this store's TTL semantics
require: because live result sets skew toward being short-lived (default TTL 1 hour), the
realistic backfill population at any given upgrade is small, so the implementation favors
simplicity (per-row `INSERT` statements inside the one transaction) over the batched-`unnest`
idiom used by higher-volume stores (`DeploymentRunStore`, `AccessReviewStore`) — a legitimate
choice for a store whose backfill population is bounded by its own TTL policy, revisit if a
future fleet is observed pinning large sets at scale.

Per ADR-0009, the legacy `result_sets.db` file is retained read-only for exactly one release (not
deleted by this migration) as the rollback breadcrumb, and this method never writes to it.

### `mark_failed` — JSON merge moved to application code

The SQLite implementation used the `json1` extension's `json_set(... CASE WHEN json_valid(...)
THEN ... ELSE '{}' END, '$.failure', ?)` to merge a failure reason into `source_payload` without a
separate read. Postgres has no direct equivalent for "is this arbitrary TEXT valid JSON" without
either a `jsonb` cast (which throws on invalid input, aborting the whole statement — unacceptable
since `source_payload` may hold operator-influenced content that is not guaranteed to already be
valid JSON) or PL/pgSQL exception handling (avoided — this store has no other stored-procedure
surface and one is not worth introducing for a single call site). `mark_failed` instead reads
`source_payload`, parses it with `nlohmann::json` (already a project dependency, used elsewhere
in `server/core/src`), falls back to an empty object on a parse failure exactly like the SQLite
`CASE WHEN json_valid` did, merges in `{"failure": reason}`, and writes the merged payload back —
same observable behavior, implemented at the layer that already has a general-purpose JSON
library instead of leaning on a Postgres-side cast this store has no other reason to need.

## Considered and rejected

- **Skip backfill (fresh-start, à la `ApiTokenStore`/ADR-0030).** Rejected: unlike bearer tokens,
  a result set is not cheap for an operator to reproduce mid-investigation — a fresh-start cutover
  would silently drop in-flight scope-walking work (and its lineage/audit trail) across an
  upgrade window. ADR-0009's default (mandatory backfill unless the store is purely TTL'd
  *ephemeral*, like `response`) is a better fit: result sets are TTL'd but not purely — pinned
  sets are explicitly designed to outlive the default TTL, and losing them is directly adverse to
  the primitive's own value proposition.
- **Row-count-based idempotency (`result_sets` empty ⇒ backfill).** Rejected — `gc_sweep` makes
  the table legitimately empty during ordinary operation, which would silently re-run the
  backfill against a live database, re-materializing rows a client already correctly saw expire.
  A dedicated marker table is unambiguous regardless of the store's later data state.
- **Bulk `unnest`-based backfill insert** (matching `DeploymentRunStore`/`AccessReviewStore`'s
  batched pattern). Deferred, not rejected outright — see the Backfill section above; the
  realistic backfill population for a TTL'd primitive does not currently justify the added
  complexity of building nullable-column-safe parallel arrays for a one-time startup path.
- **Deferring the `std::expected` widening of `get`/`contains`/`resolve_alias`/`member_set_owned`
  to a follow-up PR** (the original position of this ADR, on the theory that it was a cross-cutting
  change touching every caller in `rest_api_v1.cpp`, `scope_yaml.{hpp,cpp}`,
  `agent_registry.{hpp,cpp}`, and the result-set dashboard routes). **Rejected on review** — the
  enterprise architect escalated this to a MERGE-BLOCKER (HIGH): the deferred state was a concrete,
  reachable fail-open (the `NOT from_result_set:<id>` fleet-wide-match bug described in Posture
  above), not a theoretical hardening gap, so it could not ship as a "later" item. The four reads
  are widened in this same ADR/PR; every caller updated to fail closed on `DbError`/`nullopt`.

## Consequences

- `ResultSetStore` moves from `sqlite3*` + `mutable std::shared_mutex` to `pg::PgPool&`; the
  store no longer serializes its own writers (Postgres's real concurrency replaces the SQLite
  single-writer mutex, per `pg_pool.hpp`'s stated design intent). The per-operator quota
  (`kMaxPerOwner`) and pin-limit (`kMaxPinsPerOwner`) checks are consequently now soft DoS guards
  with a small race window under concurrent writers from the same owner, rather than exactly
  enforced — an acceptable trade for a non-security-boundary cap (unlike, e.g.,
  `DeploymentRunStore`'s execute-once CAS, which remains a hard invariant enforced via a guarded
  `UPDATE ... WHERE step = ... RETURNING`).
- All runtime statements schema-qualify `result_set_store.result_sets` /
  `result_set_store.result_set_members`; mutate-and-return paths use `RETURNING` (#1033-banning
  idiom), never `sqlite3_changes()`.
- The migration used a single `unnest` insert for all members. Packet 1.4 of ADR-0075
  bounds each insert to 1,000 distinct IDs in both `insert_row_impl` and `materialize`.
  A 100,000-member set therefore uses 100 member inserts. All batches share the header
  transaction, so a failure in any batch rolls back the entire write.
- `docs/postgres-migration-ladder.md`'s `ResultSetStore` row moves from Wave 1 to Done, citing
  this ADR.
- **The public C++ API's method NAMES and parameter shapes are unchanged; four return types
  widened (`get`, `contains`, `resolve_alias`, `member_set_owned` → `std::expected<...,
  ResultSetError>`; `AgentRegistry::evaluate_scope` → `std::optional<std::vector<std::string>>`
  at the time this ADR was written — further widened to `std::expected<..., ScopeEvalError>` by
  the 2026-09-26 Update below).**
  Every caller in `rest_api_v1.cpp` (`load_owned`/`resolve_owned_parent`), `scope_yaml.{hpp,cpp}`
  (`resolve_scope_aliases`/`scope_refs_failing_owner_check`, now themselves
  `std::expected`-returning and propagating), `agent_registry.{hpp,cpp}`, `server.cpp`'s
  raw/tracked/MCP dispatch closures and the result-sets dashboard fragment routes (via a new
  `rs_get_owned` chokepoint helper), and `policy_evaluator.cpp` was updated to unwrap and fail
  closed on the error case. `list_by_owner`/`members`/`lineage`/etc. keep their pre-migration
  plain-container signatures (see Posture).
- **Operator-facing:** the backfill itself is transparent (existing result sets survive an
  upgrade, subject to their own TTL, unchanged), but the fail-closed hardening round
  (2026-07-26) introduces one visible behavior change: a command dispatch whose scope
  references a `from_result_set:<id>` set now returns **503** (`RESULT_SET_STORE_UNAVAILABLE`,
  `docs/scope-walking-design.md` §6) instead of silently proceeding when the database
  degrades mid-request or the dispatching principal could not be resolved — previously
  indistinguishable from a normal "0 agents matched" response. This is the intended,
  narrowly-scoped trade-off (see Posture); it is not a regression to explain away.

## Follow-ups and accepted risks

- **Read-path error/not-found ambiguity — RESOLVED for the four authorization/targeting-relevant
  reads** (`get`, `contains`, `resolve_alias`, `member_set_owned`; see Posture). The remaining
  reads (`list_by_owner`, `members`, `lineage`, `count_for_owner`, `count_pinned_for_owner`,
  `counts`, `list_pending`) still return plain `std::optional`/containers with no error channel —
  their failure modes are deny-or-benign, not the fail-open class this ADR's revision fixes.
  Widening them to the same `std::expected` shape is a legitimate mechanical follow-up; tracked as
  an issue by the integrating senior rather than left as ADR prose.
- **Quota/pin-limit races under concurrent writers for the same owner (accepted risk).** See
  Consequences above — a soft DoS guard, not a security boundary; not tracked as a defect.
- **Legacy `result_sets.db` disposal.** Retained read-only for one release per ADR-0009; deletion
  in the following release is a housekeeping follow-up, not tracked as an issue yet.

## Update (2026-09-02) — `migrate_from_sqlite()` retired

ADR-0009's fresh-start-by-default amendment (2026-08-25) establishes that no production
Yuzu fleet has ever run a pre-Postgres build of any store — the standard backfill this
ADR shipped (idempotent via `sqlite_backfill`, a dedicated marker row never inferred
from `result_sets` being empty since `gc_sweep` legitimately empties it) was real,
working code that never had real legacy data to protect.

`ResultSetStore::migrate_from_sqlite()` and its local `SqliteConnGuard` RAII wrapper are
removed (`chore/retire-migrate-from-sqlite-batch-b`, tracking issue #3623) — this store's
other helpers (`now_epoch`, `to_i64`, `to_bool`, `read_row`, `as_views`,
`count_pinned_on`, `safe`) were all already shared with production reads/writes, so
nothing else came out with it. `sqlite_backfill` is dropped via a version-bumped `{2,
"DROP TABLE IF EXISTS sqlite_backfill;"}` migration, not edited into v1: this store IS
constructed in production, so v1 has actually run against real dev/UAT databases.
`gc_meta` — the UNRELATED #2360-class retention clock-guard durable state `gc_sweep`
owns — is untouched; it is not backfill machinery despite living in the same migration
block. `server.cpp`'s boot path now runs `legacy_sqlite_probe::warn_if_legacy_rows` over
`result_sets`/`result_set_members` instead — silent unless real rows are found, never
blocks boot.

## Update (2026-09-23) — `count_for_owner`/`members`/`list_by_owner`/`lineage` widened (#4306)

The "Follow-ups and accepted risks" section above (and the Posture bullet on the
type-distinguishable-reads paragraph) claimed these four reads "still return plain
`std::optional`/containers with no error
channel" and that their failure modes were "deny-or-benign... none
grants/targets/enforces/skips/inverts." That was true when written but is now FALSIFIED
for two of the four: `count_for_owner` backs the PRE-DISPATCH per-owner quota check on the
three async result-set producers, and `members` backs the from-inventory-query
parent-narrowing loop, which MATERIALISES its (previously silently-truncated) result into a
durable result set future dispatches target — both are genuinely
authorization/targeting-relevant, not merely cosmetic (#4306 findings 1 and 3, #4307
finding 2; full analysis and fix: `changelog.d/`, PR history for #4306).

`count_for_owner_checked`/`members_checked`/`list_by_owner_checked`/`lineage_checked` were
added (`std::expected<T, ResultSetError>`, `DbError` on a runtime failure, never
empty/zero/truncated) and adopted at every call site where a degraded read could
grant/target/dispatch/materialise: the REST/MCP async-producer quota pre-checks, the
from-inventory-query parent-narrowing loop and its MCP twin, and the REST/MCP
list/members/lineage read routes. The plain `list_by_owner`/`members`/`lineage`/
`count_for_owner` wrappers remain for API continuity, but only two of the four still have a
real production caller: `list_by_owner` and `lineage` back the render-only dashboard
fragments in `result_set_routes.cpp` (no decision downstream of a dashboard render;
`docs/postgres-store-playbook.md` rule 4's render-only carve-out). `members` and
`count_for_owner` have no production caller left — every site that could
grant/target/dispatch on their result now goes through the `_checked` twin; the plain forms
exist only for test files' own assertions (mixed healthy- and degraded-path, not healthy-path
only): `count_for_owner`'s sole remaining caller is `test_result_set_store.cpp`, while `members`'
test callers span three files — `test_result_set_store.cpp`, `test_rest_result_sets_async.cpp`,
and `test_mcp_server.cpp`.

**Correction to the "short lineage breadcrumb" characterisation on the Follow-ups list
above:** the pre-#4306
plain `lineage()` did not just return an empty breadcrumb on a DB fault — it returned
whatever PARTIAL chain had been accumulated before a mid-walk query failure, which reads
indistinguishably from a genuinely short (but complete) lineage. The new `lineage_checked`
treats a mid-walk failure as `DbError` for the whole call; the plain `lineage()` wrapper
built on top of it now returns EMPTY on that same fault instead of the old partial chain —
more honest (no silently-incomplete breadcrumb), but a real behavior change for any
still-plain caller (today, only the dashboard fragments).

`count_pinned_for_owner`, `counts`, and `list_pending` remain unwidened — no caller of
these three routes a degraded read into an authorization/targeting/dispatch decision today;
widening them stays a legitimate mechanical follow-up, not a security gap.

## Update (2026-09-26) — `member_set_owned` rewritten to a single snapshot-consistent statement, closing a dispatch-time TOCTOU fail-open (#4981 PR-1, Finding A)

The B4 fix above (2026-07-26 hardening round) made `member_set_owned` return
`std::unexpected(DbError)` on a genuine Postgres error, but its SUCCESS path was still a plain
owner-filtered `JOIN` — `SELECT device_id FROM result_set_members m JOIN result_sets r ON
r.id = m.result_set_id WHERE m.result_set_id = $1 AND r.owner_principal = $2`. That query
cannot distinguish "the id never existed", "the id existed but is owned by someone else", and
"the id exists, is owned by `$2`, and legitimately has zero members" — all three read back as
zero rows, a SUCCESSFUL empty `std::unordered_set`, never an error.

The dispatch-time gate (`gate_scope_dispatch`/`scope_refs_failing_owner_check`, scope_yaml.cpp)
runs a SEPARATE, EARLIER existence+ownership check (`ResultSetStore::get`) before parsing. Two
independent writers — `delete_set` (an explicit REST/MCP delete) and `gc_sweep` (the TTL
reaper), both FK-cascading — can remove a result set in the window BETWEEN that early gate
check returning `Proceed` and `AgentRegistry::evaluate_scope`'s own later `member_set_owned`
preload actually running. Pre-#4981, that TOCTOU race made `member_set_owned` return the
SUCCESSFUL-empty case above for a set that had just been deleted — under `NOT
from_result_set:<that id>`, an empty (but present, non-error) membership set inverts to
"matches every agent", a concrete fleet-wide fail-open reachable with a perfectly healthy
database and no operator action beyond ordinary TTL expiry or a concurrent delete.

**The fix**: `member_set_owned` is now ONE statement, one Postgres snapshot:

```sql
SELECT (r.owner_principal = $2) AS owned, m.device_id
FROM result_set_store.result_sets r
LEFT JOIN result_set_store.result_set_members m
  ON m.result_set_id = r.id AND r.owner_principal = $2
WHERE r.id = $1
```

The `LEFT JOIN`'s `ON`-clause (not a `WHERE`-clause) carries the owner predicate, so a row for
`id` is returned whenever `id` exists at all, regardless of who owns it — `owned` tells the
caller which case it is, and `m.device_id` is `NULL` on every row exactly when the owner
predicate didn't match OR when the set has zero members. Outcomes: zero rows →
`std::unexpected(ResultSetError::NotFound)`; a row with `owned = false` →
`std::unexpected(ResultSetError::NotOwner)`; `owned = true` with every `device_id` NULL → a
REAL SUCCESS, an empty (but present) set — the case the pre-#4981 contract could not express
at all; otherwise the collected `device_id` set. Because existence, ownership, and membership
are now read together under one round trip against one snapshot, the TOCTOU window above is
closed: a set deleted before this statement runs is simply absent from it (`NotFound`), never
observed as "owned, zero members" by accident.

`AgentRegistry::evaluate_scope` collapses BOTH `NotFound` and `NotOwner` into one outward
`ScopeEvalError::Kind::OwnerCheckFailed` (never exposing the distinction to a caller — the
same "not-owned is indistinguishable from not-found" oracle-safety contract `rest_api_v1.cpp`'s
`load_owned` already holds for the metadata read path) and now touches (extends the TTL of)
ANY owned result, empty or not — previously only a non-empty owned result was touched, because
an owned-but-empty result was indistinguishable from not-owned; that limitation is gone.

`gate_scope_dispatch`/`scope_refs_failing_owner_check` are UNCHANGED and remain a legitimate,
separate early forensic pass (they still produce the per-ref `instruction.scope_resolution_failed`
audit row before parsing) — they are explicitly re-documented (`scope_yaml.hpp`) as NOT the
binding check anymore: `evaluate_scope`'s own preload is. The redundancy between the two
(a ref that passes the gate can still fail moments later at `evaluate_scope`) is a deliberate,
harmless two-layer check, not a bug.

This PR also closed the equivalent presence-store gap (Finding B, not a `ResultSetStore`
concern): `OfflineEndpointStore::query_live_ids` now returns `std::expected<...,
PresenceReadError>` instead of a bare vector, so a presence-store outage during
`AgentRegistry::evaluate_scope`'s cross-replica merge is likewise type-distinguishable from
"confirmed zero presence-only agents" — see `docs/observability-conventions.md`'s
`OfflineEndpointStore` metrics paragraph for the full detail. `evaluate_scope`'s return type
changed from `std::optional<std::vector<std::string>>` to
`std::expected<std::vector<std::string>, ScopeEvalError>` (`scope_eval_error.hpp`) to carry
both this new `OwnerCheckFailed` case and the new `PresenceDegraded` case without further
overloading a bare `nullopt`.

## Update (2026-11-21) — replica-local member cache; migrations v6/v7

`member_set_owned` now keeps a bounded (16 MiB, byte-estimated, FIFO) per-process cache of a
materialized set's member IDs. The 2026-09-26 Update's guarantee is restated, not weakened:
every call still makes ONE live, snapshot-consistent read of the set's header (existence,
expiry, ownership, readiness, completeness), so a set deleted, re-owned or moved out of
`materialized` before that read is refused exactly as before (expiry is new: see below). What
changes is where the IDs come from on a hit: a cache entry read under the same
`membership_generation` (v6, a random UUID, so a promoted standby that redid a lost fill
carries a different value). A changed or NULL generation takes the original joined read.

That equivalence holds only under one invariant: **a set's member rows never change while its
generation stays the same.** Every write to `result_set_members` must re-stamp the generation of
each affected set in the writing transaction. The two writers (`insert_row_impl`, `materialize`)
stamp it themselves; v7 enforces it for every other writer with `ENABLE ALWAYS` triggers:
INSERT and UPDATE are statement-level and re-stamp the sets in their transition tables, so a bulk
load costs one header update per affected set per statement, never one per row; DELETE is a
BEFORE row trigger, at any trigger depth, whose `WHEN` clause skips the rest of a run of one
set's rows (a transaction-ID-keyed, transaction-local, single-slot marker: interleaved sets
re-stamp more often, never less); TRUNCATE re-stamps every stamped set. Every INSERT, UPDATE and
DELETE re-stamp writes the header row whatever its generation (NULL stays NULL), so it holds the
header lock to commit and is ordered against `materialize`'s stamping UPDATE of a pending set;
TRUNCATE is ordered by its ACCESS EXCLUSIVE lock on the member table instead. DELETE is neither a
transition table, which would capture every member row a `gc_sweep` cascade removes, spill to
temporary files and fail the sweep under a `temp_file_limit` on every pass, nor an AFTER row
trigger, which queues one in-memory event per cascaded row for the whole pass. INSERT and UPDATE
keep their transition tables, at the cost of about 5 MB more temporary space for a
100,000-member fill (measured on PostgreSQL 16 at the default `work_mem`: 4.7 MB of
temporary files without the trigger, 9.9 MB with it): DELETE's single-slot marker would write
the header once per change of set in a bulk load that interleaves sets. A cascade from a
`result_sets` delete writes nothing, because the header is gone: one key probe per set and one
expression per row (about 0.55 s instead of 0.45 s for a 1M-row cascade, measured once on
PostgreSQL 16). Because the trigger adds that cost to every cascaded row, `gc_sweep` now also
bounds each pass by member rows: within its 5,000-set cap it deletes only the oldest-first prefix of unlocked sets
whose summed `device_count` stays within 5,000,000 (the first unlocked candidate is admitted even if it alone exceeds the budget; a 5M-row pass with
the trigger took 3.13 to 3.35 s, and 3.65 s in a second reviewer's run, in Gate 8 measurements on
scratch PostgreSQL 16 on 2026-11-21), so a backlog of sets the server filled can no longer make a
pass exceed the 30 s statement timeout, roll back and retry the same sets forever (a defect the set
cap alone already had). The budget reads the server-maintained `device_count`: member rows written
out of band are not counted, so for them the bound is best-effort and the 5,000-set cap still
applies. A full-budget pass of 36-character device IDs wrote 939 MB of WAL (a Gate 8 measurement on
PostgreSQL 16.16, 2026-11-21); the volume depends on device-ID length and on full-page writes. Each
server runs at most one pass per 5-minute tick, so one server drains at most 60M server-counted
member rows an hour; passes from several servers never overlap (the advisory lock) but each server
takes its own. A capped pass deletes fewer rows than the uncapped query did only when the stored
counts (`device_count`) of the oldest 5,000 expired sets sum to more than 5,000,000 and the uncapped
pass over them would still have finished inside the timeout. That depends on the rows in the pass,
not on set size alone (5,000 sets of 1,001 members already qualify if their pass fits). The uncapped
query finished a 20M-row pass in 13.35 s (a Gate 8 measurement on PostgreSQL 16, 2026-11-21). Where
the uncapped pass would have exceeded the timeout it deleted nothing, and the cap is a pure gain;
the row count at which that starts was not independently measured. Additional bounded passes in the
same tick are tracked in [#8966](https://github.com/DevNullLtd/Yuzu/issues/8966).
Migration v8 replaces the v7 single-slot marker with an unconditional BEFORE DELETE trigger.
Two header triggers mint a fresh UUID for every explicit non-null generation write, including a restored header.
A null generation keeps the set uncached. Startup verifies all six triggers and their functions.
A replica that cannot verify them serves membership directly from PostgreSQL. Before a repair that disables or replaces these triggers, stop every replica and prevent automatic restarts until the repair commits and the triggers are restored. See [Result-set membership after a restore or repair](../user-manual/server-admin.md#result-set-membership-after-a-restore-or-repair).

Also in this change: an unpinned set past `ttl_at` is refused (`NotFound`) by `member_set_owned`
before `gc_sweep` deletes it, using PostgreSQL statement time. Creation, touch, unpin, membership checks,
quota preflight and admission, and the sweep anchor use this shared authority. Scope expiry
takes effect before physical deletion. A large step in the database clock still goes through
the existing sweep anomaly guard. The quota remains a soft admission guard.
`get`, `members`, `list_by_owner` and `resolve_alias`
continue to return an expired, unswept set.

### Clock authority and collection, 1 December 2026

PostgreSQL statement time governs result-set creation, expiry, quota, and the age of pending work used by the asynchronous producer. A sweep samples the database time in the statement that acquires its advisory lock and uses that reading for its cutoff and persisted clock observation. A database failover can expose a different wall clock. The existing anomaly guard evaluates that change against the persisted observation. The sweep skips locked rows and revisits them on later ticks. The delete checks pin state and expiry again on the locked row so a concurrent pin or TTL extension can preserve the set. [Issue #2914](https://github.com/DevNullLtd/Yuzu/issues/2914)
