---
status: accepted
date: 2026-06-22
owner: Nathan Dornbrook (platform)
deciders: Nathan Dornbrook; grill-with-docs design session 2026-06-22
scope: platform — the author-facing contract every server-side Postgres store obeys
builds-on: ADR-0006 (Postgres substrate), ADR-0007 (single-backend), ADR-0008 (substrate architecture), ADR-0010 (secrets-at-rest)
---

# 0012 — Server Postgres store contract: failure posture, lease discipline, cross-store query seam

## Context

ADR-0008 fixed the substrate *internals* — libpq + in-house RAII, one shared `PgPool`, one
Postgres SCHEMA per store, `PgMigrationRunner`. Exactly one store has been built on it
(`OfflineEndpointStore`, schema `endpoint_state`), and ~27 SQLite stores plus the auth DB are
queued to migrate (ADR-0006, now *all-or-nothing* per its 2026-06-22 Update; the ordered queue
is `docs/postgres-migration-ladder.md`). Before that fan-out, the **author-facing** contract has
to be fixed so 28 migrations don't each re-decide it:

- what a store does when the database is unavailable **at runtime** (not at boot — that is
  already fail-closed per ADR-0007),
- how a store shares the one pool without starving or deadlocking its peers, and
- how the cross-store joins that justified Postgres (ADR-0006) get written when each store owns
  only its own schema.

`OfflineEndpointStore` answered these implicitly, for one fail-soft store. This ADR makes the
answers explicit and general.

## Decision

### 1. Every store declares a runtime failure posture

Construction failure stays fail-closed (ADR-0007): a store that cannot migrate/open sets
`startup_failed_` and the server refuses to serve. *Runtime* failure (saturated pool, query
error, transient unreachable) splits stores into two **declared** kinds:

- **durability-on-top** (fail-soft) — a bounded acquire, returns empty/`false` on error, and an
  in-memory layer remains the source of truth. The store adds durability *on top of*
  authoritative live state, so a database blip degrades durability, never correctness.
  (`OfflineEndpointStore`: the live `FleetTopologyStore` cache is authoritative; the Postgres
  row just lets an aged-out host render stale-flagged instead of vanishing.)
- **authoritative** (fail-hard) — the database **is** the source of truth. A runtime error is
  surfaced to the caller, **never** papered over with an empty result, because a silent empty
  read is a correctness or security failure (an RBAC store returning "no roles" reads as
  fail-open). Authoritative stores may wait longer for a lease, but still bound the wait.

The posture is part of the store's documented contract (header comment + per-store ADR) and
drives its acquire discipline and error handling. Most migrated stores are authoritative.

Posture is declared **per operation-class (ingest vs read), not strictly per store.** A typed
projection fed by a self-healing agent push is **ingest-fail-soft + read-authoritative**: a failed
ingest is fine (the agent re-pushes), but a read has no in-memory authoritative layer to fall back
on, so a silent empty would be fail-open. `SoftwareInventoryStore` (ADR-0016 §7) is the worked
example — classifying it durability-on-top *wholesale* (the original header did) is the
misclassification this split guards against.

### 2. One shared pool; backpressure is lease discipline, not partitioning

ADR-0008's single `PgPool` stays. No per-class pools, per-store budgets, or priority queues —
premature before observed contention. Three hard rules make a shared pool safe:

- **(a) Runtime acquires are always bounded** (`try_acquire_for` with a deadline). Unbounded
  `acquire()` is permitted **only at construction**, where boot is serial and the substrate
  probe has already proved reachability.
- **(b) Never hold a lease (or a `with_txn`) across network, disk, or other external work.** A
  lease is checked out, used for SQL, and returned; nothing slow happens while it is held.
  The documented exceptions are two. (1) A fail-closed, pre-serving, one-time legacy backfill
  whose atomic insert-plus-completion stamp requires one transaction while it streams a bounded
  row from the legacy store; the per-store ADR must justify it, cap per-row memory, and make retry
  behavior explicit. (2) The bounded cross-replica turn of `ScimStore::take_username_turn`, stated
  with its conditions in the 2026-12-26 Update at the end of this ADR. Ordinary runtime methods,
  including erasure, remain subject to this rule.
- **(c) One logical operation holds at most one lease at a time.** A store method must not call
  another store, or re-enter the pool, while holding a lease — that is the pool-exhaustion
  deadlock (the holder waits for a connection that only frees when holders return theirs).
  Cross-store work uses rule 3 instead. The one exception is the turn above: its pinned connection
  is not used for the handler's own SQL, and the handler leases others while it is held.

### 3. Cross-store reads/joins/atomic writes are a first-class query-owner seam

The cross-store joins that justified one database (ADR-0006 — e.g. the vuln-graph edges ⨝
Guardian state ⨝ inventory join, spanning `vuln_graph_store` / `guaranteed_state_store` /
`inventory_store`) are written by a **dedicated query owner** that takes ONE
lease and issues schema-qualified SQL spanning the schemas directly — a read join on a pool
lease, or an atomic multi-store write via `pool.with_txn` issuing every statement on that one
lease. Per-store classes stay single-schema owners and **never expose their lease**. The shape
is committed now; the seam is **built when its first consumer (vuln-graph scoring) lands**, not
speculatively. Until then no store may grow a cross-schema method.

### 4. Read caching on an authoritative store (added 2026-07-24, #2367)

An authoritative store MAY cache reads, subject to all five of the following. The rules were
first worked out for `EnginePrincipalStore`'s stream-liveness cache (ADR-0031) after an external
review round found three ways to get it wrong; they are recorded here so the next store does not
re-derive them differently.

1. **Positive results only.** Never cache a "not found" (it needs a create-path invalidation hook
   to avoid masking a freshly created row) and never cache a store-unreachable result (caching
   "I could not ask" extends the outage). A failure MAY be *rate-limited* — repeating a recently
   obtained deny-class answer without taking a lease, for a window shorter than the positive
   TTL — which is a different thing from caching it, and is what stops the per-tick retry storm
   the cache exists to prevent from simply returning once entries age out.
2. **Invalidate synchronously on the store's own writes, AFTER the write lands**, under a
   generation guard whose re-check shares one critical section with the insert. Invalidating
   before the write leaves an unguarded window in which a concurrent reader re-reads the old row
   and installs an entry that outlives the write by a full TTL.
3. **Report provenance to the caller.** A cached answer must be distinguishable from a fresh one.
   A caller that grants time-bounded trust on the strength of a check — the canonical case is a
   held-open stream with a grace window — will otherwise let cache residency and its own budget
   ADD rather than nest, silently multiplying how long a dead credential is honoured. `ApiTokenStore`,
   the sibling this clause was derived alongside, does NOT yet satisfy this rule (it reports a cache
   hit as plain valid) — that gap is #2447, and it is exactly the additive-window failure this rule
   exists to prevent.
4. **Never serve a fresh authorization decision.** Split the accessor: the authoritative one stays
   read-through and keeps the chokepoint contract; the cached one is separate, narrowly typed
   (liveness only — do not hand back a row a caller might read as current), and has as few callers
   as the design can enforce.
5. **Bound residency, and bound every map you added.** A hard ceiling with a sweep on each map's
   own insert path, declining to insert rather than evicting something live. Note that a
   failure-backoff map fills precisely when the positive map does not, so a sweep hung only off
   the positive path never runs when it is needed.

A cache whose TTL is coupled to another component's timing constant (a grace window, a heartbeat
interval) must pin that relationship with a `static_assert`, not a comment.

## Considered and rejected

- **A single rule — all fail-soft, or all fail-hard.** Rejected. Fail-soft is wrong for
  authoritative data (a silent empty read is fail-open); fail-hard is wrong for the heartbeat
  hot path (it cannot block on a saturated pool or throw per heartbeat at 1M+ agents). The
  posture split is the minimum that serves both.
- **Partitioned pools / per-store budgets / priority queue.** Rejected as premature.
  `OfflineEndpointStore`'s fail-soft posture already protects ingest from a read burst, and we
  have no measured contention to size partitions against. Revisit only if the pool metrics
  (`yuzu_pg_acquire_wait_seconds`, `yuzu_pg_acquire_timeout_total`) show real starvation.
- **Stores expose their lease so callers compose cross-store work.** Rejected — breaks
  single-schema encapsulation and re-introduces exactly the nested-acquire deadlock rule 2(c)
  outlaws.

## Consequences

- Each per-store migration states its **posture** in its per-store ADR and header; reviewers
  check acquire discipline against rules 2(a)–(c). `cpp-safety` / `security-guardian` gate the
  fail-open risk on every authoritative store.
- The query-owner seam is **unbuilt** until vuln-graph scoring; cross-store stitching that
  exists stays application-layer until then, and no store grows a cross-schema method in the
  interim.
- A thin **non-polymorphic** construction helper (`open_with_migrations(...)` + a `server.cpp`
  construction helper that flips `startup_failed_` on `!is_open()`) is extracted **before** the
  fan-out so the construction-fail-closed wiring is written once, not 28 times — ADR-0008's
  "optional thin ctor helper", now mandatory (see the ADR-0008 2026-06-22 Update). Non-virtual,
  no backend abstraction (ADR-0007/0008 compliant). This is an implementation follow-up.
- The step-by-step recipe an author follows is `docs/postgres-store-playbook.md`; this ADR is
  the *why* it cites.

## Update (2026-09-20) -- fast-fail-on-saturation refines rule 2(a)'s bound

Rule 2(a) ("Runtime acquires are always bounded") let a caller's own timeout run to completion
even when the shared pool was ALREADY fully saturated at the moment of acquire -- no idle
connection and no spare capacity to open one. Governance finding `up-2146-a2r1-httplib-worker-
cascade` (#2146 A2-R1 Gate 8) found the shared pool's default worker-to-connection ratio
(~264:16 httplib workers per pool `size`) makes that saturation a foreseeable steady state, not
a rare edge case -- so every `try_acquire_for`/`with_txn_for` caller blocking up to its own
acquire timeout while saturated can, at volume, exhaust the httplib worker pool itself and stall
unrelated routes (auth included), not just the route that happened to hit the saturated pool.
The affected range is wider than a `kReadTimeout`/`kWriteTimeout` shorthand suggests: individual
stores' own acquire timeouts run from 1500ms up to `AuditStore::kReapTimeout{8000}` (the
retention reaper), `LicenseStore::kValidateTimeout{10000}`,
`AppPerfRollup::kRollAcquireTimeout{5000}`, and `AnalyticsEventStore::kDrainClaimTimeout{5000}`
(#2146 A2-R1 Gate 8 round 4, architect) -- up to a 20x compression at the extreme once clamped,
not merely the 3-8x a 1500-4000ms framing implies.

`PgPool::try_acquire_for` (`pg_pool.hpp`) now clamps the wait to
`min(caller's own timeout, Options::saturated_fast_fail)` (default 500ms) once it observes that
saturated state at entry -- never for a caller that arrives before saturation, and never for the
unbounded `acquire()`/`with_txn()` (construction-only, rule 2(a)'s existing carve-out). This does
not weaken rule 2(a) ("always bounded") -- it tightens the bound precisely when the caller's own
timeout is very unlikely to be honoured by an actual release in time anyway, freeing the calling
httplib worker for other routes instead of pinning it. The default (500ms) is chosen to sit AT OR
ABOVE every currently-deliberately-short acquire/retry timeout already in the codebase (e.g.
`auth_db.cpp`'s `#2396` login-resilience retry, and three call sites that tie at exactly 500ms --
see `Options::saturated_fast_fail`'s doc comment in `pg_pool.hpp` for the full survey) so this
refinement only compresses the long budgets the finding is about, never an already-tuned short
one.

**Scope is uniform across the pool, not read-only.** This is a single shared chokepoint with no
read/write distinction: it applies identically to security- and audit-critical WRITE paths
sharing this pool -- `RbacStore`, `AuditStore`, `QuarantineStore`, `SessionStore`,
`EnginePrincipalStore` among others, all with `kWriteTimeout` well above 500ms. A prior Gate 8
round (round 3, governance ledger row `proc-2146-a2r1-gate8-round2-closed-with-open-blocking`)
sketched a fix scoped only to read-only `*_checked` call sites and explicitly deferred a uniform,
all-callers version as "cross-cutting architecture work deserving its own ADR and sre-reviewed
rollout." The shipped fix IS that uniform version, reviewed and accepted in Gate 8 round 4 rather
than round 3: a failed `with_txn_for` already means "transaction never began" either way (no new
partial-mutation risk), so the change is to the RATE of a pre-existing failure mode under
sustained saturation, not its kind. This does not eliminate the original worker-cascade risk --
it substantially compresses it (Gate 8 round 4, sre: re-derives the residual risk from
HIGH/BLOCKING to MEDIUM given the magnitude reduction, not a structural elimination -- saturation
itself, and the 264:16 ratio driving it, are unchanged by this fix). The differential exposure
this widening adds to already-tracked fire-and-forget audit-write sites (#950, #3185, #4007,
#4526 -- pre-existing, not introduced here) is a separate, disclosed follow-up concern, not a
reason to withhold or narrow this fix.

## Update (2026-09-26) -- the cross-store query-owner seam exists

Section 3 and its Consequences describe the query-owner seam as unbuilt until vuln-graph scoring.
That is no longer accurate: `AppPerfRollup` (`app_perf_rollup.{hpp,cpp}`) is a dedicated query owner
that takes one pool lease and issues schema-qualified SQL across two store schemas, and
`RbacAdminAuthorityOwner` (`rbac_admin_authority_owner.{hpp,cpp}`, PR #4985) is one for the
last-Administrator guard, which needs the `rbac_store` grants and the `auth.users` account state
inside one transaction. The "until then" condition in section 3 (the seam's first consumer) has
therefore run out, since `AppPerfRollup` is that consumer. The rule itself is unchanged: per-store
classes stay single-schema owners, cross-schema work lives in a query owner, and
`RbacStore::unassign_role` delegates to the owner rather than issuing `auth` SQL itself.

## Update (2026-09-30) -- a third consumer, and a named exception for a shared-fragment predicate

A third query owner: `CommandDeliveryFinalizationOwner` (`command_delivery_finalization_owner.{hpp,cpp}`,
#4982), which owns the cross-schema write `CommandOutboxStore::mark_sent_with_target` delegates to —
the fenced `command_outbox_store.outbox` `pending -> sent` transition and
`execution_tracker.executions.agents_targeted` commit in one transaction, on one lease, exactly the
section 3 shape. Nothing about that write needs a new rule; it is recorded here only to keep this
ADR's consumer list current.

The same class also introduces a second SHAPE this ADR had not previously named:
`kPendingOutboxNotExistsClause`, a `static constexpr` SQL fragment (not an owner-executed method)
that spells out, once, what "still owned by the delivery loop" means for a
`command_outbox_store.outbox` row. `ExecutionTracker::reap_stuck_running_executions` embeds this
fragment, verbatim, into its own `WHERE` clauses — including the final atomic
`UPDATE ... WHERE ... RETURNING id` that re-evaluates the full cancel-candidate predicate — and
executes it on `ExecutionTracker`'s OWN transaction/connection. No `CommandDeliveryFinalizationOwner`
instance is constructed to use it.

This is a deliberate, narrow exception to section 3's default shape (an owner that takes its OWN
lease and executes the cross-schema query itself), not a violation of it. The precondition that
makes it correct: the caller needs the predicate evaluated as part of its OWN atomic check-and-act —
here, the reaper's cancel-candidate re-check must be evaluated AS PART OF the cancelling `UPDATE`
itself — on the same connection, inside the same transaction, under the same advisory lock — not as
a separate read whose answer could go stale before the write commits. (This is evaluation-order
atomicity, not a shared MVCC snapshot: Postgres READ COMMITTED gives each statement its own
snapshot, so the predicate's `NOT EXISTS` subqueries still see the data as of the UPDATE's own start,
not a snapshot shared with any earlier read — the `EvalPlanQual` re-check that protects the UPDATE's
locked TARGET row does not extend to those subqueries. See `execution_tracker.cpp`'s own comment on
the atomic cancel UPDATE for the resulting narrow residual.) Answering the predicate on a
separately-leased owner connection first (the normal section-3 shape) would reopen exactly the TOCTOU
the atomic re-check exists to close — a row could flip to outbox-pending between the owner's read and
the reaper's own `UPDATE` committing. A shared text fragment the caller embeds in its own statement
closes that specific window, because it is evaluated by the SAME statement, on the SAME connection,
under the SAME advisory lock as the write it gates.

This shape is not new to the codebase: `LeaderElector::epoch_fence_sql()` (`leader_elector.hpp`) is
the shipped precedent — also "a pure string builder (no connection)" (that header's own words) whose
SQL executes on a caller's own pooled connection, inside the caller's own claim statement, for the
identical reason (a standalone fence read would race a handover between the read and the claim
commit). `kPendingOutboxNotExistsClause` is the second instance of that same pattern.

**When this exception applies, precisely, so a future author cannot cite it as a general escape
hatch:** ONLY when a caller needs the predicate as one conjunct of its OWN atomic check-and-act
statement, where a separately-leased read would introduce a check-then-act race the caller's
transaction is specifically structured to avoid — OR as one conjunct of a preparatory `SELECT` that
runs inside that SAME transaction, under the SAME lock, directly selecting or counting candidates for
that same check-and-act, PROVIDED the predicate text is byte-identical to the one the final
check-and-act re-evaluates atomically. `ExecutionTracker::reap_stuck_running_executions`'s
candidate-count and candidate-select queries are this second case: preparatory reads under the same
advisory lock and transaction as the atomic cancel `UPDATE` that re-checks the identical clause (not
a shared MVCC snapshot — see the note above on READ COMMITTED). It does NOT license a cross-schema
`SELECT` embedded for convenience, run outside the
check-and-act's own transaction/lock, or against a predicate the final mutation does not itself
re-evaluate — nor a fragment a caller could just as well obtain by calling an owner method on its own
lease. The default in section 3 is still owner-executed, and this exception is for the one case that
default cannot serve: a predicate that must be evaluated INSIDE somebody else's transaction, not its
own. Adding a third instance of this shape should point back to this paragraph, not merely to
`kPendingOutboxNotExistsClause`'s doc comment, so the precondition is re-checked each time rather than
copied as a template.

## Update (2026-10-04) -- a fourth query owner: CredentialChangeOwner

A fourth query owner: `CredentialChangeOwner` (`credential_change_owner.{hpp,cpp}`, #5342), the ONLY
writer of an existing local account's `auth.users.password_hash` (the self-service change and the
administrative reset). One `pool.with_txn_for` on one lease, schema-qualified SQL across three
schemas: `SELECT ... FROM auth.users ... FOR UPDATE` (classification under the lock), the guarded
credential `UPDATE` (which also wipes a provisional TOTP secret and, for a reset, clears the
lockout), `DELETE FROM session_store.sessions`, the success audit row(s) in
`audit_store.audit_events`, and LAST the `session_store.session_meta` write-generation bump (every
session create/revoke shares that row, so the owner waits on nothing while holding it). The change, the account's
sessions, its provisional MFA state, its lockout and the audit evidence therefore commit or abort
together — there is no compensating write.

Two own-schema seams were extracted so the owner reuses, never copies, each store's statements --
the same shape `rbac_store_sql_helpers.hpp` gives `RbacAdminAuthorityOwner`:

- `session_store_sql_helpers.hpp` (`session_sql::delete_user_sessions_in_txn`,
  `session_sql::bump_generation_in_txn`, and their composite `session_sql::invalidate_user_in_txn`)
  -- the ONE "revoke every session of a user" statement pair; `SessionStore::invalidate_user` runs
  the composite, the owner runs the two halves split around its audit INSERT.
- `AuditStore::log_in_txn(PGconn*, const AuditEvent&)` -- the same sanitize + INSERT as
  `AuditStore::log()` (which is now exactly "lease + `log_in_txn` + `count_committed`"), issued on
  the caller's open transaction; the caller bumps the success bucket via
  `AuditStore::count_committed` only after its own commit. This is the audit store's section-3
  seam: any other mutation whose audit row must commit with it uses `log_in_txn` inside its owner's
  transaction (#5360 tracks moving the remaining "audit after commit + rollback" routes onto it),
  never a second INSERT.

Lock order (documented in the owner header; a change inverting it can deadlock): the `auth.users`
row, then `session_store.sessions` rows, then the `audit_store.audit_events` INSERT, then LAST the
`session_meta` `write_generation` row. It is acyclic against every other holder because no
`session_store` transaction touches another schema (nothing holds `session_meta` and then waits on
`auth.users`), no audit writer touches `session_store`, the locking post-mint re-read
(`AuthDB::recheck_role_locked`) takes `auth.users` only after its own session INSERT has committed,
and `RbacAdminAuthorityOwner` takes `principal_roles` before `auth.users` and never a session or
audit lock (superseded for `deactivate_account` by Update 2026-11-13 and for the user `Administrator` unassign by the Update 2026-11-16 titled "the user `Administrator` unassign takes the target's `session_store.sessions` rows", both below). Like the RBAC owner, it is correct only because `AuthDB`, `SessionStore` and
`AuditStore` share ONE pool/database (ADR-0006); a split onto separate databases fails every
statement closed, never a silent partial write.

## Update (2026-10-12) -- a fifth query owner: DexAppVersionFailuresOwner

A fifth query owner: `DexAppVersionFailuresOwner` (`dex_app_version_failures_owner.{hpp,cpp}`), the
read behind the per-version crash and hang join of the fleet app-performance report. It is a READ
join across `guaranteed_state_store.guardian_observations` and `app_perf_daily_store.app_perf_daily`
on one lease (`pool.with_txn_for`, `SET LOCAL statement_timeout`, one statement), so the crash and
hang events and the devices that were sampled for the same version come from one population, one
window and one snapshot: the rate's numerator (events on exposed devices) and denominator (exposed
devices) cannot be taken from two stores without risking a version that was sampled on few of its
devices reading as a regression. A degraded read returns `std::nullopt` (the typed failure the REST
and MCP surfaces turn into a 503 / internal error), distinct from an engaged empty result. Nothing
about the rule changes: the owner borrows the pool, issues schema-qualified SQL, and no per-store
class gained a cross-schema method.

## Update (2026-11-02) -- a sixth query owner: SoftwareTitleDimension

A sixth query owner: `SoftwareTitleDimension` (`software_title_dimension.{hpp,cpp}`), the
software-title normalisation pass. It reads `software_inventory_store.title_triples` (the distinct
installed-software titles with exact device counts, rebuilt hourly inside the catalogue rollup) and
writes `product_registry_store.title_dimension` and `product_registry_store.curation_queue`, and
reads the registry's aliases and products, all on ONE lease per pass (`pool.with_txn_for`). Each
pass sets `SET LOCAL statement_timeout` and then takes a `pg_try_advisory_xact_lock`; a loser
skips. The alias and product reads are keyed (`source = ANY(...)` with the exact `pack:`/`curated:`
sources of the page's ecosystems, then `raw_name = ANY(...)` and `norm_key = ANY(...)`) static
helpers on `ProductRegistryStore` that take the owner's pinned connection, so the pass never needs
a second pool lease. Neither store grows a cross-schema method: the registry owns its schema, the
pack load and the alias reads; the inventory store owns `title_triples`; the owner borrows the pool
and issues schema-qualified SQL. Each pass is one transaction (a crash leaves no partial batch),
writes are upserts keyed on the title triple, and only unsettled titles are SELECTED (a replay is a
no-op; selection, not every write, is what is changes-only). The hourly queue reconcile writes only
the open rows whose device count moved or that are a day stale. Section 2(b) holds: nothing slow
happens while the lease is held. The only work between the statements is bounded lookups over one
page (at most 2,000 titles: normalise each, hash-map lookups into the two keyed reads), which is
milliseconds; no product scan or fuzzy matching runs in the lease. A cooperative cancel and a 60 s
wall budget are still polled inside the resolve loop as a guard, not as the bound, since that loop
is covered by no SQL timeout. A degraded pass rolls back and keeps last-good.

Stale-sentinel contract, binding on every registry writer (`ProductRegistryStore::upsert_product` and `upsert_alias` implement it, and the curation routes that will call them inherit it): a registry write that can change
a title's resolution sets the affected `title_dimension.pack_version = ''` in the same transaction,
and that write MUST first take the blocking `pg_advisory_xact_lock(hashtextextended(
'software_normalization', 0))` that every pass tries. Without the lock a pass that selected the row
before the mutation commits would upsert it afterwards, stamping the current pack version over the
sentinel and losing the invalidation. The sentinel and normaliser-version rule are stated in
`product_registry_store.hpp`.

Retention (recorded decision). `title_dimension` is permanent by design and unbounded: its accepted
bound is "the distinct (name, publisher, ecosystem) titles ever seen", and titles that embed a
version in their raw name churn rows over time. No prune ships, because a dimension row is the
identity later installs will join to; a later prune would be a separate clock-based retention pass
and would route through the clock-guarded-retention rule. `yuzu_software_titles` is the size signal.
The queue's prune is not retention: it is a derived-set reconcile against the current
`title_triples`, regenerable from `title_dimension`, and it deliberately has no would-wipe guard (an
empty `title_triples` empties the open queue; only each row's `first_queued_at` is lost, and
`rejected` rows are never deleted).

Input bound. A triple whose name, publisher and ecosystem together exceed 2,400 bytes is left out
of `title_triples` at the rollup, because that table's primary key is a btree over the three text
columns and Postgres refuses an entry beyond about 2,704 bytes, which would otherwise roll back the
whole hourly refresh. Such a title is not normalised. The catalogue rollup's own
`catalog_rollup_grain_key` has the same class of limit and is not changed here.

## Update (2026-11-08) -- the runner records and checks each migration's hash (#7158)

Decision. Option (a) of #7158: `PgMigrationRunner` records the SHA-256 of every applied
migration's SQL in `public.yuzu_schema_migrations (store, version, sha256, recorded_by, recorded_at)`,
written in the transaction that bumps `schema_meta` (an UPSERT, because a rewound `schema_meta`
re-applies a version), and every `run()` compares the recorded hash of each version at or below
the recorded schema version with this build's text. Option (b), a per-store projection smoke-read
adopted by every store, is not mass-adopted: it needs a hand-written probe per store and detects
only a missing column, not a changed type, constraint or index; it stays the second line of
defence (playbook "Runner guards").

A mismatch fails the store closed: `run()` returns false and the store does not open. For
nearly every store that stops the server from starting, but three do not make a failed `run()`
fatal: `analytics_event_store` (degraded for the run), `crypto_dashboard_layout_store` (a recorded
exception: layouts answer 503) and `leader_elector` (the server boots with its leader-only loops
paused; the elector re-runs `run()` every election cycle and meets the same refusal, so it does not
recover until the database is repaired). The operator signals are the `PgMigrationRunner: store
'<store>' recorded migration` log line and the `yuzu_server_leader_*` metrics.

This is deliberately not the #3894 posture. A database ahead of the binary is off-procedure,
and the ahead check itself does not refuse, because a refusal would be a second failure. A
recorded version whose text differs is on-procedure (same build lineage), the build knows exactly
what is wrong, and the alternative is the fail-open at the first query that the issue names. One
sub-case is the exception: a database that is ahead AND carries edited text for a version this
binary also knows does refuse (a second failure, refused on purpose, with no separate ruling
recorded in #7158; see the `PgMigrationRunner::run` header). There is no override flag and there was
no warn-only phase: drift can only be detected against a hash this feature wrote, so introducing
it cannot refuse any existing database.

Hash identity is the exact bytes of `PgMigration::sql`, with no normalisation, because
normalising would hide a real change. Every migration at this change is a deterministic function
of fixed text (52 of 58 vectors are pure literals; the other six build text from compile-time constants or,
for `instruction_store`'s v3, generate it at first call from a fixed column list), so the bytes are
the same in every process and deployment. A migration must stay that way: no clock, locale,
environment, address or unordered-container iteration may reach its text.

The table is named `yuzu_schema_migrations` because `public` is shared with whatever else lives in
the database. A foreign `schema_migrations` table (golang-migrate, Rails) would make the
`IF NOT EXISTS` skip silently and fail every store on a missing column. Flyway's default,
`flyway_schema_history`, does not collide.

Trust on first use. A version applied before the table existed has no row. It is recorded as
first seen with `recorded_by = 'tofu'`, so an auditor can tell it from a hash verified when
applied (`'apply'`). The write takes the per-store advisory lock and re-reads, so two processes
cannot both believe they verified; steady state takes no lock. Not detected, and excluded by the
hard-cutover deployment contract: drift that predates the table, and a database that two build
lineages touched (a long-lived newer replica records whatever an older binary applied, with the
newer text).

What this is not. It detects accidental or procedural drift. It is not tamper evidence: whoever
can write `yuzu_schema_migrations` can also rewrite `schema_meta`, a deleted row is simply recorded
again as `'tofu'`, and `recorded_by` is not authenticated. A rewound `schema_meta` that re-applies
an idempotent migration overwrites its recorded hash by design. A questionnaire must not cite it as
a data-integrity control. A recorded hash that is not 64 lowercase hex digits is refused with its
own message, never compared.

A version that is at or below the recorded version and that this binary also carries is judged
even when the database is ahead of the binary's vector (#3894), so a downgrade onto edited text now
refuses with a diagnosed log line where it used to warn. Versions above the recorded version, and
versions this binary does not carry, are never judged.

Operator consequence: an in-place edit of an already-applied migration now refuses the boot
(`docs/user-manual/upgrading.md`). The golden-hash CI test (#3895) is the matching author-side
guard and should ship in the same release, so that an edit to shipped text is stopped at the
source and not discovered at the first customer boot.

## Update (2026-11-09) -- `pg::exec_params` refuses a NUL byte in a bound text parameter

`pg::exec_params` (`pg/pg_exec.hpp`) binds text-format parameters, and libpq reads such a value as a
C string, so an embedded NUL byte ended the value early instead of reaching the server. The helper
now refuses a bound text parameter that contains a NUL byte: the call returns a failed result
(SQLSTATE 22021, "parameter $N contains a NUL byte") and the caller's statement is not executed.
The value is never echoed. An open transaction aborts exactly as it does for any other failed
statement, so a caller that runs inside `with_txn_for` rolls back as it already does for a failed
query. A caller that manages its own `BEGIN` with `pg::PgTxn` gets `false` from `commit()` when a
statement aborted the transaction (the guard rolls it back at once); `PgPool::with_txn*` already
refused to commit an aborted transaction. A failed statement recovered with `ROLLBACK TO SAVEPOINT`
still commits. Only NUL is refused; tab, newline and the rest of the control range are valid text and
are bound unchanged. The refusal is produced by a server-side `DO` block, so it needs `USAGE` on
`plpgsql`, which every database has by default.

A trust boundary (a route or tool that takes the value from a client) should validate first, so the
client receives a client error (400 or -32602) rather than a store failure. `sanitize_pg_text`
remains the rule for free text that should be kept: it replaces the byte and stores the rest. The
only direct-bind exceptions, which call `PQexecParams` themselves and are not covered by the
helper, are `pg/secret_codec.cpp` and `pg/pg_migration_runner.cpp`.

## Update (2026-11-13) -- `RbacAdminAuthorityOwner` now takes the `session_meta` row, last, in `deactivate_account`

The 2026-10-04 entry says `RbacAdminAuthorityOwner` "takes `principal_roles` before `auth.users` and
never a session or audit lock". That is no longer true of the session half. When a `SessionStore` is
wired, `deactivate_account` calls the session store's own one-copy helper
`session_sql::bump_generation_in_txn` (`session_store_sql_helpers.hpp`) as the last statement of its
transaction, so the account going inactive and the session write-generation bump commit together (a
replica then clears its validate cache on its next generation poll whether or not the later session
wipe succeeds). The owner therefore touches a third schema, `session_store`, but through that
helper rather than a copy of its SQL, and it still takes no audit lock. The lock edge is the
`auth.users` row, then the `session_store.session_meta` `write_generation` row, taken last, the same
position `CredentialChangeOwner` takes it in. It is acyclic because no `session_store` transaction
takes an account or RBAC lock, so nothing that holds `session_meta` waits on one after taking it.
The wait on that row is bounded per lock by the lifecycle `lock_timeout` the owner installs; session
create and revoke writers install no timeout of their own and run under the pool defaults.
A failed bump aborts the deactivation (the account stays active, a store failure to the caller).

## Update (2026-11-16) -- the user `Administrator` unassign takes the target's `session_store.sessions` rows

The 2026-10-04 entry says `RbacAdminAuthorityOwner` "takes `principal_roles` before `auth.users` and
never a session or audit lock", and the 2026-11-13 entry narrowed that to the `session_meta` row in
`deactivate_account`. A second session-side lock class now exists. When `RbacAdminAuthorityOwner::unassign_role`
removes a USER `Administrator` grant (a `principal_type` of `user`, role `Administrator`, and the DELETE
removed a row) and `RbacStore` is in its default `SessionGenerationMode::kBumpSessionGeneration`, the same
transaction ends the target's JIT elevation: it takes ALL of the target's `session_store.sessions` rows
`FOR UPDATE`, ordered by `token_hash`, with no elevation predicate
(`session_sql::lock_user_session_rows_in_txn`); then zeroes `elevated_until_ms` and `elevation_issued_ms`
on the rows whose `elevated_until_ms` is nonzero (`session_sql::clear_user_elevations_in_txn`, a separate
statement so its snapshot sees an elevation a writer committed while the lock was awaited); and, only when
at least one row changed, takes the `session_store.session_meta` `write_generation` row
(`session_sql::bump_generation_in_txn`). It is a data write into `session_store` from the owner, not
only a bump, and it still takes no audit lock.

Lock order of that transaction (the owner header banner is authoritative): the `principal_roles` rows
(every active-user `Administrator` grant, ordered by `principal_id`), then one `auth.users` row (only
when the removed grant was not already in the locked set), then the target's `session_store.sessions`
rows, then the `rbac_meta` `write_generation` row, then the `session_meta` `write_generation` row LAST,
then COMMIT. Every statement after the first runs under the lifecycle `lock_timeout` (2000 ms) and a
15 s `idle_in_transaction_session_timeout` that the unassign installs as its first statement for every
attempt at a USER `Administrator` unassign, whether or not its DELETE then removes a row; every other unassign keeps the pool defaults and touches no `session_store` object. Any
failure aborts the transaction and the grant removal rolls back (fail closed).

The owner reaches `session_store` SQL only through the `session_sql::` helpers in
`session_store_sql_helpers.hpp`, never a `session_store.` literal of its own
(`tests/test_session_account_gate_wiring.py` pins this lexically, as a tripwire and not a proof). The
statement in `clear_user_elevations_in_txn` is the one exception to that header's "one definition"
rule: `SessionStore::clear_user_elevations` writes the same statement out for its own transaction, and
the two must be kept in step.

Acyclicity rests on the same argument as before: no single-row session writer takes an RBAC or account
lock, so nothing that holds a `sessions` row or `session_meta` waits on `principal_roles` or
`auth.users`. It is weaker for the new rows. Two multi-row writers on one user's sessions
(`invalidate_user`, the reaper's DELETE, `delete_user_sessions_in_txn` and
`SessionStore::clear_user_elevations`, which the eligibility revoke runs) can still deadlock with the
unassign on row order; Postgres aborts one victim, and when that is the unassign it rolls back as a
retryable store failure (REST `503`, MCP internal error with a retry hint). The one-pool requirement
now covers `SessionStore` as well as `AuthDB`: the unassign is correct only because `RbacStore`,
`AuthDB` and `SessionStore` share ONE pool/database (ADR-0006), and a split, or a missing
`session_store` schema, fails the statement and rolls the unassign back rather than answering success
while the elevation survives. There is no per-user cap on session rows, so the row lock and the clear
touch every row the user holds; that count is bounded only by the 8 h absolute session lifetime, the
session reaper and the per-IP login rate limit, and was not measured.

## Update (2026-11-16) -- a seventh query owner: DexAppUsageOwner

A seventh query owner: `DexAppUsageOwner` (`dex_app_usage_owner.{hpp,cpp}`), the read behind the
fleet application usage model of the Digital Employee Experience (DEX) Apps list. It is a READ join
across `app_usage_store.agent_last_used`, `app_usage_store.usage_state` and
`guaranteed_state_store.guardian_observations` on one lease (`try_acquire_for`, then `with_txn_on` on that lease, `SET
LOCAL statement_timeout`, one statement). One statement matters for the same reason as the fifth owner:
usage collection can be off per device, so crashes and hangs counted on every online device over
usage from only the reporting devices would overstate the exposure rate. The usage totals, the
exposed events and the reporting count therefore come from one population. A device counts only when
the server received its usage state within the last 48 hours (`usage_state.last_seen`, the server's
receipt time, never the agent's collection time); stale devices are counted separately and add
nothing else. Events are cut at both ends of the window, so a future-dated observation never enters
a numerator. The owner returns aggregates per application and cell and never an agent id. A degraded
read (no connection in the bounded acquire, a statement error or timeout, an index out of range)
returns `std::nullopt`, distinct from an engaged empty result. Nothing about the rule changes: the
owner borrows the pool, issues schema-qualified SQL with bound parameters, and no per-store class
gained a cross-schema method.

Update (2026-11-17): `read` now returns `std::expected<DexUsageRead, DexReadFault>` and no longer
returns `std::nullopt`; this supersedes the `std::nullopt` sentence above. The fault is one of
`pool_acquire_timeout` (no connection within the bounded `try_acquire_for`), `query_error` (an index
out of range, or a failed statement, `BEGIN` or `COMMIT` on the leased connection),
`statement_timeout` (SQLSTATE 57014) or `concurrency_budget` (an in-flight budget of 4, never wider
than the Apps stability read's own, refused at once rather than queued behind the pool). The owner
takes the lease with `try_acquire_for` and runs the transaction on it with `with_txn_on`, so an
acquire timeout and a transaction failure are told apart. Each fault counts
`yuzu_server_guardian_read_degrade_total{reason, source="dex_usage"}`. The owner also keeps a
sustained-timeout state: three or more consecutive statement timeouts whose unbroken run is at
least two minutes old (any success resets both) are reported to the surface as `fleet_too_large`
instead of the retryable `statement_timeout`. A stall shorter than two minutes stays retryable; only a
success resets the run, so a database-wide stall of two minutes or more can reach `fleet_too_large`
too. The freshness cut is a width (48 hours) applied to the database's own `now()` inside the one
statement, never an instant taken from a replica clock, so a replica clock that is out of step with
the database cannot move the fresh and stale counts.

## Update (2026-11-16) -- an eighth query owner: MfaDisableOwner

An eighth query owner: `MfaDisableOwner` (`mfa_disable_owner.{hpp,cpp}`, #6079 PR 2c), the only
operator-initiated path that clears an ENROLLED factor while leaving the account active (the Settings
disable and the host break-glass `--mfa-reset`); account deactivation clears it incidentally through
`soft_delete_user_in_txn` and ends sessions in a separate step. It copies `CredentialChangeOwner`'s shape: one `pool.with_txn_for` on one
lease, schema-qualified SQL across `auth`, `session_store` and `audit_store`, a txn-scoped
`lock_timeout`, and no compensating write. In one transaction it clears the factor and deletes the
recovery codes (`auth_sql::clear_mfa_factor_in_txn` in `auth_db_sql_helpers.hpp`, the ONE copy of
those statements, which `AuthDB::mfa_disable_report` also runs), deletes every durable session of
the account (`session_sql::delete_user_sessions_in_txn`), inserts the OUTCOME audit row
(`AuditStore::log_in_txn`) and LAST bumps the `session_meta` write generation
(`session_sql::bump_generation_in_txn`). The clear, the session delete and the outcome row therefore
commit or abort together; the caller's `attempted` intent row is written before, outside the
transaction, and still fails closed. The one indeterminate case is a connection lost exactly at
COMMIT. The lock order is `CredentialChangeOwner`'s, with the same acyclicity argument: the
`auth.users` row, the `session_store.sessions` rows, the `audit_store.audit_events` INSERT, then the
`session_meta` row last; a clear of an account with no verified factor that leaves its sessions alone
takes only the first and the audit INSERT. As with the other owners it is correct only because
`AuthDB`, `SessionStore` and `AuditStore` share ONE pool/database (ADR-0006); a split fails every
statement closed, never a silent partial write.

## Update (2026-11-27) -- a ninth query owner: AccessReviewGrantOwner

A ninth query owner: `AccessReviewGrantOwner` (`access_review_grant_owner.{hpp,cpp}`, #6969), the read
behind the Periodic Access Reviews grant spine: every role grant at fleet scope
(`rbac_store.principal_roles`) and at management-group scope
(`management_group_store.management_group_roles`, LEFT JOINed to `management_groups` for the name). It
is ONE statement on one lease (`try_acquire_for`, 2 seconds), so a grant moved between the two tables by
a concurrent writer is listed exactly once, never twice and never zero times, and a role row and its group
name cannot disagree. The guarantee covers the grant spine only: the role-permission memo and the roster
reads `build_access_review` makes are separate statements. A degraded read (a null owner, a pool-acquire
timeout, a failed statement or a group role row with an empty group id) is an `unexpected` error, never a
partial or fleet-only list; each failure of the pool or the statement counts
`yuzu_access_review_grant_read_degrade_total{reason}` (`pool_acquire_timeout` or `query_error`), and a null
owner is not a read, so it does not move the counter. A group
role row with no group row is kept with an empty name. The owner also carries one admission counter, an
in-flight budget (default three) on building the access-review population: a request past it is refused
(`reason="concurrency_budget"`, built nothing, never queued or shortened). Nothing about the rule changes: the owner borrows
the pool, issues schema-qualified SQL, and no per-store class gained a cross-schema method. It is correct
only because `RbacStore` and `ManagementGroupStore` share ONE pool/database (ADR-0006); a split fails the
statement closed with an undefined-table error, never a half population. It applies no authorization: the
caller's `AccessReview:Read` gate is the surface's duty.

## Update (2026-12-06) -- `pg::PgTxn::commit()` is `[[nodiscard]]`

`commit()` returns `false` when the transaction is not known to have persisted. That includes a
COMMIT whose answer was lost with the connection, which the server may have applied, so `false` is
never proof that nothing was written. A caller that drops the result now draws a compiler warning
(the build does not treat warnings as errors, so `tests/unit/server/test_pg_raii.cpp` also pins the
attribute lexically). The one bare discard in the tree, the seed-time grant lambda in `rbac_store.cpp`
(`seed_defaults`), now logs the failure and carries on, so a later grant in the same seed still
applies. Three sites in `revocation_source_store.cpp` discard the result with an explicit `(void)`:
`list()` and `get()` close a read-only snapshot transaction after the rows are loaded, and the
unchanged branch of `replace()` closes a transaction that wrote nothing. They carry no comment of
their own, because there is no write for the answer to confirm; a new discard of this kind must say
why the answer cannot matter.

## Update (2026-12-06) -- a tenth query owner: CollectionSettingsOrphanOwner

A tenth query owner: `CollectionSettingsOrphanOwner` (`collection_settings_orphan_owner.{hpp,cpp}`, #7274),
the pass that removes the collection settings (`settings`) and the settings history (`settings_history`)
of a management group that no longer exists. The settings store has no foreign key to the group (a
cross-schema key is banned, ADR-3018 D4), so a deleted group left its document and up to 200 history rows,
which carry the writing user's name. The owner READS
`management_group_store.management_groups` and DELETES from `software_collection_settings_store`, in one
transaction with one deleting statement (the first boot pass adds a read-only count before it) on one
pooled lease from `with_txn_for` with a 1 second nominal deadline (a saturated pool fails fast at 500 ms,
a connect can overrun the lease, and the transaction also runs BEGIN, the transaction-local settings and
COMMIT, so 1 second is the lease ceiling, not the worst case of a call), after a transaction-local
`lock_timeout` of 1 second and `statement_timeout` of 5 seconds. It reads no `auth` or `rbac_store` table.
No per-store class gained a cross-schema method, and it applies no authorization (nothing is read for a
caller). It is correct only because `ManagementGroupStore` and `SoftwareCollectionSettingsStore` share ONE
pool/database (ADR-0006); a split fails the statement with an undefined-table error and reaps nothing.

It takes no lock in `management_group_store`, so it cannot join a cycle with a group delete, update or
membership delete; it locks the settings rows of the groups it picked ascending with `SKIP LOCKED`, so a
row another transaction holds is skipped and kept with its history. Every pass first requires the root
group row (the root-only guard); the boot pass also requires at least one non-root group (the strong
guard), and ONE cap of 200 groups covers settings orphans and history-only orphans together. Callers: after
a confirmed group delete (the REST route and the Settings page, after their audit rows), once at boot, for
one group after a settings write that may have landed, and for one group when a group-delete handler
answers 404 or `outcome_unknown` (a retried delete after a lost reply). There is no background thread and
no `background_jobs.hpp` row. Each pass counts
`yuzu_server_collection_settings_orphan_sweep_total{trigger,result}` after the commit is acknowledged (the
`failed` count is published either way). The owner's banner records the lock order, the two guard variants
and their residual, the single cap, the history arm (boot only), the id-reuse residual and the rejected
alternatives.

The reap is a convergent AFTER-COMMIT pass, not part of the group delete's transaction: the delete commits
first and the pass removes whatever the groups table no longer lists, so a failed or skipped pass leaves
rows that a later pass removes (a pass DECLINED by the would-wipe rule below is different: its set is
retained for as long as the rule holds and is not queued), and it is called from request handlers and at
boot, after another store's commit. It writes no audit row; the group ids of a pass are in the log (the first 50) and the
`collection_settings.update` audit rows keep each write's text.

A restart reaps what a crash left only once a non-root group exists and the would-wipe rule does not decline
it: the boot pass uses the strong guard, which declines when the root is the only group. A delete retried after a lost reply is covered by the
single-group reap on the 404 and `outcome_unknown` arms. That reap covers only the named group, not its
descendants, and not an operator who never retries, so those cases stay a residual (a later group delete's
pass, or a restart once a non-root group exists, removes them, unless the would-wipe rule declines it); the
other residual is a crash before any reap with only the root group left.

Recorded residual (not yet accepted by the owner; mitigation below, risk-register entry proposed in the
SOC 2 document): a PARTIAL loss, or an older per-schema restore, of
`management_groups` that keeps the root row makes a later pass reap the settings AND the actor-bearing
history of every group the table no longer lists. The cap is 200 groups per pass, up to 2000 per boot per
replica, and is not a bound across restarts or replicas; the targeted per-group statement has no cap and no
would-wipe check. A would-wipe guard on EVERY general pass (each boot pass and the pass after a group delete)
declines (result `would_wipe` on that pass's trigger, a WARN with both numbers and the first 50 orphan ids)
when the orphan groups exceed `max(50, half of total)`, where `total` is the orphans plus the LIVE groups whose
settings row is a day or more old by the database clock (amended 2026-12-07 by owner decision, "harden the
denominator in code": a fresh live group never dilutes the verdict, so a tree re-created after a loss cannot
raise the bar for a day; a live group with no settings row never counts; the orphans are counted over the
groups holding settings or history at boot and the groups holding settings after a group delete) and the
guard would not decline (the root exists; at boot also a non-root group; a root-only boot is the guard's own
decline, not `would_wipe`, while a delete that empties the tree to the root is judged by the verdict alone).
The verdict is computed inside the sweep statement, so verdict and delete are one statement on one snapshot,
with the three numbers (floor, fraction, age) passed from the owner's constants. A decline lasts as long as
the rule holds, and the rule can stop holding without an operator step: the set is retained while the rule holds,
no bulk pass reaps it, and every later group delete is declined too; it is reaped, 200 groups per pass and
irreversibly, by the next boot or group-delete pass once the rule stops holding (the orphans reduced to 50 or
fewer one at a time by the targeted reap, or the aged live groups growing to equal them, which the passage of
time alone can bring about as live rows age, for example after a lost tree is re-created by hand with settings).
Any successful settings write re-stamps its group's `updated_at`, so a job that writes every group's settings daily
keeps the aged count low (the safe direction: it keeps a decline in place or brings one on). The first boot pass also runs a read-only count whose snapshot decides a root-only decline once (a
count-declined pass never runs the sweep statement) and supplies the logged counts; a root-only boot decline over
more than 50 orphans logs a WARN with the count. Passes 1..9 of a boot cannot be blocked by arithmetic once pass 0
passed by its own reaping (a concurrent writer or another replica can still make a later pass decline, which is
the safe direction). It is a partial mitigation, and the threshold is not a bound on the loss: the residual is an
orphan set at or below `max(50, half of the orphans plus the aged live groups)`, which is reaped in full at 200
groups per pass, a figure over the aged live groups that grows by itself (passive aging: the passage of time alone ages live
rows, with no actor; an actor needs a day, or a forward step of the database clock), and the targeted single-group
reaps carry no check and write no audit row, which makes the per-id `DELETE` of a missing group's id an unaudited
exit from a decline. The reap is irreversible except from a backup, so the whole database
is dumped and restored together.

## Update (2026-12-16) -- an eleventh query owner: FourEyesState

An eleventh query owner: `FourEyesState` (`four_eyes_state.{hpp,cpp}`, #6498, ADR-1009), the ONLY reader
and writer of `approval_manager.four_eyes_state` (one row, `id = 1`, created by the approval store's
migration v5). It follows the shape of `CredentialChangeOwner` and `MfaDisableOwner`: one
`pool.with_txn_for` on one lease, a transaction-local `lock_timeout` and `statement_timeout`, and a
transaction-level advisory lock (`pg_advisory_xact_lock`) so two servers decide one at a time. Its own SQL
names ONE schema, `approval_manager`. The critical audit row is written on the SAME connection by the audit
store's own in-transaction writer (`AuditStore::log_in_txn`, through `four_eyes_critical_audit.hpp`), not
by SQL in this class, so the state change and its `four_eyes.enabled` / `four_eyes.disabled` row commit or
abort together and no per-store class gained a cross-schema method. As with the other owners it is correct
only because `ApprovalManager` and `AuditStore` share ONE pool/database (ADR-0006): a split fails the
statement closed and changes nothing. `ApprovalManager` itself never reads or writes the table. Migration v6
adds a trigger on the table that refuses a direct SQL turn-off and a delete of an on row unless the
transaction set `yuzu.four_eyes_transition`, which `transition` does, and refuses any `TRUNCATE` whatever the
setting; it is a guard against an
accidental edit, not tamper-proof (ADR-1009, "What P1 records as residual"). There is one refresh thread
(`four_eyes_state.refresh`, a `ReplicaSafe` row in `background_jobs.hpp`), started in `run()` and joined in
`stop()`.

## Update (2026-12-26) -- `ScimStore::take_username_turn`: a bounded exception to rules 2(b) and 2(c)

`POST /scim/v2/Users` serialises creates and revives of one `userName` across replicas that share a
database (#6946, ledger g12-1). The only mechanism that spans the handler's several store calls is a
PostgreSQL SESSION advisory lock held on one pooled connection from before the first mapping read
until the handler returns. That breaks rule 2(b) (a lease held across work that is not SQL on that
lease: the handler calls the auth, token, audit and analytics stores meanwhile) and rule 2(c) (the
handler leases further connections while the pinned one is held). It also departs from ADR-2002 §10,
which wants a session-lock holder to be a dedicated, never-recycled connection with connection-loss
fencing; this holder is an ordinary recycling lease. ADR-2002 §10 carries a dated pointer here.

The exception is allowed because every one of these holds, and a change that removes one removes the
exception:

- **Bounded count.** At most `(pool size - 1) / 2` turns are held per replica; a pool of 2 or fewer
  takes no turn and the in-process lock serialises alone. A slot is reserved before a connection is
  leased, so the pinned connections never exceed the cap and a request that cannot get a slot leases
  nothing. A poll holds its slot while it waits for a connection (up to the SCIM store's 1.5 second read
  timeout, `kReadTimeout` in `scim_store.cpp`, or a connect) and for one try-lock statement, and returns it before it sleeps, so sleeping
  waiters do not occupy the budget. The pinned connection is never used by the handler's own SQL, so
  the handler's work needs the connections the cap leaves free.
- **Bounded time.** One deadline (5 seconds, from the lock's construction) covers the in-process
  stripe, the slot wait and the lock acquisition. A request past it answers 503 `Retry-After: 2` with
  nothing changed. The bound covers ACQUISITION only: it does not bound a statement already in flight
  (the pool's `statement_timeout`, 30 seconds by default) or a connect (its `connect_timeout`, 10 seconds by default), so one acquisition can
  overrun the deadline by that much; and once the turn is held, the time the handler keeps it is bounded
  by the handler, not by this deadline.
- **The rest of the pool is protected by bounded acquires, not by the cap.** The cap leaves at least
  one connection per held turn free, but the handler's other stores and every other route lease from
  the same pool under rule 2(a) (a bounded `try_acquire_for`). A pool exhausted by other traffic
  therefore degrades a request to a 503, never to a wait with no end.
- **Fail closed.** The lock statement is sent only behind a noexcept scope guard that unlocks the
  session, or ends it when the unlock fails, if anything between the grant and the owning guard throws
  or the answer cannot be read. Constructing the owning guard allocates and can throw; the scope guard
  stays armed until that construction returns, so the throw releases the lock. Ending the session is
  best-effort: when the unlock fails on a live connection and the end is neither answered nor seen to
  close the connection, the failure is logged and the connection can return to the pool holding the
  lock. A connection this process sees dead does not prove the server has dropped its session: after a
  network partition the server keeps the session, and the lock, until it notices the lost client (TCP
  keepalive on the server), and creates for that `userName` answer 503 on every replica until then.
- **Released before the lease returns.** `PgSessionAdvisoryLockGuard` releases the lock, then the
  lease returns, then the slot is freed.
- **A lost session loses the exclusion, and that is stated.** A failover or a killed backend releases
  the lock with the session, so a create in flight at that moment is serialised by the unique constraint
  on the mapping and the guarded undo alone. No fencing token detects it.
- **A transaction-mode pooler in front of the pool breaks it.** The turn depends on backend affinity,
  as ADR-2002 §10 states for every session-scoped lock. Behind such a pooler the lock and its unlock can
  land on different backends, so the turn does not exclude and a lock can outlive the request. The
  deployment rule in ADR-2002 §10 (no pooler in front of these connections) applies to this lock too.

This is not a template: a store that wants a request-wide cross-replica turn needs its own entry here.
The held-nothing alternative (a claim row under a database-clock lease, or one `pg_advisory_xact_lock`
transaction through a cross-store query owner, rule 3) removes the exception. It is tracked in
#11041.

## Update (2026-12-26) -- AccountPersonStore reads the SCIM link tables and owns triggers on them (a recorded exception to section 3)

`AccountPersonStore` (`account_person_store.{hpp,cpp}`, four-eyes P3, ADR-1009) decides who counts as the same human in an approval decision. Two things it does cross the single-schema rule of section 3, and this Update records both so the next reader finds them here and not only in the store's header.

1. **It reads two foreign schemas' tables.** The resolver (`resolve`, and `read_versions_in_txn` for a caller that already holds a transaction) reads `scim_store.identity_links` and `scim_store.saml_identity_links` in the same statements as its own `principal_version` rows. It issues that SQL itself, schema-qualified, on one lease (`resolve`: one `REPEATABLE READ`, `READ ONLY` transaction, so the person and the version come from one snapshot). It is not a separate query-owner class: the cross-schema read is the store's whole purpose, and its own SQL names no other foreign schema (the audit row of a mapping change is written on the same connection by `AuditStore::log_in_txn`, as in the `FourEyesState` Update above). `read_versions_in_txn` is the section 3 seam: it takes no lease of its own, takes `FOR SHARE` locks on its own rows in ascending principal order, and expects its caller to lock its own row first (the caller's row, then these rows, ascending). It is correct only because both stores share ONE pool and database (ADR-0006); a split fails the statement closed and decides nothing.
2. **It owns triggers on tables of another store.** Migration v1 of `account_person_store` creates two trigger functions in its own schema (`bump_link_version`, `refuse_link_truncate`) and attaches a row trigger and a `BEFORE TRUNCATE` statement trigger to each of the two SCIM link tables, then marks all four `ENABLE ALWAYS`. The row trigger raises the principal's link version and appends one row to `account_person_store.link_change_history` in the same statement as the link change. The statement trigger refuses a `TRUNCATE` (SQLSTATE `23000`): a `TRUNCATE` names no rows, and a trigger that tried to record one would update only the version rows the truncating transaction's snapshot sees, so under `REPEATABLE READ` a link committed after that snapshot would go unrecorded (adversarial review, 2026-12-27). So no writer, present or future, can change a link without the bump and the history row while the triggers are in place; a role that can disable or drop a trigger is outside that claim, and the boot check below catches it only if, at the next start, the trigger is missing or not `ENABLE ALWAYS` (one disabled and set back to `ENABLE ALWAYS` between two starts leaves no trace there). A later `scim_store` migration must not `TRUNCATE` either link table: on an existing database the refusal would fail that migration and the server would not start. The SCIM store's code and migrations are unchanged (owner ruling 2026-12-25: the mapping store owns the triggers). That ruling is what makes this an exception to "no store may grow a cross-schema method". The functions are not `SECURITY DEFINER` and pin their own `search_path` (`pg_catalog, pg_temp`), because a trigger runs with the search path of the statement that fired it; they run with the privileges of the connection that writes the link.

**Order and failure posture.** The store is constructed AFTER `scim_store_`, because its migration attaches to the SCIM tables. Construction fails closed (ADR-0012 section 1) and the server refuses to start when the schema cannot be migrated or when the link machinery is not whole: the three objects it writes (`principal_version`, `link_change_history`, `mapping_version_seq`), both trigger functions, and all four triggers present and `ENABLE ALWAYS` (`tgenabled = 'A'`; `O`, `R` and `D` are refused). The check runs at boot only. `ENABLE ALWAYS` matters: an ordinary trigger is skipped under `session_replication_role = replica` (a logical apply, or a restore procedure that sets that role), and a link change made then would miss its version and its history row. A related hazard is `pg_restore --disable-triggers`: it disables every trigger of a table and re-enables them as ordinary (`O`), so the boot check then refuses to start (the recovery is in the server administration guide).

**What this costs the SCIM store.** A later SCIM migration that drops or recreates either link table silently removes the triggers, and every replica then refuses to start. The migration is applied once (v1), so a restart does not recreate them; the recovery is in the server administration guide ("Account-to-person store: link triggers"). Any change to those two tables is therefore a change to this store's contract.

**What stays the same.** No per-store class gained a lease-exposing method, the owner pattern of the earlier Updates is unchanged, and the `link_change_history` table is written by the trigger (and once by the migration backfill of the links that already existed) and the server has no update, delete or prune path on it (a database role with write privilege can still change it, and a guard trigger is a possible later hardening; a prune would be a clock-guarded-retention decision, `docs/clock-guarded-retention.md`).
