# ADR-0038: GuaranteedStateStore → PostgreSQL (Wave 1)

- **Status:** Accepted — shipped PR #2663, merged 2026-08-08; `guaranteed_state_store.cpp` is
  PG-native (`PgPool`/`pg_exec`), zero live `sqlite3_` calls (comments only), re-verified
  2026-09-07.
- **Owner:** Nathan Dornbrook (platform)
- **Date:** 2026-07-31
- **Deciders:** pg workstream, security-guardian + docs-writer review (Guardian routing per CLAUDE.md)
- **Parents:** ADR-0006/0007/0008 (+Correction), ADR-0009, ADR-0012; conventions from the
  pilot migrations ADR-0036 (ResultSetStore) and ADR-0037 (InventoryStore);
  `docs/yuzu-guardian-design-v1.1.md` §9.1 (schema) + §24 (standing invariants).

## Context

`GuaranteedStateStore` is the server-side Guardian state store (`guaranteed-state.db`
today): five tables — `guaranteed_state_rules` (operator-authored rule rows, the content
`Push` fans out), `guaranteed_state_events` (agent-reported enforcement/violation history,
TTL'd, default 30 d), `guardian_observations` (the ruleless DEX signal projection — PII
class, TTL'd in lockstep with events), `guardian_agent_rule_status` (per-agent×rule
reconcile state), and `guardian_meta` (k/v; carries `policy_generation`, the counter agent
reconciliation is keyed on). High-write (heartbeat/status + observation ingest), a
vuln-graph join input, and the `/dex` analytics substrate (~25 aggregate reads).

It is the first Wave 1 store, next in `docs/postgres-migration-ladder.md` order.

## Decision

Migrate to PostgreSQL schema **`guaranteed_state_store`** (ADR-0008 naming), construction
fail-closed (ADR-0012 §1), on the shared server `PgPool`. The agent side is untouched
(agent stays SQLite; the wire protocol and the `__guard__`/`__observation__` payloads do
not change).

### Schema

The five tables port column-for-column with SQLite idioms translated (INTEGER booleans →
`BOOLEAN`, `TEXT` timestamps stay ISO-8601 `TEXT` where the SQLite store used them —
behavior-preserving; a TIMESTAMPTZ normalisation is a separate, later decision). The
**published enum CHECK constraints must stay byte-identical to the SQLite DDL**: the
H2/G9 cross-check tests bind schema enums to the agent's per-type support arrays — add or
remove a type in both or neither (CLAUDE.md Guardian §). Indexes carry over; the DEX
aggregate reads get the same composite indexes the SQLite store maintains.

### Posture (ADR-0012 §1) — split by table family, decided by consumer blast radius

- **Rules + meta reads: AUTHORITATIVE, type-distinguishable (the catastrophic read).**
  `list_rules`/`get_rule`/`rule_names` feed `guardian_routes`' Push fan-out and the
  baseline deploy surface. A degraded read collapsing to *silent empty* would push an
  EMPTY rule set — a fleet-wide disarm, the Guardian analogue of the pilots'
  `NOT from_result_set:` inversion. These reads move to
  `std::expected<..., std::string>` / `std::optional<Container>`-nullopt-on-degrade
  (playbook "Authoritative reads must be type-distinguishable"), and every push/reconcile
  consumer aborts (503 / no-op push) on degrade — never fans out an empty set it cannot
  distinguish from "no rules configured". Single-object `get_rule` keeps
  found/absent/degraded three-state.
- **Rule/meta writes: fail-hard** (`std::expected`, surfaced to the REST caller; a lost
  rule write is operator-visible config loss). `bump_policy_generation` becomes one
  atomic `UPDATE ... RETURNING` — it is now cross-process state; the read-modify-write
  idiom does not port.
- **Event/observation ingest: FAIL-SOFT** (mirrors ADR-0037 ingest): a dropped
  enforcement-history row is re-derivable operational telemetry from the agent's next
  report cycle; ingest must never block the gRPC thread. Drops are counted
  on the existing `yuzu_server_guardian_events_{dropped,ingest_errors}_total` family —
  a dedicated ingest-dropped counter was dropped in review as a double-count, Gate 4
  consistency SHOULD-1).
- **Status upserts: fail-soft with the same counter** (reconcile heals on the next
  heartbeat), but status **reads** feeding the enforce-gate/dashboard stay
  degrade-distinguishable (empty ≠ unknown).
- **DEX analytic reads: deferred widening (explicit, playbook-sanctioned).** The ~20 DEX
  aggregate reads keep their plain `std::vector<T>` signatures THIS PR (empty-on-degrade,
  behavior-identical to the SQLite store today), because the type change fans out to ~68
  call sites across five consumer files (dashboard fragments need the htmx 200+inline-note
  convention, REST twins 503, MCP a third shape) — each an individually-reviewed decision,
  not a mechanical sweep, and none feeds an enforce/target decision (the playbook's
  deny-or-benign class; same deferral the ResultSetStore pilot recorded for
  `list_by_owner`/`members`/`lineage`). What this PR DOES land at the store seam:
  `yuzu_server_guardian_read_degrade_total{reason}` + `DegradeSampler` logging on every DEX read
  (a degrade is counted and visible even while the return stays empty). The
  `std::optional` widening + per-route degrade sweep is a tracked follow-up (issue filed
  with this PR), amendable per-file. The `kDexCohortFloor` no-singling-out flooring stays
  where it lives today (model/route layer), untouched.
  The type-distinguishable set THIS PR: `list_rules` / `get_rule` / `rule_names` /
  `rule_names_for` (Push/reconcile inputs), `agent_rule_statuses` /
  `agent_rule_statuses_for_agent` (enforce-gate/census input), and
  `current_policy_generation` (`std::optional<uint64_t>`, nullopt-on-degrade — added in
  the Gate-2 fold so a degraded generation read aborts the push/reconcile instead of
  reading as generation 0) — the catastrophic-read set — plus all write paths.

### Backfill (ADR-0009) — mandatory, all five tables, one transaction

Rules and meta are operator-authored config and the generation counter — losing them
disarms or re-arms Guardian incoherently; events/observations are *bounded* (30-day TTL)
but NOT re-derivable (agent-reported history, and the observations projection is
works-council-audited PII whose disposal evidence we keep); status is cheap and keeps
reconcile warm. So: single-transaction backfill of all five tables from the legacy
`guaranteed-state.db`, idempotent via a `sqlite_backfill` marker row (ADR-0036 shape —
never row-count-inferred), per-row SQLSTATE discrimination exactly as ADR-0037 H1 settled
it (22xxx/23xxx/54xxx = skip + persisted `skipped_bad`; anything else aborts UNSTAMPED and
the boot log carries the operator remediation line). Legacy file retained read-only for
one release. **Amended (#2663, security-guardian review):** events/observations are
copied UNCONDITIONALLY, `ttl_expires_at` included — the original design (TTL-expired
rows skipped at read time, WHERE-clause, bound to the migrating replica's own
`now_epoch()`) made a retention decision outside the clock-guard machinery entirely,
with no anchor, sanitiser, cap, or decline; a migrating host whose clock read ahead at
first boot could silently and permanently exclude a genuinely-live row. Mirrors
`AuditStore::migrate_from_sqlite`: the guarded `reap_expired()` is the sole authority on
what has expired, draining any already-expired legacy row itself, capped and counted
like any other row, rather than the migration silently deciding first. Trade-off: a
large expired legacy backlog now drains at the reaper's cap pace (~10k/pass, hourly)
instead of being excluded instantly — acceptable, since it now produces disposal
evidence (reap counters) rather than silent exclusion, better serving this section's
own works-council continuity argument.

### Retention (the part that must not port as-is)

The SQLite store's background cleanup thread issues **bare wall-clock TTL deletes** on
`guaranteed_state_events` + `guardian_observations` — on the routed-concern
"Clock-guarded retention" non-compliance list (#2508). The port adopts the **#2496
`gc_sweep` reference shape** (first PG implementation of the guard): shared
`gc_meta`-style rows (`last_pass_now`, `last_anomaly_facts`, `bootstrap_settled`) in the
store schema, one sweeping replica per pass via
`pg_try_advisory_xact_lock('guaranteed_state_store:reap',0)`, outcome probe excluding
implausibly-ahead rows — the horizon is derived from this store's own `retention_days_`
(`pg_now + retention_window_secs + kReapTtlFutureSlackSec`, matching `audit_store.cpp`'s
`datable_horizon` shape, own constant), not a fixed guess, so no accepted
`--guardian-event-retention-days` value can falsify it (#2663 review) — every DECISION
(the probe, the `gc_meta` stamp, `big_step`) reads PostgreSQL's OWN clock inside the
advisory-lock transaction, not this replica's process clock (`AuditStore::cleanup_once`'s
`#2360/1d` shape; fixed #2663, fjarvis review — the original process-clock read let a
fast/skewed replica's own reading win the shared `gc_meta` anchor and silently sweep a
row still live by every other clock, with `classify()`'s existing detectors unable to
catch a moderately-fast clock on their own) —
`audit_retention_rules::classify` + fact-set decline-once,
**unconditional per-pass cap** (substrate-tuned constant; events and observations reaped
in the same guarded pass so the PII projection never outlives its parent event — the
lockstep invariant survives). The `events_reaped_`/`observations_reaped_` counters
(compliance WS-E disposal evidence on `/metrics`) are kept as-is, unlabelled; the
`result` label lives on the separate `yuzu_server_guardian_reap_passes_total` pass
counter, per the #2634 direction, so this store does not reproduce the observability gap
#2634 tracks on ResultSetStore.

Adopts the routed-concern's part-6 missing-anchor trigger (#2579): a pass that has not
yet reached a verdict on this database, with rows already expired, declines once and
anchors rather than deleting (`result=declined_no_anchor` on the pass counter). Recorded
answer, at the `Facts` construction site: **decline**, `AuditStore`'s answer, not
`ResultSetStore`'s — a mis-timed pass here would destroy Guardian drift/remediation
events and their DEX observation projection, the non-regenerable compliance evidence this
migration exists to bring into #2508 compliance.

### Lifecycle

The in-process cleanup thread goes away; the guarded reap runs from the server maintenance
tick (like ResultSetStore's). `stop()` unwires borrowed pointers in the ingest services
before `pg_pool_.reset()` (pilot convention); `/readyz` **and `/healthz`** both carry the
store (the #2636 healthz/readyz drift class — this PR also fixes #2636's
`result_set_store` one-liner while in that conjunction).

### Concurrency

`mtx_` (the SQLite single-writer mutex) is deleted; Postgres real concurrency replaces it.
The two read-modify-write sites (`bump_policy_generation`, status upsert-with-transition)
become single-statement `UPDATE/INSERT ... ON CONFLICT ... RETURNING`. No
`sqlite3_changes()`-after-step survives (#1033): every counted mutation uses `RETURNING`
or `PQcmdTuples` on its own single-owner result.

## Considered and rejected

- **Skippable backfill for events/observations** (pure ADR-0009 reading): rejected —
  bounded but not re-derivable, and the observation rows' disposal evidence chain
  (works-council/WS-E) argues for continuity across the cutover.
- **TIMESTAMPTZ normalisation during the port**: rejected — behavior-preserving port
  first; a type change rides its own change with its own tests.
- **Keeping the dedicated cleanup thread**: rejected — a per-process thread × N replicas
  multiplies the reap rate and cannot honor the single-sweeper advisory-lock requirement
  the clock-guard invariant imposes on Postgres stores.

## Consequences

- Guardian rules/events join the vuln-graph query-owner seam (ADR-0012 §3) when scoring
  lands; the DEX dashboard reads become fleet-consistent across server replicas.
- The Push fan-out gains an explicit degraded-store abort path (503, audited) — a
  behavior change: previously a broken store could push an empty rule set; now it
  refuses. Changelog fragment + `docs/user-manual/guaranteed-state.md` note required.
- Tests: store-behaviour tests move to `YUZU_REQUIRE_PG_DB_TPL` + a file-local
  `PgTestTemplate` (`"guaranteedstate"` key); migration/fresh-DB tests keep plain
  `YUZU_REQUIRE_PG_DB`. The H2/G9 enum cross-check tests must pass unchanged against the
  PG DDL.

## Update (2026-09-02) — `migrate_from_sqlite()` retired

ADR-0009's fresh-start-by-default amendment (2026-08-25) establishes that no production
Yuzu fleet has ever run a pre-Postgres build of any store — the mandatory 5-table,
SAVEPOINT-per-row backfill this ADR designed (ADR-0037's SQLSTATE-discrimination shape)
was real, working code that never had real legacy data to protect.

`GuaranteedStateStore::migrate_from_sqlite()`, its dedicated `SqliteConnGuard` RAII
wrapper, and its private helpers/types (`LegacyRule`, `LegacyMeta`, `LegacyStatus`,
`LegacyEvent`, `LegacyObservation`, `backfill_row`, `backfill_row_strict`, `safe`) are
removed (`chore/retire-migrate-from-sqlite-batch-b`, tracking issue #3623).
`sqlite_backfill` — whose entire purpose was the backfill idempotency marker — is
dropped via a version-bumped `{2, "DROP TABLE IF EXISTS sqlite_backfill;"}` migration,
not edited into v1: this store IS constructed in production, so v1 has actually run
against real dev/UAT databases. `gc_meta` (the UNRELATED #2496 retention clock-guard
durable state) and `guardian_meta` (the UNRELATED `policy_generation` counter) are both
kept untouched — neither is backfill machinery, despite the superficially similar
naming. `server.cpp`'s boot path now runs `legacy_sqlite_probe::warn_if_legacy_rows`
over the five legacy tables (`guaranteed_state_rules`/`guardian_meta`/
`guardian_agent_rule_status`/`guaranteed_state_events`/`guardian_observations`) instead
— silent unless real rows are found, never blocks boot.

**Consequence, specific to this store.** Most other stores in this retirement batch
lose merely operational or cosmetic state if the "no real legacy data" premise turns
out to be locally false for some install (a stray notification feed, a stale discovery
scan). This store is different: a legacy `guaranteed-state.db` genuinely holding real
Guardian rules now produces a boot-time WARN log line and nothing else — the rules are
never loaded, and enforcement silently starts from an empty rule set rather than
resuming the operator's prior policy. `BaselineStore` (also retired in this same batch,
ADR-0055) carries the identical enforcement-class consequence — a Baseline IS what a
Guardian deploy enforces (`deployed_snapshot`), so a legacy `guardian-baselines.db` with
real content is equally never resumed, only warned about. This is a strictly worse
consequence class than the rest of the batch, and it rests on the same production-fleet
premise as every other
store here; if that premise is ever locally wrong for a Guardian install specifically,
the operator's actual protection posture is what's at stake, not just convenience.

## Update (2026-10-31) - census write in the event transaction (#5674)

The "Status upserts: fail-soft with the same counter" decision above is superseded for the
compliance census (`guardian_agent_rule_status`). Schema v3 adds a foreign key from the census
table to `guaranteed_state_rules` with `ON DELETE CASCADE`, so a rule delete removes its census
rows in the same statement and the database refuses a census write for a rule that does not
exist (SQLSTATE 23503). The census upsert now runs inside the event's transaction under
`SAVEPOINT census_upsert`: a refused or failed write rolls back to the savepoint and does not
discard the event. A failure other than the 23503 refusal is counted on its own counter,
`yuzu_server_guardian_census_proj_failures_total`, and logged at error. If a savepoint control
statement itself fails, the transaction is abandoned and the event is not stored (on the
single-event path the ingest error counter moves). The store constructor also checks, after the migrations, that the cascade
key exists and refuses to open otherwise, because the migration runner cannot tell this schema's
v3 from another branch's v3. Status reads are unchanged.

## Update (2026-11-03) - census ordering key and durable pending evidence (#5690)

The "Status upserts: fail-soft ... reconcile heals" decision above, and the Retention section's
statement that the reaper deletes every expired event, are superseded for the compliance census.
Schema v4 gives the census row an ordering tuple. The key is the agent's event time limited to the
server's receipt time plus 300 seconds; ties break by `ingest_seq`, the sequence value the event
INSERT allocates. A verdict whose order cannot be proven marks the row `order_uncertain`. An event
whose census write fails stays stored with `projection_pending`, a redelivery of it repairs the
census from its stored ordering inputs, and the retention reaper skips it. Under one `SAVEPOINT
census_upsert` a writer locks every pending event of the pair in `ingest_seq` order in one
statement, then the census row; `delete_rule` locks and retires the rule's pending events in the
same order inside one transaction. The census reads gain `order_uncertain`, `projection_pending`
and `uncertain_rules`. The migration rewrites the events table under ACCESS EXCLUSIVE, which relies
on the no-rolling-upgrade exception recorded in ADR-0008. Two classes of pending event are not
retired automatically (a decommissioned agent's, and one whose rule was deleted mid-ingest); they
are listed in docs/clock-guarded-retention.md and counted on
`yuzu_server_guardian_census_pending_events`.

## Update (2026-11-09) - a decommission erases the census and retires its pending evidence (#5675)

The Update (2026-11-03) above lists two classes of pending event that nothing retires. The first,
a decommissioned agent's, is now retired by the agent decommission cascade, which gains
`GuaranteedStateStore::delete_agent` as its ninth store (public key `guaranteed_state`). In one
transaction it locks the agent's pending events in `ingest_seq` order, sets `projection_pending` false on exactly those
rows (the step `delete_rule` takes for a rule), then deletes the agent's `guardian_agent_rule_status`
rows. That is the census writers' own lock order for the event rows (pending events, then the census
row), so it adds no new lock and event-row waits are acyclic. The census-row deletes of two overlapping
transactions can in principle deadlock; Postgres then aborts one, the caller sees a failure and the
re-issue is idempotent. The method is not a rule mutation: no policy-generation bump, no hook and no push.
The second class, a first delivery whose projection failed while its rule was being deleted, is
unchanged.

Owner ruling D1, 2026-11-08: the decommission does NOT erase `guaranteed_state_events` or
`guardian_observations`. The event log stays an immutable audit-style log and time-based expiry stays
its single retention mechanism; the retired pending rows expire on that clock like any other event
(30 days by default; rows stamped while `guardian_event_retention_days` is 0 or below never expire, so
those rows are kept for good). The DEX observations are behavioural data, so retention expiry, not the decommission, is the
erasure position for them. Widening the decommission to erase the events or the DEX observations is a
follow-up that needs its own Update to this ADR and the store header; it is not made here and is
tracked in #7531.

Known gap (tracker #7147, which also covers the sweep of stranded pending evidence; `delete_rule` has the same list-read gap): a pending event committed after `delete_agent` read the
agent's pending list but before it deleted the census rows is not retired by that transaction. A later
pending event for a decommissioned agent likewise stays pending and is exempt from the events reaper
until something retires it (a rule delete, a later decommission, a redelivery repair, or a later
verdict that out-ranks it). A still-running agent re-creates its census row on its next
census-bearing event (after a state change, an agent restart or a rule push; not on a schedule), and a journal replay cannot rebuild the census from retired
evidence (the retained events are redelivered with no repair), so the agent is stopped first. The owner
will revisit that later; it is tracked in #7532.

## Update (2026-11-12) - a decommission also deletes the agent's order row, first (UP-14, H1)

This is the Update the 2026-11-09 Update above calls for, in the one respect it widens. Schema v5
adds the per-agent order table `guardian_agent_order` (one row per agent), whose row every
census-bearing first delivery locks first, before the pair's pending events, the census row and the
rule row. `GuaranteedStateStore::delete_agent` now deletes that agent's row as the FIRST statement of its
existing single transaction, so the lock order of every census writer is the same: agent row, pending
events in `ingest_seq` order, census rows, never a rule row. The delete is never a transaction of its
own: a later statement's failure rolls it back with the rest. Without the delete a decommissioned
agent would keep its order row; taking it after the pending events would invert the order against a
first delivery.

The 2026-11-09 sentence that `delete_agent` "adds no new lock" is therefore true of the pending-event and
census steps and no longer of the method as a whole: it now takes the agent's order-row lock, first.
Nothing else is added: no advisory lock, no rule-mutation hook, no policy-generation bump, no push, and no
tenth cascade store at that time (the order row is part of the `guaranteed_state` store, so the
nine-store count and its pins were unchanged; a tenth store, `management_group_memberships`, joined later, #6352).

Erasure of this store remains PARTIAL (owner ruling D1, unchanged): the event log and the DEX
observations stay until retention expiry, and widening that is still tracked in #7531; the event
log's `boot_epoch` and `emit_seq` columns stay with their events until they expire. The order row
holds the agent's counters and pair clock only: it is device-level (keyed by `agent_id`), holds
server receipt-time clock readings and counters, and holds no user content and no behavioural data.
The `epoch` and `emit_seq_hwm` values are what the agent asserted (the server checks only their
range and does not verify them otherwise), while the clock readings are server database time. The row
is retained until the device is decommissioned, with no TTL and no prune. An agent that vanishes
without a decommission can therefore stay counted in the unordered-agents figure (while its latest
unpaired event is later than its pair clock) and can crowd the first-50 id list. A prune of this table would be a separate clock-guarded-retention decision, not a
quiet addition.

Known residual, accepted: a first delivery that inserts the agent's order row and has not committed is
invisible to the DELETE, so a brand-new or just-decommissioned agent's first event can commit an order
row after `delete_agent` returned. A running agent also re-creates its order row with its census
row (tracker #7532), the same class as the pending-list race of #7147. The decommissioned agent then
has an order row again. That is accepted: the row holds counters and the pair clock only, and a later
decommission deletes it.

Lock wait and pool bound of the agent step (owner decision, 2026-11-12). Every census-bearing first
delivery of an agent queues on that agent's order row, so one transaction that holds the row
(for example the census fold of another rule of the same agent, a stalled commit, or an operator
session left idle in a transaction) makes the agent's other first deliveries wait. A waiter holds a
connection lease for the whole wait, and the leases come from one shared `PgPool` (default 16
connections, `--postgres-pool-size`) that serves every store, authentication and audit included,
with a 500 ms acquire timeout for ingest. The step therefore bounds its own wait: it runs
`SET LOCAL lock_timeout = 1000` after its savepoint and restores the connection's own value (its
session reset value: the pool's startup option, 10 s by default, a DSN `options=` value, or the
role, database or server setting) before the savepoint is released (`kAgentStepLockTimeoutMs`), so
each lock wait in the step gives up after 1 s instead of the pool's default 10 s. The bound is
absolute: a pool or DSN `lock_timeout` below 1 s is loosened to 1 s for the step. One step can wait
more than once (Ensure, DECIDE and one re-run after a concurrent delete of the agent's row), so a
pooled connection can be held for the sum of those waits. A waiter that gives up takes the existing
failure path: the event is stored with pending census evidence, its census write is skipped, and it
is counted as a failed census projection. Such an event is acked and nothing on the server redelivers it, and the
reaper exempts pending rows (`NOT projection_pending`), so for a rule that never fires again on that
agent it stays until a later verdict for that (agent, rule) retires it: the accepted pending-list
class of #7147, now also reachable through an order-step wait of over 1 s. The census write and the
fold keep the connection's own `lock_timeout`. The owner chose this trade on 2026-11-12, with the
cost of faster pending growth stated in the option, over recording the pool bound alone: a waiter fails fast
into pending instead of holding a pooled connection for 10 s, and the cost is faster pending growth
for the waiting rules. Different agents do not wait on one another through this row, but they share
the pool, so one agent holding its row for long can occupy leases until the shared pool saturates. Measured on one
development host (Postgres 18.4, a pool of 8, default timeouts): the fold of one first delivery took
about 155 ms with 10,000 pending events on one (agent, rule) pair and about 1.67 s with 100,000,
and another rule of the same agent waited about 151 ms during the 10,000-pending fold (about 2 ms
with the step off). The point at which the pool saturates was not measured, and neither was the
gateway's in-flight occupancy. A redelivery repairs only the census row of such an event: a repair
runs no order step, so the event is never counted in the agent's order clock or counters, and the
fleet count of unordered agents can undercount for an agent whose first deliveries all failed the
step, until its next first delivery. That gap must be closed before the comparison ships.

## Update (2026-11-15) - the census decides by the agent's emit-order pair (UP-14, #5690)

The Update (2026-11-03) above gave the census row one ordering rule, the key and `ingest_seq`. Schema v5
stores the agent's `(boot_epoch, emit_seq)` pair and the per-agent order row, and this Update records that
the census now DECIDES by the pair. It is a change of behaviour in the census statements and the order
step, not of the schema: no column or table is added beyond the v5 text, and the lock order of every census
writer is unchanged (agent order row, pending events in `ingest_seq` order, census row, rule row; never a rule
row first).

- The order step gives every census-bearing first delivery or batch row a mode from the agent's pair clock
  (`unpaired`, `unpaired_held`, `current`, `current_straggler`, `current_rebase`, `refused_regression`,
  `refused_retired`), and the census statements decide the row by it. A mode label the code does not know, or a NULL,
  is a failure of the step, never a default. Two unpaired events keep the key rule. A decision that is not a
  clean in-order pair apply flags the row. The decision label of each census write is a metric (it is not
  logged), never an input to a row decision; the durable evidence is the `order_uncertain` flag and `ts_hwm`
  on the census row. The metric resets on a server restart, and a refused event expires with the event
  retention (30 days by default, `--guardian-event-retention-days`).
- The pair clock is fresh for one hour (`YUZU_CENSUS_STALE_NS_`, reused) of DATABASE time and not when it is
  recorded more than five minutes (`YUZU_CENSUS_FUTURE_SLACK_NS_`) in the database's future. Only a `current`
  event or a re-base refreshes it; a refused, straggler or unpaired event never does. A re-base to a lower
  epoch retires the former epoch (`retired_epoch`), after which its events are refused.
- The two transitions between the key regime and the pair regime run in opposite directions and are fenced
  differently (decided by the census statement, `YUZU_CENSUS_PAIR_APPLY_` and `YUZU_CENSUS_KEY_TRANS_`). Pair to
  key, an unpaired event over a paired verdict, is fenced by the hold while the pair clock is fresh, and
  applies by arrival, flagged, once it is stale (and only when the event is later by arrival than the
  verdict). Key to pair, a paired event over a census row that holds no pair, is not fenced by the clock or
  by arrival: any event whose mode is `current`, `current_straggler` or `current_rebase` applies whenever
  the row holds no pair, whatever the unpaired verdict's key or arrival, and the row is flagged; only
  `refused_regression` and `refused_retired` are refused over it. A Repair of an older paired event is
  decided from the same clock (never a re-base), so a late Repair of an older paired event of the live
  epoch can replace a newer unpaired verdict. The prototype validated this rule and the code matches it; it
  is stated here because the earlier text of this Update gave it only as a metric label.
- A Repair (a redelivery of an event stored with pending evidence) runs no order step and never writes the
  pair clock or a counter. It runs the idempotent Ensure, takes the agent's order row `FOR SHARE` as its
  first lock and reads the mode without writing it, inside its `census_upsert` savepoint under the step's 1 s
  lock bound (restored before the census statements) and under a 2 s `statement_timeout` for EACH of its
  census statements (`kRepairStatementTimeoutMs`, set and restored the same way, P-1), a per-statement bound that counts
  lock waits too: a statement over it fails with SQLSTATE 57014 and the Repair is Failed with its evidence
  kept; a stale clock gives `current_straggler` or
  `refused_regression` where a first delivery would re-base. Everything it did to the order table is undone
  by every exit that projects nothing, so a blank order row survives only a Repair that touched the census
  row. A blank row is never "currently unordered". The consequence recorded in the 2026-11-12 Update stands:
  an event whose first delivery failed the order step is never counted in the agent's clock or counters, so
  the unordered count can undercount for an agent whose first deliveries all failed it. The sentence of the
  2026-11-12 Update that this gap "must be closed before the comparison ships" is superseded by an owner
  ruling of 2026-11-15: the gap ships documented, and the comparison is not held for it. The gap is this: an
  agent whose first deliveries all failed the order step has no order row (or a blank one a Repair left),
  so the fleet unordered count and the agent's per-agent counters do not include it, and it is not listed
  in `unordered_agent_ids`, until its next first delivery writes the clock and counters. Its failed events
  are stored with pending evidence, so they show on `yuzu_server_guardian_census_pending_events`. The
  follow-up (#7959) is a fresh-database DDL change under the hard-cutover contract: a database-clock receipt column
  (`recv_ns`) on `guaranteed_state_events` written in the event INSERT, plus a partial index leading with
  `agent_id` on `projection_pending AND boot_epoch IS NULL` (the only pending index today is
  `idx_gse_pending (rule_id, agent_id)`; the owner declined an `agent_id`-leading pending index on
  2026-11-06, a ruling recorded in the comment at `unrepresented_pending_for_agent` in
  `guaranteed_state_store.cpp`, so this reverses it), then a read-side arm in the single unordered predicate that counts an agent
  holding such a pending unpaired event. It is not part of this change.
- A Repair holds one pooled connection for the sum of its statements: the Ensure and the clock read, each
  bounded by the Repair's 2 s statement bound (a lock wait is one stage of that statement and has its own 1 s
  `lock_timeout`), then five census statements under 2 s each, about 14 s in the worst case, or about 18 s
  when the Repair loop's one retry (the Ensure and the clock read run again when the agent's row is deleted
  mid-Repair) is taken. A Repair can also wait on the unique index when a redelivery overlaps
  an in-flight first delivery of the same event id (before the cap check, bounded by the other transaction). Those
  are per-statement bounds, not a deadline for the whole Repair (a whole-Repair deadline is a follow-up, #7967). At most `kRepairMaxConcurrent` (4, a compile-time constant with no operator setting) Repairs
  run at once in one server process, because the pool (16 connections by default) is shared with auth and
  audit. A Repair that finds the cap full is shed at once: nothing is written, the transaction is rolled back,
  the event stays pending, and the shed is counted as a failed Repair on
  `census_projection_total{source="repair",outcome="failed"}` and `census_proj_failures_total`, with a
  sampled WARN (`repair shed`; the first after a quiet minute, then every 100th). Ingest outcomes never reach
  the agent in this tree: the gateway-forwarded path now answers `acknowledged=false` for a store fault (see
  design document 7.4) and `ingest_guardian_response` returns a typed outcome, but a shed Repair answers
  `Redelivered`, which is acknowledged, and the direct Subscribe path still gets no answer at all, so
  backpressure cannot be expressed to the agent, and a shed Repair is stranded evidence of the #7147
  class: the agent does not resend it, and a later applying verdict on that (agent, rule), a rule delete, a
  decommission or, only when the agent's lifecycle journal is active (currently inert in production), a journal
  replay clears it. The shed has its own counter, `yuzu_server_guardian_repairs_shed_total` (no labels, present at
  0 from boot), which tells a shed from a fault; the failed-Repair series still counts a shed. The cap is
  process-wide with no per-agent share (one agent's blocked or redelivered Repairs can shed other agents'
  Repairs, and the WARN names the victim, not the slot holders); the shed is instant with no bounded wait (a
  50-wide replay admits about 4); the cap is a fixed constant 4, not scaled to `--postgres-pool-size`, and
  assumes the default pool of 16; first deliveries, batch rows and `delete_rule` holders are not capped.
  Per-agent sub-cap, a pool-scaled cap, a bounded admission wait and backpressure are follow-ups (#7974, #7975, #7976, #7229). The first delivery's
  order step also runs under `SET LOCAL statement_timeout` equal to its lock bound plus 2 s
  (`kAgentStepStatementMarginMs`), 3 s per statement, restored like its `lock_timeout`: `lock_timeout` is per
  wait and a `FOR SHARE` locker does not queue behind a waiting `FOR UPDATE`, so a rolling chain of Repair
  share locks on one agent could otherwise keep a first delivery waiting past its 1 s bound. The lock bound ends a
  single wait and the statement bound is the ceiling for each of the step's statements. The margin is 2 s because one
  statement can wait in two stages (the tuple-lock queue, then the holder's transaction), each with its own
  `lock_timeout`: measured on a toy schema with the real Ensure and DECIDE shapes, a 1.5 s statement bound
  failed 12 to 37 of about 50 first deliveries on one agent row (each holding it for a 10 to 20 ms commit) with
  57014 although every individual wait was under 1 s. A same-agent burst whose waits still exceed the ceiling
  stores the delivery pending, and that event is stranded (acks are unconditional); backpressure is a follow-up
  (#7229, #7980). A statement that
  reaches either bound takes the failed-step path (the event is stored pending). No alert rule ships for any
  of these signals.
  Owner ruling 2026-11-15: the step's statement bound is 3 s (the lock bound plus the 2 s margin), widening the
  1.5 s bound set at Gate 7, because 1.5 s stranded same-agent bursts as measured above. The 2026-11-12 decision set
  only the 1 s lock bound, which is unchanged. The cost is that one first delivery's order step can hold its pooled
  connection for up to the sum of its statements' bounds, so the statement bound above is a per-statement ceiling,
  not a ceiling on the whole step.
- An absolute plausibility bound at the ingest boundary (UP-9): `emit_seq` of 2^40 or more, or a `boot_epoch`
  more than ten years past receipt, is `implausible`. The pair is dropped at the ingest boundary, exactly as an
  `out_of_range` one is, and the event is judged as an unpaired event at first delivery: its stored pair is
  NULL, the agent's order row counts it as an unpaired event and its pair clock does not move, and it takes
  the normal unpaired census write (flagged by the pair rules when it is refused or replaces a paired
  verdict). The reason is counted on `yuzu_server_guardian_pair_rejected_total{reason="implausible"}`. There
  is no held state and no pending row: `implausible` is decided in one place, the ingest classification.
  Revised 2026-11-15, by owner ruling after governance Gate 3: this bullet first recorded a HOLD (stored
  pending, census untouched, a Repair judging the stored unpaired event later). That was an
  agent-triggerable, un-reapable pending row (any enrolled agent, any rule id; the reaper skips pending
  rows) with no durable ordering effect, so it was replaced by "judged as unpaired at first delivery".
- The seen-events subquery of the census upsert is `max(s.ingest_seq + 0)` (P-1), a deliberate,
  semantics-preserving departure from the validated prototype text: with the bare column the planner can scan
  `idx_gse_ingest_seq` backward with a heap filter on `event_id`, which reads every event newer than the
  oldest seen one (seconds at millions of events for thousands of old pending events of one pair, under the
  agent order row a Repair holds). The departure was re-validated against the prototype and the plan
  differential, and a plan test pins the shape.
- "Currently unordered" has one definition, in SQL (UP-5): the latest accepted unpaired event is later than
  the pair clock, or the pair clock is recorded more than five minutes in the database's future. The database
  decides it on every read, so it can change with no event; no C++ copy exists.
- The per-agent order read keeps its `503` on a degraded read (UP-12): a null `ordering` would read as "never
  accepted". No code changed for it.

Known residuals, stated rather than fixed. (1) A paired event whose Repair is decided `refused_regression`
against an unpaired census row is acknowledged, flags the row and counts a decision, but is never retired and
stays pending until a paired apply on that (agent, rule), the rule is deleted, or the agent is decommissioned: a
member of the #7147 stranded-evidence class, pinned by a test. (2) The batch path does not sort its rows by agent, so two
concurrent batches over the same agents can deadlock (no production caller; unchanged from v4). (3) Repairs of
one agent contend with its first deliveries on the order row: measured on one development host, on a debug
build with fsync off and not a guarantee, 8 concurrent repairs on one agent with 10,000 pending events on one
pair delayed a first delivery by up to about 600 ms (95th percentile of that delay between 341 and 552 ms over
the runs), on a fresh events table whose pending rows were the newest in it. The performance review measured
how long one repair held the order row `FOR SHARE` before the P-1 fix: 275 ms (10,000 newest pending events,
1.3 million events), 540 ms (10,000 old pending events, the same table) and 22.5 s (old pending events, 5.3
million events); after it the census upsert over 1.3 million events with 150 old pending events measured
0.16 ms (it was 115 ms). The margin depends on the size of the events table relative to the age of the pending
rows, not on the pending count alone, and all of these are single measurements, to be repeated on a release
build with fsync on. The Repair cap (above) bounds how many repairs contend at once, and the step's 3 s statement bound ends
a wait that a chain of repair share locks would otherwise extend; a first delivery that reaches either bound
is stored pending. (4) A pair clock pinned
by a value inside the plausibility bound heals when the hold expires, one hour after the last accepted event.
(5) The retired-epoch fence is permanent and holds ONE slot, with no operator clear and no TTL. It ignores the clock's freshness, so a sustained
`refused_retired` rate can mean a live agent is fenced (an orphan process or a second sender still using the
retired epoch, or an agent started from a restored data directory that carries it). The exits are an agent
restart (its new epoch claim is above the retired one) or decommissioning the device; after a second re-base
to a lower epoch the slot holds the epoch that re-base left, and the first retired epoch is no longer fenced.
(6) The plausibility bound is read against the ingesting replica's wall clock, not the database clock (the
rest of the pair regime uses the database clock), so a replica whose clock was set years back judges every
honest paired event of every agent implausible, which is then decided as an unpaired event; a follow-up
(#7971) derives it from the database `now()`. (7) The pair is agent-asserted and not
authenticated beyond the agent identity; it steers only that agent's own census rows.
No new background loop, reaper or job is added, so the leader fence and the retention rules are not
touched.

## Follow-ups

- #2634-parity counters land here from day one (this ADR's retention section).
- Keyset pagination for the heaviest DEX reads if `/dex` route budgets demand it
  (measure first).
