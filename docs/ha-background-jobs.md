# Background-job replica-safety (WS-10)

ADR-2002 §Decomposition item 10. Active-active means every background pass must be
safe to run on more than one core replica. This is the operator/reviewer-facing
companion to the **authoritative source of truth**, which is code:
`server/core/src/background_jobs.hpp` (`kBackgroundJobs`). If this doc and the
table disagree, the table wins.

## The three classes

- **ReplicaSafe** — correct to run on every replica at once: read-only/local,
  idempotent, an execute-once CAS, or an advisory-lock SINGLE-WRITER retention
  pass. Some ReplicaSafe passes MUST run per-replica and must never be
  leader-gated — the event-outbox poll (`poll_event_outbox_once`) is the reference
  case (ADR-2002 §5: every replica polls its own bus, or non-leader SSE goes dark);
  the `/readyz` Postgres reachability probe (`pg_reachability_probe.tick`, HA WS-8)
  is another — each replica must measure its own path to Postgres.
  The collation-version recheck (`pg_collation_recheck.tick`) is a third: each replica exports its
  own `yuzu_pg_collation_version_mismatch` gauge.
- **FencedLeaderOnly** — side-effecting singleton work that double-fires across
  replicas (agent dispatch: schedule tick, policy remediation, quarantine
  reconcile; CRL numbering). Runs only on the WS-3 fenced leader. *Enforcement is
  WS-10 slice 10.3, which rides WS-3 3.2 — the classification exists now; the
  leader-gate wiring lands with the leader.*
- **DisabledUntilFixed** — not yet safe for a 2nd replica until its named fix lands
  (it still runs on the single replica today). Two passes: `nvd_sync.do_sync`
  (pending its engine-tier migration, ADR-1005 Phase 7) and
  `execution_tracker.reconcile_stale_concurrency_claims` (advisory-lock
  single-writer, but its clock authority is still replica-local — a skewed winner
  could release a live claim early; pending the `concurrency_claims` DB-clock
  migration, #4093).

## The unit is the PASS, not the thread

One thread multiplexes many passes of different classes — `result_set_maint_thread_`
runs ~11 (the per-replica poll, several advisory-locked reaps, gauge refreshes) and
`health_recompute_thread_` a cluster of read-only fleet gauges plus a fleet-wide CRL
re-publish, a per-replica stream teardown, the two per-replica MCP maintenance
passes (bridge sweep + session gc), and (since #5513) the per-replica, in-memory
`guardian_reconcile_gate.sweep` of the Guardian heartbeat-reconcile claim table
(ReplicaSafe: it touches no store and each replica owns its own claims) and, since WP01, the per-replica `reregistration_audit.flush_summary` on its OWN thread (`reregistration_flush_thread_`, every 5 s, so a slow audit store cannot stretch the revocation sweep on `health_recompute_thread_`): it writes the closed-window dropped-audit-row summary chunks from that replica's in-memory budget to the audit log (ReplicaSafe, never leader-gated: a gated flush would lose every non-leader replica's evidence; it does write to the audit store, unlike the reconcile sweep). It brings the inventory (`kBackgroundJobs`) to 55 jobs, and its thread is not `health_recompute_thread_`. `stop()` joins it with the health thread, before the forced flush and the store teardown (worst case about 73 s inside the shipped 210 s stop grace). The same reconcile's policy-generation cache and rule-bundle cache are per-replica in-memory state too: their invalidation hooks (rule and Baseline mutation, and the push fan-out) fire only on the replica that served the mutation, and the other replicas miss a held bundle as soon as they see the new generation (about the generation cache's 2 s TTL plus its idle gap; the bundle is keyed by generation) and rely on its `max_age` (60 s) only when the bump failed. Classifying a thread wholesale would falsely
certify an unsafe pass riding a mostly-safe thread, so each `kBackgroundJobs` entry is
one unit of work — with the caveat that the many trivially-identical read-only gauge
passes on `health_recompute_thread_` are folded into a single
`health_store.recompute_metrics` entry (they are all ReplicaSafe; the CRL publish,
which is NOT, is enumerated separately). Passes on their own dedicated component
threads (cert reloader, catalogue rollup, software-title normalisation, the PostgreSQL collation-version
recheck, provisional-MFA
cleanup, OTA watchdog, MCP projector, the two store-worker delivery pools, and — since HA
WS-8 — the Postgres reachability probe) each get their own entry too — the 2026-09-07 sweep
(methodology recorded in the `kBackgroundJobs` header) brought the table to 40 after
an earlier revision missed eight of these; later additions (64 passes now, including the read-only `outbound_request.refresh_resolution_gauges` on `result_set_maint_thread_` (PR 1.9), the leader-only `outbound_request.deliver` on `outbound_sender_thread_` and `outbound_request.audit_reconcile` on `outbound_reconcile_thread_` (ADR-0079), the one-shot
`inventory_store.purge_typed_sources` on `typed_purge_thread_`, the hourly
`software_normalization_job.run_tick` on `SoftwareNormalizationJob::thread_`, and the per-replica
fleet snapshot refresh on the catalogue rollup thread) are recorded in
that header.

## How classification is enforced — and its honest limit

- `kBackgroundJobs` is the checked-in, git-auditable, CI-compiled inventory, and
  `tests/unit/server/test_background_jobs.cpp` pins its internal consistency +
  completeness (a count tripwire) and the load-bearing per-pass classes.
- Every **catastrophic-class** site carries `YUZU_ASSERT_BACKGROUND_JOB(...)` — a
  `consteval` lookup that makes removing/renaming its table entry a **build failure**
  (the `command_capability.hpp` ExecuteGate precedent): all FencedLeaderOnly and
  DisabledUntilFixed passes (incl. the concurrency reconciler), plus the load-bearing
  ReplicaSafe ones (the event-outbox poll, the one-shot typed-source purge
  `inventory_store.purge_typed_sources` (2a-1b), the eight retention prunes (incl.
  `offline_endpoint_store.run_retention_prune`, #5678,
  `software_inventory_store.run_retention_prune_changes`, SAM-14, and
  `device_inventory_store.run_retention_prune_removals`, #8842, and
  `file_search_job_store.run_retention_prune`, #9229, and
  `outbound_request_store.run_retention_prune`, PR 1.10), the app_perf rollup upsert,
  and the must-run-per-replica / shared-PG-writing passes the sweep added: cert reloader, catalogue rollup, software-title normalisation (`software_normalization_job.run_tick`), provisional-MFA cleanup, OTA watchdog, MCP
  projector, MCP bridge sweep + session gc, the Guardian reconcile claim sweep
  `guardian_reconcile_gate.sweep` (#5513), store-worker delivery pools, the HA WS-8
  Postgres reachability probe, the collation-version recheck).
- That proves **named⇒classified** for those sites. It does **not** yet prove
  **pass⇒named** for every dispatch site — a `consteval`/CI sweep visiting *all* of
  them is a tracked follow-up (#4094) — so completeness rests on this table, the
  **recorded sweep methodology** in the `kBackgroundJobs` header (repeat it on any
  audit), and the routed-concern review (`cpp-safety` + `sre` + `compliance-officer`
  on any new background pass). A new side-effecting pass is a diff against
  `kBackgroundJobs`, never a silent addition.

## Clock-guarded retention (the #2508 residue, WS-10 10.2)

The three formerly-bare wall-clock prunes — `app_perf_fleet_store`,
`preflight_run_store`, `deployment_run_store` — now run through the shared
`pg::run_clock_guarded_prune` helper (`server/core/src/pg/pg_retention_guard.hpp`):
the full seven-part clock guard + a `pg_try_advisory_xact_lock` making it
SINGLE-WRITER-safe, reading Postgres `now()` in-SQL (the shared clock). A fourth,
`offline_endpoint_store.run_retention_prune` (#5678), adopts the same helper on
`preflight_runner_thread_` (keyed on the PG-authored `last_seen_at`). A fifth,
`software_inventory_store.run_retention_prune_changes` (SAM-14), adopts it on the same thread
(keyed on the replica-stamped `observed_at`; the register row records why that clock split is
accepted). A sixth,
`device_inventory_store.run_retention_prune_removals` (#8842), adopts it on the same thread (keyed on the
database-stamped `removed_at`, 90 days, Decline). The pass also advances the removals feed's `complete_since`, and does so inside the guard's own transaction: the shared helper's optional `after_delete_sql` runs right after the capped delete, from the same cutoff, so the claim and the delete are undone or kept together and the claim only ever equals a cutoff a committed delete used, the creation seed, or the repair value below. A declined or lock-skipped pass leaves it alone, and an empty pass raises nothing. The shared helper's second optional field, `every_pass_sql`, runs first on every pass that holds the lock and is not declined (an empty pass included) and restores a missing or damaged claim row to the database clock, so a hand-damaged row heals on the next pass that is not declined (normally within an hour). A seventh,
`file_search_job_store.run_retention_prune` (#9229), adopts it on the same thread (keyed on the replica-stamped
settle time of a device row, 90 days, Decline, an adapting cap of at most 5,000 device rows a pass); it sets both
optional slots to one statement that removes a terminal job row once it has no device row left. An eighth,
`outbound_request_store.run_retention_prune` (PR 1.10), adopts it on the same thread with three passes, in this order (the variable values of ended requests, then the ended requests themselves, then their dedup records; all keyed on a database-stamped time, Decline, windows of 30, 180 and 30 days, caps of 1,000, 1,000 and 5,000 rows); the first pass runs the helper's update mode (`update_set_sql`, which empties the values instead of deleting the row), and none of the three sets an optional slot, because a row trigger of the store writes the dedup record inside the delete. See [clock-guarded retention](clock-guarded-retention.md). The
`concurrency_claims` reconciler gained the same advisory lock, but **not** the shared
clock — its clock authority stays replica-local and its part-3 sanitiser is
floors-only, so it is **DisabledUntilFixed**, not ReplicaSafe, until the
`concurrency_claims` DB-clock migration (#4093). See `docs/clock-guarded-retention.md`
for the rule these satisfy and the reconciler's open caveat.
