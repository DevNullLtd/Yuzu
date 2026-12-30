# Clock-guarded retention

Routed doc for the **clock-guarded retention** concern in `.claude/routed-concerns.md`.
Loaded by `cpp-safety` + `sre` + `compliance-officer` on any new or modified retention/reaper/prune pass.

**The rule:** any bulk delete whose cutoff comes from a wall clock (`now - window`) must be guarded and
capped, never a bare `DELETE ... WHERE ts < cutoff`.

The rule exists because a wrong clock turns a routine retention pass into silent, unrecoverable data
loss, and every detector below was added after a real failure. **What makes any store's choices
correct is the RECORDED reasoning, not the answer — copying one without deciding is the defect.**

## The seven parts — all load-bearing

### 1. Probe by OUTCOME

Would this pass expire EVERY datable row? Exclude rows stamped implausibly far ahead — one
forward-skewed row otherwise disarms the guard forever.

The implausibility bound is **PER-STORE**, must exceed that store's own max legitimate TTL horizon,
and must **NEVER** be copied from another store's constant. A short bound copied from a short-TTL
store into a long-retention one misclassifies honest fresh TTLs as implausible and flips partial
expiry into a false would-wipe decline (ADR-0038, found in review).

### 2. Compare against a PERSISTED clock reading

The reading must survive restarts. An in-process reading is inert on the pass that matters — the
first after a boot with an already-wrong clock.

### 3. SANITISE that reading

Ahead-of-now, negative, or unparseable is an anomaly, **never a quiet reset**. On an endpoint the
user controls, a quiet reset IS the bypass.

### 4. SUPPRESS only a repeat of the SAME anomaly

Compare the **FULL FACT SET** — never a latch bool, and never a classified enum — so a legitimately
all-expired table still ages out.

A bool cannot carry anomaly IDENTITY: a DIFFERENT anomaly arriving while it is set is neither
declined nor reported, and the pass deletes. MEASURED on the pre-hardening `audit_store`: an
implausible-reading decline latched, a would-wipe arrived on the next pass, and it was swallowed —
deleted with no decline, no counter and only a routine info line. The bool design needed three
separate hand-patches for instances of this same identity problem before a fourth was found, which
is why the fix is the fact set rather than a fourth patch.

### 5. Cap every accepted pass UNCONDITIONALLY

The cap is the half that always applies; the detectors are best-effort.

### 6. Decide DELIBERATELY what a missing anchor means — and record which way you went

The retention guards that face this question **each answer it differently, ON PURPOSE.**

- **Echo** treats no-stored-reading as a decline trigger in its own right (the first pass against an
  existing store would otherwise delete under an already-wrong clock with every detector silent).
  Separately, for an **errored** source (`<source>_enabled` not `true`/`false`), a missing or `"0"`
  `<source>_paused_at` means "never paused" and the ceiling applies; an unreadable or malformed
  marker preserves the rows (#1572). The pre-v0.12.0 residual is in `docs/echo-implementer.md`.
- **`audit_store`** does too since #2579, gated the SAME way — Echo short-circuits on `!has_expired`
  before it computes `no_anchor`, and `classify` returns `None` on `!has_expired` before testing it,
  so neither fires on a fresh install with nothing to lose. *(Do not describe either as narrower than
  the other: that claim was made and was false.)*

  The two differ in **SCOPE and ACCOUNTING, not in trigger**. Echo decides per warehouse table and
  deliberately never RECORDS a bootstrap NoAnchor fact set into its dedup map (#2573 Echo half) —
  unlike `audit_store`, whose durable bootstrap-settled marker commits in the SAME transaction as its
  verdict, Echo's anchor persist is a plain `set_config` independent of that map, so recording
  NoAnchor would let a persistent persist-failure turn every later identical pass into a silently
  suppressed drain. `audit_store` decides per database and gets the same non-latching property free
  from fact-set dedup; the pass declines ONCE, anchors, and counts to its own
  `..._retention_bootstrap_declines_total`, never the clock-anomaly series, because it asserts only
  that nothing can yet be ruled out and must not fire an alert that says the clock moved.

  (It formerly declined only when the pass would ALSO expire every datable row, which is exactly the
  hole #2579 closed — a forward-skewed host whose post-skew rows still survive defeats that test.)
- **`ResultSetStore::gc_sweep`** deliberately does NOT adopt it: one TTL window of scratch result sets
  is regenerable, so a decline would buy nothing.
- **`GuaranteedStateStore`** (ADR-0038) records a fourth answer at its `Facts` site: decline,
  `audit_store`'s answer — a mis-timed pass would destroy non-regenerable Guardian/DEX compliance
  evidence, not `ResultSetStore`'s reproducible scratch data.

### 7. Elapsed-time thresholds are ABSOLUTE

Never scaled to the retention window: `max(window, floor)` puts the threshold a year out on a
365-day default and the check never fires (#2360/#2361, found post-review).

## SINGLE-WRITER ONLY as written

On a Postgres store the reading and the dedup state must become SHARED rows under an ADR-0012
advisory lock, because process-local state paces at N × cap across replicas and one skewed replica
can put every replica into permanent mutual decline.

## The capped delete repeats the cutoff

This section describes the shared helper `pg::run_clock_guarded_prune`. In delete mode (the default) the
capped statement of a pass is `DELETE FROM <table> WHERE ctid IN (SELECT ctid FROM <table> WHERE <timestamp> < $1
LIMIT $2) AND ((<timestamp>) < $1) IS TRUE RETURNING 1`: the subselect picks the cap's worth of due rows and the
outer statement tests the same cutoff again. A row that another transaction rewrote while the delete waited for its
lock is therefore judged on its new version, and is kept when that version is no longer due; a NULL timestamp is not
due. This matters to a store whose timestamp a live update can move or clear, so that a row can stop being due
between the selection and the delete. Two stores are like that: the outbound request store, where an operator's
replay turns an old `dead` request without an ordering key back into a `pending` one (its timestamp is then NULL),
and the offline endpoint prune, where a re-registration refreshes `last_seen_at`. Without the repeat, a delete
planned as a Tid Scan removed such a row on PostgreSQL 16.10 and 17.6 and kept it on 16.11, 16.15 and 18.4
(observed). The repeat is written `IS TRUE` so that it stays a filter on the row and is not taken as an index
condition on the outer table, where a low row estimate can make that plan far slower. The update mode
(`update_set_sql`, below) has no repeat: its subselect locks the rows it returns with `FOR UPDATE SKIP LOCKED`.

## The optional in-transaction hook (`after_delete_sql`)

`pg::run_clock_guarded_prune` takes an optional spec field, `after_delete_sql` (two more follow below), for a store that must
keep a durable claim about what it deleted in step with the delete. It is a compile-time constant
statement (the same trusted-constants contract as the other spec SQL: never runtime input), run on the
guard's own connection inside the same transaction right after the capped delete succeeded, with `$1`
bound to the cutoff (bigint, the column's unit) that the delete used. It does not run on a declined,
lock-skipped, errored or nothing-expired pass, and a failure of it fails the whole pass: the delete is
undone and the pass reports an error. An empty field (the default) changes nothing for the other
adopters. It is an extension of the one helper, not a second prune path: do not fork the helper to get
the same effect, and do not raise a claim in a separate statement before or after the guard. The first
adopter is the device removals prune; the second is the file search job prune, whose statement removes a
terminal job row once the delete took its last device row (both in the register below).

## The optional every-pass statement (`every_pass_sql`)

A second optional spec field, `every_pass_sql`, for a store that must keep a bookkeeping row usable even when
a pass has nothing to delete. It is a compile-time constant command (the same trusted-constants contract as
`after_delete_sql`: never runtime input, a command rather than a query, it MUST reference `$1`), run on the
guard's own connection inside the guard's transaction, under the advisory lock, with `$1` bound to the pass's
`now_unit` (the database clock in the column's unit). Where it runs: AFTER the anomaly decision, so a declined
pass never repairs, and a pass skipped on the advisory lock never repairs; and BEFORE the nothing-expired
return, so a pass that finds nothing to delete still runs it. Order inside a pass: the every-pass statement,
then the capped delete, then `after_delete_sql`. It must return `PGRES_COMMAND_OK`; any other result fails the
whole pass (the transaction is undone, `error` is true). A pass whose statement changed at least one row logs a
WARN after the commit (`clock_guarded_prune[<store>]: every-pass statement changed N row(s)`) and reports the
count in `ClockGuardedPruneOutcome::every_pass_changed`; the statement runs on the guard's own connection, so it
takes no extra lease. An empty field (the default) changes nothing for the other five adopters (`app_perf`,
`preflight`, `deployment`, `offline_endpoint`, `software_inventory`). Use a `CASE`, never an `OR`, to guard a cast
in such a statement: Postgres does not guarantee that an `OR` short-circuits. The first adopter is the device
removals prune (register row below), which uses it to restore a missing or damaged completeness row to the
database clock. The second is the file search job prune, which uses it as a DELETE: it removes a terminal job row
that has no device row, on a pass with no expired device row too. The guard's step, wipe and no-anchor verdicts are
not computed on such a pass, so a statement in this slot may remove only rows that hold no data of their own (a job
row without device rows holds none: its results were deleted by guarded passes).

**A third statement slot is a REDESIGN TRIGGER.** The helper now has TWO optional SQL-string hooks
(`after_delete_sql` and `every_pass_sql`). A third one is not just another field: it needs a typed callback or an
ordered hook list, under architect review, so that the ordering rules (the anomaly decision, the nothing-expired
return, the delete) are stated once in the helper and not re-derived per field. A scalar option that
changes no statement ordering (`cutoff_align`, `lock_timeout_ms`) does not count. `update_set_sql` (next
section) is not a third slot either: it changes the verb of the one capped statement and adds no hook and no
ordering rule.

## The optional update mode (`update_set_sql`)

A further optional spec field, `update_set_sql` (default empty), for a prune whose capped statement must change
the expired rows instead of removing them. It is a compile-time constant SET list (the same trusted-constants
contract as the other spec SQL: never runtime input, and it carries no `$` parameter). With the field empty the capped statement is a `DELETE`,
as it is for every adopter that does not set the field. With the field set, the capped statement is
`UPDATE <table> SET <update_set_sql> WHERE ctid IN (SELECT ctid FROM <table> WHERE <timestamp> < $1 LIMIT $2
FOR UPDATE SKIP LOCKED) RETURNING 1` in place of the delete. Everything before that statement (the advisory lock, the anchor, the
probes, the anomaly decision, the cap) and after it (`after_delete_sql`) is the helper's own and is the same in both modes, so a declined, lock-skipped or nothing-expired pass changes nothing in this mode as well, and a
statement that fails (for example by violating a constraint) fails the whole pass. `ClockGuardedPruneOutcome::deleted`
then counts the rows the statement changed.

**A row another transaction holds is skipped, not waited for (`FOR UPDATE SKIP LOCKED`, update mode only).** The
sub-select takes `FOR UPDATE SKIP LOCKED`; the delete statement takes no such option. The update
rewrites rows that the application also writes (the outbound request store's rows are updated by the sender as a
request is delivered), so without it one row held by another transaction would hold the whole pass behind it for
the lock wait, on every pass, and the rows behind it would not be changed. With it, a row another transaction
holds is skipped this pass and taken on a later one, and the pass changes every other due row up to the
cap. A skipped row stays due (its timestamp expression is unchanged), so nothing is lost, only delayed. Pass
counts per result are on `yuzu_server_outbound_retention_passes_total`; a pass that waited on a table-level lock
instead fails with `lock_held`.

SKIP LOCKED makes the selected set an inconsistent view of the table by design: the batch can be smaller than the
number of due rows, and which rows are left out depends on what is locked at that instant. That is acceptable
here because the statement is a bounded, repeated drain. Nothing depends on one pass seeing every due row, the cap
already lets a pass leave due rows behind, and the next pass takes them. It would not be acceptable for a
statement that must see all rows at once (a count, a check or a single-shot repair), which is why the option is
confined to update mode. The statement names its rows by `ctid`, and the
sub-select locks the rows it returns, so a row that another transaction rewrote and committed after the
statement's snapshot is meant to be left as that transaction wrote it under READ COMMITTED (a rewritten row has a
new `ctid`); this is design from the PostgreSQL documentation, and no test covers that commit-between-snapshot-and-lock
case. Test cases cover a row another transaction holds open: a second connection holds `FOR UPDATE` on the oldest
due row, the other rows change, the held row is left, and it is changed by the pass after the holder ends; a row
being rewritten by an open transaction is skipped, and left as written once that transaction commits.

**The contract the caller keeps:** the SET list must make the row's timestamp expression NULL, or newer than
the cutoff. The helper cannot check it. A SET that leaves the expression as it was selects the same rows on
every pass: the cap bounds each pass, but the drain never ends. The first adopter is the outbound
request payload drop (register row below), whose SET also stamps the column that its timestamp expression
tests. Do not put such a change in `every_pass_sql` instead: that slot runs after the anomaly decision but
before the nothing-expired return, and the helper classifies a clock step only when something is expired, so a
pass with nothing due would run the change with no forward-step check. The slot may remove only rows that hold
no data of their own (see above).

## The optional lock wait bound (`lock_timeout_ms`)

A further optional spec field, `lock_timeout_ms` (default 0 = none), for a pass whose hook or repair statement
writes a row an operator can hold a lock on. It is a scalar, not a statement slot. When it is above 0 the guard
sets `lock_timeout` for the pass's transaction (`set_config(..., true)`, so it ends with the transaction and
cannot reach the next lease) in the statement right after it wins the advisory lock. The value set is the
SMALLER of the connection's own `lock_timeout` (read from `pg_settings`, 0 meaning none) and this field, so a
stricter bound an operator put in the connection string is never loosened. The value is a bind parameter, a
plain integer; a value above 2147483647 (PostgreSQL's ceiling, in milliseconds) is clamped to it.

Why it exists: the pool injects its own `lock_timeout` (10 s) and `statement_timeout` (30 s) at connection start,
and since chaos run 8 (device removals feed) it also does so when the DSN carries `options` or `PGOPTIONS` for other
settings; only a timeout the options name themselves is left to the operator. Before that, any `options` string
switched both off, and a pass with no bound of its own waited as long as an operator held a lock, parking the thread
that runs it (the pre-flight runner, which also runs the deployment, preflight run-store, SAM-14 and endpoint_state prunes) and a graceful
shutdown with it (the deployment prune anchor froze for the ticks that fell due, and SIGTERM stuck for 156 s). The
field is the guard's own second line for a pass whose hook writes an operator-reachable row: it holds when the
operator's `options` name `lock_timeout` as 0 or as something long. The 10 s of the first adopter equals the pool
default on purpose.

**A pass that fails on a held lock (#9101).** Any statement of a pass that runs out its lock wait (SQLSTATE
`55P03`) fails the pass and rolls everything back, the anchor stamp included. The guard sends every failing
statement through one failure path: a held lock logs a warning, `clock_guarded_prune[<store>]: blocked at <stage>
by a lock held on <table> for over <bound>; pass rolled back, nothing deleted, retries next pass; look for an open
or idle-in-transaction session in pg_stat_activity`, and sets `ClockGuardedPruneOutcome::lock_held` and
`lock_held_stage`; every other failure keeps its error line. Because the stamp was rolled back, a hold longer than
`big_step_floor` would leave the first pass after the release reading a step and DECLINING. After a held-lock
failure the guard therefore advances the anchor itself, in a separate best-effort transaction with a 1 s lock
bound (`UPDATE meta SET value = $now WHERE key = anchor AND value is a plain number AND value < $now`: never an
insert, never a decrease), and ONLY when the reading is a plausible continuation: the anchor was read, it was
usable (`!prev_unusable`), the step from it is below `big_step_floor`, and no anomaly had been decided. A failed
pass must not stamp unconditionally: it would accept a forward clock jump of the floor or more that no
committed pass accepted. The advance runs outside the advisory lock, so a concurrent replica's pass may commit between the failed pass's lock release and the advance; that is harmless, because the advance only moves the anchor forward (the stored value is below the new reading), stays below `big_step_floor` and is skipped when an anomaly was classified. A failure of the advance itself is logged at warning (`could not advance the anchor after the held-lock failure`) and is otherwise unobserved, so one later pass may decline once. A hold on the anchor row itself, or a table-level lock, blocks the advance too, and the
first pass after the release can then DECLINE once and drain (the recorded residual, `DEVREM-CLAIM-ROW-LOCK` in
`docs/security-reviews/device-removals-feed-2026-11.md`). A hold on rows the hook or the delete write blocks after
the anomaly classification, so a Step decline that is owed fires DURING the hold on the first affected pass.

What it does not do: the bound is PER LOCK WAIT, not per pass (two waits under the bound both succeed; one over
it fails the whole pass, `error` is true, the delete and the hook are undone, and the next pass retries). It
bounds lock waits only: `statement_timeout` is not touched (the pool's own 30 s applies, unless the operator's
`options` name it). PostgreSQL's own timers stall while the database clock steps
backward, so the bound stretches by the step (`DEVREM-CLOCK-DOMAINS`). The first and so far only adopter is the
device removals prune. The six other adopters (`app_perf`, `preflight`, `deployment`, `offline_endpoint`, `software_inventory` and `file_search_job`) leave it at 0 and rely on the pool's bound, which they have unless the operator's
`options` or `PGOPTIONS` name `lock_timeout` themselves (`DEVREM-OTHER-PRUNES-NO-BOUND`); a store that writes an
operator-reachable row inside the pass should set the field.

## Per-store adoption register

Siblings become compliant store-by-store as they migrate to Postgres.

Every adopter of the shared `pg::run_clock_guarded_prune` (the `app_perf_fleet_store`, `preflight_run_store`, `deployment_run_store`, `offline_endpoint_store`, `software_inventory_store`, `device_inventory_store`, `file_search_job_store` and `outbound_request_store` rows below) shares the held-lock warning and the forward-only anchor advance described above; a store that hand-writes the shape does not.

### Using the guarded shape

| Store | Notes |
|---|---|
| `result_set_store` | ADR-0036; shape only: ADR-0040 |
| `guaranteed_state_store` | ADR-0038, compliant #2663 |
| `guaranteed_state_store` pending census evidence (#5690) | Pending rows (`projection_pending`) are evidence, not retention debt: the events reaper skips them (`AND NOT projection_pending` in the inner SELECT), so an expired pending event is kept until a redelivery repairs it (not a paired event whose repair is decided `refused_regression` against an unpaired census row, which is never retired by its repair; it leaves only by a paired apply on that (agent, rule), a rule delete or the agent's decommission, and is a member of the stranded class below, as is an event whose Repair was shed at the cap of 4 concurrent Repairs, which leaves it pending and untouched), a later verdict with a key at or above its own out-ranks it, a rejection (the rule is gone) retires it, or `delete_rule` retires it. Part by part: (1) the `expiring`/`datable` probe deliberately STILL counts pending rows, so a pass whose only expired rows are pending reports `swept` with 0 deleted rather than `noop`, and a table holding nothing but expired rows still declines as a wipe (one `declined` pass and one warn line, deduplicated by the fact set, clearing itself once any live datable row exists); excluding pending rows from only one of the two FILTER clauses would be wrong, and both is not done; (2) the clock reading, (3) the big-step detector and (6) the dedup state are unchanged; (4) the dedup fact set is unaffected; (5) the cap is unaffected because pending rows are skipped inside the inner SELECT BEFORE the `LIMIT`, so they cannot starve it; (7) the observation lockstep holds because `census_bearing` excludes the reserved rule id, so an observation's event is never pending. Retention is therefore NOT a bound for these rows: a stranded pending row keeps `detail_json`/`detected_value` indefinitely, which is a data-minimisation gap against the configured `--guardian-event-retention-days`. There is no cap on pending events per pair. One class is NOT retired automatically: a first delivery whose projection failed after `delete_rule` read its pending list and before the rule delete committed, leaving a pending row for a rule that no longer exists, with no census row. It is counted on `yuzu_server_guardian_census_pending_events`. It is covered by a follow-up sweep (by rule absence, with an age bound and a counter) that the owner decides the bound for; the follow-up is tracked in #7147. A decommissioned agent's pending rows were the other such class: the agent decommission cascade now retires them (`GuaranteedStateStore::delete_agent`, the ninth cascade store, #5675), setting `projection_pending` false on the agent's pending events in the same transaction that deletes its census rows, after which they are ordinary rows again, expiring on the event clock (30 days by default; rows stamped while the retention setting is 0 or below never expire). A pending row committed after that transaction read the agent's pending events is not retired by it: it stays pending and exempt from the reaper, as does any later pending event for that agent, until something retires it (a rule delete, a later decommission, a redelivery repair, or a later verdict that out-ranks it); the sweep for an agent that was absent without a decommission remains #7147. A guard on the rule row before the savepoint is recorded as the structural alternative for class (b). |
| `api_token_store` T12 rotation sweep | #2964 |
| `response_store` | ADR-0039, compliant #2691 — full Facts/classify + `kMaxPlausibleNow` clamp + PG-clock read via the shared `gc_meta` anchor |
| `ExecutionTracker::concurrency_claims` stale-claim reconciler | ADR-1007 — a persisted anchor + dedup fact-set in `retention_meta` survive restarts, and the whole probe-decide-act sequence is wrapped in one transaction. `would_wipe` is a DELIBERATE non-adoption of part 1 for this small ephemeral table, same reasoning as `api_token_store`'s own DELIBERATE NON-ADOPTION comment. **NOT yet fully seven-part compliant** — part 3 is floors-only (no ahead-of-now clause) and the shared-CLOCK rule is unmet (see the caveat), so it is classed **DisabledUntilFixed** in `background_jobs.hpp`, NOT ReplicaSafe. **SINGLE-WRITER as of WS-10** — a `pg_try_advisory_xact_lock('execution_tracker:concurrency_reconcile')` is now the first in-txn statement (try-and-skip; a lost race skips without advancing the liveness gauge), closing the concurrent-double-reconcile half of the shared gap the note below describes. **Clock-authority caveat (still open):** this pass's `now` is the caller's replica `system_clock`, not PG `now()` in-SQL — and the `concurrency_claims` `expires_at` it compares against is likewise written from `now_epoch()` (replica `system_clock`). So the shared-CLOCK half of the SINGLE-WRITER rule is NOT yet met for this store; a `concurrency_claims` DB-clock-authority migration (WS-1 class, #3715 shape, spanning claim write + extend + reconcile) is a prerequisite before a 2nd replica. Its part-3 sanitiser also floors-only (no ahead-of-now clause) — the same gap WS-10 fixed in the shared `pg::run_clock_guarded_prune`, tracked for this store alongside the clock-authority migration |
| `app_perf_fleet_store`, `preflight_run_store`, `deployment_run_store` retention prunes | **WS-10 (#2508)** — the three formerly-bare wall-clock deletes now run through the shared `pg::run_clock_guarded_prune` helper (`server/core/src/pg/pg_retention_guard.{hpp,cpp}`): all seven parts + a `pg_try_advisory_xact_lock` (SINGLE-WRITER), reading Postgres `now()` in-SQL (shared clock, #3715). Constants are per-store parameters (`ClockGuardedPruneSpec`), part-6 = **Decline** at each call site (non-regenerable operator/analytics history). ONE reviewed impl parameterised per store, not three hand-copies — the "copy the SHAPE, never the numbers" rule made mechanical |
| `offline_endpoint_store` endpoint prune (#5678 / #1545 UP-4) | All seven parts adopted via the shared `pg::run_clock_guarded_prune`. Timestamp = `last_seen_at` (`(EXTRACT(EPOCH FROM last_seen_at)*1000)::bigint`), which is PG-authored (`now()` in-SQL) on every upsert, so column and cutoff share the PG clock domain: a lagging replica clock cannot expire a live row and a future-stamped one cannot make a dead row immortal. The roster still reads the replica-authored `last_heartbeat_ms`, so the prune cutoff can reach a roster-visible row only under >7 d replica/PG clock disagreement. Window = the roster read window (30 d) + 7 d margin, computed as roster window + `OfflineEndpointStore::kPruneMargin` (37 d). No index on the expression (an hourly seq scan over a fleet-bounded table, bounded by the pool's 30 s statement timeout; revisit past ~5M rows). Part 6 = **Decline**: identity fields regenerate at a connected agent's next heartbeat, but a departed device's last-seen history does not. 7 d big-step floor (hourly cadence; weekend gaps must not decline), 1 d implausibility bound, advisory key `endpoint_state:endpoints_prune`. Runs PER REPLICA on `preflight_runner_thread_`: first pass on the first tick (about a minute after start; the bootstrap decline persists the anchor), then hourly, so the first real delete is the next hourly pass. Each hourly tick drains up to 12 passes of 1000 rows (12,000 rows per replica per hour; the drain stops on the first pass that returns less than the cap, a decline or an error). The xact advisory lock serialises overlapping passes only; staggered replicas each run their own pass, the shared settled marker means one bootstrap decline fleet-wide, and the first deletion can follow the first replica's decline by one stagger interval. The capped DELETE is unordered (shared guard idiom) — safe because every prunable row is already ≥ 7 d past the roster window. A re-registration that lands while the delete waits for its row refreshes `last_seen_at`, and the delete's repeat of the age test then keeps the row. |
| `software_inventory_store` change-ledger prune (SAM-14) | All seven parts adopted via the shared `pg::run_clock_guarded_prune`, target `software_inventory_store.software_changes`, timestamp `observed_at` (epoch SECONDS). **Clock domains are split, by decision:** `observed_at` is stamped by the replica's own server clock (`now_secs()`, whole seconds, one value per apply call), NOT by Postgres, while the prune cutoff and anchor read Postgres `now()` in-SQL (`now_expr` `(EXTRACT(EPOCH FROM now()))::bigint`). This differs from the `offline_endpoint_store` row above, which authors its column in SQL. Accepted because the window is 400 days, so a replica clock skew of hours or days moves a row's expiry by that much and no more, and a row stamped forward by more than the 1 d implausibility bound is excluded from the would-wipe denominator rather than counted. The rows of one apply call share one `observed_at`; two calls for one agent inside the same second share it as well, so a call is identified by `(agent_id, observed_at)` with `change_id` as the tie-break for order. Window 400 days (34,560,000 s). Part 6 = **Decline**: ledger history is not regenerable (a removed package's `remove` row is the only record of its install), so a from-boot skewed clock must not silently delete it; the durable anchor lives in `software_inventory_store.retention_meta` (keys `changes_prune_anchor`, `changes_prune_settled`, `changes_prune_facts`). 1 d big-step floor, 1 d implausibility bound (a row stamped more than a day ahead is skew and is excluded from the would-wipe denominator), anchor floor year 2000, advisory key `software_inventory_store:changes_prune`. `cap_per_pass` 50,000, ticked hourly beside `deployment_run_store`'s prune on `preflight_runner_thread_` with the same up-to-12-pass drain as the endpoint prune (600,000 rows per replica-hour at most when the table is behind; the drain stops at the first under-cap pass). **Cap derivation (the number is a knob, not an answer):** one replica's hourly tick drains up to 12 passes of 50,000 while each pass fills its cap, so the prune deletes up to 600,000 rows an hour, 14.4M a day, from one replica alone; rows per device are bounded by 400 days x that device's change rate. The 2M-endpoint target at one change per device per day is 2M rows/day, but release-only and epoch-only updates also write rows, so an RPM-heavy fleet may reach 2-4M rows/day (an estimate, unmeasured); those rates sit inside that capacity (about 1.7 passes an hour at 2M rows/day, 3.3 at 4M). A Windows fleet adds its Store and inbox app roster (roughly 100 to 300 inventory rows a host); each version change of one of those apps is one upgrade row in the ledger (one per architecture of an app registered in several), and how often they change is not measured. As an estimate only, a fleet of 2M endpoints, 90% of them Windows, with 200 such rows a host each changing about every 45 days writes about 8M ledger rows a day (2M to 18M across 100 to 300 rows and 90 to 30 days), so at the top of that range the roster alone takes a fleet past the 14.4M ceiling. While the mean stays under the ceiling the table settles near 400 times the mean daily rate; past it the table grows without bound. The prune has no counter yet (#4095): a backlog shows only as the info log line `clock_guarded_prune[software_inventory_store]: deleted 50000 row(s)` repeated 12 times an hour. A fleet whose MEAN ledger rows per day exceed 14.4M needs a shorter cadence (the caller) or a higher cap (`SoftwareInventoryStore::kChangesPruneCapPerPass`). No ordering on the capped DELETE (shared guard idiom): every prunable row is past the window. Test: the 401-day row goes, the 399-day row stays, a first pass with data and no anchor declines, and a pass deletes at most the cap. |
| `device_inventory_store` removals prune (device removals feed, #8842) | All seven parts adopted via the shared `pg::run_clock_guarded_prune`, target `device_inventory_store.device_removal`, timestamp `removed_at` (epoch SECONDS). **One clock domain, by decision:** `removed_at` is authored from the Postgres clock in the write statement itself (`kDbClockSecsExpr`, the same expression `changed_at` uses), and the prune cutoff and anchor read Postgres `now()` in-SQL, so a lagging or future replica clock can neither expire a live tombstone nor make a dead one immortal (unlike the software change ledger row above, whose column is replica-stamped). Window 90 days (7,776,000 s): the feed's resume horizon, not a data-protection bound, because a tombstone holds `agent_id` and `removed_at` only. Part 6 = **Decline**: a tombstone is the only record that a decommission happened and is not regenerable, so a from-boot skewed clock must not silently delete it; the durable anchor lives in `device_inventory_store.retention_meta` (keys `removals_prune_anchor`, `removals_prune_settled`, `removals_prune_facts`). Same big-step floor, implausibility bound and anchor floor as the software change-ledger prune, advisory key `device_inventory_store:removals_prune`, `cap_per_pass` 50,000, ticked hourly beside the SAM-14 prune on `preflight_runner_thread_` (distinct tick constant) and classified ReplicaSafe in `background_jobs.hpp`. **The pass also advances the feed's completeness claim, inside the guard's own transaction.** The shared helper gained THREE optional spec fields, the SQL hooks `after_delete_sql` and `every_pass_sql` and the integer `lock_timeout_ms` (default empty or 0: the five other adopters, `app_perf`, `preflight`, `deployment`, `offline_endpoint` and `software_inventory`, are byte-for-byte unchanged). `after_delete_sql` is a compile-time constant statement, interpolated like the other spec SQL (the trusted-constants contract), that `run_clock_guarded_prune` executes on its own connection in the same transaction immediately after the capped delete succeeded, with `$1` bound to the cutoff the delete used (the statement MUST reference `$1`: a hook that does not bind it fails at execution). It does not run on a declined, lock-skipped or errored pass, or when nothing had expired, and a failure of the statement fails the whole pass (the delete is undone and the pass reports an error). This is an extension of the one helper, not a fork of it. The removals prune sets it to an upsert that sets `retention_meta.removals_complete_since = GREATEST(existing, cutoff)` (never earlier). The claim therefore only ever equals a cutoff that a committed delete in the same transaction used, the creation seed (the database clock at creation minus 300 s), or the repair value of `every_pass_sql` (below): there is no timing margin to outlast, and the reader returns the stored value as is. A pass that hit its cap re-arms and continues; rows below the cutoff that the cap left behind only make the feed over-deliver, never claim completeness it lacks. **Every-pass repair.** The removals prune also sets `every_pass_sql` (section above) to one `MERGE` that restores `removals_complete_since` to the database clock (`clock_timestamp()`) when the row is missing or does not match `^[1-9][0-9]{9,17}$` (10 to 18 decimal digits with no leading zero: a word, an empty or negative value, a zero-padded value such as `0000000001`, a 19-digit value, or any epoch second below 1,000,000,000), and leaves a usable row untouched and unlocked. It runs on every pass that holds the lock and is not declined, a pass with nothing expired included, before the delete. The raise of a pass that deleted tombstones must write the claim row in the same transaction, so an operator transaction left open on that row makes such a pass wait, each lock wait bounded to 10 s by `lock_timeout_ms` (the smaller of that and the connection's own `lock_timeout`), and then fail for that hour with its delete undone (`DEVREM-CLAIM-ROW-LOCK`; nothing is lost). The `after_delete_sql` hook also tolerates a damaged stored value (a `CASE` on the same regex, a damaged value counting as 0 in the `GREATEST`; defence in depth, because the every-pass repair has already replaced a damaged value in the same transaction, so the `CASE` is pinned by the lexical test only and no behavioural test can tell it from its absence), and the reader returns NULL for one (a degrade, never a guess). A damaged row therefore heals on the next pass that is not declined, normally within an hour, and consumers whose watermark is older than the repaired claim are refused as too old and re-baseline. A declined or lock-skipped pass repairs nothing, and a repair is visible only as the WARN line (no counter, #4095); a read that meets a damaged claim logs one sampled `DeviceInventoryStore: removals complete_since read failed: no value` and counts a `query_error` degrade. The repair value is coupled to the page model: the claim repaired to the clock makes a first page wait until the claim is 300 s old (`kClaimWarming`), which is what keeps the 300 s late-commit margin; a change to the repair value must keep that coupling (decision 15(g) of the review record). The claim is still a cutoff, so a clock step moves it (bands, record `DEVREM-CLOCK-STEP`): a forward step under one day is not flagged by the big-step floor and moves it by that step (ahead of the true now minus 90 days by less than one day); a step of one day or more held for at least 2 hourly passes (at least 3 over 90 days: a Step decline, then a Wipe decline, then the repeat drains) moves it by the full step; a step over 90 days corrected backward leaves it in the future until real time passes it or an operator repairs the row. In every band the answer is a refusal and a consumer re-baselines; it is never served short, and a read-time clamp must not be added because it would serve short 200s. No ordering on the capped DELETE (shared guard idiom): every prunable row is past the window. The prune has no counter yet (#4095); a persistently failing pass stops deleting tombstones and stops advancing the claim together, so the feed over-delivers. After 90 days with no decommission the shared wipe guard keeps declining until its repeat-fact drain, so expired tombstones can linger past 90 days (served results stay correct). Test: the 91-day row goes, the 89-day row stays, a first pass with data and no anchor declines and deletes nothing and leaves the claim at the seed, a pass deletes at most the cap, the claim equals the delete's cutoff after a deleting pass, a failure after the delete undoes the delete and the claim, and the claim never decreases; the helper's own tests cover the hook (once, in the delete transaction, with the delete's cutoff; never on a declined, skipped or empty pass; a failing hook undoes the delete; an empty hook changes nothing). Record: `docs/security-reviews/device-removals-feed-2026-11.md`. **A held-lock failure** (an operator transaction on the claim row, a tombstone row or the anchor) logs the `blocked at <stage>` warning and advances the anchor itself when the reading is a plausible continuation (see "A pass that fails on a held lock (#9101)" above), so a hold of more than a day is not read as a clock step by the next pass; a hold on the anchor row or a table-level lock keeps one possible DECLINED (`DEVREM-CLAIM-ROW-LOCK`). |
| Session-bridge survey store (agent, `session_bridge.cpp` / `session_stream_state.hpp`, namespace `__bridge__` of `kv_store.db`) | **All seven parts adopted**, by hand on the agent's single-writer KV store (the shared `pg::run_clock_guarded_prune` is a Postgres helper; the reasoning below is this store's own, with `docs/user-session-bridge.md` for the store). Timestamp = the survey's `expires_at` (the end of its answer window, epoch seconds). **Retention 30 days after the window ends**; a record is eligible when `expires_at + 30 d` has passed, and it counts from the window end whether the survey was answered, cancelled or left to expire. **Expiry is derived, never stored, and is not a delete**: a window ending changes nothing on disk, and a clock that comes back restores a record. Only the purge deletes. Part 1 (probe by outcome): `would_wipe` is set when every record whose eligibility date lies within **32 days** (`kHorizonSeconds` = the 24 h longest window + the 30 d retention + one day, this store's own horizon) would expire; a record dated further ahead is excluded as implausible. Part 2: the reading is persisted (`retention` in the same namespace, outside the `stream/` prefix) and is stored **before** anything is deleted. Part 3: a stored reading that is negative, ahead of now or unparseable is `prev_unusable`, an anomaly and never a quiet reset. Part 4: a repeat of the SAME fact set (`has_expired`, `would_wipe`, `big_step`, `prev_unusable`, `no_anchor`) goes ahead on the second pass; a different anomaly is declined again. Part 5: at most **16 surveys per pass**, oldest `expires_at` first, one pass an hour of steady time. Part 6 = **Decline**: a missing anchor (`no_anchor`) declines whenever anything is eligible; the answers are not regenerable once the user closes the form. Part 7: the step threshold is absolute, **24 h** (`kAbsoluteStepSeconds`), never scaled to the retention window. What it still does: a clock that stays wrong AHEAD of real time is declined once and then, on the identical repeat, deletes up to 16 surveys an hour before their 30 days are up; behind real time nothing becomes eligible. A record that does not parse is kept, never opened, and dated by whatever `expires_at` can be salvaged. SINGLE-WRITER by construction (one agent process, one bridge thread). Series: `yuzu_agent_session_bridge_events_total{event="purge_declined"}` and a warning log line with the five facts; the agent has no `/metrics` endpoint. |
| Session-bridge standing day records (agent, `session_bridge.cpp` `run_standing_purge_locked` / `session_standing_state.hpp`, namespace `__bridge__` of `kv_store.db`, keys `usage/...`) | **All seven parts adopted**, through the same `stream::plan_purge` as the survey store above, over an index of the day records; the reasoning there carries over except where this row says otherwise. Timestamp = **the end of the record's UTC day** (epoch seconds, derived from the `<YYYYMMDD>` in its key, never the time of a write). **Retention 30 days after that**: a record is eligible when its day-end plus 30 d has passed. Part 1: `would_wipe` over the records whose eligibility date lies within the same 32-day horizon (a day record's is at most 31 days ahead, so every datable record counts). Part 2: the reading is persisted under its **own anchor key, `standing_retention`** (the survey's is `retention`), outside the `usage/` prefix, and is stored **before** anything is deleted. Part 3: a stored reading that is negative, ahead of now or unparseable is `prev_unusable`, never a quiet reset. Part 4: a repeat of the SAME fact set goes ahead on the second pass; a different anomaly is declined again. Part 5: at most **16 records per pass** (`kPurgeBatch`), oldest day first, and a record a running slice or a held fold belongs to is never deleted. Part 6 = **Decline**: a missing anchor declines whenever anything is eligible, because a day record is not regenerable. Part 7: the absolute 24 h step threshold. The pass is **scheduled whenever either index holds a record** (surveys or day records), so a device with only day records is purged, and a reading that cannot be read is never taken for no reading. A key under `usage/` that does not parse is not in the index and is never touched; it counts toward the 16 MiB cap until an operator removes it. What it still does: the same limit as the survey store on a clock that stays wrong ahead of real time (up to 16 records an hour, oldest first, before their 30 days are up); behind real time nothing is eligible. SINGLE-WRITER by construction. Series: `yuzu_agent_session_bridge_events_total{event="purge_declined"}` and a warning log line with the five facts. |
| `file_search_job_store` job prune (#9229) | All seven parts adopted via the shared `pg::run_clock_guarded_prune`, target `file_search_job_store.job_device`; `job_match` follows by the foreign key's cascade and the `jobs` row by one statement in the helper's two optional slots. **Timestamp** = the settle time of a settled device row, `CASE WHEN state IN ('done','capped','unknown','failed') THEN updated_at_ms END` (`FileSearchJobStore::kSettledAtExpr`), NULL for a pending or in-flight row so such a row is never aged. It is indexed by the expression index `job_device_settled_idx` (migration 5), which the guard's probes use (a fourth index kept on every device update). **Clock domains are split, by decision:** the column is stamped by the runner's wall clock, the cutoff and anchor read Postgres `now()` in-SQL, the same split as the software change-ledger row above; skew moves an expiry by the skew and no more against a 90-day window. **Window** 90 days (7,776,000,000 ms), fixed and not following `--response-retention-days`. Part 6 = **Decline**: a stored search result is not regenerable, so a from-boot skewed clock must not silently delete it; the durable anchor lives in `file_search_job_store.retention_meta` (keys `prune_anchor`, `prune_settled`, `prune_facts`). 1 d big-step floor at an hourly cadence, 1 d implausibility bound (the settle time is past-dated), anchor floor year 2000, advisory key `file_search_job_store:prune`. **Cap** (a ceiling, not a fixed size): `cap_per_pass` counts DEVICE rows, at most 5,000, and one device row can cascade up to 50 match rows of 192 KiB, about 9.4 MiB; a full pass over such rows is about 45.8 GiB and cannot finish inside the pool's 30 s statement timeout. So a failed pass sets the next pass to a floor of 10 device rows (about 94 MiB at the largest rows) and each completed pass doubles it back to 5,000; a batch that cannot be deleted in one statement is never retried at the same size. The cap is in memory, per replica. The cap and the floor are reasoned, and timed once at two sizes (typical rows at 5,000 device rows, the largest rows at 10); the sizes between are handled by the adapting cap, not measured. One pass is at most 265,000 logical rows (5,000 device, 250,000 match, 5,000 from each job statement), TOAST chunks not counted. **The job statement** deletes a terminal job row (`complete`, `failed`, `cancelled`) created before the cutoff that has no device row, 5,000 at most (a `ctid` subselect with a `LIMIT`), and is spelled once and set in BOTH optional slots: `after_delete_sql` (the delete's own cutoff; the routine path, in the pass that deleted the last device row) and `every_pass_sql` (the pass's clock reading minus the window; a pass that holds the lock and is not declined, with or without a device delete, so a job that ends after its last device row went does not keep its row on an idle store). The every-pass delete needs no verdict of its own: it can only remove a job row that has no device row, `create_job` refuses an empty device list and inserts the job and its device rows in one transaction, so every result of such a job was already deleted by guarded passes. In normal running it changes nothing, and when it removes a row the helper logs its WARN (`every-pass statement changed N row(s)`); for this store that line means a job ended after its last device row was pruned. **Cadence and drain**: hourly on `preflight_runner_thread_`, own tick constant `kFileSearchJobPruneEveryNTicks`, a drain of at most 12 passes that stops at the first pass that deleted no device row (the cap of a pass can be below the constant), so at most 60,000 device rows per replica per hour; ReplicaSafe in `background_jobs.hpp`; the advisory lock serialises overlapping passes only, and staggered replicas each run their own drain. A store whose every settled row has expired declines one extra pass with a WARN, then drains. **Residual** (accepted by the owner): a settled device row older than the window is deleted even when its job is still active, which needs the leader tick not to have turned the job for 89 days; a pending or in-flight row and an active job row are never deleted. **Switch**: `--file-search-job-retention-disable` / `YUZU_FILE_SEARCH_JOB_RETENTION_DISABLE` keeps the rows indefinitely and logs a warning at start. No counter for progress or declines (#4095) and no alert (#9313): an operator sees the helper's log lines; a failed pass counts as a `query_error` write degrade, a lease timeout included. Tests (`[pg][store][file_search_job]`): the 91-day device goes with its match rows and the 89-day device stays; a first pass with data and no anchor declines and deletes nothing; a job row goes in the pass that deletes its last device row and stays while one device row is left; pending and in-flight rows and an active job row stay; the idle-store case removes only the old terminal job row; a pass deletes at most its cap and the next takes the rest; a refused job delete undoes the whole pass, counts one `query_error` and lowers the next pass to the floor, then the cap doubles; the settle index serves the probe. |
| `outbound_request_store` request prune (outbound REST engine) | All seven parts adopted via the shared `pg::run_clock_guarded_prune`, target `outbound_request_store.request`; `attempt` follows by the foreign key's `ON DELETE CASCADE` (added by migration 3), and the dedup record is written by a row trigger, not by a hook (below). **Timestamp** = the end time of an ended request, `CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') OR (state = 'dead' AND ordering_key IS NULL)) AND NOT audit_owed AND NOT submit_audit_owed THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END` (`kPrunableAtSql` in `outbound_request_store.hpp`, the constant the retention pass uses; migration 3 builds the expression index `request_prune_idx` from a frozen literal copy of the earlier text (`dead` always prunable), not from the constant, so a change to the constant does not change an applied migration's text; migration 5 drops and recreates the index for the current expression, and a lexical test pins the text). It is NULL for a request in `pending`, `sending`, `retry_wait` or `needs_resolution`, for an ended request whose audit row is still owed and for a `dead` request that has an ordering key (a blocking head), so such a row is never aged, never counted as a survivor and never deleted at any age. A keyed `dead` request becomes prunable only after an operator cancels it (`cancelled`, ended, aged from the cancel). **One clock domain, by decision:** `updated_at` is authored by Postgres (`DEFAULT now()` and `updated_at = now()` in every writer), and the cutoff and anchor read Postgres `now()` in-SQL; no process clock value is bound. No writer touches the `updated_at` of a row that is already ended, except two operator changes of a `dead` row. The operator's cancel of a keyed `dead` request makes the row `cancelled` and starts the window from the cancel. The operator's replay of a `dead` request makes it `pending`, so the row leaves the set both passes select and its windows start again at its next end (an unkeyed `dead` row is selected by both passes once it is old; a keyed one never is). Either way the row is pruned later than its first end, never sooner, which errs on the safe side. A later writer that touched an ended row's `updated_at` would likewise restart that row's window. **Window** 180 days (15,552,000,000 ms, `kRowRetention`), a compile-time constant: the attempt-evidence window, counted from the moment the request ended. The variable values go earlier, at 30 days, by the payload-drop pass (next row). **Part 1**: the helper's two `EXISTS` probes (any expired row; any survivor in `[cutoff, now + bound]`); the bound is this store's own, 1 day (86,400,000 ms), because the column is past-dated by construction and a legitimate row is never ahead of the database clock (the request's lifetime of up to 7 days belongs to `expires_at`, which is not this column); not copied from a sibling. **Part 6 = Decline**: a request row is not regenerable evidence and its variable values are the data being minimised, so a from-boot skewed clock must not decide what is deleted; the first pass with data and no settled marker declines once, anchors and settles (a fresh install with nothing expired never declines), and the cost of a mistimed pass is one hour. Durable state in `outbound_request_store.retention_meta` (keys `request_prune_anchor`, `request_prune_settled`, `request_prune_facts`). 1 d big-step floor at an hourly cadence (absolute, not scaled to the 180-day window: a one-day error moves what is deleted by one day against 180), anchor floor year 2000 (946,684,800,000 ms), advisory key `outbound_request_store:retention_request`, distinct from the enqueue and claim locks. `lock_timeout_ms` 0 (the pool's own bound applies). An operator's replay writes an unkeyed `dead` row, which the prune can select once it is old, so the delete can wait for that row's lock; the payload drop skips a locked row instead. A replayed request is `pending` and has no timestamp, so a later pass does not select it, and a delete that was already waiting for its row finds the new version not due and keeps it (the capped delete repeats the cutoff, above). **Cap** `cap_per_pass` 1,000 requests, unconditional. By the time a request reaches this stage its variable values have normally been removed by the payload-drop pass, so a pass mostly deletes narrow rows. A request whose payload has not been dropped yet (that pass is behind or declined) still holds up to 262,144 bytes, so a full pass is at most about 256 MiB of values, typically bytes to a few KiB; attempt rows are small and cascade by the key's leading column. The number is a knob, not an answer: a sustained inflow above 5,760,000 ended requests a day per replica (240 statements of 1,000 requests in each hourly pass, a lower figure when the five-minute bound ends a drain first) leaves the table growing, visible in the deleted-rows counter and the ended-state depth gauges. **Cadence and drain**: hourly on `preflight_runner_thread_` under `YUZU_ASSERT_BACKGROUND_JOB("outbound_request_store.run_retention_prune")`, a drain that stops at the first pass under the cap, at 240 passes, or when five minutes of that tick's drain are spent, so at most 240,000 requests per replica per hour; ReplicaSafe in `background_jobs.hpp`; the advisory lock serialises overlapping passes only. Each hourly tick drains the payload-drop stage, then this stage, then the dedup-record stage, each for up to 240 passes or five minutes. **The dedup record is written by a trigger, not a hook:** the helper only deletes, its two optional statements cannot see which rows a capped `ctid` delete took (`after_delete_sql` gets the cutoff only, `every_pass_sql` runs before the delete), and a hand-written second guard or a third statement slot is a redesign. A `BEFORE DELETE ... FOR EACH ROW` trigger, `request_keep_tombstone`, inserts the record for each deleted keyed row of an ended state inside the delete's own statement and transaction, so the delete never commits without its record whatever the cap or order; a failed insert fails the delete and the pass rolls back whole. The store's probe refuses to open a schema whose trigger is missing, disabled or not `BEFORE DELETE`, because the migration runner skips a version at or below the stored one. **Known false positive of part 1**: a table whose every dated row has expired (no ended request younger than 180 days) declines once, then drains; recorded cost, not an alarm. A server stopped for a day or more declines once on restart (part 7), and the identical repeat drains. **Residual limits**: a request whose audit row stays owed is kept (visible in the audit-owed gauge); attempt evidence goes with its request at 180 days; a `dead` request without an ordering key is dropped and pruned like the other ended states, while a `dead` request that has an ordering key keeps its row and its values at any age until an operator cancels it, and counts toward its own submitter's queue cap meanwhile, and toward neither the global request cap nor the byte cap (the ordering feature amends both expressions, `kPrunableAtSql` and `kPayloadDroppableAtSql`, and the per-submitter cap count; a table that holds many unreleased keyed `dead` requests grows until they are released, bounded per submitter and not globally). No switch to turn the prune off, and no per-pass audit row. Counters: `yuzu_server_outbound_retention_passes_total{target,result}` (`declined_bootstrap` counted apart from `declined_clock`), `yuzu_server_outbound_retention_deleted_total{target}`, `yuzu_server_outbound_retention_declines_total{target,reason}` (the payload-drop row below); three sample rules read the passes counter: `YuzuOutboundRetentionPassFailed` (an `error` pass), `YuzuOutboundRetentionDeclined` (a declined pass) and `YuzuOutboundRetentionLockHeld` (`lock_held` passes); a fourth, `YuzuOutboundRetentionPayloadsOverdue`, reads the gauge `yuzu_server_outbound_retention_payloads_overdue`; the deleted counter has no alert (an operator also sees the helper's log lines). Tests (`[pg][outbound_request][outbound_retention]`): the 179-day ended request stays and the 181-day one goes (whether or not its payload was dropped) with its attempt records and leaves a dedup record when it had a caller key (none otherwise); a first pass with data and no anchor declines and deletes nothing, the second deletes; a clock step, a table of only expired rows and an unusable stored reading each decline once and the identical repeat drains; a step below the floor does not decline; a row stamped 10 days ahead does not disarm the would-wipe verdict; a pass deletes at most the cap and the next takes the rest; a request in each non-ended state at 400 days, and an ended request with either audit flag set, all stay until the flag is cleared; a failed pass deletes nothing and writes no record; a pass that finds the lock held skips, and the tombstone pass has its own lock; a second replica's pass finds the stored anchor; the prune index serves the probe; the ended-state depth gauges are read once when the request drain ends after it deleted requests, not after each statement; no request value reaches the log; a `dead` request with an ordering key, 400 days old and with a later request of its key waiting, survives every pass and is deleted after an operator cancels it once its window has passed, while a `dead` request without a key is deleted at 181 days and a request written before the ordering key existed is pruned as before; a replay that holds an old `dead` request when the pass reaches it (the planner steered to the Tid Scan plan) leaves it `pending` at the next generation with its attempt records and no dedup record, and a pass that deletes it first deletes its attempt records with it, leaves a dedup record when the request had a caller key (none otherwise), and the replay answers not found. |
| `outbound_request_store` payload drop (outbound REST engine) | All seven parts adopted via the shared `pg::run_clock_guarded_prune` in its update mode (`update_set_sql`, section above), target `outbound_request_store.request` (the rows are updated, none deleted). **The pass deletes nothing.** It empties the variable values of an ended request and stamps the time, and the row, its identity fields, its payload digest and its attempt records stay. **Statement** (a compile-time constant at the one call site): `variables = ''::bytea, payload_dropped_at = now()`; `now()` is the transaction's start on the database clock, and no process clock value is bound. The statement does not set `updated_at` and does not touch `body_bytes`: the row's `updated_at` keeps marking the moment the request ended, so the drop does not restart the 180-day clock of the row stage (the request row above). **Timestamp** = `CASE WHEN (state IN ('delivered','cancelled','expired','abandoned') OR (state = 'dead' AND ordering_key IS NULL)) AND payload_dropped_at IS NULL THEN (EXTRACT(EPOCH FROM (updated_at AT TIME ZONE 'UTC')) * 1000)::bigint END` (`kPayloadDroppableAtSql` in `outbound_request_store.hpp`; migration 4 builds the partial expression index `request_payload_drop_idx` from a frozen literal copy of the earlier text, and migration 5 drops and recreates it for the current expression; a lexical test pins the text). It is NULL for a request in `pending`, `sending`, `retry_wait` or `needs_resolution` and for a `dead` request that has an ordering key, so such a request is never selected and keeps its variable values at any age, and it is NULL for a request whose payload is already dropped, so a dropped row is not selected again and the drain ends: the update-mode contract (the SET must make the timestamp expression NULL) holds because the SET stamps `payload_dropped_at`. **One clock domain, by decision:** `updated_at` is authored by Postgres and the cutoff and anchor read Postgres `now()` in-SQL. **Window** 30 days (2,592,000,000 ms, `kPayloadRetention`), counted from the moment the request ended; a compile-time `static_assert` keeps the row window at or above it. **Part 1**: the helper's two `EXISTS` probes with a 1-day bound (86,400,000 ms), for the same reason as the request row (the column is past-dated by construction). **Part 6 = Decline**: the removed values are not recoverable, so a from-boot skewed clock must not decide what is dropped; the first pass with data and no settled marker declines once, anchors and settles (a fresh install with nothing expired never declines). Durable state in `outbound_request_store.retention_meta` (keys `payload_prune_anchor`, `payload_prune_settled`, `payload_prune_facts`), advisory key `outbound_request_store:retention_payload`, distinct from the other stages' keys and from the enqueue and claim locks, so a decline in one stage never marks another. 1 d big-step floor, anchor floor year 2000, `lock_timeout_ms` 0. **Cap** `cap_per_pass` 1,000 requests, unconditional (`kPayloadDropCapPerPass`). An update of 1,000 rows each holding up to 262,144 bytes is of the same order as the delete it replaces (argued, not measured); the number is a knob, not an answer. Cadence and drain as for the request row, with this stage first: up to 240 passes an hour per replica (240,000 requests), stopping at the first pass under the cap or when five minutes of the tick's drain are spent. **Locked rows:** the capped statement selects with `FOR UPDATE SKIP LOCKED` (update mode, section above), so a request row another transaction holds is skipped this pass and changed on a later one instead of holding the pass behind it. **Audit flags are not waited for:** unlike the request row, this stage also drops the values of a request whose `audit_owed` or `submit_audit_owed` flag is set. The values are not the evidence the flag protects (the reconciler reads rows without them, and the audit details hold ids and fixed words only); the row itself waits for the flag at day 180. **Replay eligibility ends at the drop, in the database:** `payload_dropped_at` is NULL while the values are present, and the CHECK `request_payload_drop_needs_end` allows it only on an ended state, so a request whose values were dropped can never be `pending`, `retry_wait`, `sending` or `needs_resolution`, and the sender cannot claim it and render it from empty values; a `dead` to `pending` move of such a row fails the CHECK and fails closed. The store's probe refuses to open a schema whose partial index or validated CHECK is missing, because the migration runner skips a version at or below the stored one. **Why not `every_pass_sql` of the request row:** that slot runs on a pass with nothing expired, where the helper does not classify a forward clock step (the 180-day stage has nothing due for its first 180 days), so a forward step would let the change run with no step check; see the update-mode section. **Known false positive of part 1**: a table whose every dated row has expired (no ended request younger than 30 days) declines once, then drains; recorded cost, not an alarm. **Residual limits**: a `dead` request without an ordering key has its values dropped like the other ended states, and a keyed `dead` request keeps its values until an operator cancels it (it holds its key, and a later release that can send it again needs them); a forward jump of the database clock that happens while no row is due is accepted without a decline (the shared helper classifies a step only when something is expired), and a jump that makes rows due declines once and then proceeds at the cap; values are not encrypted at rest and stay for 30 days. Counters: `yuzu_server_outbound_retention_passes_total{target,result}` with `target` `payload`, `yuzu_server_outbound_retention_payloads_dropped_total` (requests whose values were dropped) and `yuzu_server_outbound_retention_declines_total{target,reason}` (`reason` is `no_anchor`, `wipe`, `step` or `bad_state`, for each of the three targets, all pre-seeded at 0); each declined pass also logs one named warning, with no request value, key or reference in it. The sample rules `YuzuOutboundRetentionPassFailed` and `YuzuOutboundRetentionDeclined` sum the passes counter over every `target`, so they cover this stage. Tests (`[pg][outbound_request][outbound_retention]`): a 29-day ended request keeps its values and a 31-day one has empty values, `payload_dropped_at` set and every other field, including the attempt records and `updated_at`, as it was before the pass; reads, the key lookup and enqueue answer for it; no dedup record is written; a second pass finds nothing; a keyless request is dropped too, and so is one with an audit flag set; a request in each non-ended state at 400 days keeps its values; a request is dropped, then deleted 180 days after it ended (not 180 days after the drop); a first pass with data and no anchor declines and changes nothing, the second drops; a backward step of the clock reading (the stored reading ahead of the database clock) declines, changes nothing and the next pass drains, as do a forward step of two days, a table of only expired rows, and an unusable stored reading, with one decline counted for the reason; a step under the floor does not decline; a pass changes at most the cap and the next takes the rest; a failed pass changes nothing; a held lock skips the pass; the payload index serves the probe; a keyed `dead` request keeps its values at any age while an unkeyed one loses them at 30 days; no request value reaches the log; the CHECK refuses a dropped payload on a non-ended row and a move of a dropped row back to `pending`. |
| `outbound_request_store` dedup-record prune (outbound REST engine) | All seven parts adopted via the shared `pg::run_clock_guarded_prune`, target `outbound_request_store.dedup_tombstone`, a second call of the same helper with its own constants. **Timestamp** = `pruned_at_ms`, set by Postgres (`DEFAULT (EXTRACT(EPOCH FROM now()) * 1000)::bigint`) when the request row was deleted, indexed by `dedup_tombstone_pruned_idx`; cutoff and anchor read Postgres `now()` in-SQL. **Window** 30 days from the record's creation, which is the deletion of its request row at day 180 (a dedup horizon of 210 days from the end of a keyed request: the request row answers the key for 180 days and its record for 30 more); it is at least the longest receiver dedup window a pack may declare, and a `static_assert` against that limit makes a later raise force a change here. **Part 1**: the helper's probes with a 1-day bound (86,400,000 ms), for the same reason as above (`pruned_at_ms` is `now()`). **Part 6 = Decline**: a record, once lost, lets a late duplicate become a second effect, which is the thing the record exists to stop. Durable state in `retention_meta` (keys `tombstone_prune_anchor`, `tombstone_prune_settled`, `tombstone_prune_facts`), advisory key `outbound_request_store:retention_tombstone`. 1 d big-step floor, anchor floor year 2000. **Cap** `cap_per_pass` 5,000 records, unconditional (a record is small: the caller key is at most 128 characters, the outcome 64, the reason 128 and the vendor reference 256, plus two 32-byte values, the request id, the state and one timestamp), drain at most 240 passes an hour per replica, stopping at the first pass under the cap or when five minutes of the tick's drain are spent. Same cadence, thread and job entry as the request prune. **Known false positive of part 1**: after a quiet 30 days every record is old, so the pass declines once with a WARN and drains on the next hourly pass (the fact set suppresses only a repeat of the same anomaly); recorded cost, not an alarm. Counters as for the request prune, with `target` `tombstone`, and the gauge `yuzu_server_outbound_tombstones` after each pass that did not fail. Tests (`[pg][outbound_request][outbound_retention]`): the 31-day record goes and the 29-day record stays; a first pass declines and the second deletes; the cap; a quiet table declines once then drains; a clock step declines once; the store's own tests cover a key whose record is past the window creating a new request. |
| `execution_artifacts` scratch-dir sweep (agent, #4390) | Agent-side, not a store: removes orphaned `execution_artifacts-<32 hex>` scratch directories under `agent.data_dir` whose last-write time is older than one hour (`execution_artifacts_scratch_sweep_win.cpp`). **Part 5 adopted** — five unconditional caps, carried per pass in `SweepLimits` (root entries enumerated, directories removed per pass, failures per pass, wall-time deadline computed once, entries per candidate); truncation is reported as `deferred`, never as done. The walk starts at a rotating root-entry index (`pass_counter % n`, #4504), which reduces but does not eliminate the chance that a persistently failing run of early entries delays a removable orphan: the counter is process-local (it resets on restart), advances one per executed pass whatever made the pass stop, and `n` is the count of all root entries, which changes as entries are removed, so no "reached within n passes" bound holds; rotation also covers only the first `max_root_entries` entries the root enumeration returns (a larger `data_dir` reports `deferred` every pass; a resumable enumeration is the upgrade path). **Part 3 PARTIALLY adopted, in-process only (#4503):** forward wall-vs-monotonic step detection and nothing more — no ahead-of-now or negative-reading sanitisation of a stored value, and a future-dated candidate mtime still reads fresh (`agents/shared/wall_clock_step.hpp`). A wall clock that advances more than 60 s faster than the monotonic clock since the previous sample (the `init()` seed, for the first non-startup pass) quarantines sweeping for one hour of monotonic time (a backward step later restored is itself seen as a forward step when the restoration falls on a sampled pass; only the two sampled endpoints are compared, so an excursion of more than an hour that begins and ends between two passes and cumulative sub-tolerance drift are not detected, the protective handle is not held from creation, and a directory created in such an excursion could read stale in the create-to-open window, which fails closed: the creating dispatch fails, a re-dispatch succeeds, the content is a regenerable hive copy; a permanent forward correction is recovered from when the quarantine lapses, no restart), skipped passes are logged; backward steps alone are not acted on (they only make entries look fresher); the startup pass has no prior sample and is accepted as-is (this is the part-6 decision: no in-process dispatch can exist yet at `init()`, so this process has no concurrent writer; a second agent process sharing `agent.data_dir` is not excluded, and the cost there is bounded, the creating dispatch fails closed and the content is a regenerable hive copy). Nothing is persisted. **Parts 1 and 2 not adopted; part 4 not adopted separately (the quarantine window stands in for it as a fail-safe time latch: it skips, never deletes); part 6 decided for the startup pass only; all recorded here and in the header banner:** the content is a regenerable copy of a system hive that this plugin itself staged — never operator data — so a wrong wall clock can destroy nothing that cannot be re-created by the next dispatch; and liveness of an in-flight dispatch is proven by the OS (the dispatch holds the directory open without `FILE_SHARE_DELETE` and the loaded hive holds the file), not by the clock — the one-hour floor exists only to cover a concurrent dispatch's create-to-open window. Part 7 holds (absolute threshold, equality is fresh). Guard state is in-process only (a restart ends any quarantine); no persisted anchor. |
| `local_security_policy` scratch-dir sweep (agent, Windows) | Agent-side, not a store: removes orphaned `local_security_policy-<32 hex>` scratch directories (a `secedit /export` of the whole SECURITYPOLICY area that a crash left behind) under `agent.data_dir` whose last-write time is older than one hour and whose owner is the agent's own token owner (`local_security_policy_scratch_sweep.hpp`, `local_security_policy_win.cpp`). **Part 5 adopted** — five unconditional caps (root entries enumerated, directories removed per pass, failures per pass, wall-time deadline computed once, entries per candidate); truncation is reported as `deferred`, never as done. **Parts 1–4 and 6 DELIBERATELY NOT adopted, recorded here and in the header banner:** the only thing the sweep can touch is a regenerable copy of the host's own policy that this plugin staged, never operator data, so a wrong wall clock can destroy nothing the next dispatch cannot reproduce (at worst a forward step lets a concurrent sweep contend for the create-to-open window, which fails that dispatch closed as `dest_dir_open_<n>`; the next dispatch succeeds); and liveness of an in-flight dispatch is proven by the OS (the directory is held open without `FILE_SHARE_DELETE`), not by the clock — the one-hour floor only covers the create-to-open window. Part 7 holds (absolute threshold, equality is fresh); a far-future mtime (more than the threshold ahead) also counts as stale, so a clock that ran ahead when a dispatch crashed cannot hide the orphan for as long as the skew — the open handle and the owner gate, not the clock, protect a live directory. The caps are the same values as the `execution_artifacts` sweep, deliberately (identical substrate); the far-future-mtime rule is a deliberate divergence from that sibling, which still reads a future-dated mtime as fresh (the shared-extraction issue #5202 tracks that divergence). Two further divergences from the `execution_artifacts` sweep: this sweep has no in-process clock-step guard (deliberate, per the reasoning above) and no rotating start index, so its failure-capped loop still begins at the first root entry on every pass, the shape #4504 fixed there; both are recorded rather than adopted here. Single-process by construction; no persisted anchor. |
| Spark claim-lifecycle reaper and orphan-key pass (agent, `guardian_spark_runtime`, #5322) | Agent-side, not a store, and **not a clock-guarded retention pass**; listed here as a recorded disposition, not an adoption. `reap_stranded_claims_locked` pops terminal `Queued` claims and `disarm_orphan_keys_locked` queues a Disarm for a watcher whose index refcount is 0; both run under `registry_mu_` from `expire_overdue_claims()` on the heartbeat. **Parts 1-4, 6 and 7 do not apply:** the state is a monotonic in-memory claim lifecycle with no wall-clock cutoff, no persisted anchor and no age-based delete (a claim is popped because of its state, not its age), and a restart empties it, so a wrong wall clock cannot destroy anything and there is no anchor for part 6 to decide about. **SINGLE-WRITER:** n/a (agent-local, process-local state). **Part 5 (an unconditional per-pass cap) declined:** the bound is structural, not a configured cap: the number of `claims_` entries for the reaper and the number of `keys_` entries for the orphan pass, both walked under `registry_mu_`, with one index-release attempt per terminal tombstone per pass (at most two in the pass that synthesizes the outcome of a head that has none); a partial pass would only lengthen recovery. Recorded in the header banner "Not a clock-guarded retention pass" above `reap_stranded_claims_locked` and `disarm_orphan_keys_locked` in `guardian_spark_runtime.hpp`. |
| `inventory_store.purge_typed_sources` (2a-1b, `InventoryStore::drain_typed_sources`) | Server-side one-shot boot pass, listed as a recorded disposition, not an adoption: it deletes rows that must not exist (a typed source's stray rows in the generic store) by source name, not by age. **Parts 1-4, 6 and 7 do not apply:** there is no wall-clock cutoff, no persisted anchor and nothing legitimate to destroy, so a wrong clock cannot change what it deletes and there is no missing anchor to decide about. **SINGLE-WRITER:** n/a; it is `ReplicaSafe` (an idempotent delete, a second replica just finds fewer rows). **Part 5 (cap) adopted:** every batch is capped (5000 rows; a failed batch is retried at half the size, 5000 -> 312 after four retries, floor 100) and time-limited (20 s statement timeout), with an interruptible pause between batches. Rows locked by another session are skipped (`FOR UPDATE SKIP LOCKED`); if typed rows remain only because a peer holds them, the pass retries with backoff (without halving) and gives up as a failure after the same bounded attempts, never reporting completion. The per-PASS total is NOT bounded: it drains until no typed row remains, by design (these rows must not exist). |
| Guardian reconcile claim-map sweep (server, `GuardianReconcileGate::sweep()`, #5513) | Server-side, not a store, and **not a clock-guarded retention pass over durable data**; listed here as a recorded disposition, not an adoption. `sweep()` erases per-agent heartbeat-reconcile claims whose push is not in flight and that are older than `2 * min_interval` (50 s, `min_interval` being the 25 s per-agent limit), or, for a claim carrying a back-off count or stuck mark, that have not seen their agent behind (or reporting while the generation cannot be read) for `2 * max_backoff` (600 s), from an in-memory map, called every 15 s from `health_recompute_thread_` on every replica (classified `ReplicaSafe` as `guardian_reconcile_gate.sweep` in `background_jobs.hpp`, never leader-gated). The cutoff is a `steady_clock` reading over no store and no durable data, and a restart empties the map. **Parts 1-4 and 6 do not apply:** there is no wall-clock cutoff, no persisted anchor and nothing durable to destroy, so there is no anchor for part 6 to decide about; a claim with no back-off that is older than `min_interval` with no push in flight can no longer rate-limit anything, so deleting it changes no decision (a claim whose push is in flight is kept); deleting a backed-off or stuck claim forgets the back-off, which is why it is held for twice the cap. A clock that jumps cannot cause a wrong bulk delete of live state: `steady_clock` is monotonic, an entry that appears older than it is is merely re-claimed on its next heartbeat, and a clock reading that moves backwards yields a negative age, which is never swept. **Part 5 adopted, as structural caps:** each call erases at most `kDefaultSweepMaxErase` (4096) entries and scans about `kDefaultSweepMaxScan` (16384) units, resuming from a persistent bucket cursor, so one call never holds the mutex for a whole 500,000-entry table; the consequence, estimated (not measured) in the gate header, is that a full cycle over about 500,000 claims takes about 90 ticks (about 20 minutes), so the sweep is a backstop and the bulk of the map is bounded by `decide()` erasing an expired claim when its agent next reports a converged generation. **Part 7 holds:** the threshold is one of two fixed values (`2 * min_interval` or `2 * max_backoff`), never scaled by table size and an entry whose age is not strictly greater than it is kept, as is one whose push is in flight. **SINGLE-WRITER:** n/a by design, because the state is per replica (each replica's claim map, budget and caches are its own, with no shared row), so the single-replica form of the rule is correct here. Reasoning recorded in the "RETENTION REASONING" block of `guardian_reconcile_gate.hpp`. |
| Gateway Guardian hold TTL sweep (gateway, Erlang, `yuzu_gw_upstream` `guardian_sweep_*`, RETENTION REASONING block above `guardian_sweep_start`) | Gateway-side, not a store over durable data, and **not a clock-guarded retention pass**; listed here as a recorded disposition, not an adoption. The sweep removes held Guardian forwards older than `guardian_hold_ttl_ms` (default 10 minutes, range 10 s to 10 minutes) from an in-memory ETS table that the gateway supervisor owns, ticked once a second on the upstream process. **Clock:** `erlang:monotonic_time` only. The admission stamp and every reading compared with it come from that one clock in one VM, so a wall-clock step (NTP, an operator, a VM resume) can neither expire the hold at once nor keep it for ever; a suspended host pauses the clock, which only lengthens the TTL. No stamp is compared across nodes or across a node restart. **Parts 1-4 and 6 do not apply:** nothing is persisted, so there is no anchor, no stored reading to sanitise, no fact set to dedup and no missing anchor to decline on; a restart of the node empties the table and the stamps together. Part 1's would-wipe half is declined on purpose: after an outage of at least the TTL every entry expiring is the honest result, and declining would hold frames past their stated TTL and protect nothing. Part 4's alarm is carried instead by `yuzu_gw_guardian_forward_returned_total{reason="ttl"}`, one count per expired entry (an entry of an agent that has proved it keeps no copy is counted `yuzu_gw_guardian_forward_lost_total{reason="no_custody"}` instead, never on both: `give_up/4` remaps it), and by the `yuzu_gw_guardian_forward_oldest_age_seconds` gauge, which reads above the TTL when a sweep falls behind. **Part 5 adopted, as time slices:** a pass works for about 5 ms per slice (`GUARDIAN_SLICE_US`, with 1000 entries per slice, `GUARDIAN_SLICE_MAX`, as a safety bound) and sends itself a continue message until no expired entry remains, so a burst of expired entries clears in one chain and does not keep holding the caps while fresh frames are refused. One chain is live at a time. The drain loop also checks the TTL at dequeue, for the entry it is about to send, on the same time budget. There is deliberately no cap on the total a chain may delete, because it deletes only what is expired by its own clock. **The other time-based endings in the same hold, one disposition each (all on `erlang:monotonic_time` in the node's own VM, none persisted):** (a) *the owed rows* (one per agent, in the same table): the `settled` sweep (`yuzu_gw_guardian_store` `sweep_owed/1`, every 30 s) deletes only a `settled` row whose last round began at least 30 minutes ago, and is bounded by the number of agents; an `owed` or `asked` row of an agent WITH a live session is never deleted for age or silence. (b) *the absent-agent reaper* (`yuzu_gw_guardian_signal` `hold/2`, every tick): an owed row (acknowledged or not) or a `no_custody` row of an agent that has had no session on this node for 120 s, unbroken, is deleted by compare-and-delete of exactly the row read, and counted `yuzu_gw_guardian_owed_dropped_total{reason="absent"}`; the clock is the tick's own, starts at the first tick that finds no session, and is cleared by a session that returns and by a registry that cannot answer, so a restart of the upstream process (which forgets it) only lengthens the wait. An `asked` row is first returned to `owed` by its ask timeout, then reaped. (c) *the ask timeout* (60 s with no reply and no admitted frame of the agent, extended to 180 s at most) deletes nothing: it returns the row to `owed` with one more unanswered round and a backoff of at most 5 minutes, and sends a hold. **Dispositions for these three:** Parts 1 to 4 and 6 do not apply, for the reason above (nothing is persisted, so there is no anchor, no stored reading to sanitise and no fact set); Part 1's would-wipe half is declined on purpose for (b) too: after a long outage in which every agent left, deleting every absent row is the honest result, and the row holds only the knowledge that a replay is owed to an agent the gateway cannot reach (an agent build that keeps its own copy resends it when it connects again). Part 4's alarm is carried by `owed_dropped_total{reason="absent"}` and the `yuzu_gw_guardian_owed_agents` and `owed_oldest_age_seconds` gauges. **Part 5:** the settled sweep is bounded by the number of agents; (b) has NO per-pass cap, deliberately, because it deletes only rows of agents that are gone and a capped pass would let a crowd of departed agents occupy the hold and replay windows again (what the reaper exists to stop: rows with no session take no hold or replay slot); the pass reads every owed and `no_custody` row each second and measured 28 to 37 ms a tick at 20,000 rows on the review bench before the reaper began to look each row's session up (a stub server and simulated agents, not a fleet; not re-measured since), which is the cost of that choice and is now somewhat higher. **Part 7 for these:** every threshold is absolute (120 s, 30 minutes, 60 and 180 s), never scaled to table size. **Part 7 holds:** the TTL is absolute (an entry is expired once it has been held for the TTL since admission, whatever its attempts, its agent or the breaker state; a retry does not reset it and recovery after an upstream restart keeps the stamp) and is never scaled by table size. **SINGLE-WRITER:** n/a by design, because the state is per node (the table dies with the node, and nothing is shared or read by another node), so the single-replica form of the rule is correct here. Reasoning recorded in the "RETENTION REASONING" block in `gateway/apps/yuzu_gw/src/yuzu_gw_upstream.erl`. |

### Recorded dispositions (not adoptions)

| Store | Notes |
|---|---|
| `CollectionSettingsOrphanOwner` orphan sweep (#7274, `collection_settings_orphan_owner.{hpp,cpp}`) | **An orphan test, not an age test; recorded disposition, not an adoption.** It deletes the `settings` row and the `settings_history` rows of a management group that no longer exists, found by a group-absence test against `management_group_store.management_groups` in the same statement. There is no wall-clock cutoff on the delete and no persisted anchor, so parts 1-4, 6 and 7 do not apply (the would-wipe DENOMINATOR does read the database clock: a live group counts only when its settings `updated_at` is at least a day old by `now()` in the statement, never the replica clock, so a database clock stepped FORWARD ages rows early and can weaken the guard, while one stepped BACKWARD only makes fewer rows count and so only declines; a settings table restored from a backup brings its old `updated_at` values, so those rows count at once), and SINGLE-WRITER does not apply (the statement is idempotent and a second replica running it is harmless, the second finds nothing). **Part 5 (a cap) is adopted for the general pass only, and it bounds ONE pass, not the loss:** 200 GROUPS per pass, ONE cap over one ordered candidate list that covers settings orphans and, when the history arm is on, history-only orphans, so `capped` is exact; a boot runs up to 10 passes (2000 groups) on every replica, each group delete runs one pass, and nothing bounds the total across restarts or replicas. The targeted per-group statement (after a settings write, and on a delete's 404 and `outcome_unknown` arms) has no cap and is bounded only by one group's rows. History ROWS per pass are bounded only by the writer's 200-per-group trim and the 5 s statement timeout, and no row-count promise is made. **The root-presence guard comes first**, because a degraded read of the groups table would otherwise read as "every group is gone": the root group can never be deleted, so a pass first requires the root row (and at boot also at least one non-root group, because the root is recreated before the settings store is built, so a root-only check cannot tell a wiped table from a fresh one). **Residual (recorded in the owner's banner and in ADR-0012):** the trigger is a PARTIAL loss, or an older per-schema restore, of `management_groups` with the root row surviving (a total loss removes the root, so the guard declines). A later group delete (root-only guard) or restart (strong guard, while any non-root group survives) would then reap the settings AND the actor-bearing history rows of every group the table no longer lists, and the reap is irreversible except from a backup. A would-wipe guard, evaluated INSIDE the general sweep statement so the verdict and the delete are one statement on one snapshot, declines EVERY general pass (each boot pass and the pass after a group delete) when the orphan groups exceed `max(50, half of total)`, where `total` is the orphans plus the live groups whose settings row is a day or more old by the database clock (the orphans are the groups holding settings or history at boot, the groups holding settings after a group delete; fresh live groups never dilute the verdict, which is the owner's "harden the denominator in code" decision of 2026-12-07) and the guard would not decline (a root-only deployment at boot gets the guard's own `guard_declined` instead; a delete that empties the tree to the root is judged by the verdict alone) (result `would_wipe` on that pass's trigger, a WARN with both numbers and the first 50 orphan ids); the first boot pass also runs a separate read-only count that supplies the logged counts. The numbers are passed to the statement from the owner's constants, so there is one definition. It is the would-wipe analogue and a PARTIAL mitigation: **the residual is an orphan set at or below that threshold**, which is still reaped in full, 200 groups per pass, and the targeted per-group statement carries no check; the threshold is `max(50, half of the orphans plus the aged live groups)`, so it is a threshold and not a bound (live groups whose settings are a day or more old raise it, and the passage of time alone ages live rows into that count). The per-id `DELETE` of a missing group's id, which is the operator's exit from a decline, runs the targeted statement and so writes no audit row (the log names the group). Dump and restore the WHOLE database (both schemas in one `pg_dump`) with the server stopped; a per-schema restore of the groups table with the root surviving makes the next boot reap up to 2000 groups' settings and history. A row another transaction holds is skipped (`SKIP LOCKED`) and kept with its history. A genuine delete of a very large subtree that exceeds the threshold is declined the same way, and its settings are retained for as long as the rule holds (no flag overrides it, no bulk pass reaps them while it does, every later group delete is declined too, and once the rule stops holding, which the passage of time alone can bring about as live rows age, the next boot or group-delete pass reaps the whole set). The history arm runs only at boot (measured about 1.0 s against about 0.06 s at 4,000,000 history rows, in a scratch schema, not in the product, and before the would-wipe check was added to the statement, which now reads the union once for both the verdict and the candidate list: not re-measured). The actor names in history rows are the personal data this removes; a late settings write that lands after a sweep's snapshot leaves one such row until the targeted cleanup after that write, or a restart once a non-root group exists, removes it. |
| `AccessReviewStore` attestation history (#4752, schema v3) | No retention pass exists and none is intended. `access_review_attestation_history` is the evidence trail of SOC 2 CC6.2 decisions, so it is never pruned, by age or otherwise; any future retention policy is a separate, explicit, separately-reviewed decision, as for the campaign tables themselves. Parts 1-7 do not apply because nothing is deleted: the history rows are append-only against the application path, ordered by `seq` rather than by time, and refused for update or delete by a database guard (against the application path: the owner credential can disable the guard, and a cutoff computed from a wall clock could not be applied to the rows without disabling it). Growth is one row per decision, each bounded by the 4 KiB justification cap, and at most 100 per grant (the application refuses the 101st; nothing prunes them, so avoid scripted re-attest loops). |
| `AccountPersonStore` link change history (four-eyes P3, `account_person_store.link_change_history`) | **Deliberately never pruned; no retention pass exists** (owner ruling on the four-eyes P3 plan, recorded 2026-12-26 in this change). The table is the evidence of who counted as the same person after a SCIM link change, so it is kept for the life of the database; a prune would be a separate, explicit, clock-guarded-retention decision, reviewed as such, not a quiet addition. Parts 1-7 do not apply because nothing is deleted: the rows are written by a database trigger on the SCIM link tables, and once by the migration backfill of the links that existed when the store was created, ordered by `id` rather than by time, and the server has no update, delete or prune path on them (a database role with write privilege can still change them; a guard trigger like the access-review one is a possible later hardening). **Growth:** one row per link change (not per login; a re-login that changes nothing writes none), measured at about 240 bytes per row for short synthetic principals and about 360 bytes for principals of about 100 bytes (the table with its principal index, in a scratch database), so roughly 300 bytes per link change. `principal_version` is also never pruned (a clear writes a tombstone). The hand-set half of the mapping is recorded in audit rows that follow the audit retention (365 days by default); only its current state is kept past that, in `principal_version`. |
| `CommandOutboxStore` (#6096) | No reaper exists today. Its rows are the schedule runner's SPENT-TICKET LEDGER (`approval_id`, read by `occurrences_for_approval`), so any future reaper must retain approval-bearing rows at least 7 days from creation (`kApprovalTicketTtlSeconds`), or a reaped row makes a spent ticket look unspent. Stated at the store header as well. |
| `WorkflowEngine` idempotency keys (#2146) | **No prune exists, and none is added: a recorded decline.** A client idempotency key lives on its `workflow_executions` row (`idempotency_key`, `principal`, `request_fingerprint`, partial UNIQUE index `idx_wf_exec_idem`) and is bound for the life of that row. The same row also holds, on every run the v1 REST route and MCP `execute_workflow` start (keyed or not), the calling account's `principal` and the call's `correlation_id`, and `agent_ids_json`, the device ids the caller named (distinct ids, at most 1,000 and at most 131,072 bytes, then a count and digest marker). That pairing of an operator's account name with a device set and a time is usage-class personal data about the operator, relevant to a works-council or subject-access process (`docs/user-manual/server-admin.md` "Workflow run records are not pruned"). It cannot be minimised in place on a keyed row: the CHECK `wf_exec_idem_complete` forbids a NULL or empty `principal` beside a key, so any erasure or prune has to delete the whole row, which releases the key, and so has to decide the key's fate under the rule below. The table is observed, not bounded: `yuzu_server_workflow_executions_rows` and the `YuzuWorkflowExecutionsTableLarge` alert (above 100,000 rows for 30 minutes) report growth and delete nothing. No issue owns an erasure path yet (ADR-1005 residual 13 is the record). Nothing deletes a workflow execution today (a soft-deleted workflow keeps its history, ADR-0064), so no wall-clock cutoff, anchor or cap exists to guard and parts 1-7 do not apply. A TTL on the key alone is rejected: expiring a key while its run row survives would let the same key start a SECOND run for a call whose first answer was lost, which is the defect the key exists to prevent. **Any future prune or retention pass over `workflow_executions` OWNS the seven-part obligation, and must decide the key's fate explicitly:** deleting the row releases its key, so the pass must retain a row at least as long as the longest client retry window the platform advertises, and must be single-writer on Postgres with its clock reading shared under an ADR-0012 advisory lock. The `running` age bound the replay uses (180 s, `kIdempotentRunStaleAfter`) is a presentation rule for an answer, not a retention cutoff: it deletes and writes nothing. |
| `ApprovalManager` expiry sweeps (#6061, #6096) | Status transitions to `expired`, never a DELETE. Every stamp and cutoff is Postgres `now()` in-SQL, including `submitted_at` since #6096, so the sweep clock is no longer split between the submitting process and the database. Disposition and residuals: "`ApprovalManager` ticket liveness" below. |
| Echo dictionary GC (agent, `EchoFold::gc_dictionary`, `echo_fold.cpp`) | **Declines the guard, with the reason recorded.** The pass deletes interned strings that no roll-up table references (an orphan test over the `_r` tables), never rows by age, so there is no wall-clock cutoff, no persisted anchor and nothing a wrong clock could make it delete: parts 1-4, 6 and 7 do not apply. **Part 5 (a cap) is adopted in a different shape:** one live-set scan per pass into a temp table, then each statement deletes at most 2000 strings by id (a small write set per statement; a deadline hit loses at most the batch in flight, which rolls back), and the pass stops at a cooperative deadline, a `sqlite3_progress_handler` that interrupts a running statement plus a check before each batch starts. A pass whose scan outruns the deadline deletes nothing and says so (`live_set_built = false`). The deadline does NOT cover mutex acquisition, `BEGIN IMMEDIATE`'s 5 s busy wait or `COMMIT` I/O, so it is a bound on statement execution, not end to end. **SINGLE-WRITER:** n/a, one agent's own SQLite file, and `op_mu_` is held for the whole pass. **Caller and pacing:** the maintenance pass (`do_rollup`) calls it after `enforce_budget`, because retention and eviction are what orphan strings. It runs weekly, paced by the `dict_gc_last_ts` marker in `echo_config` with the anchor `last <= now_ts && now_ts - last < 7 d`: a marker AHEAD of the clock was written during a forward excursion, so it is stale and never a reason to wait (a marker the guard cannot parse reads as 0, which is due). The marker advances only when the pass finished with nothing left to delete. The deadline is a steady-clock one, so a wall-clock step cannot shorten or lengthen it; it is 2 s, then 4 s, then 8 s on consecutive starved passes (pure `dict_gc_plan`, `echo_aggregator.cpp`), and an agent stop counts as the deadline (both plugin callers, the maintenance sweep and `purge_source`, pass the agent's stop latch, which `Agent::stop()` raises as soon as the stop is requested; a pass it ends is not a starved pass: it is not counted and stamps neither marker). A starved scan (`live_set_built = false`) deletes nothing, is counted in `dict_gc_starved_total` (reported by `status`, with `dict_gc_last_ts`), stamps a second durable marker `dict_gc_last_attempt_ts` and bumps `dict_gc_starved_streak`; the retry is a day later (`kDictGcStarvedRetrySec`), not at the next maintenance pass and not in a week, and a finished scan resets the streak. An attempt marker AHEAD of the clock is stale, as the weekly marker is, and never a reason to wait. Declining the guard still holds with a caller and covers both markers: the pass has no wall-clock cutoff and deletes no row by age, only strings nothing references; the wall clock enters only as the pacing (weekly, or the daily retry after a starved pass), which can at worst run a sweep early or late. |
| Echo schema v10 migration DROP (agent, `EchoDatabase::migrate_to_v10`, `echo_db_v10_migration.cpp`) | **A one-time, clock-adjacent delete with the reasoning recorded; not a retention pass.** The migration drops the sixteen raw `<src>_live` tables and the renamed old summary tables after folding their rows into the roll-up tiers, in ONE transaction with the fold, so nothing is deleted that was not converted or deliberately left (below). The old roll-up mark, `rollup_<src>_<tier>_at`, decides which raw rows fold as they are (at or above it) and which are first tested against the converted tier (below it: folded only where that tier holds no row for the row's bucket and keys and the bucket is newer than the tier's oldest, otherwise dropped unfolded); it is a PERSISTED CLOCK READING the old aggregation pass wrote (the end of its last rolled bucket), which makes the drop clock-derived even though the migration reads no clock of its own for it. **Part 2 (persisted reading):** the mark is read inside the transaction. **Part 3 (sanitise):** a mark that is not an integer, a populated old tier whose mark is absent, or a coarser tier's mark ahead of its finer tier's fails the migration with the key named (an absent mark means "fold everything", so a damaged one read as absent would double count); a mark ahead of the clock (`mark > now` or above `kEchoMaxPlausibleNow`) was written during a forward excursion that later healed, proves nothing about what was summarised (the old pass returned early on it), and is replaced by the end of the newest bucket AT OR BEFORE THE CLOCK that the converted tier holds, clamped to the clock, which is what was provably summarised (a bucket the excursion itself wrote is ahead of the clock too and is never the floor: every raw row written since the clock healed sits below it); a converted tier with no such bucket cannot bound the fold and the migration refuses with the source, tier, mark and clock named, never "fold everything" on top of the upper tiers that already hold the rows, unless the source holds no raw row and no converted bucket at all (nothing to bound: the mark is ignored and logged); the decision is logged once per mark with the figures. The trust rule is the old budget pass's bare `mark > now` (no tolerance), so a migration clock behind every stored mark takes the same path. **Both former double-fold triggers are closed (#7122)** by the held-bucket test in the raw walk and by `only_absent` in the tier-to-tier finish. **Recorded residuals, all erring low:** a raw row at or before the first tier's oldest bucket; a raw row whose bucket and keys the tier already holds although the row itself was never summarised; a month the monthly tier already holds is not completed. **Part 6 (missing anchor):** an absent mark with an EMPTY old tier means the tier was never filled, and every row folds; with a populated tier it is a refusal, never a guess. **Part 1 (outcome):** the rows read below the mark, the events folded and the events skipped are counted (`Report::below_mark_rows`, `below_mark_events_folded`, `below_mark_events_skipped`, in the log line); the old `GROUP BY` kept no row identity, so the decision is made per bucket and key against the converted tier, never per row; this replaces the earlier ruling that left below-mark rows unfolded (#7289). **Parts 4, 5 and 7** do not apply: it runs once per file, bounded by the file's own size (the free-space pre-check refuses a volume with less than twice the file free), and has no repeat to suppress. **SINGLE-WRITER:** n/a, one agent's own SQLite file, inside `open()` before the object is published. |
| Echo `purge_source` (agent, `EchoDatabase::purge_source`, `echo_db.cpp`) | **Operator-initiated, no clock cutoff.** Deletes every row of ONE named source (its `_r` tables, resolved from the roll-up declaration; a cursor source's replay ring; the usage tables for `usage`; the registry baselines and cursor for `registry`) in one transaction, then sweeps the dictionary strings only those rows referenced, under the dictionary GC's cooperative deadline (60 s here). There is no wall-clock cutoff, no persisted anchor and no row selected by age: parts 1-4, 6 and 7 do not apply; the guard against the wrong source is the action's own paused-source check (`source_not_paused`, `config_unreadable`), taken from the same read that decides it. **Part 5 (cap):** the row delete is whole-source by definition (the operator asked for all of it); the dictionary sweep is batched and deadline-bounded as the GC row above describes, and a sweep that outruns the deadline, fails or is ended by an agent stop is REPORTED (`dictionary_pending` in the reply, a `constrained` result status, and `dict_gc_starved_total` incremented unless the stop ended it), never a silent "purged" for the dictionary half, because the purge is promised as forensic erasure and the strings are forensic data too; the weekly sweep or a rerun finishes the job. The WAL checkpoint after the purge (`checkpoint(kTruncate)`) is reported the same way: one that cannot truncate (file busy), or one skipped because a stop was requested, leaves the deleted pages in the write-ahead log until a later checkpoint truncates it (a rerun of the purge does and reports it; the maintenance pass does only when it evicts rows or the log outgrows its allowance) and the reply carries `wal_checkpoint_pending: true` with a `constrained` status, detail `echo:purge_wal_pending` (when both are pending the detail is `echo:purge_dictionary_pending`; the reply carries both flags). **SINGLE-WRITER:** n/a, one agent's own file, under `collect_mu_` for the whole action; the dictionary sweep polls the agent's stop latch (`yuzu::agent::subprocess_cancel_requested`, raised when the stop is requested, before the agent joins its command workers), so it ends at its next check on a stop request and an agent stop no longer waits out the sweep's 60 s (the row-delete transaction, a COMMIT and the write-lock wait are not interruptible, and a stop request skips the checkpoint). |
| Echo replay-ring prune (agent, `EchoFold::fold_cursor_rows`, `echo_fold.cpp`) | **Not a clock-cutoff delete; count-bounded by sequence.** Inside the fold transaction, `DELETE FROM echo_fold_seen WHERE source = ? AND seq <= ?` removes the rows at least 4096 sequence numbers behind the newest, so the newest 4096 keys per source remain. There is no wall-clock cutoff and no anchor: parts 1-4, 6 and 7 do not apply. **Part 5 is structural:** a prune deletes at most the rows above the depth, which are the ones a single batch's inserts pushed over it, in the same transaction as those inserts; its cost is a scan of one source's ring (at most 4096 rows plus one batch). **SINGLE-WRITER:** n/a, one agent's own file, under `op_mu_`. |
| Echo byte-budget eviction (agent, `run_budget` in `echo_aggregator.cpp`, `db_budget_bytes`) | Agent-side, a recorded disposition, not an adoption: **partially clock-derived**. It is **size-triggered**, not clock-triggered: it deletes only when `echo.db` data pages exceed the budget, and only to bring them back under it; the wall clock enters only as one floor (48 h, 5 days for `procperf`) and the retention guard's verdict. There are no per-source rollup marks any more (the fold writes every tier as the event arrives), so the only tier evicted is the hourly one, the one with no summary tier below it to lose. One clause per part. **Part 1, probe by outcome:** `do_rollup` snapshots the retention guard's decline and probe/clock-state failure totals (a delete failure does not skip the pass: the guard admitted the clock, only the DELETE failed) around `run_retention`; the failure total includes the two sentinels that are not tables, `__implausible_now__` (the reading handed to the pass is too far ahead) and `__implausible_stored__` (the stored comparison point is unparseable, negative or ahead of the clock, counted even when no table has expired rows, so a stale-ahead stored reading skips the budget once on an idle device, and again on each pass until the re-anchor write lands); if either rose, the budget pass is skipped, a pending catch-up slice is cleared, and `retention_guard\|__budget__\|<n>` is emitted (the observable for a skipped pass). A catch-up slice has no guard contact of its own, so it runs with the clock reading the arming pass was admitted with, never a LATER one (a later slice re-arms with the same reading, and a drain acquires a newer clock only from a maintenance pass the guard admitted). It does read a fresh clock, to REFUSE: a fresh reading below the admitted one means the clock stepped backward, which puts the admitted reading's floors above rows written since the step, so the drain disarms (`budget_slice_clock`; a probe on the pre-fix code deleted two such rows, #6889 review B1). `run_budget` itself fails with nothing evicted when `now` exceeds `kEchoMaxPlausibleNow`. **Parts 2 and 3, the anchor and its sanity:** the budget's anchor is the clock reading of the pass the guard admitted; a reading above `kEchoMaxPlausibleNow` fails the pass, and a catch-up slice never widens a floor with a newer forward reading. A forward clock excursion that healed cannot widen eviction because no stored mark exists to be read ahead of `now`. **Part 4, suppression:** no suppression latch; every decline is logged and the skipped pass is counted under `__budget__` (the catch-up latch in Part 1 is a work-remaining marker, not a suppression state). **Part 5, cap, adopted as a time bound plus a size bound:** each batch is 1,000 rows in one transaction with its counter (`kBudgetBatchRows`), the pass stops between batches at a 2 s deadline (steady clock) and at the target size, so the deleted volume is bounded by the size overage the operator sets (a 32 MiB budget has a 16 MiB target). **Part 6, a missing anchor declines:** an unreadable budget skips the pass, and so does a stored value that is present but not a usable budget (a damaged or hand-edited row says nothing about the operator's intent, so it reads as unknown, never as the 250 MiB default, #6900); an unreadable storage size fails the pass; a failing table is skipped for the rest of the pass and the pass is marked failed (no catch-up); a deferral marker ahead of `now` counts as stale, so the retry is allowed, and a non-positive reading is never stored as a marker (the reader treats it as absent, which would silently lift the daily bound), the in-process attempt limiter holding the bound instead (#6889 B6). **Part 7, absolute thresholds:** 48 h for hourly rows, 5 days for `procperf` hourly rows (above the app-perf daily sync's 2-day re-send window), 2 s per pass. The floors are cutoffs computed from `now`, so they move with a clock error (a forward error admits rows really newer than the floor, a backward error admits fewer); a forward step smaller than the 30-day big-step threshold (`kEchoMinBigStepSec`) is admitted by the guard, so the floors follow it by up to that amount; what bounds a clock error is the measured size overage, since the pass stops at the target and the order stays oldest first. Daily and monthly rows, the `usage` tables, `netqual_boot` and paused sources, and errored sources that were paused, are never taken. **Lock:** `run_budget` holds the database lock per batch plus one probe, never across batches. The exceptions are the one-off conversion `VACUUM`, which holds `rollup_mu_` and `mu_` for its whole duration on the trigger thread (its duration is logged), and the `incremental_vacuum(256)` steps, each its own short hold while the deadline allows. **SINGLE-WRITER:** n/a by design, the store is one agent's own SQLite file and the pass runs under `rollup_mu_`. This row is the recorded reasoning; the header comment of `run_budget` (`echo_aggregator.hpp`) holds the contract and the batching and deadline bounds. |
| `SoftwareCollectionSettingsStore.settings_history` (SAM-34) | **Not a clock-cutoff delete; count-bounded by id.** Inside the write transaction, `DELETE FROM settings_history WHERE group_id = $1 AND id NOT IN (the newest 200 ids for that group)` keeps the newest 200 rows per group. There is no wall-clock cutoff and no anchor: parts 1-4, 6 and 7 do not apply. **Part 5 is structural:** a trim deletes at most the rows one write pushed over the bound, in the same transaction as that write, and reads one group's rows through `settings_history_group_idx (group_id, id DESC)`. **SINGLE-WRITER:** n/a, the trim runs inside the writer's own transaction while it holds the settings row lock. **Not permanent for a deleted group:** the `settings` row of a LIVE group has no prune (one per group, at most 20,000), but a DELETED group's document and its up to 200 history rows, actor user names included, are removed by `CollectionSettingsOrphanOwner` (#7274), an orphan test and not an age test; disposition under "Recorded dispositions" below. |
| `software_inventory_store.software_components` (SAM-14) | **No prune, by disposition.** The table holds the device's CURRENT component set and nothing historical: a section that drops a row hard-deletes it, an honest-empty full section clears the device's rows, and `delete_agent` removes the rest. It is bounded per device by the per-call record cap (20,000 components; a post-apply check refuses a delta that would leave a device over it) times the number of devices and dies with the device, so no wall-clock cutoff exists to guard; an age-based delete (`first_seen` is the time the row was written, not a confirmation) would delete a still-installed component of a device that has not reported, which is the defect this document exists to prevent. Revisit only if a component history table is ever added. |
| `software_inventory_store.component_rollup` and `component_rollup_meta` (SAM-17) | **No prune, by disposition.** `component_rollup` is a derived table that `refresh_component_rollup` REPLACES WHOLE inside one `REPEATABLE READ` transaction (`DELETE` then `INSERT ... SELECT ... GROUP BY kind, name` over `software_components`) every hour, so a row never ages: it exists exactly while the current component set produces it, and a refresh that finds a component gone removes its rows. No wall-clock cutoff, anchor or cap exists to guard, so parts 1-4 and 6-7 do not apply; the bound is the number of distinct (kind, name) pairs of the current component set. `component_rollup_meta` is a single seeded row (`id = 1`), updated in place. **KEEP-LAST-GOOD:** a failed, cancelled or over-budget refresh rolls the transaction back, so the previous rollup and its `refreshed_at` stamp both survive and the stamp visibly ages (`as_of` in the lookup responses; `yuzu_inventory_component_rollup_total{outcome="error"}`); a rollup that was never computed reads `refreshed_at = 0`, which the routes report as `totals_omitted: building`, never as zero. **SINGLE-WRITER:** a non-blocking `pg_try_advisory_xact_lock` on `software_inventory_store:component_rollup`; a peer holding it makes this replica skip, which is success. **Scale note (the #5545 class):** the `GROUP BY kind, name` is one pass over `software_components` joined to `software_facet_state`; at the 2M-device target with up to 20,000 components a device the table can reach tens of billions of rows, far past the flat 60 s statement limit. Measured (PostgreSQL 18.6, en_US.UTF-8, synthetic 8.8M component rows over 800k devices): the `INSERT ... GROUP BY` takes 44-47 s at 4 MB and at 64 MB `work_mem` (the `count(DISTINCT)` sort spills about 400 MB), so the 60 s limit is met near 11M rows, about 1M devices with 10 components each; a per-(kind, name, agent) pre-aggregate ran it in 8.2 s and is the recorded upgrade path. Until the refresh fits its limit the first failing refresh leaves the lookup in `building` and a later one leaves the previous figures aging, never wrong counts. Agents send components with the daily software sync, so the table fills as devices report and the measured ceiling of the hourly rollup is reachable as a fleet grows. |
| `scripts/ci/prune-buildcache.py` release buildx cache prune (CI, WP15/S9) | A CI maintenance pass over the release publish jobs' `type=local` build caches on the four Big Tam runners (`cache-prune.yml`, weekly), not a store; a recorded disposition, not an adoption. **What it deletes:** only blobs no cache index can reach (a CONTENT decision: the keep set is computed from `index.json` and every referenced JSON blob, never from a time), and a BROKEN cache directory whole (an unparseable index, or one naming a missing blob, which fails its next import anyway). The content is a regenerable build cache, not evidence: the worst outcome of a wrong deletion is a cold build, or one failed import that deleting the directory fixes (runbook: `docs/ci-architecture.md` "Cache pruning + weekly maintenance"). **Liveness is proven by a lock, not the clock:** every publish job holds a shared `flock` on `<dir>.lock` for its whole run (`scripts/ci/buildcache-lock.sh`) and the prune takes it exclusively without waiting, skipping a held directory. **Part 1 (probe by outcome) not adopted:** a referenced blob is never a candidate whatever the clock reads, and a pass that would remove every blob means the index references none of them: an index that references nothing is an empty cache, so removing them changes no build. **Parts 2-4 not adopted (no anchor):** the clock gates only the 24 h minimum age of an unreferenced blob and the 3 h quiet window, both defence in depth for a writer that does not take the lock (a tag cut before the lock existed, a hand-run build). A forward step can at most expose a blob such a writer is about to re-reference, or a directory it is using. A backward step, or any file dated more than an hour ahead of the clock, would make the quiet window never end and silently stop the prune, so the pass reports that directory as an ERROR (nothing removed, exit 1, a workflow warning) instead of skipping it quietly; within the hour it is treated as a write in progress. That residual needs both a lock-less writer and a clock step and costs one failed build, so it is accepted, not guarded. **Part 5 (cap) declined:** a count or byte cap would bound only how much unreferenced data goes per week, leaving the growth this pass exists to stop; the bound on harm is structural (unreferenced blobs only, broken directories only, and only directories whose lock it holds). **Part 6:** no anchor exists, so there is nothing missing to decide about; the first pass behaves as every later one. **Part 7 holds:** both thresholds are absolute (24 h; 3 h, above the longest publish job's 120 min), never scaled. **SINGLE-WRITER:** the workflow's `concurrency: cache-prune` group serialises passes, and the per-directory lock excludes a second prune and every lock-holding publish job. The script's docstring carries the same decision. **The stale-directory sweep beside it** (`cache-prune.yml`, "Prune buildx chisel local cache older than 30 days") removes a whole `*-chisel` cache directory whose mtime is over 30 days old, a clock cutoff over regenerable content: each removal runs under an exclusive non-blocking `flock` on the same `<dir>.lock`, so a directory a publish job holds is skipped (a notice), never removed under it; parts 1-4 and 6 are declined for the same reason as above (the worst wrong deletion is a cold build), part 5 is structural (only `*-chisel` directories, at most three per runner), part 7 holds (30 days, absolute). |
| `scripts/ci/sweep-test-databases.sh` leaked test-database sweep (CI, #1367; live on Wee Tam since #8231) | A CI maintenance pass over the CI Postgres clusters (`cache-prune.yml`, weekly: Big Tam's `yuzu-ci-postgres(-<n>)` containers, Wee Tam's four per-agent clusters through the machine DSN), not a store; a recorded disposition, not an adoption. **What it deletes:** only databases named `yuzu_test_*` that also match `^[a-z0-9_]+$`, checked in SQL and again in bash before the name reaches a `DROP` (a refusal in bash means the two disagree and turns the run red). Pass A drops, `WITH (FORCE)`, a name whose embedded creation epoch is plausible (2020-09 to now + 24 h) and older than 6 h, the same rule as the in-process sweeper (`kTestDbStaleAfterSeconds`). Pass B, only for a superuser connection, drops a name pass A cannot date once its `PG_VERSION` file is older than 7 days and it has no backend, without FORCE, so a connection that races in vetoes the drop. The content is regenerable CI scratch: the worst wrong drop is one failed CI job. Since #7499 (2026-11-11) no Windows leg creates these databases, so on Wee Tam a live one can only come from a branch cut before then. **Parts 1 and 5 declined:** dropping every stale scratch database is the purpose, not an anomaly, and a per-pass cap would only slow the drain. A job or psql timeout ends only the client, and the server finishes the drop; a drop interrupted on the server can leave an invalid database, which pass A re-lists and next week's `DROP DATABASE IF EXISTS` finishes, while an undatable one whose `PG_VERSION` is already gone stays in the unsweepable count for a hand `DROP`. The pass is idempotent, so a run cut short (the Windows job has 30 minutes, drops run one psql call at a time) leaves a consistent state that the next week resumes; a large first backlog on Wee Tam converges over weekly runs. **Parts 2-4 and 6 declined (no anchor):** age is read against the Postgres server's `now()`, and on both topologies the process that stamps the name runs on the same host as the cluster, so stamper and sweeper share one clock. A name stamped more than 24 h ahead is left to pass B, whose file-time age keeps it until real time catches up; a backward step only makes names look younger, so it drops nothing a correct clock would keep. A forward step of more than 6 h could FORCE-drop a database a running test still holds, which costs that job one red run, and a forward step of 7 days or more could let pass B drop, without FORCE, an undatable database that a live test holds no connection to at that moment (current binaries always stamp a plausible epoch): both accepted, not guarded. **Part 7 holds:** both thresholds are absolute (6 h, 7 days). **SINGLE-WRITER:** the workflow's `concurrency: cache-prune` group serialises passes; `DROP DATABASE IF EXISTS` makes a race with the in-process sweeper harmless. The script header carries the same reasoning. |
| `kv_store.db` aside stores (agent, Windows; `kv_quarantine::move_refused_store_aside`) | **Not pruned: the agent never removes an aside store, so no part applies.** There is no wall-clock cutoff, no count and no deletion: each move adds one set (the aside main file and the sidecars that share its name), and the operator deletes a set once it is no longer needed. Each set can be the only copy of the Guardian baselines, the lifecycle journal and plugin storage, which is why nothing removes one automatically. The cost is disk growth of one store copy per move-aside; a move happens only when the agent finds a `kv_store.db` it must not read, and the open fails when the move cannot be made, so growth is bounded by operator-visible events. The aside name carries the epoch the clock gave at the move; no decision reads it. |
| Session ledger prune (server, `AuthManager::session_ledger_`, `note_session_admitted_locked` in `auth.cpp`) | Server-side, in-memory, per replica, not a store, and **not a clock-guarded retention pass over durable data**; listed here as a recorded disposition, not an adoption. On every `kSessionLedgerPruneEvery` (1024th) new-key admission attempt, whether or not the session then fits, the pass erases the entries whose `steady_clock` deadline has passed (`now >= expires`, the session's own absolute expiry, taken from the session's expiry when it was admitted), and `session_ledger_` holds at most `kSessionLedgerMax` (100,000) entries; a restart empties it. **Parts 1-4 and 6 do not apply:** there is no wall-clock cutoff (`now - window`), no persisted anchor and nothing durable to destroy, so a wrong wall clock cannot change what is erased and there is no anchor for part 6 to decide about. **Part 7 holds:** the threshold is each entry's own absolute deadline, never scaled to table size, and an entry whose deadline has not passed is kept, an ended or signed-out one included. **Part 5 (an unconditional per-pass cap) is not implemented, and is declined here:** one pass walks and erases every expired entry under the exclusive `mu_` lock, bounded only by the table size (at most 100,000 entries), and session validation takes the same lock; the pause of a full pass is not measured, and no structural cap is adopted. **When the table is full:** a session that does not fit is still admitted, is not recorded, and for its remaining lifetime every key without an entry gets no outage grace (`session_ledger_untracked_until_`); there is one warning per such period and no metric. **SINGLE-WRITER:** n/a by design, because the state is per replica and not shared. Header comment on `session_ledger_` in `auth.hpp`. |
| Unadmitted sign-out record prune (server, `AuthManager::signed_out_unadmitted_`, `record_unadmitted_sign_out` in `auth.cpp`) | Server-side, in-memory, per replica, not a store, and **not a clock-guarded retention pass over durable data**; listed here as a recorded disposition, not an adoption. Each entry holds a `steady_clock` deadline of `kSessionDuration` (8 hours) from the sign-out, and the map holds at most `kSignedOutUnadmittedMax` (10,000) entries; a restart empties it, and other replicas never have it. Only when the map is full, and at most once a minute, `record_unadmitted_sign_out` erases the entries whose deadline has passed; a live entry is never evicted, and when the map is still full a further sign-out changes nothing (one warning until there is room again, no metric). **Parts 1-4 and 6 do not apply:** there is no wall-clock cutoff, no persisted anchor and nothing durable to destroy, so a wrong wall clock cannot change what is erased and there is no anchor for part 6 to decide about. **Part 7 holds:** each threshold is the entry's own absolute deadline, never scaled to table size. **Part 5 (an unconditional per-pass cap) is not implemented, and is declined here:** the once-a-minute rate limit bounds how often the pass runs, and one pass walks the whole map (at most 10,000 entries) under the exclusive `mu_` lock, which session validation also takes; the pause of a full pass is not measured, and no structural cap is adopted. **SINGLE-WRITER:** n/a by design, because the state is per replica and not shared. Header comment on `signed_out_unadmitted_` in `auth.hpp`. |
| `auth.login_source_attempts` age delete (#10879, `kReservePasswordAttemptSql`, `auth_db_sql_helpers.hpp`) | **A clock-cutoff delete; recorded decline of the guard.** Each password attempt on an account deletes that account's rows with no sign-in or attempt in the last 30 days, keeping rows whose lock is live. The cutoff is Postgres `now()` in-SQL (shared clock) and reaches one account's rows only, so there is no sweep, anchor, outcome probe or per-pass cap: parts 1-7 are not adopted for the age arm. The row count is bounded separately by the count-based eviction (the account threshold plus 16 recognised). A forward database clock step makes the account forget its recognised addresses, so an owner can then be refused under a live account lock until it expires or an operator unlocks it; no other account is reached. **SINGLE-WRITER:** the statement runs under the account's `auth.users` row lock. |

### Still issuing bare wall-clock deletes

The three tracked **#2508** background sweeps (`app_perf_fleet_store`,
`PreflightRunStore`, `DeploymentRunStore`) adopted the guarded shape via
`pg::run_clock_guarded_prune` in WS-10 — see the register entry above.

One lower-exposure bare wall-clock delete remains, OUT of the #2508 background-sweep
scope (the per-account age delete of `auth.login_source_attempts` is a recorded
disposition above): `app_perf_daily_store.cpp`'s `apply_daily` does a per-agent
`DELETE ... WHERE agent_id=$1 AND day < cutoff` (cutoff from `system_clock::now()`)
INLINE during that agent's own daily-perf ingest — not a background bulk sweep. Its
blast radius is one agent's own rows, bounded by the retention window, and it is
driven by that agent's data arriving rather than a timer, so a wrong server clock
cannot wipe the fleet's history in one pass. Whether to bring it under the guard (or
a bounded per-agent variant) is a tracked follow-up, not part of WS-10's
background-sweep scope.

### `api_token_store` — first store to DECLINE part 1's would-wipe half

It declines outright rather than adopting or re-tuning it: its eligible population reaches 100%
expiry as routine drain behaviour (unlike a long-lived time series, where that can only mean the
cutoff moved), so a would-wipe verdict cannot separate a true and a false positive there at any
population size. See `api_token_store.cpp`'s DELIBERATE NON-ADOPTION comment for the recorded part-6
reasoning — not a silent omission.

Its part-6 answer for a missing anchor is `audit_store`'s (decline). Its constants (3'600s big-step
floor, 200-per-tick cap, 60s tick cadence) are substrate-tuned like every sibling's — **copy the
SHAPE from it, never the numbers, in either direction.**

### `SessionStore::reap_expired` (HA WS-1/1a, ADR-2002 §4)

The former `auth_db` in-memory-monotonic session sweep is GONE — operator sessions are now durable
Postgres rows in `SessionStore`, so its `reap_expired` IS a wall-clock retention pass and JOINS this
guarded set with parts (2)/(3) persisted+sanitised anchor, (5) unconditional cap, (6) recorded
missing-anchor decision (**PROCEED** — sessions are re-mintable via re-login, `ResultSetStore`'s
answer), plus the advisory-lock own-statement AND a backward-anomaly decline (`now < anchor`).

Since **#3715** (DB-clock authority) `reap_expired()` reads Postgres `now()` ITSELF — one in-SQL
reading for cutoff + anchor-compare + anchor-update, the same clock that authors `expires_at` — so
`clock_anomaly` is the **DB-PRIMARY** signal (`yuzu_auth_session_reap_clock_anomaly_total`),
DISTINCT from the local host-clock drift counter (`yuzu_auth_local_clock_backward_total`). **Never
split the two clock domains, and never re-add a caller-supplied `now_ms`.**

It DELIBERATELY carves out parts (1) and (4), the `api_token_store` precedent:
1. **NO would-wipe probe** — sessions reach 100% expiry as routine drain, so a would-wipe verdict
   cannot separate a true from a false positive.
4. **NO fact-set anomaly dedup** — a declined pass is `spdlog::warn`'d AND surfaced as
   `yuzu_auth_session_reap_clock_anomaly_total` (the ADR-2002 §4 mitigation-(a) monitor) rather than
   deduped by fact identity.

These two carve-outs are recorded here per part (6)'s "record which way you went" requirement, NOT
the full 7. SINGLE-WRITER today (the one server); becomes PG-shared-state under the ADR-0012
advisory lock when a 2nd replica lands.

### `GatewayRouteStore::reap_stale_routes` (HA WS-4 slice 4.2a, hardened PR #4299)

JOINS this guarded set on the `SessionStore::reap_expired` shape (`pg_try_advisory_xact_lock`
own-statement `gateway_route_store:reap` — all but the holder skip, PR #4299 round-2 external
review — in-SQL DB `now()` read once for both cutoffs + anchor-compare + anchor-update,
persisted+sanitised `route_meta` anchor, forward/backward-anomaly decline, unconditional
per-predicate cap):

1. **NO would-wipe probe** (DELIBERATE carve-out, the `api_token_store`/`SessionStore` precedent) —
   the `agent_routes` table legitimately drains toward "every lease expired" as ROUTINE behaviour (a
   fleet going offline overnight expires every lease), so a would-wipe verdict cannot separate a true
   from a false positive here.
4. **Fact-set anomaly dedup is ADOPTED** (PR #4299 review; an earlier revision carved this out too,
   the way `SessionStore` does — that was the defect this fix closes), keyed on the TRIPLE
   **(declined `reap_anchor_ms` value, anomaly DIRECTION, `first_now_ms` — the reading the anomaly
   was first observed at)** (round-2 external review added DIRECTION; the round-4 review added the
   `first_now_ms` reading-continuity window — see "Direction-keyed, not anchor-value-alone" and
   "Reading-continuity recovery window" below) rather than the full multi-field `Facts` struct
   `audit_store.cpp` uses. A forward- or backward-skew anomaly persists
   `route_meta.reap_declined_anchor_ms = "<reap_anchor_ms>:<direction>:<first_now_ms>"` and declines;
   a repeat RECOVERS — runs both sweeps under the cap, advances `reap_anchor_ms` to `now_ms`
   UNCONDITIONALLY (never `max(anchor, now_ms)`, which would leave a forward-skew-poisoned anchor
   stuck forever), and clears the declined-anchor marker — **only when ALL of**: the anchor is still
   unmoved (a decline never advances it), the direction matches, AND the anomaly has PERSISTED a
   real-time-plausible interval `delta = now_ms - first_now_ms` in
   `[kMinReapRecoveryGapMs, kMaxReapRecoveryGapMs]` (270s..1h). Below the floor it re-declines
   PRESERVING the original `first_now_ms`; above the ceiling, or on a negative delta (a
   further-backward step), it is a NEW distinct anomaly and re-declines against the CURRENT reading. A
   DIFFERENT-direction anomaly at the SAME frozen anchor (e.g. a backward-skew decline followed by an
   unrelated forward-skew reading) also does NOT match — it re-declines and re-arms against the new
   direction. A normal (non-anomalous) accepted pass also clears the marker, so a later transient
   glitch is judged fresh against the new anchor rather than free-riding on a stale recovery.
   **Why this mattered**: the carved-out version wedged PERMANENTLY after any routine >24h gap
   (weekend shutdown, DR failover, extended maintenance) — `now - anchor` only grows while declined,
   so every subsequent pass declined forever with no recovery path. **Corrected: a genuine gap that
   PERSISTS a plausible interval at the same (anchor, direction) recovers on the pass that clears the
   floor.** **Correcting the old "oscillates every other pass" note (round 4):** under the
   floor/ceiling window a clock stepping BACKWARD every pass, or FORWARD by more than the ceiling
   every pass, now DECLINES every pass and never recovers until it stops drifting — this is
   deliberately stricter and correct (recovery is reserved for a genuinely-persisted gap, not a
   still-drifting clock), and it is observable via `outcome="declined"`. The **operator re-anchor**
   (reset `route_meta.reap_anchor_ms` and, for cleanliness, `route_meta.reap_declined_anchor_ms` to
   the corrected current epoch-ms once the underlying clock is fixed) is an OPTIONAL escape hatch to
   force recovery early, not a requirement to un-wedge anything — see the code comment at
   `gateway_route_store.cpp`'s anomaly-detection site. Every
   decline is `spdlog::warn`'d AND counted:
   `yuzu_server_gateway_route_reap_total{outcome="declined"}` (incremented at the reap call site in
   `server.cpp`, pre-seeded across `ok`/`ok_capped`/`recovered`/`declined`/`skipped`/`error`;
   `skipped` added round-2 external review, `ok_capped` added round 4). This
   is a DEDICATED reap-outcome counter, distinct from
   `yuzu_server_gateway_route_desync_total`/`_write_failed_total`, which cover the WRITE path
   (`register_fresh`/`announce_connected`/`deregister`/`renew_leases`), not a reap pass's own outcome.
   A reap pass that fails outright (pool/query degradation, distinct from a clock-anomaly decline) is
   counted the same way under `outcome="error"`; a clean, ORDINARY accepted pass is `outcome="ok"`
   (or `outcome="ok_capped"` — see the reading-continuity + non-acceleration note below); a
   pass that ran via the recovery branch above is its own `outcome="recovered"` (PR #4299 round-2
   review, `ReapRoutesResult::recovered`) — a recovery can drain a large backlog in one go, so it is
   metric-distinguishable from a routine `ok` tick rather than reading identically to one.

   **Direction-keyed, not anchor-value-alone (PR #4299 round-2 EXTERNAL review — corrects the
   round-2 review's own "cross-type recovery is safe" conclusion above, which this fix replaces).**
   The initial round-2 fix keyed recovery on `declined_anchor == anchor` alone, blind to whether THIS
   pass's own anomaly is forward- or backward-classified, or whether it matches the classification of
   the pass that froze `declined_anchor` in the first place — so a BACKWARD-skew decline (pass 1)
   followed by a DIFFERENT, unrelated FORWARD-skew reading (pass 2) at that SAME anchor satisfied the
   match and recovered, running the sweeps against pass 2's own forward-skewed (implausibly-huge)
   `now_ms` — mass-tombstoning live leased routes and letting sweep (b) hard-delete pre-existing
   NULL-lease (in-handshake `register_fresh`'d) rows. That "only a forward-classified recovery can
   mass-reap, so keying just needs to gate the forward direction" reasoning was the defect: it treated
   the CURRENT pass's own classification as sufficient, but never checked that the CURRENT anomaly is
   the SAME anomaly as the one that froze the anchor. A single fresh forward anomaly that should
   decline-once instead drained because an unrelated prior backward decline happened to freeze the
   same anchor value. The fix compares the FULL fact set — (anchor, direction) — never a value-only
   latch: recovery requires the declined marker's direction to match THIS pass's own direction, so a
   direction change at the same anchor re-declines (and re-arms against the new direction) instead of
   recovering. Anomaly-type keying is therefore load-bearing, not unnecessary complexity — see the
   corrected "Fact-set anomaly dedup is ADOPTED" bullet above and `gateway_route_store.hpp`'s
   `reap_stale_routes` doc comment for the marker format (`"<anchor>:<direction>:<first_now_ms>"`) and
   its mixed-version-safe parse (an unparseable value — a legacy 2-field marker, this store's own
   3-field value read by an older 2-field parser, or a value with the wrong field count — is treated
   as absent and re-declines).

   **Reading-continuity recovery window (PR #4299 round 4 — corrects the "recovers on the next pass"
   reasoning above to require a plausible persistence interval).** Matching the frozen (anchor,
   direction) pair proved the anomaly REPEATED, but not that it PERSISTED: a second, unrelated,
   much-larger same-direction jump at the same frozen anchor satisfied the pair-match and recovered
   on its FIRST appearance (running the sweeps against that second reading). The fix records the
   reading the anomaly was FIRST observed at (`first_now_ms`, the marker's third field) and bounds
   recovery to `delta = now_ms - first_now_ms` in `[kMinReapRecoveryGapMs, kMaxReapRecoveryGapMs]`:
   below the floor it re-declines PRESERVING the original `first_now_ms` (never resetting it, or
   offset replicas ticking a few seconds apart would reset it forever = a wedge); above the ceiling
   (or a negative delta) it is a NEW distinct anomaly, re-declined once against the current reading.
   The FLOOR = `(kStaleLeaseGraceSecs + kKnownLeaseTtlSecs) * 1000` = 270'000ms — the liveness
   horizon below which a spurious forward jump's exposed routes are not yet reap-eligible — and it is
   **load-bearing for the multi-replica future this slice exists for**: without it, an ε-later
   second-replica reap pass would recover with zero persistence evidence. The CEILING = 1h
   (cadence-derived with slack), `static_assert`ed `<= kMaxPlausibleSkewMs` (the terminating
   invariant, scoped precisely: this bounds the per-pass PERSISTENCE INTERVAL a recovery may credit
   — `delta = now - first_now <= 1h` — NOT the total forward jump a recovered pass sweeps against,
   which is necessarily `> 24h` by construction since that jump is what triggered the anomaly; the
   terminating property is that the persistence evidence a recovery requires can never be widened
   past `kMaxPlausibleSkewMs`, the same horizon within which a clean pass already accepts a forward
   jump untreated, so the window cannot grow unbounded) and, of course, `>` the floor. TWO
   companion `static_assert`s at `server.cpp`'s reap-cadence constant bracket the inter-pass
   interval (`kGatewayRouteReapEveryNTicks * kMaintTickSecs`, ~300s), and they guard OPPOSITE
   failures — only the ceiling one is a true wedge: (a) the FLOOR assert (interval `>` the floor)
   is a PROMPTNESS guard — a sub-floor cadence still recovers, because `first_now_ms` is preserved
   across declines so its delta grows monotonically, just over multiple passes rather than on
   pass 2 — so a future cadence below ~135 ticks is a build failure only because prompt recovery
   is wanted, not because it would wedge; (b) the CEILING assert (interval `<` the ceiling) IS the
   wedge guard — above it every pass-to-pass delta exceeds the ceiling, so each pass re-arms as a
   brand-new anomaly and never recovers (a future cadence above ~1800 ticks is a build failure for
   this reason). A THIRD faulted-but-not-wedged regime rounds out the corrected narrative above: a
   FROZEN or sub-floor-oscillating clock leaves the delta pinned below the floor, so the pass
   declines every tick until the clock advances by at least the floor from the first reading —
   self-resolving, fail-safe (a broken clock must not drive reaping), and observed by the WS-1/1a
   DB-clock-integrity monitor rather than this reaper.

   **ACCEPTED LIMITATION — the persistence window has a single time source (PR #4299 round-5 review,
   recorded, revisit before multi-replica / 4.2b).** `delta = now - first_now` is measured entirely on
   the Postgres `now()` clock — the same clock whose step triggered the anomaly. There is NO independent
   witness, so a SECOND, unrelated clock step that happens to land inside `[floor, ceiling]` of the first
   observation is indistinguishable from a genuine, continuous persistence and would satisfy the recovery
   bar (a "compound step fusion"). This is accepted, not fixed, for three reasons: (1) on the
   single-replica deployment that exists today the reaper's own next pass cannot arrive sooner than the
   cadence (`static_assert`ed `>` the floor), during which routine heartbeats (`renew_leases`,
   `lease_until = now()+90s` in-SQL) re-lease every live route out of sweep eligibility regardless of what
   the DB clock does between passes; (2) the harmful case needs a SECOND independently-ticking replica
   (none exists — this store is single-writer today) PLUS 4.2b's dispatch-authoritative reader (deferred)
   PLUS a compound anomaly, stacked; (3) the obvious fix — a process-local `steady_clock`/monotonic
   witness — does NOT close it: a local witness can only attest THIS host's clock, never prove a SECOND
   replica's persistence, which is the only case where the gap is load-bearing. So there is no cheap fix
   available today; the honest resolution is to record the limitation and revisit it when a real
   independent time source (or a shared-clock coordination primitive) exists, before multi-replica or 4.2b
   ship.

   **Cap-backlog observability, NOT acceleration (PR #4299 round 4 — the architect OVERRODE the
   reviewer's "accelerate the re-arm on a capped sweep" suggestion; recording the reasoning is the
   requirement, per this concern).** When a sweep hits `kReapCap`, a same-txn `EXISTS` probe (the
   `audit_store.cpp` shape) checks for a genuine remainder and, if present, sets
   `ReapRoutesResult::cap_bound` — surfaced as a distinct `outcome="ok_capped"`. The cadence is
   DELIBERATELY unchanged. Acceleration is declined because: `agent_routes` is `PRIMARY KEY(agent_id)`,
   fleet-bounded and self-limiting (unlike `audit_store`'s append-only, unbounded-growth table); `is_stale`
   is computed IN-SQL at read time, so NO correctness depends on reap latency (a not-yet-reaped stale
   row still reads as stale); and accelerating would turn a mis-recovery into `kReapCap` tombstones
   every few seconds, collapsing the operator reaction window. The `ok_capped` metric is the chosen
   signal instead: a chronically cap-bound reaper is visible to an operator without a cadence change.
   ONE-TICK OBSERVABILITY NOTE (PR #4299 round-5 review, LOW): the emit cascade gives `recovered`
   precedence over `cap_bound`, so a pass that BOTH recovers AND hits `kReapCap` emits only
   `outcome="recovered"` for that tick, never `ok_capped`. This is deliberate (a recovery is the rarer,
   more operationally notable event) and not a correctness gap: `is_stale` is read-time, the backlog is
   not lost, and if it persists the next ordinary capped tick surfaces `ok_capped` as usual. It is a
   single-tick under-count of the cap signal on the exact tick a recovery also caps, nothing more.

   **The decline-once/drain-on-repeat recovery above is the SKEW path only — a corrupt PERSISTED
   anchor uses a DIFFERENT mechanism (PR #4299 round-3 review).** An unparseable or negative
   `route_meta.reap_anchor_ms` reading never reaches the skew logic at all — it is a separate guard,
   checked first, because it is a durably PERSISTED value rather than a fresh-every-pass `now()`
   reading: this method is the anchor's sole writer and always writes a sanitised non-negative i64,
   so an invalid stored value can only be external tampering/corruption. Declining it without
   repair (the pre-round-3 behaviour) wedged EVERY future pass permanently, since the skew
   recovery's (anchor, direction) match is never reached from this branch. The fix is
   SELF-HEAL, not drain-on-repeat: on a corrupt persisted anchor, re-anchor `reap_anchor_ms` to
   this pass's own already-sanitised `now_ms` (never the anchor's old value), clear
   `reap_declined_anchor_ms` (a stale skew marker must not be judged against the freshly
   re-anchored value), and decline only THIS one pass. The next pass then reads back a valid,
   now()-derived anchor and proceeds as an ordinary accepted pass. Drain-on-repeat is deliberately
   NOT used here: a corrupt/garbage anchor is not evidence of genuine elapsed downtime the way a
   persisting skew is, and auto-draining on evidence of tampering risks a mass-reap against
   garbage data. Net effect: neither anomaly class — skew or corrupt-anchor — leaves the reaper
   permanently wedged, but they recover via two distinct mechanisms (decline-once/drain-on-repeat
   vs. self-heal-and-re-anchor), and only the skew path is the "no permanent wedge either way"
   claim above.

   **Marker-obligation rule (PR #4299 round-3 — decide/apply split).** The recovery mechanisms above
   hinge on a single invariant that had THREE rounds of the same defect (one terminal/decline path
   forgetting its marker decision): **every lock-holding pass that COMMITS writes
   `reap_declined_anchor_ms` exactly once — ARM or CLEAR; LEAVE exists only for passes that never read
   `now()` (the advisory-lock skip) or that roll back.** Any DISTINCT anomaly — a skew/direction
   mismatch, a bad `now()` reading, OR a corrupt persisted anchor — CLEARs or re-ARMs the marker,
   never LEAVES a stale recovery identity a later same-direction skew could free-ride on. The
   bad-`now()` path specifically now CLEARs (the round-3 fix — it used to LEAVE the marker, so a
   distinct bad-now anomaly followed by a matching-direction skew at the same anchor could recover on
   what was really its first skew pass). The class is closed STRUCTURALLY, not by a fourth hand-patch:
   the decision is computed by the pure `decide_reap` in `server/core/src/gateway_route_reap_rules.hpp`,
   whose `ReapDecision::marker` is a `MarkerAction` with no default constructor — a reap branch that
   omits the marker decision is a COMPILE error (the `ExecuteGate` discipline). The store's
   `reap_stale_routes()` does I/O only: the lock, three reads, and ONE apply tail (the sole `return
   true` after the lock). `decide_reap`'s five-decision set is unit-tested with no Postgres in
   `tests/unit/server/test_gateway_route_reap_rules.cpp`; the `[pg]` tests in
   `test_gateway_route_store.cpp` remain the integration layer asserting the apply tail wires onto the
   right SQL.

Part (6)'s missing-anchor decision is **PROCEED** (`ResultSetStore`'s answer): a route is
regenerable by the agent's next heartbeat/`ProxyRegister`, so a from-boot skewed clock reaping a
batch of already-stale routes on the first pass is an acceptable worst case, never non-reproducible
evidence loss.

Two predicates sweep in the same pass, both capped independently (`kReapCap = 5000`, matching
`SessionStore`'s shape — never its number): (a) `lease_until` past a grace window of `2x` the 90s
lease TTL (`kStaleLeaseGraceSecs = 180`) — TOMBSTONES the row (same shape as `deregister`, retaining
`connection_epoch`) rather than deleting it, because the associated session may still be alive and
merely stopped renewing; (b) a NULL-lease row (a real tombstone, or a row stuck since
`register_fresh` that never got an `announce_connected`) whose `updated_at` is past a SHORT purge age
(`kTombstonePurgeAgeSecs = 300`) — hard-DELETEs it, since by that age a late CONNECTED/DISCONNECTED
resurrecting it is not a realistic risk and a genuine later `register_fresh` works identically
whether the row exists or not. The implausible-forward-skew bound (part 1) is this store's own,
NEVER copied from a sibling: `kMaxPlausibleSkewMs = 1 day`, sized against this store's own
sub-ten-minute liveness horizon (grace + purge-age ≈ 480s), not `SessionStore`'s 366-day bound (sized
to a human session's plausible lifetime).

SINGLE-WRITER today (one dedicated advisory-lock key, `gateway_route_store:reap`); becomes
PG-shared-state under the same ADR-0012 lock when a 2nd replica lands, matching every sibling in this
register. See `gateway_route_store.hpp`'s `reap_stale_routes` doc comment for the full record.

### `ExecutionTracker::reap_command_execution_mappings` (HA WS-1(1b))

JOINS this guarded set on the identical shape (advisory-lock own-statement, in-SQL DB `now()` read
once for cutoff/anchor-compare/anchor-update, persisted+sanitised `reap_meta` anchor,
forward/backward-anomaly decline, unconditional cap) and makes the SAME two carve-out choices
`SessionStore` made, for the SAME reason:
1. **NO would-wipe probe** — the `command_execution` table drains to 100% expiry as routine behaviour
   (every dispatch record ages out 24h after it was last written; a read never consumes or deletes
   one), so a would-wipe verdict cannot separate a true from a false positive.
4. **NO fact-set anomaly dedup** — a declined pass is `spdlog::warn`'d and surfaced via
   `yuzu_exec_correlation_reap_clock_anomaly_total` rather than deduped by fact identity.

Part (6)'s missing-anchor decision is **PROCEED** (`ResultSetStore`'s answer). What an early deletion
costs changed with #4990: a row is no longer only a correlation aid, it is the server's dispatch
record, the source of the plugin label a response is stored under (`response_provenance.hpp`). A
command whose record is deleted early answers as `~unverified`: its responses are withheld from
callers without `Forensics:Read`. That fails closed, never toward disclosure, and it is the cost this
decision accepts; it no longer rests on the record being regenerable (it is not).

**The per-pass cap is RE-DECIDED to 50,000 (#4990), recorded reasoning rather than a copied
number.** The table held one row per TRACKED execution; it now holds one row per DISPATCH, including
per-agent system pushes (`__guard__` policy pushes, `asset_tags` sync), so inflow can reach one row
per connected agent per fleet-wide event, and the old cap (5000 per pass, 120k rows/day of reclaim at
a ~60 minute cadence) would let the table grow without bound once inflow exceeded that. The sizing
assumptions are stated in the code and not measured on a fleet: a short-term target of about 5,000
agents (about 1e4 rows/day organically, a few 5,000-row bursts per fleet event) and a long-term
target of 500,000 agents (one fleet-wide per-agent event = 500,000 rows). 50,000 rows x 24 passes =
1.2M rows/day of reclaim, which is a sustained inflow of about 14 dispatch records a second. That
covers the short-term target by two orders of magnitude (240 fleet-wide events a day). At the
long-term target it covers up to two fleet-wide per-agent events a day (1.0M rows) plus about 0.2M
rows of other dispatches; a third event (1.5M rows) is above the reclaim rate. A burst is drained over
the following passes (a 500,000-row burst past the window takes ten), but a SUSTAINED inflow above
1.2M rows/day saturates the cap on every pass and the table then grows by the difference (about
210 bytes a row, measured before the `execution_id` index of migration 7; roughly 250 for a tracked row with it, which is reasoned and not measured). The same ceiling applies to API-driven dispatch: a sustained rate
above about 14 a second saturates it, and a per-principal or per-address inflow quota is NOT part of
this bound (it is tracked as a separate follow-up).

The pass deletes with `DELETE .. WHERE ctid = ANY(ARRAY(SELECT ctid .. WHERE created_at < cutoff
ORDER BY created_at LIMIT cap)) AND created_at < cutoff`. Measured on synthetic time-ordered tables
(PostgreSQL 16, the exact statement, rolled back and repeated 5 to 6 times, cap 50,000): median 34 ms
at 1M rows and 35 ms at 10M (measured before migration 7; the pass reads the created-at index, so the new index adds insert and vacuum cost rather than pass cost). The earlier `IN (SELECT command_id .. LIMIT n)` form planned a Hash Semi
Join over a Seq Scan of the whole table, so its cost followed the table, not the cap (180 ms at 1M
rows, 1.74 s at 10M); the `ctid` form reads only the cap's worth of index entries, so the pass cost
follows the cap. The repeated `created_at < cutoff` test in the outer statement keeps a record that
`record_command_dispatch` refreshed between the selection and the delete (a refreshed row also
changes its `ctid`, but on PostgreSQL 16.10 the match alone did not skip such a row, observed on a model table, so the re-test is what keeps the record). A pass
holds row locks only on rows already past the window. The cap stays an UNCONDITIONAL bound on the
work one pass (and one skewed-clock pass) can do. Saturation is visible and alerted: a pass that
deletes exactly the cap moves `yuzu_exec_correlation_reap_total` by the cap every hour, and the alert
`YuzuExecCorrelationReapSaturated` fires when the counter has risen by at least 200,000 over 6 hours
for 24 hours running. The ~60 minute cadence is not shortened, because the clock-anomaly threshold is
sized against it. The sibling event-outbox reap keeps its own cap; its window and skew values stay
identical to this table's on purpose, its cap does not (`execution_tracker.cpp`, beside
`kCmdExecutionReapCap`).

### `ExecutionTracker::reap_stuck_running_executions` (#4982 Part B, fix round 2)

Diverges from this file's two DELETE-based siblings immediately above in kind, not just detail: this
sweep **MUTATES** live `execution_tracker.executions` rows (cancels a `running`/`agents_targeted=0`
row past a 30-minute window, excluding anything with a still-`pending` `command_outbox_store.outbox`
entry) rather than deleting from a regenerable observability table, so its part-1/part-4 choices
invert theirs:

1. **Would-wipe IS ADOPTED** (unlike `reap_command_execution_mappings`/`reap_event_outbox` above,
   which decline it). Their tables drain to 100% expiry as ROUTINE behaviour, so a would-wipe verdict
   there cannot separate a true positive from ordinary drain. This sweep's candidates are the
   opposite: a healthy fleet's running executions resolve `agents_targeted>0` within seconds, so
   candidates should always be a SMALL minority of the running population — a pass whose candidates
   are a LARGE fraction (`kStuckExecWouldWipeRatio = 0.5`, floored at `kStuckExecWouldWipeFloor = 20`
   total running executions below which the ratio is too noisy to mean anything) is evidence of a
   systemic bookkeeping bug (e.g. a broad regression in a synchronous dispatch call site's own
   `set_agents_targeted` call), not a genuine backlog, and acting on it risks mass-cancelling live
   work.
4. **Fact-set anomaly dedup IS ADOPTED, at a DELIBERATELY simpler width than `GatewayRouteStore`'s.**
   The original Part B implementation carved this part out entirely (matching the DELETE-based
   siblings) — and wedged PERMANENTLY after any routine >24h clock gap (a weekend, a DR failover,
   extended maintenance) as a result: a decline never advances the primary `stuck_exec_reap_anchor`,
   so `now_s - anchor` only GROWS on every later pass with no recovery path short of an operator
   hand-editing `reap_meta`. This is the identical defect class `GatewayRouteStore::reap_stale_routes`
   above was fixed for (PR #4299). The fix round 2 correction adds a SECOND persisted marker,
   `stuck_exec_reap_declined = "<anchor>:<direction>"` (direction ∈ forward|backward) — a REPEAT
   anomaly at the exact SAME (anchor, direction) as a marker armed by a full prior decline pass
   re-anchors to the CURRENT `now_s` UNCONDITIONALLY and runs the ordinary would-wipe/candidate/cancel
   logic for that pass (a genuine backlog then drains gradually across passes under the same cap,
   never trusted all at once); a DIFFERENT-direction anomaly at that frozen anchor, or the very first
   occurrence of any anomaly, still declines and arms/re-arms the marker against its own (anchor,
   direction) — mirroring GatewayRouteStore's own direction-keyed fix (a value-only match let an
   unrelated different-direction anomaly free-ride a frozen anchor and recover against a corrupted
   reading, that store's round-2 external-review defect).

   **Part-6 recovery mechanism (the doc's own "record which way you went" philosophy, applied to a
   SECOND question this row's own history raised — not just the missing-anchor one below).**
   DELIBERATELY OMITTED here: GatewayRouteStore's third marker field, `first_now_ms` (the reading an
   anomaly was FIRST observed at), which bounds recovery to a real-time-plausible PERSISTENCE INTERVAL
   rather than a bare (anchor, direction) match — without it, an ε-later second-replica pass reading
   the SAME frozen marker recovers with zero persistence evidence (that store's own round-4 fix). This
   gap is real in general but judged SAFE to omit for THIS sweep specifically: a too-eager recovery
   here can only feed a still-corrupted `now_s` into the SAME would-wipe ratio guard and the SAME
   unconditional per-pass cap (`kStuckExecReapCap = 500`) this sweep already carries for every
   accepted pass — a spuriously-huge cutoff makes candidates a LARGE fraction of all running
   executions (would-wipe's own job to catch) rather than a targeted, silent mass-cancel, and the
   blast radius is additionally capped at 500 ATOMICALLY-rechecked rows, each individually
   re-verified against LIVE state at cancel time (the fix round 2 TOCTOU close, below) — never a bare
   cutoff-matched DELETE/UPDATE the way GatewayRouteStore's own route-tombstone sweep is.
   GatewayRouteStore has neither safety net for its own sweeps, which is why ITS omission of this
   field was genuinely unsafe. If a future change ever removes any of these safety nets here, this
   omission must be re-examined against the same reasoning GatewayRouteStore's own entry above
   records.

   **Round-3 correction — the would-wipe FLOOR is not a safety net on a recovery pass.** The
   paragraph above originally claimed the blast radius was bounded "even below the would-wipe
   floor" by the per-pass cap alone — that was wrong: the floor (`kStuckExecWouldWipeFloor = 20`)
   exists to SKIP the ratio check entirely on a small running population, so on a fleet with fewer
   than 20 running executions, a corrupted recovered `now_s` could make its ENTIRE running
   population look stuck with no ratio check to decline the pass — the 500-row cap does not help
   here, since the affected population is already smaller than the cap. Fixed by bypassing the
   would-wipe FLOOR (never the ratio itself) specifically on a pass that took the recovery branch
   above (`recovering_from_clock_anomaly` in `execution_tracker.cpp`) — a recovered reading is, by
   construction, one this sweep already judged untrustworthy once, so the small-population
   noise-floor reasoning that justifies skipping the ratio check on an ORDINARY clean pass does not
   apply to it. The 50% ratio check is unchanged and still applies on every recovery pass, so the
   bound this omission now rests on is "at most a minority of the running population, of any size,
   per recovery pass" — the same bound an above-floor ordinary pass already carries.

   **Round 4/5 note — the floor-bypass residual is scoped to ONLY the recovery pass itself, recorded
   as an accepted trade-off, not fixed.** Both round-4 adversarial reviewers (graded MEDIUM,
   non-blocking) flagged that a PERSISTENT, multi-pass corrupt clock on a below-floor fleet re-enters
   the floor's ordinary ratio-skip on the pass immediately AFTER recovery (the marker is cleared once
   recovery fires, so a second bad reading right behind the first is not itself covered) — a residual
   this branch narrows relative to the pre-fix permanent wedge, not one it introduces. The
   fully-robust fix is the same GatewayRouteStore-style persisted `first_now_ms` distrust window
   `DELIBERATELY OMITTED` above, spanning multiple passes rather than one; it remains future,
   separately-scoped work rather than part of this round.

**Claim+mutate atomicity (fix round 2, not a clock-guard part but load-bearing for the SINGLE-WRITER
rule above).** The original Part B design selected candidates under the advisory lock, then cancelled
each one via a separate post-commit `mark_cancelled()` call after the lock released — a TOCTOU window
in which a candidate could receive a genuine dispatch between the select and the cancel (force-
cancelling a live, still-executing command), and a window in which two replicas could each acquire the
lock in sequence and both select overlapping candidates, exceeding the declared cap fleet-wide per
cadence. Fix round 2 moves the ENTIRE claim+mutate sequence — candidate select, would-wipe check, and
a single atomic `UPDATE ... RETURNING id` re-checking the FULL candidate predicate (not just a
terminal-status guard) — inside the SAME lock-held transaction, and switches the advisory lock itself
from blocking to `pg_try_advisory_xact_lock` (all-but-holder skip, matching this store's
`reap_event_outbox` sibling and `GatewayRouteStore`'s own idiom) so a losing replica's maintenance tick
is never stalled waiting on it.

**Clock-authority caveat (still open, PR #5226 review round 2, Doomgoose).** This sweep's cutoff is
PG `now()` read in-SQL, but `dispatched_at` — the column the cutoff is compared against — is written
from the caller's replica `system_clock` in the common case (`create_execution`'s `now` fallback,
`execution_tracker.cpp`), not PG `now()`. This is the same clock-domain split the
`concurrency_claims` reconciler's own caveat above describes, and it is NOT yet met here either —
unlike that reconciler, though, this sweep stays classed **ReplicaSafe**, not `DisabledUntilFixed`,
because its blast radius on a multi-replica deployment is independently bounded by the would-wipe
ratio/floor and the per-pass row cap regardless of which replica's clock a given `dispatched_at` came
from — a mis-cancelled row is still capped at 500 per pass and still excluded if it carries a real
agent response. A replica meaningfully behind on `system_clock` can still see a fresh dispatch as
already past the stuck-exec window sooner than a correctly-clocked replica would. Not fixed; stamping
`dispatched_at` from PG `now()` at `INSERT` time (mirroring the `concurrency_claims` migration, WS-1
class, #3715 shape, tracked #4093) is the closing move for both.

Part (6)'s missing-anchor decision is **PROCEED** (`ResultSetStore`'s answer): a dispatch that is
genuinely still stuck survives to the next pass regardless of whether this one's cutoff arithmetic
used a fresh or a from-boot-skewed clock, so acting on the first pass against an unverified clock is
an acceptable worst case, bounded by the same would-wipe/cap guards as any other pass.

**Upstream candidate-predicate race (fix round 3, #4982) — closed at the SOURCE, not by widening the
predicate.** Fix round 2's atomic `UPDATE ... RETURNING id` above re-checks `status='running' AND
agents_targeted=0 AND NOT EXISTS <pending outbox row>` at mutation time and calls that the "full
candidate predicate" (as of round 3 — a governance Gate 2 fix below adds a THIRD clause; read that
entry too before treating this round-3 description as current) — but that predicate is only trustworthy if a `'sent'` outbox row genuinely
implies its execution's `agents_targeted` bookkeeping is settled. It was not: `command_outbox_delivery.cpp`
called `CommandOutboxStore::mark_sent` (outbox `pending → sent`) and
`ExecutionTracker::set_agents_targeted` as two SEPARATE autocommit statements. Between the two
commits, a genuinely in-flight, successfully-dispatched command read `state='sent'` (excluded by the
outbox clause) with `agents_targeted` still 0 (matching the predicate's own clause) — a false
candidate for a command that was, in truth, still being delivered/executed, force-cancelled with no
kill RPC ever sent. Fixed by `CommandOutboxStore::mark_sent_with_target`
(`command_outbox_store.{hpp,cpp}`): the sent-transition and the real `agents_targeted` count now
commit in ONE cross-schema transaction on this store's own pool — the same single Postgres
instance/database this reaper's own cross-schema `NOT EXISTS command_outbox_store.outbox` read
already relies on — so no reader can ever observe the two half-applied. A DB/lease failure on either
half rolls BOTH back (the occurrence stays `pending`, re-driven next tick; the agent's `command_id`
dedup, WS-0, absorbs the harmless re-send) rather than leaving `mark_sent` committed with
`agents_targeted` unset. This is a NEW instance of the general lesson every entry in this file
teaches: a reaper's own predicate can be perfectly correctly re-checked and still race, if the WRITE
SIDE it depends on is allowed to commit as two independent halves.

**Corrupt persisted-anchor self-heal (fix round 7, #4982) — closes a permanent wedge distinct from
the skew-recovery marker above.** The skew-recovery marker (round 2, above) rescues a `now_s` that
reads implausibly against a PARSEABLE persisted anchor. It cannot rescue an anchor that is itself
unparseable or negative — that branch returned `clock_anomaly = true` without touching
`stuck_exec_reap_anchor` or `stuck_exec_reap_declined`, and precedes the skew-marker read entirely, so
an anchor corrupted by storage damage, a bad migration, or a manual repair gone wrong took that same
branch on every future pass with no recovery path short of an operator hand-editing `reap_meta` — the
identical permanent-wedge class this file's `GatewayRouteStore::reap_stale_routes` entry above already
fixed for its own sibling anchor. Fixed by mirroring that sibling's corrupt-anchor branch exactly: on
an unparseable/negative persisted anchor, clear `stuck_exec_reap_declined` and re-anchor
`stuck_exec_reap_anchor` to THIS pass's own already-sanitised `now_s`, in the same transaction,
declining only that one pass. Deliberately NOT drain-on-repeat, matching the sibling's own reasoning:
a garbage anchor is not evidence of genuine elapsed downtime the way a persisting skew is, so the
repaired pass still declines the actual sweep and the NEXT pass is the first to act on the healed
anchor.

**Real-agent-response exclusion (governance Gate 2 fix, #4982, BLOCKING, security-guardian,
empirically reproduced) — the candidate predicate gains a THIRD clause.** The round-3 fix above
closed the race against the WRITE side (`mark_sent`/`set_agents_targeted` committing as two
halves) for an OUTBOX-originated dispatch. It said nothing about a SYNCHRONOUS REST/MCP dispatch
that never touches the outbox at all: if that dispatch genuinely reached one or more agents (real
responses recorded in `agent_exec_status` via `update_agent_status`, independently of
`agents_targeted`) but the dispatcher's OWN `set_agents_targeted` bookkeeping write failed,
`agents_targeted` stayed `0` forever — `refresh_counts_once`'s terminal transition requires
`agents_targeted > 0` to ever fire — and this sweep force-cancelled that row at the 30-minute mark
regardless of how many agents actually succeeded, since nothing in the predicate checked for a
real response. Reproduced: 3 genuine `SUCCESS` responses recorded, `agents_targeted` never set,
the sweep still cancelled the row and published a terminal `execution-completed` event
misrepresenting a working execution as cancelled.

Fixed by a third shared clause, `kNoAgentResponseExistsClause` (`execution_tracker.cpp`, same
file-scope anonymous-namespace shape as the window/cap constants above): `NOT EXISTS (SELECT 1
FROM execution_tracker.agent_exec_status WHERE execution_id = executions.id)`, `AND`-ed into all
THREE predicate occurrences (the candidate-count SELECT, the candidate-select SELECT, and the
atomic cancel UPDATE's own re-check). **This does NOT narrow Part B's original scope**: a dispatch
refused BEFORE any agent was ever reached (a degraded pre-dispatch quota check, zero agents
matched the target scope, a dispatch exception, a lost `create_pending` race — Part B's actual
target population) has ZERO `agent_exec_status` rows, so the new clause is vacuously satisfied and
such a row is still recovered exactly as before. Only a row with at least one genuine per-agent
response is now additionally excluded — and that exclusion is permanent, by design: leaving a row
with a real response wedged (the pre-fix behaviour, now narrowed to exactly this population) is
strictly safer than falsely cancelling it, since there is no repair path today that re-derives
`agents_targeted` from `agent_exec_status`. Verified bidirectionally: the regression test fails
(force-cancels the row) with the clause removed from all three sites, and passes with it restored.

### `ExecutionTracker::sweep_response_deadlines` (#2673)

Not a delete: it marks silent dispatch targets `timed_out` or `unknown` and finishes their runs, a bulk change to authoritative state decided by a clock, so it takes the guarded shape. The first final outcome stands, so an early expiry is not undone by a later answer. Recorded decisions:

- **Clock:** the database clock, which also authors every `deadline_at` and `last_signal_at`, so one clock domain decides.
- **Persisted state** (`reap_meta`): the anchor `target_deadline_anchor` (last accepted reading), the marker `target_deadline_declined` (`<direction>:<first seen>:<last seen>`) and `target_deadline_hold` (no expiry before this time).
- **Implausible reading and persistence window:** backwards, or more than 900 s forward of the anchor against a 30 s cadence, is declined. It is accepted once declined readings in the same direction span 660 s (the minimum response window). The window starts over only if the direction changes, a reading is earlier than the previous declined one, or two declined readings are more than 900 s apart; a further forward jump of up to 900 s therefore continues it, and can by itself complete it. The hold below applies on acceptance. A corrupt anchor is repaired, that pass declined and a hold set.
- **Outage hold, none on restart:** expiry is held for 360 s (one 300 s keepalive interval plus reconnect room) when more than 150 s have passed since the last accepted pass, when a persisted clock change is accepted, or after a corrupt anchor. The hold is shared across replicas. A process restart sets **no** hold: a hold renewed on every first pass let a repeatedly restarting replica stop expiry for the fleet, and an agent drains or loses its in-flight commands before it reconnects (`agents/core/src/agent.cpp` destroys the command thread pool first), so there is nothing for a restart hold to wait for on a direct connection. After an outage longer than 900 s timeouts resume about 1,020 s (17 minutes) after recovery. A stored hold further ahead than one hold can reach is clamped.
- **Missing anchor:** accepted, with no hold. Every deadline was authored by the same clock a window earlier, and declining forever on a fresh database would leave runs unfinishable.
- **Cap:** 100 runs per pass, and no new run is started after 10 s (each run's transaction appends at most three outbox events, within the cross-replica poll's rows-per-transaction bound). One transaction per run, so a failing run rolls back alone and replies do not wait on other runs. Runs that failed are swept last on later passes, least recently attempted first, and the candidate limit grows by their number, so a slow failing run cannot keep the others, failed ones included, waiting for good. An overdue backlog drains over later passes (`capped`).
- **Deliberately not capped by target count:** a run's silent targets are expired by one `UPDATE` and the run recounted in the same transaction, however many there are. The cap is on runs and time, not rows, because a per-target cap would leave a large run partly expired across passes, judged at different clock readings, and the rows touched are already bounded by that one run's size. The accepted cost: a very large run holds its row locks for the length of the transaction (replies to that run wait), the 10 s budget is checked only between runs, and a run whose statements exceed the database timeouts fails every pass (`run_failed`).
- **Would-wipe ratio: DECLINED.** A real outage leaves every open run silent at once, which is exactly when this pass must eventually act; a ratio gate would wedge it. The hold is what protects agents that are reconnecting.
- **Per-row second condition:** a target also has to be silent for its whole window, so a live agent's keepalive protects it even past the run deadline.
- **Single writer:** `pg_try_advisory_xact_lock`, taken by the planning transaction and each run transaction; a losing replica skips.
- **Departure from part 4:** the repeat suppression compares direction and continuity of the clock readings, not a full fact set, because this pass has no row population to judge; the anomaly is a property of the clock alone.

### `ApprovalManager` ticket liveness (#6061, #6096) - a recorded disposition, not a retention pass

Listed here because the routed trigger fires on any wall-clock cutoff in `approval_manager.cpp`, not
because the store adopts the apparatus. Every stamp this store writes (`submitted_at`, `reviewed_at`,
`consumed_at`) and every cutoff it compares against is the Postgres clock, authored in-SQL, and
`now()` (transaction start) everywhere except the liveness test in the consume CAS and its
diagnostic read, which use `clock_timestamp()` so a caller-held transaction cannot redeem past the
lifetime (#6062 sg-6; the CAS still stamps `consumed_at` from `now()`); the file reads no process
clock at all, and a source tripwire in `test_approval_manager.cpp` pins that and allows exactly
one occurrence of `clock_timestamp`. An approval ticket is "live" while it is `approved`,
unconsumed and `reviewed_at` lies within `[db_now - 7 days, db_now + 300 s]`. That test is ONE SQL
predicate (`ticket_live_sql()` in `approval_manager.cpp`, constants `kApprovalTicketTtlSeconds` and
`kApprovalReviewedAtSlackSeconds` in `approval_manager.hpp`) with one definition of the window,
used by five sites that must not drift apart about its bounds: the `consume_ticket` CAS, its
diagnostic read, `submit()`'s approved-ticket sweep,
`ticket_is_live()`, which `ScheduleRunner` calls before it fires an approved schedule ticket, and
`covers_continuation`, which caps a continuation cover at the approval's lifetime.

- **Anti-fork rule.** `ticket_is_live()` answers liveness ONLY. It carries none of the #2442 origin and
  submitter binding, and `consume_ticket` stays the sole redemption chokepoint for the MCP recall:
  `ScheduleRunner` never consumes a ticket through it (it refuses `kSchedule` origins on purpose). A caller
  that needs to redeem a ticket calls `consume_ticket`, never `ticket_is_live` followed by its own write.
  `ScheduleRunner`'s retire (`retire_schedule_tickets`, below) is NOT the forbidden shape: it does not read
  liveness and then write on that answer. It is its own guarded UPDATE keyed on `consumed_at = 0`, so it is
  one atomic statement whose WHERE clause is the check; the runner's liveness read and its retire are
  independent steps, and the retire never decides authority (authority was settled by the human approval).
- **`ScheduleRunner` and a failing store (known, pre-existing, tracked in #2878).** The comment at the
  liveness check says a store failure HOLDS the occurrence. That is true only once the first read has
  succeeded: if `ticket_is_live()` itself cannot read, `fire_with_approval` holds (no advance) and logs
  a WARN. But the `query()` call that finds the approved ticket in the first place swallows a store
  error into an empty list, so with the store still failing the runner falls through to raising a fresh
  approval request; that submit fails too, `fire_with_approval` returns true ("occurrence skipped"),
  the schedule ADVANCES and the approved occurrence is dropped (a `once` schedule is lost), leaving only a failure audit row and
  `yuzu_schedule_fire_failures_total`. Do not read "holds the occurrence" as a guarantee for an outage
  that starts before the ticket lookup.
- **It is a liveness check and a state transition, not a bulk delete.** The consume is a per-row CAS
  that refuses and leaves the row untouched. The sweep is `UPDATE ... SET status = 'expired'`, never a
  `DELETE`; ADR-0065's "Expiry-sweep clock-guard adjudication" (and its 2026-10-18 amendment) records
  why the seven-part apparatus's trigger is not met for the sweep. Expired rows stay queryable and
  auditable.
- **All approval stamps are database time (#6096).** `submitted_at`, `reviewed_at`, `consumed_at` and
  both sweep cutoffs are authored by Postgres `now()` in-SQL (the SessionStore direction, #3715), so
  the stored value and the cutoff share one clock domain and nothing in the approval path depends on a
  replica's `system_clock`. `submitted_at` used to be the one process-clock stamp, kept that way for
  `ScheduleRunner`'s clock comparison; that comparison no longer exists.
- **One approval == at most one scheduled run is state plus a clock-free ledger, not a clock comparison
  (#6096).** `ScheduleRunner` treats a ticket as eligible only while its `consumed_at` is 0. Before it fires
  an eligible ticket it asks the command outbox which occurrences already used it
  (`CommandOutboxStore::occurrences_for_approval`, a lookup by `approval_id`, indexed by
  `outbox_approval_idx`); a row for a DIFFERENT occurrence means the ticket was already spent, whatever
  `consumed_at` says, and it is skipped. A row for THIS occurrence is the legitimate retry (`AlreadyEnqueued`,
  retire, advance). After the occurrence is durably enqueued (`Enqueued` or `AlreadyEnqueued`) and BEFORE the
  schedule advances, the runner calls `ApprovalManager::retire_schedule_tickets(schedule_id, occurrence_key,
  ids)`: one UPDATE (`WHERE schedule_id AND consumed_at = 0 AND status IN ('approved','rejected') AND id =
  ANY(ids)`, `consumed_at` on database time, `consumed_by = 'schedule:<occurrence key>'`, or `schedule:ledger-spent:<occurrence key>` for the
  ledger-spent site below, or `schedule:person-mapping-refused:<occurrence key>` for a ticket the four-eyes person
  check refused at fire time; never empty). `ids`
  are the unsettled tickets of that schedule the runner OBSERVED in its own snapshot this tick (matched,
  mismatch-skipped, expired-unswept, outbox-spent; on a rejected skip, the rejected ones too), so an approved
  mismatch-skipped ticket is retired with the one that fired (otherwise it could fire a LATER occurrence after
  the definition is reverted) while a ticket approved after the snapshot, or a successor occurrence's ticket,
  is never touched. Pending tickets are never touched. A retire store failure or exception HOLDS the
  occurrence; the next tick re-enqueues the same occurrence key (idempotent) and retries the retire, so a
  failure between the enqueue and the retire can neither lose the fire nor run it twice. A rejected ticket is
  retired the same way after it skips its occurrence. Every retire site settles only observed ids, by a CAS
  from unsettled: the enqueue site and the already-ran site run after the outbox row exists; the ledger-spent
  site settles tickets whose outbox row belongs to an EARLIER occurrence; the rejected-skip site and the
  person-mapping refusal site have no outbox row (both only retire, the deny direction). When no ticket is
  eligible but the occurrence key is already in the outbox (retire ok, advance failed), the runner advances
  without raising a fresh ask. The retire is deliberately NOT epoch-fenced, except at the person-mapping
  refusal site (four-eyes P3): there an APPROVED ticket is retired before any outbox row exists, so the retire
  is fenced in the strict form (`ApprovalManager::retire_schedule_tickets_fenced`, the leader row read
  `FOR SHARE`) on the term the runner read before its ticket and ledger reads, and after a change of leader
  it applies nothing and holds; the outbox claim of an approved ticket is fenced on the same term (what
  remains is the outbox claim's own window, an earlier leader's claim not yet committed, ADR-0065).
  Otherwise the only fenced write is the outbox INSERT (`ScheduleRunner::tick` is FencedLeaderOnly); on the
  enqueue paths the retire only runs after the outbox row exists (whoever wrote it); on the rejected-skip
  path the retire is an observed-ids-only CAS from unsettled, so a stale leader can only settle tickets it
  saw (the deny direction). `ScheduleEngine`'s own stamps (`created_at`, `last_executed_at`,
  `next_execution_at`) stay process-clock due-ness bookkeeping and are informational for approvals now; `test_approval_manager.cpp`
  allow-lists the process-clock reads in `schedule_runner.cpp` (the audit timestamp) and
  `schedule_engine.cpp` (the due-ness stamps) by exact count so a new site fails loudly.
- **The outbox `approval_id` is now a spent-ticket ledger: any future outbox reaper must retain rows at least
  as long as the 7-day ticket lifetime** (`kApprovalTicketTtlSeconds`), or a reaped row makes a spent ticket
  look unspent. Today no reaper exists; the requirement is also stated at
  `CommandOutboxStore::occurrences_for_approval`. An unreadable ledger HOLDS the occurrence, and an unwired
  ledger seam fails closed.
- **Accepted LOW items (#6096), recorded so a reviewer does not re-open them.** (1) An approval can carry across
  a skipped occurrence within its 7-day life (an occurrence skipped for a disabled definition or a denied
  arming check does not settle the approved ticket waiting for it, so that ticket can fire at the next
  occurrence); it still yields at most one run per approval. (2) While a retire keeps failing, each held tick
  creates and cancels one execution row (per-tick churn). (3) Retire ok followed by a failed advance burns one
  approval: the occurrence already ran, the schedule advances on the next tick without a fresh ask, and the
  spent ticket is not reused. There is deliberately no replay eligibility keyed on `consumed_by` equalling the
  occurrence key. (4) `ScheduleEngine::advance_schedule` returns void and only logs a failure, so the runner
  cannot observe a failed advance; the outbox guard above is what makes that safe.
- **More accepted LOW items (#6096).** (i) Retired schedule tickets keep status `approved` and are never
  swept, so they count in the creator's newest-100 `query()` window, and a still-unsettled older ticket can
  fall out of that window: one wasted approval and a fresh ask (follow-up with the #6098 sweep note).
  (ii) `consumed_by` names the occurrence that SETTLED a ticket, which for a skipped or mismatched ticket is
  not the occurrence that used it (the outbox holds the truth); a ticket the outbox ledger showed was used by
  an earlier occurrence carries the `ledger-spent:` marker. (iii) A stale paused leader's unfenced advance
  only delays the next run.
- **One-time legacy migration, clock-free (#6096).** Tickets minted before this change carry no
  `consumed_at`, so they would all look unspent. Approvals schema migration v2 retires every unsettled
  approved/rejected ticket that has a `schedule_id` (`consumed_by = 'schedule:legacy-6096'`), once per
  database, with no comparison between `submitted_at` and `last_executed_at`, under a 300 s statement
  timeout (`SET LOCAL` was observed to take effect when sent as one libpq `PQexec` message inside the
  step's transaction, also over a shorter session-level timeout, in a one-off check on a throwaway PG16 by the
  implementer; it is not a repo test, and the repo tests pin only that the statement carries the prefix). It touches every unsettled approved or
  rejected scheduled ticket, including old rejected ones (rejected tickets never expire and are never swept).
  The deny direction: a legitimate approved-but-unfired ticket at upgrade time just gets a fresh ask. See the upgrade note in `docs/user-manual/upgrading.md`.
- **Parts 1, 2 and 4 DECLINED for the approved-ticket and the pending path; part 3 is not declined
  (next bullet)** (there is no per-replica clock reading to probe, persist or dedupe, and running the
  sweep on every replica is safe, so the SINGLE-WRITER caveat does not apply to it). With
  `submitted_at` on database time, a submitter's own clock no longer moves a ticket's lifetime and no
  caller supplies a timestamp (`submit()` takes none), so a skewed replica can neither pin the global
  cap of 1000 pending tickets nor have its tickets swept early (both were possible while
  `submitted_at` was process-stamped).
- **Part 3's "ahead of now" clause is satisfied for `reviewed_at`, by the upper bound; it is not
  declined.** A lower bound alone honours a far-future `reviewed_at` for as long as the skew lasts and
  the sweep never reaches it. The 300 s slack is an absolute number chosen for a healthy row (stamped
  by the database, so never ahead of `now()`) plus statement-boundary jitter; do not copy it to another
  store. `submitted_at` needs no equivalent upper bound: it is database-authored too.
- **Part 5 (cap) NOT adopted for the sweep:** it has no per-pass limit. It runs lazily inside `submit()`
  and only moves rows already past the lifetime to `expired`, which removes no data.
- **Part 6 (missing anchor): not applicable,** there is no anchor. **Part 7:** the 7-day lifetime is an
  absolute duration.
- **Premise withdrawn.** The earlier reasoning that a 7-day window makes app-clock versus database-clock
  skew immaterial was wrong (governance ledger `6061-approver-assurance.yut0p2`, UP-3): a `reviewed_at`
  stamped from a replica's clock and compared with the database's passed the lower bound while it was
  in the future. Stamping `reviewed_at` in SQL, plus the upper bound, is the fix, and #6096 applied the
  same reasoning to `submitted_at`. This follows the house rule in `docs/user-manual/server-admin.md` of never comparing an app-host clock to
  a database-host clock.
- **Residual, stated plainly.** The database host's own clock is still the authority, and a step in it
  is not harmless in either direction:
  - A **forward** step makes live tickets read as past their lifetime, and the sweep that runs while
    the clock is wrong moves them to `expired` for good. It also ages pending tickets, which expire the
    same way.
  - A **backward** step of more than 300 s makes an approved, unconsumed ticket read as ahead of the
    database clock when its `reviewed_at` is more than 300 s ahead of the NEW database time (roughly,
    the tickets reviewed within the last (step size minus 300 s) before the step; older approved
    tickets stay live), and the approved sweep expires those, **permanently** once it has run. No code path un-expires a ticket, so
    correcting the clock after an accepted `submit()` has swept them does not restore them. Before that
    first accepted `submit()`, nothing has been written: the upper bound is a pure predicate, so a held-back
    ticket is live again once the database clock catches up, and correcting the clock before any approval is
    submitted preserves it (hold submissions until the clock is right if the query below returns rows). The pending sweep is the one a backward step blunts: its cutoff moves into
    the past, so it matches fewer rows.
  - Once swept, the requester must ask again. The only trace of the approved sweep is an info log line
    ("expired N approved-but-unconsumed approval tickets"); there is no metric or audit row, the consume
    refusal for such a ticket says it is "past its 7-day lifetime" even when it was in fact ahead of the
    clock, and `submit()` logs a WARN only when the pending queue is full and the stale-pending sweep
    expired nothing. Observability for this (distinguishing aged from future-dated, and a counter) is
    tracked in #6098. This direction is fail-safe (deny), never a way to redeem more.
  - The query below finds tickets the upper bound is currently holding back (approved, unconsumed,
    `reviewed_at` ahead of the database clock by more than the slack). It returns rows only until the
    next accepted `submit()` runs, because that call sweeps them to `expired`; after that they no longer
    match this query and show as `expired`. A `submit()` refused because the pending queue is full rolls
    its sweeps back with the rest of its transaction, so the rows persist until a submission is accepted.

  ```sql
  SELECT id, definition_id, submitted_by, reviewed_at
  FROM approval_manager.approvals
  WHERE status = 'approved' AND consumed_at = 0
    AND reviewed_at > EXTRACT(EPOCH FROM now())::bigint + 300;
  ```

### `guardian_lifecycle_journal.cpp`

Satisfies parts **1/3/4/5 ONLY** — its reading is in-process and deliberately NOT persisted, so **do
not copy it for part (2)**.

## Reference implementations

**Decision rule:** `common/include/yuzu/audit_retention_rules.hpp::classify` (extracted to a shared
include root #2549 so agent stores can adopt it without a fork) + `audit_store.cpp::cleanup_once`
(fact-set).

`echo_aggregator.cpp::run_retention` adopted the shared `classify` + fact-set dedup (#2573 Echo half).
`guardian_lifecycle_journal.cpp::prune_locked_` adopted it too (#2573 GJ half, closed) —
`Facts::no_anchor` and `Facts::prev_unusable` are always false there (GJ persists no anchor across
restarts by design, and its comparison reading is never read back from an untrusted store); see the
field-mapping comment at the `prune_locked_` call site.

**The three reference impls deliberately use DIFFERENT constants** (server 2 d slack / 25 000 cap /
7 d step; agent 1 d / 5 000-per-table / 30 d) — they are substrate-tuned, so **copy the SHAPE, never
the numbers.**

## Related

- Rule and tests: #2360 / #2361 / #2549, `common/include/yuzu/audit_retention_rules.hpp` (`classify`),
  `AuditStore::cleanup_once`, `tests/unit/server/test_audit_store.cpp`
- `docs/user-manual/audit-log.md` and `docs/user-manual/echo.md` "The retention clock guard" are
  operator **RUNBOOKS** and deliberately do not state this rule.
