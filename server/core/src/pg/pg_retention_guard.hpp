#pragma once

/// @file pg_retention_guard.hpp
/// WS-10 (#2508): the clock-guarded, SINGLE-WRITER-safe retention DELETE for
/// Postgres stores, as ONE reviewed implementation the #2508 prunes share
/// (`app_perf_fleet_store`, `preflight_run_store`, `deployment_run_store`).
///
/// WHY SHARED, not copied per store. The routed "clock-guarded retention" concern
/// says "copy the SHAPE, never the numbers." The three #2508 targets are
/// structurally identical Postgres retention deletes differing ONLY in table,
/// timestamp column/unit, and their substrate-tuned constants — so this helper IS
/// the shape, and every number is a per-store parameter (`ClockGuardedPruneSpec`).
/// For catastrophic-if-wrong retention code, one implementation exercised by an
/// exhaustive table test is strictly safer to verify than three hand-copies, and
/// it matches the codebase's single-chokepoint discipline
/// (`dispatch_confined_arms`, `authz_topology_floor`, `body_cap_policy`). The
/// pure decision rule stays the shared `audit_retention::classify` (part 6's
/// "record which way you went" is the per-call-site `missing_anchor` choice +
/// comment; it is NOT hidden in here).
///
/// The seven parts (all implemented here; the reference is
/// `execution_tracker.cpp::reconcile_stale_concurrency_claims` + `audit_store`):
///   1. probe by OUTCOME (would-wipe), excluding implausibly-future rows via a
///      PER-STORE `implausibility_bound` — a FORWARD-SKEW ceiling, NOT a TTL
///      relationship: a row stamped more than `now + bound` ahead is treated as
///      clock-skew noise and dropped from the would-wipe denominator. The #2508
///      columns (`created_at_ms`, `day`) are PAST-dated — a legitimate row is
///      never future — so a small bound (1 day) is correct and a large one would
///      WEAKEN the guard (one far-future row would veto `would_wipe` forever).
///      (Contrast `audit_store`, whose `now + window + slack` horizon is right
///      because ITS column is a FUTURE expiry; that relationship is inapplicable
///      here — do not import it.);
///   2. a PERSISTED clock reading in `retention_meta` (survives restarts);
///   3. SANITISE it — below `min_plausible_reading` (negative/garbage) OR
///      ahead-of-now (a backward shared-clock step) → prev_unusable/BadState,
///      never a quiet re-stamp (mirrors `AuditStore`'s `*prev < 0 || *prev > now`);
///   4. SUPPRESS only a repeat of the SAME full fact set;
///   5. cap every accepted pass UNCONDITIONALLY (`cap_per_pass` LIMIT);
///   6. a DELIBERATE missing-anchor decision (`MissingAnchorPolicy`), recorded
///      at the call site;
///   7. absolute elapsed-time step floor (`big_step_floor`, in the column's unit).
/// SINGLE-WRITER: the whole probe-decide-delete runs in ONE txn whose first
/// statement is `pg_try_advisory_xact_lock(advisory_lock_key)` — a replica that
/// loses the race skips this tick (another drains it; the anchor advances on the
/// winner), so N replicas never race the anchor or the delete. The clock is read
/// from Postgres `now()` in-SQL (the shared clock, #3715), never a replica's
/// `system_clock`, so cross-host skew cannot split the guard.
///
/// UNIT-AGNOSTIC. Everything is expressed in the timestamp COLUMN's native unit,
/// so `now_expr` yields the current time in that unit and `retention_window`,
/// `big_step_floor`, `implausibility_bound` and `min_plausible_reading` are all in
/// that same unit. The two units in use today are BOTH epoch-derived integers:
/// milliseconds for `created_at_ms` (preflight/deployment) and day-floored
/// unix-SECONDS for `app_perf`'s `day` column (a bucket like
/// `(epoch_secs/86400)*86400`, so its `now_expr` is raw epoch seconds, NOT a
/// day-NUMBER). A future store with a true day-number column would need its own
/// `/86400` now_expr and matching constants — do not copy an existing example blind.
///
/// TRUSTED-CONSTANTS CONTRACT (catastrophic — this is a retention chokepoint).
/// The SQL-identifier / SQL-expression spec fields (`target_table`, `ts_column`,
/// `now_expr`, `meta_table`, `*_key`, `advisory_lock_key`) are string-interpolated
/// into the SQL, NOT bound as parameters (an identifier cannot be a `$` param).
/// Every one MUST be a compile-time constant authored at the call site and MUST
/// NEVER carry caller/attacker-controlled input — a runtime-derived value in any
/// of them is a server-side SQL-injection vector. Only the numeric values
/// (`retention_window` → `cutoff`, `cap_per_pass`) are runtime, and those are
/// bound as `$N` params. EXTEND this helper for a new store by adding a call site
/// with constant fields; never route a runtime string through them. The same holds
/// for the optional `after_delete_sql` statement text (see below): a compile-time
/// constant only, its one runtime value (the cutoff) arrives as the bound `$1`.
/// The same holds for the optional `every_pass_sql` statement text (see below): a
/// compile-time constant only, its one runtime value (`now_unit`) arrives as `$1`.
/// The same holds for the optional `update_set_sql` text (see below): a compile-time constant
/// only, interpolated into the one capped statement and carrying no `$` parameter.
///
/// OPTIONAL in-transaction hook (an EXTENSION of the seven parts, not a fork of
/// them). `after_delete_sql`, when non-empty, runs inside the SAME transaction,
/// immediately after the capped delete succeeded, with `$1` = the delete's own
/// cutoff. It exists so a store can record a fact that must be true exactly when
/// (and only when) that delete committed, from the SAME cutoff the delete used: a
/// claim raised in a separate statement can run ahead of or behind the delete it
/// describes. A second use: a store that removes a parent row once the capped
/// delete took its last child rows (file_search_job_store). It is never run on a pass
/// that is skipped on the lock, declined, finds nothing expired or fails before the
/// delete, and a failure of the hook fails the whole pass (the delete rolls back,
/// `error=true`). The statement MUST reference `$1`: it is sent with exactly one
/// parameter, so a hook that does not bind it fails at execution. Empty (the default)
/// leaves every other call site's behaviour unchanged.
///
/// OPTIONAL every-pass repair statement (`every_pass_sql`, a second extension of the same
/// kind). When non-empty it runs inside the SAME transaction, under the advisory lock, AFTER
/// the anomaly decision and BEFORE the nothing-expired early return, so it runs on every pass
/// that holds the lock and was not DECLINED, including a pass that finds nothing expired. It
/// never runs on a lock-skipped pass or on a declined pass (a clock-anomaly pass repairs
/// nothing). `$1` = the pass's `now_unit`. It exists so a store can restore an invariant
/// of its own bookkeeping row that a hand edit or a lost write could have damaged, without
/// waiting for a pass that deletes. A second use: a store that removes a parent row left
/// without child rows (file_search_job_store), which the pass that deleted the last child
/// already removes in `after_delete_sql`; the guard's step, wipe and no-anchor verdicts are
/// not computed on a pass that finds nothing expired, so such a statement must be able to
/// remove only rows that hold no data of their own. It must be a command (INSERT, UPDATE or
/// DELETE) returning PGRES_COMMAND_OK, it MUST reference `$1`, and any failure fails the
/// whole pass (everything rolls back, `error=true`). Order inside a pass: this statement,
/// then the capped delete, then `after_delete_sql`. A pass whose statement changed at least
/// one row logs a WARN and reports the count in
/// `ClockGuardedPruneOutcome::every_pass_changed`.
///
/// The capped DELETE (the default). The statement is `DELETE FROM <target> WHERE ctid IN (SELECT
/// ctid FROM <target> WHERE <ts_column> < $1 LIMIT $2) AND ((<ts_column>) < $1) IS TRUE RETURNING
/// 1`. The outer statement repeats the age test, so a row that another transaction rewrote while
/// the delete waited for its lock is judged again on its new version and is kept when that
/// version is no longer due (for a store whose timestamp a live update can move or clear: a row
/// that became live again, or whose timestamp moved forward). A NULL timestamp is not due. The
/// repeat is written `IS TRUE` so that it stays a filter on the row and is not taken as an index
/// condition on the outer table. A delete planned as a Tid Scan without the repeat removed such a
/// row on PostgreSQL 16.10 and 17.6 and kept it on 16.11, 16.15 and 18.4 (observed).
///
/// OPTIONAL update mode (`update_set_sql`, a VERB option, not a third statement slot). When
/// non-empty, the ONE capped statement is `UPDATE <target> SET <update_set_sql> WHERE ctid IN
/// (SELECT ctid FROM <target> WHERE <ts_column> < $1 LIMIT $2 FOR UPDATE SKIP LOCKED) RETURNING 1`
/// in place of the capped DELETE. Everything before the statement (the advisory lock, the anchor,
/// the probes, the anomaly decision, the cap) and after it (`after_delete_sql`) is the same code
/// path, in the same order, as for the delete: a declined, lock-skipped or nothing-expired pass
/// runs no capped statement, a failure of the statement or of the hook undoes the whole pass
/// (`error=true`), and `$1` of the hook is still the cutoff. `ClockGuardedPruneOutcome::deleted`
/// then counts the rows the statement changed. CONTRACT: the SET must leave the row with a
/// `ts_column` value that is NULL or not below the cutoff (a `ts_column` that is a CASE expression
/// returning NULL once the row is changed, as the outbound request store's payload drop does). A
/// SET that leaves the value below the cutoff makes the next pass select the same rows again, for
/// ever; the helper cannot check this and the caller must test it. The statement runs under the
/// advisory lock like the delete.
///
/// SKIP LOCKED (update mode only; the delete statement carries no row-lock clause). The
/// update rewrites rows that the application also writes (a request row is updated by the sender
/// as it is delivered), so a row another transaction holds must not hold the whole pass behind it
/// for the lock wait, hour after hour. The subselect therefore takes `FOR UPDATE SKIP LOCKED`: a
/// row another transaction holds is skipped this pass and taken on a later one, and the pass
/// still changes every other due row up to the cap. The selected set is an inconsistent view by
/// design, which is the documented behaviour of SKIP LOCKED: the batch can be smaller than the
/// number of due rows even though more are due, and which rows are skipped depends on what is
/// locked at that instant. That is acceptable here because the statement is a bounded, repeated
/// drain: a skipped row stays due and is selected on a later pass, nothing depends on one pass
/// seeing every due row, and the cap already means a pass is allowed to leave due rows behind.
/// The statement's WHERE names rows by `ctid` and the subselect locks the rows it returns, so a
/// row another transaction rewrote and committed after this statement's snapshot is meant to be
/// left as that transaction wrote it under READ COMMITTED (a design intent from the PostgreSQL
/// documentation; no test covers that commit-between-snapshot-and-lock case). Two tests cover a
/// row another transaction holds open: the held row is left, the others change, and the held row
/// is taken once the holder ends or, for a row being rewritten, is left as written once the
/// holder commits. Empty (the default) is a plain capped delete.

#include "pg_pool.hpp"

#include <yuzu/audit_retention_rules.hpp>

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace yuzu::server::pg {

/// Part 6: what a missing durable anchor means for THIS store. Decline = a
/// from-boot skewed clock must not silently delete (non-regenerable data;
/// audit_store's answer). Proceed = the data is regenerable/re-mintable, so a
/// decline buys nothing (ResultSetStore's answer).
enum class MissingAnchorPolicy { Decline, Proceed };

struct ClockGuardedPruneSpec {
    std::string_view store_label;      ///< for logs/metrics, e.g. "app_perf_fleet_store"
    std::string_view target_table;     ///< schema-qualified, e.g. "preflight_run_store.runs"
    std::string_view ts_column;        ///< the retention timestamp column, e.g. "created_at_ms"
    /// SQL yielding "now" in the column's unit, e.g.
    ///   "(EXTRACT(EPOCH FROM now())*1000)::bigint"  (ms — created_at_ms) or
    ///   "(EXTRACT(EPOCH FROM now()))::bigint"       (epoch seconds — app_perf's
    ///                                                day-floored-seconds `day`).
    /// (A true day-NUMBER column would use "…/86400)::bigint"; no store does today.)
    std::string_view now_expr;
    std::string_view meta_table;       ///< schema-qualified retention_meta(key TEXT PK, value TEXT)
    std::string_view anchor_key;       ///< retention_meta key for the persisted reading
    std::string_view settled_key;      ///< retention_meta key for the bootstrap-settled marker
    std::string_view facts_key;        ///< retention_meta key for the last anomaly fact set
    /// SQL bigint expression for the advisory-lock key, DISTINCT per store, e.g.
    ///   "hashtext('preflight_run_store:runs_prune')".
    std::string_view advisory_lock_key;
    std::int64_t retention_window;     ///< delete rows older than now - this (column unit)
    std::int64_t big_step_floor;       ///< part 7 absolute step threshold (column unit)
    std::int64_t implausibility_bound; ///< part 1: forward-skew ceiling — drop rows stamped > now + this ahead from the would-wipe denominator (column unit). For a PAST-dated column keep this SMALL (e.g. 1 day); it is NOT a TTL relationship — see the header.
    std::int64_t min_plausible_reading;///< part 3: an anchor below this is unusable (column unit)
    std::int64_t cap_per_pass;         ///< part 5 unconditional LIMIT
    MissingAnchorPolicy missing_anchor;///< part 6 (recorded at the call site)
    /// Optional CUTOFF alignment (column unit), default 0 = none. When > 0 the
    /// cutoff is floored to a multiple of this (`cutoff = (cutoff/align)*align`) so
    /// a bucketed column deletes on a bucket boundary. It aligns ONLY the cutoff —
    /// `now_expr` MUST stay a RAW reading so the persisted anchor + the part-7
    /// big_step comparison see real elapsed time; flooring the reading itself makes
    /// two adjacent buckets look one full bucket apart and false-fires Step every
    /// boundary crossing. `app_perf`'s day-floored-seconds `day` sets 86400; the
    /// ms stores leave it 0.
    std::int64_t cutoff_align = 0;
    /// Optional statement run INSIDE the prune transaction right after the capped
    /// delete succeeded, with `$1` bound to the delete's cutoff (a decimal bigint in
    /// the column's unit, after any `cutoff_align`). Default empty = none. Compile-time
    /// constant text only (see the TRUSTED-CONSTANTS CONTRACT). It must be a command
    /// (INSERT, UPDATE or DELETE), not a query; any failure rolls back the delete too. Its
    /// two users: raising a claim (device_inventory_store) and removing a parent row whose child
    /// rows the delete just took (file_search_job_store).
    std::string_view after_delete_sql = {};
    /// Optional statement run INSIDE the prune transaction on every pass that holds the lock
    /// and was not declined, after the anomaly decision and before the nothing-expired early
    /// return, with `$1` bound to the pass's `now_unit` (decimal bigint, the column's unit).
    /// Default empty = none (most adopters). Compile-time constant text only (see the
    /// TRUSTED-CONSTANTS CONTRACT). A command (INSERT, UPDATE or DELETE), not a query; any
    /// failure rolls the whole pass back. Its two users: repairing a bookkeeping row
    /// (device_inventory_store) and removing a parent row left without child rows
    /// (file_search_job_store).
    std::string_view every_pass_sql = {};
    /// Optional lock wait bound in milliseconds, default 0 = none (every other adopter keeps
    /// whatever lock_timeout its connection has: the pool's own 10 s unless the DSN's `options`
    /// or PGOPTIONS name `lock_timeout` themselves). When > 0 the guard sets `lock_timeout` for
    /// the pass's transaction right after it wins the advisory lock, to the SMALLER of the
    /// connection's value and this one (a stricter operator setting is kept). The bound is PER LOCK
    /// WAIT, not per pass: a pass that waits twice under the bound succeeds, and one wait over it
    /// fails the whole pass (the transaction is undone). The pool already injects its own bound, also
    /// beside a DSN's other `options`, so this is the guard's second line for a connection whose
    /// options name `lock_timeout` as 0 or as something long. It bounds lock waits only:
    /// `statement_timeout` is not touched, and PostgreSQL's own timers stall while the database
    /// clock steps backward. A value above 2147483647
    /// (PostgreSQL's ceiling) is clamped to it. A plain integer, never text.
    std::int64_t lock_timeout_ms = 0;
    /// Optional update mode. Empty (the default) = the capped statement is a DELETE. When non-empty
    /// it is the SET list of an UPDATE that replaces the DELETE (see the header: `UPDATE <target>
    /// SET <this> WHERE ctid IN (...)`), so the pass changes rows instead of removing them.
    /// Compile-time constant text only, with no `$` parameter (see the TRUSTED-CONSTANTS
    /// CONTRACT). The SET must make `ts_column` NULL or not below the cutoff for the changed rows,
    /// or the next pass selects them again.
    std::string_view update_set_sql = {};
};

struct ClockGuardedPruneOutcome {
    int deleted = 0; ///< rows deleted this pass (rows the capped statement changed, in update mode)
    audit_retention::Anomaly anomaly = audit_retention::Anomaly::None;
    bool declined = false;    ///< a new anomaly declined this pass
    bool skipped_lock = false;///< another replica held the advisory lock this tick
    bool error = false;       ///< the txn failed (connection/query); nothing deleted
    /// `error` because a statement of the pass ran out its lock wait (SQLSTATE 55P03): an open or
    /// idle-in-transaction session holds a lock the pass needs. The pass was rolled back whole and a
    /// warning named the stage; it retries next pass. False for every other failure.
    bool lock_held = false;
    /// The statement that ran out its lock wait ("capped delete", "after-delete statement", ...); empty
    /// unless `lock_held`.
    std::string lock_held_stage;
    int every_pass_changed = 0; ///< rows `every_pass_sql` changed this committed pass (0 = none or unset)
};

/// Run one clock-guarded, single-writer, capped retention pass per the spec.
/// Best-effort: on connection/query failure returns `error=true, deleted=0` and
/// leaves the anchor unchanged (the caller's liveness signal), with ONE exception: a failure on a
/// held lock (`lock_held`) advances the anchor in a separate short transaction when the reading
/// is a plausible continuation of the stored one (see the .cpp), so a long hold is not read as a
/// clock step by the first pass after it. Logs the outcome
/// (warn on decline, info on delete, debug on lock-skip). Throws only
/// `std::bad_alloc` (building the SQL/param strings); a leak or half-commit is
/// impossible via RAII (PgTxn rollback + Lease release), and the call sites wrap
/// it — but it is not unconditionally `noexcept`.
[[nodiscard]] ClockGuardedPruneOutcome run_clock_guarded_prune(
    PgPool& pool, const ClockGuardedPruneSpec& spec,
    std::chrono::milliseconds acquire_timeout);

} // namespace yuzu::server::pg
