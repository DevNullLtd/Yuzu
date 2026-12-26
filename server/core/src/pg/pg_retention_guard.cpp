#include "pg_retention_guard.hpp"

#include "pg_exec.hpp"
#include "pg_raii.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace yuzu::server::pg {

namespace {

std::int64_t to_i64(const char* s) {
    if (s == nullptr)
        return 0;
    std::int64_t v = 0;
    const char* end = s + std::strlen(s);
    auto [p, ec] = std::from_chars(s, end, v);
    return (ec == std::errc{} && p == end) ? v : 0;
}

// Compact, order-stable serialization of the full fact SET — the dedup key
// (part 4). Must include EVERY field, so a change in any one is a new set.
std::string serialize_facts(const audit_retention::Facts& f) {
    std::string s;
    s += "h";
    s += f.has_expired ? '1' : '0';
    s += "w";
    s += f.would_wipe ? '1' : '0';
    s += "s";
    s += f.big_step ? '1' : '0';
    s += "p";
    s += f.prev_unusable ? '1' : '0';
    s += "n";
    s += f.no_anchor ? '1' : '0';
    return s;
}

std::string q(std::string_view sv) { return std::string(sv); }

} // namespace

ClockGuardedPruneOutcome run_clock_guarded_prune(PgPool& pool, const ClockGuardedPruneSpec& spec,
                                                 std::chrono::milliseconds acquire_timeout) {
    ClockGuardedPruneOutcome out;
    // Threaded out of the lambda so the post-commit fields survive it.
    bool skipped_lock = false;
    bool declined = false;
    int deleted = 0;
    int every_pass_changed = 0;
    // Update mode (spec.update_set_sql non-empty): the one capped statement is an UPDATE, not a
    // DELETE.
    const bool update_mode = !spec.update_set_sql.empty();
    audit_retention::Anomaly anomaly = audit_retention::Anomaly::None;
    // A pass that fails on a held lock (SQLSTATE 55P03) is rolled back whole, anchor stamp included. These
    // are threaded out so the pass can tell the operator what blocked it and, when the reading it took is
    // a plausible continuation of the stored one, advance the anchor in a separate best-effort transaction
    // (see the block after the pass). `classified` is true once the anomaly decision has been made.
    bool lock_held = false;
    std::string lock_held_stage;
    bool anchor_read = false;
    bool classified = false;
    std::int64_t seen_now_unit = 0;
    std::int64_t seen_anchor = 0;
    bool seen_prev_unusable = false;

    const bool ok = pool.with_txn_for(acquire_timeout, [&](PGconn* conn) -> bool {
        every_pass_changed = 0; // a re-run of the body never carries a count from an earlier attempt
        lock_held = false;      // nor a held-lock verdict, so the anchor advance below reads this attempt only
        lock_held_stage.clear();
        anchor_read = false;
        classified = false;
        seen_prev_unusable = false;
        // The effective lock wait of this pass as PostgreSQL reports it ("500ms"), known once the
        // per-pass bound below has been set; empty when the pass keeps the connection's own bound.
        std::string lock_wait;
        // ONE failure path for every statement of the pass (the stage names the statement). A lock wait
        // that ran out (55P03: a lock_timeout, or NOWAIT) is the operator's to act on, so it gets a
        // warning naming the stage and the hold, not a bare PostgreSQL error line; every other failure
        // keeps its error line. `table` is what the statement writes ("" = the statement's own table
        // is not known here). The pass is rolled back whole either way.
        const auto fail = [&](std::string_view stage, const pg::PgResult& res,
                              std::string_view table) -> bool {
            const char* state = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
            if (state != nullptr && std::strcmp(state, "55P03") == 0) {
                lock_held = true;
                lock_held_stage = std::string(stage);
                spdlog::warn(
                    "clock_guarded_prune[{}]: blocked at {} by a lock held on {} for over {}; pass "
                    "rolled back, nothing deleted, retries next pass; look for an open or "
                    "idle-in-transaction session in pg_stat_activity",
                    spec.store_label, stage,
                    table.empty() ? std::string("a table that statement writes") : std::string(table),
                    lock_wait.empty() ? std::string("the connection's lock_timeout") : lock_wait);
                return false;
            }
            // The failed statement's own text when it has one; the connection's last error otherwise.
            const char* result_text = PQresultErrorMessage(res.get());
            spdlog::error("clock_guarded_prune[{}]: {} failed: {}", spec.store_label, stage,
                          result_text != nullptr && *result_text != '\0' ? result_text
                                                                         : PQerrorMessage(conn));
            return false;
        };
        // SINGLE-WRITER: the advisory lock is the FIRST in-txn statement, so the
        // whole probe-decide-delete is serialised fleet-wide. try-and-skip: a
        // replica that loses the race skips this tick (the winner drains + moves
        // the anchor); a miss retries next cadence, far inside the window.
        pg::PgResult lk = pg::exec_params(
            conn, ("SELECT pg_try_advisory_xact_lock(" + q(spec.advisory_lock_key) + ")").c_str(),
            std::vector<std::string>{});
        if (lk.status() != PGRES_TUPLES_OK || PQntuples(lk.get()) != 1)
            return fail("advisory-lock query", lk, {});
        if (std::strcmp(PQgetvalue(lk.get(), 0, 0), "t") != 0) {
            skipped_lock = true;
            return true; // another replica holds the prune lock this tick
        }

        // Optional per-wait lock bound (spec.lock_timeout_ms): the transaction-local setting lasts
        // until this transaction ends, so it cannot leak to the next lease. It takes the SMALLER
        // of the connection's own lock_timeout (pg_settings.setting is in milliseconds, 0 = none)
        // and the spec's, so a stricter bound the operator set is never loosened. The value is a
        // bind parameter. Placed after the lock decision: a lock-skipped pass runs nothing extra.
        // PostgreSQL rejects a lock_timeout above INT32 max (milliseconds), which would fail every
        // pass for good, so a larger spec value is clamped to the ceiling instead.
        constexpr std::int64_t kMaxPgTimeoutMs = 2'147'483'647;
        const std::int64_t bound_ms = std::min(spec.lock_timeout_ms, kMaxPgTimeoutMs);
        if (spec.lock_timeout_ms > 0) {
            pg::PgResult lt = pg::exec_params(
                conn,
                "SELECT set_config('lock_timeout', CASE WHEN s.v = 0 OR s.v > $1::bigint "
                "THEN $1::text ELSE s.v::text END, true) "
                "FROM (SELECT setting::bigint AS v FROM pg_settings WHERE name = 'lock_timeout') s",
                std::vector<std::string>{std::to_string(bound_ms)});
            if (lt.status() != PGRES_TUPLES_OK)
                return fail("lock timeout set", lt, {});
            if (PQntuples(lt.get()) == 1 && PQgetvalue(lt.get(), 0, 0) != nullptr)
                lock_wait = PQgetvalue(lt.get(), 0, 0);
        }

        // Read "now" in the column's unit ONCE from Postgres (the shared clock,
        // #3715 — never a replica's system_clock), and bind it everywhere below.
        pg::PgResult now_res =
            pg::exec_params(conn, ("SELECT " + q(spec.now_expr)).c_str(), std::vector<std::string>{});
        if (now_res.status() != PGRES_TUPLES_OK || PQntuples(now_res.get()) != 1)
            return fail("now read", now_res, {});
        const std::int64_t now_unit = to_i64(PQgetvalue(now_res.get(), 0, 0));
        // A backward clock skew SMALLER than big_step_floor is deliberately left
        // unflagged: it only pushes `cutoff` further into the past, so this pass
        // deletes FEWER rows, never more — self-protecting, not a wipe risk. A
        // backward jump LARGER than the floor is caught by big_step (part 7).
        // NOTE: now_unit stays RAW here — the anchor + big_step below compare it as
        // real elapsed time. Only the CUTOFF is optionally bucket-aligned; aligning
        // the reading itself would make two adjacent buckets read one bucket apart
        // and false-fire Step on every boundary crossing (WS-10 C1).
        std::int64_t cutoff = now_unit - spec.retention_window;
        if (spec.cutoff_align > 0)
            cutoff = (cutoff / spec.cutoff_align) * spec.cutoff_align; // floor to a bucket boundary
        const std::int64_t future_ceiling = now_unit + spec.implausibility_bound;

        // Part 2 — persisted reading.
        pg::PgResult anchor_res = pg::exec_params(
            conn, ("SELECT value FROM " + q(spec.meta_table) + " WHERE key=$1").c_str(),
            std::vector<std::string>{q(spec.anchor_key)});
        if (anchor_res.status() != PGRES_TUPLES_OK)
            return fail("anchor read", anchor_res, spec.meta_table);
        const bool have_anchor = PQntuples(anchor_res.get()) > 0;
        const std::int64_t last_pass_now = have_anchor ? to_i64(PQgetvalue(anchor_res.get(), 0, 0)) : 0;
        // Part 3 — SANITISE the reading. Below the plausible floor (negative /
        // garbage-parsed-to-0) OR ahead-of-now is an anomaly, never a quiet reset
        // (`docs/clock-guarded-retention.md` part 3: "Ahead-of-now, negative, or
        // unparseable is an anomaly, never a quiet reset"). Ahead-of-now means the
        // shared PG clock stepped BACKWARD since the last pass (NTP correction /
        // failover to a lagging standby); it must DECLINE (recorded BadState), not
        // silently re-stamp the anchor to the earlier `now_unit`. This mirrors the
        // reference `AuditStore::cleanup_once` (`*prev < 0 || *prev > pg_now`).
        // Comparison is value-only (no arithmetic), so it is overflow-safe.
        const bool prev_unusable =
            have_anchor && (last_pass_now < spec.min_plausible_reading || last_pass_now > now_unit);
        // What a failed pass on a held lock needs to advance the anchor itself (see after the pass).
        anchor_read = have_anchor;
        seen_now_unit = now_unit;
        seen_anchor = last_pass_now;
        seen_prev_unusable = prev_unusable;

        // Re-anchor BEFORE the probes (rolled back with the whole txn on any
        // later failure) so a decline still advances the comparison point and a
        // poisoned value self-heals — matches the reconciler / audit_store.
        pg::PgResult stamp = pg::exec_params(
            conn,
            ("INSERT INTO " + q(spec.meta_table) +
             " (key, value) VALUES ($1, $2) "
             "ON CONFLICT (key) DO UPDATE SET value=excluded.value")
                .c_str(),
            std::vector<std::string>{q(spec.anchor_key), std::to_string(now_unit)});
        if (stamp.status() != PGRES_COMMAND_OK)
            return fail("anchor stamp", stamp, spec.meta_table);

        // Durable bootstrap-settled marker (part 6 carrier — NOT derived from the
        // anchor, which is stamped every attempt).
        pg::PgResult settled_res = pg::exec_params(
            conn, ("SELECT 1 FROM " + q(spec.meta_table) + " WHERE key=$1").c_str(),
            std::vector<std::string>{q(spec.settled_key)});
        if (settled_res.status() != PGRES_TUPLES_OK)
            return fail("settled read", settled_res, spec.meta_table);
        const bool bootstrap_settled = PQntuples(settled_res.get()) > 0;

        // Part 1 — probe by OUTCOME with EXISTS, NOT COUNT(*) FILTER. The guard
        // only ever asks "any?", and the counting form has no statement-level WHERE
        // so it full-scans the target every pass — the exact anti-pattern
        // `docs/postgres-store-playbook.md` and `audit_store.cpp` reject. EXISTS
        // carries the predicate into the ts index and stops at the first match.
        //   has_expired  = any row older than the cutoff.
        //   has_survivor = any DATABLE (not implausibly-future) row at/after the
        //                  cutoff — bounded by future_ceiling so one forward-skewed
        //                  row cannot veto would_wipe for the store's life.
        // would_wipe = has_expired AND no survivor (every datable row is expired).
        pg::PgResult probe = pg::exec_params(
            conn,
            ("SELECT EXISTS(SELECT 1 FROM " + q(spec.target_table) + " WHERE " + q(spec.ts_column) +
             " < $1::bigint), EXISTS(SELECT 1 FROM " + q(spec.target_table) + " WHERE " +
             q(spec.ts_column) + " >= $1::bigint AND " + q(spec.ts_column) + " <= $2::bigint)")
                .c_str(),
            std::vector<std::string>{std::to_string(cutoff), std::to_string(future_ceiling)});
        if (probe.status() != PGRES_TUPLES_OK || PQntuples(probe.get()) != 1)
            return fail("existence probe", probe, spec.target_table);
        const bool has_expired = std::strcmp(PQgetvalue(probe.get(), 0, 0), "t") == 0;
        const bool has_survivor = std::strcmp(PQgetvalue(probe.get(), 0, 1), "t") == 0;
        const bool would_wipe = has_expired && !has_survivor;

        const audit_retention::Facts facts{
            .has_expired = has_expired,
            .would_wipe = would_wipe,
            .big_step = have_anchor &&
                        audit_retention::moved_at_least(last_pass_now, now_unit, spec.big_step_floor),
            .prev_unusable = prev_unusable,
            // Part 6: Decline surfaces a from-boot missing anchor (with data) as
            // NoAnchor; Proceed never sets it (regenerable data — a decline buys
            // nothing).
            .no_anchor = spec.missing_anchor == MissingAnchorPolicy::Decline && !bootstrap_settled,
        };
        anomaly = audit_retention::classify(facts);
        classified = true;
        const std::string facts_str = serialize_facts(facts);

        pg::PgResult last_facts_res = pg::exec_params(
            conn, ("SELECT value FROM " + q(spec.meta_table) + " WHERE key=$1").c_str(),
            std::vector<std::string>{q(spec.facts_key)});
        if (last_facts_res.status() != PGRES_TUPLES_OK)
            return fail("last-facts read", last_facts_res, spec.meta_table);
        const std::string last_facts =
            PQntuples(last_facts_res.get()) > 0 ? PQgetvalue(last_facts_res.get(), 0, 0) : std::string();

        // Verdict reached — settle the bootstrap marker HERE (every earlier
        // return false rolls back, leaving the trigger armed for the next pass).
        if (!bootstrap_settled) {
            pg::PgResult settle = pg::exec_params(
                conn,
                ("INSERT INTO " + q(spec.meta_table) +
                 " (key, value) VALUES ($1, '1') ON CONFLICT (key) DO NOTHING")
                    .c_str(),
                std::vector<std::string>{q(spec.settled_key)});
            if (settle.status() != PGRES_COMMAND_OK)
                return fail("settle", settle, spec.meta_table);
        }

        if (anomaly != audit_retention::Anomaly::None) {
            // Part 4 — decline once per DISTINCT fact set; an identical repeat
            // drains (paced by the cap) so a legitimately all-expired table
            // still ages out.
            if (facts_str != last_facts) {
                pg::PgResult rec = pg::exec_params(
                    conn,
                    ("INSERT INTO " + q(spec.meta_table) +
                     " (key, value) VALUES ($1, $2) "
                     "ON CONFLICT (key) DO UPDATE SET value=excluded.value")
                        .c_str(),
                    std::vector<std::string>{q(spec.facts_key), facts_str});
                if (rec.status() != PGRES_COMMAND_OK)
                    return fail("anomaly record", rec, spec.meta_table);
                declined = true;
                return true; // commit anchor + settle + anomaly record; delete nothing
            }
            // suppressed repeat — fall through to the capped drain
        } else if (!last_facts.empty()) {
            // A clean pass after an anomaly — clear the fact set so the next
            // genuine anomaly is not read as a repeat of this one.
            pg::PgResult clr = pg::exec_params(
                conn, ("DELETE FROM " + q(spec.meta_table) + " WHERE key=$1").c_str(),
                std::vector<std::string>{q(spec.facts_key)});
            if (clr.status() != PGRES_COMMAND_OK)
                return fail("anomaly clear", clr, spec.meta_table);
        }

        // Optional every-pass repair (spec.every_pass_sql): reached only by a pass that holds
        // the lock and was not declined (the decline above returned), and BEFORE the
        // nothing-expired return so it also runs when nothing is due. Same txn: a failure
        // rolls the whole pass back.
        if (!spec.every_pass_sql.empty()) {
            pg::PgResult ep = pg::exec_params(conn, q(spec.every_pass_sql).c_str(),
                                              std::vector<std::string>{std::to_string(now_unit)});
            if (ep.status() != PGRES_COMMAND_OK)
                return fail("every-pass statement", ep, {});
            every_pass_changed = static_cast<int>(to_i64(PQcmdTuples(ep.get())));
        }

        if (!has_expired)
            return true; // nothing to delete — commit the anchor/settle above

        // Part 5 — cap unconditionally (Postgres has no DELETE ... LIMIT; the
        // ctid-subselect is the standard capped-delete idiom). In update mode the same shape
        // carries an UPDATE ... SET in place of the DELETE; the cap, the cutoff and the statement's
        // place in the pass are the delete's, except that the update-mode subselect also takes
        // FOR UPDATE SKIP LOCKED: a row another transaction holds is skipped this pass and taken
        // on a later one, so a held row cannot stall the pass for the whole lock wait.
        //
        // The delete repeats the age test outside the subselect, so a row that another
        // transaction rewrote while the delete waited for it is judged again on its new version
        // (a replayed request is `pending` again, and its timestamp is then NULL). Without the
        // repeat, a delete planned as a Tid Scan removed such a row on PostgreSQL 16.10 and 17.6
        // and kept it on 16.11, 16.15 and 18.4 (observed). The update statement does not repeat
        // it: its subselect locks the rows it returns, and PostgreSQL's documented READ COMMITTED
        // behaviour tests the subselect's condition again on a row that changed before the lock
        // was granted (no test here covers that case).
        //
        // The repeat is written `(<test>) IS TRUE`, not as the bare comparison, so that it stays
        // a filter on the row and is not taken as an index condition on the outer table: the
        // planner then reaches the outer rows as it did without the repeat. A NULL timestamp is
        // not due, so such a row is kept.
        const std::string verb =
            update_mode ? "UPDATE " + q(spec.target_table) + " SET " + q(spec.update_set_sql)
                        : "DELETE FROM " + q(spec.target_table);
        const char* const row_lock = update_mode ? " FOR UPDATE SKIP LOCKED" : "";
        const std::string outer_cutoff =
            update_mode ? std::string{} : " AND ((" + q(spec.ts_column) + ") < $1::bigint) IS TRUE";
        pg::PgResult del = pg::exec_params(
            conn,
            (verb + " WHERE ctid IN (SELECT ctid FROM " + q(spec.target_table) + " WHERE " +
             q(spec.ts_column) + " < $1::bigint LIMIT $2::integer" + row_lock + ")" + outer_cutoff +
             " RETURNING 1")
                .c_str(),
            std::vector<std::string>{std::to_string(cutoff), std::to_string(spec.cap_per_pass)});
        if (del.status() != PGRES_TUPLES_OK)
            return fail(update_mode ? "capped update" : "capped delete", del, spec.target_table);
        deleted = PQntuples(del.get());
        // Optional in-transaction hook (spec.after_delete_sql): same txn, same cutoff the
        // delete used. A failure returns false, which rolls the delete back with it.
        if (!spec.after_delete_sql.empty()) {
            pg::PgResult ad = pg::exec_params(conn, q(spec.after_delete_sql).c_str(),
                                              std::vector<std::string>{std::to_string(cutoff)});
            if (ad.status() != PGRES_COMMAND_OK) {
                deleted = 0;
                return fail("after-delete statement", ad, {});
            }
        }
        return true;
    });

    if (!ok) {
        out.error = true;
        out.lock_held = lock_held;
        out.lock_held_stage = lock_held_stage;
        // A pass that failed on a HELD LOCK rolled its anchor stamp back with everything else, so a hold
        // longer than big_step_floor would leave the first pass after the release looking like a clock
        // step and DECLINING. Advance the anchor here instead, in its own short transaction, but only
        // when the reading this pass took is the plausible continuation the pass itself would have
        // stamped: a stored reading that was read and is usable, a step below big_step_floor, and no
        // anomaly decided yet (a pass that classified an anomaly keeps the rollback, so the decision is
        // remade next pass). A failed pass that stamped unconditionally would accept a forward clock
        // jump that no pass committed; this does not, because a jump of big_step_floor or more is never
        // advanced. Best-effort: a hold on the anchor row itself, or on the whole table, makes this
        // fail after its own 1 s bound and the next pass may DECLINE once (a recorded residual,
        // docs/clock-guarded-retention.md). The UPDATE only moves a plain decimal value forward.
        if (lock_held && anchor_read && !seen_prev_unusable &&
            (!classified || anomaly == audit_retention::Anomaly::None) &&
            !audit_retention::moved_at_least(seen_anchor, seen_now_unit, spec.big_step_floor)) {
            const bool advanced = pool.with_txn_for(acquire_timeout, [&](PGconn* conn) -> bool {
                if (pg::exec_params(conn, "SET LOCAL lock_timeout = '1s'", std::vector<std::string>{})
                        .status() != PGRES_COMMAND_OK)
                    return false;
                return pg::exec_params(
                           conn,
                           ("UPDATE " + q(spec.meta_table) +
                            " SET value = $2 WHERE key = $1 AND CASE WHEN value ~ '^[0-9]{1,18}$' "
                            "THEN value::bigint < $2::bigint ELSE false END")
                               .c_str(),
                           std::vector<std::string>{q(spec.anchor_key), std::to_string(seen_now_unit)})
                           .status() == PGRES_COMMAND_OK;
            });
            if (!advanced)
                spdlog::warn("clock_guarded_prune[{}]: could not advance the anchor after the held-lock "
                             "failure (best effort; the next pass may decline once)",
                              spec.store_label);
        }
        return out;
    }
    out.skipped_lock = skipped_lock;
    out.declined = declined;
    out.anomaly = anomaly;
    out.deleted = deleted;
    out.every_pass_changed = every_pass_changed;
    // Logged after the commit so a pass that rolled back never reports a repair it did not make.
    if (every_pass_changed > 0)
        spdlog::warn("clock_guarded_prune[{}]: every-pass statement changed {} row(s)",
                     spec.store_label, every_pass_changed);

    // Outcome visibility (sibling convention: every clock-guarded retention pass
    // surfaces a decline, not just a hard failure). A DECLINE means retention is
    // PAUSED this pass on a possible clock anomaly — the operator-actionable
    // signal, so warn. A lock-skip is routine under >1 replica (debug). A normal
    // drain is info. (Prometheus decline/skip/delete counters are a tracked
    // follow-up, #4095 — until then a sustained decline pages nobody.)
    if (out.skipped_lock)
        spdlog::debug("clock_guarded_prune[{}]: skipped — another replica holds the lock this tick",
                      spec.store_label);
    else if (out.declined)
        spdlog::warn("clock_guarded_prune[{}]: DECLINED (anomaly={}) — retention paused this pass, "
                     "{} 0 (possible clock anomaly)",
                     spec.store_label, static_cast<int>(out.anomaly),
                     update_mode ? "changed" : "deleted");
    else if (out.deleted > 0)
        spdlog::info("clock_guarded_prune[{}]: {} {} row(s)", spec.store_label,
                     update_mode ? "changed" : "deleted", out.deleted);
    return out;
}

} // namespace yuzu::server::pg
