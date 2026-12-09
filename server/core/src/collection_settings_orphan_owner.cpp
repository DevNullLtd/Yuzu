#include "collection_settings_orphan_owner.hpp"

#include "management_group_store.hpp" // kRootGroupId only
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::server {

namespace {

// Schema-qualified: this owner is the one place that names both stores' tables. The test
// `test_collection_settings_orphan_owner.cpp` runs both real stores' migrations in one database
// and reaps through these names, which pins them against the stores' own DDL.

// General pass. Parameters: $1 root group id, $2 strong guard (boolean text), $3 history arm
// (boolean text), $4 cap in groups, $5 would-wipe check (boolean text), $6 the would-wipe floor
// (kWouldWipeMinOrphans), $7 the would-wipe fraction (kWouldWipeMaxFraction), $8 the minimum age in
// seconds of a live group's settings row for it to count (kWouldWipeLiveMinAgeSeconds); the numbers
// come from the header's constants, never from literals here, so there is ONE definition of them.
// Every CTE is MATERIALIZED so the candidate list, the picked set and the locked set are each
// computed once, in order. `u` is the pass's universe, read ONCE: the distinct group ids of the
// settings table plus, when the history arm $3 is on, of the history table, each with `aged` (true
// when the group's settings row is at least $8 seconds old by the database clock `now()`; a group
// with no settings row is never aged). `cand` carries ONE cap for both tables (cap + 1 rows, so
// `capped` is exact); `locked` takes the settings rows of the picked groups ascending with SKIP
// LOCKED; `final` keeps a picked group whose settings row was locked by this statement or does not
// exist (a history-only orphan) and drops one whose row another transaction holds, so that group's
// history is kept with its settings.
// `wipe` is the would-wipe verdict, computed INSIDE this statement over `u`, so the verdict and the
// delete are ONE statement on ONE snapshot (a verdict taken on one snapshot and a delete on another
// is the defect this avoids). `orphans` are the groups of `u` absent from the groups table;
// `total` is the orphans plus the LIVE groups of `u` whose settings row is aged, so a freshly
// created or freshly written live group never dilutes the verdict. `cand` is empty when the verdict
// blocks, so nothing is locked or deleted. The counts and, when blocked, the first 51 orphan ids
// (the caller logs 50 of them) are returned whatever the guard.
constexpr const char* kSweepSql =
    "WITH guard AS MATERIALIZED ("
    " SELECT 1 FROM management_group_store.management_groups r WHERE r.id = $1"
    "  AND (NOT $2::boolean OR EXISTS ("
    "   SELECT 1 FROM management_group_store.management_groups n WHERE n.id <> $1))),"
    " u AS MATERIALIZED ("
    " SELECT x.group_id, bool_or(x.aged) AS aged FROM ("
    "  SELECT s.group_id, (s.updated_at <= EXTRACT(EPOCH FROM now())::bigint - $8::bigint) AS aged"
    "   FROM software_collection_settings_store.settings s"
    "  UNION ALL SELECT h.group_id, false"
    "   FROM software_collection_settings_store.settings_history h WHERE $3::boolean) x"
    "  GROUP BY x.group_id),"
    " wipe AS MATERIALIZED ("
    " SELECT o.orphans, o.orphans + o.aged_live AS total,"
    "  ($5::boolean AND o.orphans >"
    "   greatest($6::bigint, (o.orphans + o.aged_live) * $7::float8)) AS blocked"
    "  FROM (SELECT count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM management_group_store"
    "    .management_groups g WHERE g.id = u.group_id)) AS orphans,"
    "   count(*) FILTER (WHERE u.aged AND EXISTS (SELECT 1 FROM management_group_store"
    "    .management_groups g WHERE g.id = u.group_id)) AS aged_live FROM u) o),"
    " cand AS MATERIALIZED ("
    " SELECT c.group_id FROM u c"
    "  WHERE EXISTS (SELECT 1 FROM guard)"
    "   AND NOT (SELECT blocked FROM wipe)"
    "   AND NOT EXISTS (SELECT 1 FROM management_group_store.management_groups g"
    "                   WHERE g.id = c.group_id)"
    "  ORDER BY c.group_id LIMIT $4::int + 1),"
    " picked AS MATERIALIZED (SELECT group_id FROM cand ORDER BY group_id LIMIT $4::int),"
    " locked AS MATERIALIZED ("
    " SELECT s.group_id FROM software_collection_settings_store.settings s"
    "  WHERE s.group_id IN (SELECT group_id FROM picked)"
    "  ORDER BY s.group_id FOR UPDATE OF s SKIP LOCKED),"
    " final AS MATERIALIZED ("
    " SELECT p.group_id FROM picked p"
    "  WHERE p.group_id IN (SELECT group_id FROM locked)"
    "   OR NOT EXISTS (SELECT 1 FROM software_collection_settings_store.settings s"
    "                  WHERE s.group_id = p.group_id)),"
    " del_s AS ("
    " DELETE FROM software_collection_settings_store.settings"
    "  WHERE group_id IN (SELECT group_id FROM locked) RETURNING 1),"
    " del_h AS ("
    " DELETE FROM software_collection_settings_store.settings_history"
    "  WHERE group_id IN (SELECT group_id FROM final) RETURNING 1) "
    "SELECT EXISTS (SELECT 1 FROM guard) AS guard_ok,"
    " (SELECT count(*) FROM cand) > $4::int AS capped,"
    " (SELECT count(*) FROM final) AS groups_reaped,"
    " (SELECT count(*) FROM picked) - (SELECT count(*) FROM final) AS skipped_locked,"
    " (SELECT count(*) FROM del_s) AS settings_rows,"
    " (SELECT count(*) FROM del_h) AS history_rows,"
    " (SELECT string_agg(f.group_id, chr(31) ORDER BY f.group_id) FROM"
    "  (SELECT group_id FROM final ORDER BY group_id LIMIT 51) f) AS reaped_ids,"
    " (SELECT blocked FROM wipe) AS wipe_blocked,"
    " (SELECT orphans FROM wipe) AS wipe_orphans,"
    " (SELECT total FROM wipe) AS wipe_total,"
    " (SELECT string_agg(w.group_id, chr(31) ORDER BY w.group_id) FROM"
    "  (SELECT p.group_id FROM u p WHERE (SELECT blocked FROM wipe)"
    "    AND NOT EXISTS (SELECT 1 FROM management_group_store.management_groups g"
    "                    WHERE g.id = p.group_id)"
    "   ORDER BY p.group_id LIMIT 51) w) AS wipe_ids";

// Would-wipe count (boot only, first pass only; read-only). Parameters: $1 root group id, $2 strong
// guard (boolean text, the same value the sweep statement receives as its $2), $3 the minimum age
// in seconds of a live group's settings row (the sweep's $8). `guard_ok` is the sweep's own guard
// (the root exists and, under the strong guard, a non-root group exists), so a pass the guard would
// decline is never given a would-wipe verdict. The orphan predicate is the boot sweep's own
// (history arm on): a group id present in the settings or the history table and absent from the
// groups table. `total_groups` is the orphans plus the live groups whose settings row is aged, the
// sweep's own `total` (`now()` is the transaction's start, so this and the sweep statement judge
// ONE cutoff). The first 51 orphan ids come back when there is any orphan; the caller logs them
// only for a decline. Run in the same transaction as the sweep, before it. `run()` decides the
// verdict from THIS snapshot alone: when `guard_ok` is false the sweep statement is not run (it
// would re-evaluate the guard on a second snapshot). The sweep statement carries the same verdict
// itself (`wipe` in `kSweepSql`, on every general pass), so a boot pass whose count said "fine" but
// whose sweep snapshot says "wipe" declines safely: the two checks are the same formula over the
// same universe (history arm on at boot), the second is the one that gates the delete.
constexpr const char* kWouldWipeCountSql =
    "WITH grp AS MATERIALIZED ("
    " SELECT x.group_id, bool_or(x.aged) AS aged FROM ("
    "  SELECT s.group_id, (s.updated_at <= EXTRACT(EPOCH FROM now())::bigint - $3::bigint) AS aged"
    "   FROM software_collection_settings_store.settings s"
    "  UNION ALL SELECT h.group_id, false"
    "   FROM software_collection_settings_store.settings_history h) x GROUP BY x.group_id), "
    "orph AS MATERIALIZED ("
    " SELECT group_id FROM grp WHERE NOT EXISTS (SELECT 1 FROM management_group_store"
    "   .management_groups g WHERE g.id = grp.group_id)) "
    "SELECT EXISTS (SELECT 1 FROM management_group_store.management_groups r WHERE r.id = $1"
    "  AND (NOT $2::boolean OR EXISTS ("
    "   SELECT 1 FROM management_group_store.management_groups n WHERE n.id <> $1)))"
    " AS guard_ok,"
    " (SELECT count(*) FROM orph) AS orphan_groups,"
    " (SELECT count(*) FROM orph) + (SELECT count(*) FROM grp WHERE grp.aged AND EXISTS ("
    "   SELECT 1 FROM management_group_store.management_groups g WHERE g.id = grp.group_id))"
    " AS total_groups,"
    " (SELECT string_agg(f.group_id, chr(31) ORDER BY f.group_id) FROM"
    "  (SELECT group_id FROM orph ORDER BY group_id LIMIT 51) f) AS orphan_ids";

// Targeted statement. Parameters: $1 root group id, $2 the written group id. Root-only guard, no
// cap, no SKIP LOCKED, no separate group read: ONE snapshot taken after the put's COMMIT.
constexpr const char* kTargetedSql =
    "WITH guard AS MATERIALIZED ("
    " SELECT 1 FROM management_group_store.management_groups WHERE id = $1),"
    " gone AS MATERIALIZED ("
    " SELECT 1 WHERE EXISTS (SELECT 1 FROM guard)"
    "  AND NOT EXISTS (SELECT 1 FROM management_group_store.management_groups g WHERE g.id = $2)),"
    " del_s AS ("
    " DELETE FROM software_collection_settings_store.settings"
    "  WHERE group_id = $2 AND EXISTS (SELECT 1 FROM gone) RETURNING 1),"
    " del_h AS ("
    " DELETE FROM software_collection_settings_store.settings_history"
    "  WHERE group_id = $2 AND EXISTS (SELECT 1 FROM gone) RETURNING 1) "
    "SELECT EXISTS (SELECT 1 FROM guard) AS guard_ok,"
    " EXISTS (SELECT 1 FROM gone) AS group_gone,"
    " (SELECT count(*) FROM del_s) AS settings_rows,"
    " (SELECT count(*) FROM del_h) AS history_rows";

constexpr std::string_view trigger_label(CollectionSettingsOrphanOwner::Trigger t) noexcept {
    const auto i = static_cast<std::size_t>(t);
    return i < CollectionSettingsOrphanOwner::kTriggers.size()
               ? CollectionSettingsOrphanOwner::kTriggers[i]
               : std::string_view{"boot"};
}

constexpr std::string_view result_label(CollectionSettingsOrphanOwner::Outcome o) noexcept {
    const auto i = static_cast<std::size_t>(o);
    return i < CollectionSettingsOrphanOwner::kResults.size()
               ? CollectionSettingsOrphanOwner::kResults[i]
               : std::string_view{"failed"};
}

// The index of each enumerator is its position in the closed label arrays.
static_assert(CollectionSettingsOrphanOwner::kTriggers[static_cast<std::size_t>(
                  CollectionSettingsOrphanOwner::Trigger::kPutRecheck)] == "put_recheck");
static_assert(CollectionSettingsOrphanOwner::kResults[static_cast<std::size_t>(
                  CollectionSettingsOrphanOwner::Outcome::kFailed)] == "failed");
static_assert(CollectionSettingsOrphanOwner::kResults[static_cast<std::size_t>(
                  CollectionSettingsOrphanOwner::Outcome::kGuardDeclined)] == "guard_declined");
static_assert(CollectionSettingsOrphanOwner::kResults[static_cast<std::size_t>(
                  CollectionSettingsOrphanOwner::Outcome::kWouldWipe)] == "would_wipe");
static_assert(CollectionSettingsOrphanOwner::kTriggers[static_cast<std::size_t>(
                  CollectionSettingsOrphanOwner::Trigger::kDeleteRetry)] == "delete_retry");

// The label arrays have exactly one entry per enumerator (the last enumerator is the largest).
static_assert(CollectionSettingsOrphanOwner::kResults.size() ==
              static_cast<std::size_t>(CollectionSettingsOrphanOwner::Outcome::kWouldWipe) + 1);
static_assert(CollectionSettingsOrphanOwner::kTriggers.size() ==
              static_cast<std::size_t>(CollectionSettingsOrphanOwner::Trigger::kDeleteRetry) + 1);

// The verdict's boundaries, one line each. The formula is orphans > max(50, total * 0.5) with
// total = orphans + aged live groups, so with these constants it is orphans > 50 AND > aged.
using Owner = CollectionSettingsOrphanOwner;
static_assert(!Owner::would_wipe(50, 50));  // at the floor: reaps
static_assert(Owner::would_wipe(51, 51));   // over the floor, no aged live group: declines
static_assert(Owner::would_wipe(51, 101));  // 51 orphans, 50 aged: declines
static_assert(!Owner::would_wipe(51, 102)); // 51 orphans, 51 aged: reaps
static_assert(Owner::would_wipe(61, 121));  // odd total 121: 61 > 60.5 declines
static_assert(!Owner::would_wipe(60, 121)); // odd total 121: 60 > 60.5 is false
static_assert(!Owner::would_wipe(60, 120)); // exactly half is not more
// The text of the age in the logs says "1 day"; keep it true.
static_assert(Owner::kWouldWipeLiveMinAgeSeconds == 86400);

// Group ids named in a reap log line: the first kLoggedIds, then "and N more".
constexpr std::size_t kLoggedIds = 50;

// Render the ids a sweep statement returned (chr(31)-separated, at most kLoggedIds + 1 of them)
// for a log line, each through log_id_token, followed by "and N more" when `total` is larger.
std::string render_reaped_ids(const std::string& packed, std::int64_t total) {
    std::string out;
    std::size_t shown = 0;
    std::size_t pos = 0;
    while (pos <= packed.size() && shown < kLoggedIds && !packed.empty()) {
        const std::size_t next = packed.find('\x1f', pos);
        const std::string id =
            packed.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
        if (!out.empty())
            out += ',';
        out += ::yuzu::log_id_token(id);
        ++shown;
        if (next == std::string::npos)
            break;
        pos = next + 1;
    }
    if (total > static_cast<std::int64_t>(shown))
        out += " and " + std::to_string(total - static_cast<std::int64_t>(shown)) + " more";
    return out;
}

// A double as text the server parses back to the same value (the would-wipe fraction parameter).
std::string fraction_text(double v) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.17g", v);
    return buf;
}

// The two verdict numbers for a log line: the orphans and the live groups whose settings row is
// at least one day old (`total` is their sum; the SQL compares `updated_at <=` the cutoff, so a
// row exactly a day old counts). The "1 day" is pinned to the constant by a static_assert above.
std::string counts_text(std::int64_t orphans, std::int64_t total) {
    return "orphans " + std::to_string(orphans) +
           ", live groups with settings at least 1 day old " + std::to_string(total - orphans);
}

// " orphan group ids (first N of M): [..]" for a would-wipe decline; each id through log_id_token
// (render_reaped_ids), at most kLoggedIds shown. Empty when the statement returned no ids.
std::string ids_text(const std::string& packed, std::int64_t orphans) {
    if (packed.empty())
        return std::string();
    const std::int64_t shown =
        std::min<std::int64_t>(static_cast<std::int64_t>(kLoggedIds), orphans);
    return "; orphan group ids (first " + std::to_string(shown) + " of " +
           std::to_string(orphans) + "): [" + render_reaped_ids(packed, orphans) + "]";
}

std::int64_t cell_i64(const pg::PgResult& r, int col) {
    const char* v = PQgetvalue(r.get(), 0, col);
    return v == nullptr ? 0 : std::strtoll(v, nullptr, 10);
}

bool cell_true(const pg::PgResult& r, int col) {
    const char* v = PQgetvalue(r.get(), 0, col);
    return v != nullptr && v[0] == 't';
}

// The five-character SQLSTATE, or "-" when none or malformed (it reaches a log line).
std::string sqlstate_token(const PGresult* r) {
    const char* st = r ? PQresultErrorField(r, PG_DIAG_SQLSTATE) : nullptr;
    if (st == nullptr || std::string_view(st).size() != 5)
        return "-";
    for (const char ch : std::string_view(st))
        if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z')))
            return "-";
    return st;
}

} // namespace

CollectionSettingsOrphanOwner::CollectionSettingsOrphanOwner(pg::PgPool& pool,
                                                             yuzu::MetricsRegistry* metrics)
    : pool_(pool), metrics_(metrics) {}

void CollectionSettingsOrphanOwner::publish(Trigger trigger, const PassResult& r) const noexcept {
    if (!metrics_)
        return;
    try {
        metrics_
            ->counter("yuzu_server_collection_settings_orphan_sweep_total",
                      {{"trigger", std::string(trigger_label(trigger))},
                       {"result", std::string(result_label(r.outcome))}})
            .increment();
        if (r.groups > 0)
            metrics_->counter("yuzu_server_collection_settings_orphan_groups_reaped_total")
                .increment(static_cast<double>(r.groups));
    } catch (...) {
    }
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::run(Trigger trigger, const char* sql, std::vector<std::string> params,
                                   bool targeted, bool would_wipe_check) const noexcept {
    PassResult out; // outcome starts as kFailed
    // Written from INSIDE the transaction callback so the failing statement's own result is alive
    // when its SQLSTATE is read.
    bool entered = false;
    bool body_done = false;
    std::string sqlstate = "-";
    std::string error_text;
    std::string reaped_ids; // chr(31)-separated, at most kLoggedIds + 1 (general pass only)
    // Orphan ids of a would-wipe decline, same shape; they reach the log line only, never a result.
    std::string declined_ids;
    PassResult staged;
    try {
        bool committed = pool_.with_txn_for(kAcquireTimeout, [&](PGconn* c) -> bool {
            entered = true;
            pg::PgResult cfg = pg::exec_params(
                c,
                "SELECT set_config('lock_timeout', $1, true), "
                "set_config('statement_timeout', $2, true)",
                std::vector<std::string>{std::to_string(lock_timeout_ms_.load()) + "ms",
                                         std::to_string(statement_timeout_ms_.load()) + "ms"});
            if (cfg.status() != PGRES_TUPLES_OK) {
                sqlstate = sqlstate_token(cfg.get());
                error_text = PQerrorMessage(c);
                return false;
            }
            if (would_wipe_check) {
                // Read-only, same transaction, before any delete (boot's first pass only).
                // params[1] is the sweep statement's strong-guard flag ONLY in the general
                // statement, the one this check is passed for (sweep_pass); in the targeted
                // statement params[1] is a GROUP ID and would_wipe_check is false there, so this
                // block is never reached for a targeted pass. If a future caller reached it with a
                // group id, the `$2::boolean` cast in the count statement fails the statement and
                // the pass is `failed`, never a would-wipe verdict (fail closed).
                pg::PgResult cnt = pg::exec_params(
                    c, kWouldWipeCountSql,
                    std::vector<std::string>{std::string(ManagementGroupStore::kRootGroupId),
                                             params.size() > 1 ? params[1] : "true",
                                             std::to_string(kWouldWipeLiveMinAgeSeconds)});
                if (cnt.status() != PGRES_TUPLES_OK || PQntuples(cnt.get()) != 1) {
                    sqlstate = sqlstate_token(cnt.get());
                    error_text = PQerrorMessage(c);
                    return false;
                }
                const bool guard_ok = cell_true(cnt, 0);
                const std::int64_t orphans = cell_i64(cnt, 1);
                const std::int64_t total = cell_i64(cnt, 2);
                staged.count_known = true;
                staged.count_orphans = orphans;
                staged.count_total = total;
                // A pass the guard declines (no root row, or at boot only the root) is the
                // guard's case (`guard_declined`), never a would-wipe verdict: a root-only
                // deployment holding many orphans stays the normal, unalerted decline (the
                // decline line carries the orphan count). The decision is made ONCE, here, on the
                // count's snapshot: the sweep statement would re-evaluate the guard on a second
                // snapshot, and a non-root group committed in the gap could make the pass run under
                // a different guard verdict than the counts logged here. Nothing was deleted; the
                // read-only transaction commits.
                if (!guard_ok) {
                    staged.outcome = Outcome::kGuardDeclined;
                    body_done = true;
                    return true;
                }
                if (would_wipe(orphans, total)) {
                    staged.outcome = Outcome::kWouldWipe;
                    staged.wipe_orphans = orphans;
                    staged.wipe_total = total;
                    if (!PQgetisnull(cnt.get(), 0, 3))
                        declined_ids = PQgetvalue(cnt.get(), 0, 3);
                    body_done = true; // nothing was deleted; the read-only transaction commits
                    return true;
                }
            }
            sweep_statements_run_.fetch_add(1);
            pg::PgResult res = pg::exec_params(c, sql, params);
            if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
                sqlstate = sqlstate_token(res.get());
                error_text = PQerrorMessage(c);
                return false;
            }
            if (targeted) {
                const bool guard_ok = cell_true(res, 0);
                const bool group_gone = cell_true(res, 1);
                staged.settings_rows = cell_i64(res, 2);
                staged.history_rows = cell_i64(res, 3);
                staged.groups = (group_gone && staged.settings_rows + staged.history_rows > 0) ? 1 : 0;
                if (staged.groups > 0 && params.size() > 1)
                    reaped_ids = params[1];
                staged.outcome = guard_ok ? Outcome::kOk : Outcome::kGuardDeclined;
            } else {
                const bool guard_ok = cell_true(res, 0);
                const bool capped = cell_true(res, 1);
                staged.groups = cell_i64(res, 2);
                staged.skipped_locked = cell_i64(res, 3);
                staged.settings_rows = cell_i64(res, 4);
                staged.history_rows = cell_i64(res, 5);
                if (!PQgetisnull(res.get(), 0, 6))
                    reaped_ids = PQgetvalue(res.get(), 0, 6);
                const bool wipe_blocked = cell_true(res, 7);
                staged.outcome = !guard_ok ? Outcome::kGuardDeclined
                                           : (capped ? Outcome::kCapped : Outcome::kOk);
                // The statement's own would-wipe verdict (same snapshot as its delete). A pass the
                // guard declines is the guard's case, never a would-wipe verdict. When it blocks,
                // the statement deleted nothing (its candidate list was empty).
                if (guard_ok && wipe_blocked) {
                    staged.outcome = Outcome::kWouldWipe;
                    staged.wipe_orphans = cell_i64(res, 8);
                    staged.wipe_total = cell_i64(res, 9);
                    staged.count_known = true;
                    staged.count_orphans = staged.wipe_orphans;
                    staged.count_total = staged.wipe_total;
                    if (!PQgetisnull(res.get(), 0, 10))
                        declined_ids = PQgetvalue(res.get(), 0, 10);
                }
            }
            if (throw_in_txn_for_test_.load())
                throw std::runtime_error("test fault: thrown inside the orphan transaction");
            body_done = true; // last: every statement succeeded, the callback asks to commit
            return true;
        });
        if (committed && report_unconfirmed_for_test_.load())
            committed = false; // test-only: the rows ARE gone; report the acknowledgement as lost
        if (committed) {
            out = staged;
        } else {
            out = PassResult{};
        }
    } catch (const std::exception& e) {
        out = PassResult{};
        // An allocation failure here must not terminate this noexcept function: the text is
        // diagnostic only, so a failed copy leaves it empty.
        try {
            error_text = e.what();
        } catch (...) {
            error_text.clear();
        }
    } catch (...) {
        out = PassResult{};
        try {
            error_text = "unknown exception";
        } catch (...) {
            error_text.clear();
        }
    }

    try {
        if (out.outcome == Outcome::kFailed) {
            const char* reason = !entered ? "no_connection"
                                 : body_done ? "commit_unconfirmed"
                                             : "statement_failed";
            spdlog::warn("CollectionSettingsOrphanOwner: {} pass failed: reason={} sqlstate={}{}",
                         trigger_label(trigger), reason, sqlstate,
                         error_text.empty() ? std::string()
                                            : ": " + ::yuzu::log_key_token(error_text));
        } else if (out.outcome == Outcome::kWouldWipe && trigger == Trigger::kBoot) {
            spdlog::warn("CollectionSettingsOrphanOwner: {} pass DECLINED (would wipe): {}; "
                         "orphans are groups holding collection settings or history that are "
                         "absent from the groups table (threshold: more than {} orphans and more "
                         "than {}% of the orphans plus those live groups); this pass reaped nothing "
                         "(an earlier pass of this start-up may have reaped){}. "
                         "If you did "
                         "not delete this many groups, restore the whole database from one dump "
                         "with the server stopped; do not delete groups or restart repeatedly "
                         "until the groups are verified. If they were deleted on purpose, the "
                         "same rule declines every later start-up and group-delete pass while it "
                         "holds, and each later group delete is declined too",
                         trigger_label(trigger), counts_text(out.wipe_orphans, out.wipe_total),
                         kWouldWipeMinOrphans, static_cast<int>(kWouldWipeMaxFraction * 100.0),
                         ids_text(declined_ids, out.wipe_orphans));
        } else if (out.outcome == Outcome::kWouldWipe) {
            // A request-path pass (a group delete): the text must not tell the operator to restart.
            spdlog::warn("CollectionSettingsOrphanOwner: {} pass DECLINED (would wipe): {}; "
                         "orphans are groups holding collection settings that are absent from the "
                         "groups table (threshold: more than {} orphans and more than {}% of the "
                         "orphans plus those live groups); nothing was deleted{}. If the groups "
                         "table was lost or restored, restore the whole database from one dump "
                         "with the server stopped, and do not delete groups until the groups are "
                         "verified. "
                         "If a very large subtree was deleted on purpose, its settings and "
                         "history are retained while this rule holds, every later group delete "
                         "is declined too, no flag overrides this, and no bulk pass reaps them: "
                         "retry DELETE for one listed group id at a time (irreversible, no "
                         "would-wipe check, no audit row: only for groups you meant to delete)",
                         trigger_label(trigger), counts_text(out.wipe_orphans, out.wipe_total),
                         kWouldWipeMinOrphans, static_cast<int>(kWouldWipeMaxFraction * 100.0),
                         ids_text(declined_ids, out.wipe_orphans));
        } else if (out.outcome == Outcome::kGuardDeclined) {
            // At boot the root group has just been ensured, so a decline there means only the
            // root exists (a fresh or small deployment): normal, info. On the request path a
            // missing root row is a real fault: warn.
            // A boot pass that counted a large orphan set is a lost or restored groups table until
            // proven otherwise: WARN with the count, never the quiet info line.
            const bool boot_lost_table = trigger == Trigger::kBoot && out.count_known &&
                                         out.count_orphans > kWouldWipeMinOrphans;
            const auto level = (trigger == Trigger::kBoot && !boot_lost_table) ? spdlog::level::info
                                                                               : spdlog::level::warn;
            const std::string counts =
                out.count_known ? " (" + counts_text(out.count_orphans, out.count_total) + ")"
                                : std::string();
            spdlog::log(level,
                        "CollectionSettingsOrphanOwner: {} pass declined by the guard (the root "
                        "group is missing or, at boot, no non-root group exists); nothing was "
                        "reaped{}",
                        trigger_label(trigger), counts);
            if (boot_lost_table)
                spdlog::warn("CollectionSettingsOrphanOwner: the groups table has only the root "
                             "group (or no root row) but {} groups' collection settings or history "
                             "exist; if the groups table was lost or restored, restore the whole "
                             "database from one dump with the server stopped; do not delete groups "
                             "until the groups are verified",
                             out.count_orphans);
        } else if (out.groups > 0 || out.skipped_locked > 0) {
            const std::string ids = reaped_ids.empty() ? std::string() : " group_ids=[" +
                                    render_reaped_ids(reaped_ids, out.groups) + "]";
            if (out.groups >= kReapWarnGroups) {
                spdlog::warn("CollectionSettingsOrphanOwner: {} pass reaped {} groups (settings_rows={} "
                             "history_rows={} skipped_locked={}){}{}. If you did not delete this "
                             "many groups, restore the whole database from one dump with the "
                             "server stopped; do not delete groups until the groups are verified",
                             trigger_label(trigger), out.groups, out.settings_rows,
                             out.history_rows, out.skipped_locked,
                             out.outcome == Outcome::kCapped ? " (capped)" : "", ids);
            } else {
                spdlog::info("CollectionSettingsOrphanOwner: {} pass reaped groups={} settings_rows={} "
                             "history_rows={} skipped_locked={}{}{}",
                             trigger_label(trigger), out.groups, out.settings_rows,
                             out.history_rows, out.skipped_locked,
                             out.outcome == Outcome::kCapped ? " (capped)" : "", ids);
            }
        }
    } catch (...) {
    }
    publish(trigger, out);
    return out;
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::sweep_pass(Trigger trigger, Guard guard, bool history_arm, int cap,
                                          bool would_wipe_check) const noexcept {
    try {
        return run(trigger, kSweepSql,
                   std::vector<std::string>{std::string(ManagementGroupStore::kRootGroupId),
                                            guard == Guard::kRootAndNonRoot ? "true" : "false",
                                            history_arm ? "true" : "false",
                                            std::to_string(std::clamp(cap, 1, kMaxCapGroups)),
                                            // $5..$8: the statement's own would-wipe verdict is on
                                            // for EVERY general pass, with the header's numbers.
                                            "true", std::to_string(kWouldWipeMinOrphans),
                                            fraction_text(kWouldWipeMaxFraction),
                                            // $8: the age a live group's settings must reach.
                                            std::to_string(kWouldWipeLiveMinAgeSeconds)},
                   /*targeted=*/false, would_wipe_check);
    } catch (...) {
        return PassResult{};
    }
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::sweep_at_boot() const noexcept {
    PassResult total;
    int passes = 0;
    try {
        spdlog::info("CollectionSettingsOrphanOwner: boot sweep starting (up to {} passes of {} "
                     "groups)",
                     kBootMaxPasses, kPassCapGroups);
    } catch (...) {
    }
    for (int pass = 0; pass < kBootMaxPasses; ++pass) {
        // The read-only would-wipe COUNT (the first-pass verdict and the logged counts) runs on the
        // FIRST pass only. Every pass's sweep statement also carries the same verdict (`wipe` in
        // kSweepSql). A later pass cannot be blocked by THIS SWEEP'S OWN REAPING after pass 0
        // passed: pass 0 passed with orphans o <= max(50, (o + a) / 2) where a is the aged live
        // groups, and reaping r orphans leaves o - r orphans against the same a (reaping removes no
        // live group), so o <= 50 gives o - r <= 50 and 2o <= o + a gives 2(o - r) <= (o - r) + a.
        // That is arithmetic about this loop only: a concurrent writer (a settings write changing
        // which live rows are aged), another replica's delete, or the clock can still make a later
        // pass decline; that is the safe direction (nothing deleted, the boot-failed alert stays
        // lit until a restart passes).
        const PassResult r = sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot,
                                        /*history_arm=*/true, kPassCapGroups,
                                        /*would_wipe_check=*/pass == 0);
        ++passes;
        total.outcome = r.outcome;
        total.groups += r.groups;
        total.settings_rows += r.settings_rows;
        total.history_rows += r.history_rows;
        total.skipped_locked += r.skipped_locked;
        total.wipe_orphans = r.wipe_orphans;
        total.wipe_total = r.wipe_total;
        if (r.count_known) { // only the first pass counts; a later pass must not clear it
            total.count_known = true;
            total.count_orphans = r.count_orphans;
            total.count_total = r.count_total;
        }
        if (r.outcome != Outcome::kCapped)
            break;
    }
    try {
        spdlog::info("CollectionSettingsOrphanOwner: boot sweep finished passes={} groups_reaped={} "
                     "result={}{}",
                     passes, total.groups, result_label(total.outcome),
                     total.count_known ? " (" + counts_text(total.count_orphans,
                                                            total.count_total) + ")"
                                       : std::string());
    } catch (...) {
    }
    return total;
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::sweep_after_group_delete() const noexcept {
    return sweep_pass(Trigger::kGroupDelete, Guard::kRootExists, /*history_arm=*/false,
                      kPassCapGroups);
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::reap_group(const std::string& group_id,
                                          Trigger trigger) const noexcept {
    try {
        if (group_id.empty())
            return PassResult{.outcome = Outcome::kOk};
        return run(trigger, kTargetedSql,
                   std::vector<std::string>{std::string(ManagementGroupStore::kRootGroupId),
                                            group_id},
                   /*targeted=*/true, /*would_wipe_check=*/false);
    } catch (...) {
        return PassResult{};
    }
}

} // namespace yuzu::server
