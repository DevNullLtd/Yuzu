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
#include <cstdlib>
#include <exception>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::server {

namespace {

// Schema-qualified: this owner is the one place that names both stores' tables. The test
// `test_collection_settings_orphan_owner.cpp` runs both real stores' migrations in one database
// and reaps through these names, which pins them against the stores' own DDL.

// General pass. Parameters: $1 root group id, $2 strong guard (boolean text), $3 history arm
// (boolean text), $4 cap in groups. Every CTE is MATERIALIZED so the candidate list, the picked
// set and the locked set are each computed once, in order. `cand` carries ONE cap for both
// tables (cap + 1 rows, so `capped` is exact); `locked` takes the settings rows of the picked
// groups ascending with SKIP LOCKED; `final` keeps a picked group whose settings row was locked
// by this statement or does not exist (a history-only orphan) and drops one whose row another
// transaction holds, so that group's history is kept with its settings.
constexpr const char* kSweepSql =
    "WITH guard AS MATERIALIZED ("
    " SELECT 1 FROM management_group_store.management_groups r WHERE r.id = $1"
    "  AND (NOT $2::boolean OR EXISTS ("
    "   SELECT 1 FROM management_group_store.management_groups n WHERE n.id <> $1))),"
    " cand AS MATERIALIZED ("
    " SELECT c.group_id FROM ("
    "  SELECT group_id FROM software_collection_settings_store.settings"
    "  UNION SELECT group_id FROM software_collection_settings_store.settings_history"
    "   WHERE $3::boolean) c"
    "  WHERE EXISTS (SELECT 1 FROM guard)"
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
    " (SELECT count(*) FROM del_h) AS history_rows";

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
                                   bool targeted) const noexcept {
    PassResult out; // outcome starts as kFailed
    // Written from INSIDE the transaction callback so the failing statement's own result is alive
    // when its SQLSTATE is read.
    bool entered = false;
    bool body_done = false;
    std::string sqlstate = "-";
    std::string error_text;
    PassResult staged;
    try {
        bool committed = pool_.with_txn_for(kAcquireTimeout, [&](PGconn* c) -> bool {
            entered = true;
            pg::PgResult cfg = pg::exec_params(
                c,
                "SELECT set_config('lock_timeout', $1, true), "
                "set_config('statement_timeout', $2, true)",
                std::vector<std::string>{std::to_string(lock_timeout_.count()) + "ms",
                                         std::to_string(statement_timeout_.count()) + "ms"});
            if (cfg.status() != PGRES_TUPLES_OK) {
                sqlstate = sqlstate_token(cfg.get());
                error_text = PQerrorMessage(c);
                return false;
            }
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
                staged.outcome = guard_ok ? Outcome::kOk : Outcome::kGuardDeclined;
            } else {
                const bool guard_ok = cell_true(res, 0);
                const bool capped = cell_true(res, 1);
                staged.groups = cell_i64(res, 2);
                staged.skipped_locked = cell_i64(res, 3);
                staged.settings_rows = cell_i64(res, 4);
                staged.history_rows = cell_i64(res, 5);
                staged.outcome = !guard_ok ? Outcome::kGuardDeclined
                                           : (capped ? Outcome::kCapped : Outcome::kOk);
            }
            body_done = true; // last: every statement succeeded, the callback asks to commit
            return true;
        });
        if (committed && report_unconfirmed_for_test_)
            committed = false; // test-only: the rows ARE gone; report the acknowledgement as lost
        if (committed) {
            out = staged;
        } else {
            out = PassResult{};
        }
    } catch (const std::exception& e) {
        out = PassResult{};
        error_text = e.what();
    } catch (...) {
        out = PassResult{};
        error_text = "unknown exception";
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
        } else if (out.outcome == Outcome::kGuardDeclined) {
            // At boot the root group has just been ensured, so a decline there means only the
            // root exists (a fresh or small deployment): normal, info. On the request path a
            // missing root row is a real fault: warn.
            const auto level = trigger == Trigger::kBoot ? spdlog::level::info : spdlog::level::warn;
            spdlog::log(level,
                        "CollectionSettingsOrphanOwner: {} pass declined by the guard (the root "
                        "group is missing or, at boot, no non-root group exists); nothing was "
                        "reaped",
                        trigger_label(trigger));
        } else if (out.groups > 0 || out.skipped_locked > 0) {
            spdlog::info("CollectionSettingsOrphanOwner: {} pass reaped groups={} settings_rows={} "
                         "history_rows={} skipped_locked={}{}",
                         trigger_label(trigger), out.groups, out.settings_rows, out.history_rows,
                         out.skipped_locked, out.outcome == Outcome::kCapped ? " (capped)" : "");
        }
    } catch (...) {
    }
    publish(trigger, out);
    return out;
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::sweep_pass(Trigger trigger, Guard guard, bool history_arm,
                                          int cap) const noexcept {
    try {
        return run(trigger, kSweepSql,
                   std::vector<std::string>{ManagementGroupStore::kRootGroupId,
                                            guard == Guard::kRootAndNonRoot ? "true" : "false",
                                            history_arm ? "true" : "false",
                                            std::to_string(std::max(cap, 1))},
                   /*targeted=*/false);
    } catch (...) {
        return PassResult{};
    }
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::sweep_at_boot() const noexcept {
    PassResult total;
    for (int pass = 0; pass < kBootMaxPasses; ++pass) {
        const PassResult r = sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot,
                                        /*history_arm=*/true, kPassCapGroups);
        total.outcome = r.outcome;
        total.groups += r.groups;
        total.settings_rows += r.settings_rows;
        total.history_rows += r.history_rows;
        total.skipped_locked += r.skipped_locked;
        if (r.outcome != Outcome::kCapped)
            break;
    }
    return total;
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::sweep_after_group_delete() const noexcept {
    return sweep_pass(Trigger::kGroupDelete, Guard::kRootExists, /*history_arm=*/false,
                      kPassCapGroups);
}

CollectionSettingsOrphanOwner::PassResult
CollectionSettingsOrphanOwner::reap_group(const std::string& group_id) const noexcept {
    try {
        if (group_id.empty())
            return PassResult{.outcome = Outcome::kOk};
        return run(Trigger::kPutRecheck, kTargetedSql,
                   std::vector<std::string>{ManagementGroupStore::kRootGroupId, group_id},
                   /*targeted=*/true);
    } catch (...) {
        return PassResult{};
    }
}

} // namespace yuzu::server
