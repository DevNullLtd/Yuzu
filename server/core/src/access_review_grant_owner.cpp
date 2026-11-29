#include "access_review_grant_owner.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <libpq-fe.h>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>

#include <chrono>
#include <string>
#include <utility>

namespace yuzu::server {

namespace {

// A request-path read: a short bounded acquire, so a saturated pool degrades to a typed failure
// instead of holding a web worker (the bound the RBAC grant read uses).
constexpr std::chrono::milliseconds kAcquireTimeout{2000};

// The same token every sibling read-degrade counter uses for a pool acquire that timed out.
constexpr const char* kReasonPoolTimeout = "pool_acquire_timeout";
constexpr const char* kReasonQueryError = "query_error";
constexpr const char* kReasonConcurrencyBudget = "concurrency_budget";

// ONE statement: both grant tables on one snapshot. Columns: type, id, role, scope id, scope
// name, whether the group row was found, source table ('f' fleet, 'g' group). Fleet rows carry
// '' and found = true. The group table
// is LEFT JOINed so a role row with no group row still appears (clause 3). The ORDER BY puts
// the fleet scope first within a principal. The three table names (two schemas) are hard-coded
// here because this owner is the one place allowed to name both; test B8 pins them against the
// two stores' own reads.
constexpr const char* kReadSql =
    "SELECT pr.principal_type, pr.principal_id, pr.role_name, ''::text AS gid, ''::text AS gname,"
    " true AS gfound, 'f'::text AS src"
    " FROM rbac_store.principal_roles pr "
    "UNION ALL "
    "SELECT r.principal_type, r.principal_id, r.role_name, r.group_id, COALESCE(g.name, ''),"
    " (g.id IS NOT NULL), 'g'::text"
    " FROM management_group_store.management_group_roles r"
    " LEFT JOIN management_group_store.management_groups g ON g.id = r.group_id "
    "ORDER BY 1, 2, 4, 3";

std::string text_at(PGresult* res, int row, int col) {
    const char* s = PQgetvalue(res, row, col);
    return s == nullptr ? std::string{} : std::string(s);
}

} // namespace

AccessReviewGrantOwner::AccessReviewGrantOwner(pg::PgPool& pool, yuzu::MetricsRegistry* metrics,
                                               int max_inflight)
    : pool_(pool), metrics_(metrics), inflight_(max_inflight) {
    // Pre-seed every reason at zero so the series exist before the first fault: an alert on a
    // rate needs a series to compute it from, and "never failed" must read as 0, not absent.
    if (metrics_) {
        for (const char* reason : {kReasonPoolTimeout, kReasonQueryError, kReasonConcurrencyBudget})
            (void)metrics_->counter("yuzu_access_review_grant_read_degrade_total",
                                    {{"reason", reason}});
    }
}

std::unexpected<std::string> AccessReviewGrantOwner::fault(const char* reason,
                                                           std::string message) const {
    if (metrics_)
        metrics_->counter("yuzu_access_review_grant_read_degrade_total", {{"reason", reason}})
            .increment();
    // The counter is the continuous signal; the log is a sampled breadcrumb. The text names no
    // principal, role or group.
    if (log_throttle_.should_warn(reason))
        spdlog::warn("AccessReviewGrantOwner: read degraded: {}", reason);
    else
        spdlog::debug("AccessReviewGrantOwner: read degraded: {}", reason);
    return std::unexpected(std::move(message));
}

std::expected<AccessReviewInflightBudget::Lease, std::string>
AccessReviewGrantOwner::begin_population_build() const {
    auto lease = inflight_.try_acquire();
    if (!lease)
        return fault(kReasonConcurrencyBudget, kPopulationBusyMessage);
    return std::move(*lease);
}

std::expected<std::vector<ScopedGrant>, std::string>
AccessReviewGrantOwner::read_all_checked() const {
    auto lease = pool_.try_acquire_for(kAcquireTimeout);
    if (!lease)
        return fault(kReasonPoolTimeout, "pool acquire timed out");

    pg::PgResult r = pg::exec_params(lease.get(), kReadSql, std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK) {
        // The caller gets the fixed text; the cause stays in the server log, where an operator can
        // tell a missing table (42P01) from a dead connection (08xxx) or a cancelled statement
        // (57014). Its own throttle key, so the shared transient breadcrumb in fault() is not
        // starved. The libpq text is bounded and neutralised by log_key_token (CWE-117).
        if (log_throttle_.should_warn("query_error_detail")) {
            const char* sqlstate = PQresultErrorField(r.get(), PG_DIAG_SQLSTATE);
            spdlog::warn("AccessReviewGrantOwner: grant read failed (sqlstate={}): {}",
                         sqlstate ? sqlstate : "?",
                         yuzu::log_key_token(PQerrorMessage(lease.get())));
        }
        return fault(kReasonQueryError, "query failed");
    }

    std::vector<ScopedGrant> out;
    const int n = PQntuples(r.get());
    out.reserve(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        ScopedGrant g;
        g.principal_type = text_at(r.get(), i, 0);
        g.principal_id = text_at(r.get(), i, 1);
        g.role_name = text_at(r.get(), i, 2);
        g.scope_group_id = text_at(r.get(), i, 3);
        g.scope_group_name = text_at(r.get(), i, 4);
        const char* found = PQgetvalue(r.get(), i, 5);
        g.scope_group_found = found != nullptr && found[0] == 't';
        const char* src = PQgetvalue(r.get(), i, 6);
        // A group role row with an EMPTY group id would read as a fleet-wide grant (the empty
        // scope) and collide with the fleet row on the frozen key. The foreign key forbids it
        // (no group has an empty id), so it means the key was bypassed: refuse the whole read,
        // never list it as fleet-wide and never drop it.
        if ((src == nullptr || src[0] == 'g') && g.scope_group_id.empty()) {
            // A permanent data fault, not a transient one: name it in the log (its own throttle
            // key, never the shared transient one) so an operator can find and correct the row.
            if (log_throttle_.should_warn("empty_group_id"))
                spdlog::warn("AccessReviewGrantOwner: a management_group_roles row has an empty "
                             "group id (principal_type='{}', principal_id='{}', role='{}'); the "
                             "read is refused until the row is corrected",
                             yuzu::log_id_token(g.principal_type), yuzu::log_id_token(g.principal_id),
                             yuzu::log_id_token(g.role_name));
            return fault(kReasonQueryError, "invalid grant row");
        }
        if (!g.scope_group_found) {
            // The foreign key forbids this; it means it was bypassed. Kept (clause 3), logged at
            // most once a minute per group.
            // The id is a caller-chosen string (create_group accepts one), so it is logged
            // through the shared sanitiser, never raw (CWE-117).
            const std::string id_for_log = yuzu::log_id_token(g.scope_group_id);
            if (log_throttle_.should_warn("group_not_found:" + id_for_log))
                spdlog::warn("AccessReviewGrantOwner: a group role row names group '{}' that has no "
                             "group row; kept in the population with an empty name",
                             id_for_log);
        }
        out.push_back(std::move(g));
    }
    return out;
}

} // namespace yuzu::server
