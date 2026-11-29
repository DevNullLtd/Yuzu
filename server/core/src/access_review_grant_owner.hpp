#pragma once

/// @file access_review_grant_owner.hpp
/// Cross-store query owner (ADR-0012 §3) for the Periodic Access Reviews grant spine: every
/// role grant on record, at fleet scope (`rbac_store.principal_roles`) AND at management-group
/// scope (`management_group_store.management_group_roles`, with the group's name), read in ONE
/// statement on ONE lease. A per-store class must never reach into another store's schema, and
/// the read cannot be split without losing its point (#6969): a grant moved between the two
/// tables by a concurrent writer is seen in exactly one place, never in both and never in
/// neither, and a role row and its group name cannot disagree. One statement under READ
/// COMMITTED runs on one snapshot, so no transaction mode has to be remembered.
///
/// Scope of the guarantee: the GRANT SPINE only. The role-permission memo and the roster reads
/// `build_access_review` makes are separate statements, as before: a roster read that is a
/// moment older changes display metadata, never whether a grant appears.
///
/// Valid only while both stores share ONE database (production: every store is built on the
/// single `pg_pool_`, the same stated limit as `RbacAdminAuthorityOwner`). If the schemas were
/// ever on different databases the statement fails with an undefined-table error and the read
/// fails closed; it cannot return a half population.
///
/// No authorization is applied here: the caller's gate (`AccessReview:Read`, global, #2225) is
/// the surface's duty.
///
/// R1, fail closed: a pool acquire that times out, or any statement that does not return
/// tuples, is an `unexpected` error, never a partial or empty list. An EMPTY database is a
/// value (no grants on record), not a fault. Every fault is counted
/// `yuzu_access_review_grant_read_degrade_total{reason}` when a metrics registry is wired and
/// writes one sampled warn line that names no principal, role or group. A group role row with an
/// EMPTY group id is also a read failure (reason `query_error`): it would read as fleet-wide.
///
/// A role row whose group row is missing is KEPT (clause 3: the grant table drives
/// completeness) with `scope_group_found == false` and an empty name, and logs a warn (at most
/// once a minute per group, the id passed through the log sanitiser): it means the foreign key
/// was bypassed. It is not a fault.
///
/// A request past the in-flight budget is refused with reason `concurrency_budget` (see
/// `begin_population_build`), never queued and never served a shortened list.
///
/// Read-only, no state written, idempotent per call.

#include "access_review_inflight.hpp"
#include "access_review_model.hpp" // ScopedGrant (pure; names no store)
#include "refusal_log_throttle.hpp"

#include <expected>
#include <string>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

class AccessReviewGrantOwner {
public:
    /// At most this many access-review populations exist at once on this server process (see
    /// `access_review_inflight.hpp`). Sized from a measurement at 1.02M grant rows: one export in a
    /// process that had already served a smaller run peaked at about 2.9 GB resident, and with
    /// three served and the rest refused the sampled resident peak was 6.2 GB (9.0 GB process
    /// high-water over the whole run; about 5 GB stays resident afterwards).
    /// It is a count of builds, not a memory cap, and response bodies held by the HTTP layer are
    /// outside it. Not an operator setting.
    static constexpr int kDefaultMaxInflight = 3;

    /// The refusal text (defined with the budget, `access_review_inflight.hpp`).
    static constexpr const char* kPopulationBusyMessage = yuzu::server::kPopulationBusyMessage;

    /// `pool` and `metrics` (optional) are borrowed and must outlive this owner.
    explicit AccessReviewGrantOwner(pg::PgPool& pool, yuzu::MetricsRegistry* metrics = nullptr,
                                    int max_inflight = kDefaultMaxInflight);

    AccessReviewGrantOwner(const AccessReviewGrantOwner&) = delete;
    AccessReviewGrantOwner& operator=(const AccessReviewGrantOwner&) = delete;

    /// Every grant, ordered by (principal_type, principal_id, scope_group_id, role_name), fleet
    /// scope (`scope_group_id` empty) first within a principal. The error is a short fixed
    /// reason (`pool acquire timed out` or `query failed`), naming no subject.
    [[nodiscard]] std::expected<std::vector<ScopedGrant>, std::string> read_all_checked() const;

    /// A slot for building ONE population, or `unexpected` when the budget is spent (reason
    /// `concurrency_budget`, counted and sample-logged like every other degrade). The error text
    /// names no subject and is retryable: nothing is built, nothing is truncated.
    [[nodiscard]] std::expected<AccessReviewInflightBudget::Lease, std::string>
    begin_population_build() const;

private:
    [[nodiscard]] std::unexpected<std::string> fault(const char* reason, std::string message) const;

    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_;
    AccessReviewInflightBudget inflight_;
    mutable RefusalLogThrottle log_throttle_;
};

} // namespace yuzu::server
