#pragma once

/// @file management_group_store.hpp
/// Management-group CONFINEMENT hierarchy — group definitions (static +
/// dynamic scope-expression), the parent/child tree, group membership
/// (agents), and group→role assignments. Born on SQLite
/// (`management-groups.db`), migrated to PostgreSQL (ADR-0006/0007/0008/0009/
/// 0012, schema `management_group_store`; migration ADR-0042).
///
/// This is the CONFINEMENT SUBSTRATE — RbacStore's `authorize_list_read`
/// (ADR-0017 World A) and `resolve_perm_groups`/`check_scoped_permission`
/// resolve an operator's visible agent set through this store. A migration
/// defect here is a cross-management-group disclosure (a confinement bypass),
/// so the confinement-feeding reads are DEGRADE-DISTINGUISHABLE (ADR-0042):
/// they return `std::optional`/`std::expected` and yield `nullopt`/`unexpected`
/// on store-not-open / pool-acquire timeout / query error — NEVER a silent
/// empty. RbacStore consumes a degrade as `DenyAll` (fail-closed). The reason a
/// silent empty is unacceptable: a DENY-set read (`get_member_agents_in_subtrees`
/// on the deny groups) degrading to empty denies nothing, so the operator sees
/// MORE than their confinement allows — a fail-OPEN over-disclosure. Reporting
/// the degrade lets the caller fail closed instead.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at
/// construction on a pinned lease, schema-qualifies every runtime statement
/// (`management_group_store.management_groups`). No `sqlite3_changes()` (#1033)
/// — mutators use `RETURNING` / `PQcmdTuples`.
///
/// `migrate_from_sqlite()` retired (#3623, ADR-0042 Update): no production fleet ever ran a
/// pre-Postgres build of this store, so the mandatory backfill it implemented never had real
/// legacy data to protect. `server.cpp` now runs `legacy_sqlite_probe::warn_if_legacy_rows`
/// over `management_groups`/`management_group_members`/`management_group_roles` instead —
/// silent unless real rows are found, never blocks boot.

#include "management_group_types.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

struct GroupRoleAssignment {
    std::string group_id;
    std::string principal_type; // "user", "group", or "engine" (PR 4.2, design §4.1)
    std::string principal_id;
    std::string role_name;
};

class ManagementGroupStore {
public:
    /// Borrows the shared pool and runs the `management_group_store` schema
    /// migration on a pinned lease. `is_open()` is false if the lease was empty
    /// or the migration failed — construction FAIL-CLOSED (ADR-0007/0012 §1):
    /// the server sets `startup_failed_` and refuses to boot rather than serve
    /// a confinement substrate that cannot answer.
    explicit ManagementGroupStore(pg::PgPool& pool);
    ~ManagementGroupStore();

    ManagementGroupStore(const ManagementGroupStore&) = delete;
    ManagementGroupStore& operator=(const ManagementGroupStore&) = delete;
    // Non-movable: borrows PgPool& and owns atomics/probe. Already immovable
    // (deleted copy suppresses implicit moves); explicit to document intent.
    ManagementGroupStore(ManagementGroupStore&&) = delete;
    ManagementGroupStore& operator=(ManagementGroupStore&&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire the Prometheus registry for the read-degrade + backfill counters.
    /// Optional; a null registry makes the counters no-ops.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept { metrics_ = m; }

    // ── Group CRUD (deny-or-benign display class — may stay plain, EXCEPT
    // get_group: see get_group_checked below) ────────────────────────────
    /// The refusals `create_group` makes BEFORE it writes (store not open, empty
    /// name, self-parent, parent not found, degraded parent or ancestor read, depth cap),
    /// with the exact error text `create_group` returns for each. Success means
    /// "would pass those checks now"; nothing is written. `create_group` calls
    /// this itself (one copy of the logic), so a caller that pre-checks and then
    /// calls `create_group` is validated twice by design.
    ///
    /// ADVISORY, not an authorization or a reservation: the check is not atomic
    /// with the later insert (a parent can be deleted or re-parented in
    /// between), so its only use is to refuse BEFORE writing an audit row.
    /// `create_group` remains the authority and may still refuse a group this
    /// accepted; it also has write-time failures (name conflict, pool timeout,
    /// SQL error) this method cannot predict.
    [[nodiscard]] std::expected<void, std::string>
    validate_new_group(const ManagementGroup& group) const;
    std::expected<std::string, std::string> create_group(const ManagementGroup& group);
    /// LEGACY fail-soft: `get_group_checked(id).value_or(std::nullopt)` — a
    /// store-not-open / pool-acquire-timeout / query-error degrade is
    /// INDISTINGUISHABLE from "no such group" (both render as `nullopt`).
    /// The `GET /api/v1/management-groups/{id}` REST route and its MCP twin
    /// `get_management_group` have both moved to `get_group_checked` (fail
    /// closed with a retryable 503/error on a degrade, a flat 404 only on a
    /// genuine not-found). Remaining fail-soft callers: the parent-id check
    /// in `create_group`/`update_group`, the REST `PUT
    /// /api/v1/management-groups/{id}` route, MCP `update_management_group`,
    /// and the root-group bootstrap in ServerImpl. On a degrade each of them
    /// refuses rather than writes (the mutation paths answer 404/400
    /// "group not found" / "parent group not found" — the SAME `nullopt`, so
    /// the operator sees the wrong cause, not an unsafe write; tracked with
    /// the other fail-soft residuals in #4907). Because this wrapper now goes
    /// through `get_group_checked`, every such degrade IS counted on
    /// `yuzu_server_mgmt_group_read_degrade_total` (previously silent).
    /// Prefer `get_group_checked` for any NEW code that needs to tell the two
    /// apart (#1762 shape).
    std::optional<ManagementGroup> get_group(const std::string& id) const;
    /// Degrade-distinguishable twin of `get_group()` (#1762): `nullopt` on a
    /// genuine not-found, `unexpected` on store-not-open / pool-acquire-
    /// timeout / query-error (each bumps
    /// `yuzu_server_mgmt_group_read_degrade_total{reason=...}`, matching
    /// `get_members_checked`/`get_agent_groups` above) so a caller that needs
    /// to tell "the read failed" apart from "the group does not exist" can
    /// fail closed (503/retryable) instead of a flat 404.
    [[nodiscard]] std::expected<std::optional<ManagementGroup>, std::string>
    get_group_checked(const std::string& id) const;
    std::optional<ManagementGroup> find_group_by_name(const std::string& name) const;
    /// LEGACY fail-soft: `list_groups_checked().value_or({})` — a degrade renders as an empty
    /// vector, indistinguishable from "no groups". Prefer `list_groups_checked` for any read that
    /// must tell the two apart.
    std::vector<ManagementGroup> list_groups() const;
    /// Degrade-distinguishable twin of `list_groups()`: `nullopt` on store-not-open /
    /// pool-acquire-timeout / query-error (each bumps
    /// `yuzu_server_mgmt_group_read_degrade_total{reason=...}`), a value is authoritative.
    /// No LIMIT: it materialises the whole group table like the REST twin, bounded by the pool
    /// lease timeout (`kReadTimeout`).
    [[nodiscard]] std::optional<std::vector<ManagementGroup>> list_groups_checked() const;
    std::vector<ManagementGroup> get_children(const std::string& parent_id) const;
    /// Write `group` over the stored row of the same id.
    ///
    /// `expected`, when given, is the row the caller read and built `group` from: the UPDATE then
    /// lands only if the stored name, description, parent, membership type and scope expression
    /// still equal it, and otherwise answers `kMgmtGroupModifiedSinceRead` with nothing written
    /// (a missing row is still "group not found"). Without it the write is last-writer-wins. The
    /// REST PUT and the MCP `update_management_group` tool read, merge and write, so a concurrent
    /// partial update of the same group silently reverted the other change (#8952 B-up-2); both
    /// pass `expected`. `updated_at` is not compared: it has one-second resolution.
    std::expected<void, std::string> update_group(const ManagementGroup& group,
                                                  const ManagementGroup* expected = nullptr);
    std::expected<void, std::string> delete_group(const std::string& id);

    /// Most passes the delete's subtree lock statement may take before the delete is refused.
    static constexpr int kMaxSubtreeLockPasses = 4;

    // ── Timeouts for the membership-delete transactions (`delete_agent`, `remove_member`) ──
    /// `lock_timeout` ends ONE lock wait; `statement_timeout` ends one statement, waits included.
    /// A statement can wait in two stages, so some waits end as 57014 before 55P03. These are
    /// server-side bounds on an established, responsive connection: about 6 s of statement time
    /// for `delete_agent` (lock statement + DELETE), 3 s for `remove_member`. They are NOT a
    /// bound on the worker: add the lease wait (`kWriteTimeout` 4 s; a connect started just
    /// inside that deadline can run to the pool's 10 s connect timeout) and the BEGIN,
    /// `set_config` and COMMIT round trips, which no statement timeout covers. Postgres 16 is the
    /// floor, so `transaction_timeout` is not available. Before this change the same paths could
    /// wait the pool's 30 s per statement. Both are set per transaction with `set_config(...,
    /// true)`, so they reset at COMMIT or ROLLBACK and never leak to the pooled connection, and
    /// they REPLACE a DSN or pool value for these transactions (the idle-in-transaction bound
    /// below keeps a lower non-zero one). The group delete's own lock waits are unchanged (they
    /// wait the pool default).
    static constexpr std::chrono::milliseconds kMemberLockTimeout{2000};
    static constexpr std::chrono::milliseconds kMemberStatementTimeout{3000};
    /// The idle-in-transaction bound of the same transactions (also transaction-local): a
    /// holder that stops sending statements (a vanished client mid-transaction) is cut after
    /// this long, so a zombie backend cannot hold `FOR KEY SHARE` on the agent's groups and block
    /// a group delete indefinitely. A lock WAIT is not idle time. A lower non-zero value already
    /// in force (an operator's DSN or role setting) is KEPT, never raised. The server terminates
    /// the connection when it fires; the store usually reports reason `other` (a cut first met at
    /// the COMMIT reads as `commit_unconfirmed`).
    static constexpr std::chrono::milliseconds kMemberIdleInTxnTimeout{15000};

    /// The closed `reason` set of `yuzu_server_mgmt_group_member_write_fault_total` (pre-seeded
    /// in `server.cpp`). `lock_timeout` is SQLSTATE 55P03, `deadlock` 40P01, `query_canceled`
    /// 57014 (a statement timeout OR an operator cancel), `other` any other SQLSTATE or none (a
    /// lost connection), `no_connection` a transaction that never began (no lease within
    /// `kWriteTimeout`, or BEGIN failed), `commit_unconfirmed` a COMMIT that was not
    /// acknowledged after every statement succeeded (the delete may have landed).
    static constexpr std::array<std::string_view, 6> kMemberFaultReasons = {
        "lock_timeout", "deadlock", "query_canceled", "other", "no_connection",
        "commit_unconfirmed"};
    /// The closed `method` set of the same metric.
    static constexpr std::array<std::string_view, 2> kMemberWriteMethods = {"delete_agent",
                                                                            "remove_member"};

    /// TEST-ONLY: replace the three bounds above on this instance (atomics, so a call racing a
    /// request is defined). No production code calls it.
    void set_member_timeouts_for_test(
        std::chrono::milliseconds lock, std::chrono::milliseconds statement,
        std::chrono::milliseconds idle = kMemberIdleInTxnTimeout) noexcept {
        member_lock_timeout_ms_.store(lock.count());
        member_statement_timeout_ms_.store(statement.count());
        member_idle_timeout_ms_.store(idle.count());
    }

    /// How a `delete_group_recording_grants` whose transaction reached COMMIT ended.
    enum class DeleteOutcome {
        /// The group is deleted and the grants below are what the cascade removed: COMMIT was
        /// acknowledged, or was not and the database said the transaction COMMITTED
        /// (`pg_xact_status`) and a checked read found the group gone.
        kCommitted,
        /// COMMIT was not acknowledged and the database says the transaction ABORTED
        /// (`pg_xact_status`): nothing was deleted, definitively.
        kRolledBack,
        /// COMMIT was not acknowledged and the answer does not confirm the delete (the status was
        /// unavailable, in progress or NULL, with no read of the group; or it was "committed" and
        /// the group is still there or unreadable): the group may be deleted, now or later.
        /// `grants` and `total` are what the transaction read. Also the default value.
        kUnknown,
    };

    /// What `delete_group_recording_grants` removed beyond the group row itself.
    struct DeletedGroupGrants {
        /// The role grants held on the deleted group and on every group below it, ordered by
        /// (group_id, principal_type, principal_id, role_name), at most the caller's `limit` of
        /// them. Each carries the group it was held on.
        std::vector<GroupRoleAssignment> grants;
        /// How many grants the cascade removed in all (`>= grants.size()`); the difference is
        /// the truncation. Counted in the same statement as the rows, so the two agree.
        std::size_t total{0};
        /// How the transaction ended. A caller MUST check it: `grants` and `total` describe a
        /// delete only for `kCommitted`. It defaults to `kUnknown`, so a return path that forgets
        /// to set it reads as "not confirmed", never as a delete; the acknowledged-COMMIT return
        /// sets `kCommitted` explicitly.
        DeleteOutcome outcome{DeleteOutcome::kUnknown};
    };
    /// `delete_group` that also reports the role grants the cascade removes, read in the SAME
    /// transaction as the delete, so the list is the grants of the groups this transaction
    /// locked and deleted. In one transaction:
    ///  1. Take the transaction id (`pg_current_xact_id`), kept to confirm the outcome later.
    ///  2. Lock the group and every group below it (`SELECT ... FOR UPDATE`, in id order). A
    ///     concurrent `assign_role` insert on a locked group, and a group created or re-parented
    ///     under one, needs `FOR KEY SHARE` on that row for its foreign-key check, which
    ///     conflicts with the lock: it waits, then fails its key check once this delete has
    ///     committed. The role and member foreign keys are checked when the INSERT runs (they
    ///     are not deferrable), so that insert waits at the statement; only the `parent_id`
    ///     key is `DEFERRABLE INITIALLY DEFERRED`, so a group created or re-parented under a
    ///     locked group waits and fails at its own COMMIT.
    ///  3. The lock statement runs again (a fresh snapshot, because under READ COMMITTED a
    ///     statement that waited for a lock does not see a group committed after the statement
    ///     began) until two consecutive passes lock the same set, at most `kMaxSubtreeLockPasses`
    ///     passes; a set that has not settled by then aborts the delete with the fault below.
    ///     What this settles is the set of groups below the group AT THE LAST PASS: a group that
    ///     committed under the subtree before the last pass's snapshot is locked; one that
    ///     commits later has to wait for a locked parent. Rows are locked in id order within a
    ///     pass; a group first seen on a later pass is locked after the rows already held, which
    ///     is not id order, so the ordering `update_group` shares with this function holds for
    ///     the first pass only (a deadlock between the two stays possible, and fail-safe: the
    ///     database aborts one side, which answers the fixed fault).
    ///  4. Read the first `limit` grants of the locked set with their total (one statement),
    ///     delete the group (the foreign keys cascade), commit.
    /// The locks are held for the whole transaction, up to the pool's statement and lock
    /// timeouts when another transaction is slow. A read or the delete that fails, or a lock set
    /// that does not settle, rolls the whole transaction back: NOTHING is deleted and the error
    /// is a store fault (`delete failed: ...`), never "deleted, but the grants are unknown". An
    /// exception thrown inside the transaction rolls it back (RAII) and is reported the same
    /// way. The refusals are those of `delete_group` ("cannot delete root group", "group not
    /// found"). A COMMIT that is not acknowledged is NOT the fault: the value comes back with an
    /// `outcome` resolved by `pg_xact_status` on the transaction id on a fresh lease: "aborted"
    /// is definitive (`kRolledBack`); "committed" is `kCommitted` only when a checked read of the
    /// group also finds it gone (the group present, or the read failing, is `kUnknown`); any
    /// other answer (no id, no connection, the call failed, NULL, in progress) is `kUnknown`
    /// whatever a read would say, because a group that is gone may have been deleted by a
    /// different transaction. A throw while resolving is `kUnknown` too. A transaction id reused
    /// after a failover that lost WAL could still answer "committed" for another transaction;
    /// only the group-present check guards that. `limit` 0 is read as 1. Extend this, never read
    /// the grants in a separate statement before a `delete_group`.
    std::expected<DeletedGroupGrants, std::string>
    delete_group_recording_grants(const std::string& id, std::size_t limit);

    /// How the test hook treats the `pg_xact_status` lookup that resolves an unacknowledged
    /// COMMIT. `kSkip`: do not call it (stands in for "unavailable"). `kBreak`: call it with an
    /// argument the database refuses, so the real failed-call branch runs. `kBreakOnce`: the same,
    /// but for the first attempt only, so the retry that follows a failed attempt runs and
    /// succeeds. `kEmptyXid`: behave as if no transaction id had been captured.
    enum class XactStatusFaultForTest { kNone, kSkip, kBreak, kBreakOnce, kEmptyXid };

    /// TEST-ONLY fault injection into `delete_group_recording_grants` and `update_group` (and,
    /// for `kRollBackAfterDelete`, `kReportUnconfirmedAfterCommit` and `kThrowAfterDelete` only,
    /// into `delete_agent` and `remove_member`: after the delete statement, the transaction is
    /// rolled back, or committed and reported unconfirmed, or a throw is raised), off by
    /// default (`kNone`), so a test can reach outcomes the pool gives no way to produce on
    /// demand. `kRollBackAfterDelete`: do everything, then roll back and report the COMMIT as
    /// not acknowledged (the group is still there, the transaction aborted).
    /// `kReportUnconfirmedAfterCommit`: really commit, then report the COMMIT as not
    /// acknowledged (the group is gone). `kThrowAfterDelete`: throw inside the transaction after
    /// the delete (after the UPDATE, in `update_group`). `kNeverSettle`: report the lock set as
    /// never settling (the delete and the re-parent in `update_group`). `xact_status` changes
    /// the `pg_xact_status` lookup of an unacknowledged delete COMMIT (see
    /// `XactStatusFaultForTest`; `kSkip` stands in for "in progress" and "too old": the outcome
    /// is `kUnknown` and the group is not read). `on_fault`, when set, runs once at the point of the report, BEFORE the
    /// outcome is resolved, so a test can break the lookups; only the delete path invokes it.
    /// The settings are atomics and the hook is guarded by a mutex, so a call racing a request is
    /// defined; no production code calls this
    /// (tests/test_commit_fault_hook_callers_lexical.py pins that).
    enum class CommitFaultForTest {
        kNone,
        kRollBackAfterDelete,
        kReportUnconfirmedAfterCommit,
        kThrowAfterDelete,
        kNeverSettle,
    };
    void set_commit_fault_for_test(CommitFaultForTest fault, std::function<void()> on_fault = {},
                                   XactStatusFaultForTest xact_status =
                                       XactStatusFaultForTest::kNone) {
        {
            std::lock_guard lk{commit_fault_mu_};
            commit_fault_hook_ = std::move(on_fault);
        }
        xact_status_fault_.store(xact_status);
        commit_fault_.store(fault);
    }

    /// TEST-ONLY: run `hook` inside `delete_agent`'s transaction, after the group rows are locked
    /// and before the member rows are deleted, so a test can hold the transaction idle (a
    /// vanished client) past `kMemberIdleInTxnTimeout` and watch the server cut it. A throw is a
    /// fault like any other. Guarded by the same mutex as the commit-fault hook; no production
    /// code calls it.
    void set_member_mid_txn_hook_for_test(std::function<void()> hook) {
        std::lock_guard lk{commit_fault_mu_};
        member_mid_txn_hook_ = std::move(hook);
    }

    // ── Membership ───────────────────────────────────────────────────────
    std::expected<void, std::string> add_member(const std::string& group_id,
                                                const std::string& agent_id);
    /// Idempotent: an absent member is a success. The value is true when a static member row was
    /// removed and false when none matched (an absent member or group, or a dynamic member, which
    /// this call never removes).
    ///
    /// One short transaction under the bounds of `kMemberLockTimeout` and
    /// `kMemberStatementTimeout` (see "Timeouts" above). The value is published only after the
    /// COMMIT is acknowledged. Every fault answers `remove_member failed: <reason>`, where
    /// `<reason>` is one of `kMemberFaultReasons` (the message is a store fault by
    /// `mgmt_group_error_is_store_fault`; the REST route answers 503 on any error from this
    /// call), and is counted on
    /// `yuzu_server_mgmt_group_member_write_fault_total{method="remove_member",reason}`. A
    /// `commit_unconfirmed` fault means the row may or may not be gone: the call is idempotent, so
    /// the caller retries.
    std::expected<bool, std::string> remove_member(const std::string& group_id,
                                                   const std::string& agent_id);
    /// Decommission erasure (#6352, `AgentDecommissionStores::management_group_memberships`):
    /// removes the agent from the groups it belongs to, whatever the `source` (static or dynamic)
    /// and including the root group, unlike `remove_member`, which is one group and
    /// `source = 'static'` only. Returns true iff the COMMIT was acknowledged (zero rows
    /// included, so an unknown id and a re-issued decommission stay idempotent); false on an empty
    /// id, a store that is not open, no connection, any SQL failure (a deadlock or lock timeout
    /// included) or a COMMIT that was not acknowledged, so the cascade records `Failed`, never a
    /// false erasure. A `false` means "not confirmed committed", NOT "nothing was deleted": the
    /// delete is rolled back on every fault except an unacknowledged COMMIT, whose outcome is
    /// unknown (the rows may be gone). The call is idempotent, so the caller retries. It touches
    /// ONLY `management_group_members`: groups, group role assignments, tags and the enrolment
    /// row are untouched, so decommission still does not un-enrol the agent and its next Register
    /// attempts to add the ROOT group back (best effort: Register ignores the result of that
    /// write) and no other.
    ///
    /// POINT-IN-TIME, not a tombstone. `true` means a COMMIT was acknowledged, not that no
    /// membership exists afterwards: `add_member` and `refresh_dynamic_membership` are `INSERT ...
    /// ON CONFLICT DO NOTHING` with no agent-existence check, so an operator add (or a later
    /// refresh of a dynamic group, which no production code calls today; PR-5b / PR-4' own
    /// whether it is removed or kept) can insert the id again after this transaction has
    /// committed, with no race needed.
    ///
    /// Shape: one short transaction under the bounds of `kMemberLockTimeout` and
    /// `kMemberStatementTimeout`. (1) `SELECT ... FOR KEY SHARE` on the group rows the agent
    /// belongs to, ascending by id, in ONE statement. (2) `DELETE` of the agent's member rows in
    /// exactly those groups, `RETURNING group_id`. A group the agent joined after step 1's
    /// snapshot is not in that set and its member row is NOT removed by this call; a member row
    /// added in a locked group before step 2 IS removed.
    ///
    /// LOCK ORDER (what this does and does not guarantee). `delete_agent` takes `FOR KEY SHARE` on
    /// the group rows the agent belongs to, ascending by id, then deletes only the member rows of
    /// those groups. This NARROWS the deadlocks that involve a member row, it does not remove
    /// them: the decommission touches member rows only under groups it holds, and the group
    /// delete's cascade cannot reach a group while that lock is held.
    ///
    /// It does NOT make the pair deadlock-free. Group-row locks are ordered only within one
    /// statement. The cycle is with a GROUP DELETE, whose subtree lock is `FOR UPDATE` and so
    /// conflicts with `FOR KEY SHARE`: `delete_group_recording_grants` repeats its lock statement
    /// (up to `kMaxSubtreeLockPasses`) and keeps earlier locks, so a group that joins the subtree
    /// while a pass waits is locked out of id order, and a decommission holding that group's KEY
    /// SHARE lock while waiting for a higher id forms a cycle. `update_group` locks `FOR NO KEY
    /// UPDATE`, which is compatible with `FOR KEY SHARE` (its one exception, the moved group's own
    /// row when the same update also changes the name, takes `FOR UPDATE`). Postgres aborts one
    /// side (SQLSTATE 40P01) when its `deadlock_timeout` elapses before the lock timeout (2 s for
    /// a member write, 1 s for the settings sweep); with a longer `deadlock_timeout` both sides
    /// can instead surface as `lock_timeout`. Either way both sides report a retryable fault and
    /// leave memberships and groups consistent.
    ///
    /// Also not ordered: the cascade's own member and role row order; `add_member`;
    /// `refresh_dynamic_membership` (no production caller; it takes member rows before the group
    /// row's KEY SHARE, the reverse order).
    ///
    /// Faults are classified from the first failing statement's SQLSTATE (`kMemberFaultReasons`),
    /// logged at warn level with a fixed reason token and counted on
    /// `yuzu_server_mgmt_group_member_write_fault_total{method="delete_agent",reason}`. On a
    /// `commit_unconfirmed` fault the ids the transaction removed are logged, labelled
    /// PROVISIONAL (first 50 and the total): they are what the DELETE returned, not a confirmed
    /// erasure.
    ///
    /// `removed_group_ids`, when non-null, is cleared and, on a true return only, filled with the
    /// ids of the groups the agent was removed from, so the caller can record WHICH scopes the
    /// device left (the decommission audit evidence); `removed_count`, when non-null, receives the
    /// number of rows removed (0 on a false return). Both are published only after the COMMIT
    /// was acknowledged. The id list is built inside the transaction, so an out-of-memory
    /// condition while building it rolls the delete back (a false return) instead of leaving a
    /// committed delete with missing evidence; the cascade still compares the two for the
    /// defensive case.
    [[nodiscard]] bool delete_agent(std::string_view agent_id,
                                    std::vector<std::string>* removed_group_ids = nullptr,
                                    std::size_t* removed_count = nullptr);
    /// LEGACY fail-soft: `get_members_checked(group_id).value_or({})` — a
    /// store-not-open / pool-acquire-timeout / query-error degrade renders as
    /// an empty vector, INDISTINGUISHABLE from a genuinely empty group (#1762).
    /// The `GET /api/v1/management-groups/{id}` REST route and its MCP twin
    /// `get_management_group` have both moved to `get_members_checked` (fail
    /// closed with a retryable error on a degrade); the remaining callers on
    /// this legacy wrapper are NOT uniformly render-only — grep before
    /// assuming otherwise:
    ///   - `dashboard_routes.cpp` (the scope-picker fragment) is genuinely
    ///     render-only display.
    ///   - `PolicyEvaluator::resolve_targets` is dispatch-TARGETING: a degrade
    ///     renders as zero members, which under-reaches (fails safe — zero
    ///     compliance-check targets dispatched this tick, never a false
    ///     target set) rather than mis-authorizing anyone.
    /// Four further dispatch-TARGETING call sites remain on this fail-soft
    /// form as KNOWN, DISCLOSED residuals — tracked at #4907 (this comment
    /// does not itself change their behaviour):
    ///   - `dispatch_scope_ladder.hpp`'s `group_members_fn` closure — the
    ///     shared group-dispatch resolver several confined-dispatch call
    ///     sites wire through — under-reaches to zero on a degrade.
    ///   - `command_routes.cpp`'s `/api/command` group-dispatch resolution —
    ///     a degrade reaches nobody, surfacing via the same catch-all
    ///     zero-reach cause every other unreachable-scope case there does
    ///     (routed-concerns.md's "Dispatch zero-reach cause discrimination"
    ///     row), not a distinguishable "store degraded" report.
    ///   - The PreflightRoutes cohort resolver lambda (wired in
    ///     `ServerImpl`'s `PreflightRoutes::register_routes` call, `server.cpp`)
    ///     — a degrade does NOT freeze an empty cohort; `resolve_targets`
    ///     resolves to zero targets, so `preflight_routes.cpp`'s run-start
    ///     handler takes its existing empty-scope branch: it audits
    ///     `preflight.run`/`no_devices`, answers "No visible devices in that
    ///     scope.", and creates NO RUN AT ALL — a genuine store degrade is
    ///     indistinguishable from a genuinely empty/unauthorized scope, and
    ///     the operator must retry (there is no run to self-heal once the
    ///     degrade clears).
    ///   - The Guardian `group:`-scope push resolution in `ServerImpl`
    ///     (`server.cpp`) — a degrade targets NO device for that push; the
    ///     periodic heartbeat reconcile pass repairs the gap on a later tick,
    ///     so this one is bounded-staleness rather than a permanent miss.
    /// Prefer `get_members_checked` for NEW code, especially anything that
    /// would otherwise render a degrade as "0 members" (the #1762 shape) in a
    /// context where under-reach is not the safe default.
    std::vector<ManagementGroupMember> get_members(const std::string& group_id) const;

    /// Degrade-distinguishable twin of `get_members()` (#1762): `nullopt` on
    /// store-not-open / pool-acquire-timeout / query-error (each bumps
    /// `yuzu_server_mgmt_group_read_degrade_total{reason=...}`, matching
    /// `get_agent_groups`/`get_ancestor_ids` below) so a caller that needs to
    /// tell "the read failed" apart from "the group has zero members" can fail
    /// closed instead of rendering the degrade as an empty cohort.
    [[nodiscard]] std::optional<std::vector<ManagementGroupMember>>
    get_members_checked(const std::string& group_id) const;

    /// CONFINEMENT read (ADR-0042): the management groups an agent belongs to.
    /// Feeds `RbacStore::check_scoped_permission`'s reachable-set build. Returns
    /// `nullopt` on store-not-open / pool-acquire timeout / query error so the
    /// caller fails closed (a silent empty would drop the agent's reachable
    /// groups and mis-decide the scoped check).
    [[nodiscard]] std::optional<std::vector<std::string>> get_agent_groups(const std::string& agent_id) const;

    /// Replace dynamic membership for a group (used after scope expression evaluation).
    void refresh_dynamic_membership(const std::string& group_id,
                                    const std::vector<std::string>& matching_agent_ids);

    // ── Hierarchy (CONFINEMENT reads, ADR-0042) ──────────────────────────
    /// Ancestor-ward walk (parent, grandparent, …), bounded recursive CTE with
    /// a depth cap so a corrupt parent cycle TERMINATES (does not spin) and the
    /// outer `DISTINCT` drops phantom cycle IDs. `nullopt` on degrade →
    /// fail-closed at the caller.
    [[nodiscard]] std::optional<std::vector<std::string>> get_ancestor_ids(const std::string& group_id) const;
    /// Descendant-ward walk, same bounded/cycle-safe recursive CTE. `nullopt`
    /// on degrade.
    [[nodiscard]] std::optional<std::vector<std::string>> get_descendant_ids(const std::string& group_id) const;

    // ── Group-scoped role assignments ────────────────────────────────────
    /// Refuses, in this order and before any database access: a closed store; an
    /// `engine` principal (scoped engine grants are not shipped); a role on the
    /// store's deny-list (every seeded built-in role except `Operator` and `Viewer`:
    /// `Administrator`, `PlatformEngineer`, `ApiTokenManager`, `ITServiceOwner`,
    /// `Reviewer`, `ForensicsAnalyst`; matched on the name EXACTLY, byte for byte: a
    /// differently-cased or padded name is an ordinary custom role); then
    /// `RbacStore::validate_assignment`. The deny-list refusal is a fixed message
    /// that never echoes the caller's value and is not a store fault. Every other
    /// role name is stored: this is not the delegation allowlist, so a caller
    /// that restricts which roles it hands out applies its own check first. Rows
    /// already stored are untouched by the refusal and stay removable through
    /// `unassign_role`, which is deliberately unrestricted. They also grant nothing, but a deny
    /// on their role still applies (#7858): see `role_refused_at_group_scope`.
    std::expected<void, std::string> assign_role(const GroupRoleAssignment& assignment);
    /// True when `role_name` is on the deny-list `assign_role` refuses from (exact bytes). A
    /// stored row of such a role GRANTS nothing, but a deny on its role still applies: a caller
    /// that turns `get_assignments_for_principal` rows into permissions asks this before it
    /// counts an allow, and never uses it to drop a deny. Needs no open store.
    [[nodiscard]] static bool role_refused_at_group_scope(std::string_view role_name) noexcept;
    /// Idempotent: a grant that is not held is a success. The value is true when a row was
    /// removed and false when none matched, so a caller can tell a removal from a no-op.
    std::expected<bool, std::string> unassign_role(const std::string& group_id,
                                                   const std::string& principal_type,
                                                   const std::string& principal_id,
                                                   const std::string& role_name);
    /// LISTING read: every row of the group, INCLUDING a row of a role `assign_role` refuses (one
    /// an earlier build or a direct write left behind). It is never filtered, so such a row stays
    /// visible to the role routes, the access review export and the group delete's audit rows, and
    /// stays removable. A row listed here is not therefore a live grant: such a row grants
    /// nothing, though a deny on its role still applies. Do NOT add the authority filter to this
    /// read.
    /// FAIL-SOFT: a closed store, a pool timeout or a query error all read as an empty list. For
    /// test fixtures only: a production caller outside the store is refused by the lexical test
    /// (`tests/test_group_role_authority_filter_lexical.py`); call `get_group_roles_checked`.
    std::vector<GroupRoleAssignment> get_group_roles(const std::string& group_id) const;
    /// The same LISTING read, FAIL-CLOSED: `unexpected(msg)` on a closed store, a pool-acquire
    /// timeout or a query error, so a degraded store is never presented as "this group has no
    /// roles". A value (possibly empty) is a genuine, fully-read result. Never filtered.
    [[nodiscard]] std::expected<std::vector<GroupRoleAssignment>, std::string>
    get_group_roles_checked(const std::string& group_id) const;

    /// Batched (ADR-0017 INV-10) role assignments applicable to a principal:
    /// every `GroupRoleAssignment` whose principal is the user directly
    /// (`principal_type='user' AND principal_id=user`) OR one of the user's
    /// RBAC groups (`principal_type='group' AND principal_id IN rbac_groups`).
    /// NOT filtered (#7858): a row whose role `assign_role` refuses at group scope (a built-in
    /// role other than `Operator` and `Viewer`) IS returned, because a deny on its role still
    /// applies. The row grants nothing: it is the one input of the scoped resolver
    /// (`RbacStore::resolve_perm_groups`), which skips its allow by asking
    /// `role_refused_at_group_scope`. A new caller must do the same before it treats a row as an
    /// allow (the lexical test refuses an unclassified caller). Fail-closed (ADR-0017 INV-1/INV-5):
    /// `unexpected(msg)` on a closed store, pool-acquire timeout, or a query error, so a read
    /// failure denies rather than silently narrowing to nothing — which, for a principal carrying a
    /// DENY assignment, would fail OPEN (an unseen deny → an un-suppressed
    /// agent). A value (possibly empty) is a genuine, fully-read result.
    [[nodiscard]] std::expected<std::vector<GroupRoleAssignment>, std::string>
    get_assignments_for_principal(const std::string& user,
                                  const std::vector<std::string>& rbac_groups) const;

    /// Distinct member agent_ids of `seed_groups` AND every descendant group,
    /// resolved in ONE recursive-CTE query (ADR-0017 INV-4 descendant-ward,
    /// INV-10 batched). A role grant on a group applies downward to its
    /// descendants, so the visible/denied agent set for a set of perm-holding
    /// groups is the union of their subtrees' members. Fail-closed
    /// (INV-1/INV-5): `unexpected(msg)` on any failure, so a partial walk can
    /// never under-compute a DENY set (which would over-disclose). Empty
    /// `seed_groups` yields an empty result without a query.
    [[nodiscard]] std::expected<std::vector<std::string>, std::string>
    get_member_agents_in_subtrees(const std::vector<std::string>& seed_groups) const;

    /// Which agents can a user see based on group-scoped role assignments?
    /// CONFINEMENT read (ADR-0042): `nullopt` on degrade → the caller shows no
    /// agents (fail-closed).
    ///
    /// AUTHORITY read (#7858): a row whose role `assign_role` refuses at group scope (a built-in
    /// role other than `Operator` and `Viewer`) gives its holder NO visibility here; only rows of
    /// other roles count. This read is allow-only, so filtering it drops no deny. An
    /// engaged-and-empty answer is a genuine "sees nothing", distinct from `nullopt`.
    ///
    /// PRECONDITION: the caller must have already authenticated the session.
    /// When RBAC enforcement is globally DISABLED (probe reports off), returns
    /// the full enrolled set for ANY username (#1453 — the legacy-admin
    /// superuser posture). When the probe is UNSET or reports RBAC ENABLED, the
    /// exact role-scoped semantics are preserved (the fallback can never widen
    /// visibility while RBAC is on).
    [[nodiscard]] std::optional<std::vector<std::string>> get_visible_agents(const std::string& username) const;

    /// Inject a predicate reporting whether RBAC enforcement is globally
    /// enabled, wired once at startup. If never set, `get_visible_agents` fails
    /// CLOSED — role-scoped inner join only.
    void set_rbac_enabled_probe(std::function<bool()> probe);

    // ── Counting (for metrics / UI — benign display class) ────────────────
    size_t count_groups() const;
    size_t count_all_members() const;
    size_t count_members(const std::string& group_id) const;
    /// `count_members` that tells a failed read from an empty group: `nullopt` on store-not-open
    /// / pool timeout / query error (counted on the read-degrade metric), a value is
    /// authoritative. One `COUNT(*)`, so it never materialises the member list.
    [[nodiscard]] std::optional<std::size_t> count_members_checked(const std::string& group_id) const;
    /// Member count per group in ONE `GROUP BY` read (replaces N `count_members` round trips).
    /// `nullopt` on store-not-open / pool timeout / query error (counted on the read-degrade
    /// metric); a value is authoritative and a group absent from the map has zero members.
    /// Materialising and unlimited like `list_groups_checked`, bounded by the lease timeout.
    [[nodiscard]] std::optional<std::unordered_map<std::string, std::size_t>>
    count_members_by_group_checked() const;

    /// Well-known root group ID.
    static constexpr const char* kRootGroupId = "000000000000";

private:
    pg::PgPool& pool_;
    bool open_{false};
    yuzu::MetricsRegistry* metrics_{nullptr};
    // Reports whether RBAC enforcement is globally enabled (see
    // set_rbac_enabled_probe). Set once at startup before any request.
    std::function<bool()> rbac_enabled_probe_;
    // Test-only commit fault for delete_group_recording_grants; kNone in production.
    std::atomic<CommitFaultForTest> commit_fault_{CommitFaultForTest::kNone};
    std::atomic<XactStatusFaultForTest> xact_status_fault_{XactStatusFaultForTest::kNone};
    std::mutex commit_fault_mu_;
    std::function<void()> commit_fault_hook_; // guarded by commit_fault_mu_
    std::function<void()> member_mid_txn_hook_; // guarded by commit_fault_mu_
    // The membership-delete bounds in effect, milliseconds (kMember* in production).
    std::atomic<std::int64_t> member_lock_timeout_ms_{kMemberLockTimeout.count()};
    std::atomic<std::int64_t> member_statement_timeout_ms_{kMemberStatementTimeout.count()};
    std::atomic<std::int64_t> member_idle_timeout_ms_{kMemberIdleInTxnTimeout.count()};

    /// How an unacknowledged COMMIT of the delete transaction `xact_id` for group `id` ended.
    DeleteOutcome resolve_unconfirmed_delete(const std::string& id, const std::string& xact_id);
    /// The resolution itself; `resolve_unconfirmed_delete` counts its result.
    DeleteOutcome resolve_unconfirmed_delete_uncounted(const std::string& id,
                                                       const std::string& xact_id);

    std::string generate_id() const;
    // Full enrolled set: every agent that is a member of any management group.
    // CONFINEMENT read — `nullopt` on degrade (propagated by get_visible_agents).
    std::optional<std::vector<std::string>> all_member_agents() const;
};

} // namespace yuzu::server
