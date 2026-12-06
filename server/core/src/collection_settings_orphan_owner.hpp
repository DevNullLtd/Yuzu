#pragma once

/// @file collection_settings_orphan_owner.hpp
/// Cross-store query owner (ADR-0012 s3) that reaps the collection settings and the settings
/// history of a management group that no longer exists (#7274). It READS
/// `management_group_store.management_groups` and DELETES from
/// `software_collection_settings_store.settings` and `.settings_history`; neither per-store class
/// may name the other's schema, and a cross-schema foreign key is banned (ADR-0024 D4), so a
/// deleted group leaves its settings row and up to `SoftwareCollectionSettingsStore::kHistoryKeep`
/// history rows (which carry the writing user's name) until this owner removes them. It reads no
/// `auth` or `rbac_store` table. Valid only while both stores share ONE database (production: the
/// single `pg_pool_`, the stated limit of `AccessReviewGrantOwner` and `RbacAdminAuthorityOwner`);
/// on two databases a statement fails with an undefined-table error and reaps nothing.
///
/// No authorization is applied here and none is needed: nothing is read for a caller, and the
/// rows removed belong to a group that is already gone. Triggers are the callers' (three, below).
///
/// ONE TRANSACTION PER CALL, ONE STATEMENT inside it, preceded only by the transaction-local
/// `set_config('lock_timeout')` / `set_config('statement_timeout')` (1000 ms and 5000 ms, reset at
/// COMMIT or ROLLBACK, so nothing leaks to the pooled connection). One statement means one
/// READ COMMITTED snapshot: the group table, the settings table and the history table are read
/// together, never in two snapshots that could disagree.
///
/// LOCK ORDER (a change that inverts it can deadlock; RBAC's lifecycle batch inherits this
/// paragraph): this owner takes NO lock in `management_group_store` (the group table is read
/// under the statement snapshot, never `FOR ...`), so it cannot join a cycle with a group delete,
/// a group update or a membership delete. In the general pass the settings rows of the picked
/// groups are locked first, ascending by group id, `FOR UPDATE ... SKIP LOCKED`; a row another
/// transaction holds is SKIPPED (counted, `skipped_locked`), never waited on, and its history is
/// kept with it. The history DELETE then touches rows of the same groups. Postgres does not
/// specify the order of the two sibling DELETEs of one statement, and nothing relies on it. The
/// targeted statement (`reap_group`) has no `SKIP LOCKED` and waits up to the 1000 ms
/// `lock_timeout` for a sweep or a writer holding the row, then finds the row gone. A put of the
/// same group takes the settings row first and inserts or trims history after it; because the
/// targeted statement's two DELETEs are unordered, a deadlock with that put is possible in
/// principle. It would be detected and aborted by Postgres, the cleanup would log and count
/// `failed`, and the next restart sweeps what is left. That interleaving was not provoked.
///
/// GUARD (the would-wipe check; the sweep has NO wall-clock cutoff, so the retention clock guard
/// does not apply, see docs/clock-guarded-retention.md "Recorded dispositions"). Every pass
/// first requires the root group to exist: the root can never be deleted, so a groups table with
/// no root is a degraded or lost read, never "every group is gone", and the pass reaps nothing
/// (`guard_declined`). Two variants (`Guard`):
///  - `kRootExists` (post-delete pass and targeted cleanup): the root row exists. Used after a
///    delete that has just emptied the tree down to the root, where the stronger guard would
///    refuse to reap the last non-root group's settings.
///  - `kRootAndNonRoot` (boot pass): the root exists AND at least one non-root group exists. At
///    boot the root is recreated before the settings store is built (server.cpp, "Ensure root"),
///    so a root-only check could not tell a wiped groups table from a fresh one; requiring a
///    non-root group declines that case. Cost: a deployment whose only group is the root keeps
///    any orphans until a second group exists. Residual, recorded: a groups table lost WHILE the
///    server runs, followed by a group delete, passes the root-only guard and reaps up to one
///    cap (200 groups) of settings; the cap bounds the loss.
///
/// ONE CAP, ONE ORDERED CANDIDATE LIST: the cap counts GROUPS (200 per pass). Candidates are the
/// distinct group ids of the settings table plus, when the history arm is on, of the history
/// table, one ordered list, so mixed settings and history orphans share the cap and `capped` is
/// exact (an exact-cap pass is not `capped`). History ROWS per pass are bounded only by the
/// writer's per-group trim (200) and the statement timeout; no row-count promise is made.
///
/// HISTORY ARM: on at boot, off on request-path passes. The arm reads the whole history table's
/// group ids; the cost measured in the scratch run was about 1.0 s against about 0.06 s with the
/// arm off at 4,000,000 history rows (warm cache, both figures include ~0.05 s of client
/// start-up), too much for a request thread. The targeted statement removes the history row a
/// late put leaves for the put that made it; a history-only row whose targeted cleanup failed
/// waits for the next restart's boot pass.
///
/// TRIGGERS (no background thread, no `background_jobs.hpp` row):
///  1. `sweep_after_group_delete()`: one pass, root-only guard, history arm off, called by both
///     group-delete handlers AFTER their audit rows, only after a delete confirmed committed. A
///     failure is one log line and `result="failed"`; it never changes the HTTP answer or the
///     audit rows. A delete that ended unconfirmed triggers nothing; the next restart reaps it.
///  2. `sweep_at_boot()`: synchronous, once, after the settings store opens; up to
///     `kBootMaxPasses` passes while `capped`, strong guard, history arm on. A failure logs and
///     boot continues. A restart reaps anything a crash left.
///  3. `reap_group(id)`: after a settings put that may have landed (success or an unconfirmed
///     COMMIT). Its snapshot is taken after the put's COMMIT, so when the group is absent in it
///     the write is reaped, and when the group is present the later delete's own pass runs after
///     the row is visible. Not closed: the cleanup itself failing or timing out, a crash between
///     the put's COMMIT and the cleanup, and a delete that ends unconfirmed; boot is the backstop
///     for all three.
/// Starvation: more than 200 lower-sorting orphans can keep a just-deleted group out of the one
/// post-delete pass until the next trigger or restart. No loop runs on the request thread.
///
/// ID-REUSE RESIDUAL (found in the scratch run, not provoked in C++): a sweep can reap the
/// settings of a group id that was deleted, then re-created and updated after the sweep's
/// snapshot, because a row updated after the snapshot is followed by EvalPlanQual even under
/// `SKIP LOCKED` and the group-absence test is not re-evaluated. It needs a 12-hex-digit (48-bit)
/// random id (`ManagementGroupStore::generate_id`, used by `create_group` when the id is empty)
/// to be reused while an orphan of the same id is still unswept. The REST create handler
/// (rest_api_v1.cpp, POST /api/v1/management-groups) sets no id on the group it creates; the
/// other creators were not read. A future "create with a chosen id" feature reopens this
/// residual.
///
/// REJECTED, recorded for the next reader: (a) a hook held inside `ManagementGroupStore`
/// (acceptable fallback only if the handler regions could not be touched); (b) deleting the
/// settings inside the group-delete transaction (a cross-schema write inside the hardened
/// delete); (c) a periodic reaper (needs a `background_jobs.hpp` row and a leader-gate class);
/// (d) two transactions, one for settings and one for history (two snapshots); (e) a foreign key
/// (banned across schemas); (f) targeting the post-delete pass at the deleted subtree
/// (`delete_group_recording_grants` returns grants and a total, not the deleted group ids).
///
/// Never throws and never returns a group id: a result carries counts only, and a log line names
/// counts and fixed tokens only, plus, on a failure, the bounded libpq error text passed through
/// `log_key_token` (the rows removed carry actor names, which no line repeats).
/// Counters are published only after the COMMIT is acknowledged: a statement that ran and a
/// COMMIT that was not acknowledged is `failed`, logged "commit unconfirmed".

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

class CollectionSettingsOrphanOwner {
public:
    /// Which caller asked; the closed `trigger` label of the sweep counter.
    enum class Trigger { kBoot, kGroupDelete, kPutRecheck };
    static constexpr std::array<std::string_view, 3> kTriggers{"boot", "group_delete",
                                                               "put_recheck"};

    /// What one pass did; the closed `result` label of the sweep counter.
    enum class Outcome { kOk, kCapped, kGuardDeclined, kFailed };
    static constexpr std::array<std::string_view, 4> kResults{"ok", "capped", "guard_declined",
                                                              "failed"};

    /// The would-wipe check a pass runs first (see the banner).
    enum class Guard { kRootExists, kRootAndNonRoot };

    struct PassResult {
        Outcome outcome{Outcome::kFailed};
        std::int64_t groups{0};         ///< distinct groups whose rows were reaped
        std::int64_t settings_rows{0};  ///< rows removed from the settings table
        std::int64_t history_rows{0};   ///< rows removed from the history table
        std::int64_t skipped_locked{0}; ///< picked groups left because another transaction held the row
    };

    /// Groups per general pass (the single cap).
    static constexpr int kPassCapGroups = 200;
    /// Passes the boot trigger may run while the previous one was `capped`.
    static constexpr int kBootMaxPasses = 10;

    static constexpr std::chrono::milliseconds kLockTimeout{1000};
    static constexpr std::chrono::milliseconds kStatementTimeout{5000};
    /// Bounded lease wait: a saturated pool fails the pass instead of holding a request thread.
    static constexpr std::chrono::milliseconds kAcquireTimeout{1000};

    /// `pool` and `metrics` (optional) are borrowed and must outlive this owner.
    explicit CollectionSettingsOrphanOwner(pg::PgPool& pool, yuzu::MetricsRegistry* metrics = nullptr);

    CollectionSettingsOrphanOwner(const CollectionSettingsOrphanOwner&) = delete;
    CollectionSettingsOrphanOwner& operator=(const CollectionSettingsOrphanOwner&) = delete;

    /// One general pass (banner). `cap` is clamped to at least 1. Never throws.
    [[nodiscard]] PassResult sweep_pass(Trigger trigger, Guard guard, bool history_arm,
                                        int cap) const noexcept;

    /// Trigger 2: up to `kBootMaxPasses` passes, strong guard, history arm on. The result sums the
    /// passes; its outcome is the last pass's (`capped` means the backlog outlasted the passes).
    [[nodiscard]] PassResult sweep_at_boot() const noexcept;

    /// Trigger 1: ONE pass, root-only guard, history arm off, cap `kPassCapGroups`.
    [[nodiscard]] PassResult sweep_after_group_delete() const noexcept;

    /// Trigger 3: the targeted statement for one group id (root-only guard, no cap, no SKIP
    /// LOCKED). `outcome` is `kOk` (including "group present, nothing to do"), `kGuardDeclined`
    /// (no root row) or `kFailed`; `groups` is 1 when rows of an absent group were removed.
    [[nodiscard]] PassResult reap_group(const std::string& group_id) const noexcept;

    /// Test seam: shorten the transaction-local timeouts. Not for production use.
    void set_timeouts_for_test(std::chrono::milliseconds lock,
                               std::chrono::milliseconds statement) noexcept {
        lock_timeout_ = lock;
        statement_timeout_ = statement;
    }

    /// Test seam: really COMMIT, then report the acknowledgement as lost. Not for production use.
    void set_report_unconfirmed_after_commit_for_test(bool on) noexcept {
        report_unconfirmed_for_test_ = on;
    }

private:
    PassResult run(Trigger trigger, const char* sql, std::vector<std::string> params,
                   bool targeted) const noexcept;
    void publish(Trigger trigger, const PassResult& r) const noexcept;

    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_;
    std::chrono::milliseconds lock_timeout_{kLockTimeout};
    std::chrono::milliseconds statement_timeout_{kStatementTimeout};
    bool report_unconfirmed_for_test_{false};
};

} // namespace yuzu::server
