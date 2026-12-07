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
/// rows removed belong to a group that is already gone. Triggers are the callers' (four, below).
///
/// ONE TRANSACTION PER CALL, ONE DELETING STATEMENT inside it, preceded by the transaction-local
/// `set_config('lock_timeout')` / `set_config('statement_timeout')` (1000 ms and 5000 ms, reset at
/// COMMIT or ROLLBACK, so nothing leaks to the pooled connection) and, on the first boot pass
/// only, by the read-only would-wipe count (below). The would-wipe verdict that gates the delete is
/// inside that one statement. One deleting statement means one READ COMMITTED snapshot: the group
/// table, the settings table and the history table are read together, never in two snapshots that
/// could disagree.
///
/// LOCK ORDER (a change that inverts it can deadlock): this owner takes NO lock in
/// `management_group_store` (the group table is read under the statement snapshot, never
/// `FOR ...`), so it cannot join a cycle with a group delete, a group update or a membership
/// delete. In the general pass the settings rows of the picked
/// groups are locked first, ascending by group id, `FOR UPDATE ... SKIP LOCKED`; a row another
/// transaction holds is SKIPPED (counted, `skipped_locked`), never waited on, and its history is
/// kept with it. The history DELETE then touches rows of the same groups. Postgres does not
/// specify the order of the two sibling DELETEs of one statement, and nothing relies on it. The
/// targeted statement (`reap_group`) has no `SKIP LOCKED` and waits up to the 1000 ms
/// `lock_timeout` for a sweep or a writer holding the row, then finds the row gone. A put of the
/// same group takes the settings row first and inserts or trims history after it; because the
/// targeted statement's two DELETEs are unordered, a deadlock with that put is possible in
/// principle. It would be detected and aborted by Postgres, the cleanup would log and count
/// `failed`, and a restart sweeps what is left once a non-root group exists (the strong guard).
/// That interleaving was not provoked.
///
/// GUARD (the root-presence check; the DELETE has NO wall-clock cutoff, so the retention clock
/// guard does not apply, see docs/clock-guarded-retention.md "Recorded dispositions"; the
/// would-wipe DENOMINATOR below does read the database clock, with the reasoning recorded there
/// and under "WOULD-WIPE GUARD"). Every pass
/// first requires the root group to exist: the root can never be deleted, so a groups table with
/// no root is a degraded or lost read, never "every group is gone", and the pass reaps nothing
/// (`guard_declined`). Two variants (`Guard`), named in this file the root-only guard and the
/// strong guard:
///  - `kRootExists`, the ROOT-ONLY guard (post-delete pass and targeted cleanup): the root row
///    exists. Used after a delete that has just emptied the tree down to the root, where the
///    strong guard (which needs a non-root group) would refuse. A pass the root-only guard
///    admits is still judged by the would-wipe verdict below, so a delete that empties the tree
///    to the root reaps the last groups' settings only when that verdict allows it: with more
///    than 50 orphans and more orphans than aged live groups (below) it declines
///    (`would_wipe`).
///  - `kRootAndNonRoot`, the STRONG guard (boot pass): the root exists AND at least one non-root
///    group exists. At boot the root is recreated before the settings store is built (server.cpp,
///    "Ensure root"), so a root-only check could not tell a wiped groups table from a fresh one;
///    requiring a non-root group declines that case. Cost: a deployment whose only group is the
///    root keeps any orphans until a second group exists. Residual, recorded: a PARTIAL loss of the
///    groups table that keeps the root row (a total loss removes the root, so the guard declines),
///    followed by a group delete (the root-only guard passes) or by a restart (the strong guard
///    passes while any non-root group survives), reaps the settings AND the actor-bearing history
///    of up to one cap (200 groups) per pass, but only while the would-wipe guard below does not
///    decline it. The residual after that guard is a THRESHOLD, not a bound on the loss: an orphan
///    set of at most `max(kWouldWipeMinOrphans, kWouldWipeMaxFraction * (orphans + aged live
///    groups))` groups is reaped in full (200 groups per pass), where an aged live group is one
///    whose settings row is at least `kWouldWipeLiveMinAgeSeconds` old (below). Neither the
///    root-only nor the strong guard prevents that, so a partial loss up to that size is still
///    lost, and the threshold is a figure over the live groups whose settings are at least a
///    day old, which can grow without any step by an operator or an actor: the passage of time
///    alone ages live rows (a deployment whose live settings were all written recently), as can
///    live groups created and written and then left for a day, or a forward step of the
///    database clock. The per-group targeted reap (trigger 4) writes no audit row and has no
///    would-wipe check, so it is an unaudited exit for a set the verdict retains. The cap is per
///    pass, not a bound on the loss (each group delete runs a pass; each boot runs up to
///    `kBootMaxPasses`, so up to 2000 groups per boot, on every replica, each pass judged on its
///    own snapshot; the targeted statement has no cap, no would-wipe check, and is bounded by one
///    group's rows). The reap is irreversible except from a backup.
///
/// WOULD-WIPE GUARD (EVERY general pass: boot passes and the post-delete pass). The verdict is
/// computed INSIDE the general sweep statement (`wipe` in `kSweepSql`), over that pass's own
/// candidate universe: the settings table plus, when the history arm is on, the history table
/// (read once, as one `u` CTE shared by the verdict and the candidate list). Two numbers:
///  - `orphans`: the distinct group ids of that universe that are absent from the groups table;
///  - `aged_live`: the settings rows whose group EXISTS in the groups table AND whose
///    `updated_at` is at least `kWouldWipeLiveMinAgeSeconds` old, judged against the database
///    clock (`now()`, in the statement; never the replica clock). A live group with no settings
///    row (history only) does not count, and a freshly created or freshly written live group does
///    not count for a day, so a re-created tree cannot dilute the verdict.
/// `total = orphans + aged_live`. The verdict and the delete are ONE statement on ONE READ
/// COMMITTED snapshot, never a verdict on one snapshot and a delete on another. The pass DECLINES
/// (the statement's candidate list is empty, so it deletes nothing; `Outcome::kWouldWipe`, result
/// `would_wipe` on that pass's trigger, a WARN with both numbers and the first 50 orphan ids)
/// when `orphans > max(kWouldWipeMinOrphans, total * kWouldWipeMaxFraction)`, and only when the
/// guard would NOT decline: a pass the guard declines is `guard_declined`, never `would_wipe`.
/// With the constants as they are this equals `orphans > 50 AND orphans > aged_live`. The numbers
/// are passed to the statement as parameters from the constants below, so there is ONE
/// definition. The targeted statement (`reap_group`) names ONE group and has no would-wipe check.
/// CLOCK: the age is the database clock's `now()` (one reading per transaction, so the boot count
/// and the statement share one cutoff; never the replica clock), and `updated_at` is authored from
/// the same database clock on every write. A database clock stepped FORWARD ages rows early, so it
/// can weaken the guard (more live groups count, and a declined set can become reapable); stepped
/// BACKWARD it can only make fewer rows count, so it can only decline (the safe direction). A
/// settings table restored from a backup brings its old `updated_at` values, so its rows count at
/// once. Nothing here deletes by age: only the denominator reads the clock.
/// A decline lasts as long as the rule holds, and the rule can stop holding without an operator
/// step: while it holds, no later boot or group-delete pass reaps the set, and every later
/// unrelated group delete is declined too (its own settings and history join the retained set).
/// The rule stops holding when the orphans fall to 50 or fewer (per-id cleanup with the targeted
/// statement, or a restore), or when `aged_live` reaches the orphans. The second can come about
/// with time alone: live rows age into `aged_live` as a day passes, for example after a lost tree
/// was hand re-created with settings and left for a day. The next boot or group-delete pass after
/// that reaps the whole set, 200 groups per pass, irreversibly. Do not rely on a decline staying
/// in place. Any successful settings write, even one that re-saves the same content, re-stamps
/// `updated_at` and so removes that live group from `aged_live` for a day (the safe direction:
/// it keeps a decline in place or brings one on, and deletes nothing).
///
/// At boot the FIRST pass also runs a separate read-only COUNT in the same transaction before the
/// sweep statement, with the same definition of `orphans` and `aged_live` over the same universe
/// (history arm on) and the same age (`now()` is the transaction's start, so the count and the
/// statement use ONE cutoff). It supplies the logged counts and decides the root-only boot
/// decline ONCE, on its own snapshot: when the count says the strong guard declines, the pass
/// commits its empty transaction and does NOT run the sweep statement (which would re-evaluate the
/// guard on a second READ COMMITTED snapshot, so a non-root group committed in the gap between the
/// two statements could otherwise have made the sweep run on a different guard verdict). The
/// statement's own verdict is a second check over the same formula: when the count says "fine"
/// but the sweep's snapshot says "wipe", the pass declines safely (that interleaving is not
/// reproducible in a test). Passes 1..9 of a boot cannot be blocked by their own reaping once
/// pass 0 passed (see `sweep_at_boot`); a concurrent writer or another replica can still make a
/// later pass decline, which is the safe direction. A decline at boot logs the orphan count (WARN
/// above `kWouldWipeMinOrphans`: a groups table that was lost or restored to the root alone with
/// settings still present). A restore of the groups table from an old backup, or a partial loss,
/// looks exactly like that.
///
/// A genuine delete of a very large subtree (more orphans than the threshold) is declined by the
/// same rule on the request path and at boot (each over its own universe): its settings and
/// history are retained for as long as the rule holds, no flag overrides the verdict, and no bulk
/// pass reaps them while it does (only the per-group targeted statement, one group at a time).
/// The request path is judged on the settings table alone (history arm off), so a history-only
/// orphan group counts toward neither number.
///
/// ONE CAP, ONE ORDERED CANDIDATE LIST: the cap counts GROUPS (200 per pass). Candidates are the
/// distinct group ids of the settings table plus, when the history arm is on, of the history
/// table, one ordered list, so mixed settings and history orphans share the cap and `capped` is
/// exact (an exact-cap pass is not `capped`). History ROWS per pass are bounded only by the
/// writer's per-group trim (200) and the statement timeout; no row-count promise is made.
///
/// HISTORY ARM: on at boot, off on request-path passes. The arm reads the whole history table's
/// group ids; the cost measured in the scratch run (before the would-wipe verdict was part of the
/// statement) was about 1.0 s against about 0.06 s with the arm off at 4,000,000 history rows
/// (warm cache, both figures include ~0.05 s of client start-up), too much for a request thread.
/// The statement now reads the settings and history union ONCE (the `u` CTE feeds both the verdict
/// and the candidate list); the figure above is NOT re-measured. The targeted statement removes
/// the history row a late put leaves for the put that made it; a history-only row whose targeted
/// cleanup failed waits for the next restart's boot pass once a non-root group exists.
///
/// TRIGGERS (four callers; no background thread, no `background_jobs.hpp` row):
///  1. `sweep_after_group_delete()`: one pass, root-only guard, history arm off, would-wipe guard
///     on, called by both group-delete handlers AFTER their audit rows, only after a delete
///     confirmed committed. A failure is one log line and `result="failed"`, a decline one WARN
///     and `result="would_wipe"`; neither changes the HTTP answer or the audit rows. A delete that
///     ended unconfirmed runs no general pass; it runs trigger 4 below, and a restart reaps what
///     is left once a non-root group exists and the would-wipe rule does not decline it.
///  2. `sweep_at_boot()`: synchronous, once, after the settings store opens; up to
///     `kBootMaxPasses` passes while `capped`, strong guard, history arm on, would-wipe count on
///     the first pass (the statement's own would-wipe verdict on every pass); one info line at the
///     start and one summary line (passes, groups reaped, result) at the end. A failure logs and
///     boot continues. A restart reaps what a crash left once a non-root group exists (the strong
///     guard) and the would-wipe rule does not decline it.
///  3. `reap_group(id)`: after a settings put that may have landed (success or an unconfirmed
///     COMMIT). Its snapshot is taken after the put's COMMIT, so when the group is absent in it
///     the write is reaped, and when the group is present the later delete's own pass runs after
///     the row is visible. Not closed: the cleanup itself failing or timing out, a crash between
///     the put's COMMIT and the cleanup; a boot pass is the backstop for both once a non-root group
///     exists and the would-wipe guard does not decline it (a restart reaps nothing while it
///     declines). (A group delete that ends unconfirmed is trigger 4's case, below.)
///  4. `reap_group(id, kDeleteRetry)`: from both group-delete handlers on their pre-read 404,
///     their race 404 and their unconfirmed (`outcome_unknown`) arm, so a delete retried after a
///     lost reply, which finds the group already gone, still reaps that one group's settings and
///     history. The statement deletes nothing unless the group is absent. It runs once the
///     reply is set and changes neither the reply nor the audit rows; it never runs the general
///     pass, so a 404 is not a global sweep.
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
/// Never throws and never RETURNS a group id: a result carries counts only. A reap log line names
/// the reaped group ids (at most the first 50, then "and N more"; the cap bounds a pass at 200),
/// and a would-wipe decline line names the first 50 orphan ids the same way (the statement returns
/// 51 and the line shows 50; they stay inside the pass and are never in a `PassResult`), each
/// through `log_id_token`, plus counts and fixed tokens and, on a failure, the bounded libpq
/// error text passed through `log_key_token` (the rows removed carry actor names, which no line
/// repeats). No audit row is written for a reap.
/// The reaped counter and the row counts are published only after the COMMIT is acknowledged: a
/// statement that ran and a COMMIT that was not acknowledged is `failed` (the `failed` sweep
/// counter itself IS published), logged "commit unconfirmed".

#include <algorithm>
#include <array>
#include <atomic>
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
    /// `kDeleteRetry` is the single-group `reap_group` run by a group-delete handler on its
    /// 404 arms and its unconfirmed arm (a retried delete after a lost reply finds the group
    /// already gone and would otherwise reap nothing).
    enum class Trigger { kBoot, kGroupDelete, kPutRecheck, kDeleteRetry };
    static constexpr std::array<std::string_view, 4> kTriggers{"boot", "group_delete",
                                                               "put_recheck", "delete_retry"};

    /// What one pass did; the closed `result` label of the sweep counter.
    /// `kWouldWipe` is a general pass's refusal to reap a suspiciously large orphan set (boot or
    /// the post-delete pass; see "WOULD-WIPE GUARD" in the banner): nothing was deleted.
    enum class Outcome { kOk, kCapped, kGuardDeclined, kFailed, kWouldWipe };
    static constexpr std::array<std::string_view, 5> kResults{"ok", "capped", "guard_declined",
                                                              "failed", "would_wipe"};

    /// The root-presence guard a pass applies (see the banner "GUARD").
    enum class Guard { kRootExists, kRootAndNonRoot };

    struct PassResult {
        Outcome outcome{Outcome::kFailed};
        std::int64_t groups{0};         ///< distinct groups whose rows were reaped
        std::int64_t settings_rows{0};  ///< rows removed from the settings table
        std::int64_t history_rows{0};   ///< rows removed from the history table
        std::int64_t skipped_locked{0}; ///< picked groups left because another transaction held the row
        std::int64_t wipe_orphans{0};   ///< `kWouldWipe` only: orphan groups counted
        /// `kWouldWipe` only: orphans plus the aged live groups (the verdict's `total`)
        std::int64_t wipe_total{0};
        /// The orphan and total counts are known: the boot first-pass count ran and succeeded
        /// (whatever the verdict), or a general pass's statement returned `kWouldWipe`.
        bool count_known{false};
        std::int64_t count_orphans{0}; ///< `count_known` only: orphan groups counted
        /// `count_known` only: orphans plus the aged live groups (the verdict's `total`)
        std::int64_t count_total{0};
    };

    /// Groups per general pass (the single cap).
    static constexpr int kPassCapGroups = 200;
    /// `sweep_pass` clamps its `cap` to [1, kMaxCapGroups] so the statement's `cap + 1` cannot
    /// overflow an int.
    static constexpr int kMaxCapGroups = 10000;
    /// A pass that reaps at least this many groups logs at WARN (an operator who did not delete
    /// that many should restore the whole database from one dump).
    static constexpr std::int64_t kReapWarnGroups = 50;
    /// Would-wipe guard (every general pass): decline when the orphan groups exceed
    /// `max(kWouldWipeMinOrphans, total * kWouldWipeMaxFraction)`, where `total` is the orphans
    /// plus the LIVE groups whose settings row is at least `kWouldWipeLiveMinAgeSeconds` old. The
    /// sweep statement receives these three numbers as parameters, so this is their one
    /// definition.
    static constexpr std::int64_t kWouldWipeMinOrphans = 50;
    static constexpr double kWouldWipeMaxFraction = 0.5;
    /// A live group's settings row counts towards the would-wipe `total` only once its
    /// `updated_at` (authored from the database clock) is at least this old, judged against the
    /// database clock (`now()` in the statement). One day: groups created or written inside it
    /// cannot dilute the verdict. A forward step of the database clock ages rows early.
    static constexpr std::int64_t kWouldWipeLiveMinAgeSeconds = 86400;
    [[nodiscard]] static constexpr bool would_wipe(std::int64_t orphans,
                                                   std::int64_t total) noexcept {
        const double threshold =
            std::max(static_cast<double>(kWouldWipeMinOrphans),
                     static_cast<double>(total) * kWouldWipeMaxFraction);
        return static_cast<double>(orphans) > threshold;
    }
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

    /// One general pass (banner), always with the statement's own would-wipe verdict. `cap` is
    /// clamped to [1, `kMaxCapGroups`]. `would_wipe_check` (boot's first pass only) additionally
    /// runs the read-only would-wipe count first, in the same transaction. Never throws.
    [[nodiscard]] PassResult sweep_pass(Trigger trigger, Guard guard, bool history_arm, int cap,
                                        bool would_wipe_check = false) const noexcept;

    /// Trigger 2: up to `kBootMaxPasses` passes, strong guard, history arm on. The result sums the
    /// passes; its outcome is the last pass's (`capped` means the backlog outlasted the passes).
    [[nodiscard]] PassResult sweep_at_boot() const noexcept;

    /// Trigger 1: ONE pass, root-only guard, history arm off, cap `kPassCapGroups`, would-wipe
    /// verdict on (`kWouldWipe` when it declines).
    [[nodiscard]] PassResult sweep_after_group_delete() const noexcept;

    /// Triggers 3 and 4: the targeted statement for one group id (root-only guard, no cap, no SKIP
    /// LOCKED). `outcome` is `kOk` (including "group present, nothing to do"), `kGuardDeclined`
    /// (no root row) or `kFailed`; `groups` is 1 when rows of an absent group were removed.
    /// `trigger` is `kPutRecheck` (after a settings put) or `kDeleteRetry` (a group-delete handler
    /// retrying for an already-absent group).
    [[nodiscard]] PassResult reap_group(const std::string& group_id,
                                        Trigger trigger = Trigger::kPutRecheck) const noexcept;

    /// Test seam: shorten the transaction-local timeouts (atomics, so a call racing a pass is
    /// defined). Not for production use.
    void set_timeouts_for_test(std::chrono::milliseconds lock,
                               std::chrono::milliseconds statement) noexcept {
        lock_timeout_ms_.store(lock.count());
        statement_timeout_ms_.store(statement.count());
    }

    /// Test seam: really COMMIT, then report the acknowledgement as lost. Not for production use.
    void set_report_unconfirmed_after_commit_for_test(bool on) noexcept {
        report_unconfirmed_for_test_.store(on);
    }

    /// Test seam: throw from inside the transaction callback after the statement ran (the
    /// transaction rolls back while unwinding). Not for production use.
    void set_throw_in_transaction_for_test(bool on) noexcept { throw_in_txn_for_test_.store(on); }

    /// Test seam: how many times the deleting statement (the general sweep statement or the
    /// targeted one) has been issued by this owner. A pass the would-wipe count declined issues
    /// none. Not for production use.
    [[nodiscard]] std::int64_t sweep_statements_run_for_test() const noexcept {
        return sweep_statements_run_.load();
    }

private:
    PassResult run(Trigger trigger, const char* sql, std::vector<std::string> params,
                   bool targeted, bool would_wipe_check) const noexcept;
    void publish(Trigger trigger, const PassResult& r) const noexcept;

    pg::PgPool& pool_;
    yuzu::MetricsRegistry* metrics_;
    std::atomic<std::int64_t> lock_timeout_ms_{kLockTimeout.count()};
    std::atomic<std::int64_t> statement_timeout_ms_{kStatementTimeout.count()};
    std::atomic<bool> report_unconfirmed_for_test_{false};
    std::atomic<bool> throw_in_txn_for_test_{false};
    mutable std::atomic<std::int64_t> sweep_statements_run_{0};
};

} // namespace yuzu::server
