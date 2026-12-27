#pragma once

/// @file outbound_request_retention.hpp
/// Retention of the outbound request store: three clock-guarded passes, all through the shared
/// pg::run_clock_guarded_prune (docs/clock-guarded-retention.md has the register entry and the
/// reasoning for each of the seven parts). The windows run from the moment a request ended
/// (delivered, dead, cancelled, expired or abandoned), except that a `dead` request that carries an
/// ordering key has not ended for this purpose: it holds its key until an operator releases it
/// (cancel), so no pass selects it, at any age. Once released it is `cancelled`, and its windows
/// run from the release:
///
///  - the payload pass, 30 days after it ended, empties the variable values of the request and
///    stamps `payload_dropped_at`. It is an UPDATE through the helper's update mode: the row, its
///    digest, its identity fields, its attempt records and its `updated_at` are kept, so the
///    evidence window below keeps counting from the end of the request, not from the drop. The
///    stamp makes the row's payload expression NULL, so a dropped row is never selected again. The
///    pass does not wait for the audit flags: it removes values, not the evidence an owed audit
///    row would be written from;
///  - the request pass, 180 days after it ended, deletes the request with its attempt records. A
///    request that has not ended is never selected by any pass, however old, and the request pass
///    also keeps an ended request whose audit row is still owed. A row trigger of the store writes
///    the dedup tombstone of a keyed request in the same statement and transaction as the delete,
///    so a pass that fails deletes nothing and writes no tombstone;
///  - the tombstone pass deletes a tombstone 30 days after the request row it stands for was
///    deleted.
///
/// The row timestamps are the store's own expressions (`kPayloadDroppableAtSql` and
/// `kPrunableAtSql` in outbound_request_store.hpp), so each text exists once. No clock value of
/// this process is read or bound anywhere here: the timestamps, the cutoff and the anchor are all
/// the database's.
///
/// The passes are ReplicaSafe: the helper takes a transaction-scoped advisory lock as its first
/// statement, so a replica that loses the race skips the tick. Each pass has its own lock, anchor,
/// settled marker and fact set, so a decline of one never marks another. The caller runs each pass
/// hourly and may repeat a pass that changed a full cap, until a statement changes less than a full
/// cap, a stop is requested, kPruneDrainPasses statements have run or kPruneDrainBudget has passed.
///
/// The drain ceiling is a design statement, not a measurement. A pass can change 240 statements of
/// 1000 rows an hour (240,000 rows), or fewer when the 5 minute budget is spent first, on each
/// replica. The sender runs at most 4 workers and paces each connection at 250 ms between sends,
/// so its rate is bounded by those workers and by how quickly each vendor answers, not by a fixed
/// figure, and requests to many connections can together end faster than the drain ceiling. A
/// request also ends without a send (expiry by the sender's housekeeping pass, which expires at
/// most 20 requests per pass, a denial, and an operator cancel), so the ceiling is not a bound on
/// every way a request ends. The time budget keeps a drain from holding the background thread
/// when the database is slow; what a drain leaves is taken on the next hour. The budget is per
/// drain, and one hourly tick runs the three drains one after another on
/// `preflight_runner_thread_`, so a tick with a backlog on all three can hold that thread for
/// about 15 minutes plus up to three passes, which delays the other jobs that share it.
/// The gauge yuzu_server_outbound_retention_payloads_overdue counts the requests whose variables
/// are still held a day past the payload window, and its alert is the signal that values are
/// falling behind, whatever the cause.
///
/// Counters never hold a request id, caller key, variable or vendor reference. On a pass that
/// succeeds the guard logs the store label and row counts only; when a statement of a pass fails it
/// logs the database's error text for that statement. A declined pass is logged here with the
/// stage and the reason only.

#include <atomic>
#include <chrono>
#include <cstdint>

#include "outbound_registry.hpp"
#include "pg/pg_retention_guard.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server::outbound {

class OutboundRequestStore;

/// How long an ended request keeps its variable values, counted from the moment it ended.
inline constexpr std::chrono::milliseconds kPayloadRetention{std::chrono::hours{24 * 30}};
/// How long an ended request and its attempt records are kept, counted from the moment it ended.
inline constexpr std::chrono::milliseconds kRowRetention{std::chrono::hours{24 * 180}};
/// How long a tombstone is kept, counted from the moment its request row was deleted.
inline constexpr std::chrono::milliseconds kTombstoneRetention{std::chrono::hours{24 * 30}};
/// How long past kPayloadRetention a request that has not lost its variables counts as overdue for
/// the gauge (the window plus one day of slack, so a request the hourly pass has not reached yet
/// is not counted).
inline constexpr std::chrono::milliseconds kPayloadOverdueAfter{std::chrono::hours{24 * 31}};
inline constexpr std::int64_t kPayloadRetentionMs = kPayloadRetention.count();
inline constexpr std::int64_t kPayloadOverdueAfterMs = kPayloadOverdueAfter.count();
inline constexpr std::int64_t kRowRetentionMs = kRowRetention.count();
inline constexpr std::int64_t kTombstoneRetentionMs = kTombstoneRetention.count();

/// A key is answered from its tombstone for as long as a receiver may still dedup it. A pack cannot
/// declare a window above kMaxDedupWindow, so a later raise of that limit must change this file.
static_assert(kTombstoneRetention >= kMaxDedupWindow);
/// The payload is never dropped later than the row is deleted.
static_assert(kRowRetention >= kPayloadRetention);
/// A request is overdue only after the window it is dropped in.
static_assert(kPayloadOverdueAfter > kPayloadRetention);

/// Most rows one pass changes. A pass is a ceiling, not a target: the caller repeats a pass that
/// changed a full cap, until one of the four stops of a drain (see kPruneDrainPasses).
inline constexpr std::int64_t kPayloadDropCapPerPass = 1000;
inline constexpr std::int64_t kRowPruneCapPerPass = 1000;
inline constexpr std::int64_t kTombstonePruneCapPerPass = 5000;
/// Most statements one drain runs an hour, one drain for each of the three passes. With the caps
/// above this is 240,000 payload drops or request deletes and 1,200,000 tombstone deletes an hour.
inline constexpr int kPruneDrainPasses = 240;
/// Longest one drain runs, counted from the start of its first statement. The caller measures it
/// on a steady clock and asks drain_budget_spent between passes; a pass that has started (several
/// statements, after a wait for a pool connection) is never cut short, so a drain can end up to
/// one pass past the budget.
inline constexpr std::chrono::milliseconds kPruneDrainBudget{std::chrono::minutes{5}};

/// Whether a drain that has run for `elapsed` has used its time budget. The drain loop of the
/// server calls it with the time since its first statement; a drain ends when this is true, when a
/// stop is requested, when a statement changed less than a full cap or when kPruneDrainPasses
/// statements have run. The caller owns the clock: this header names none.
[[nodiscard]] constexpr bool drain_budget_spent(std::chrono::nanoseconds elapsed) noexcept {
    return elapsed >= kPruneDrainBudget;
}

/// The `result` label of the pass counter for one guard outcome. `error` is the guard's own
/// error flag; a held lock is `lock_held`; a decline whose anomaly is a missing anchor is
/// `declined_bootstrap` and every other decline is `declined_clock`. A first pass with no anchor
/// is a missing-anchor decline only when some dated row is not yet due: if every dated row is
/// due, the would-wipe check ranks first and the label is `declined_clock`.
[[nodiscard]] const char*
retention_result_label(const pg::ClockGuardedPruneOutcome& outcome) noexcept;

/// The `reason` label of the decline counter for one guard outcome: `no_anchor`, `wipe`, `step` or
/// `bad_state`, by the anomaly that declined the pass. nullptr when the pass did not decline.
[[nodiscard]] const char*
retention_decline_reason(const pg::ClockGuardedPruneOutcome& outcome) noexcept;

class OutboundRequestRetention {
public:
    /// `store` is read for its open state and, from `finish_request_drain` after a drain in which
    /// the request pass deleted requests, to refresh its depth gauges. It must outlive this
    /// object.
    OutboundRequestRetention(pg::PgPool& pool, const OutboundRequestStore& store);

    OutboundRequestRetention(const OutboundRequestRetention&) = delete;
    OutboundRequestRetention& operator=(const OutboundRequestRetention&) = delete;
    OutboundRequestRetention(OutboundRequestRetention&&) = delete;
    OutboundRequestRetention& operator=(OutboundRequestRetention&&) = delete;
    ~OutboundRequestRetention() = default;

    /// Describe and pre-seed the retention counters and the tombstone gauge at 0: every pass
    /// result and every decline reason of the three targets. Call before the first pass; the
    /// passes run on one thread.
    void set_metrics(yuzu::MetricsRegistry* metrics);

    /// One guarded pass that drops the variable values of requests that ended 30 days ago. Rows
    /// changed (0 when the pass declined, skipped on the lock or found nothing due), or -1 when
    /// the store is not open or the pass failed.
    [[nodiscard]] int run_payload_pass();
    /// One guarded pass over ended requests. Rows deleted (0 when the pass declined, skipped on
    /// the lock or found nothing due), or -1 when the store is not open or the pass failed.
    [[nodiscard]] int run_request_pass();
    /// One guarded pass over tombstones. Same return values.
    [[nodiscard]] int run_tombstone_pass();

    /// Called once when a drain of the request pass ends. When a request pass since the last call
    /// deleted rows, reads the store's whole-state depth gauges once; otherwise reads nothing. The
    /// request pass itself reads no gauge, so a drain of up to kPruneDrainPasses statements costs
    /// one read.
    void finish_request_drain();

private:
    int finish_pass(const char* target, const pg::ClockGuardedPruneOutcome& outcome);
    void refresh_tombstone_gauge();
    void count_pass(const char* target, const char* result);

    pg::PgPool& pool_;
    const OutboundRequestStore& store_;
    yuzu::MetricsRegistry* metrics_{nullptr};
    /// A request pass deleted rows since the depth gauges were last read. Atomic, so that a
    /// second thread that runs a pass or ends a drain cannot race it.
    std::atomic<bool> request_rows_deleted_{false};
};

} // namespace yuzu::server::outbound
