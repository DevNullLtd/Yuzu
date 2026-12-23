#pragma once

/// @file outbound_request_retention.hpp
/// Retention of the outbound request store: three clock-guarded passes, all through the shared
/// pg::run_clock_guarded_prune (docs/clock-guarded-retention.md has the register entry and the
/// reasoning for each of the seven parts). The windows run from the moment a request ended
/// (delivered, dead, cancelled, expired or abandoned):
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
/// hourly and may repeat a pass that changed a full cap, at most kPruneDrainPasses times.
///
/// Counters never hold a request id, caller key, variable or vendor reference. On a pass that
/// succeeds the guard logs the store label and row counts only; when a statement of a pass fails it
/// logs the database's error text for that statement. A declined pass is logged here with the
/// stage and the reason only.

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
inline constexpr std::int64_t kPayloadRetentionMs = kPayloadRetention.count();
inline constexpr std::int64_t kRowRetentionMs = kRowRetention.count();
inline constexpr std::int64_t kTombstoneRetentionMs = kTombstoneRetention.count();

/// A key is answered from its tombstone for as long as a receiver may still dedup it. A pack cannot
/// declare a window above kMaxDedupWindow, so a later raise of that limit must change this file.
static_assert(kTombstoneRetention >= kMaxDedupWindow);
/// The payload is never dropped later than the row is deleted.
static_assert(kRowRetention >= kPayloadRetention);

/// Most rows one pass changes. A pass is a ceiling, not a target: the caller repeats a pass that
/// changed a full cap, at most kPruneDrainPasses times an hour.
inline constexpr std::int64_t kPayloadDropCapPerPass = 1000;
inline constexpr std::int64_t kRowPruneCapPerPass = 1000;
inline constexpr std::int64_t kTombstonePruneCapPerPass = 5000;
inline constexpr int kPruneDrainPasses = 12;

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
    /// `store` is read for its open state and, after a pass that deleted requests, to refresh its
    /// depth gauges. It must outlive this object.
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

private:
    int finish_pass(const char* target, const pg::ClockGuardedPruneOutcome& outcome);
    void refresh_tombstone_gauge();
    void count_pass(const char* target, const char* result);

    pg::PgPool& pool_;
    const OutboundRequestStore& store_;
    yuzu::MetricsRegistry* metrics_{nullptr};
};

} // namespace yuzu::server::outbound
