#include "outbound_request_retention.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>
#include <spdlog/spdlog.h>

#include <charconv>
#include <chrono>
#include <cstring>
#include <exception>
#include <string>
#include <vector>

#include "outbound_request_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

namespace yuzu::server::outbound {
namespace {

// The two passes are told apart in the guard's own log lines by these labels.
constexpr const char* kRequestStoreLabel = "outbound_request_store.request";
constexpr const char* kTombstoneStoreLabel = "outbound_request_store.dedup_tombstone";

// Metric label values. `target` is the table a pass prunes.
constexpr const char* kTargetRequest = "request";
constexpr const char* kTargetTombstone = "tombstone";

constexpr const char* kResultDeleted = "deleted";
constexpr const char* kResultNothingDue = "nothing_due";
constexpr const char* kResultDeclinedClock = "declined_clock";
constexpr const char* kResultDeclinedBootstrap = "declined_bootstrap";
constexpr const char* kResultSkippedLock = "skipped_lock";
constexpr const char* kResultLockHeld = "lock_held";
constexpr const char* kResultError = "error";

constexpr const char* kPassesMetric = "yuzu_server_outbound_retention_passes_total";
constexpr const char* kDeletedMetric = "yuzu_server_outbound_retention_deleted_total";
constexpr const char* kTombstonesMetric = "yuzu_server_outbound_tombstones";

// Bounds of one pass and of the tombstone count that follows it.
constexpr std::chrono::milliseconds kPassTimeout{4000};
constexpr std::chrono::milliseconds kCountTimeout{2000};

// The guard's tables. The schema is the store's own; its migration creates both tables.
constexpr const char* kRequestTable = "outbound_request_store.request";
constexpr const char* kTombstoneTable = "outbound_request_store.dedup_tombstone";
constexpr const char* kMetaTable = "outbound_request_store.retention_meta";

// Every column the guard compares is a count of milliseconds (the unit of `now_expr`).
constexpr const char* kNowMsExpr = "(EXTRACT(EPOCH FROM now())*1000)::bigint";

// Part 7: one day, absolute. The caller runs the passes hourly, so a gap of a day or more between
// two of them is a stopped server or a clock step, and a one-day error moves what is deleted by
// one day against thirty. It is not scaled to the window.
constexpr std::int64_t kBigStepFloorMs = 86'400'000;
// Part 1: a forward-skew ceiling, not a relationship to the window or to a request's own expiry.
// Both columns (the row's `updated_at` and a tombstone's `pruned_at_ms`) are written from the
// database's own `now()`, so a legitimate row is never ahead of the database clock; a row more
// than a day ahead is skew and must not veto the would-wipe check for good.
constexpr std::int64_t kImplausibilityBoundMs = 86'400'000;
// Part 3: a stored reading below the start of 2000 (in milliseconds) is unusable.
constexpr std::int64_t kMinPlausibleReadingMs = 946'684'800'000;

/// The request prune. Decisions, part by part:
///  - Timestamp: the store's own expression, which is NULL for a request that has not ended and
///    for an ended one whose audit row is still owed. A NULL timestamp is never expired, never a
///    survivor and never deleted, so such a row is not selected at any age.
///  - Part 6, missing anchor: Decline. A request row holds the variable values the retention is
///    there to remove, and is not regenerable; a pass at the wrong time costs one hour, never data.
///  - The tombstone is written by the store's row trigger inside the guard's own delete, so the
///    guard's two optional statement slots stay empty.
///  - No lock wait bound of its own: the pass writes no row that an operator edits, so the pool's
///    bound applies.
pg::ClockGuardedPruneSpec request_spec() {
    return pg::ClockGuardedPruneSpec{
        .store_label = kRequestStoreLabel,
        .target_table = kRequestTable,
        .ts_column = kPrunableAtSql,
        .now_expr = kNowMsExpr,
        .meta_table = kMetaTable,
        .anchor_key = "request_prune_anchor",
        .settled_key = "request_prune_settled",
        .facts_key = "request_prune_facts",
        .advisory_lock_key = "hashtextextended('outbound_request_store:retention_request', 0)",
        .retention_window = kRowRetentionMs,
        .big_step_floor = kBigStepFloorMs,
        .implausibility_bound = kImplausibilityBoundMs,
        .min_plausible_reading = kMinPlausibleReadingMs,
        .cap_per_pass = kRowPruneCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
    };
}

/// The tombstone prune. Same decisions as the request prune. A tombstone that was lost would let a
/// late repeat of its key become a second effect, which is the thing it exists to stop, so a
/// missing anchor declines here too. After a quiet thirty days on a server that kept running, every
/// tombstone is old, so the pass declines once as a would-wipe and drains on the next one.
pg::ClockGuardedPruneSpec tombstone_spec() {
    return pg::ClockGuardedPruneSpec{
        .store_label = kTombstoneStoreLabel,
        .target_table = kTombstoneTable,
        .ts_column = "pruned_at_ms",
        .now_expr = kNowMsExpr,
        .meta_table = kMetaTable,
        .anchor_key = "tombstone_prune_anchor",
        .settled_key = "tombstone_prune_settled",
        .facts_key = "tombstone_prune_facts",
        .advisory_lock_key = "hashtextextended('outbound_request_store:retention_tombstone', 0)",
        .retention_window = kTombstoneRetentionMs,
        .big_step_floor = kBigStepFloorMs,
        .implausibility_bound = kImplausibilityBoundMs,
        .min_plausible_reading = kMinPlausibleReadingMs,
        .cap_per_pass = kTombstonePruneCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
    };
}

} // namespace

const char* retention_result_label(const pg::ClockGuardedPruneOutcome& outcome) noexcept {
    if (outcome.error)
        return outcome.lock_held ? kResultLockHeld : kResultError;
    if (outcome.skipped_lock)
        return kResultSkippedLock;
    if (outcome.declined)
        return outcome.anomaly == audit_retention::Anomaly::NoAnchor ? kResultDeclinedBootstrap
                                                                    : kResultDeclinedClock;
    return outcome.deleted > 0 ? kResultDeleted : kResultNothingDue;
}

OutboundRequestRetention::OutboundRequestRetention(pg::PgPool& pool,
                                                   const OutboundRequestStore& store)
    : pool_(pool), store_(store) {}

void OutboundRequestRetention::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (!metrics_)
        return;
    metrics_->describe(kPassesMetric,
                       "Outbound retention passes by target and result, per replica", "counter");
    metrics_->describe(kDeletedMetric, "Rows deleted by outbound retention passes, by target",
                       "counter");
    metrics_->describe(kTombstonesMetric,
                       "Outbound dedup tombstones held after the last tombstone pass", "gauge");
    for (const char* target : {kTargetRequest, kTargetTombstone}) {
        for (const char* result :
             {kResultDeleted, kResultNothingDue, kResultDeclinedClock, kResultDeclinedBootstrap,
              kResultSkippedLock, kResultLockHeld, kResultError})
            metrics_->counter(kPassesMetric, {{"target", target}, {"result", result}});
        metrics_->counter(kDeletedMetric, {{"target", target}});
    }
    metrics_->gauge(kTombstonesMetric);
}

void OutboundRequestRetention::count_pass(const char* target, const char* result) {
    if (metrics_)
        metrics_->counter(kPassesMetric, {{"target", target}, {"result", result}}).increment();
}

int OutboundRequestRetention::finish_pass(const char* target,
                                          const pg::ClockGuardedPruneOutcome& outcome) {
    count_pass(target, retention_result_label(outcome));
    if (outcome.error)
        return -1;
    if (outcome.deleted > 0 && metrics_)
        metrics_->counter(kDeletedMetric, {{"target", target}})
            .increment(static_cast<double>(outcome.deleted));
    return outcome.deleted;
}

void OutboundRequestRetention::refresh_tombstone_gauge() {
    if (!metrics_)
        return;
    auto lease = pool_.try_acquire_for(kCountTimeout);
    if (!lease)
        return;
    const pg::PgResult res = pg::exec_params(
        lease.get(), "SELECT count(*) FROM outbound_request_store.dedup_tombstone",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1 ||
        PQgetisnull(res.get(), 0, 0)) {
        spdlog::warn("outbound_request_retention: {}",
                     pg::query_failure_detail("tombstone count failed",
                                              PQresultErrorMessage(res.get())));
        return;
    }
    const char* text = PQgetvalue(res.get(), 0, 0);
    std::int64_t count = 0;
    const char* end = text + std::strlen(text);
    const auto parsed = std::from_chars(text, end, count);
    if (parsed.ec != std::errc{} || parsed.ptr != end)
        return;
    metrics_->gauge(kTombstonesMetric).set(static_cast<double>(count));
}

int OutboundRequestRetention::run_request_pass() {
    pg::ClockGuardedPruneOutcome outcome;
    if (!store_.is_open()) {
        outcome.error = true;
        return finish_pass(kTargetRequest, outcome);
    }
    try {
        outcome = pg::run_clock_guarded_prune(pool_, request_spec(), kPassTimeout);
    } catch (const std::exception& ex) {
        spdlog::error("outbound_request_retention: request pass failed: {}", ex.what());
        outcome = pg::ClockGuardedPruneOutcome{};
        outcome.error = true;
    }
    const int deleted = finish_pass(kTargetRequest, outcome);
    // Rows left the terminal-state gauges of the store, so read them again.
    if (deleted > 0)
        store_.refresh_depth_gauges();
    return deleted;
}

int OutboundRequestRetention::run_tombstone_pass() {
    pg::ClockGuardedPruneOutcome outcome;
    if (!store_.is_open()) {
        outcome.error = true;
        return finish_pass(kTargetTombstone, outcome);
    }
    try {
        outcome = pg::run_clock_guarded_prune(pool_, tombstone_spec(), kPassTimeout);
    } catch (const std::exception& ex) {
        spdlog::error("outbound_request_retention: tombstone pass failed: {}", ex.what());
        outcome = pg::ClockGuardedPruneOutcome{};
        outcome.error = true;
    }
    const int deleted = finish_pass(kTargetTombstone, outcome);
    if (!outcome.error)
        refresh_tombstone_gauge();
    return deleted;
}

} // namespace yuzu::server::outbound
