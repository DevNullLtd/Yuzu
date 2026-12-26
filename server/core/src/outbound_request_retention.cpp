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

// The three passes are told apart in the guard's own log lines by these labels.
constexpr const char* kPayloadStoreLabel = "outbound_request_store.payload";
constexpr const char* kRequestStoreLabel = "outbound_request_store.request";
constexpr const char* kTombstoneStoreLabel = "outbound_request_store.dedup_tombstone";

// Metric label values. `target` names the pass: the payload pass changes the request table, the
// request pass deletes from it, and the tombstone pass deletes from the dedup table.
constexpr const char* kTargetPayload = "payload";
constexpr const char* kTargetRequest = "request";
constexpr const char* kTargetTombstone = "tombstone";

constexpr const char* kResultDeleted = "deleted";
constexpr const char* kResultNothingDue = "nothing_due";
constexpr const char* kResultDeclinedClock = "declined_clock";
constexpr const char* kResultDeclinedBootstrap = "declined_bootstrap";
constexpr const char* kResultSkippedLock = "skipped_lock";
constexpr const char* kResultLockHeld = "lock_held";
constexpr const char* kResultError = "error";

// `reason` label values of the decline counter, by the guard's anomaly.
constexpr const char* kReasonNoAnchor = "no_anchor";
constexpr const char* kReasonWipe = "wipe";
constexpr const char* kReasonStep = "step";
constexpr const char* kReasonBadState = "bad_state";

constexpr const char* kPassesMetric = "yuzu_server_outbound_retention_passes_total";
constexpr const char* kDeletedMetric = "yuzu_server_outbound_retention_deleted_total";
constexpr const char* kPayloadsDroppedMetric =
    "yuzu_server_outbound_retention_payloads_dropped_total";
constexpr const char* kDeclinesMetric = "yuzu_server_outbound_retention_declines_total";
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

// The one statement the payload pass runs in the helper's update mode. A compile-time constant, as
// the helper's trusted-constants contract requires. It empties the variable values and stamps the
// drop; it leaves `updated_at` alone, so the evidence window keeps counting from the end of the
// request, and the stamp makes `kPayloadDroppableAtSql` NULL, so the row is not selected again.
// `now()` is the database's own clock.
constexpr const char* kPayloadDropSetSql = "variables = ''::bytea, payload_dropped_at = now()";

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

/// The payload drop. Decisions, part by part:
///  - Timestamp: the store's own expression, which is NULL for a request that has not ended, for a
///    `dead` request that carries an ordering key (it holds its key, and the payload a replay would
///    need, until an operator releases it) and for a request whose payload is already dropped. A
///    NULL timestamp is never expired, never a survivor and never changed, so such a row is not
///    selected at any age and a dropped row is not selected twice. The audit flags are not part of
///    it: the pass removes values, and the audit row an owed flag stands for is written from
///    identifiers, not from the variables.
///  - The statement is the helper's update mode (`update_set_sql`). Its SET stamps the drop, which
///    makes the timestamp expression NULL, as the helper's contract for update mode requires.
///  - Part 6, missing anchor: Decline. The drop cannot be undone, and a pass at the wrong time
///    costs one hour, never data.
///  - Neither optional statement slot is used, and the pass has its own lock, anchor, settled
///    marker and fact set, so a decline here never marks the request or the tombstone pass.
///  - No lock wait bound of its own: the pool's bound applies.
pg::ClockGuardedPruneSpec payload_spec() {
    return pg::ClockGuardedPruneSpec{
        .store_label = kPayloadStoreLabel,
        .target_table = kRequestTable,
        .ts_column = kPayloadDroppableAtSql,
        .now_expr = kNowMsExpr,
        .meta_table = kMetaTable,
        .anchor_key = "payload_prune_anchor",
        .settled_key = "payload_prune_settled",
        .facts_key = "payload_prune_facts",
        .advisory_lock_key = "hashtextextended('outbound_request_store:retention_payload', 0)",
        .retention_window = kPayloadRetentionMs,
        .big_step_floor = kBigStepFloorMs,
        .implausibility_bound = kImplausibilityBoundMs,
        .min_plausible_reading = kMinPlausibleReadingMs,
        .cap_per_pass = kPayloadDropCapPerPass,
        .missing_anchor = pg::MissingAnchorPolicy::Decline,
        .update_set_sql = kPayloadDropSetSql,
    };
}

/// The request prune. Decisions, part by part:
///  - Timestamp: the store's own expression, which is NULL for a request that has not ended, for a
///    `dead` request that carries an ordering key (it blocks its key until an operator releases it)
///    and for an ended one whose audit row is still owed. A NULL timestamp is never expired, never
///    a survivor and never deleted, so such a row is not selected at any age. It does not depend on
///    the payload drop, so a request whose payload was dropped and one whose payload was not are
///    deleted alike.
///  - Part 6, missing anchor: Decline. A request row is not regenerable and its delete cannot be
///    undone; a pass at the wrong time costs one hour, never data.
///  - The tombstone is written by the store's row trigger inside the guard's own delete, so the
///    guard's two optional statement slots stay empty.
///  - No lock wait bound of its own: the pool's bound applies. An operator's replay writes a `dead`
///    request that has no key, which a pass can select once it is old, so the delete can wait for
///    that row's lock (the payload drop skips a locked row instead). A replayed request is
///    `pending` and has no timestamp, so a later pass does not select it, and a delete that was
///    already waiting for the row finds its new version not due and keeps it, because the helper's
///    delete repeats the age test on the row it is about to remove.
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

const char* retention_decline_reason(const pg::ClockGuardedPruneOutcome& outcome) noexcept {
    if (!outcome.declined)
        return nullptr;
    switch (outcome.anomaly) {
    case audit_retention::Anomaly::NoAnchor:
        return kReasonNoAnchor;
    case audit_retention::Anomaly::Wipe:
        return kReasonWipe;
    case audit_retention::Anomaly::Step:
        return kReasonStep;
    case audit_retention::Anomaly::BadState:
        return kReasonBadState;
    case audit_retention::Anomaly::None:
        break;
    }
    // A declined pass always carries an anomaly; an outcome that does not is read as the worst one.
    return kReasonBadState;
}

OutboundRequestRetention::OutboundRequestRetention(pg::PgPool& pool,
                                                   const OutboundRequestStore& store)
    : pool_(pool), store_(store) {}

void OutboundRequestRetention::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (!metrics_)
        return;
    metrics_->describe(kPassesMetric, "Outbound retention passes by target and result, per replica",
                       "counter");
    metrics_->describe(kDeletedMetric, "Rows deleted by outbound retention passes, by target",
                       "counter");
    metrics_->describe(kPayloadsDroppedMetric,
                       "Outbound requests whose variable values were removed by retention",
                       "counter");
    metrics_->describe(
        kDeclinesMetric,
        "Outbound retention passes declined by the clock guard, by target and reason", "counter");
    metrics_->describe(kTombstonesMetric,
                       "Outbound dedup tombstones held after the last tombstone pass", "gauge");
    for (const char* target : {kTargetPayload, kTargetRequest, kTargetTombstone}) {
        for (const char* result :
             {kResultDeleted, kResultNothingDue, kResultDeclinedClock, kResultDeclinedBootstrap,
              kResultSkippedLock, kResultLockHeld, kResultError})
            metrics_->counter(kPassesMetric, {{"target", target}, {"result", result}});
        for (const char* reason : {kReasonNoAnchor, kReasonWipe, kReasonStep, kReasonBadState})
            metrics_->counter(kDeclinesMetric, {{"target", target}, {"reason", reason}});
    }
    // The payload pass changes rows and deletes none, so it has no deleted series.
    for (const char* target : {kTargetRequest, kTargetTombstone})
        metrics_->counter(kDeletedMetric, {{"target", target}});
    metrics_->counter(kPayloadsDroppedMetric);
    metrics_->gauge(kTombstonesMetric);
}

void OutboundRequestRetention::count_pass(const char* target, const char* result) {
    if (metrics_)
        metrics_->counter(kPassesMetric, {{"target", target}, {"result", result}}).increment();
}

int OutboundRequestRetention::finish_pass(const char* target,
                                          const pg::ClockGuardedPruneOutcome& outcome) {
    count_pass(target, retention_result_label(outcome));
    if (const char* reason = retention_decline_reason(outcome)) {
        if (metrics_)
            metrics_->counter(kDeclinesMetric, {{"target", target}, {"reason", reason}})
                .increment();
        // The guard logs the anomaly as a number; this names the stage and the reason. No request
        // value, key or reference is in it.
        spdlog::warn("outbound request retention: {} pass declined: {}; no row was changed", target,
                     reason);
    }
    if (outcome.error)
        return -1;
    if (outcome.deleted > 0 && metrics_) {
        // The payload pass reports the rows it changed; the other two report the rows they deleted.
        if (std::strcmp(target, kTargetPayload) == 0)
            metrics_->counter(kPayloadsDroppedMetric)
                .increment(static_cast<double>(outcome.deleted));
        else
            metrics_->counter(kDeletedMetric, {{"target", target}})
                .increment(static_cast<double>(outcome.deleted));
    }
    return outcome.deleted;
}

void OutboundRequestRetention::refresh_tombstone_gauge() {
    if (!metrics_)
        return;
    auto lease = pool_.try_acquire_for(kCountTimeout);
    if (!lease)
        return;
    const pg::PgResult res =
        pg::exec_params(lease.get(), "SELECT count(*) FROM outbound_request_store.dedup_tombstone",
                        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1 ||
        PQgetisnull(res.get(), 0, 0)) {
        spdlog::warn(
            "outbound_request_retention: {}",
            pg::query_failure_detail("tombstone count failed", PQresultErrorMessage(res.get())));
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

int OutboundRequestRetention::run_payload_pass() {
    pg::ClockGuardedPruneOutcome outcome;
    if (!store_.is_open()) {
        outcome.error = true;
        return finish_pass(kTargetPayload, outcome);
    }
    try {
        outcome = pg::run_clock_guarded_prune(pool_, payload_spec(), kPassTimeout);
    } catch (const std::exception& ex) {
        spdlog::error("outbound_request_retention: payload pass failed: {}", ex.what());
        outcome = pg::ClockGuardedPruneOutcome{};
        outcome.error = true;
    }
    // A drop changes no state that the depth gauges count, so the payload pass reads none.
    return finish_pass(kTargetPayload, outcome);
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
    // Rows left the terminal-state gauges of the store; they are read once, when the drain ends
    // (finish_request_drain), not after each statement.
    if (deleted > 0)
        request_rows_deleted_.store(true, std::memory_order_release);
    return deleted;
}

void OutboundRequestRetention::finish_request_drain() {
    if (request_rows_deleted_.exchange(false, std::memory_order_acq_rel))
        store_.refresh_depth_gauges();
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
