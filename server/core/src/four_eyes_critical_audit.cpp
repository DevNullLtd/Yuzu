#include "four_eyes_critical_audit.hpp"

#include <yuzu/metrics.hpp>

#include "audit_store.hpp"

namespace yuzu::server {

namespace {
constexpr const char* kCriticalCounter = "yuzu_four_eyes_critical_events_total";
} // namespace

bool write_four_eyes_critical_in_txn(AuditStore& audit, PGconn* conn,
                                     const FourEyesCriticalRow& row) {
    AuditEvent ev;
    ev.principal = row.principal;
    ev.action = std::string(to_string(row.event));
    ev.target_type = "FourEyes";
    ev.target_id = "four_eyes_state";
    ev.detail = row.detail;
    ev.result = "success";
    return audit.log_in_txn(conn, ev);
}

void count_four_eyes_critical_committed(AuditStore& audit, yuzu::MetricsRegistry* metrics,
                                        FourEyesCriticalEvent event) noexcept {
    audit.count_committed("success");
    if (metrics == nullptr)
        return;
    try {
        metrics->counter(kCriticalCounter, {{"event", std::string(to_string(event))}}).increment();
    } catch (...) { // NOLINT(bugprone-empty-catch)
        // observability must never fail the caller after its commit
    }
}

void seed_four_eyes_critical_metrics(yuzu::MetricsRegistry& metrics) {
    for (const auto e : kAllFourEyesCriticalEvents)
        (void)metrics.counter(kCriticalCounter, {{"event", std::string(to_string(e))}});
}

} // namespace yuzu::server
