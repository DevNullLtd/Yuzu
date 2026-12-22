#pragma once

/// @file four_eyes_critical_audit.hpp
/// Four-eyes P1: the ONE writer of a four-eyes CRITICAL audit row. A critical row records an
/// event that changes what the two-person guarantee covers (P1: the durable flag turned on or
/// off). Its action is from the closed list `FourEyesCriticalEvent`, it is written on the
/// caller's own transaction (`AuditStore::log_in_txn`) so it commits or rolls back with the
/// change it records, and `yuzu_four_eyes_critical_events_total{event}` moves only after the
/// caller's commit is confirmed (`count_four_eyes_critical_committed`). The alerts key on that
/// counter. Nothing else writes one of these actions: later four-eyes changes (P7, P8, P10) add
/// events to the closed list here.

#include <array>
#include <string>
#include <string_view>

#include <libpq-fe.h>

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

class AuditStore;

/// The closed list. Each value's audit action is `to_string(event)`. A new event is a reviewed
/// diff here, never a free string at a call site.
enum class FourEyesCriticalEvent : uint8_t {
    Enabled,  ///< the durable state was turned ON (a server started with the flag on)
    Disabled, ///< the durable state was turned OFF (a server started with the acknowledge option)
};

inline constexpr std::array<FourEyesCriticalEvent, 2> kAllFourEyesCriticalEvents{
    FourEyesCriticalEvent::Enabled, FourEyesCriticalEvent::Disabled};

/// The audit action of an event, also the `event` label of the counter.
[[nodiscard]] constexpr std::string_view to_string(FourEyesCriticalEvent e) noexcept {
    switch (e) {
    case FourEyesCriticalEvent::Enabled:
        return "four_eyes.enabled";
    case FourEyesCriticalEvent::Disabled:
        return "four_eyes.disabled";
    }
    return "";
}

/// The fields a critical row carries beyond its action. `principal` names who caused the change
/// (for a boot transition, the server itself: `system:four-eyes`), `detail` is a short
/// key=value text the helper sanitises through the audit store.
struct FourEyesCriticalRow {
    FourEyesCriticalEvent event;
    std::string principal;
    std::string detail;
};

/// Writes the critical row on `conn`, inside the caller's open transaction. Returns true iff the
/// INSERT succeeded; on false the caller MUST roll back (the transaction is aborted). Never counts
/// anything: the caller calls `count_four_eyes_critical_committed` after its commit.
[[nodiscard]] bool write_four_eyes_critical_in_txn(AuditStore& audit, PGconn* conn,
                                                   const FourEyesCriticalRow& row);

/// Counts ONE committed critical row: `AuditStore::count_committed("success")` and
/// `yuzu_four_eyes_critical_events_total{event}`. Call only after the commit is confirmed.
void count_four_eyes_critical_committed(AuditStore& audit, yuzu::MetricsRegistry* metrics,
                                        FourEyesCriticalEvent event) noexcept;

/// Pre-seeds `yuzu_four_eyes_critical_events_total{event}` at 0 for every event, so an alert on
/// an increase is meaningful from boot.
void seed_four_eyes_critical_metrics(yuzu::MetricsRegistry& metrics);

} // namespace yuzu::server
