#pragma once

/// @file poll_record_degrade_metric.hpp
/// The registry side of `yuzu_server_poll_record_lookup_degraded_total{surface, reason}`
/// (live_outcome.hpp holds the closed vocabulary). Kept apart from that PURE header so a route that
/// only needs to REPORT a degrade is handed a `PollRecordDegradeFn` and includes no metrics header.

#include "live_outcome.hpp"

#include <yuzu/metrics.hpp>

#include <string>
#include <string_view>

namespace yuzu::server::live {

/// Count one degraded dispatch-record read. `surface` and `reason` are raw text: each is collapsed
/// onto its closed label set (an unknown value becomes `other`), so a caller-supplied string is
/// never a label value. Observability must never fail a request: a null registry counts nothing and
/// any exception is swallowed.
inline void count_poll_record_degrade(yuzu::MetricsRegistry* metrics, std::string_view surface,
                                      std::string_view reason) noexcept {
    if (metrics == nullptr)
        return;
    try {
        metrics
            ->counter(kPollRecordLookupDegradedMetric,
                      {{"surface", std::string(poll_record_degrade_surface_label(surface))},
                       {"reason", std::string(record_lookup_degrade_label(reason))}})
            .increment();
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The callback a route is handed. Borrows `metrics`, which must outlive every route.
[[nodiscard]] inline PollRecordDegradeFn make_poll_record_degrade_fn(yuzu::MetricsRegistry* metrics) {
    return [metrics](std::string_view surface, std::string_view reason) {
        count_poll_record_degrade(metrics, surface, reason);
    };
}

} // namespace yuzu::server::live
