/**
 * imprint_verdict.hpp -- the pure decisions about how current the index is (ADR-3019 D13): when another pass over a
 * volume is due. Time is in seconds, as the store's times are. No I/O.
 */
#pragma once

#include <cstdint>

namespace yuzu::imprint {

/// How long a finished pass over a volume stands before the next one starts: the wall clock only schedules a pass,
/// it never says what is current (that is the stored pass counters).
inline constexpr int64_t kReconcileIntervalSeconds = 24 * 60 * 60;

/// Whether a volume whose last pass ended at `ended_at` is due another at `now`. A clock that reads behind
/// `ended_at` was set back, and the pass runs now rather than waiting out a time that may never come.
[[nodiscard]] constexpr bool reconcile_due(int64_t now, int64_t ended_at, int64_t interval) noexcept {
    return now < ended_at || now - ended_at >= interval;
}

} // namespace yuzu::imprint
