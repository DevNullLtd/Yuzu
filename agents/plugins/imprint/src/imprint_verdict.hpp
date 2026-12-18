/**
 * imprint_verdict.hpp -- the pure decisions about how current the index is (ADR-3019 D13): when another pass over a
 * volume is due, and the two enums the store and the verdict share. Time is in seconds, as the store's times are.
 * No I/O.
 */
#pragma once

#include <cstdint>

namespace yuzu::imprint {

/// A volume's state (ADR-3019 D6). `partial` is an answer verdict and is never a volume state.
enum class VolumeState { building, current, reconciling, capped, unsupported, detached };

[[nodiscard]] constexpr const char* to_string(VolumeState s) noexcept {
    switch (s) {
    case VolumeState::building:
        return "building";
    case VolumeState::current:
        return "current";
    case VolumeState::reconciling:
        return "reconciling";
    case VolumeState::capped:
        return "capped";
    case VolumeState::unsupported:
        return "unsupported";
    case VolumeState::detached:
        return "detached";
    }
    return "building";
}

/// A scope an answer cannot vouch for (ADR-3019 D13).
enum class CoverageKind { excluded, evicted, unadmitted, gap, failed };

[[nodiscard]] constexpr const char* to_string(CoverageKind k) noexcept {
    switch (k) {
    case CoverageKind::excluded:
        return "excluded";
    case CoverageKind::evicted:
        return "evicted";
    case CoverageKind::unadmitted:
        return "unadmitted";
    case CoverageKind::gap:
        return "gap";
    case CoverageKind::failed:
        return "failed";
    }
    return "failed";
}

/// How long a finished pass over a volume stands before the next one starts: the wall clock only schedules a pass,
/// it never says what is current (that is the stored pass counters).
inline constexpr int64_t kReconcileIntervalSeconds = 24 * 60 * 60;

/// Whether a volume whose last pass ended at `ended_at` is due another at `now`. A clock that reads behind
/// `ended_at` was set back, and the pass runs now rather than waiting out a time that may never come.
[[nodiscard]] constexpr bool reconcile_due(int64_t now, int64_t ended_at, int64_t interval) noexcept {
    return now < ended_at || now - ended_at >= interval;
}

} // namespace yuzu::imprint
