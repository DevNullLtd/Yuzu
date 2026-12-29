/**
 * imprint_verdict.hpp -- the pure decisions about how current the index is (ADR-3019 D13): when another pass over a
 * volume is due, and the two enums the store and the verdict share. Time is in seconds, as the store's times are.
 * No I/O.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::imprint {

/// A volume's state (ADR-3019 D6). `partial` is an answer verdict and is never a volume state.
enum class VolumeState { building, current, reconciling, capped, unsupported, detached };
inline constexpr std::size_t kVolumeStateCount = 6;
static_assert(static_cast<std::size_t>(VolumeState::detached) + 1 == kVolumeStateCount,
              "every VolumeState has a slot");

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

/// What decides a volume's state. Every field is a count or flag the store holds; none is read from a clock.
/// `state` is the stored state: `unsupported` and `detached` are set by the volume sync, not by these facts.
struct VolumeFacts {
    VolumeState state{VolumeState::building};
    bool capped{false};  ///< the byte budget holds
    int64_t pass{1};     ///< 1 is the baseline, N the Nth reconcile pass
    bool walking{true};  ///< the pass has not reached its end
    int64_t coverage_generation{0}; ///< the last pass that ended clean, 0 if none did
    int64_t doomed_dirs{0};         ///< directories marked for removal and not yet removed
    int64_t gaps{0};                ///< gap rows
    int64_t failed{0};              ///< failed rows
    int64_t evicted{0};             ///< evicted rows
    int64_t unadmitted{0};          ///< unadmitted rows
};

/// A pass left nothing behind that it did not cover. Files waiting for a hash, unreadable, unstable or skipped
/// are not part of this: they make an answer partial (`verdict_of`) and never change a state (ADR-3019 D7).
[[nodiscard]] constexpr bool pass_clean(const VolumeFacts& f) noexcept {
    return f.doomed_dirs == 0 && f.gaps == 0 && f.failed == 0 && f.evicted == 0 && f.unadmitted == 0;
}

/// The state the facts say (ADR-3019 D6, D13). The baseline reads `building` however it ended: a volume is
/// `current` only once a pass that began after the baseline ended with nothing left out.
[[nodiscard]] constexpr VolumeState volume_state_after(const VolumeFacts& f) noexcept {
    if (f.state == VolumeState::unsupported || f.state == VolumeState::detached)
        return f.state;
    if (f.capped)
        return VolumeState::capped;
    if (f.pass < 2)
        return VolumeState::building;
    return !f.walking && pass_clean(f) ? VolumeState::current : VolumeState::reconciling;
}

/// The last pass that ended clean once the facts are settled: this pass when it ended clean after the baseline,
/// else the one stored.
[[nodiscard]] constexpr int64_t coverage_generation_after(const VolumeFacts& f) noexcept {
    return f.pass >= 2 && !f.walking && pass_clean(f) ? f.pass : f.coverage_generation;
}

/// Why an answer is partial, by ADR-3019 D13 class (counts where known).
enum class Reason : std::uint8_t {
    excluded,    ///< directories left out by the operator or by the agent's own store
    placeholder, ///< cloud placeholder files
    evicted,     ///< subtrees the byte budget removed
    unadmitted,  ///< subtrees the budget never admitted
    unsupported, ///< volumes the index does not cover
    reconciling, ///< volumes still being walked, or scopes whose records a walk invalidated
    failed,      ///< scopes whose work timed out or failed
    pending,     ///< files known and not yet hashed
    capped,      ///< volumes held at the byte budget (their removed subtrees are `evicted`)
    detached,    ///< volumes not attached: unknown until they are
    unreadable,  ///< files that could not be read
    unstable,    ///< files that would not stay stable
    skipped,     ///< files passed over for good
    no_volume,   ///< no volume is indexed: nothing is covered
};
inline constexpr std::size_t kReasonCount = 14;
static_assert(static_cast<std::size_t>(Reason::no_volume) + 1 == kReasonCount, "every Reason has a slot");

[[nodiscard]] constexpr const char* to_string(Reason r) noexcept {
    switch (r) {
    case Reason::excluded:
        return "excluded";
    case Reason::placeholder:
        return "placeholder";
    case Reason::evicted:
        return "evicted";
    case Reason::unadmitted:
        return "unadmitted";
    case Reason::unsupported:
        return "unsupported";
    case Reason::reconciling:
        return "reconciling";
    case Reason::failed:
        return "failed";
    case Reason::pending:
        return "pending";
    case Reason::capped:
        return "capped";
    case Reason::detached:
        return "detached";
    case Reason::unreadable:
        return "unreadable";
    case Reason::unstable:
        return "unstable";
    case Reason::skipped:
        return "skipped";
    case Reason::no_volume:
        return "no_volume";
    }
    return "failed";
}

/// Whether a scope or file of this reason belongs to the remainder a walk must cover (ADR-3019 D13). A detached
/// volume, a file that could not be read or would not stay stable, and a volume held at the cap (its removed
/// subtrees are `evicted`) stay partial with their reason but are not in it.
[[nodiscard]] constexpr bool in_remainder(Reason r) noexcept {
    switch (r) {
    case Reason::excluded:
    case Reason::placeholder:
    case Reason::evicted:
    case Reason::unadmitted:
    case Reason::unsupported:
    case Reason::reconciling:
    case Reason::failed:
    case Reason::pending:
        return true;
    case Reason::capped:
    case Reason::detached:
    case Reason::unreadable:
    case Reason::unstable:
    case Reason::skipped:
    case Reason::no_volume:
        return false;
    }
    return true;
}

/// The coverage reasons the walk writes by name (a gap takes its reason from its cause: `to_token(cause)`; the
/// operator and own-store reasons are imprint_exclusions.hpp's). Every writer and reader names them here.
inline constexpr std::string_view kReasonPlaceholder = "placeholder";
inline constexpr std::string_view kReasonEntryUnreadable = "entry_unreadable";
inline constexpr std::string_view kReasonPositionLost = "position_lost";
inline constexpr std::string_view kReasonGapsDropped = "gaps_dropped";
inline constexpr std::string_view kReasonDirectoryReplaced = "directory_replaced";
inline constexpr std::string_view kReasonWalkStalled = "walk_stalled";
inline constexpr std::string_view kReasonReadNotStarted = "read_not_started";
inline constexpr std::string_view kReasonPlanPartial = "plan_partial";
inline constexpr std::string_view kReasonRootUnreadable = "root_unreadable";
inline constexpr std::string_view kReasonVolumeReplaced = "volume_replaced";
inline constexpr std::string_view kReasonNotifyGap = "notify_gap"; ///< change records of the volume were lost

/// The reason a stored coverage row has. A stalled walk is work that timed out; every other gap is a scope whose
/// records a walk invalidated or has not yet written again.
[[nodiscard]] constexpr Reason reason_of(CoverageKind kind, std::string_view reason) noexcept {
    switch (kind) {
    case CoverageKind::excluded:
        return reason == kReasonPlaceholder ? Reason::placeholder : Reason::excluded;
    case CoverageKind::evicted:
        return Reason::evicted;
    case CoverageKind::unadmitted:
        return Reason::unadmitted;
    case CoverageKind::gap:
        return reason == kReasonWalkStalled ? Reason::failed : Reason::reconciling;
    case CoverageKind::failed:
        return Reason::failed;
    }
    return Reason::failed;
}

/// The reason a file in this stored hash state keeps an answer partial; a hashed file keeps none.
[[nodiscard]] constexpr std::optional<Reason> reason_of_hash_state(std::string_view state) noexcept {
    if (state == "pending")
        return Reason::pending;
    if (state == "unreadable")
        return Reason::unreadable;
    if (state == "unstable")
        return Reason::unstable;
    if (state == "skipped")
        return Reason::skipped;
    return std::nullopt;
}

/// What a device holds, volume by volume and reason by reason. A volume the index does not walk (unsupported,
/// detached) adds itself by its state only: its coverage rows are the reason it reads so, not further counts.
struct DeviceFacts {
    std::array<int64_t, kVolumeStateCount> volumes{}; ///< volumes per VolumeState
    std::array<int64_t, kReasonCount> counted{}; ///< what rows and files hold, per Reason

    constexpr void add_volume(VolumeState s) noexcept { ++volumes[static_cast<std::size_t>(s)]; }
    constexpr void add(Reason r, int64_t n) noexcept { counted[static_cast<std::size_t>(r)] += n; }
};

/// An answer's verdict (ADR-3019 D7): `complete` only when nothing is left out, with every reason it is partial
/// and how many each holds.
struct CoverageVerdict {
    bool complete{false};
    std::array<int64_t, kReasonCount> counts{};
    [[nodiscard]] constexpr int64_t count(Reason r) const noexcept { return counts[static_cast<std::size_t>(r)]; }
};

[[nodiscard]] constexpr CoverageVerdict verdict_of(const DeviceFacts& f) noexcept {
    const auto vol = [&](VolumeState s) { return f.volumes[static_cast<std::size_t>(s)]; };
    CoverageVerdict v;
    v.counts = f.counted;
    const auto raise = [&](Reason r, int64_t n) { v.counts[static_cast<std::size_t>(r)] += n; };
    // The reconciling count sums the volumes in a pass and the scopes of gap rows on purpose: any non-zero
    // count makes the answer partial.
    raise(Reason::reconciling, vol(VolumeState::building) + vol(VolumeState::reconciling));
    raise(Reason::capped, vol(VolumeState::capped));
    raise(Reason::unsupported, vol(VolumeState::unsupported));
    raise(Reason::detached, vol(VolumeState::detached));
    int64_t volumes = 0;
    for (const auto n : f.volumes)
        volumes += n;
    if (volumes == 0)
        raise(Reason::no_volume, 1);
    v.complete = true;
    for (const auto n : v.counts)
        v.complete = v.complete && n == 0;
    return v;
}

/// The verdict as one log line's text: `complete`, or `partial` with each reason that holds and its count.
[[nodiscard]] inline std::string describe(const CoverageVerdict& v) {
    if (v.complete)
        return "complete";
    std::string out = "partial:";
    for (std::size_t i = 0; i < kReasonCount; ++i) {
        if (v.counts[i] != 0)
            out += std::format(" {}={}", to_string(static_cast<Reason>(i)), v.counts[i]);
    }
    return out;
}

} // namespace yuzu::imprint
