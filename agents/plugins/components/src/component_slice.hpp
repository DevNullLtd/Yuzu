/**
 * component_slice.hpp -- how one slice of the component walk is admitted and paced. Pure: the clock, the
 * sleep, the load reader and the lock are the caller's, so a unit test drives all of it with fakes and
 * counts the filesystem calls it makes.
 *
 * ONE WALK AT A TIME. admit_slice try-locks the plugin's slot: a second walk is answered
 * `walk_in_progress` at once (no load reading taken). A free slot is followed by the device load check
 * (LoadTracker::precheck, which may wait out its measuring window): a busy device is answered `device_busy`.
 * Both answers are one status row (refusal_answer, refusal_sweep) built before any plan, listing or open: a
 * refused slice searched nothing and takes no cursor. The caller counts them as an unfinished collection.
 *
 * ONE SLICE. A slice is kSliceWall long. The walk's own wall is kWalkWall, so kAnswerReserve is left for the
 * rows the answer builds after the walk (the listing tail is never what the reserve is spent on: the walk's
 * deadline is the governor's, and the governor never sleeps to or past it). paced() puts the governor's pace
 * before every listing and every file open and times each listing for its back-off; a device that has stayed
 * busy turns yield_due on, which the caller hands the walk as SliceState::yield: the slice ends as an ordinary
 * slice end, with its position, its coverage row and its cursor.
 */
#pragma once

#include "component_scan.hpp"
#include "component_sweep.hpp"

#include <file_search_governor.hpp>

#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace yuzu::components {

namespace fsr = yuzu::shared::file_search;

inline constexpr std::chrono::milliseconds kSliceWall{45'000};
inline constexpr std::chrono::milliseconds kAnswerReserve{2'000};
inline constexpr std::chrono::seconds kWalkWall{43};
static_assert(kWalkWall + kAnswerReserve == kSliceWall);

inline constexpr std::string_view kWalkInProgress = "walk_in_progress";
inline constexpr std::string_view kDeviceBusy = "device_busy";

/// The governor's limits for a slice: the pass's (one stall ends it) over the walk's wall.
[[nodiscard]] inline fsr::GovernorLimits slice_limits() {
    fsr::GovernorLimits l = pass_limits();
    l.slice = std::chrono::duration_cast<std::chrono::milliseconds>(kWalkWall);
    return l;
}

/// Why a slice is not admitted: another walk holds the slot (no load reading is taken), or the device says
/// it is busy. Empty: the slice runs.
[[nodiscard]] inline std::string_view slice_busy(bool in_progress, const std::function<bool()>& device_busy) {
    if (in_progress)
        return kWalkInProgress;
    if (device_busy && device_busy())
        return kDeviceBusy;
    return {};
}

/// Runs `run()` when the slot is free and the device is not busy, else `refuse(cause)`. The slot is only
/// tried, never waited on, and is released on every exit, a throw included.
template <class Run, class Refuse>
[[nodiscard]] auto admit_slice(std::mutex& slot, const std::function<bool()>& device_busy, Run&& run,
                               Refuse&& refuse) -> std::invoke_result_t<Run> {
    std::unique_lock<std::mutex> lock(slot, std::try_to_lock);
    const std::string_view cause = slice_busy(!lock.owns_lock(), device_busy);
    return cause.empty() ? std::forward<Run>(run)() : std::forward<Refuse>(refuse)(cause);
}

/// The answer of a refused slice for one of java, native, python and node: its status row alone, constrained,
/// with `<os>:components:<cause>`. No row is a result and the typed result is CONSTRAINED/PARTIAL.
[[nodiscard]] inline Answer refusal_answer(std::string_view action, std::string_view os, std::string_view cause) {
    Answer a;
    a.verdict.tokens = component_token(os, cause);
    a.lines.push_back(yuzu::shared::format_status_row(action, a.verdict.level, a.verdict.tokens));
    return a;
}

/// The same for `sweep`: the sweep row alone.
[[nodiscard]] inline SweepAnswer refusal_sweep(std::string_view os, std::string_view cause) {
    SweepAnswer a;
    a.provenance = component_token(os, cause);
    a.lines.push_back(
        yuzu::shared::format_status_row(kSweepAction, yuzu::shared::StatusLevel::constrained, a.provenance));
    return a;
}

/// `fs` with the governor's pace before every listing and every file open, and each listing timed for the
/// governor's back-off. The result refers to `gov`, which must outlive it. A listing of the path a resumed
/// slice retraces is timed too: the back-off it can start is bounded (at most half of what is left of the
/// slice) and the next fast listing halves it.
[[nodiscard]] inline FsOps paced(const FsOps& fs, fsr::SliceGovernor& gov) {
    FsOps out = fs;
    const auto timed = [&gov, now = fs.now](auto&& listing) {
        gov.pace();
        const auto began = now ? now() : fsr::Clock::time_point{};
        auto result = listing();
        if (now)
            gov.note_listing(now() - began);
        return result;
    };
    out.list = [timed, list = fs.list](const std::string& dir, std::size_t cap) {
        return timed([&] { return list(dir, cap); });
    };
    if (fs.list_page)
        out.list_page = [timed, page = fs.list_page](const std::string& dir, const yuzu::shared::fs_walk::ListFloor& floor,
                                                     std::size_t cap, const std::function<bool()>& stop) {
            return timed([&] { return page(dir, floor, cap, stop); });
        };
    out.open_file = [&gov, open = fs.open_file](const std::string& path) {
        gov.pace();
        return open(path);
    };
    return out;
}

} // namespace yuzu::components
