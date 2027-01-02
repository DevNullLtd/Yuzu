/**
 * component_slice.hpp -- how one slice of the component walk is admitted and paced. Pure: the clock, the
 * sleep, the load reader and the lock are the caller's, so a unit test drives all of it with fakes and
 * counts the filesystem calls it makes.
 *
 * THE ORDER OF A SLICE, in which every refusal comes before any work: (1) the cursor's seal is opened and the
 * request it was issued for compared with this one (a token this request cannot have been issued for, damaged,
 * not ours or sealed under another key, is answered `bad_cursor`); (2) the slot is tried (another walk holds
 * it: `walk_in_progress`, no load reading taken); (3) the device load is checked (LoadTracker::precheck, which
 * may wait out its measuring window; a busy device: `device_busy`); (4) the targets are planned, inside the
 * slot, which reads the mount table, opens the roots and lists the python parents; (5) the cursor's plan is
 * compared with the plan the targets made (a plan the disk changed between two slices: `bad_cursor`); (6) the
 * walk. Each refusal is one status row (refusal_answer, refusal_sweep): a refused slice searched nothing and takes
 * no cursor. The caller counts them as an unfinished collection. One token is refused after the mount table
 * was read: one whose plan differs from the targets' only by what the disk made of them (step 5).
 *
 * ONE SLICE. A slice is kSliceWall long. The walk's own wall is kWalkWall, so kAnswerReserve is left for the
 * rows the answer builds after the walk (the listing tail is never what the reserve is spent on: the walk's
 * deadline is the governor's, and the governor never sleeps to or past it). paced() puts the governor's pace
 * before every listing and every file open and times each listing for its back-off; a device that has stayed
 * busy turns yield_due on, which the caller hands the walk as SliceState::yield: the slice ends with its rows, its
 * position, its coverage row and its cursor, and answers `device_busy` as its cause.
 */
#pragma once

#include "component_cursor.hpp"
#include "component_legs.hpp" // Targets, SweepTargets (the portable part)
#include "component_scan.hpp"
#include "component_sweep.hpp"

#include <file_search_governor.hpp>

#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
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
inline constexpr std::string_view kBadCursor = "bad_cursor";

/// The governor's limits for a slice: the pass's (one stall ends it) over the walk's wall.
[[nodiscard]] inline fsr::GovernorLimits slice_limits() {
    fsr::GovernorLimits l = pass_limits();
    l.slice = std::chrono::duration_cast<std::chrono::milliseconds>(kWalkWall);
    return l;
}

/// Runs `run()` when the slot is free (else `refuse(walk_in_progress)`, no load reading taken) and the device
/// is not busy (else `refuse(device_busy)`). The slot is only tried, never waited on, and is released on every
/// exit, a throw included.
template <class Run, class Refuse>
[[nodiscard]] auto admit_slice(std::mutex& slot, const std::function<bool()>& device_busy, Run&& run,
                               Refuse&& refuse) -> std::invoke_result_t<Run> {
    std::unique_lock<std::mutex> lock(slot, std::try_to_lock);
    if (!lock.owns_lock())
        return std::forward<Refuse>(refuse)(kWalkInProgress);
    if (device_busy && device_busy())
        return std::forward<Refuse>(refuse)(kDeviceBusy);
    return std::forward<Run>(run)();
}

/// The limits of one kind's walk, as the sweep applies them to it.
[[nodiscard]] inline WalkLimits limits_of(Kind k) {
    switch (k) {
    case Kind::python:
        return python_limits();
    case Kind::native:
        return native_limits();
    case Kind::java:
    case Kind::node:
        break;
    }
    return WalkLimits{};
}

[[nodiscard]] inline PlanKind plan_kind_of(Kind k, const std::vector<std::string>& roots) {
    const WalkLimits l = limits_of(k);
    return {std::string(kind_action(k)), roots, l.max_depth, l.max_rows_per_anchor, l.max_rows};
}

/// What the cursor of `kind`'s own action is bound to: the roots (or the one operator root) the leg planned and
/// the mount lists it refuses.
[[nodiscard]] inline WalkPlan plan_of_action(std::string_view os, Kind kind, std::string_view operator_root,
                                             const Targets& t) {
    WalkPlan p;
    p.os = os;
    p.action = kind_action(kind);
    p.operator_root = operator_root;
    p.kinds.push_back(plan_kind_of(kind, t.roots));
    p.network_mounts = t.network_mounts;
    p.local_mounts = t.local_mounts_below;
    p.max_dir_entries = limits_of(kind).max_dir_entries;
    p.max_row_bytes = limits_of(kind).max_row_bytes;
    return p;
}

/// The same for `sweep`: each requested kind that has a leg, over the union's mount list.
[[nodiscard]] inline WalkPlan plan_of_sweep(std::string_view os, const KindSet& requested, const SweepTargets& st,
                                            const SweepLimits& limits) {
    WalkPlan p;
    p.os = os;
    p.action = kSweepAction;
    for (std::size_t i = 0; i < kKinds; ++i)
        if (requested[i] && st.kinds[i])
            p.kinds.push_back(plan_kind_of(static_cast<Kind>(i), st.kinds[i]->roots));
    p.network_mounts = st.all.network_mounts;
    p.max_dir_entries = limits.max_dir_entries;
    p.max_row_bytes = limits.max_output_bytes;
    return p;
}

/// What a request of java, native, python or node names before any target is planned: the plan with no roots
/// and no mount lists (the OS, the action, the operator root's text, the kind and its own bounds).
[[nodiscard]] inline PlanHash request_of_action(std::string_view os, Kind kind, std::string_view operator_root) {
    return plan_hash(plan_of_action(os, kind, operator_root, Targets{}));
}

/// The same for `sweep`: each kind asked for, with no roots.
[[nodiscard]] inline PlanHash request_of_sweep(std::string_view os, const KindSet& requested,
                                               const SweepLimits& limits) {
    SweepTargets none;
    for (std::size_t i = 0; i < kKinds; ++i)
        if (requested[i])
            none.kinds[i] = Targets{};
    return plan_hash(plan_of_sweep(os, requested, none, limits));
}

/// What a `sweep` request is read from: `kinds` (absent = every kind) and `cursor` (empty = the first slice of a
/// pass). No other parameter is read, `root` included. Both views are into `params`' own storage.
struct SweepRequest {
    std::optional<std::string_view> kinds;
    std::string_view cursor;
};

template <class P>
[[nodiscard]] SweepRequest read_sweep_request(const P& params) {
    SweepRequest req;
    if (params.has("kinds"))
        req.kinds = params.get("kinds");
    req.cursor = params.get("cursor");
    return req;
}

/// One slice of a pass, in the order the banner gives: the cursor's seal and request first (refused:
/// `bad_cursor`), then the slot and the device (refused: `walk_in_progress`, `device_busy`), then `plan()` (the
/// targets are planned in here, and the plan returned) and the cursor's plan against it (refused: `bad_cursor`),
/// and only then `walk(pass)` with `yield` set as the slice's yield hook. `refuse(cause)` builds the answer of a
/// refused slice.
template <class Plan, class Walk, class Refuse>
[[nodiscard]] auto run_slice(std::mutex& slot, std::string_view cursor, const CursorKey& key, const PlanHash& request,
                             const std::function<bool()>& device_busy, const std::function<bool()>& yield,
                             Plan&& plan, Walk&& walk, Refuse&& refuse) -> std::invoke_result_t<Walk, PassContext&> {
    PassContext pass;
    pass.key = key;
    pass.request = request;
    if (!cursor.empty()) {
        pass.previous = open_cursor(cursor, key, request);
        if (!pass.previous)
            return refuse(kBadCursor);
    }
    return admit_slice(
        slot, device_busy,
        [&] {
            pass.plan = plan_hash(std::forward<Plan>(plan)());
            if (pass.previous) {
                if (pass.previous->cursor.query_hash != pass.plan)
                    return refuse(kBadCursor);
                pass.state.resume = resume_of(*pass.previous);
            }
            pass.state.yield = yield;
            return std::forward<Walk>(walk)(pass);
        },
        refuse);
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
    a.refused = true;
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
