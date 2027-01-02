#pragma once

/**
 * component_sweep.hpp -- the `sweep` action of the components plugin: ONE walk for all
 * four component kinds, so the time and entry bounds hold per collection cycle instead of per kind.
 *
 * Portable: no OS header. It goes through the FsOps seam, so the unit test
 * (tests/unit/test_component_sweep.cpp) drives it over an in-memory tree and a fake clock. The walk
 * is walk_kinds() (component_walk.hpp) and the per-file readers are the four on-demand actions'
 * own: there is no second copy of an archive, metadata or header read.
 *
 * ONE SWEEP CALL IS ONE CYCLE (SweepLimits).
 *  - Time: one deadline, taken once after the roots are planned. No directory listing, file open or
 *    file read STARTS after it (the readers get a deadline-bounded copy of the filesystem); a call
 *    already in flight is not interrupted.
 *  - Entries: one counter for all kinds, never past max_entries (walk_kinds' rules).
 *  - Rows: each kind keeps its own caps (depth, rows per application folder, rows per kind: 20,000,
 *    native 5,000), and all kinds together hold at most max_rows rows and max_output_bytes bytes of
 *    row text, newlines counted. A sixteenth of each of those two budgets is kept for every walked
 *    kind, and rows take what is left as they are found. The first row that does not fit closes its
 *    kind with section_rows, and one whose text does not fit the byte budget closes it with budget_row_bytes;
 *    a kind with no further row is unaffected.
 *  - INTERLEAVED: each candidate is read as it is found, so at the deadline every kind has the rows
 *    found so far (a walk that used the whole budget would otherwise return none). A candidate
 *    whose reader returned after the deadline contributes NO row: its rows are dropped, so a
 *    half-read archive never becomes a row with an unreadable version. Every kept row was complete
 *    before the deadline, so there is no final-clock rule as in scan().
 *
 * Per kind the reported cause is the walk's if there is one, else the reader's.
 *
 * THE ANSWER: the `sweep` status row (constrained only when a shared budget ended the walk or the
 * root list could not be established), then one status row per requested kind, built as that kind's
 * own action builds it (a kind with no leg on this OS gets the planned row), then the comp rows,
 * kind by kind.
 */

#include "component_native_scan.hpp"
#include "component_pkg_scan.hpp"
#include "component_scan.hpp"
#include "component_walk.hpp"

#include <constraint_accumulator.hpp> // yuzu::shared::ConstraintAccumulator (agents/shared)
#include <planned_leg.hpp>            // yuzu::shared::format_planned_status_row (agents/shared)

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::components {

inline constexpr std::string_view kSweepAction = "sweep";

/// The component kinds. The order is the wire order, and the slot order of an OS leg's
/// SweepTargets.
enum class Kind { java, python, node, native };
inline constexpr std::size_t kKinds = 4;
static_assert(kKinds == kMaxWalkKinds);

/// Which kinds a request asks for, indexed by Kind.
using KindSet = std::array<bool, kKinds>;

inline constexpr std::array kKindActions{kJavaAction, kPythonAction, kNodeAction,
                                         kNativeAction}; // Kind order
static_assert(kKindActions.size() == kKinds);

/// The action that answers for one kind alone.
[[nodiscard]] constexpr std::string_view kind_action(Kind k) noexcept {
    return kKindActions[static_cast<std::size_t>(k)];
}

/// The `kinds` parameter: absent = all four, else a comma-separated list of kind names. nullopt for
/// an empty value, an unknown name or a repeated name.
[[nodiscard]] inline std::optional<KindSet> parse_kinds(std::optional<std::string_view> value) {
    if (!value)
        return KindSet{true, true, true, true};
    constexpr std::array<std::string_view, kKinds> names{"java", "python", "node",
                                                         "native"}; // Kind order
    KindSet out{};
    for (std::string_view rest = *value;;) {
        const auto comma = rest.find(',');
        const auto it = std::ranges::find(names, rest.substr(0, comma));
        if (it == names.end())
            return std::nullopt;
        bool& wanted = out[static_cast<std::size_t>(it - names.begin())];
        if (wanted)
            return std::nullopt;
        wanted = true;
        if (comma == std::string_view::npos)
            return out;
        rest.remove_prefix(comma + 1);
    }
}

/// The bounds of one cycle. Each kind's depth and row caps are its action's.
struct SweepLimits {
    std::chrono::seconds max_wall{45};
    std::optional<std::chrono::steady_clock::time_point> clock_start; // as WalkLimits::clock_start
    std::size_t max_entries{2000000};
    std::size_t max_dir_entries{50000};
    std::size_t max_rows{20000};
    // With the status rows, 3 MiB fits the software sync's 3.5 MiB capture cap; a caller on
    // LocalDispatcher's 2 MiB default sees `truncated` on a dense host.
    std::size_t max_output_bytes{3u * 1024 * 1024};
    PassContext* pass{nullptr}; // as WalkLimits::pass
};
static_assert(SweepLimits{}.max_wall == WalkLimits{}.max_wall &&
              SweepLimits{}.max_entries == WalkLimits{}.max_entries &&
              SweepLimits{}.max_dir_entries == WalkLimits{}.max_dir_entries);

/// One row budget of a cycle (rows, or bytes of row text): `floor`, a sixteenth of it, is kept for
/// each of the `walked` kinds, and rows take the `pool` the floors leave as they are found.
// ponytail: a kind that finds little keeps its floor unused, so with four kinds walked one dense
// kind gets at most 13/16 of each budget; hand floors back when the walk reports a finished kind if
// dense hosts need it.
struct SharedBudget {
    std::size_t floor{0};
    std::size_t pool{0};
    std::array<std::size_t, kKinds> used{};

    SharedBudget(std::size_t cap, std::size_t walked)
        : floor(cap / 16), pool(cap - walked * floor) {}

    /// Whether `n` more for `kind` still leaves every other walked kind its floor.
    [[nodiscard]] bool fits(std::size_t kind, std::size_t n) const {
        std::size_t over = 0;
        for (std::size_t k = 0; k < used.size(); ++k) {
            const std::size_t u = used[k] + (k == kind ? n : 0);
            if (u > floor)
                over += u - floor;
        }
        return over <= pool;
    }
};

/// What the sweep needs beside its roots: the two policies that differ by OS, and the native
/// parser.
struct SweepReaders {
    WalkPolicy java;   // the `scan` action's policy
    WalkPolicy native; // the `native` action's policy
    NativeParse parse;
};

struct SweptKind {
    ScanResult res;                 // rows stay empty; stop is the walk's cause, else the readers'
    std::vector<std::string> lines; // the comp rows, formatted as found
};

struct SweepResult {
    std::array<SweptKind, kKinds> kinds;
    std::vector<OrderedGap> gaps; // as SharedWalkResult::gaps
    std::size_t gaps_dropped{0};
    std::size_t entries{0};
    Stop shared_stop{Stop::complete};
    std::uint64_t elapsed_ms{0};
};

/**
 * One walk over every kind's `roots` (a kind with none is not walked), reading each candidate as it
 * is found. `root_order` is walk_kinds'.
 */
[[nodiscard]] inline SweepResult
sweep(const std::array<std::span<const std::string>, kKinds>& roots,
      std::span<const std::string> root_order, const SweepReaders& readers, const FsOps& fs,
      const SweepLimits& limits = {}) {
    SweepResult out;
    const auto started = limits.clock_start.value_or(fs.now());
    const auto deadline = started + limits.max_wall;
    const FsOps bounded = deadline_bounded(fs, deadline);

    const auto walk_of = [&roots](Kind k, WalkPolicy policy, const WalkLimits& l) {
        return KindWalk{roots[static_cast<std::size_t>(k)], std::move(policy), l.max_depth,
                        l.max_rows_per_anchor, l.max_rows, {}};
    };
    const std::array<KindWalk, kKinds> kinds{
        walk_of(Kind::java, readers.java, WalkLimits{}),
        walk_of(Kind::python, python_policy(), python_limits()),
        walk_of(Kind::node, node_policy(), WalkLimits{}),
        walk_of(Kind::native, readers.native, native_limits())};

    const auto with_roots = static_cast<std::size_t>(
        std::ranges::count_if(roots, [](const auto& r) { return !r.empty(); }));
    SharedBudget rows{limits.max_rows, with_roots};
    SharedBudget bytes{limits.max_output_bytes, with_roots};
    scan_detail::AnchorQuota quota{kinds[static_cast<std::size_t>(Kind::java)].max_rows_per_anchor,
                                   {}};

    const auto read_candidate = [&](std::size_t i, Candidate&& c) {
        if (bounded.now() >= deadline)
            return SinkVerdict::stop_time;
        const Kind kind = static_cast<Kind>(i);
        SweptKind& k = out.kinds[i];
        // The readers' first cause; the walk's, if it records one, replaces it below.
        const auto record = [&k](Stop s) {
            if (k.res.stop == Stop::complete)
                k.res.stop = s;
        };
        // Only `scan` has rows beyond one per candidate; a full folder's archives are not opened.
        if (kind == Kind::java && quota.full(c.root, c.anchor_app)) {
            record(Stop::anchor_rows);
            return SinkVerdict::more;
        }
        const std::size_t lines_before = k.lines.size();
        const std::size_t unreadable_before = k.res.version_unreadable;
        const Stop stop_before = k.res.stop;
        const std::size_t held = kind == Kind::java ? quota.held(c.root, c.anchor_app) : 0;
        bool full = false;
        bool bytes_full = false;
        const auto add = [&](Row&& r) {
            using scan_detail::Added;
            if (k.lines.size() >= kinds[i].max_rows || !rows.fits(i, 1)) {
                full = true;
                return Added::section_full;
            }
            if (kind == Kind::java && !quota.take(c.root, r.anchor_app)) {
                record(Stop::anchor_rows);
                return Added::anchor_full;
            }
            std::string line = format_component_row(r);
            if (!bytes.fits(i, line.size() + 1)) {
                full = bytes_full = true;
                return Added::section_full;
            }
            bytes.used[i] += line.size() + 1;
            ++rows.used[i];
            if (r.version_source == kSourceUnreadable)
                ++k.res.version_unreadable;
            k.lines.push_back(std::move(line));
            return Added::ok;
        };
        switch (kind) {
        case Kind::java:
            scan_detail::read_java(c, bounded, add, record);
            break;
        case Kind::python:
            pkg_detail::read_python(c, bounded, record, add);
            break;
        case Kind::node:
            pkg_detail::read_node(c, bounded, record, add);
            break;
        case Kind::native:
            native_detail::read_native(c, bounded, readers.parse, record, add);
            break;
        }
        if (bounded.now() >= deadline) {
            // The walk ends here. The shared counters are the slice's own and are left as they are;
            // the folder's count is carried by the cursor, so it is put back.
            k.lines.resize(lines_before);
            k.res.version_unreadable = unreadable_before;
            k.res.stop = stop_before;
            if (kind == Kind::java)
                quota.seed(c.root, c.anchor_app, held);
            return SinkVerdict::stop_time;
        }
        return bytes_full ? SinkVerdict::bytes_full : full ? SinkVerdict::kind_full : SinkVerdict::more;
    };

    SliceState* slice = limits.pass != nullptr ? &limits.pass->state : nullptr;
    if (slice != nullptr)
        slice->reader_rows = quota.hooks(static_cast<std::size_t>(Kind::java));
    const SharedWalkResult walked =
        walk_kinds(kinds, root_order, limits.max_entries, limits.max_dir_entries, bounded,
                    deadline, read_candidate, kMaxOrderedRetainedBytes, slice);
    if (slice != nullptr)
        slice->reader_rows = {}; // the hooks name this call's quota
    for (std::size_t i = 0; i < kKinds; ++i) {
        out.kinds[i].res.stats = walked.kinds[i].stats;
        if (walked.kinds[i].stop != Stop::complete)
            out.kinds[i].res.stop = walked.kinds[i].stop;
        // What the readers recorded is part of the pass's first cause: the next slice must have it.
        if (slice != nullptr && slice->more)
            slice->next.carry.kinds[i].stop = out.kinds[i].res.stop;
    }
    out.gaps = walked.gaps;
    out.gaps_dropped = walked.gaps_dropped;
    out.entries = walked.entries;
    out.shared_stop = walked.shared_stop;
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(fs.now() - started).count();
    out.elapsed_ms = elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0;
    return out;
}

// ---- the `sweep` action around the sweep: answer and emit ----

/// Everything one `sweep` says, built in full before the first write (as Answer is).
struct SweepAnswer {
    std::vector<std::string>
        lines; // the sweep row, one status row per requested kind, then the comp rows
    YuzuResultStatus status{YUZU_RESULT_STATUS_CONSTRAINED};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_PARTIAL};
    std::string provenance;
    std::uint64_t entries{0};    // of the pass so far, this slice included
    std::uint64_t elapsed_ms{0}; // likewise
    bool refused{false};         // the slice walked nothing: it has no figures to publish
};

/**
 * Sweep what the OS leg offers, or nothing. `Targets` is the leg's SweepTargets: `kinds[i]` (the
 * roots and skip counts of Kind i; empty = no leg for it on this OS) and `all` (what `make_fs`
 * builds the one filesystem over). An unreadable mount table (`all.mount_table_unreadable`) walks
 * nothing, `make_fs` is not even called, and the answer is constrained with that cause.
 * `on_pruned(action, count)` is called for python and node as answer_pkg calls it, and the count is
 * then cleared.
 *
 * Typed result: OK/FULL when the sweep row is supported and every requested kind that has a leg is
 * complete; UNAVAILABLE/UNKNOWN with the planned token when no requested kind has a leg; else
 * CONSTRAINED/PARTIAL with the constrained rows' tokens.
 */
template <class Targets, class MakeFs, class OnPruned>
[[nodiscard]] inline SweepAnswer
answer_sweep(std::string_view os, const KindSet& requested, const Targets& t,
             std::span<const std::string> root_order, MakeFs&& make_fs, const SweepReaders& readers,
             OnPruned&& on_pruned, const SweepLimits& limits = {}) {
    SweepResult res;
    const bool table_ok = !t.all.mount_table_unreadable;
    if (table_ok) {
        std::array<std::span<const std::string>, kKinds> roots;
        for (std::size_t i = 0; i < kKinds; ++i)
            if (requested[i] && t.kinds[i])
                roots[i] = t.kinds[i]->roots;
        const FsOps fs = make_fs(t.all);
        res = sweep(roots, root_order, readers, fs, limits);
    }

    SweepAnswer a;
    PassContext* const pass = limits.pass;
    // The two cost figures are the pass's totals: what the cursor this slice resumed from carries, plus this
    // slice's. Nothing is added to stored state, so a cursor answered twice gives the same totals.
    const WalkCarry* const carried = pass != nullptr && pass->previous ? &pass->previous->carry : nullptr;
    const auto total = [](std::uint64_t before, std::uint64_t slice) {
        return before + std::min(slice, std::numeric_limits<std::uint64_t>::max() - before);
    };
    a.entries = total(carried ? carried->pass_entries : 0, res.entries);
    a.elapsed_ms = total(carried ? carried->pass_ms : 0, res.elapsed_ms);
    // A slice of a pass: a slice that goes on is no cause of the walk's own, and a pass given up with work
    // left is never complete (pass_cause).
    PassStep step; // finished, unless the pass goes on
    Stop shared = res.shared_stop;
    if (pass != nullptr) {
        // sealed into the next cursor by step_pass (not read when the pass is over)
        pass->state.next.carry.pass_entries = a.entries;
        pass->state.next.carry.pass_ms = a.elapsed_ms;
        step = step_pass(pass->previous, pass->plan, pass->request, pass->key, pass->state,
                         res.gaps.size() + res.gaps_dropped);
        const bool work = std::ranges::any_of(pass->state.work_left, [](bool w) { return w; });
        shared = pass_cause(Stop::complete, work, step.what, pass->state.yielded);
        for (std::size_t i = 0; i < kKinds; ++i)
            res.kinds[i].res.stop = pass_cause(res.kinds[i].res.stop, pass->state.work_left[i], step.what,
                                                  pass->state.yielded);
    }
    yuzu::shared::ConstraintAccumulator why;
    std::string token;
    if (!table_ok)
        token = component_token(os, "mount_table_unreadable");
    else if (shared != Stop::complete)
        token = component_token(os, to_token(shared));
    if (!token.empty())
        why.add_failure(token);
    a.lines.push_back(yuzu::shared::format_status_row(kSweepAction,
                                                      token.empty()
                                                          ? yuzu::shared::StatusLevel::supported
                                                          : yuzu::shared::StatusLevel::constrained,
                                                      token));

    bool any_leg = false;
    for (std::size_t i = 0; i < kKinds; ++i) {
        if (!requested[i])
            continue;
        const Kind kind = static_cast<Kind>(i);
        const std::string_view action = kind_action(kind);
        if (!t.kinds[i]) {
            a.lines.push_back(yuzu::shared::format_planned_status_row(action));
            continue;
        }
        any_leg = true;
        if (!table_ok) {
            // Nothing was walked: the shared flag decides, whatever the kind's own Targets says.
            a.lines.push_back(yuzu::shared::format_status_row(
                action, yuzu::shared::StatusLevel::constrained, token));
            continue;
        }
        ScanResult& r = res.kinds[i].res;
        if (kind == Kind::python || kind == Kind::node) {
            on_pruned(action, r.stats.dirs_excluded);
            r.stats.dirs_excluded = 0;
        }
        Answer one =
            assemble_answer(action, os, *t.kinds[i], std::move(r)); // no rows: the status row only
        if (!one.verdict.complete)
            why.add_failure(one.verdict.tokens);
        a.lines.push_back(std::move(one.lines.front()));
    }
    for (auto& k : res.kinds)
        for (auto& line : k.lines)
            a.lines.push_back(std::move(line));
    if (pass != nullptr)
        for (auto& l : format_pass_rows(*pass, res.gaps, res.gaps_dropped, any_leg && !why.any_failure(), step))
            a.lines.push_back(std::move(l));

    if (!any_leg) {
        a.status = YUZU_RESULT_STATUS_UNAVAILABLE;
        a.completeness = YUZU_RESULT_COMPLETENESS_UNKNOWN;
        a.provenance = std::string{yuzu::shared::kPlannedToken};
    } else if (!why.any_failure()) {
        a.status = YUZU_RESULT_STATUS_OK;
        a.completeness = YUZU_RESULT_COMPLETENESS_FULL;
    } else {
        a.provenance = why.reason();
    }
    return a;
}

/// Write the answer: rows, the typed result, then the two cycle cost keys (`kv` null = no plugin
/// context). A refused slice writes neither key, so the last answered slice's figures stand. `wrote` as in
/// emit_answer.
template <class Ctx, class Kv>
inline void emit_sweep(Ctx& ctx, Kv* kv, const SweepAnswer& a, bool& wrote) {
    for (const auto& l : a.lines) {
        ctx.write_output(l);
        wrote = true;
    }
    ctx.set_result_status(a.status, a.completeness, a.provenance);
    if (kv != nullptr && !a.refused) {
        kv->storage_set("heartbeat.cycle_entries", std::to_string(a.entries));
        kv->storage_set("heartbeat.cycle_ms", std::to_string(a.elapsed_ms));
    }
}

} // namespace yuzu::components
