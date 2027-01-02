/**
 * component_walk.hpp -- the bounded walk of the components plugin.
 *
 * Pure header: no OS header, no filesystem library, no I/O of its own. Every directory listing and
 * every clock read goes through FsOps (the seam in agents/shared/fs_walk.hpp, re-exported below), so
 * the unit test (tests/unit/test_component_walk.cpp) drives the walk over an in-memory tree and a fake
 * clock. The walk never opens a file: open_file is declared on the seam for the scan (which reads
 * sizes, times and bytes from the opened file) and is never called by the walk.
 *
 * COMPLETENESS RULE. Nothing that hides rows may read as complete. A kind's stop is Stop::complete only
 * when no cause below occurred for it.
 *   Budget causes: budget_entries and budget_time are shared by all kinds and end the walk at once, for
 *   every kind that still had work; section_rows closes its kind, and the walk ends when no kind is open.
 *   The deadline is checked before every directory is listed and at every entry.
 *   The other causes are recorded and the walk goes on, so an operator still sees what was reachable:
 *     depth           a directory deeper than max_depth was not listed
 *     dir_unreadable  a directory could not be listed, or an entry's name is one the leg cannot spell
 *                     (DirEntry::gap): never searched, so never read as absent
 *     dir_truncated   a listing was cut at max_dir_entries
 *     other_device    a directory on a device the walk was pinned away from was refused: none of its names was listed
 *     memory_cap      a listing was too large for the walk's retained-memory bound and was not entered
 *     budget_row_bytes the text of the rows a kind holds reached its byte bound: the kind takes no more
 *     anchor_rows     an anchor produced more than max_rows_per_anchor candidates
 *   The FIRST cause recorded is the one reported.
 * There are no per-kind depth filters: max_depth is a backstop against pathological nesting, and
 * reaching it is an incomplete walk, never a silent cut (ADR-0028 Decision 4,
 * docs/adr/0028-agent-component-inventory-collection.md).
 *
 * MEMORY. The walk is the sorted depth-first walk_ordered() of agents/shared/fs_walk.hpp, so what it holds
 * is the listing of each directory on the path from the root to where it is, charged and capped there
 * (max_retained, 48 MiB by default; a listing that would pass it is a memory_cap gap), plus one frame
 * (a path, a name and a few indices) for each of those directories, never more than the walker's depth
 * of 61. A directory no kind wants is not listed. The scan's rows are bounded by count
 * (max_rows), not bytes, at up to max_rows full paths of about max_depth x 256
 * bytes each. The sweep bounds its row text in bytes (component_sweep.hpp).
 *
 * Paths are joined with '/' on every leg; the Windows leg converts at its own seam
 * (fs_walk_win.hpp). By default no directory is excluded by name (an
 * OSGi container keeps its bundles in <product>/system, so such names are ordinary application
 * directories); a WalkPolicy::skip_dir may exclude whole trees, and each one is counted.
 * Links and network mounts are never listed; each is counted in its own stat. Any other entry type is
 * skipped uncounted.
 *
 * SHARED WALK. walk_kinds() walks for up to kMaxWalkKinds kinds at once: one entry budget, one
 * deadline, each directory listed once, and per kind its roots, policy, depth, row quotas and stop.
 * The scans are that walk for one kind. The full rules sit on the declaration.
 *
 * ORDERED WALK. walk_ordered(), the sorted, depth-first, resumable walk of the on-demand file search,
 * lives in agents/shared/fs_walk.hpp with the seam; walk_kinds() runs it once for each top-level root
 * and keeps this plugin's per-kind rules outside it. Its candidates arrive in walk_order_before() order.
 */
#pragma once

#include "component_java_parsers.hpp"

#include <file_search_position.hpp>
#include <fs_walk.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::components {

// ---- the shared seam (agents/shared/fs_walk.hpp): the names this plugin's walk uses from it ----

using yuzu::shared::fs_walk::DirEntry;
using yuzu::shared::fs_walk::FileView;
using yuzu::shared::fs_walk::FsOps;
using yuzu::shared::fs_walk::ListError;
using yuzu::shared::fs_walk::ListResult;
using yuzu::shared::fs_walk::OrderedGap;
using yuzu::shared::fs_walk::OrderedResult;
using yuzu::shared::fs_walk::OrderedVisit;
using yuzu::shared::fs_walk::RootState;
using yuzu::shared::fs_walk::deadline_bounded;
using yuzu::shared::fs_walk::kMaxOrderedGaps;
using yuzu::shared::fs_walk::kMaxOrderedRetainedBytes;
using yuzu::shared::fs_walk::walk_ordered;
namespace walk_detail = yuzu::shared::fs_walk::walk_detail;

// ---- this plugin's own walk vocabulary (the shared walker's types carry only what the ordered walk uses) ----

struct PassContext; // a slice of a cursor-carried pass (component_cursor.hpp)

struct WalkLimits {
    std::size_t max_entries{2000000};
    std::chrono::seconds max_wall{45}; // the scan turns this into the deadline it passes to walk_kinds()
    // The instant max_wall counts from. A caller that plans the roots first (the plugin reads the mount
    // table and lists the python parents) sets it before that work, so the planning is inside the budget
    // and in elapsed_ms; unset, the budget starts when the walk does.
    std::optional<std::chrono::steady_clock::time_point> clock_start;
    std::size_t max_rows_per_anchor{3000};
    std::size_t max_rows{20000};
    std::size_t max_depth{32};
    std::size_t max_dir_entries{50000};
    std::size_t max_row_bytes{8u * 1024 * 1024}; // the text of the rows a scan holds
    // Local mounts the leg refuses by path (Targets::local_mounts_below): the leg answers each as a network
    // mount without opening it, and a kind that was searching its parent reads it as other_device, not as a
    // counted network skip. Not owned: the caller keeps the list alive for the walk.
    std::span<const std::string> local_mounts;
    // The slice of a cursor-carried pass this walk is: it resumes from and hands on through it. Null is one
    // whole walk. Not owned.
    PassContext* pass{nullptr};
};

struct WalkStats {
    std::size_t entries{0};
    std::size_t links_skipped{0};
    std::size_t mounts_skipped{0};
    std::size_t dirs_excluded{0}; // directories a WalkPolicy::skip_dir kept the walk out of
};

// archive_unenumerated and archive_changed are set by the scan, never by the walk.
// dir_changed: a directory was replaced while the walk was reading it or between two slices of it, so the
// walk read a part of it again (rows can repeat) and a root it had begun may have been entered without
// its kinds. slice_end and device_busy are only ever an answer's cause, never recorded by a kind and never
// carried in a cursor (the decoder refuses both): a slice that ended with work left, and one the device's
// load ended (SliceState::yielded). component_cursor.hpp pass_cause says which.
enum class Stop {
    complete,
    budget_entries,
    budget_time,
    anchor_rows,
    section_rows,
    depth,
    dir_unreadable,
    dir_truncated,
    other_device,
    memory_cap,
    budget_row_bytes,
    archive_unenumerated,
    archive_changed,
    dir_changed,
    slice_end,
    device_busy,
};

[[nodiscard]] constexpr std::string_view to_token(Stop s) noexcept {
    switch (s) {
    case Stop::complete: return "complete";
    case Stop::budget_entries: return "budget_entries";
    case Stop::budget_time: return "budget_time";
    case Stop::anchor_rows: return "anchor_rows";
    case Stop::section_rows: return "section_rows";
    case Stop::depth: return "depth";
    case Stop::dir_unreadable: return "dir_unreadable";
    case Stop::dir_truncated: return "dir_truncated";
    case Stop::other_device: return "other_device";
    case Stop::memory_cap: return "memory_cap";
    case Stop::budget_row_bytes: return "budget_row_bytes";
    case Stop::archive_unenumerated: return "archive_unenumerated";
    case Stop::archive_changed: return "archive_changed";
    case Stop::dir_changed: return "dir_changed";
    case Stop::slice_end: return "slice_end";
    case Stop::device_busy: return "device_busy";
    }
    return "complete"; // unreachable for a valid enumerator
}

/// What a gap the ordered walk reports means for the kinds that were searching where it happened: the
/// directory it names, or the directory above it (an entry the walk could not place), and the cause
/// each of those kinds records. `count_only` is a gap that is counted elsewhere (a network mount is a
/// skipped-mount count) and records no cause.
struct GapRule {
    enum class Where { directory, parent, count_only };
    Where where{Where::directory};
    Stop stop{Stop::complete};
};

/// Exhaustive, no default: a GapCause added to the position vocabulary does not compile here until a
/// rule names it.
[[nodiscard]] constexpr GapRule gap_rule(yuzu::shared::file_search::GapCause c) noexcept {
    using Cause = yuzu::shared::file_search::GapCause;
    using Where = GapRule::Where;
    switch (c) {
    case Cause::depth: return {Where::directory, Stop::depth};
    case Cause::dir_unreadable:
    case Cause::permission_denied:
    case Cause::dataless:
    case Cause::private_namespace: return {Where::directory, Stop::dir_unreadable};
    case Cause::dir_truncated: return {Where::directory, Stop::dir_truncated};
    case Cause::other_device: return {Where::directory, Stop::other_device};
    case Cause::memory_cap: return {Where::directory, Stop::memory_cap};
    // An entry the leg cannot spell or place is searched by nobody: the directory that holds it is
    // not fully read.
    case Cause::name_too_long:
    case Cause::reparse_unknown: return {Where::parent, Stop::dir_unreadable};
    case Cause::network_mount: return {Where::count_only, Stop::complete};
    // The ordered walk never reports these; if it ever does, the directory is not fully read.
    case Cause::match_cap:
    case Cause::version_unreadable:
    case Cause::hash_unreadable:
    case Cause::hash_too_large:
    case Cause::hash_timed_out:
    case Cause::hash_busy:
    case Cause::reserved: return {Where::directory, Stop::dir_unreadable};
    }
    return {Where::directory, Stop::dir_unreadable}; // unreachable for a valid enumerator
}

/// Whether the ordered walk meets `a` before `b`: component by component in the byte order of the
/// names, and a directory before everything below it. (A byte comparison of the whole strings is not
/// this order: "a-b" sorts before "a/b" as text, but the walk enters the directory "a" first.)
[[nodiscard]] inline bool walk_order_before(std::string_view a, std::string_view b) noexcept {
    const auto next = [](std::string_view& rest) {
        while (!rest.empty() && rest.front() == '/')
            rest.remove_prefix(1);
        const std::string_view name = rest.substr(0, (std::min)(rest.find('/'), rest.size()));
        rest.remove_prefix(name.size());
        return name;
    };
    for (;;) {
        const std::string_view x = next(a);
        const std::string_view y = next(b);
        if (x.empty() || y.empty())
            return x.empty() && !y.empty(); // an ancestor first; the same path is not before itself
        if (x != y)
            return x < y;
    }
}

// ---- policy ----

struct Candidate {
    std::string path;
    std::string anchor_app; // first path component below the root
    std::size_t root{0};    // index of the root it was found under: an anchor's quota is per root
};

/// What a walk collects and what it keeps out of. The default is the Java scan's: archive names, no
/// directory excluded. The native scan names shared libraries and excludes package-owned trees.
struct WalkPolicy {
    /// Whether a file named `leaf` is a candidate row.
    bool (*is_candidate)(std::string_view leaf) = &is_java_archive_name;
    /// True for a directory (its full path) the walk must not list. Counted in
    /// WalkStats::dirs_excluded, never skipped silently. Empty = no directory is excluded.
    std::function<bool(const std::string& dir_path)> skip_dir;
};

// ---- shared walk (every component kind at once) ----

inline constexpr std::size_t kMaxWalkKinds = 4;

/// One kind's part in a shared walk: its roots and the bounds that are its own.
struct KindWalk {
    std::span<const std::string> roots;
    WalkPolicy policy;
    std::size_t max_depth{32};
    std::size_t max_rows_per_anchor{3000};
    std::size_t max_rows{20000};
    std::span<const std::string> local_mounts; // as WalkLimits::local_mounts
};

struct KindOutcome {
    WalkStats stats; // entries: those examined in a directory this kind was active in
    Stop stop{Stop::complete};
};

/// One kind's part of the state a pass keeps between slices: its first cause so far, whether it is still
/// open (a kind closed by its row cap stays closed), the rows it has been offered, and the rows of the
/// anchor application the position lies inside (the quota of one anchor continues across a cut).
struct KindCarry {
    Stop stop{Stop::complete};
    bool open{true};
    std::uint64_t rows{0};
    std::uint32_t anchor_rows{0};
    bool operator==(const KindCarry&) const = default;
};

/// What a pass keeps between slices besides the walker's own Position (which is one top-level root's):
/// the top-level root in progress (its place in the start order), which of the plan's distinct roots
/// have begun (a nested root begun in an earlier slice is never walked twice), each kind's carry and the
/// pass's two cost totals so far.
struct WalkCarry {
    std::uint32_t order_pos{0};
    std::vector<bool> started;
    std::array<KindCarry, kMaxWalkKinds> kinds{};
    std::uint8_t kind_count{0};
    std::uint64_t pass_entries{0}; // directory entries counted by the slices so far
    std::uint64_t pass_ms{0};      // and the time they took
    bool operator==(const WalkCarry&) const = default;
};

/// Where a pass stands between two slices: the carried state, and the walker's Position inside the top-level
/// root at carry.order_pos (empty = the root's start).
struct WalkResume {
    WalkCarry carry;
    yuzu::shared::file_search::Position position;
};

/// One slice of a pass, in and out (see walk_kinds). `resume` empty starts the pass.
struct SliceState {
    std::optional<WalkResume> resume;
    // in, optional: asked before every listing and entry; true ends the slice with its position and no cause of
    // its own among the kinds' (a device that has stayed busy): `yielded` says so, and the answer's cause is
    // device_busy. Unset, nothing but the budgets ends a slice.
    std::function<bool()> yield;
    // in, optional: the rows a reader keeps for an application folder, which count nested rows as well as candidates
    // (a Java archive is one candidate and several rows), so the quota of the folder the cursor lies inside continues
    // across a cut. `kept` is asked when a slice ends with work left: what the cursor carries is the larger of it and the
    // walk's own candidate count. `seed` is told what the cursor carried when a slice resumes inside that folder.
    struct ReaderRows {
        std::function<std::size_t(std::size_t kind, std::size_t root, const std::string& folder)> kept;
        std::function<void(std::size_t kind, std::size_t root, const std::string& folder, std::size_t rows)> seed;
    } reader_rows;
    bool more{false};       // out: work remains; `next` is where the next slice starts
    bool bad_resume{false}; // out: `resume` does not fit the plan; nothing was walked
    bool advanced{false};   // out: `next` is further on than `resume`, or the pass ended
    bool restarted{false};  // out: a directory was replaced and part of it read again
    bool yielded{false};    // out, when `more`: the slice was ended by `yield`, not by a budget
    WalkResume next;        // out, when `more`
    // out: the kinds that still had roots to read when the slice ended (a kind's own cause, if it has one,
    // is in SharedWalkResult::kinds)
    std::array<bool, kMaxWalkKinds> work_left{};
};

struct SharedWalkResult {
    std::array<KindOutcome, kMaxWalkKinds> kinds;
    std::size_t entries{0}; // every entry examined, counted once whichever kinds wanted it
    // budget_entries or budget_time whenever a shared budget ended the walk, whatever each kind
    // reports (a kind keeps its first cause, which may be an earlier one).
    Stop shared_stop{Stop::complete};
    // What the walk held at most, over all its roots: directories on the path (the walker's frames) and
    // bytes of listings (see `max_retained`).
    std::size_t frames_peak{0};
    std::size_t retained_bytes_peak{0};
    // The places the ordered walk could not read or place that cost a kind its completeness, over all its
    // roots (a network mount is no gap: it is only counted), and the count of those past the walk's list.
    std::vector<OrderedGap> gaps;
    std::size_t gaps_dropped{0};
};

/// What the sink says about the candidate it was just given: more (go on), kind_full (this kind takes
/// no more rows), bytes_full (this kind takes no more rows: the text of the ones it holds is at its byte
/// bound) or stop_time (the deadline passed while it was being read).
enum class SinkVerdict { more, kind_full, bytes_full, stop_time };

/// `kind` indexes the span walk_kinds was given.
using CandidateSink = std::function<SinkVerdict(std::size_t kind, Candidate&&)>;

namespace walk_kinds_detail {

inline constexpr std::uint32_t kNone = static_cast<std::uint32_t>(-1);

/// One kind's state in one directory.
struct KindAt {
    std::uint32_t root{kNone};   // index into that kind's roots; kNone = the kind is not active here
    std::uint32_t depth{0};      // from that root
    std::uint32_t anchor{kNone}; // the depth-1 ancestor's node below that root, kNone at the root itself
};

using At = std::array<KindAt, kMaxWalkKinds>;

/// One distinct root path and the kinds that list it.
struct Root {
    std::string path;
    std::array<std::uint32_t, kMaxWalkKinds> index{kNone, kNone, kNone, kNone}; // into each kind's roots
    bool started{false};
};

/// Why a kind that is active in a directory did not go into one of its children.
enum class Cut : std::uint8_t { none, depth, excluded };

/// What a child directory is for each kind: its state there, and why a kind active in its parent did not
/// enter it.
struct Descent {
    At at;
    std::array<Cut, kMaxWalkKinds> cut{};
    bool queued{false}; // some kind is active in the child (it is worth listing)
};

/// The rules a shared walk judges its directories by, and what it has recorded so far.
class Rules {
public:
    SharedWalkResult out;
    std::array<std::size_t, kMaxWalkKinds> unstarted{}; // roots not started yet, per kind
    std::array<bool, kMaxWalkKinds> open{};
    std::vector<Root> roots; // distinct, in kind order
    std::unordered_map<std::string, std::size_t> root_ids;
    std::vector<std::size_t> start_order; // indices into `roots`: top-level roots first, in the walk's order

    /// `root_order` ranks the top-level roots (see walk_kinds); kinds past kMaxWalkKinds are ignored.
    Rules(std::span<const KindWalk> kinds, std::span<const std::string> root_order)
        : kinds_(kinds), count_((std::min)(kinds.size(), kMaxWalkKinds)) {
        for (std::size_t k = 0; k < count_; ++k) {
            open[k] = !kinds[k].roots.empty();
            anchor_rows_[k].resize(kinds[k].roots.size());
            for (std::size_t j = 0; j < kinds[k].roots.size(); ++j) {
                const auto [it, added] = root_ids.try_emplace(kinds[k].roots[j], roots.size());
                if (added)
                    roots.emplace_back().path = kinds[k].roots[j];
                auto& index = roots[it->second].index[k];
                if (index == kNone) {
                    index = static_cast<std::uint32_t>(j);
                    ++unstarted[k];
                }
            }
        }
        plan_starts(root_order);
    }

    [[nodiscard]] std::size_t count() const noexcept { return count_; }

    /// Whether kind `k`, still open, is active in a directory whose state is `at`.
    [[nodiscard]] bool live(const At& at, std::size_t k) const noexcept {
        return open[k] && at[k].root != kNone;
    }
    template <class Fn>
    void each_live(const At& at, Fn&& fn) const {
        for (std::size_t k = 0; k < count_; ++k)
            if (live(at, k))
                fn(k);
    }
    [[nodiscard]] bool any_live(const At& at) const {
        for (std::size_t k = 0; k < count_; ++k)
            if (live(at, k))
                return true;
        return false;
    }

    /// First cause wins, per kind.
    void record(std::size_t k, Stop s) {
        if (out.kinds[k].stop == Stop::complete)
            out.kinds[k].stop = s;
    }
    /// A shared budget ends the walk: the cause goes to every kind that still has work, which is a kind
    /// with a root not started yet or one searching in a directory of `chain` (the directories from the
    /// root down to where the walk stopped: what is left of each lies after the stop).
    void trip(Stop s, std::span<const At> chain) {
        out.shared_stop = s;
        for (std::size_t k = 0; k < count_; ++k)
            if (has_work(k, chain))
                record(k, s);
    }
    /// Whether kind `k` has a root not started yet or is searching in a directory of `chain`.
    [[nodiscard]] bool has_work(std::size_t k, std::span<const At> chain) const {
        return unstarted[k] > 0 || std::ranges::any_of(chain, [k](const At& a) { return a[k].root != kNone; });
    }

    /// A root starts: its kinds have one root fewer to reach.
    void start(Root& r) {
        r.started = true;
        for (std::size_t k = 0; k < count_; ++k)
            if (r.index[k] != kNone)
                --unstarted[k];
    }

    [[nodiscard]] bool any_open() const {
        return std::ranges::any_of(open, [](bool o) { return o; });
    }

    /// An entry that is examined: it counts for each kind active in its directory, and a link or network
    /// mount is counted as skipped (none of its names is listed).
    void note_entry(const At& at, const DirEntry& e) {
        each_live(at, [&](std::size_t k) {
            ++out.kinds[k].stats.entries;
            if (e.type == DirEntry::Type::link)
                ++out.kinds[k].stats.links_skipped;
            else if (e.type == DirEntry::Type::network_mount)
                ++out.kinds[k].stats.mounts_skipped;
        });
    }

    /// The entries of a directory the walk is about to take that it will not hand to the visitor (a link,
    /// a network mount, any other type): counted here. A name the walk does not count is passed over.
    void note_unvisited(const At& at, const std::vector<DirEntry>& entries) {
        for (const DirEntry& e : entries) {
            if (e.name.empty() || e.name == "." || e.name == ".." || e.gap ||
                !yuzu::shared::file_search::valid_component(e.name))
                continue;
            if (e.type != DirEntry::Type::file && e.type != DirEntry::Type::dir)
                note_entry(at, e);
        }
    }

    /// A gap the ordered walk recorded: the cause its rule names goes to every kind that was searching
    /// where it happened. `top` is the root the walk started at. Returns the gap to report, or none for one
    /// that is only counted (a network mount, which no kind is told of).
    [[nodiscard]] std::optional<OrderedGap> note_gap(std::size_t top, const OrderedGap& g) {
        const GapRule rule = gap_rule(g.cause);
        const auto parent_of = [](std::string_view p) {
            return p.substr(0, p.rfind('/') == std::string_view::npos ? 0 : p.rfind('/'));
        };
        if (rule.where == GapRule::Where::count_only) {
            // A refused mount is counted as a network skip, unless it is a LOCAL mount the leg refused by
            // path: that directory was not searched, and the kinds searching its parent did not see it.
            bool local = false;
            const auto chain = kinds_at(top, parent_of(g.path));
            each_live(chain.back(), [&](std::size_t k) {
                if (std::ranges::find(kinds_[k].local_mounts, g.path) != kinds_[k].local_mounts.end()) {
                    record(k, Stop::other_device);
                    local = true;
                }
            });
            return local ? std::optional<OrderedGap>{{g.path, OrderedGap::Cause::other_device}} : std::nullopt;
        }
        std::string_view where = g.path;
        if (rule.where == GapRule::Where::parent)
            where = parent_of(where);
        const auto chain = kinds_at(top, where);
        each_live(chain.back(), [&](std::size_t k) { record(k, rule.stop); });
        return g;
    }

    /// Gaps past the walk's list of them are counted, not kept: where they were is lost, so every kind
    /// with a root that has not already stopped is not read as complete.
    void note_unplaced_gaps() {
        for (std::size_t k = 0; k < count_; ++k)
            if (!kinds_[k].roots.empty())
                record(k, Stop::dir_unreadable);
    }

    /// A directory was replaced while the walk read it: a part of it was read again, so no kind with a root
    /// reads as complete.
    void note_restart() {
        for (std::size_t k = 0; k < count_; ++k)
            if (!kinds_[k].roots.empty())
                record(k, Stop::dir_changed);
    }

    /// Offers the file `name` of `dir_path` to each kind active there: its is_candidate, then its
    /// (root, anchor) quota, then its max_rows, then `sink`. A kind that reaches max_rows, or is answered
    /// kind_full, is closed with section_rows. `anchor_name(node)` is the name of an anchor directory's
    /// node. false = the sink said the deadline passed: the walk ends.
    template <class AnchorName>
    [[nodiscard]] bool offer(const At& at, const std::string& dir_path, const std::string& name,
                             const AnchorName& anchor_name, const CandidateSink& sink) {
        for (std::size_t k = 0; k < count_; ++k) {
            if (!live(at, k) || !kinds_[k].policy.is_candidate(name))
                continue;
            const KindAt& here = at[k];
            const std::string& anchor = here.anchor == kNone ? name : anchor_name(here.anchor);
            std::size_t& rows = anchor_rows_[k][here.root][anchor];
            if (rows >= kinds_[k].max_rows_per_anchor) {
                record(k, Stop::anchor_rows);
                continue;
            }
            if (offered_[k] >= kinds_[k].max_rows) {
                record(k, Stop::section_rows);
                open[k] = false;
                continue;
            }
            ++rows;
            ++offered_[k];
            switch (sink(k, Candidate{walk_detail::join(dir_path, name), anchor, here.root})) {
            case SinkVerdict::more: break;
            case SinkVerdict::kind_full:
                record(k, Stop::section_rows);
                open[k] = false;
                break;
            case SinkVerdict::bytes_full:
                record(k, Stop::budget_row_bytes);
                open[k] = false;
                break;
            case SinkVerdict::stop_time:
                --rows; // the candidate was not read: the next slice offers it again
                --offered_[k];
                return false;
            }
        }
        return true;
    }

    /// The state of the child directory `child_path` (`child_id` names its node) for each kind. A kind
    /// active in `parent` goes on into it unless it is too deep there or its skip_dir excludes it; a
    /// root that starts at the child (`own_root`) activates its kinds there at depth 0.
    [[nodiscard]] Descent descend(const At& parent, std::uint32_t child_id, const std::string& child_path,
                                  const Root* own_root) const {
        Descent d;
        for (std::size_t k = 0; k < count_; ++k) {
            if (live(parent, k)) {
                const KindAt& at = parent[k];
                const bool deep = at.depth >= kinds_[k].max_depth;
                if (!deep && !(kinds_[k].policy.skip_dir && kinds_[k].policy.skip_dir(child_path))) {
                    d.at[k] = {at.root, at.depth + 1, at.anchor == kNone ? child_id : at.anchor};
                    d.queued = true;
                    continue;
                }
                d.cut[k] = deep ? Cut::depth : Cut::excluded;
            }
            if (own_root != nullptr && own_root->index[k] != kNone) {
                d.at[k].root = own_root->index[k];
                d.queued = true;
            }
        }
        return d;
    }

    /// Records what `descend` cut: a depth cause, or a counted exclusion. A kind whose own root starts at
    /// the child is not cut there: it goes on from the root.
    void note_cuts(const Descent& d, const Root* own_root) {
        for (std::size_t k = 0; k < count_; ++k) {
            if (d.cut[k] == Cut::none || (own_root != nullptr && own_root->index[k] != kNone))
                continue;
            if (d.cut[k] == Cut::depth)
                record(k, Stop::depth);
            else
                ++out.kinds[k].stats.dirs_excluded;
        }
    }

    /// Takes the state the last slice handed on. false = it does not fit this plan: another number of kinds or
    /// roots, a top-level root that is not in the start order or was never started.
    [[nodiscard]] bool restore(const WalkCarry& c) {
        if (c.kind_count != count_ || c.started.size() != roots.size() || c.order_pos >= start_order.size() ||
            !c.started[start_order[c.order_pos]])
            return false;
        for (std::size_t i = 0; i < roots.size(); ++i)
            if (c.started[i] && !roots[i].started)
                start(roots[i]);
        for (std::size_t k = 0; k < count_; ++k) {
            open[k] = open[k] && c.kinds[k].open;
            out.kinds[k].stop = c.kinds[k].stop;
            offered_[k] = static_cast<std::size_t>(c.kinds[k].rows);
        }
        return true;
    }

    /// The application folder each kind is inside at `chain`'s last directory, as (root, folder name): the
    /// one whose row quota continues across a cut. `names` are the position's directory names, root first.
    /// `fn(kind, root, folder, rows)` gets the walk's own count of it, to read or to set.
    template <class Fn>
    void each_anchor(std::span<const At> chain, std::span<const yuzu::shared::file_search::Frame> names, Fn&& fn) {
        for (std::size_t k = 0; k < count_; ++k) {
            const KindAt& here = chain.back()[k];
            if (here.root != kNone && here.anchor != kNone && here.anchor <= names.size()) {
                const std::string& folder = names[here.anchor - 1].name;
                fn(k, here.root, folder, anchor_rows_[k][here.root][folder]);
            }
        }
    }

    /// The part of the state a slice hands on: what `restore` takes. The count of the folder the position lies
    /// inside is the larger of the walk's candidates and the rows `readers` kept for it (never fewer than candidates).
    [[nodiscard]] WalkCarry carry(std::uint32_t order_pos, std::span<const At> chain,
                                  std::span<const yuzu::shared::file_search::Frame> names,
                                  const SliceState::ReaderRows& readers = {}) {
        WalkCarry c;
        c.order_pos = order_pos;
        c.kind_count = static_cast<std::uint8_t>(count_);
        for (const Root& r : roots)
            c.started.push_back(r.started);
        for (std::size_t k = 0; k < count_; ++k)
            c.kinds[k] = {out.kinds[k].stop, open[k], offered_[k], 0};
        each_anchor(chain, names, [&](std::size_t k, std::size_t root, const std::string& folder, std::size_t rows) {
            if (readers.kept)
                rows = (std::max)(rows, readers.kept(k, root, folder));
            c.kinds[k].anchor_rows = static_cast<std::uint32_t>(rows);
        });
        return c;
    }

    /// The root that starts at `path`, or null.
    [[nodiscard]] Root* root_at(const std::string& path) {
        const auto it = root_ids.find(path);
        return it == root_ids.end() ? nullptr : &roots[it->second];
    }

    /// What each directory from walk root `top` down to `path` is for every kind, root first: `path` is
    /// the root's own path or lies under it. Pure: it reads the roots and the policies, never what the
    /// walk has done, so a gap recorded far below a root names the kinds that were searching there.
    [[nodiscard]] std::vector<At> kinds_at(std::size_t top, std::string_view path) const {
        std::vector<At> chain(1);
        for (std::size_t k = 0; k < count_; ++k)
            chain[0][k].root = roots[top].index[k];
        std::string cur = roots[top].path;
        std::string_view rest = path.substr((std::min)(cur.size(), path.size()));
        while (!rest.empty()) {
            if (rest.front() == '/') {
                rest.remove_prefix(1);
                continue;
            }
            const std::size_t end = (std::min)(rest.find('/'), rest.size());
            cur = walk_detail::join(cur, std::string(rest.substr(0, end)));
            rest.remove_prefix(end);
            const auto it = root_ids.find(cur);
            const Root* own = it == root_ids.end() ? nullptr : &roots[it->second];
            chain.push_back(descend(chain.back(), static_cast<std::uint32_t>(chain.size()), cur, own).at);
        }
        return chain;
    }

private:
    // Start order: by the top-level root each root lies under (itself when none), unnamed ones first,
    // then by path, which puts every root after the roots above it.
    void plan_starts(std::span<const std::string> root_order) {
        struct Start {
            bool named;
            std::size_t rank;
            std::size_t id;
        };
        std::vector<Start> starts;
        starts.reserve(roots.size());
        for (std::size_t id = 0; id < roots.size(); ++id) {
            const std::string& path = roots[id].path;
            std::size_t top = id;
            // The shortest root above it: every prefix that ends before, or with, a '/'.
            for (std::size_t slash = path.find('/'); slash != std::string::npos && top == id;
                 slash = path.find('/', slash + 1)) {
                for (const std::size_t len : {slash, slash + 1}) {
                    if (len == 0 || len >= path.size())
                        continue;
                    if (const auto above = root_ids.find(path.substr(0, len)); above != root_ids.end()) {
                        top = above->second;
                        break;
                    }
                }
            }
            const auto pos = std::ranges::find(root_order, roots[top].path);
            const bool named = pos != root_order.end();
            starts.push_back({named, named ? static_cast<std::size_t>(pos - root_order.begin()) : top, id});
        }
        std::sort(starts.begin(), starts.end(), [this](const Start& a, const Start& b) {
            return std::tie(a.named, a.rank, roots[a.id].path) < std::tie(b.named, b.rank, roots[b.id].path);
        });
        for (const Start& st : starts)
            start_order.push_back(st.id);
    }

    std::span<const KindWalk> kinds_;
    std::size_t count_;
    std::array<std::size_t, kMaxWalkKinds> offered_{};
    // Per kind and root.
    std::array<std::vector<std::unordered_map<std::string, std::size_t>>, kMaxWalkKinds> anchor_rows_;
};

} // namespace walk_kinds_detail

/**
 * Walk the roots of every kind in one pass through `fs`: the sorted, depth-first walk_ordered() of
 * agents/shared/fs_walk.hpp, once for each top-level root, with this plugin's per-kind rules judging
 * every directory and entry. `deadline` and the entry budget are shared and never passed (the walker
 * checks both at every entry), so SharedWalkResult::entries never exceeds `max_entries`. Kinds past
 * kMaxWalkKinds are ignored. Candidates reach `sink` in the order the walker visits them: by the byte
 * order of each name, a directory's content at the directory's place (walk_order_before()).
 *
 * ROOTS. A root is depth 0 for the kinds that list it. A directory is listed at most once per call. A
 * root that lies under another one is entered when the walk reaches it, activating its kinds there at
 * depth 0 with no anchor, and is started on its own only when the walk above ended without entering it.
 * A kind already walking into its own nested root goes on from the root above and does not start it
 * again. Top-level roots are walked in `root_order`; one that list does not name goes first, in kind
 * order.
 *
 * PER KIND. A directory is listed when at least one open kind is active in it (the walker enters every
 * directory; a listing no kind wants is answered empty without touching the disk). Each kind's depth
 * limit and skip_dir decide whether it descends (recorded or counted for that kind only); links, mounts
 * and gaps count for the kinds active where they happen. A file is offered to every such kind's
 * is_candidate, then that kind's per-(root, anchor) quota (anchor_rows), then its max_rows
 * (section_rows), then `sink`. A kind that reaches max_rows, or is answered kind_full, is closed with
 * section_rows: it is offered nothing more and nothing is listed for it. The walk ends when every kind
 * is closed.
 *
 * LARGE DIRECTORIES. A directory over max_dir_entries is read in pages of that many names where the leg
 * pages (FsOps::list_page, reporting the directory's identity), so it is walked to its end; the deadline
 * is asked inside a page, and a page it cuts ends the walk with the pages before it kept. Where the leg
 * cannot page it, the directory is a dir_truncated gap and none of it is read.
 *
 * GAPS. What the ordered walk could not read or place (an unreadable directory, a listing cut at
 * max_dir_entries or too large for `max_retained`, a name it cannot spell, a directory past its depth)
 * is a gap; gap_rule() gives the cause each kind that was searching there records. Past
 * kMaxOrderedGaps the walk keeps a count, not the places, and every kind reads as not complete.
 *
 * SHARED BUDGETS. A passed deadline, a stop_time answer or a spent entry budget ends the walk: the
 * cause goes to shared_stop and to every kind that still has work (a root not yet started, or one
 * searching in a directory from the root down to where the walk stopped); a kind whose every root was
 * finished stays complete. A directory the ordered walk lists is held in memory until its walk of it
 * ends, at most `max_retained` bytes over all the directories on the path (see walk_ordered).
 *
 * SLICES. With a SliceState the walk is one slice of a pass that is carried on from one call to the next:
 * `resume` is where the last slice ended (empty on the first), and `max_entries`, `deadline` and the
 * sink's stop_time answer end the slice, never the pass: the kinds record no cause for it, `more` is set
 * and `next` holds what the next call needs (the walker's Position inside the top-level root in progress,
 * which roots have begun, each kind's first cause, row count and open flag, and the row count of the
 * application folder the position is inside). A kind keeps the first cause recorded over the whole pass,
 * so the last slice reports the pass. `max_entries` and the deadline count from the call; per-slice are
 * also the stats. A resume that does not fit the plan walks nothing and sets `bad_resume`. A slice that
 * is not `advanced` made no progress: the caller counts it.
 */
[[nodiscard]] inline SharedWalkResult
walk_kinds(std::span<const KindWalk> kinds, std::span<const std::string> root_order,
           std::size_t max_entries, std::size_t max_dir_entries, const FsOps& fs,
           std::chrono::steady_clock::time_point deadline, const CandidateSink& sink,
           std::size_t max_retained = kMaxOrderedRetainedBytes, SliceState* slice = nullptr) {
    using walk_kinds_detail::At;
    using walk_kinds_detail::Descent;
    using walk_kinds_detail::kNone;
    using walk_kinds_detail::Root;
    using walk_kinds_detail::Rules;
    namespace fsr = yuzu::shared::file_search;
    Rules rules(kinds, root_order);
    SharedWalkResult& out = rules.out;
    const fsr::Position* resume_pos = nullptr; // inside the top-level root at `resume_at`
    std::size_t resume_at = 0;
    if (slice != nullptr) {
        slice->more = slice->bad_resume = slice->advanced = slice->restarted = slice->yielded = false;
        slice->work_left = {};
    }
    if (slice != nullptr && slice->resume) {
        if (!rules.restore(slice->resume->carry)) {
            slice->bad_resume = true;
            return out;
        }
        resume_at = slice->resume->carry.order_pos;
        resume_pos = &slice->resume->position;
    }

    // The directories from the root down to the one the walker is in: its path, its own name and what it
    // is for each kind. At most one more than the depth the walker enters.
    struct Frame {
        std::string path;
        std::string name;
        At at;
        std::string prev; // the entry of this directory the walk visited last, or the position's place in it
    };
    std::vector<Frame> stack;
    // Re-reading the resume path, the walker lists each directory of it from the root down to the one the
    // position is in, while `stack` holds all of them: those listings take their frame without dropping the
    // ones below. The first entry the walker visits ends it.
    bool descending = false;
    // The walker has moved on from a directory when it asks about another: drop what lies below it.
    const auto frame_of = [&stack, &descending](const std::string& dir) -> Frame& {
        descending = false;
        while (stack.size() > 1 && stack.back().path != dir)
            stack.pop_back();
        return stack.back();
    };
    const auto listing_frame_of = [&](const std::string& dir) -> Frame& {
        if (descending) {
            const auto it = std::ranges::find(stack, dir, &Frame::path);
            if (it != stack.end()) {
                descending = it != stack.end() - 1;
                return *it;
            }
        }
        return frame_of(dir);
    };
    bool timed_out = false; // the sink said the deadline passed while it read a candidate
    bool yielded = false;   // the slice's caller asked it to end

    yuzu::shared::fs_walk::WalkLimits limits;
    limits.max_rows = (std::numeric_limits<std::size_t>::max)();
    limits.max_depth = yuzu::shared::file_search::kMaxPositionDepth;
    limits.max_dir_entries = max_dir_entries;
    limits.paged_dirs = true; // a directory over max_dir_entries is walked in pages, where the leg can page

    FsOps walking = fs;
    walking.list = [&](const std::string& dir, std::size_t cap) {
        const At here = listing_frame_of(dir).at;
        if (!rules.any_live(here))
            return ListResult{};
        ListResult listing = fs.list(dir, cap);
        // The roots are fixed and a mount inside one is walked: no listing is on another device.
        listing.dev = 0;
        if (!listing.error && !listing.truncated && listing.entries.size() <= cap)
            rules.note_unvisited(here, listing.entries);
        return listing;
    };

    if (fs.list_page)
        walking.list_page = [&](const std::string& dir, const yuzu::shared::fs_walk::ListFloor& floor,
                                std::size_t cap, const std::function<bool()>& stop) {
            const At here = listing_frame_of(dir).at;
            if (!rules.any_live(here))
                return ListResult{};
            ListResult page = fs.list_page(dir, floor, cap, stop);
            page.dev = 0;
            if (!page.error)
                rules.note_unvisited(here, page.entries);
            return page;
        };

    // The file the sink did not read before the deadline, and the place in its directory the position goes
    // back to so the next slice reads it.
    struct Lost {
        bool set{false};
        std::string before;
    } lost;
    const OrderedVisit visit = [&](const std::string& dir, const DirEntry& e, std::uint64_t) {
        Frame& frame = frame_of(dir);
        const At here = frame.at;
        const std::string before = std::exchange(frame.prev, e.name);
        rules.note_entry(here, e);
        if (e.type == DirEntry::Type::dir) {
            const std::string child = walk_detail::join(dir, e.name);
            Root* own_root = rules.root_at(child); // `child` is a root not started yet
            if (own_root != nullptr && own_root->started)
                own_root = nullptr;
            const Descent next = rules.descend(here, static_cast<std::uint32_t>(stack.size()), child, own_root);
            rules.note_cuts(next, own_root);
            if (own_root != nullptr)
                rules.start(*own_root);
            stack.push_back({child, e.name, next.at, {}});
            out.frames_peak = (std::max)(out.frames_peak, stack.size());
            return true;
        }
        const auto anchor_name = [&stack](std::uint32_t frame) -> const std::string& {
            return stack[frame].name;
        };
        if (!rules.offer(here, dir, e.name, anchor_name, sink)) {
            timed_out = true;
            lost = {true, before < e.name ? before : std::string{}};
        }
        return true;
    };
    const std::function<bool()> done = [&] {
        if (timed_out || !rules.any_open())
            return true;
        yielded = yielded || (slice != nullptr && slice->yield && slice->yield());
        return yielded;
    };

    // The frames of the directories the resume position is in, so the walker's re-read of that path finds
    // them, and the row count of the application folder it is inside.
    const auto rebuild_stack = [&](std::size_t id, const fsr::Position& pos) {
        std::string path = stack.front().path;
        for (const auto& f : pos.dirs)
            path = walk_detail::join(path, f.name);
        const auto chain = rules.kinds_at(id, path);
        std::string cur = stack.front().path;
        for (std::size_t i = 0; i < pos.dirs.size(); ++i) {
            cur = walk_detail::join(cur, pos.dirs[i].name);
            stack.push_back({cur, pos.dirs[i].name, chain[i + 1], {}});
        }
        for (std::size_t i = 0; i < stack.size(); ++i)
            stack[i].prev = i < pos.dirs.size() ? pos.dirs[i].name : pos.after;
        descending = !pos.dirs.empty();
        out.frames_peak = (std::max)(out.frames_peak, stack.size());
        rules.each_anchor(chain, pos.dirs, [&](std::size_t k, std::size_t root, const std::string& folder, std::size_t& rows) {
            rows = slice->resume->carry.kinds[k].anchor_rows;
            if (slice->reader_rows.seed)
                slice->reader_rows.seed(k, root, folder, rows);
        });
    };
    const fsr::Position none;
    for (std::size_t at = resume_at; at < rules.start_order.size(); ++at) {
        const std::size_t id = rules.start_order[at];
        Root& top = rules.roots[id];
        const bool resumed = resume_pos != nullptr && at == resume_at; // started by the slice before
        if (top.started && !resumed)
            continue;
        if (!rules.any_open())
            break;
        if (!resumed)
            rules.start(top);
        At root_at;
        for (std::size_t k = 0; k < rules.count(); ++k)
            root_at[k].root = top.index[k];
        stack.assign(1, Frame{top.path, top.path, root_at, {}});
        if (resumed)
            rebuild_stack(id, *resume_pos);
        limits.max_entries = max_entries - out.entries;

        lost = {};
        OrderedResult walked = walk_ordered(top.path, resumed ? *resume_pos : none, limits, walking, deadline,
                                            visit, max_retained, done);
        out.entries += walked.stats.entries;
        out.retained_bytes_peak = (std::max)(out.retained_bytes_peak, walked.retained_bytes_peak);
        // One bound for the slice, over every root: the walker bounds one root's list, so the slice's own list
        // takes kMaxOrderedGaps places in all and counts the rest. Each gap is offered to the kinds first, so none
        // reads complete for a place the list has no room for.
        for (const OrderedGap& gap : walked.gaps)
            if (auto reported = rules.note_gap(id, gap)) {
                if (out.gaps.size() < kMaxOrderedGaps)
                    out.gaps.push_back(std::move(*reported));
                else
                    ++out.gaps_dropped;
            }
        out.gaps_dropped += walked.gaps_dropped;
        if (walked.gaps_dropped > 0)
            rules.note_unplaced_gaps();
        if (walked.restarted) {
            rules.note_restart();
            if (slice != nullptr)
                slice->restarted = true;
        }
        if (lost.set) { // the walker counted the file as done
            walked.position.after = lost.before;
            walked.advanced = std::is_gt(fsr::walk_order(walked.position, resumed ? *resume_pos : none));
        }

        using Ended = yuzu::shared::fs_walk::Stop;
        if (timed_out || yielded || walked.stop == Ended::budget_entries || walked.stop == Ended::budget_time) {
            std::string stopped = top.path; // the directory the walk was in
            for (const auto& frame : walked.position.dirs)
                stopped = walk_detail::join(stopped, frame.name);
            // A yield is the device's, not a budget: the cause says so, and is never budget_time.
            const Stop cause = yielded ? Stop::device_busy
                               : timed_out || walked.stop == Ended::budget_time ? Stop::budget_time
                                                                                 : Stop::budget_entries;
            const auto chain = rules.kinds_at(id, stopped);
            if (slice == nullptr) {
                rules.trip(cause, chain);
                return out;
            }
            // A slice ends: the budget is the slice's own, so no kind records it. What the next slice needs
            // is handed on.
            out.shared_stop = cause;
            for (std::size_t k = 0; k < rules.count(); ++k)
                slice->work_left[k] = rules.has_work(k, chain);
            slice->more = true;
            slice->yielded = yielded;
            slice->next.carry =
                rules.carry(static_cast<std::uint32_t>(at), chain, walked.position.dirs, slice->reader_rows);
            slice->next.position = walked.position;
            slice->advanced = at > resume_at || walked.advanced; // a root further on, or a later place in it
            return out;
        }
    }
    if (slice != nullptr)
        slice->advanced = true; // the pass ended
    return out;
}

} // namespace yuzu::components
