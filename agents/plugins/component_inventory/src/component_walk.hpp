/**
 * component_walk.hpp -- the bounded breadth-first walk of the component_inventory plugin.
 *
 * Pure header: no OS header, no filesystem library, no I/O of its own. Every directory listing and
 * every clock read goes through FsOps (the seam in agents/shared/fs_walk.hpp, re-exported below), so
 * the unit test (tests/unit/test_component_walk.cpp) drives the walk over an in-memory tree and a fake
 * clock. The walk never opens a file: open_file is declared on the seam for the scan (which reads
 * sizes, times and bytes from the opened file) and is never called by walk().
 *
 * COMPLETENESS RULE. Nothing that hides rows may read as complete. A kind's stop (WalkResult::stop is
 * that of walk()'s one kind) is Stop::complete only when no cause below occurred for it.
 *   Budget causes: budget_entries and budget_time are shared by all kinds and end the walk at once, for
 *   every kind that still had work; section_rows closes its kind, and the walk ends when no kind is open.
 *   The other causes are recorded and the walk goes on, so an operator still sees what was reachable:
 *     depth           a directory deeper than max_depth was not listed
 *     dir_unreadable  a directory could not be listed, or an entry's name is one the leg cannot spell
 *                     (DirEntry::gap): never searched, so never read as absent
 *     dir_truncated   a listing was cut at max_dir_entries
 *     anchor_rows     an anchor produced more than max_rows_per_anchor candidates
 *   The FIRST cause recorded is the one reported.
 * There are no per-kind depth filters: max_depth is a backstop against pathological nesting, and
 * reaching it is an incomplete walk, never a silent cut (ADR-0028 Decision 4,
 * docs/adr/0028-agent-component-inventory-collection.md).
 *
 * MEMORY. The queue holds directory indices, not paths. Each directory queued gets one node (its
 * parent's index and its own name), and its path is rebuilt from the chain only when it is popped for
 * listing, so the cost of a queued directory is one name plus about 100 bytes (node, and a queue slot
 * holding each kind's state) however deep it sits. The entry budget bounds the nodes: at most
 * max_entries x (one name + about 100 bytes), about 140 MB at the hostile worst (400,000 names of 255
 * bytes), a few MB on a real tree. (A queued full path costs up to max_depth x 256 bytes, about
 * 8 KiB, and the same bounds would allow gigabytes.) The figure covers the queue and its nodes only:
 * the candidates walk() returns, and the scan's rows, are bounded by count (max_rows), not bytes, at
 * up to max_rows full paths of about max_depth x 256 bytes each. The sweep bounds its row text in
 * bytes (component_sweep.hpp).
 *
 * Paths are joined with '/' on every leg; the Windows leg converts at its own seam
 * (fs_walk_win.hpp). By default no directory is excluded by name (an
 * OSGi container keeps its bundles in <product>/system, so such names are ordinary application
 * directories); a WalkPolicy::skip_dir may exclude whole trees, and each one is counted.
 * Links and network mounts are never listed; each is counted in its own stat. Any other entry type is
 * skipped uncounted.
 *
 * SHARED WALK. walk_shared() is the breadth-first walk for up to kMaxWalkKinds kinds at once: one
 * entry budget, one deadline, each directory listed once, and per kind its roots, policy, depth, row
 * quotas and stop. walk() is that walk for one kind. The full rules sit on the declaration.
 *
 * ORDERED WALK. walk_ordered(), the sorted, depth-first, resumable walk of the on-demand file search,
 * lives in agents/shared/fs_walk.hpp with the seam; its name is re-exported here.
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
#include <deque>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::component_inventory {

// ---- the shared seam (agents/shared/fs_walk.hpp), re-exported so this plugin's code is unchanged ----

using yuzu::shared::fs_walk::DirEntry;
using yuzu::shared::fs_walk::FileView;
using yuzu::shared::fs_walk::FsOps;
using yuzu::shared::fs_walk::ListError;
using yuzu::shared::fs_walk::ListResult;
using yuzu::shared::fs_walk::MatchFacts;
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

struct WalkLimits {
    std::size_t max_entries{400000};
    std::chrono::seconds max_wall{45}; // the scan turns this into the deadline it passes to walk()
    std::size_t max_rows_per_anchor{3000};
    std::size_t max_rows{20000};
    std::size_t max_depth{32};
    std::size_t max_dir_entries{50000};
};

struct WalkStats {
    std::size_t entries{0};
    std::size_t links_skipped{0};
    std::size_t mounts_skipped{0};
    std::size_t dirs_excluded{0}; // directories a WalkPolicy::skip_dir kept the walk out of
};

// archive_unenumerated and archive_changed are set by the scan, never by the walk.
enum class Stop {
    complete,
    budget_entries,
    budget_time,
    anchor_rows,
    section_rows,
    depth,
    dir_unreadable,
    dir_truncated,
    archive_unenumerated,
    archive_changed,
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
    case Stop::archive_unenumerated: return "archive_unenumerated";
    case Stop::archive_changed: return "archive_changed";
    }
    return "complete"; // unreachable for a valid enumerator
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

struct WalkResult {
    std::vector<Candidate> candidates;
    WalkStats stats;
    Stop stop{Stop::complete};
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
};

struct KindOutcome {
    WalkStats stats; // entries: those examined in a directory this kind was active in
    Stop stop{Stop::complete};
};

struct SharedWalkResult {
    std::array<KindOutcome, kMaxWalkKinds> kinds;
    std::size_t entries{0}; // every entry examined, counted once whichever kinds wanted it
    // budget_entries or budget_time whenever a shared budget ended the walk, whatever each kind
    // reports (a kind keeps its first cause, which may be an earlier one).
    Stop shared_stop{Stop::complete};
};

/// What the sink says about the candidate it was just given: more (go on), kind_full (this kind takes
/// no more rows) or stop_time (the deadline passed while it was being read).
enum class SinkVerdict { more, kind_full, stop_time };

/// `kind` indexes the span walk_shared was given.
using CandidateSink = std::function<SinkVerdict(std::size_t kind, Candidate&&)>;

namespace walk_shared_detail {

inline constexpr std::uint32_t kNone = static_cast<std::uint32_t>(-1);

/// One kind's state in one queued directory.
struct KindAt {
    std::uint32_t root{kNone};   // index into that kind's roots; kNone = the kind is not active here
    std::uint32_t depth{0};      // from that root
    std::uint32_t anchor{kNone}; // the depth-1 ancestor's node below that root, kNone at the root itself
};

struct Slot {
    std::uint32_t node{0};
    std::array<KindAt, kMaxWalkKinds> at;
};
static_assert(std::is_trivially_copyable_v<Slot> && sizeof(Slot) <= 64,
              "a queue slot holds indices only; a queued path brings back the per-entry full-path cost");

/// One distinct root path and the kinds that list it.
struct Root {
    std::string path;
    std::array<std::uint32_t, kMaxWalkKinds> index{kNone, kNone, kNone, kNone}; // into each kind's roots
    bool started{false};
};

} // namespace walk_shared_detail

/**
 * Walk the roots of every kind breadth-first through `fs`, in one pass. `deadline` and the entry budget
 * are shared; the deadline is checked before every directory is listed and the budget entry by entry,
 * so SharedWalkResult::entries never exceeds `max_entries`. Kinds past kMaxWalkKinds are ignored.
 *
 * ROOTS. A root is depth 0 for the kinds that list it. A directory is listed at most once per call. A
 * root that lies under another one is entered when the walk reaches it, activating its kinds there at
 * depth 0 with no anchor, and is started on its own only when the walk above ended without entering it.
 * A kind already walking into its own nested root goes on from the root above and does not start it
 * again. Top-level roots are walked in `root_order`; one that list does not name goes first, in kind
 * order.
 *
 * PER KIND. A directory is listed when at least one open kind is active in it. Each kind's depth limit
 * and skip_dir decide whether it descends (recorded or counted for that kind only); links, mounts and
 * listing errors count for the kinds active there. A file is offered to every such kind's
 * is_candidate, then that kind's per-(root, anchor) quota (anchor_rows), then its max_rows
 * (section_rows), then `sink`. A kind that reaches max_rows, or is answered kind_full, is closed with
 * section_rows: it is offered nothing more and nothing is listed for it.
 *
 * SHARED BUDGETS. A passed deadline, a stop_time answer or a spent entry budget ends the walk: the
 * cause goes to shared_stop and to every kind that still has work (a current or queued directory it is
 * active in, or a root not yet started); a kind whose every root was finished stays complete.
 */
[[nodiscard]] inline SharedWalkResult walk_shared(std::span<const KindWalk> kinds,
                                                  std::span<const std::string> root_order,
                                                  std::size_t max_entries, std::size_t max_dir_entries,
                                                  const FsOps& fs, std::chrono::steady_clock::time_point deadline,
                                                  const CandidateSink& sink) {
    using Type = DirEntry::Type;
    using walk_shared_detail::KindAt;
    using walk_shared_detail::kNone;
    using walk_shared_detail::Root;
    using walk_shared_detail::Slot;
    SharedWalkResult out;
    const std::size_t count = (std::min)(kinds.size(), kMaxWalkKinds);

    std::vector<Root> roots; // distinct, in kind order
    std::unordered_map<std::string, std::size_t> root_ids;
    std::array<std::size_t, kMaxWalkKinds> work{}; // unstarted roots plus current and queued directories
    std::array<bool, kMaxWalkKinds> open{};
    std::array<std::size_t, kMaxWalkKinds> offered{};
    // Per kind and root.
    std::array<std::vector<std::unordered_map<std::string, std::size_t>>, kMaxWalkKinds> anchor_rows;
    for (std::size_t k = 0; k < count; ++k) {
        open[k] = true;
        anchor_rows[k].resize(kinds[k].roots.size());
        for (std::size_t j = 0; j < kinds[k].roots.size(); ++j) {
            const auto [it, added] = root_ids.try_emplace(kinds[k].roots[j], roots.size());
            if (added)
                roots.emplace_back().path = kinds[k].roots[j];
            auto& index = roots[it->second].index[k];
            if (index == kNone) {
                index = static_cast<std::uint32_t>(j);
                ++work[k];
            }
        }
    }

    // Start order: by the top-level root each root lies under (itself when none), unnamed ones first,
    // then by path, which puts every root after the roots above it.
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
    std::sort(starts.begin(), starts.end(), [&roots](const Start& a, const Start& b) {
        return std::tie(a.named, a.rank, roots[a.id].path) < std::tie(b.named, b.rank, roots[b.id].path);
    });

    // First cause wins, per kind.
    const auto record = [&out](std::size_t k, Stop s) {
        if (out.kinds[k].stop == Stop::complete)
            out.kinds[k].stop = s;
    };
    // A shared budget ends the walk: the caller returns at once.
    const auto trip = [&](Stop s) {
        out.shared_stop = s;
        for (std::size_t k = 0; k < count; ++k)
            if (work[k] > 0)
                record(k, s);
    };

    // One per directory queued under the current start: its parent and its own name (the first one's
    // name is the root path as given). Slots refer to these by index.
    struct Node {
        std::uint32_t parent;
        std::string name;
    };
    std::vector<Node> nodes;
    std::deque<Slot> queue;
    const auto enqueue = [&](const Slot& slot) {
        for (std::size_t k = 0; k < count; ++k)
            if (slot.at[k].root != kNone)
                ++work[k];
        queue.push_back(slot);
    };
    // The directory's path, root first. Appended in place: one pass over the final length.
    const auto path_of = [&nodes](std::uint32_t node) {
        std::vector<std::uint32_t> chain; // leaf first
        for (; node != kNone; node = nodes[node].parent)
            chain.push_back(node);
        std::string path = nodes[chain.back()].name;
        for (auto it = chain.rbegin() + 1; it != chain.rend(); ++it)
            walk_detail::append(path, nodes[*it].name);
        return path;
    };

    for (const Start& start : starts) {
        Root& first = roots[start.id];
        if (first.started)
            continue;
        first.started = true;
        Slot top;
        for (std::size_t k = 0; k < count; ++k)
            top.at[k].root = first.index[k];
        nodes.assign(1, {kNone, first.path});
        queue.push_back(top); // work[k] already counts this root

        while (!queue.empty()) {
            const Slot cur = queue.front();
            const auto live = [&](std::size_t k) { return open[k] && cur.at[k].root != kNone; };
            const auto each_live = [&](const auto& fn) {
                for (std::size_t k = 0; k < count; ++k)
                    if (live(k))
                        fn(k);
            };
            const auto any_live = [&] {
                for (std::size_t k = 0; k < count; ++k)
                    if (live(k))
                        return true;
                return false;
            };
            // A directory only closed kinds wanted is dropped unlisted, whatever the clock says.
            const bool wanted_here = any_live();
            if (wanted_here && fs.now() >= deadline) {
                trip(Stop::budget_time);
                return out;
            }
            queue.pop_front();
            if (!wanted_here)
                continue;

            const std::string cur_path = path_of(cur.node);
            const ListResult listing = fs.list(cur_path, max_dir_entries);
            if (listing.error) {
                each_live([&](std::size_t k) { record(k, Stop::dir_unreadable); });
            } else {
                if (listing.truncated || listing.entries.size() > max_dir_entries)
                    each_live([&](std::size_t k) { record(k, Stop::dir_truncated); });
                const std::size_t n = (std::min)(listing.entries.size(), max_dir_entries);

                for (std::size_t i = 0; i < n; ++i) {
                    const DirEntry& e = listing.entries[i];
                    if (e.name.empty() || e.name == "." || e.name == "..")
                        continue;
                    if (!any_live())
                        break; // every kind active here has closed
                    if (out.entries >= max_entries) {
                        trip(Stop::budget_entries);
                        return out;
                    }
                    ++out.entries;
                    each_live([&](std::size_t k) { ++out.kinds[k].stats.entries; });
                    if (e.gap) { // a name the leg cannot spell: not entered, not a candidate, and the kind says so
                        each_live([&](std::size_t k) { record(k, Stop::dir_unreadable); });
                        continue;
                    }

                    switch (e.type) {
                    case Type::link:
                        each_live([&](std::size_t k) { ++out.kinds[k].stats.links_skipped; });
                        continue;
                    case Type::network_mount:
                        each_live([&](std::size_t k) { ++out.kinds[k].stats.mounts_skipped; });
                        continue;
                    case Type::other: continue;
                    case Type::dir: {
                        const std::string child = walk_detail::join(cur_path, e.name);
                        Root* own_root = nullptr; // `child` is a root not started yet
                        if (const auto it = root_ids.find(child); it != root_ids.end() && !roots[it->second].started)
                            own_root = &roots[it->second];
                        Slot next{static_cast<std::uint32_t>(nodes.size()), {}};
                        bool queued = false;
                        for (std::size_t k = 0; k < count; ++k) {
                            const bool starts_here = own_root != nullptr && own_root->index[k] != kNone;
                            if (live(k)) {
                                const KindAt& at = cur.at[k];
                                const bool deep = at.depth >= kinds[k].max_depth;
                                if (!deep && !(kinds[k].policy.skip_dir && kinds[k].policy.skip_dir(child))) {
                                    next.at[k] = {at.root, at.depth + 1, at.anchor == kNone ? next.node : at.anchor};
                                    queued = true;
                                    continue;
                                }
                                if (!starts_here) {
                                    if (deep)
                                        record(k, Stop::depth);
                                    else
                                        ++out.kinds[k].stats.dirs_excluded;
                                }
                            }
                            if (starts_here) {
                                next.at[k].root = own_root->index[k];
                                queued = true;
                            }
                        }
                        if (own_root != nullptr) {
                            own_root->started = true;
                            for (std::size_t k = 0; k < count; ++k)
                                if (own_root->index[k] != kNone)
                                    --work[k];
                        }
                        if (queued) {
                            nodes.push_back({cur.node, e.name});
                            enqueue(next);
                        }
                        continue;
                    }
                    case Type::file: break;
                    }

                    for (std::size_t k = 0; k < count; ++k) {
                        if (!live(k) || !kinds[k].policy.is_candidate(e.name))
                            continue;
                        const KindAt& at = cur.at[k];
                        const std::string& anchor = at.anchor == kNone ? e.name : nodes[at.anchor].name;
                        std::size_t& rows = anchor_rows[k][at.root][anchor];
                        if (rows >= kinds[k].max_rows_per_anchor) {
                            record(k, Stop::anchor_rows);
                            continue;
                        }
                        if (offered[k] >= kinds[k].max_rows) {
                            record(k, Stop::section_rows);
                            open[k] = false;
                            continue;
                        }
                        ++rows;
                        ++offered[k];
                        switch (sink(k, Candidate{walk_detail::join(cur_path, e.name), anchor, at.root})) {
                        case SinkVerdict::more: break;
                        case SinkVerdict::kind_full:
                            record(k, Stop::section_rows);
                            open[k] = false;
                            break;
                        case SinkVerdict::stop_time: trip(Stop::budget_time); return out;
                        }
                    }
                }
            }
            for (std::size_t k = 0; k < count; ++k)
                if (cur.at[k].root != kNone)
                    --work[k];
        }
    }
    return out;
}

/**
 * Walk `roots` breadth-first through `fs`: walk_shared() with one kind, collecting its candidates. A
 * root is depth 0; a root under another one of the list is listed once, as part of the walk above it.
 * `deadline` is computed once by the caller (the scan reuses the same instant for its archive reads);
 * it is checked before every directory is listed, i.e. after the previous one finished, and the entry
 * budget entry by entry, so stats.entries never exceeds limits.max_entries. `policy` defaults to the
 * Java scan's behaviour.
 */
[[nodiscard]] inline WalkResult walk(std::span<const std::string> roots, const WalkLimits& limits,
                                     const FsOps& fs, std::chrono::steady_clock::time_point deadline,
                                     const WalkPolicy& policy = {}) {
    WalkResult out;
    const KindWalk one{roots, policy, limits.max_depth, limits.max_rows_per_anchor, limits.max_rows};
    // No root order: top-level roots then start in list order, without a search of it per root.
    const SharedWalkResult r = walk_shared({&one, 1}, {}, limits.max_entries, limits.max_dir_entries, fs,
                                           deadline, [&out](std::size_t, Candidate&& c) {
                                               out.candidates.push_back(std::move(c));
                                               return SinkVerdict::more;
                                           });
    out.stats = r.kinds[0].stats;
    out.stop = r.kinds[0].stop;
    return out;
}

} // namespace yuzu::component_inventory
