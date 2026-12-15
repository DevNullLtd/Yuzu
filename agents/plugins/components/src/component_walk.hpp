/**
 * component_walk.hpp -- the bounded breadth-first walk of the components plugin.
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
 *     other_device    a directory on a device the walk was pinned away from was not entered
 *     memory_cap      a listing was too large for the walk's retained-memory bound and was not entered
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

namespace yuzu::components {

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
    other_device,
    memory_cap,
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
    case Stop::other_device: return "other_device";
    case Stop::memory_cap: return "memory_cap";
    case Stop::archive_unenumerated: return "archive_unenumerated";
    case Stop::archive_changed: return "archive_changed";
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
    // The ordered walk never reports these two; if it ever does, the directory is not fully read.
    case Cause::match_cap:
    case Cause::version_unreadable: return {Where::directory, Stop::dir_unreadable};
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

using At = std::array<KindAt, kMaxWalkKinds>;

struct Slot {
    std::uint32_t node{0};
    At at;
};
static_assert(std::is_trivially_copyable_v<Slot> && sizeof(Slot) <= 64,
              "a queue slot holds indices only; a queued path brings back the per-entry full-path cost");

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
    bool queued{false}; // some kind is active in the child
};

/// The rules a shared walk judges its directories by, and what it has recorded so far.
class Rules {
public:
    SharedWalkResult out;
    std::array<std::size_t, kMaxWalkKinds> work{}; // unstarted roots plus current and queued directories
    std::array<bool, kMaxWalkKinds> open{};
    std::vector<Root> roots; // distinct, in kind order
    std::unordered_map<std::string, std::size_t> root_ids;
    std::vector<std::size_t> start_order; // indices into `roots`: top-level roots first, in the walk's order

    /// `root_order` ranks the top-level roots (see walk_shared); kinds past kMaxWalkKinds are ignored.
    Rules(std::span<const KindWalk> kinds, std::span<const std::string> root_order)
        : kinds_(kinds), count_((std::min)(kinds.size(), kMaxWalkKinds)) {
        for (std::size_t k = 0; k < count_; ++k) {
            open[k] = true;
            anchor_rows_[k].resize(kinds[k].roots.size());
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
    /// A shared budget ends the walk: the cause goes to every kind that still has work.
    void trip(Stop s) {
        out.shared_stop = s;
        for (std::size_t k = 0; k < count_; ++k)
            if (work[k] > 0)
                record(k, s);
    }

    /// What a listing of a directory records for the kinds active in it: it failed, or it was cut at
    /// `max_dir_entries`.
    void note_listing(const At& at, const ListResult& listing, std::size_t max_dir_entries) {
        if (listing.error)
            each_live(at, [&](std::size_t k) { record(k, Stop::dir_unreadable); });
        else if (listing.truncated || listing.entries.size() > max_dir_entries)
            each_live(at, [&](std::size_t k) { record(k, Stop::dir_truncated); });
    }

    /// What an entry is for the kinds active in its directory, before it is entered or read as a candidate:
    /// examined; a name the leg cannot spell is a dir_unreadable for each; a link or network mount is counted
    /// and never entered, any other type passed over. true = nothing more is to be done with the entry.
    [[nodiscard]] bool note_entry(const At& at, const DirEntry& e) {
        each_live(at, [&](std::size_t k) { ++out.kinds[k].stats.entries; });
        if (e.gap) {
            each_live(at, [&](std::size_t k) { record(k, Stop::dir_unreadable); });
            return true;
        }
        switch (e.type) {
        case DirEntry::Type::link:
            each_live(at, [&](std::size_t k) { ++out.kinds[k].stats.links_skipped; });
            return true;
        case DirEntry::Type::network_mount:
            each_live(at, [&](std::size_t k) { ++out.kinds[k].stats.mounts_skipped; });
            return true;
        case DirEntry::Type::other: return true;
        case DirEntry::Type::dir:
        case DirEntry::Type::file: return false;
        }
        return false;
    }

    /// Offers the file `name` of `dir_path` to each kind active there: its is_candidate, then its
    /// (root, anchor) quota, then its max_rows, then `sink`. A kind that reaches max_rows, or is answered
    /// kind_full, is closed with section_rows. `anchor_name(node)` is the name of an anchor directory's
    /// node. false = the sink said the deadline passed: the cause is tripped and the walk ends.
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
            case SinkVerdict::stop_time: trip(Stop::budget_time); return false;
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
    using walk_shared_detail::Descent;
    using walk_shared_detail::kNone;
    using walk_shared_detail::Root;
    using walk_shared_detail::Rules;
    using walk_shared_detail::Slot;
    Rules rules(kinds, root_order);
    SharedWalkResult& out = rules.out;
    const std::size_t count = rules.count();
    auto& roots = rules.roots;
    auto& root_ids = rules.root_ids;
    auto& work = rules.work;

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

    for (const std::size_t start : rules.start_order) {
        Root& first = roots[start];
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
            // A directory only closed kinds wanted is dropped unlisted, whatever the clock says.
            const bool wanted_here = rules.any_live(cur.at);
            if (wanted_here && fs.now() >= deadline) {
                rules.trip(Stop::budget_time);
                return out;
            }
            queue.pop_front();
            if (!wanted_here)
                continue;

            const std::string cur_path = path_of(cur.node);
            const ListResult listing = fs.list(cur_path, max_dir_entries);
            rules.note_listing(cur.at, listing, max_dir_entries);
            if (!listing.error) {
                const std::size_t n = (std::min)(listing.entries.size(), max_dir_entries);

                for (std::size_t i = 0; i < n; ++i) {
                    const DirEntry& e = listing.entries[i];
                    if (e.name.empty() || e.name == "." || e.name == "..")
                        continue;
                    if (!rules.any_live(cur.at))
                        break; // every kind active here has closed
                    if (out.entries >= max_entries) {
                        rules.trip(Stop::budget_entries);
                        return out;
                    }
                    ++out.entries;
                    if (rules.note_entry(cur.at, e))
                        continue;

                    switch (e.type) {
                    case Type::link:
                    case Type::network_mount:
                    case Type::other: continue; // dealt with by note_entry
                    case Type::dir: {
                        const std::string child = walk_detail::join(cur_path, e.name);
                        Root* own_root = nullptr; // `child` is a root not started yet
                        if (const auto it = root_ids.find(child); it != root_ids.end() && !roots[it->second].started)
                            own_root = &roots[it->second];
                        const auto child_node = static_cast<std::uint32_t>(nodes.size());
                        const Descent next = rules.descend(cur.at, child_node, child, own_root);
                        rules.note_cuts(next, own_root);
                        if (own_root != nullptr) {
                            own_root->started = true;
                            for (std::size_t k = 0; k < count; ++k)
                                if (own_root->index[k] != kNone)
                                    --work[k];
                        }
                        if (next.queued) {
                            nodes.push_back({cur.node, e.name});
                            enqueue({child_node, next.at});
                        }
                        continue;
                    }
                    case Type::file: break;
                    }

                    const auto anchor_name = [&nodes](std::uint32_t node) -> const std::string& {
                        return nodes[node].name;
                    };
                    if (!rules.offer(cur.at, cur_path, e.name, anchor_name, sink))
                        return out;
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

} // namespace yuzu::components
