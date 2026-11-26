/**
 * component_walk.hpp -- the bounded filesystem walk of the component_inventory plugin, and the
 * filesystem seam the scan and the OS legs build against.
 *
 * Pure header: no OS header, no filesystem library, no I/O of its own. Every directory listing and
 * every clock read goes through FsOps, so the unit test (tests/unit/test_component_walk.cpp) drives
 * the walk over an in-memory tree and a fake clock. The walk never opens a file: open_file is
 * declared here for the scan (which reads sizes, times and bytes from the opened file) and is never
 * called by walk().
 *
 * COMPLETENESS RULE. Nothing that hides rows may read as complete. A kind's stop (WalkResult::stop is
 * that of walk()'s one kind) is Stop::complete only when no cause below occurred for it.
 *   Budget causes: budget_entries and budget_time are shared by all kinds and end the walk at once, for
 *   every kind that still had work; section_rows closes its kind, and the walk ends when no kind is open.
 *   The other causes are recorded and the walk goes on, so an operator still sees what was reachable:
 *     depth           a directory deeper than max_depth was not listed
 *     dir_unreadable  a directory could not be listed
 *     dir_truncated   a listing was cut at max_dir_entries
 *     anchor_rows     an anchor produced more than max_rows_per_anchor candidates
 *   The FIRST cause recorded is the one reported.
 * A listing is asked for no more names than the entry budget can still pay for, plus one. A listing cut
 * below max_dir_entries is therefore the entry budget (budget_entries), never dir_truncated: a directory
 * over max_dir_entries met when the budget cannot cover that many answers budget_entries. A leg cuts a
 * listing before it sorts it, so which names of the directory the budget ends in are examined follows
 * the filesystem's own listing order.
 * There are no per-kind depth filters: max_depth is a backstop against pathological nesting, and
 * reaching it is an incomplete walk, never a silent cut (ADR-0028 Decision 4,
 * docs/adr/0028-agent-component-inventory-collection.md).
 *
 * MEMORY. The queue holds directory indices, not paths. Each directory queued gets one node (its
 * parent's index and its own name), and its path is rebuilt from the chain only when it is popped for
 * listing, so the cost of a queued directory is one name plus about 100 bytes (node, and a queue slot
 * holding each kind's state) however deep it sits. The entry budget bounds the nodes: at most
 * max_entries x (one name + about 100 bytes), about 140 MB at the hostile worst (400,000 names of 255
 * bytes), a few MB on a real tree. (A queued full path costs up to max_depth x 256 bytes, about 8 KiB, and the same bounds
 * would allow gigabytes.) The figure covers the queue and its nodes only: the candidates walk()
 * returns, and the scan's rows, are bounded by count (max_rows), not bytes, at up to max_rows full
 * paths of about max_depth x 256 bytes each (the sweep bounds its row text in bytes,
 * component_sweep.hpp).
 *
 * Paths are joined with '/' on every leg; the Windows leg converts at its own seam
 * (component_legs_win.hpp). By default no directory is excluded by name (an
 * OSGi container keeps its bundles in <product>/system, so such names are ordinary application
 * directories); a WalkPolicy::skip_dir may exclude whole trees, and each one is counted.
 * Links and network mounts are never listed; each is counted in its own stat. Any other entry type is
 * skipped uncounted.
 *
 * SHARED WALK. walk_shared() is the breadth-first walk for up to kMaxWalkKinds kinds at once: one
 * entry budget, one deadline, each directory listed once, and per kind its roots, policy, depth, row
 * quotas and stop. walk() is that walk for one kind. The full rules sit on the declaration.
 *
 * ORDERED WALK. walk_ordered() (above walk_shared()) is the sorted, depth-first, resumable walk of the
 * on-demand file search. It lists a directory, sorts the listing by name bytes, and visits every file
 * and directory entry through a caller-supplied visitor (the walk itself matches nothing and opens
 * nothing). A slice ends on a budget (time, entries, rows) with a file_search::Position naming the last
 * completed point, and the next slice resumes from that position by matching names against the real
 * listings; a changed directory identity restarts that subtree (duplicates possible, never a silent
 * skip). Every directory the walk could not search (a bound, a read failure, a mount, a device
 * change) is an OrderedGap, never a silent cut; links are skipped and counted, not followed, and
 * what a resume cannot see is listed under NOT DETECTED. The full rules sit on the declaration.
 */
#pragma once

#include "component_java_parsers.hpp"

#include <file_search_position.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <deque>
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

namespace yuzu::component_inventory {

// ---- filesystem seam (names are binding: the scan and the OS legs are written against them) ----

struct DirEntry {
    enum class Type { file, dir, link, network_mount, other };
    std::string name;
    Type type{Type::other};
    std::uint64_t file_id{0}; // inode or file reference number; 0 = unknown
    // The leg cannot search this entry: the ordered walk reports it with this cause and never visits it,
    // enters it, matches it against a resume frame, places it in a Position or charges it to the entry
    // budget (see walk_ordered, LISTINGS). Only a search leg sets it.
    std::optional<yuzu::shared::file_search::GapCause> gap{};
    // Leg-private, handed back to the same leg's facts call for this entry; the walker and the driver
    // never read it.
    std::uint64_t leg_hint{0};
};

/// Why a directory could not be listed. `error` stays the plain flag the breadth-first walk() reads;
/// the ordered walk reads the cause to report a refused directory as such.
enum class ListError { none, unreadable, permission_denied, dataless };

struct ListResult {
    std::vector<DirEntry> entries;
    bool error{false};                // the directory could not be listed
    ListError cause{ListError::none}; // meaningful only when `error`; none reads as unreadable
    bool truncated{false};            // the listing was cut at the cap the caller passed
    // Identity of the LISTED directory (0 = unknown): the device and the inode or file reference number.
    std::uint64_t dev{0};
    std::uint64_t file_id{0};
};

struct FileView {
    std::uint64_t size{0};
    std::int64_t mtime{0};
    // nullopt = I/O error; fewer bytes than asked only at end of file.
    std::function<std::optional<std::string>(std::uint64_t offset, std::size_t len)> read_at;
    // true while the open file still has the size and time it had when opened.
    std::function<bool()> unchanged;
};

// ---- the seam an OS leg fills for the on-demand file search ----
// Pure vocabulary, so the driver and the leg share one spelling; a leg that cannot answer says `other`.

/// What a root path turned out to be when the leg tried to reach it with no link followed.
enum class RootState { ok, is_link, not_found, not_a_directory, other };

/// The facts of one matched regular file, taken from the descriptor of the opened leaf (never from the
/// name), so they describe the object any extent read then sees. The file is opened and never read.
struct MatchFacts {
    bool opened{false};
    std::uint64_t size{0};
    std::optional<std::int64_t> mtime; // seconds; nullopt: the filesystem keeps no valid time (the row prints `-`)
};

struct FsOps {
    /// Lists `dir`, at most `cap` entries. NAMES: every entry is returned with its name exactly as the
    /// filesystem reports it; a leg never drops or rewrites a name it cannot place. The walker owns the
    /// rule: an empty name, "." and ".." are ignored; a name over kMaxNameBytes or holding '/' or NUL
    /// (file_search::valid_component false) is a name_too_long gap, never joined into a path, never
    /// compared with a pattern and never placed in a Position. A leg that hid such an entry would turn
    /// an unsearched name into a silent miss. An entry the leg cannot search for another reason
    /// (DirEntry::gap) is judged by the same rule, whatever its name: reported with the leg's cause,
    /// never visited, entered, matched against a resume frame or placed in a Position. Such an entry is
    /// never merged with an entry of the same name (a lossy name can equal a real sibling's), sorts
    /// before a searchable entry of that name, and so is reported in the pass that completes its twin.
    std::function<ListResult(const std::string& dir, std::size_t cap)> list;
    // nullopt = not opened: a link, not a regular file, refused or gone.
    std::function<std::optional<FileView>(const std::string& path)> open_file;
    std::function<std::chrono::steady_clock::time_point()> now;
};

// ---- policy ----

struct WalkLimits {
    std::size_t max_entries{400000};
    std::chrono::seconds max_wall{45}; // the scan turns this into the deadline it passes to walk()
    std::size_t max_rows_per_anchor{3000};
    std::size_t max_rows{20000};
    std::size_t max_depth{32};
    std::size_t max_dir_entries{50000};
};

struct Candidate {
    std::string path;
    std::string anchor_app; // first path component below the root
    std::size_t root{0};    // index of the root it was found under: an anchor's quota is per root
};

struct WalkStats {
    std::size_t entries{0};
    std::size_t links_skipped{0};
    std::size_t mounts_skipped{0};
    std::size_t dirs_excluded{0}; // directories a WalkPolicy::skip_dir kept the walk out of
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

// archive_unenumerated and archive_changed are set by the scan, never by the walk; the enum lives
// here so both share one vocabulary.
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

struct WalkResult {
    std::vector<Candidate> candidates;
    WalkStats stats;
    Stop stop{Stop::complete};
};

namespace walk_detail {

/// dir + '/' + name, with no doubled slash when `dir` already ends in one.
inline void append(std::string& dir, const std::string& name) {
    if (dir.empty() || dir.back() != '/')
        dir += '/';
    dir += name;
}

[[nodiscard]] inline std::string join(std::string dir, const std::string& name) {
    append(dir, name);
    return dir;
}

} // namespace walk_detail

// ---- ordered walk (the on-demand file search) ----

/// A place the ordered walk could not search: the path of the directory (or mount entry) and why.
struct OrderedGap {
    using Cause = yuzu::shared::file_search::GapCause;
    std::string path;
    Cause cause;
};

inline constexpr std::size_t kMaxOrderedGaps = 1000;
inline constexpr std::size_t kMaxOrderedRetainedBytes = 48 * 1024 * 1024;
static_assert(WalkLimits{}.max_dir_entries * (yuzu::shared::file_search::kMaxNameBytes + sizeof(DirEntry)) <=
                  kMaxOrderedRetainedBytes,
              "a listing of max_dir_entries entries of the longest names must fit the retained-bytes bound");

struct OrderedResult {
    Stop stop{Stop::complete}; // complete, budget_time, budget_entries or section_rows only
    yuzu::shared::file_search::Position position; // the last completed point
    std::vector<OrderedGap> gaps;
    std::size_t gaps_dropped{0}; // gaps past kMaxOrderedGaps, counted not kept
    WalkStats stats;
    std::size_t rows{0};
    std::size_t retained_bytes_peak{0};
    bool advanced{false};  // position is later than the resume position, or the walk completed
    bool restarted{false}; // a changed directory identity restarted a subtree (or the root)
};

/// true = the visitor produced a row for this entry. `dir_dev` is the device of the listing of
/// `dir_path` (0 = unknown).
using OrderedVisit =
    std::function<bool(const std::string& dir_path, const DirEntry& entry, std::uint64_t dir_dev)>;

namespace walk_ordered_detail {

namespace fsr = yuzu::shared::file_search;
using Type = DirEntry::Type;
using Cause = OrderedGap::Cause;

using fsr::identity_changed; // the ONE identity rule (file_search_position.hpp)
using fsr::known;

class Walker {
public:
    Walker(const std::string& root, const fsr::Position& resume, const WalkLimits& limits, const FsOps& fs,
           std::chrono::steady_clock::time_point deadline, const OrderedVisit& visit,
           std::size_t max_retained, const std::function<bool()>& rows_full)
        : root_(root), original_(resume), resume_(resume), limits_(limits), fs_(fs), deadline_(deadline),
          visit_(visit), max_retained_(max_retained), rows_full_(rows_full),
          // A Position cannot name deeper than this, so nothing deeper is entered either.
          max_depth_((std::min)(limits.max_depth, fsr::kMaxPositionDepth)) {
        stack_.reserve(max_depth_ + 1);
    }

    [[nodiscard]] OrderedResult run() {
        // A zero entry or row budget admits nothing: return the resume position itself without reading
        // a listing (re-reading the resume path could otherwise complete directories and report progress).
        if (limits_.max_entries == 0 || limits_.max_rows == 0) {
            out_.stop = limits_.max_entries == 0 ? Stop::budget_entries : Stop::section_rows;
            out_.position = original_;
            return std::move(out_);
        }
        const bool complete = walk_dir(root_, 0, nullptr);
        out_.position = moved_ ? fsr::Position{pos_root_dev_, pos_root_id_, stack_, after_} : original_;
        out_.advanced = complete || std::is_gt(fsr::walk_order(out_.position, original_));
        return std::move(out_);
    }

private:
    const std::string& root_;
    const fsr::Position& original_;
    fsr::Position resume_; // the position being resumed; blanked when the root is replaced
    const WalkLimits& limits_;
    const FsOps& fs_;
    std::chrono::steady_clock::time_point deadline_;
    const OrderedVisit& visit_;
    std::size_t max_retained_;
    const std::function<bool()>& rows_full_;
    std::size_t max_depth_;

    OrderedResult out_;
    std::vector<fsr::Frame> stack_; // the directories currently entered below the root
    std::string after_;             // last completed entry name in the innermost one
    // false until a step completes or a restart happens: a slice that ends before then returns the
    // resume position itself, so a stop while still re-reading the resume path never goes backwards.
    bool moved_{false};
    std::uint64_t root_dev_{0};
    std::uint64_t pos_root_dev_{0};
    std::uint64_t pos_root_id_{0};
    std::size_t retained_{0};

    [[nodiscard]] bool time_up() const { return fs_.now() >= deadline_; }

    // The row cap: max_rows reached, or the caller's own predicate (a byte budget) says no further row
    // fits. Both end the slice the same way, at the same position.
    [[nodiscard]] bool rows_capped() const {
        return out_.rows >= limits_.max_rows || (rows_full_ && rows_full_());
    }

    bool stop(Stop s) {
        out_.stop = s;
        return false;
    }

    void add_gap(std::string path, Cause c) {
        if (out_.gaps.size() < kMaxOrderedGaps)
            out_.gaps.push_back({std::move(path), c});
        else
            ++out_.gaps_dropped;
    }

    // A listing that is not walked: one gap, the directory counts as completed.
    bool skip_dir(const std::string& path, Cause c) {
        add_gap(path, c);
        return true;
    }

    void complete(const std::string& name) {
        after_ = name;
        moved_ = true;
    }

    void restart() {
        out_.restarted = true;
        moved_ = true;
    }

    /// Walks the directory at `path`, `depth` below the root. `recorded` is its resume frame while it
    /// is still on the resume path (null for a directory reached fresh). true = the directory is
    /// completed (walked, or recorded as a gap); false = the slice ended inside it.
    bool walk_dir(const std::string& path, std::size_t depth, const fsr::Frame* recorded) {
        if (time_up())
            return stop(Stop::budget_time);
        ListResult lr = fs_.list(path, limits_.max_dir_entries);
        if (lr.error)
            return skip_dir(path, lr.cause == ListError::permission_denied ? Cause::permission_denied
                                  : lr.cause == ListError::dataless        ? Cause::dataless
                                                                           : Cause::dir_unreadable);
        if (lr.truncated || lr.entries.size() > limits_.max_dir_entries)
            return skip_dir(path, Cause::dir_truncated);
        if (depth == 0)
            root_dev_ = lr.dev;
        else if (root_dev_ != 0 && lr.dev != 0 && lr.dev != root_dev_)
            return skip_dir(path, Cause::other_device);

        std::size_t charge = lr.entries.size() * sizeof(DirEntry);
        for (const auto& e : lr.entries)
            charge += e.name.size();
        if (charge > max_retained_ - retained_)
            return skip_dir(path, Cause::memory_cap);

        bool on_path = true;
        if (depth == 0) {
            // The RAW reading is compared: a half the record knows that now reads as unknown is a
            // change (a replaced root whose identity cannot be read), not a half to keep.
            if (identity_changed(resume_.root_dev, resume_.root_file_id, lr.dev, lr.file_id)) {
                restart();
                resume_ = fsr::Position{}; // the whole root starts again
            }
            pos_root_dev_ = known(lr.dev, resume_.root_dev);
            pos_root_id_ = known(lr.file_id, resume_.root_file_id);
        } else {
            fsr::Frame& f = stack_.back();
            if (recorded != nullptr && identity_changed(f.dev, f.file_id, lr.dev, lr.file_id)) {
                restart();
                f.dev = lr.dev;
                f.file_id = lr.file_id;
                on_path = false; // the replaced subtree starts from its first entry
            } else {
                f.dev = known(lr.dev, f.dev);
                f.file_id = known(lr.file_id, f.file_id);
                on_path = recorded != nullptr;
            }
        }

        retained_ += charge;
        out_.retained_bytes_peak = (std::max)(out_.retained_bytes_peak, retained_);
        const bool done = walk_entries(path, depth, lr, on_path);
        retained_ -= charge;
        return done;
    }

    bool walk_entries(const std::string& path, std::size_t depth, ListResult& lr, bool on_path) {
        // Never trusted to arrive sorted; a repeated name keeps its first entry. An entry the leg cannot
        // search (a gap) sorts BEFORE a searchable entry of the same name, so its gap is always reported
        // in the pass that completes that entry and a later `after` floor can never hide it, and it is
        // never merged with another entry: a lossy name can equal a real one, and losing either is a
        // silent miss or a lost gap.
        std::stable_sort(lr.entries.begin(), lr.entries.end(), [](const DirEntry& a, const DirEntry& b) {
            return a.name != b.name ? a.name < b.name : (a.gap.has_value() && !b.gap.has_value());
        });
        lr.entries.erase(std::unique(lr.entries.begin(), lr.entries.end(),
                                     [](const DirEntry& a, const DirEntry& b) {
                                         return a.name == b.name && !a.gap && !b.gap;
                                     }),
                         lr.entries.end());

        // On the resume path: the child to enter by name at this level, or (innermost level) the last
        // completed name to skip up to.
        const fsr::Frame* next = on_path && depth < resume_.dirs.size() ? &resume_.dirs[depth] : nullptr;
        const std::string* floor =
            on_path && depth == resume_.dirs.size() && !resume_.after.empty() ? &resume_.after : nullptr;

        for (const DirEntry& e : lr.entries) {
            if (e.name.empty() || e.name == "." || e.name == "..")
                continue;

            // An entry the leg cannot search (DirEntry::gap), or a name a Position cannot hold
            // (valid_component false: over kMaxNameBytes, or holding a slash or NUL), is never placed in
            // one, or the cursor for this slice would be empty and every retry would stall at this
            // directory. It is not searched and says so. It is judged BEFORE the resume block and
            // BEFORE the budget checks, and costs none of the entry budget: charged, it would be
            // consumed again by every retry that stops on the next entry, with the position never
            // moving past it. It never touches `next`: an entry that carries the resume frame's name is
            // never handed to enter_resumed, the frame is dropped by the next searchable entry exactly
            // as a missing name is, and a real directory of that name that follows is still resumed,
            // not restarted. An entry already behind the resume point is passed silently. After a slice
            // boundary right here the entry is met and reported again: the gap count may over-count,
            // never under-count.
            if (e.gap || !fsr::valid_component(e.name)) {
                const bool passed =
                    (next != nullptr && e.name < next->name) || (floor != nullptr && e.name <= *floor);
                if (!passed)
                    add_gap(walk_detail::join(path, e.name), e.gap.value_or(Cause::name_too_long));
                continue;
            }

            if (next != nullptr) {
                if (e.name < next->name)
                    continue;
                const fsr::Frame& want = *next;
                next = nullptr;
                if (e.name == want.name && e.type == Type::dir) {
                    if (!enter_resumed(path, depth, e.name, want))
                        return false;
                    continue;
                }
                // The name is missing or no longer a directory: the remaining frames are dropped and
                // this entry, the first one >= the name, is new.
            } else if (floor != nullptr && e.name <= *floor) {
                continue;
            }

            if (time_up())
                return stop(Stop::budget_time);
            if (out_.stats.entries >= limits_.max_entries)
                return stop(Stop::budget_entries);
            if (rows_capped())
                return stop(Stop::section_rows);
            ++out_.stats.entries;

            switch (e.type) {
            case Type::link: ++out_.stats.links_skipped; complete(e.name); continue;
            case Type::network_mount:
                ++out_.stats.mounts_skipped;
                add_gap(walk_detail::join(path, e.name), Cause::network_mount);
                complete(e.name);
                continue;
            case Type::other: complete(e.name); continue;
            case Type::dir:
            case Type::file: break;
            }

            if (visit_(path, e, lr.dev))
                ++out_.rows;
            const bool row_cap = rows_capped();

            if (e.type == Type::file) {
                complete(e.name);
            } else if (depth + 1 > max_depth_) {
                add_gap(walk_detail::join(path, e.name), Cause::depth);
                complete(e.name);
            } else {
                // Entered: from here the position is INSIDE the directory, at its start.
                stack_.push_back({e.name, 0, 0});
                after_.clear();
                moved_ = true;
                if (row_cap)
                    return stop(Stop::section_rows);
                if (!walk_dir(walk_detail::join(path, e.name), depth + 1, nullptr))
                    return false;
                stack_.pop_back();
                complete(e.name);
            }
            if (row_cap)
                return stop(Stop::section_rows);
        }
        return true;
    }

    // Enters a directory named by the resume position without visiting its entry a second time.
    bool enter_resumed(const std::string& path, std::size_t depth, const std::string& name,
                       const fsr::Frame& rec) {
        const std::string child = walk_detail::join(path, name);
        if (depth + 1 > max_depth_) {
            add_gap(child, Cause::depth);
        } else {
            stack_.push_back(rec);
            after_.clear();
            if (!walk_dir(child, depth + 1, &rec))
                return false;
            stack_.pop_back();
        }
        complete(name);
        return true;
    }
};

} // namespace walk_ordered_detail

/**
 * Sorted, depth-first, resumable walk of ONE root for the on-demand file search. A root is depth 0,
 * paths are joined with walk_detail::join, and open_file is never called. The walk matches no name or
 * pattern and reads no file: `visit` is called for every file and every directory entry (a directory
 * before it is descended into) and returns true when it produced a row. It never sleeps: the caller
 * paces from `visit` and from a wrapper around FsOps::list.
 *
 * LISTINGS. Every listing comes from fs.list(dir, limits.max_dir_entries) and is sorted by name bytes
 * here (never trusted to arrive sorted; a repeated name keeps its first entry). Entries that are empty,
 * "." or ".." are ignored; every other entry counts one in stats.entries, except a name_too_long entry
 * or an entry carrying DirEntry::gap (each a gap, not counted). A gap-bearing entry follows three rules:
 * it is never merged with, and never replaces, another entry of the same name (a lossy name can equal a
 * real sibling's); it sorts before a searchable entry of that name, so its gap is reported in the pass
 * that completes the searchable twin; and it is judged above the resume match, so it never touches a
 * resume frame. Links count links_skipped;
 * a network_mount counts mounts_skipped and adds a network_mount gap; any other type is skipped. A
 * listing with error is a dir_unreadable gap, or a permission_denied or dataless gap when its cause says
 * the directory was refused rather than unreadable. A listing that is truncated or longer than
 * max_dir_entries is a dir_truncated gap and NONE of its entries is visited (a partial listing cannot
 * be resumed soundly and must not read as searched). A listing whose dev is non-zero and differs from
 * the root listing's non-zero dev is an other_device gap and none of its entries is visited. A
 * directory deeper than limits.max_depth (capped at file_search::kMaxPositionDepth, the deepest a
 * Position can name) is a depth gap; its entry is still visited. Gaps are capped at kMaxOrderedGaps,
 * further ones counted in gaps_dropped.
 *
 * BUDGETS. fs.now() >= deadline is checked before every listing AND before every entry's visit (one
 * clock read per entry: a visitor may be slow and a 50,000-entry flat listing must not carry a slice
 * past its deadline): Stop::budget_time. stats.entries >= limits.max_entries is checked before each new
 * entry: Stop::budget_entries. rows reaching limits.max_rows ends the slice immediately after the visit
 * that produced the last row: Stop::section_rows. `rows_full`, when set, is a second row cap the caller
 * owns (a byte budget): it is asked at the same two points as max_rows and, once true, ends the slice
 * with the same stop at the same position; unset it changes nothing. A zero max_entries or max_rows
 * admits nothing: the slice
 * returns `resume` itself, advanced false, without listing anything. Stop takes no other value; the other
 * causes are gaps.
 *
 * POSITION. position is the last completed point: dirs = the directories currently entered, each Frame
 * carrying that directory's name and the dev/file_id its listing reported, after = the last completed
 * entry name in the innermost one. A file, a link, a skipped entry and a directory recorded as a gap are
 * completed by their own step; an entered directory is completed only when its whole subtree is. So a
 * slice that ends after a directory's own visit and before its entries are consumed (the row cap on the
 * directory's own row, the deadline before its listing, the deadline or the entry budget before its
 * first entry) returns a position INSIDE that directory at its start: a Frame with its name, `after`
 * empty, and identity 0/0 when it has not been listed yet (unknown, so a resume can never report a false
 * restart). A slice that ends before any step completed returns `resume` itself.
 *
 * RESUME. Frames are matched by name against the sorted real listings: entries below the frame name are
 * skipped, an entry equal to it that is Type::dir is entered WITHOUT visiting its entry again, and in
 * the innermost directory entries with name <= after are skipped. When a name is missing or no longer a
 * directory the remaining frames are dropped and the walk continues with the first entry >= the name,
 * treated as new. A cursor name is never joined into a path that is listed unless that exact name
 * appeared as a Type::dir entry of the parent's real listing in this call. When a frame's recorded
 * identity half (device or file id) is known and the listing reads it as another value OR as unknown (0)
 * (the directory was replaced), or the same holds for resume.root_dev/root_file_id against the root
 * listing, `restarted` is set and that subtree (or the root) starts from its first entry: duplicates are
 * possible, a silent skip is not. The RAW reading is compared, so a half that was known never survives
 * an unknown reading; a half that was unknown and is now known is refinement, never a restart. A name
 * a Position cannot hold (valid_component false) is reported as a name_too_long gap, and an entry that
 * carries DirEntry::gap as a gap with the leg's cause; neither costs entry budget, is visited or entered,
 * or is placed in the position, and neither is ever matched against a resume frame: a gap-bearing entry
 * that carries the frame's name leaves the frame for the next searchable entry, so a real directory of
 * that name that follows is still resumed, not restarted. Listings re-read on the resume path are NOT charged to
 * max_entries (only entries after the resume point are), so a deep resume cannot exhaust the budget
 * before progressing. `advanced` is true when the returned position is later than `resume` in
 * file_search::walk_order or the walk completed. A slice with restarted false NEVER returns a position
 * earlier than `resume`; a restart may. A slice that ends with advanced false and restarted false is a
 * stall (the caller's governor counts it).
 *
 * NOT DETECTED. Resume goes by name and by the identity of the directories on the resume path, so a
 * change between slices that moves neither is not seen and leaves no gap: an entry added at or before
 * the resume point of a directory that kept its identity, a completed directory swapped for another of
 * the same name, and a replacement that reports the same identity as the directory it replaced (a
 * filesystem may reuse one), or differs from it only in halves (device, file id) that the RECORD left
 * unreported. Entries missed that way are not visited. (The rule is per half: a half the record knows
 * that the replacement does not report IS a change, and is detected.) A walk of more than one slice is
 * not a snapshot.
 *
 * MEMORY. The sorted listings of the directories currently entered are held and the entry budget does
 * NOT bound them (descending through first children counts one entry per level while every level holds
 * a full listing: 32 levels of 50,000 names with the defaults). Each held listing is charged the sum of
 * its name bytes plus entries * sizeof(DirEntry), and the charge is returned when the walk leaves the
 * directory. A directory (the root included, and one re-entered on the resume path) whose listing would
 * take the total over `max_retained_bytes` is not entered: a memory_cap gap, none of its entries is
 * visited, and the walk continues with its next sibling. With the default 50,000-entry listing cap and
 * 765-byte names one listing is about 41 MB (39.5 MiB), so a single directory always fits and the cap bites only
 * on a chain of very large ancestors. retained_bytes_peak reports the high-water mark.
 * The cap bounds what is HELD, not peak live memory: a listing is live before it is charged (one a
 * memory_cap gap then rejects included) and the sort takes scratch, so allow about one more listing.
 */
[[nodiscard]] inline OrderedResult
walk_ordered(const std::string& root, const yuzu::shared::file_search::Position& resume,
             const WalkLimits& limits, const FsOps& fs, std::chrono::steady_clock::time_point deadline,
             const OrderedVisit& visit, std::size_t max_retained_bytes = kMaxOrderedRetainedBytes,
             const std::function<bool()>& rows_full = {}) {
    return walk_ordered_detail::Walker(root, resume, limits, fs, deadline, visit, max_retained_bytes,
                                       rows_full)
        .run();
}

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
 * active in, or a root not yet started); a kind whose every root was finished stays complete. See the
 * banner for the listing cap and for what a cut listing reads as.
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
        bool wanted = false;
        for (std::size_t k = 0; k < count; ++k) {
            if (first.index[k] == kNone)
                continue;
            --work[k];
            if (open[k]) {
                top.at[k].root = first.index[k];
                wanted = true;
            }
        }
        if (!wanted)
            continue;
        nodes.assign(1, {kNone, first.path});
        enqueue(top);

        while (!queue.empty()) {
            const Slot cur = queue.front();
            const auto live = [&](std::size_t k) { return open[k] && cur.at[k].root != kNone; };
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
            // Never more names than the budget can still pay for, plus the one that shows it is spent.
            const std::size_t left = max_entries - out.entries;
            const std::size_t cap = left < max_dir_entries ? left + 1 : max_dir_entries;
            const ListResult listing = fs.list(cur_path, cap);
            if (listing.error) {
                for (std::size_t k = 0; k < count; ++k)
                    if (live(k))
                        record(k, Stop::dir_unreadable);
            } else {
                if ((listing.truncated && cap == max_dir_entries) || listing.entries.size() > max_dir_entries)
                    for (std::size_t k = 0; k < count; ++k)
                        if (live(k))
                            record(k, Stop::dir_truncated);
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
                    for (std::size_t k = 0; k < count; ++k)
                        if (live(k))
                            ++out.kinds[k].stats.entries;

                    switch (e.type) {
                    case Type::link:
                        for (std::size_t k = 0; k < count; ++k)
                            if (live(k))
                                ++out.kinds[k].stats.links_skipped;
                        continue;
                    case Type::network_mount:
                        for (std::size_t k = 0; k < count; ++k)
                            if (live(k))
                                ++out.kinds[k].stats.mounts_skipped;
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
                            const bool starts_here = open[k] && own_root != nullptr && own_root->index[k] != kNone;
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
                // Cut below the per-directory cap and yet not run out (a leg returned names the walk does
                // not count): the cut is the entry budget.
                if (listing.truncated && cap < max_dir_entries && any_live()) {
                    trip(Stop::budget_entries);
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
 * it and the entry budget are checked before every directory is listed, i.e. after the previous one
 * finished, and the entry budget is also enforced entry by entry so stats.entries never exceeds
 * limits.max_entries. `policy` defaults to the Java scan's behaviour.
 */
[[nodiscard]] inline WalkResult walk(std::span<const std::string> roots, const WalkLimits& limits,
                                     const FsOps& fs, std::chrono::steady_clock::time_point deadline,
                                     const WalkPolicy& policy = {}) {
    WalkResult out;
    const KindWalk one{roots, policy, limits.max_depth, limits.max_rows_per_anchor, limits.max_rows};
    const SharedWalkResult r = walk_shared({&one, 1}, roots, limits.max_entries, limits.max_dir_entries, fs,
                                           deadline, [&out](std::size_t, Candidate&& c) {
                                               out.candidates.push_back(std::move(c));
                                               return SinkVerdict::more;
                                           });
    out.stats = r.kinds[0].stats;
    out.stop = r.kinds[0].stop;
    return out;
}

} // namespace yuzu::component_inventory
