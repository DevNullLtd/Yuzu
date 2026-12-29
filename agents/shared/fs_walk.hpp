/**
 * fs_walk.hpp -- the filesystem seam and the sorted, resumable ordered walk, shared by every consumer
 * of the walker (the on-demand file search, the component inventory).
 *
 * Pure header: no OS header, no filesystem library, no I/O of its own. Every directory listing and
 * every clock read goes through FsOps, so a unit test drives the walk over an in-memory tree and a fake
 * clock (tests/unit/test_fs_walk_ordered.cpp). The walk never opens a file: open_file is declared here
 * for the callers that read sizes, times and bytes from an opened file and is never called by
 * walk_ordered().
 *
 * It depends on agents/shared only (file_search_position.hpp for the resume Position) and on no plugin.
 * The OS legs that fill FsOps are fs_walk_posix.hpp and fs_walk_win.hpp; the Java-specific breadth-first
 * walk and its candidate rules stay in the components plugin (component_walk.hpp), which
 * re-exports the seam types and owns its own Stop, WalkLimits and WalkStats.
 *
 * COMPLETENESS RULE. Nothing that hides rows may read as complete. Every directory the ordered walk
 * could not search (a bound, a read failure, a mount, a device change) is an OrderedGap, never a silent
 * cut; links are skipped and counted, not followed (a consumer that asks, WalkLimits::report_links, also gets each
 * skipped link with its text, and one that asks WalkLimits::report_specials each special file it skipped), and what a
 * resume cannot see is listed under NOT DETECTED on walk_ordered().
 *
 * Paths are joined with '/' on every leg; the Windows leg converts at its own seam (fs_walk_win.hpp).
 * Links and network mounts are never listed; each is counted in its own stat. Any other entry type is
 * skipped uncounted (and returned by name only when WalkLimits::report_specials asks).
 */
#pragma once

#include <file_search_position.hpp>

#include <algorithm>
#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::fs_walk {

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
/// the ordered walk reads the cause to report a refused directory as such. `interrupted` is a paged read the stop
/// hook cut (interrupted_page): it is an `error` too, so a caller that does not read the cause sees a listing that
/// failed, never an empty one that finished. `other_device` is a leg that refused to enumerate a directory on a device
/// other than the one its caller pinned (PosixFsOptions::only_device): the directory was opened and its device read,
/// its entries never were. `network_mount` is a leg that refused a directory whose filesystem is a network one
/// (PosixFsOptions::judge_listed_fs), a mount attached after the caller's mount list was read.
enum class ListError { none, unreadable, permission_denied, dataless, interrupted, other_device, network_mount };

struct ListResult {
    std::vector<DirEntry> entries;
    bool error{false};                // the directory could not be listed
    ListError cause{ListError::none}; // meaningful only when `error`; none reads as unreadable
    bool truncated{false};            // the listing was cut at the cap the caller passed
    // Identity of the LISTED directory (0 = unknown): the device and the inode or file reference number.
    std::uint64_t dev{0};
    std::uint64_t file_id{0};
    // The creation time of the LISTED directory in microseconds since the epoch, from the same open as its identity
    // (0 = unknown: the volume records none, the leg cannot read it, or it does not fit kBirthMicrosMax). It joins the
    // identity (identity_changed) so a directory made again under a recycled inode is not taken for the old one.
    std::uint64_t birth{0};
    // The POSIX uid of the LISTED directory, from the same fstat as its identity. Information only: absent where the
    // leg reports none (the Windows leg, an injected test leg) and when the listing failed, so a caller that needs
    // it must treat an absent value as unknown.
    std::optional<std::uint64_t> owner{};
};

/// A creation time as the microseconds a directory identity carries: 0 (unknown) for a time at or before the epoch, for
/// a fraction that is not a valid count of nanoseconds, and for one that does not fit kBirthMicrosMax.
[[nodiscard]] constexpr std::uint64_t birth_micros_of(std::int64_t sec, std::int64_t nsec) noexcept {
    constexpr std::int64_t kMaxSec = static_cast<std::int64_t>(yuzu::shared::file_search::kBirthMicrosMax / 1'000'000);
    if (sec <= 0 || sec > kMaxSec || nsec < 0 || nsec >= 1'000'000'000)
        return 0;
    const auto micros = static_cast<std::uint64_t>(sec) * 1'000'000 + static_cast<std::uint64_t>(nsec) / 1'000;
    return micros <= yuzu::shared::file_search::kBirthMicrosMax ? micros : 0;
}

// The page a stop hook cut (FsOps::list_page, never list()): no entries, no identity, `error` with the cause
// `interrupted`. Built field by field so the aggregate needs no designated initialiser
// (-Wmissing-field-initializers, warning_level=3).
inline ListResult interrupted_page() {
    ListResult r;
    r.error = true;
    r.cause = ListError::interrupted;
    return r;
}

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

/// What a root path turned out to be when the leg tried to reach it with no link followed. `network_mount` is a hop the
/// opener refused because it leaves the root's filesystem for a network one, `permission_denied` a hop or open the OS
/// refused to this process; an `other` is any failure that is neither.
enum class RootState { ok, is_link, not_found, not_a_directory, network_mount, permission_denied, other };

/// The facts of one matched regular file, taken from the descriptor of the opened leaf (never from the
/// name), so they describe the object any extent read then sees. The file is opened and never read.
struct MatchFacts {
    bool opened{false};
    std::uint64_t size{0};
    std::optional<std::int64_t> mtime; // seconds; nullopt: the filesystem keeps no valid time (the row prints `-`)
};

/// Where a paged listing starts: the entries whose names sort above `name` (at it, when `inclusive`). An empty
/// name means from the start of the directory.
struct ListFloor {
    std::string name;
    bool inclusive{false};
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
    /// OPTIONAL: one page of `dir`, for the opt-in paged mode (WalkLimits::paged_dirs). The page is the `cap`
    /// entries that sort first (by name bytes; an entry with DirEntry::gap before a searchable one of the same
    /// name) among those above `floor` (at it, when inclusive), sorted, with the directory's OWN dev and file_id
    /// as the listing of the OPENED directory read them. A leg that pages MUST report a non-zero file_id: the
    /// walker tells a replaced directory from its identity, and refuses to page a directory it cannot tell
    /// (see PAGED DIRECTORIES on walk_ordered). `truncated` means at least one further entry exists. A page never
    /// ends inside a run of entries with equal names (the run is left whole for the next page), and a run
    /// longer than `cap` is an EMPTY truncated page. A leg keeps the names of ONE pass over the directory for its
    /// later pages (PageSet, bounded in bytes whatever the directory holds) and serves a page from them only while
    /// the directory still reports the identity the pass read. The names rules of
    /// `list` apply unchanged. `stop` (may be empty) is asked while the page is read; true abandons it as an
    /// `interrupted` page (see PAGED DIRECTORIES on walk_ordered, and each leg for how often it asks).
    std::function<ListResult(const std::string& dir, const ListFloor& floor, std::size_t cap,
                             const std::function<bool()>& stop)>
        list_page;
    // nullopt = not opened: a link, not a regular file, refused or gone.
    std::function<std::optional<FileView>(const std::string& path)> open_file;
    std::function<std::chrono::steady_clock::time_point()> now;
    /// OPTIONAL: the text of the link `name` of directory `dir`, read from the held directory with no link followed
    /// (readlinkat on the POSIX leg). nullopt: the text could not be read, or is longer than kMaxLinkTextBytes. The
    /// walker asks only when WalkLimits::report_links is set and only for a link it skips; a leg with no link text
    /// (the Windows leg) leaves it empty.
    std::function<std::optional<std::string>(const std::string& dir, const std::string& name)> read_link;
};

/// The longest link text a leg returns: a longer one is not read.
inline constexpr std::size_t kMaxLinkTextBytes = 4096;

/// `fs` with every file read refused once `deadline` has passed: a read_at after it answers nullopt, as
/// an I/O error does. scan_native and sweep() hand their readers this copy, because a reader issues
/// several reads per file with no check between them. A read in flight is not interrupted. The result
/// refers to `fs`, which must outlive it.
[[nodiscard]] inline FsOps deadline_bounded(const FsOps& fs, std::chrono::steady_clock::time_point deadline) {
    FsOps out = fs;
    out.open_file = [&fs, deadline](const std::string& path) {
        auto view = fs.open_file(path);
        if (view)
            view->read_at = [&fs, deadline, read = view->read_at](std::uint64_t off,
                                                                  std::size_t len) -> std::optional<std::string> {
                if (fs.now() >= deadline)
                    return std::nullopt;
                return read(off, len);
            };
        return view;
    };
    return out;
}
FsOps deadline_bounded(const FsOps&&, std::chrono::steady_clock::time_point) = delete;

// ---- policy ----

struct WalkLimits {
    std::size_t max_entries{400000};
    std::chrono::seconds max_wall{45}; // the scan turns this into the deadline it passes to walk()
    std::size_t max_rows{20000};
    std::size_t max_depth{32};
    std::size_t max_dir_entries{50000};
    // Opt-in: a directory over max_dir_entries is walked in sorted pages of that many names through
    // FsOps::list_page instead of being one dir_truncated gap. Off for every consumer that does not ask; with it
    // off, or with no list_page, the walk is exactly what it was.
    bool paged_dirs{false};
    // Opt-in: every link the walk skips is also returned in OrderedResult::links, with its text from FsOps::read_link
    // (at most kMaxOrderedLinks of them; the rest are counted in links_dropped). Off for every consumer that does not
    // ask, and then the walk reads no link text.
    bool report_links{false};
    // Opt-in: every special entry the walk skips (a FIFO, a socket, a device) is returned in OrderedResult::links with
    // `special` set and no text, under the same cap. Off for every consumer that does not ask.
    bool report_specials{false};
    // Opt-in: a directory past max_depth is passed with no depth gap (its entry is still visited), for a caller that
    // lists a directory alone and keeps its gaps for what it did ask for. Off for every consumer that does not ask.
    bool pass_deeper{false};
};

struct WalkStats {
    std::size_t entries{0};
    std::size_t links_skipped{0};
    std::size_t mounts_skipped{0};
};

enum class Stop {
    complete,
    budget_entries,
    budget_time,
    section_rows,
    depth,
    dir_unreadable,
    dir_truncated,
};

[[nodiscard]] constexpr std::string_view to_token(Stop s) noexcept {
    switch (s) {
    case Stop::complete: return "complete";
    case Stop::budget_entries: return "budget_entries";
    case Stop::budget_time: return "budget_time";
    case Stop::section_rows: return "section_rows";
    case Stop::depth: return "depth";
    case Stop::dir_unreadable: return "dir_unreadable";
    case Stop::dir_truncated: return "dir_truncated";
    }
    return "complete"; // unreachable for a valid enumerator
}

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

/// Whether `dir` is a directory above `below` on a component boundary ("/a" is above "/a/b" and "/a/" is too, "/ab"
/// is not, and a root that ends in a slash is above every path under it). Never true of a path and itself.
[[nodiscard]] inline bool is_proper_ancestor(std::string_view dir, std::string_view below) {
    if (dir.empty() || dir.size() >= below.size() || below.compare(0, dir.size(), dir) != 0)
        return false;
    return dir.back() == '/' || below[dir.size()] == '/';
}

/// The order of a listing: by name bytes, an entry the leg cannot search (DirEntry::gap) before a searchable one
/// of the same name. The ordered walk sorts every listing by it and a paging leg selects its pages by it.
[[nodiscard]] inline bool sorts_before(const DirEntry& a, const DirEntry& b) {
    return a.name != b.name ? a.name < b.name : (a.gap.has_value() && !b.gap.has_value());
}

} // namespace walk_detail

/// The pure page of a paged listing (FsOps::list_page): a bounded max-heap of cap + 1 entries, fed one entry at a
/// time by a leg that streams its directory, so memory is bounded by `cap` whatever the directory holds. It
/// ignores an empty name, "." and "..", and every entry at or below `floor`; finish() is the page: the `cap`
/// smallest entries in listing order, `truncated` when an entry remained, and a run of equal names that the cut
/// would have split is left whole for the next page (a run longer than `cap` gives an empty truncated page).
/// dev, file_id and error are the leg's to fill.
class PageSelector {
public:
    // cap + 1 entries are kept to know whether the page is the last, so the cap stops one short of SIZE_MAX:
    // a cap of SIZE_MAX would wrap that to 0, pop every entry and report a populated directory empty and complete.
    PageSelector(ListFloor floor, std::size_t cap)
        : floor_(std::move(floor)), cap_((std::min)(cap, (std::numeric_limits<std::size_t>::max)() - 1)) {}

    /// Whether an entry with this name could still enter the page, so a leg can skip typing (and statting) the
    /// names that cannot.
    [[nodiscard]] bool wants(std::string_view name) const {
        if (name.empty() || name == "." || name == "..")
            return false;
        if (!floor_.name.empty() && (name < floor_.name || (name == floor_.name && !floor_.inclusive)))
            return false;
        return heap_.size() <= cap_ || name <= heap_.front().name;
    }

    /// The floor this page starts above, for a leg that tests it before it has a string.
    [[nodiscard]] const ListFloor& floor() const noexcept { return floor_; }

    void add(DirEntry entry) {
        if (!wants(entry.name))
            return;
        heap_.push_back(std::move(entry));
        std::push_heap(heap_.begin(), heap_.end(), walk_detail::sorts_before);
        if (heap_.size() > cap_ + 1) { // one past the page is kept, to know whether the page is the last
            std::pop_heap(heap_.begin(), heap_.end(), walk_detail::sorts_before);
            heap_.pop_back();
        }
    }

    [[nodiscard]] ListResult finish() {
        ListResult out;
        std::sort_heap(heap_.begin(), heap_.end(), walk_detail::sorts_before);
        if (heap_.size() > cap_) {
            out.truncated = true;
            const std::string next = heap_[cap_].name;
            heap_.resize(cap_);
            while (!heap_.empty() && heap_.back().name == next)
                heap_.pop_back(); // never end inside a run of equal names
        }
        out.entries = std::move(heap_);
        return out;
    }

private:
    ListFloor floor_;
    std::size_t cap_;
    std::vector<DirEntry> heap_; // a max-heap in listing order; the root is the largest kept entry
};

/// The most one PageSet keeps: names and entries of one directory pass, counted as a name's bytes plus an entry's.
inline constexpr std::size_t kPageSetBytes = 8 * 1024 * 1024;
static_assert(kPageSetBytes >= yuzu::shared::file_search::kMaxNameBytes + sizeof(DirEntry),
              "a page set must hold the longest name a listing can carry");

/// The names of ONE directory pass, kept so the pages after the first need no second pass: a bounded window of the
/// smallest entries above the floor the pass started at, in listing order, held until the leg drops it. Pure and fed
/// like a PageSelector (`offer`, `add`, then seal()), but bounded by BYTES, not by the page: when the directory holds
/// more than fits, the set keeps the smallest entries it can and remembers that it was cut. page() is the page above
/// any floor the set covers, with the same rules as PageSelector::finish (the `cap` first entries in listing order,
/// `truncated` when an entry remains, a run of equal names never split by the page). can_answer() says whether the
/// set can give that page without another pass: the floor is at or above the pass's, and either the pass saw every
/// entry above it or more than `cap` entries are held. A set that cannot answer is exhausted for that floor, and the
/// leg makes a new pass and serves the page from its fresh set (page() of a cut set with fewer than `cap` entries
/// left is a SHORT page that still says more follows, so every pass makes progress).
///
/// What is held is always a PREFIX of the entries above the floor: once the budget forces a name out, `limit_` is the
/// smallest name left out and nothing above it is accepted, so no entry between two held names is ever missing. The
/// smallest entry is always held, whatever the budget, so every pass makes progress.
class PageSet {
public:
    PageSet(ListFloor floor, std::size_t byte_budget = kPageSetBytes)
        : floor_(std::move(floor)), budget_(byte_budget) {}

    /// Whether a leg should type this name and `add` it. A name above the floor that cannot be held is left out HERE
    /// (and remembered as left out), so a leg skips typing the names that cannot enter the set and the set still
    /// knows it was cut.
    [[nodiscard]] bool offer(std::string_view name) {
        if (!eligible(name))
            return false;
        if (held_.empty() || bytes_ + cost(name) <= budget_ || name <= held_.front().name)
            return true;
        left_out(name); // it would not displace anything held
        return false;
    }

    void add(DirEntry entry) {
        if (!eligible(entry.name))
            return;
        bytes_ += cost(entry.name);
        held_.push_back(std::move(entry));
        std::push_heap(held_.begin(), held_.end(), walk_detail::sorts_before);
        while (bytes_ > budget_ && held_.size() > 1) { // the largest entries go first: what stays is a prefix
            std::pop_heap(held_.begin(), held_.end(), walk_detail::sorts_before);
            bytes_ -= cost(held_.back().name);
            left_out(held_.back().name);
            held_.pop_back();
        }
    }

    /// Ends the pass. A cut set whose last name is the smallest name left out drops that run: the budget may have
    /// split it.
    void seal() {
        std::sort_heap(held_.begin(), held_.end(), walk_detail::sorts_before);
        if (limit_ && !held_.empty() && held_.back().name == *limit_) {
            const std::string last = *limit_;
            while (!held_.empty() && held_.back().name == last) {
                bytes_ -= cost(held_.back().name);
                held_.pop_back();
            }
        }
    }

    [[nodiscard]] bool can_answer(const ListFloor& floor, std::size_t cap) const {
        return covers(floor) && (!cut() || remaining(floor) > cap);
    }

    /// The page above `floor` (which the set must cover). `entries` are copies: the set stays whole for the next page.
    [[nodiscard]] ListResult page(const ListFloor& floor, std::size_t cap) const {
        ListResult out;
        const auto first = std::partition_point(held_.begin(), held_.end(),
                                                [&](const DirEntry& e) { return !above(floor, e.name); });
        const std::size_t left = static_cast<std::size_t>(held_.end() - first);
        std::size_t take = (std::min)(left, cap);
        if (left > cap) {
            out.truncated = true;
            while (take > 0 &&
                   first[static_cast<std::ptrdiff_t>(take) - 1].name == first[static_cast<std::ptrdiff_t>(take)].name)
                --take; // never end inside a run of equal names
        } else {
            out.truncated = cut(); // the set holds everything above `floor` it was offered; the directory has more
        }
        out.entries.assign(first, first + static_cast<std::ptrdiff_t>(take));
        return out;
    }

    [[nodiscard]] bool cut() const noexcept { return limit_.has_value(); }
    [[nodiscard]] std::size_t size() const noexcept { return held_.size(); }
    [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }
    [[nodiscard]] const ListFloor& floor() const noexcept { return floor_; }

private:
    [[nodiscard]] static std::size_t cost(std::string_view name) noexcept { return name.size() + sizeof(DirEntry); }

    /// Whether `name` is above `floor`: an empty floor name is no floor, and an inclusive floor admits its own name.
    [[nodiscard]] static bool above(const ListFloor& floor, std::string_view name) {
        return floor.name.empty() || name > floor.name || (name == floor.name && floor.inclusive);
    }

    /// A name the set may hold: above the floor of the pass, not a dot entry, and not above a name already left out.
    [[nodiscard]] bool eligible(std::string_view name) const {
        return !name.empty() && name != "." && name != ".." && above(floor_, name) && (!limit_ || name <= *limit_);
    }

    void left_out(std::string_view name) {
        if (!limit_ || name < *limit_)
            limit_ = std::string(name);
    }

    /// Whether every name above `floor` is above the floor the pass started at (so the pass was offered all that the
    /// set could be asked for).
    [[nodiscard]] bool covers(const ListFloor& floor) const {
        if (floor_.name.empty())
            return true;
        if (floor.name.empty())
            return false;
        return floor.name > floor_.name || (floor.name == floor_.name && (floor_.inclusive || !floor.inclusive));
    }

    [[nodiscard]] std::size_t remaining(const ListFloor& floor) const {
        const auto first = std::partition_point(held_.begin(), held_.end(),
                                                [&](const DirEntry& e) { return !above(floor, e.name); });
        return static_cast<std::size_t>(held_.end() - first);
    }

    ListFloor floor_;
    std::size_t budget_;
    std::size_t bytes_{0};
    std::optional<std::string> limit_; // the smallest name left out for want of room: nothing above it is held
    std::vector<DirEntry> held_;       // a max-heap in listing order while the pass runs, sorted after seal()
};

/// What a leg keeps between two pages (FsOps::list_page): the PageSet of its last pass and the directory reading it
/// was made from. The ONE hit rule of both legs: the set answers a page only when the path, the device, the file id
/// AND the creation stamp of the directory just opened each equal what the pass recorded, and the set can answer the
/// floor. Exact equality is the cache key, and it is stricter than identity_changed: an unknown half on either side
/// is a miss too, so every reading the walker calls changed is a miss, and an unknown creation stamp against a known
/// one costs one more pass, never an omission (a directory made again under a recycled inode answers from its own
/// names, never the old set's).
struct HeldPages {
    std::string dir;
    std::uint64_t dev{0};
    std::uint64_t file_id{0};
    std::uint64_t birth{0};
    PageSet set;

    [[nodiscard]] bool serves(const std::string& path, const ListResult& opened, const ListFloor& floor,
                              std::size_t cap) const {
        return dir == path && dev == opened.dev && file_id == opened.file_id && birth == opened.birth &&
               set.can_answer(floor, cap);
    }
};

/// A directory pass the stop hook cut (a leg's list_page): the names it has taken so far (`set`), what the leg reads
/// the rest from (`state`: its stream or its scan position), and the key that tells the call that continues it from
/// any other call: the path and the opened directory (device, file id and creation stamp, equal exactly, as
/// HeldPages::serves reads them) and the floor.
template <class State>
struct KeptPass {
    std::string dir;
    std::uint64_t dev{0};
    std::uint64_t file_id{0};
    std::uint64_t birth{0};
    ListFloor floor;
    PageSet set;
    State state;
};

/// The one cut pass a leg keeps between two list_page calls. A pass is taken out of the slot by the call that
/// continues it and put back only by a call that cuts one, so whatever the leg does with the call (continue, serve a
/// page, fail) leaves the slot empty or holding the newest cut. Only a call for the same path, the same opened
/// directory and the same floor continues the pass; any other call's take() destroys it (a stream closes with its
/// State), with one exception: a call for a directory ABOVE the kept one leaves it where it is. A walk that resumes
/// inside a directory lists every directory above it on the way down (walk_ordered, resume), so the pass cut below the
/// walk root would otherwise never survive to the slice that continues it. A call for any other directory, a sibling or
/// one below, still destroys it, and a pass that call cuts replaces it.
template <class State>
class KeptPassSlot {
public:
    [[nodiscard]] std::optional<KeptPass<State>> take(const std::string& path, const ListResult& opened,
                                                      const ListFloor& floor) {
        if (pass_ && walk_detail::is_proper_ancestor(path, pass_->dir))
            return std::nullopt;
        std::optional<KeptPass<State>> p;
        p.swap(pass_);
        if (!p || !(p->dir == path && p->dev == opened.dev && p->file_id == opened.file_id && p->birth == opened.birth &&
                    p->floor.name == floor.name && p->floor.inclusive == floor.inclusive))
            return std::nullopt; // a pass that is not continued ends with `p`, its stream closing with its State
        return p;
    }
    void keep(KeptPass<State>&& pass) { pass_.emplace(std::move(pass)); }
    void drop() { pass_.reset(); }
    [[nodiscard]] bool holds() const noexcept { return pass_.has_value(); }

private:
    std::optional<KeptPass<State>> pass_;
};

// ---- ordered walk (the on-demand file search) ----

/// A place the ordered walk could not search: the path of the directory (or mount entry) and why.
struct OrderedGap {
    using Cause = yuzu::shared::file_search::GapCause;
    std::string path;
    Cause cause;
};

/// A link the ordered walk skipped, for a consumer that asked (WalkLimits::report_links), or a special entry it skipped
/// (WalkLimits::report_specials, `special` set, no text). `text` is nullopt when the leg could not read it or it is over
/// kMaxLinkTextBytes.
struct SkippedLink {
    std::string path;
    std::optional<std::string> text;
    bool special{false};
};

inline constexpr std::size_t kMaxOrderedLinks = 256;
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
    std::vector<SkippedLink> links;  // skipped links and special entries, only when asked (at most kMaxOrderedLinks)
    std::size_t links_dropped{0};    // those past kMaxOrderedLinks, counted not kept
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

/// One page of a paged directory the walker accepted, handed to OrderedPageHooks::after. The page holds the names
/// above `floor` (at it, when inclusive), sorted by name bytes with a repeated name dropped. `whole`: every entry
/// of it was walked. Otherwise the slice ended inside it and `through` is the last name completed, or the name of
/// the subdirectory the slice ended inside (empty: none).
/// `last`: no further page of the directory follows, so a whole page covers every name above the floor.
struct OrderedPage {
    const std::string& dir;
    const ListFloor& floor;
    const std::vector<DirEntry>& entries;
    bool whole{false};
    const std::string& through;
    bool last{false};
};

/// OPTIONAL observation of a paged walk (WalkLimits::paged_dirs, FsOps::list_page); a walk with none is unchanged.
/// A page the walker refuses (an error, an interrupted read, a truncated page with no file id, another device, one
/// over the retained-bytes bound) is reported to neither hook. `before` runs before a page's entries are walked,
/// with `begins_again` true when the directory's identity changed and the walk of it starts again from its first
/// name. `after` runs when the walk leaves the page. A page one of whose subdirectories the slice ended inside is
/// reported as cut, through that subdirectory's name: every name below it was seen, and the next slice lists the
/// page again from the subdirectory's name (inclusive), so no name below it would otherwise be asked for.
struct OrderedPageHooks {
    std::function<void(const std::string& dir, bool begins_again)> before;
    std::function<void(const OrderedPage& page)> after;
};

namespace walk_ordered_detail {

namespace fsr = yuzu::shared::file_search;
using Type = DirEntry::Type;
using Cause = OrderedGap::Cause;

/// The gap a failed listing is recorded as. Exhaustive, no default: a new ListError that is not mapped here does
/// not compile quietly. `none` and `interrupted` read as unreadable: the walker takes an interrupted page as a stop
/// before it asks for a cause.
[[nodiscard]] constexpr Cause gap_cause_of(ListError e) noexcept {
    switch (e) {
    case ListError::permission_denied:
        return Cause::permission_denied;
    case ListError::dataless:
        return Cause::dataless;
    case ListError::other_device:
        return Cause::other_device;
    case ListError::network_mount:
        return Cause::network_mount;
    case ListError::none:
    case ListError::unreadable:
    case ListError::interrupted:
        return Cause::dir_unreadable;
    }
    return Cause::dir_unreadable;
}

using fsr::identity_changed; // the ONE identity rule (file_search_position.hpp)
using fsr::known;

class Walker {
public:
    Walker(const std::string& root, const fsr::Position& resume, const WalkLimits& limits, const FsOps& fs,
           std::chrono::steady_clock::time_point deadline, const OrderedVisit& visit,
           std::size_t max_retained, const std::function<bool()>& stop_requested,
           const OrderedPageHooks* hooks)
        : root_(root), original_(resume), resume_(resume), limits_(limits), fs_(fs), deadline_(deadline),
          visit_(visit), max_retained_(max_retained), stop_requested_(stop_requested), hooks_(hooks),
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
        out_.position = moved_ ? fsr::Position{pos_root_dev_, pos_root_id_, stack_, after_, pos_root_birth_} : original_;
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
    const std::function<bool()>& stop_requested_;
    const OrderedPageHooks* hooks_;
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
    std::uint64_t pos_root_birth_{0};
    std::size_t retained_{0};

    [[nodiscard]] bool time_up() const { return fs_.now() >= deadline_; }

    // The row cap: max_rows reached, or the caller's own hook (a byte budget, a cancel, a device-load yield
    // or a slice given up on) says to stop. All end the slice the same way, at the same position.
    [[nodiscard]] bool rows_capped() const {
        return out_.rows >= limits_.max_rows || (stop_requested_ && stop_requested_());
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
        if (rows_capped()) // before every listing, so the caller's stop hook also ends a resume descent
            return stop(Stop::section_rows);
        if (limits_.paged_dirs && fs_.list_page)
            return walk_dir_paged(path, depth, recorded);
        ListResult lr = fs_.list(path, limits_.max_dir_entries);
        if (lr.error)
            return skip_dir(path, gap_cause_of(lr.cause));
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

        const bool on_path = settle_identity(depth, recorded, lr).on_path;

        retained_ += charge;
        out_.retained_bytes_peak = (std::max)(out_.retained_bytes_peak, retained_);
        std::string through;
        bool inside_child = false;
        const bool done = walk_entries(path, depth, lr, on_path, through, inside_child);
        retained_ -= charge;
        return done;
    }

    /// What settle_identity decided: whether the directory is still on the resume path, and whether its identity
    /// changed (which restarted that subtree, or the root).
    struct IdentityVerdict {
        bool on_path = true;
        bool replaced = false;
    };

    /// The identity of a listing against what the resume position (the root) or the frame (an entered
    /// directory) recorded.
    IdentityVerdict settle_identity(std::size_t depth, const fsr::Frame* recorded, const ListResult& lr) {
        IdentityVerdict v;
        if (depth == 0) {
            // The RAW reading is compared: a half the record knows that now reads as unknown is a
            // change (a replaced root whose identity cannot be read), not a half to keep.
            if (identity_changed(resume_.root_dev, resume_.root_file_id, lr.dev, lr.file_id, resume_.root_birth,
                                 lr.birth)) {
                restart();
                resume_ = fsr::Position{}; // the whole root starts again
                v.replaced = true;
            }
            pos_root_dev_ = known(lr.dev, resume_.root_dev);
            pos_root_id_ = known(lr.file_id, resume_.root_file_id);
            pos_root_birth_ = known(lr.birth, resume_.root_birth);
        } else {
            fsr::Frame& f = stack_.back();
            if (recorded != nullptr && identity_changed(f.dev, f.file_id, lr.dev, lr.file_id, f.birth, lr.birth)) {
                restart();
                f.dev = lr.dev;
                f.file_id = lr.file_id;
                f.birth = lr.birth;
                v.on_path = false; // the replaced subtree starts from its first entry
                v.replaced = true;
            } else {
                f.dev = known(lr.dev, f.dev);
                f.file_id = known(lr.file_id, f.file_id);
                f.birth = known(lr.birth, f.birth);
                v.on_path = recorded != nullptr;
            }
        }
        return v;
    }

    /// Where the first page of a directory starts when it is resumed: at the frame name (inclusive: the entry is
    /// entered, not skipped) above the innermost level, above `after` at it, from the start for a directory
    /// reached fresh.
    [[nodiscard]] ListFloor resume_floor(std::size_t depth, const fsr::Frame* recorded) const {
        if (depth != 0 && recorded == nullptr)
            return {};
        if (depth < resume_.dirs.size())
            return {resume_.dirs[depth].name, true};
        if (depth == resume_.dirs.size() && !resume_.after.empty())
            return {resume_.after, false};
        return {};
    }

    /// walk_dir over FsOps::list_page (WalkLimits::paged_dirs): the same checks, over sorted pages of at most
    /// max_dir_entries names above a floor, one page held at a time. Every page is a fresh listing; the Position
    /// is unchanged (its `after` and frame names are the floor), so there is no cursor or wire change. The slice
    /// ends before a page (a budget is spent) or, when the leg's stop hook fires while it reads the page, in the
    /// middle of one (the page is dropped unused); either way at the position of the last completed entry.
    bool walk_dir_paged(const std::string& path, std::size_t depth, const fsr::Frame* recorded) {
        ListFloor floor = resume_floor(depth, recorded);
        bool first = true;           // the page to fetch is the first of this directory (or of its restart)
        bool on_path = false;        // only the first page can still be on the resume path
        std::uint64_t dev0 = 0;      // the identity the first page reported
        std::uint64_t id0 = 0;
        std::uint64_t birth0 = 0;
        bool listed = false;         // a page has been asked for: every pass after that is a further page
        bool begins_again = false;   // the directory's identity changed: its next accepted page starts it again
        for (;;) {
            // Before every page: the entry budget, so a directory entered with the budget already spent (its own
            // entry took the last of it) reads no page. Before every page but the first (walk_dir checked the
            // deadline and the row cap for that one, and never the entry budget): the deadline and the row cap too.
            // This is the one place a restart (a directory replaced between pages) and the move to the next page
            // both pass, so a directory replaced on every page ends at the deadline instead of being listed again
            // for ever. The position already names the last completed entry (or the directory's start).
            if (listed && time_up())
                return stop(Stop::budget_time);
            if (out_.stats.entries >= limits_.max_entries)
                return stop(Stop::budget_entries);
            if (listed && rows_capped())
                return stop(Stop::section_rows);
            listed = true;
            ListResult lr = fs_.list_page(path, floor, limits_.max_dir_entries,
                                          [this] { return time_up() || rows_capped(); });
            if (lr.cause == ListError::interrupted) { // read before `error`: a cut page is both
                // Cut by the deadline or the row cap part-way through the page: nothing of it was used. A caller's
                // hook (a yield) can turn true and back, so only a walk with no hook can tell a cut nobody asked for:
                // its deadline and its row cap only ever turn true. That leg broke the contract: the page is
                // rejected as an unreadable directory, never taken as a stop.
                if (time_up() || rows_capped() || stop_requested_)
                    return stop(time_up() ? Stop::budget_time : Stop::section_rows);
                return skip_dir(path, Cause::dir_unreadable);
            }
            if (lr.error)
                return skip_dir(path, gap_cause_of(lr.cause));
            // A directory that is not seen whole can only be told from its replacement by its file id: a page
            // that says more follows, from a leg that reports none, is today's dir_truncated gap, none of its
            // entries visited and no further page fetched (identity_changed treats a zero half as unknown). An
            // empty truncated page is a run of equal names longer than a page; an over-long page is a leg that
            // broke the contract. Neither can be walked soundly.
            if ((lr.truncated && (lr.file_id == 0 || lr.entries.empty())) ||
                lr.entries.size() > limits_.max_dir_entries)
                return skip_dir(path, Cause::dir_truncated);

            if (!first && identity_changed(dev0, id0, lr.dev, lr.file_id, birth0, lr.birth)) {
                // Replaced between two pages: this page is another directory's. Start the directory again
                // (duplicates are possible; replacement never causes an omission).
                restart();
                if (depth == 0) {
                    resume_ = fsr::Position{};
                    pos_root_dev_ = lr.dev;
                    pos_root_id_ = lr.file_id;
                    pos_root_birth_ = lr.birth;
                } else {
                    stack_.back().dev = lr.dev;
                    stack_.back().file_id = lr.file_id;
                    stack_.back().birth = lr.birth;
                }
                after_.clear();
                floor = {};
                recorded = nullptr;
                first = true;
                begins_again = true;
                continue;
            }
            if (depth == 0 && first)
                root_dev_ = lr.dev;
            else if (root_dev_ != 0 && lr.dev != 0 && lr.dev != root_dev_)
                return skip_dir(path, Cause::other_device);

            std::size_t charge = lr.entries.size() * sizeof(DirEntry);
            for (const auto& e : lr.entries)
                charge += e.name.size();
            if (charge > max_retained_ - retained_)
                return skip_dir(path, Cause::memory_cap);

            if (first) {
                const IdentityVerdict settled = settle_identity(depth, recorded, lr);
                on_path = settled.on_path;
                begins_again = begins_again || settled.replaced;
                if (settled.replaced && !floor.name.empty()) {
                    // The page was cut from the stale resume position of a directory that was replaced: list
                    // it from its start instead.
                    floor = {};
                    recorded = nullptr;
                    continue;
                }
                dev0 = lr.dev;
                id0 = lr.file_id;
                birth0 = lr.birth;
                first = false;
            }

            retained_ += charge;
            out_.retained_bytes_peak = (std::max)(out_.retained_bytes_peak, retained_);
            if (hooks_ != nullptr && hooks_->before)
                hooks_->before(path, begins_again);
            begins_again = false;
            std::string through;
            bool inside_child = false;
            const bool done = walk_entries(path, depth, lr, on_path, through, inside_child); // sorts lr.entries in place
            if (hooks_ != nullptr && hooks_->after) {
                // A slice that ended inside a subdirectory has seen every name of the page below its name: the
                // page is reported through that name (the frame the walker just entered or resumed).
                const std::string& reported = inside_child ? stack_[depth].name : through;
                hooks_->after({path, floor, lr.entries, done, reported, !lr.truncated});
            }
            const std::string last = lr.entries.empty() ? std::string{} : lr.entries.back().name;
            retained_ -= charge;
            if (!done)
                return false;
            if (!lr.truncated)
                return true; // the last page: the directory is complete

            // More follows: the next pass checks the budgets before it asks for the page (top of the loop).
            floor = {last, false};
            on_path = false;
        }
    }

    /// `through` receives the last name of the page completed, and `inside_child` says the slice ended inside a
    /// subdirectory of it (the page is then not complete; its frame is the last one of `stack_`).
    bool walk_entries(const std::string& path, std::size_t depth, ListResult& lr, bool on_path, std::string& through,
                      bool& inside_child) {
        // Never trusted to arrive sorted; a repeated name keeps its first entry. An entry the leg cannot
        // search (a gap) sorts BEFORE a searchable entry of the same name, so its gap is always reported
        // in the pass that completes that entry and a later `after` floor can never hide it, and it is
        // never merged with another entry: a lossy name can equal a real one, and losing either is a
        // silent miss or a lost gap.
        std::stable_sort(lr.entries.begin(), lr.entries.end(), walk_detail::sorts_before);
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
                    if (!enter_resumed(path, depth, e.name, want)) {
                        inside_child = true;
                        return false;
                    }
                    through = e.name;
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
            case Type::link:
                ++out_.stats.links_skipped;
                note_link(path, e.name);
                complete(e.name);
                through = e.name;
                continue;
            case Type::network_mount:
                ++out_.stats.mounts_skipped;
                add_gap(walk_detail::join(path, e.name), Cause::network_mount);
                complete(e.name);
                through = e.name;
                continue;
            case Type::other:
                note_special(path, e.name);
                complete(e.name);
                through = e.name;
                continue;
            case Type::dir:
            case Type::file: break;
            }

            if (visit_(path, e, lr.dev))
                ++out_.rows;
            const bool row_cap = rows_capped();

            if (e.type == Type::file) {
                complete(e.name);
                through = e.name;
            } else if (depth + 1 > max_depth_) {
                if (!limits_.pass_deeper)
                    add_gap(walk_detail::join(path, e.name), Cause::depth);
                complete(e.name);
                through = e.name;
            } else {
                // Entered: from here the position is INSIDE the directory, at its start.
                stack_.push_back({e.name, 0, 0, 0});
                after_.clear();
                moved_ = true;
                inside_child = true;
                if (row_cap)
                    return stop(Stop::section_rows);
                if (!walk_dir(walk_detail::join(path, e.name), depth + 1, nullptr))
                    return false;
                inside_child = false;
                stack_.pop_back();
                complete(e.name);
                through = e.name;
            }
            if (row_cap)
                return stop(Stop::section_rows);
        }
        return true;
    }

    // A skipped link is returned with its text when the consumer asked: one read of the link on the held directory.
    void note_link(const std::string& dir, const std::string& name) {
        if (limits_.report_links && room_for_link())
            out_.links.push_back({walk_detail::join(dir, name), fs_.read_link ? fs_.read_link(dir, name) : std::nullopt, false});
    }

    // A skipped special entry is returned by name when the consumer asked.
    void note_special(const std::string& dir, const std::string& name) {
        if (limits_.report_specials && room_for_link())
            out_.links.push_back({walk_detail::join(dir, name), std::nullopt, true});
    }

    // False, and the entry counted as dropped, once kMaxOrderedLinks are kept.
    bool room_for_link() {
        if (out_.links.size() < kMaxOrderedLinks)
            return true;
        ++out_.links_dropped;
        return false;
    }

    // Enters a directory named by the resume position without visiting its entry a second time.
    bool enter_resumed(const std::string& path, std::size_t depth, const std::string& name,
                       const fsr::Frame& rec) {
        const std::string child = walk_detail::join(path, name);
        if (depth + 1 > max_depth_) {
            if (!limits_.pass_deeper)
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
 * LISTINGS. Every listing comes from fs.list(dir, limits.max_dir_entries) (or, in the opt-in paged mode below,
 * fs.list_page) and is sorted by name bytes here (never trusted to arrive sorted; a repeated name keeps its
 * first entry). Entries that are empty,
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
 * be resumed soundly and must not read as searched), unless the paged mode below is on. A listing whose dev
 * is non-zero and differs from the root listing's non-zero dev is an other_device gap and none of its
 * entries is visited. A
 * directory deeper than limits.max_depth (capped at file_search::kMaxPositionDepth, the deepest a
 * Position can name) is a depth gap (none with pass_deeper); its entry is still visited. Gaps are capped at
 * kMaxOrderedGaps, further ones counted in gaps_dropped.
 *
 * BUDGETS. fs.now() >= deadline is checked before every listing AND before every entry's visit (one
 * clock read per entry: a visitor may be slow and a 50,000-entry flat listing must not carry a slice
 * past its deadline): Stop::budget_time. stats.entries >= limits.max_entries is checked before each new
 * entry: Stop::budget_entries. In the paged mode the entry budget is also checked before every page, the first
 * included (a spent budget ends the slice before the next page even when that page holds nothing walkable),
 * and the deadline and the row cap before every page after the first, a restart included; the leg checks
 * the deadline and the row cap again while it reads a page (see PAGED DIRECTORIES). rows reaching
 * limits.max_rows ends the slice immediately after the visit that produced the last row: Stop::section_rows.
 * `stop_requested`, when set, is a second row cap the caller
 * owns (a byte budget, a cancel, a device-load yield or a slice given up on). It and max_rows are asked
 * before every listing, before every new entry and after every visit; once true the slice ends with that
 * stop at the position it has reached (while a resume path is being re-read: `resume` itself, advanced
 * false). Unset, stop_requested changes nothing. A zero max_entries or max_rows admits nothing: the slice
 * returns `resume` itself, advanced false, without listing anything. Stop takes no other value; the other
 * causes are gaps.
 *
 * POSITION. position is the last completed point: dirs = the directories currently entered, each Frame
 * carrying that directory's name and the dev, file_id and creation time (microseconds, 0 unknown) its listing
 * reported, as the root does, after = the last completed
 * entry name in the innermost one. A file, a link, a skipped entry and a directory recorded as a gap are
 * completed by their own step; an entered directory is completed only when its whole subtree is. So a
 * slice that ends after a directory's own visit and before its entries are consumed (the row cap on the
 * directory's own row, the deadline before its listing, the deadline or the entry budget before its
 * first entry, and in the paged mode the entry budget before its first page) returns a position INSIDE that
 * directory at its start: a Frame with its name, `after` empty, and identity 0/0 when it has not been listed
 * yet (unknown, so a resume can never report a false restart). A slice that ends before any step completed
 * returns `resume` itself.
 *
 * RESUME. (In the paged mode the first page of a resumed directory starts at the frame name, or above `after`,
 * rather than at the start; the rest is unchanged.) Frames are matched by name against the sorted real
 * listings: entries below the frame name are skipped, an entry equal to it that is Type::dir is entered WITHOUT
 * visiting its entry again, and in the innermost directory entries with name <= after are skipped. When a name
 * is missing or no longer a directory the remaining frames are dropped and the walk continues with the first
 * entry >= the name, treated as new. A cursor name is never joined into a path that is listed unless that exact
 * name appeared as a Type::dir entry of the parent's real listing in this call. When a frame's recorded
 * identity half (device or file id) is known and the listing reads it as another value OR as unknown (0), or its
 * recorded creation time is known and the listing reads another known one (the directory was replaced), or the
 * same holds for resume.root_dev, root_file_id and root_birth against the root listing,
 * `restarted` is set and that subtree (or the root) starts from its first entry: duplicates are possible, a
 * silent skip is not. The RAW reading is compared, so a half that was known never survives an unknown reading;
 * a half unknown at the earlier reading and known at the later one is refinement, never a restart. The creation
 * time is the one half compared only when both readings know it: a filesystem that keeps none, or a read that
 * fails once, is the ids' decision, and the recorded time is kept. A name a Position cannot hold
 * (valid_component false) is reported as a name_too_long gap, and an entry that carries DirEntry::gap as a gap
 * with the leg's cause; neither costs entry budget, is visited or entered, or is placed in the position, and
 * neither is ever matched against a resume frame: a gap-bearing entry that carries the frame's name leaves the
 * frame for the next searchable entry, so a real directory of that name that follows is still resumed, not
 * restarted. Listings re-read on the resume path are NOT charged to max_entries (only entries after the resume
 * point are), so a deep resume cannot exhaust the budget before progressing. `advanced` is true when the
 * returned position is later than `resume` in file_search::walk_order or the walk completed. A slice with
 * restarted false NEVER returns a position earlier than `resume`; a restart may. A slice that ends with
 * advanced false and restarted false is a stall (the caller's governor counts it).
 *
 * NOT DETECTED. Resume goes by name and by the identity of the directories on the resume path, so a
 * change between slices that moves neither is not seen and leaves no gap: an entry added at or before
 * the resume point of a directory that kept its identity, a completed directory swapped for another of
 * the same name, and a replacement that reports the same identity as the directory it replaced (a
 * filesystem may reuse one) and, where the volume keeps a creation time, was made in the same microsecond (or
 * the volume keeps none, so the ids alone decide), or differs from it only in halves (device, file id, creation
 * time) that the RECORD left unreported. Entries missed that way are not visited. (The rule is per half: a half
 * the record knows that the replacement does not report IS a change, and is detected, except the creation
 * time, which is compared only when both readings know it.) A walk of more than one slice is not a snapshot.
 *
 * PAGED DIRECTORIES (opt-in: WalkLimits::paged_dirs AND FsOps::list_page; off for every consumer that does not
 * ask, and then a directory over max_dir_entries is the dir_truncated gap above, exactly as before). A directory
 * is listed in sorted pages of max_dir_entries names: each page is the names above a floor (the resume position's
 * frame name or `after` for the first page of a resumed directory, then the last name of the page before). Each
 * leg (PosixFs, WinDirLeg) answers a page from the names of ONE pass over the directory that it kept (PageSet: the
 * smallest names above the floor, within the leg's page_set_bytes, 8 MiB by default), while the directory reports
 * the identity the pass read; a page the set cannot give is the next pass, which refills it. What the paged mode
 * guarantees, and what it does not:
 *   - a directory that keeps its identity and takes no rename across the floor omits no entry that exists throughout
 *     the walk, and visits each once; an entry CREATED below the floor between two pages is never visited and
 *     nothing reports a gap, and an entry created after the pass that filled the set is not in the pages it serves;
 *   - a directory whose identity changes between two pages is restarted from its first entry: duplicates are
 *     possible, an omission is not;
 *   - the entries visited before a fault on page k stay visited, and the fault is one gap with the leg's cause;
 *   - the names and types of a page are those of the pass that read them, not of the moment the page is used;
 *   - the identity is (device, file id, creation time in microseconds): two directories made in the same microsecond
 *     under one device and file id are not told apart, and a filesystem that reports no creation time (every read
 *     answers 0) compares on the ids only;
 *   - a directory whose one pass outlasts the slice budget ends the slice with no entry completed. A leg that keeps the
 *     cut pass (KEPT PASS below) continues it in the next slice; a leg built per slice makes the same pass again,
 *     which the caller's stall governor counts.
 * The Position is unchanged in kind: its `after` and frame names are the floor. A slice may end between two pages, at
 * the position of the last completed entry; the next slice resumes above it. It may also end inside the read of
 * a page: the leg asks the stop hook while it enumerates (POSIX: on the first name and every 1,024 names, wanted
 * or not; Windows: before each 64 KiB directory batch, so at most one batch, about 600 records at the smallest
 * record size, is read after it turns true) and answers interrupted_page(): no entries, an error whose cause is
 * ListError::interrupted, so a caller that reads no cause sees a failed listing, never an empty finished one. The
 * walk reads that cause before anything else, then drops the
 * page, visits none of it, records no gap and ends the slice at the last completed entry: Stop::budget_time when
 * the deadline is up at that moment, else Stop::section_rows (the row cap). The next slice asks for that page again:
 * a leg that kept the cut pass continues it, any other leg reads it from its first name. A
 * single call already in flight (one readdir or stat, one batch read) is never interrupted, and a leg given an
 * empty hook is never cut part-way. A walk given no row hook whose deadline and row cap are both still short
 * (so nothing asked for the cut) rejects a cut page as a leg that broke the contract: one dir_unreadable gap. A
 * page that does not fit
 * max_retained_bytes is a memory_cap gap, a page fault is one gap with the leg's cause (the directory counts as
 * completed), and a run of entries with equal names longer than a page is a dir_truncated gap, never a silent cut.
 * IDENTITY: a replaced directory is told by the (device, file id, creation time) its pages report, which is the
 * identity the NOT DETECTED paragraph above limits: a replacement that reports the identity of the directory it
 * replaced is not seen, and entries it holds below the floor are then missed. A directory whose page says
 * more follows but reports NO file id is never paged: it is the dir_truncated gap above, none of its entries
 * visited and no further page fetched (a replacement could not be told, and the resume would silently skip or
 * repeat). When a later page reports another identity than the first, `restarted` is set and the directory
 * starts again from its first entry (duplicates are possible; a replacement omits nothing, though an entry created
 * below the floor can be missed: see above); the same holds when the first page was cut from a stale resume
 * position of a directory that turns out to be replaced, which is
 * discarded and listed from the start. A pass is one full enumeration of the directory: a directory whose names
 * fit the set takes one pass for all its pages, a larger one takes a pass per refill (a million names of 12 bytes
 * take about ten with the default set and a 56-byte DirEntry): bounded, never silent. A slice cut inside a page it
 * reads, before it has entered a directory, completed an entry or restarted, returns `resume`
 * itself with advanced false and restarted false, which the caller's stall governor counts: a
 * deadline or row cap that falls inside one pass over that page does this, and so does a run of
 * more than max_dir_entries consecutive entries whose names a Position cannot hold
 * (valid_component false) met with a deadline shorter than one pass; no paging leg produces such
 * names. A cut inside a directory the slice entered, or in the re-listing after a restart,
 * reports advanced or restarted true.
 *
 * KEPT PASS. A leg built once and called for several slices (PosixFs, WinDirLeg) keeps the pass the stop hook cut: the
 * stream it reads (POSIX: the open directory stream the pass owns; Windows: a handle of its own, a duplicate of the
 * frame's, and its scan position), the names the pass has taken and how far its hook has polled, in one slot per leg
 * (KeptPassSlot). The next list_page for the same directory, the same opened directory (device, file id and creation
 * stamp) and the same floor continues from the next name. A call for a directory above the cut one leaves the pass: a
 * walk that resumes inside a directory lists each directory above it first, then reaches it. Any other call, a
 * failure and a finished pass leave the slot empty, and a directory whose identity changed starts again from its first
 * name. A page served from a kept pass may be as old as the pass: a name made after
 * it began is not in it. While a pass is kept its stream or handle stays open, so the directory cannot be unmounted
 * (POSIX) or renamed (Windows) until the pass is continued, dropped by another call, or its leg is destroyed (KeptLeg,
 * fs_walk_kept.hpp, is the holder a plugin uses to destroy it on a plan change, an idle limit or shutdown). A leg over
 * the descriptor stack keeps nothing. A caller that builds its leg per slice gets none of this.
 *
 * DEVICE PIN (POSIX). PosixFsOptions::only_device, when set, makes list and list_page answer ListError::other_device,
 * recorded as an other_device gap, for a directory on another device than the one it names: after the directory is
 * opened and its device read, before one name of it is read. It is the backstop for a mount the refused list did not
 * name (mounted after the table was read); the open and the fstat still reach the foreign filesystem.
 *
 * MEMORY. The sorted listings of the directories currently entered are held and the entry budget does
 * NOT bound them (descending through first children counts one entry per level while every level holds
 * a full listing: 32 levels of 50,000 names with the defaults; in the paged mode one page per level). Each held
 * listing is charged the sum of its name bytes plus entries * sizeof(DirEntry), and the charge is returned
 * when the walk leaves the directory. A directory (the root included, and one re-entered on the resume path)
 * whose listing would take the total over `max_retained_bytes` is not entered: a memory_cap gap, none of its entries is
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
             const std::function<bool()>& stop_requested = {}, const OrderedPageHooks* page_hooks = nullptr) {
    return walk_ordered_detail::Walker(root, resume, limits, fs, deadline, visit, max_retained_bytes,
                                       stop_requested, page_hooks)
        .run();
}

} // namespace yuzu::shared::fs_walk
