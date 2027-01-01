/**
 * file_search_driver.hpp -- ONE slice of the on-demand file search as a pure state machine over injected
 * boundaries (file_search_legs.hpp). The agent is stateless between calls but for the in-memory
 * SearchState; the caller holds the cursor and loops.
 *
 * THE FLOW of run_slice, in order (each step is a return point; every one releases the slot):
 *   1. decode the cursor (strictly, and its mac under the process's key: a cursor this agent process did
 *      not issue, a forged one or one from before an agent restart, answers `invalid`/bad_cursor before any
 *      boundary is called) and refuse invalid GovernorLimits before a governor is built;
 *   2. take the single-flight slot (a second call answers `busy` at once, touching nothing);
 *   3. drop abandoned workers that have returned; two still blocked in a volume answer `busy`;
 *   4. read the mount table (unreadable or malformed answers `failed`, mount_table_unreadable; none read
 *      while the stop flag is set answers `failed`, cancelled), plan the
 *      volumes (the trees of the plan, in order: the cursor index counts them) and check the cursor against the plan (a changed unit set ends the search with
 *      mount_table_changed, and the same mounts under the other source with the retryable
 *      source_changed);
 *   5. the current volume is stalled (an abandoned worker is still blocked in it): emit it as stalled,
 *      count one gap and move on to the next volume without walking;
 *   6. otherwise run the unit's slice on a worker through the bounded runner (slice time + grace, plus the
 *      measuring window when there is a load check and one header read's time limit when the query carries a
 *      filter). The worker first checks the device's load
 *      (file_search_load.hpp; one measuring window when the first reading has no rates): a busy device
 *      returns at once, before any leg code. Then it makes the unit's
 *      leg (the leg factory runs INSIDE the bound, never before it), on the first slice asks the leg what the
 *      root is (a link, a missing path, a file: `invalid` with that token, no walk), reads the unit's user
 *      roots once (only for a root that was not refused), then runs walk_ordered with the match visitor, the
 *      pacer reading the load as it goes: a busy device is walked more slowly, and one that stays busy ends
 *      the walk, resume descent included. So no leg code and no profile read runs before the cursor is
 *      authenticated, the slot is taken and the worker is running. A unit whose source is the NTFS file
 *      records runs enumerate_ntfs (file_search_ntfs_source.hpp) instead of the walk, over the reads bound to
 *      its volume (also on the worker), through the same pattern rule, row code, budgets, pacer and stop hook;
 *   7. on the pool thread: keep the worker's load latches, answer device busy for a refused start, or for a
 *      slice that read the device busy and made no progress (no stall or slice is recorded), else record the
 *      slice, build the next cursor (only after the transition validator accepts it), the rows and the verdict.
 *      The NTFS source ends a search itself when its volume changed (mount_table_changed) or a read failed
 *      (ntfs_read_failed), and a read that gave no answer with nothing advanced is a stalled attempt on the
 *      cursor whose worker did return, so no volume is recorded as blocked.
 *
 * ONE VOLUME PER SLICE. A slice never mixes volumes: every state write and every row is made by the pool
 * thread, and a stalled volume cannot hold up the rest.
 *
 * THREADS. The worker touches only values and shared pointers it owns (WorkInput: copies of the leg
 * factory, the unit and the user-roots reader) and the OS through its leg; it never reads the slot, the
 * SearchState or the caller's Boundaries. It sets its own done flag when it
 * returns, even by exception, and that flag is the only way an abandoned worker is ever seen to finish.
 * The slot is released ONLY by the pool thread of the slice that took it, through one RAII guard.
 *
 * A SLICE GIVEN UP ON. When the bound passes, the pool thread tells the worker through a shared flag: one that
 * comes back makes no leg after its load check, and a walk under way starts no header read and ends at its next
 * entry or listing. The worker given up on is recorded against the unit's volume (file_search_state.hpp). A load
 * reading itself does not hold a worker past its time limit (agents/core/src/device_load_read.hpp).
 *
 * ROWS. Matches and their extents rows first (with a version or product filter each match is followed by its
 * version row, and only a match whose header satisfied every filter is reported at all), then the coverage
 * block (volume, gap, gaps_dropped, volumes_dropped, coverage rows), the cursor row when one is issued, and
 * last the one `search` trailer. An invalid or busy answer is the trailer alone (busy: the slot is taken or two
 * workers blocked in volumes are recorded, or the device is busy, `search|busy|device_busy`, retried with the
 * same cursor; a busy or failed first step of an approved search also carries one start-token `cursor` row,
 * file_search_start.hpp). An empty answer is therefore never confusable with a failed or partial one: the trailer says
 * which, and the coverage row says whether it is complete. The coverage row also says which load signals read
 * busy and which could not be read: what the slice's worker reported, or none and all where no worker result
 * exists.
 *
 * THE VERDICT lives in the coverage row, cumulative across slices through the cursor's prior_gaps, and
 * reads partial for anything not searched: a refused mount (counted once, on the first slice, and again only
 * if the refused set changes), a stalled volume, a gap, a dropped volume (the cursor carries the count, so it
 * holds after the table shrinks), an unfinished search.
 */
#pragma once

#include <file_search_coverage.hpp>
#include <file_search_governor.hpp>
#include <row_byte_budget.hpp>

#include <fs_walk.hpp>
#include "file_search_extents.hpp"
#include "file_search_legs.hpp"
#include "file_search_ntfs_source.hpp"
#include "file_search_request.hpp"
#include "file_search_rows.hpp"
#include "file_search_state.hpp"
#include "file_search_volumes.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::file_search {

// ---- the one mapping of the governor's limits to the walk's ----

/// The walk limits of a slice: entries and rows from the governor, depth from the request (`max_depth` 0: as deep
/// as a position can name), the per-directory listing cap left at its default. The ONE place the two are mapped.
[[nodiscard]] inline fsw::WalkLimits walk_limits_for(const fsr::GovernorLimits& g, std::size_t max_depth = 0) {
    fsw::WalkLimits w;
    w.max_entries = g.max_entries;
    w.max_rows = g.max_rows;
    w.max_wall = std::chrono::duration_cast<std::chrono::seconds>(g.slice);
    w.max_depth = max_depth == 0 ? fsr::kMaxPositionDepth : max_depth;
    return w;
}

/// The ONE seeding of a slice's coverage envelope: the running gap count and the slice number from the
/// cursor, the planned-but-dropped volumes as the larger of this plan's count and the `carried` one. Nothing
/// else is carried between slices.
[[nodiscard]] inline fsr::CoverageEnvelope seed_envelope(const fsr::Cursor& c, const VolumePlan& plan,
                                                         std::uint32_t carried = 0) {
    fsr::CoverageEnvelope e;
    e.prior_gaps = c.prior_gaps;
    e.slices = c.sequence >= (std::numeric_limits<std::uint32_t>::max)() ? (std::numeric_limits<std::uint32_t>::max)()
                                                                          : static_cast<std::uint32_t>(c.sequence + 1);
    e.volumes_dropped = (std::max<std::size_t>)(plan.volumes_dropped, carried);
    e.load_busy = fsr::load_signals_token(0); // no load reading until a worker reports one
    e.load_unchecked = fsr::load_signals_token(fsr::kLoadAll);
    return e;
}

// ---- what the worker returns, what the driver is given ----

/// What a worker hands back. It is a value: a worker that times out leaves its copy to nobody.
struct WorkResult {
    bool threw{false};
    std::optional<RequestError> root_error; // the first slice's root check refused the root
    fsw::OrderedResult walk;
    std::vector<std::string> rows; // match and extents rows, in walk order
    std::vector<fsr::Gap> gaps;    // gaps the visitor found: an unevaluable name, a match cap
    std::size_t gaps_dropped{0};
    bool cancelled{false};         // the stop flag ended the walk
    fsr::LoadReport load;          // the slice's device load check
    std::optional<SourceEnd> source_end; // the NTFS source's own end; the walk has none
    bool read_given_up{false};           // NtfsEnumResult::read_given_up
};

/// Everything the driver needs, as references that live as long as the call.
struct Boundaries {
    SearchState& state;
    std::atomic<bool>& slot; // the process-wide single-flight slot
    MountReader read_mounts{};
    LegFactory make_leg{};
    /// The NTFS reads bound to a unit's volume. Called on the slice's worker, only for a unit whose source is
    /// the NTFS file records; unset reads nothing and such a search fails.
    std::function<NtfsOps(const Unit&)> make_ntfs_ops{};
    /// The profile directories of a unit's volume that the built-in user-directory rule does not reach, as
    /// labels in the unit's namespace. Called on the slice's worker; unset reads none.
    std::function<std::vector<std::string>(const Unit&)> read_user_roots{};
    /// Makes the slice's device load reader. Called on the slice's worker; unset = no load check.
    std::function<fsr::LoadReader()> make_load_reader{};
    BoundedRunner<WorkResult> run_bounded{};
    /// The time limit of one header read (UnitLeg::version), added to the bound of a slice whose query carries a
    /// filter: the entry the walk is on at its deadline can still make one. Unset is zero.
    std::chrono::milliseconds header_read_limit{};
    /// The time one file's digest (UnitLeg::digest) can take, added likewise to a slice whose query carries one.
    std::chrono::milliseconds digest_limit{};
    /// Makes the reserved check of one slice. Called on the slice's worker when the query carries a digest; unset
    /// refuses every file.
    std::function<ReservedCheck()> make_reserved_check{};
    std::function<fsr::Clock::time_point()> now{};
    std::function<void(std::chrono::milliseconds)> sleep{};
    std::function<bool()> stop_requested{}; // optional: polled between entries; true ends the walk
    fsr::GovernorLimits limits{};         // the defaults are the ruled slice, entry and row budgets
    Os os{Os::linux_os};
    CursorKey cursor_key{};               // the process's cursor key; all zero (never set) is refused
};

/// Counters of one slice, for the heartbeat tags and the log: each is 0 or 1 except `gaps`.
struct SliceCounters {
    unsigned slices{0};
    unsigned budget_stops{0};
    unsigned stalled{0};
    unsigned unstable{0};
    unsigned timed_out{0};
    unsigned rejected{0};
    unsigned failed{0};
    std::size_t gaps{0};
};

struct SliceResult {
    Status status{Status::failed};
    std::string reason{"none"};
    std::vector<std::string> rows; // the last row is the search trailer
    std::string cursor;            // the next cursor's token; empty when the search is over or retried
    std::string query;             // query_prefix(): names the search in a log line
    SliceCounters counters;
    // The worker's load check, `yielded` only for a walk that did not complete; untouched where no worker
    // result exists.
    fsr::LoadReport load;
    std::optional<fsr::UnitSource> source; // how the slice's unit is searched; unset when the slice chose none
    bool read_given_up{false};             // NtfsEnumResult::read_given_up, from a worker that returned a result
    bool plan_budget_cut{false};           // the volume plan passed its overlay step budget: the table itself was read
};

/// The token a log line names a slice's source by: `walk`, `ntfs_enum`, or `none` when the slice chose no unit.
[[nodiscard]] inline std::string_view log_source_token(const std::optional<fsr::UnitSource>& source) {
    if (!source)
        return "none";
    return *source == fsr::UnitSource::ntfs_enum ? fsr::kNtfsEnumSource : std::string_view{"walk"};
}

/// The agent log's text for a failed slice: the action, the query prefix, the reason and the source of its unit (never
/// a path or a pattern). A plan that passed its step budget is named as that, apart from an unread mount table. Empty
/// when the slice did not fail.
[[nodiscard]] inline std::string failed_slice_log_text(std::string_view action, const SliceResult& r) {
    if (r.status != Status::failed)
        return {};
    return std::format("files: {} {} slice failed: {}{}, source={}", action, r.query, r.reason,
                       r.plan_budget_cut ? " (the volume plan passed its overlay step budget)" : "",
                       log_source_token(r.source));
}

/// The agent log's text for a slice that gave up on a read whose slot stayed busy or abandoned (the two are not told
/// apart). Empty otherwise.
[[nodiscard]] inline std::string given_up_log_text(std::string_view action, const SliceResult& r) {
    if (!r.read_given_up)
        return {};
    return std::format("files: {} {} gave up on a read whose slot stayed busy or abandoned, source={}", action, r.query,
                       log_source_token(r.source));
}

namespace driver_detail {

/// Everything the worker owns. Copies only: no reference to the caller's state.
struct WorkInput {
    LegFactory make_leg; // called on the worker, inside the bound
    std::function<NtfsOps(const Unit&)> make_ntfs_ops; // likewise; may be empty
    Unit unit;
    std::function<std::vector<std::string>(const Unit&)> read_user_roots; // likewise; may be empty
    std::function<fsr::LoadReader()> make_load_reader;                   // likewise; may be empty
    fsr::LoadSignals load_latched{0}; // the signals busy at the last judgement, by value
    fsr::NameMatcher pattern;
    fsr::Kinds kinds{fsr::Kinds::files};
    std::optional<fsr::VersionFilter> version; // the request's filters: a header is read only when one is set
    std::string product;                       // lower-cased
    std::string sha256{};                      // 64 lower-case hex digits; non-empty: only files with this digest
    std::function<ReservedCheck()> make_reserved_check{}; // called on the worker; may be empty
    std::string search_root;
    std::string walk_root;
    fsr::Position resume;
    fsw::WalkLimits walk;
    fsr::GovernorLimits limits;
    std::function<fsr::Clock::time_point()> now;
    std::function<void(std::chrono::milliseconds)> sleep;
    std::function<bool()> stop;
    bool check_root{false};
    Os os{Os::linux_os};
    DoneFlag done;
    // Raised by the pool thread when the bound passed: nobody reads this result. The worker reads it after its
    // load check, before every entry and listing and before a header read, so one that returns late from making its
    // leg, the root check or the profile read starts no walk, and one late from a file's facts reads no header.
    std::shared_ptr<std::atomic<bool>> given_up;
};

/// Lowers a flag when the scope ends, by exception too.
struct LowerOnExit {
    std::atomic<bool>& flag;
    ~LowerOnExit() { flag.store(false, std::memory_order_release); }
};

struct DoneOnExit {
    DoneFlag flag;
    ~DoneOnExit() {
        if (flag)
            flag->store(true, std::memory_order_release);
    }
};

/// Why a blockable query gave no value: it is blocked in the system (this one timed out, or an earlier one has not
/// returned), or no worker could be had to ask it.
enum class QueryFailure { blocked, not_asked };

/// The ONE rule of a query that can block in the system (the Windows volume reader), over an injected bounded
/// runner so a portable test drives it. While a query for `volume` (the spelling the caller asked under) is
/// recorded as blocked in `blocked`, nothing is asked and the answer is `blocked`: each retry would leave one
/// more thread behind. Otherwise `query` runs through `run` wrapped so its done flag is set when it returns,
/// even by exception; a timeout records that flag (a flag already set records nothing: the query finished,
/// or threw, before the record), and only a completed run yields the value. A timeout answers `blocked` even when
/// the query has returned since: its outcome was a timeout, not a worker that could not be had.
template <typename Result>
[[nodiscard]] std::expected<Result, QueryFailure> bounded_blockable_query(BlockedQueries& blocked, const std::string& volume,
                                                            std::chrono::milliseconds timeout,
                                                            const BoundedRunner<Result>& run,
                                                            std::function<Result()> query) {
    if (blocked.blocked(volume))
        return std::unexpected(QueryFailure::blocked);
    const DoneFlag done = make_done_flag();
    RunOutcome<Result> ran = run(timeout, [done, query = std::move(query)]() -> Result {
        const DoneOnExit finished{done};
        return query();
    });
    if (ran.status == RunStatus::timed_out) {
        blocked.add(volume, done);
        return std::unexpected(QueryFailure::blocked);
    }
    if (ran.status != RunStatus::completed || !ran.value)
        return std::unexpected(QueryFailure::not_asked);
    return std::move(*ran.value);
}

struct DirTally {
    std::size_t matches{0};
    bool capped{false};
};

// A declared product name that was kept fits the matcher's name cap, so product_matches always answers.
static_assert(yuzu::shared::binary_version::kMaxProductNameBytes <= fsr::kMaxCanonicalNameBytes);

/// What one file's header read means for a search that carries a version or product filter.
enum class VersionVerdict {
    report,    ///< every filter that is set holds: the file is a match
    skip,      ///< a clean non-match (a file that is no binary, or declares no or another version or product)
    unreadable ///< no verdict could be had: a gap, never a silent miss
};

/// ONE rule for the whole filter. A recognised binary that parsed is judged field by field: each filter that is
/// set is tested against its own field, and a field the file does not declare fails that filter only. A file that
/// is no binary is a clean non-match. Anything else, and a read that did not complete, is `unreadable`. So is a
/// product name too long to have been kept (`product_name_over`) under a product filter: a pattern with a `*` may
/// match it, so it is a gap, never a miss. The product filter is a pattern over the ASCII-folded declared name.
[[nodiscard]] inline VersionVerdict judge_version(const std::optional<fsr::VersionFilter>& want_version,
                                                  const std::string& want_product, const VersionFacts& v) {
    namespace bv = yuzu::shared::binary_version;
    if (!v.completed)
        return VersionVerdict::unreadable;
    if (v.facts.outcome == bv::Outcome::not_binary)
        return VersionVerdict::skip;
    if (v.facts.outcome != bv::Outcome::ok)
        return VersionVerdict::unreadable;
    if (want_version && (v.facts.version.empty() || !want_version->matches(v.facts.version)))
        return VersionVerdict::skip;
    if (!want_product.empty()) {
        if (v.facts.product_name_over)
            return VersionVerdict::unreadable;
        if (v.facts.product_name.empty() || !fsr::product_matches(want_product, v.facts.product_name))
            return VersionVerdict::skip;
    }
    return VersionVerdict::report;
}

/// What one file's digest means for a search that carries one: true is a match, false a clean mismatch (silent),
/// and every other end is the gap it leaves, never a silent miss. A file that changed, or is not the listed one,
/// is unreadable; a read the stop ended is too (the walk ends with it).
[[nodiscard]] inline std::expected<bool, fsr::GapCause> judge_digest(std::string_view want, const DigestFacts& d) {
    using End = yuzu::shared::fs_read::StreamEnd;
    if (d.reserved)
        return std::unexpected(fsr::GapCause::reserved);
    switch (d.digest.read.end) {
    case End::ok:
        return d.digest.sha256 == want; // both lower-case hex (the request folds its value)
    case End::too_large:
        return std::unexpected(fsr::GapCause::hash_too_large);
    case End::timed_out:
        return std::unexpected(fsr::GapCause::hash_timed_out);
    case End::busy:
        return std::unexpected(fsr::GapCause::hash_busy);
    case End::changed:
    case End::stopped:
    case End::unreadable:
        break;
    }
    return std::unexpected(fsr::GapCause::hash_unreadable);
}

/// The ONE gap rule, for the worker's own list and the pool thread's envelope alike: a gap whose path fits
/// is kept up to fsr::kMaxGaps; any other is counted in `dropped`, never emitted.
inline void add_bounded_gap(std::vector<fsr::Gap>& gaps, std::size_t& dropped, std::string path,
                            fsr::GapCause cause) {
    if (!gap_path_fits(path) || gaps.size() >= fsr::kMaxGaps)
        ++dropped;
    else
        gaps.push_back({std::move(path), cause});
}

/// The worker body. Never throws: a throw is reported as `threw`, never mistaken for a timeout.
[[nodiscard]] inline WorkResult run_unit(WorkInput in) {
    using Type = fsw::DirEntry::Type;
    WorkResult out;
    const DoneOnExit done{in.done};
    try {
        fsr::LoadTracker load(in.limits.load, in.make_load_reader ? in.make_load_reader() : fsr::LoadReader{},
                              in.load_latched);
        const bool refused = load.precheck(in.sleep);
        out.load = load.report(); // so every later return, a refused root included, carries it
        if (refused || in.given_up->load())
            return out;
        const UnitLeg leg = in.make_leg(in.unit);
        if (in.check_root) {
            switch (leg.root_state(in.search_root)) {
            case fsw::RootState::is_link:
                out.root_error = RequestError::root_is_link;
                return out;
            case fsw::RootState::not_found:
                out.root_error = RequestError::root_not_found;
                return out;
            case fsw::RootState::not_a_directory:
                out.root_error = RequestError::root_not_a_directory;
                return out;
            case fsw::RootState::ok:
            case fsw::RootState::network_mount:
            case fsw::RootState::permission_denied:
            case fsw::RootState::other: // the walk's own root gap says the rest
                break;
            }
        }
        // Read once per slice, and only for a root that was not refused (the boundary stays a worker read).
        const std::vector<std::string> user_roots =
            in.read_user_roots ? in.read_user_roots(in.unit) : std::vector<std::string>{};

        fsr::SliceGovernor gov(in.limits, {in.now, in.sleep}, &load);
        fsw::FsOps ops = leg.ops;
        ops.now = in.now; // one clock for the governor's deadline and the walk's reads of it
        // A resumed slice re-lists every ancestor of its resume point before it visits an entry, and
        // those listings reach nothing new: they are paced like any work but not judged by the back-off,
        // or a slow disk would spend the slice on the way back to where the last one stopped. `judge`
        // starts true only for a slice with no resume position at all (a cursor that stopped in the root
        // has `after` set and no `dirs`) and turns true when the walk visits its first entry.
        bool judge = in.resume.dirs.empty() && in.resume.after.empty();
        ops.list = [&gov, &judge, now = in.now, list = leg.ops.list](const std::string& dir, std::size_t cap) {
            gov.pace();
            const auto before = now();
            auto listed = list(dir, cap);
            const auto took = now() - before;
            if (judge)
                gov.note_listing(took); // the governor's back-off baseline: the search's own new listings
            return listed;
        };

        const bool filtering = in.version.has_value() || !in.product.empty() || !in.sha256.empty();
        // Made once per slice, on the worker, so the check keeps one cache of its own for the whole walk.
        const ReservedCheck reserved =
            !in.sha256.empty() && in.make_reserved_check ? in.make_reserved_check() : ReservedCheck{};
        const std::function<bool()> digest_stop = [&in] { return (in.stop && in.stop()) || in.given_up->load(); };
        yuzu::shared::RowByteBudget budget{.max_bytes = kMatchRowBudget}; // the match, extents and version rows of this slice
        std::unordered_map<std::string, DirTally> per_dir;
        const auto add_gap = [&out](std::string path, fsr::GapCause cause) {
            add_bounded_gap(out.gaps, out.gaps_dropped, std::move(path), cause);
        };

        // Kind and pattern, on the name alone: both sources judge a name by this one rule.
        const NtfsConsider consider = [&in](std::string_view name, bool is_dir) {
            if (is_dir ? in.kinds == fsr::Kinds::files : in.kinds == fsr::Kinds::directories)
                return fsr::Match::no;
            return fsr::evaluate(in.pattern, name);
        };
        // A path the NTFS source resolved was never walked: the walk's outcome for the folders on its way is
        // applied here, once per folder per slice. Each such label is the unit's mount point plus the resolved
        // path, so what lies below the volume is what follows the mount point.
        const bool from_records = in.unit.source == UnitSource::ntfs_enum;
        // The gaps counting a name made but not yet counted adds, in order; see `make_name` below.
        std::vector<std::function<void()>> effects;
        std::set<std::string> refused_folders;
        const auto refuse_folder = [&](std::string folder, fsr::GapCause cause) {
            effects.push_back([&, folder = std::move(folder), cause] {
                if (refused_folders.insert(folder).second)
                    add_gap(folder, cause);
            });
            return Emitted::none;
        };
        // The folder the walk's dataless gap would name: the first one on the way to `dir` that the leg refuses to
        // reach (a folder entry with no name asks for the hops alone).
        const auto first_dataless = [&](const std::string& dir) {
            fsw::DirEntry hops_only;
            hops_only.type = Type::dir;
            for (std::size_t at = dir.find('/', in.unit.mount_point.size() + 1); at != std::string::npos;
                 at = dir.find('/', at + 1)) {
                const std::string prefix = dir.substr(0, at);
                if (leg.facts(prefix, hops_only).extents.note == win_rules::kNoteDatalessFolder)
                    return prefix;
            }
            return dir;
        };

        // The folder the walk's depth gap would name for a name in `dir`: the ancestor of `dir` one level deeper than the
        // walk enters (a walk of the volume stops at the first folder past kMaxPositionDepth and names it), or `dir`
        // itself when it is that folder. Every name beneath one such folder gives the same gap, whatever its depth.
        const auto boundary_folder = [&](const std::string& dir) {
            std::size_t at = in.unit.mount_point.size();
            for (std::size_t level = 0; level <= fsr::kMaxPositionDepth; ++level) {
                at = dir.find('/', at + 1);
                if (at == std::string::npos)
                    return dir;
            }
            return dir.substr(0, at);
        };

        // One matched name to its rows, the one code both sources use, in the two steps NtfsEmit names so that a
        // file's names are counted all or none. `make_name` reads the name's facts and builds its rows and counts
        // nothing: what counting it does (the folder's tally, a gap) waits in `made_per_dir` and `effects`, and its
        // rows and bytes in `made_*`, where later names of the same file see them. `commit_names` counts
        // everything made, in order; `discard_names` drops it.
        std::vector<std::string> made_rows; // the match and extents rows of the names made
        std::size_t made_bytes = 0;
        std::size_t made_lines = 0;
        std::size_t made_names = 0;                                 // the names that made rows
        std::unordered_map<std::string, std::size_t> made_per_dir; // matches made per folder, not yet in per_dir
        const auto discard_names = [&] {
            effects.clear();
            made_rows.clear();
            made_per_dir.clear();
            made_bytes = made_lines = made_names = 0;
        };
        const auto commit_names = [&] {
            for (const auto& [dir, n] : made_per_dir)
                per_dir[dir].matches += n;
            for (const auto& effect : effects)
                effect();
            for (std::string& row : made_rows)
                out.rows.push_back(std::move(row));
            budget.add(made_bytes, made_lines);
            const std::size_t rows = made_names;
            discard_names();
            return rows;
        };
        const auto make_name = [&](const std::string& dir, const fsw::DirEntry& e, std::uint64_t dir_dev) {
            const bool is_dir = e.type == Type::dir;
            // The walk never enters a folder deeper than a Position names, and the leg cannot hop that far.
            if (from_records && static_cast<std::size_t>(std::count(
                                    dir.begin() + static_cast<std::ptrdiff_t>(in.unit.mount_point.size()), dir.end(),
                                    '/')) > fsr::kMaxPositionDepth)
                return refuse_folder(boundary_folder(dir), fsr::GapCause::depth);
            const std::string full = fsw::walk_detail::join(dir, e.name);
            if (per_dir[dir].matches + made_per_dir[dir] >= kMaxMatchesPerDirectory) {
                effects.push_back([&, dir] {
                    DirTally& tally = per_dir[dir];
                    if (!tally.capped) {
                        tally.capped = true;
                        add_gap(dir, fsr::GapCause::match_cap);
                    }
                });
                return Emitted::none;
            }
            MatchInfo m;
            m.path = full;
            m.kind = is_dir ? fsr::EntryKind::directory : fsr::EntryKind::file;
            m.id = {dir_dev, e.file_id};
            m.scope = is_user_profile_path(full, in.os) || under_user_root(full, user_roots) ? Scope::user
                                                                                               : Scope::system;
            std::string extents_row;
            std::string version_row;
            // A file is opened for its facts and never read; a directory is never opened. The leg is asked
            // about a directory only on the NTFS source, where nothing else has applied the cloud rule to the way
            // to it.
            if (!is_dir || from_records) {
                const FileFacts f = leg.facts(dir, e); // the leg owns its extents state, never rewritten here
                if (f.extents.note == win_rules::kNoteDatalessFolder)
                    return refuse_folder(first_dataless(dir), fsr::GapCause::dataless);
                if (!is_dir) {
                    if (f.facts.opened) {
                        m.size = f.facts.size;
                        m.mtime = f.facts.mtime;
                    }
                    extents_row = format_extents_row(m.id, f.extents);
                    // ponytail: the extents above are read before the verdict and wasted on a non-match; asking
                    // the version first (and the extents only for a match) is the upgrade if a filtered walk over
                    // a large tree measures the extra opens.
                    if (filtering) {
                        // Given up on (the bound passed): nobody reads this result, so take no
                        // read slot. A stop and a yield do not return here: their rows are
                        // reported (and a yield's cursor passes this entry), so the file is
                        // still judged.
                        if (in.given_up->load())
                            return Emitted::none;
                        if (in.version || !in.product.empty()) {
                            const VersionFacts v = leg.version(dir, e, m.id);
                            switch (judge_version(in.version, in.product, v)) {
                            case VersionVerdict::skip:
                                return Emitted::none;
                            case VersionVerdict::unreadable:
                                effects.push_back([&, full] { add_gap(full, fsr::GapCause::version_unreadable); });
                                return Emitted::none;
                            case VersionVerdict::report:
                                break;
                            }
                            version_row = format_version_row(m.id, v.facts);
                        }
                        if (!in.sha256.empty()) {
                            const auto matched = judge_digest(in.sha256, leg.digest(dir, e, m.id, reserved, digest_stop));
                            if (!matched) {
                                effects.push_back(
                                    [&, full, cause = matched.error()] { add_gap(full, cause); });
                                return Emitted::none;
                            }
                            if (!*matched)
                                return Emitted::none;
                        }
                    }
                }
            }
            // With no filter the cap counts every name judged a match, counted once the facts above did not refuse
            // its folder (a dataless refusal is no match). With a filter it counts REPORTED matches only, below.
            if (!filtering)
                ++made_per_dir[dir];
            std::string row = format_match_row(m);
            if (row.size() > kMaxMatchRowBytes || extents_row.size() > kMaxMatchRowBytes) {
                // cannot be reported within the row bound
                effects.push_back([&, full] { add_gap(full, fsr::GapCause::name_too_long); });
                return Emitted::none;
            }
            const std::size_t bytes = row.size() + 1 + (extents_row.empty() ? 0 : extents_row.size() + 1) +
                                      (version_row.empty() ? 0 : version_row.size() + 1);
            const std::size_t lines = 1 + (extents_row.empty() ? 0 : 1) + (version_row.empty() ? 0 : 1);
            // only the NTFS source gets here: the walk stops on stop_requested first
            if (!budget.fits(made_bytes + bytes, made_lines + lines))
                return Emitted::no_room;
            made_bytes += bytes;
            made_lines += lines;
            ++made_names;
            // With a filter the folder's cap counts REPORTED matches only: counted here, when rows are made.
            if (filtering)
                ++made_per_dir[dir];
            made_rows.push_back(std::move(row));
            if (!extents_row.empty())
                made_rows.push_back(std::move(extents_row));
            if (!version_row.empty())
                made_rows.push_back(std::move(version_row));
            return Emitted::row;
        };
        const NtfsEmit emit{make_name, commit_names, discard_names};

        const fsw::OrderedVisit visit = [&](const std::string& dir, const fsw::DirEntry& e, std::uint64_t dir_dev) {
            gov.pace();
            judge = true;
            switch (consider(e.name, e.type == Type::dir)) {
            case fsr::Match::no:
                return false;
            case fsr::Match::not_evaluated: // too long to compare: not searched, and says so
                add_gap(fsw::walk_detail::join(dir, e.name), fsr::GapCause::name_too_long);
                return false;
            case fsr::Match::yes:
                break;
            }
            emit.make(dir, e, dir_dev); // one name at a time: counted at once
            return emit.commit() != 0;
        };
        // Full once one more match with its extents (and, with a filter, its version row) might not fit the
        // budget: the walker's second row cap, so the slice ends BEFORE a row would overflow and never drops
        // one. An unfiltered slice reserves exactly what it always has. Also true on a stop request, once the
        // device has stayed busy and once the slice is given up on; the walker asks it before every entry and
        // every listing.
        const std::size_t reserve_rows = filtering ? 3 : 2;
        const std::function<bool()> stop_requested = [&] {
            return !budget.fits(reserve_rows * kMaxMatchRowBytes, 0) || (in.stop && in.stop()) || gov.yield_due() ||
                   in.given_up->load();
        };

        if (from_records) {
            const NtfsOps reads = in.make_ntfs_ops ? in.make_ntfs_ops(in.unit) : NtfsOps{};
            NtfsEnumResult found =
                enumerate_ntfs(reads, in.unit.mount_point, in.resume, in.walk, gov.deadline(), consider, emit,
                               stop_requested, [&gov] { gov.pace(); }, in.now, in.sleep);
            out.walk = std::move(found.walk);
            out.source_end = found.end;
            out.read_given_up = found.read_given_up;
        } else {
            out.walk = fsw::walk_ordered(in.walk_root, in.resume, in.walk, ops, gov.deadline(), visit,
                                        fsw::kMaxOrderedRetainedBytes, stop_requested);
        }
        out.cancelled = in.stop && in.stop();
        out.load = load.report();
    } catch (...) {
        out = WorkResult{};
        out.threw = true;
    }
    return out;
}

[[nodiscard]] inline fsr::VolumeCoverage refused_row(const Refused& r) {
    fsr::VolumeCoverage v;
    v.mount_point = r.mount_point;
    v.fstype = r.fstype;
    // A macOS data volume under "/" is searched through the firmlinks of the system volume, so its row says
    // partial; every other refused mount is never searched.
    v.state = r.reason == fsr::Reason::firmlinks_only ? fsr::VolumeState::partial : fsr::VolumeState::not_searched;
    v.reason = r.reason;
    return v;
}

} // namespace driver_detail

/// Runs one slice of the search `req` over `b`. Never throws and never blocks past the slice time plus
/// grace (plus the measuring window when there is a load check, and the header read limit when the query
/// carries a filter): a worker that does not return is abandoned and recorded.
/// The mount read and the plan of step 4 run before the worker, on the calling thread, and are outside that bound:
/// their limits are the mount read's own, the plan's kept-mount cap and overlay step limit, and the stop flag.
[[nodiscard]] inline SliceResult run_slice(const Request& req, Boundaries& b) {
    using driver_detail::WorkInput;
    SliceResult out;
    const fsr::QueryHash qh = fsr::query_hash(req.query);
    Trailer trailer;
    trailer.semantics = fsr::semantics_id(req.query.pattern);
    trailer.query = query_prefix(qh);
    out.query = trailer.query;

    // The trailer alone: nothing new was searched, so no coverage is stated.
    const auto bare = [&](Status status, std::string reason) {
        trailer.status = status;
        trailer.reason = std::move(reason);
        out.status = status;
        out.reason = trailer.reason;
        out.rows = {format_search_row(trailer)};
        return out;
    };

    // 1. the key, the cursor strictly under it, then the limits
    if (std::ranges::all_of(b.cursor_key, [](unsigned char byte) { return byte == 0; }))
        return bare(Status::failed, to_token(Fault::internal_error)); // a key nobody set would sign any token
    std::optional<VolumeCursor> outer;
    if (!req.cursor.empty()) {
        outer = decode_volume_cursor(req.cursor, qh, b.cursor_key);
        if (!outer || outer->inner.sequence >= kMaxSlices)
            return bare(Status::invalid, to_token(RequestError::bad_cursor));
    }
    if (!fsr::valid(b.limits))
        return bare(Status::failed, to_token(Fault::internal_error));
    const fsr::Cursor inner = outer ? outer->inner : fsr::Cursor{qh};
    trailer.sequence = inner.sequence;

    // 2. the slot: taken first, released by this call on every path
    bool expected = false;
    if (!b.slot.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return bare(Status::busy, to_token(Fault::busy));
    const driver_detail::LowerOnExit slot_guard{b.slot};

    // 3. workers that have returned are forgotten; two still blocked in volumes mean no room for a third
    b.state.drop_finished();
    if (b.state.abandoned_full())
        return bare(Status::busy, to_token(Fault::busy));

    // The rows of a slice that ran: matches, the coverage block, the cursor, the trailer.
    SliceCounters counters;
    counters.slices = 1;
    const auto conclude = [&](const fsr::CoverageEnvelope& env, std::vector<std::string> match_rows, Status status,
                              std::string reason, std::string cursor, std::size_t links_skipped) {
        out.rows = std::move(match_rows);
        for (auto& row : fsr::format_coverage_rows(env))
            out.rows.push_back(std::move(row));
        if (!cursor.empty())
            out.rows.push_back(format_cursor_row(cursor));
        trailer.status = status;
        trailer.reason = reason;
        trailer.links_skipped = links_skipped;
        out.rows.push_back(format_search_row(trailer));
        out.status = status;
        out.reason = std::move(reason);
        out.cursor = std::move(cursor);
        if (status == Status::failed)
            counters.failed = 1;
        counters.gaps = env.gaps.size() + env.gaps_dropped;
        out.counters = counters;
        return out;
    };

    // 4. the mount table, the plan, the cursor against the plan
    const std::uint32_t carried = outer ? outer->volumes_dropped : 0;
    const auto table = b.read_mounts ? b.read_mounts(req.query.root) : std::nullopt;
    // The stop flag is set: the slice ends cancelled, whether or not the read also failed.
    if (b.stop_requested && b.stop_requested())
        return conclude(seed_envelope(inner, VolumePlan{}, carried), {}, Status::failed,
                        fsr::to_token(fsr::Reason::cancelled), {}, 0);
    if (!table || table->malformed > 0)
        return conclude(seed_envelope(inner, VolumePlan{}, carried), {}, Status::failed,
                        fsr::to_token(fsr::Reason::mount_table_unreadable), {}, 0);
    yuzu::shared::OverlayJudgeBudget budget{.stop = b.stop_requested};
    const VolumePlan plan = build_plan(*table, req.query.root, b.os, budget);
    if (!plan.valid) {
        const bool stopped = b.stop_requested && b.stop_requested();
        out.plan_budget_cut = budget.cut && !stopped;
        return conclude(seed_envelope(inner, plan, carried), {}, Status::failed,
                        fsr::to_token(stopped ? fsr::Reason::cancelled : fsr::Reason::mount_table_unreadable), {}, 0);
    }
    const bool emit_refused = !outer || outer->refused_hash != plan.refused_hash;
    fsr::CoverageEnvelope env = seed_envelope(inner, plan, carried);
    const auto add_refused_rows = [&] {
        if (emit_refused)
            for (const auto& r : plan.refused)
                env.volumes.push_back(driver_detail::refused_row(r));
    };
    if (outer && outer->units_hash != plan.units_hash) {
        // the same mounts under the other source (a facts read that did not answer this time, an agent no longer
        // elevated) is retryable with the same cursor; any other difference is a changed mount table, terminal
        const auto why = outer->units_hash == plan.other_source_hash ? fsr::Reason::source_changed
                                                                       : fsr::Reason::mount_table_changed;
        // a mount that is refused now (a volume that stopped answering) is named beside the reason the search ends
        add_refused_rows();
        return conclude(env, {}, Status::failed, fsr::to_token(why), {}, 0);
    }
    const std::vector<const Unit*> tree_list = trees(plan); // what the cursor index counts
    if (outer && outer->index >= tree_list.size())
        return bare(Status::invalid, to_token(RequestError::bad_cursor));

    const std::size_t index = outer ? outer->index : 0;
    const std::size_t refused_counted = emit_refused ? plan.refused.size() : 0;

    // Nothing to walk: every mount in scope was refused (or none could be planned). Never complete.
    if (tree_list.empty()) {
        add_refused_rows();
        return conclude(env, {}, Status::ok, fsr::to_token(fsr::Reason::none), {}, 0);
    }
    const Unit& unit = *tree_list[index];
    out.source = unit.source;
    const bool last_unit = index + 1 >= tree_list.size();
    const Lineage lineage{qh, inner.sequence, inner.generation};

    fsr::VolumeCoverage vol;
    vol.mount_point = unit.mount_point;
    vol.fstype = unit.fstype;
    vol.extents = fsr::Extents::collected;
    // The unit's own row, then the refused rows: the one place both are emitted, so no path forgets them.
    const auto emit_vol = [&] {
        env.volumes.push_back(vol);
        add_refused_rows();
    };

    // The cursor that follows this slice: the token, or no value when the search finished (a finished search
    // has no cursor), or the reason it ends here. `rest` is set by an end that is final for the search (here
    // max_slices; stalled and unstable below): the reason the units after this one are named with. A
    // retryable end, cancelled, mount_table_changed and cursor_refused leave it empty. `gap_delta` is what
    // the running count grows by.
    struct CursorEnd {
        std::string why;
        std::optional<fsr::Reason> rest = std::nullopt;
    };
    using NextCursor = std::expected<std::optional<std::string>, CursorEnd>;
    const auto next_cursor_for = [&](bool unit_done, const fsr::Position& position, bool restarted,
                                     std::size_t gap_delta) -> NextCursor {
        if (unit_done && last_unit)
            return std::nullopt;
        const fsr::Cursor next_inner = fsr::next_cursor(inner, unit_done ? fsr::Position{} : position,
                                                        unit_done ? false : restarted, gap_delta);
        if (next_inner.sequence >= kMaxSlices)
            return std::unexpected(CursorEnd{fsr::to_token(fsr::Reason::max_slices), fsr::Reason::max_slices});
        const auto dropped = static_cast<std::uint32_t>(env.volumes_dropped);
        const VolumeCursor next{unit_done ? index + 1 : index, plan.units_hash, plan.refused_hash, next_inner,
                                dropped};
        const VolumeCursor prev{index, plan.units_hash, plan.refused_hash, inner, carried};
        if (!volume_advances(prev, next))
            return std::unexpected(CursorEnd{to_token(Fault::cursor_refused)});
        std::string token = encode_volume_cursor(next, b.cursor_key);
        if (token.empty()) // a non-complete stop must never read as "finished"
            return std::unexpected(CursorEnd{to_token(Fault::internal_error)});
        return token;
    };
    // The units after this one when the search ends for good before reaching them (max_slices, stalled,
    // unstable): said, never silent, each with the reason on the `search` row. An end whose previous cursor
    // stands, a cancel, a changed mount table and a refused cursor do not call it.
    const auto not_searched_rest = [&](std::size_t from, fsr::Reason why) {
        for (std::size_t i = from; i < tree_list.size(); ++i) {
            fsr::VolumeCoverage v;
            v.mount_point = tree_list[i]->mount_point;
            v.fstype = tree_list[i]->fstype;
            v.state = fsr::VolumeState::not_searched;
            v.reason = why;
            env.volumes.push_back(std::move(v));
        }
    };

    // 5. the current volume is stalled: say so, count one gap, move on without walking
    if (b.state.is_stalled(unit.key())) {
        vol.state = fsr::VolumeState::partial;
        vol.reason = fsr::Reason::stalled;
        emit_vol();
        counters.stalled = 1;
        const NextCursor next = next_cursor_for(true, {}, false, 1 + refused_counted);
        if (!next) {
            if (next.error().rest)
                not_searched_rest(index + 1, *next.error().rest);
            return conclude(env, {}, Status::failed, next.error().why, {}, 0);
        }
        env.has_cursor = next->has_value();
        return conclude(env, {}, Status::ok, fsr::to_token(fsr::Reason::stalled), next->value_or(std::string{}), 0);
    }

    // 6. the unit's slice on a worker, bounded
    const DoneFlag done = make_done_flag();
    const auto given_up = std::make_shared<std::atomic<bool>>(false);
    WorkInput work{.make_leg = b.make_leg,
                   .make_ntfs_ops = b.make_ntfs_ops,
                   .unit = unit,
                   .read_user_roots = b.read_user_roots,
                   .make_load_reader = b.make_load_reader,
                   .load_latched = b.state.load_latched(),
                   .pattern = req.query.pattern,
                   .kinds = req.query.kinds,
                   .version = req.query.version,
                   .product = req.query.product,
                   .sha256 = req.query.sha256,
                   .make_reserved_check = b.make_reserved_check,
                   .search_root = req.query.root,
                   .walk_root = unit.walk_root,
                   .resume = inner.position,
                   .walk = walk_limits_for(b.limits, req.query.max_depth),
                   .limits = b.limits,
                   .now = b.now,
                   .sleep = b.sleep,
                   .stop = b.stop_requested,
                   .check_root = !outer && req.query.root != fsr::kAllVolumesRoot, // each unit's own walk opens its root
                   .os = b.os,
                   .done = done,
                   .given_up = given_up};
    // The load check's measuring window runs before the slice's deadline starts: it is not taken out of the grace.
    const std::chrono::milliseconds window =
        b.make_load_reader ? b.limits.load.precheck_window : std::chrono::milliseconds{0};
    // Nor is the header read a filtered slice can still make after the load reading in flight at its deadline.
    const std::chrono::milliseconds header_read =
        req.query.has_filter() ? b.header_read_limit : std::chrono::milliseconds{0};
    // Nor is the digest of the file the walk is on at its deadline.
    const std::chrono::milliseconds digest = req.query.sha256.empty() ? std::chrono::milliseconds{0} : b.digest_limit;
    RunOutcome<WorkResult> ran = b.run_bounded(b.limits.slice + window + header_read + digest + kSliceGrace,
                                               [work = std::move(work)]() { return driver_detail::run_unit(work); });

    // A slice that returned no result (refused a worker, timed out, threw) is a non-advancing attempt on
    // its cursor, counted per lineage: the third in a row ends the search stalled. Its volume row reads
    // partial/stalled in all three cases: that is the one token for "no result", and the attempt did not
    // advance. Only a timed-out slice leaves a worker behind: it is added to the abandoned list (below), which
    // is what makes later slices skip the volume.
    const auto no_result = [&](Fault fault) {
        const fsr::GovernorState gov =
            fsr::record_failed_slice(b.state.carried(lineage), b.limits, inner.generation);
        b.state.store(lineage, gov);
        vol.state = fsr::VolumeState::partial;
        vol.reason = fsr::Reason::stalled;
        emit_vol();
        std::string reason = to_token(fault);
        if (gov.health != fsr::Health::ok) { // not retryable: the search ends here, so name what it never reached
            const bool stalled = gov.health == fsr::Health::stalled;
            const fsr::Reason why = stalled ? fsr::Reason::stalled : fsr::Reason::unstable;
            (stalled ? counters.stalled : counters.unstable) = 1;
            reason = fsr::to_token(why);
            not_searched_rest(index + 1, why);
        }
        return conclude(env, {}, Status::failed, reason, {}, 0);
    };
    if (ran.status == RunStatus::rejected) {
        counters.rejected = 1;
        return no_result(Fault::rejected);
    }
    if (ran.status == RunStatus::timed_out) {
        counters.timed_out = 1;
        given_up->store(true);
        b.state.add_abandoned(unit.key(), done); // never blocks: the list had room when the slice began
        return no_result(Fault::timed_out);
    }
    if (!ran.value || ran.value->threw)
        return no_result(Fault::internal_error);
    WorkResult& w = *ran.value;

    // Every answer built from a worker's result carries what that worker checked.
    b.state.set_load_latched(w.load.latched);
    out.load = w.load;
    out.read_given_up = w.read_given_up;
    env.load_busy = fsr::load_signals_token(w.load.busy);
    env.load_unchecked = fsr::load_signals_token(w.load.unchecked);
    // Device busy: the trailer alone, no cursor, nothing recorded or counted, so the same cursor is retried.
    const auto device_busy = [&] { return bare(Status::busy, fsr::to_token(fsr::Reason::device_busy)); };
    if (w.load.refused)
        return device_busy();

    if (w.root_error)
        return bare(Status::invalid, to_token(*w.root_error));

    // 7. the slice's result
    fsw::OrderedResult& res = w.walk;
    for (auto& g : res.gaps)
        driver_detail::add_bounded_gap(env.gaps, env.gaps_dropped, std::move(g.path), g.cause);
    for (auto& g : w.gaps)
        driver_detail::add_bounded_gap(env.gaps, env.gaps_dropped, std::move(g.path), g.cause);
    env.gaps_dropped += res.gaps_dropped + w.gaps_dropped;
    vol.entries = res.stats.entries;
    if (unit.source == UnitSource::ntfs_enum)
        vol.source = std::string(kNtfsEnumSource); // the source ran
    const bool complete = res.stop == fsw::Stop::complete;
    const bool yielded = w.load.yielded && !complete; // the device stayed busy and the walk ended early
    out.load.yielded = yielded;                       // a walk that completed did not end early
    const std::size_t gap_delta = env.gaps.size() + env.gaps_dropped + refused_counted;

    if (w.cancelled) { // the agent is shutting down: nothing is carried, nothing is retried
        vol.state = fsr::VolumeState::partial;
        vol.reason = fsr::Reason::cancelled;
        emit_vol();
        return conclude(env, std::move(w.rows), Status::failed, fsr::to_token(fsr::Reason::cancelled), {},
                        res.stats.links_skipped);
    }

    // The NTFS source's final ends, whatever the load read. What was found before them stands.
    if (w.source_end == SourceEnd::volume_changed) // like a changed mount table: no volume row, no cursor
        return conclude(env, std::move(w.rows), Status::failed, fsr::to_token(fsr::Reason::mount_table_changed), {}, 0);
    if (w.source_end == SourceEnd::read_failed) { // never restarted and never skipped: the search ends
        vol.state = fsr::VolumeState::partial;
        vol.reason = fsr::Reason::ntfs_read_failed;
        emit_vol();
        not_searched_rest(index + 1, vol.reason);
        return conclude(env, std::move(w.rows), Status::failed, fsr::to_token(fsr::Reason::ntfs_read_failed), {}, 0);
    }

    // No progress while the device read busy is not a stall: our own slow-down cannot be told from a stuck cursor.
    if (w.load.busy != 0 && !complete && !res.advanced && !res.restarted)
        return device_busy();

    // A read that gave no answer with nothing advanced: an attempt with no result on this cursor. Its worker
    // returned, so no volume is recorded as blocked.
    if (w.source_end == SourceEnd::read_pending)
        return no_result(Fault::no_progress);

    fsr::GovernorState gov = fsr::record_slice(b.state.carried(lineage), b.limits, res.advanced, res.restarted,
                                               inner.generation);
    b.state.store(lineage, gov);
    if (!complete && !yielded)
        counters.budget_stops = 1;

    if (complete) {
        vol.state = fsr::VolumeState::complete;
        vol.reason = fsr::Reason::none;
    } else {
        vol.state = fsr::VolumeState::partial;
        vol.reason = reason_for(res.stop, gov.health);
        if (yielded && gov.health == fsr::Health::ok)
            vol.reason = fsr::Reason::device_busy;
    }

    NextCursor next = std::unexpected(CursorEnd{to_token(Fault::internal_error)});
    if (!complete && gov.health != fsr::Health::ok) { // stalled or unstable: final
        counters.stalled = gov.health == fsr::Health::stalled ? 1 : 0;
        counters.unstable = gov.health == fsr::Health::unstable ? 1 : 0;
        next = std::unexpected(CursorEnd{fsr::to_token(vol.reason), vol.reason}); // stalled or unstable
    } else if (!complete && !res.advanced && !res.restarted) { // no progress: retry this cursor
        next = std::unexpected(CursorEnd{to_token(Fault::no_progress)});
    } else {
        next = next_cursor_for(complete, res.position, res.restarted, gap_delta);
        if (!next && next.error().rest && !complete)
            vol.reason = *next.error().rest; // this unit was cut by the slice maximum
    }

    emit_vol();
    if (!next) {
        if (next.error().rest)
            not_searched_rest(index + 1, *next.error().rest);
        return conclude(env, std::move(w.rows), Status::failed, next.error().why, {}, res.stats.links_skipped);
    }
    env.has_cursor = next->has_value();
    return conclude(env, std::move(w.rows), Status::ok, fsr::to_token(vol.reason), next->value_or(std::string{}),
                    res.stats.links_skipped);
}

} // namespace yuzu::file_search
