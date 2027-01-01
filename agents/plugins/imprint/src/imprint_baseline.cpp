#include "imprint_baseline.hpp"

#include "imprint_find.hpp"

#include <file_search_cursor.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <expected>
#include <map>
#include <optional>
#include <span>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace yuzu::imprint {

namespace fsw = yuzu::shared::fs_walk;
namespace fsr = yuzu::shared::file_search;

namespace {

/// `dir` (the walker's path of a directory) below the volume's mount, '/'-separated, "" for the root.
std::string relative_dir(const std::string& dir, const std::string& mount) {
    if (dir.size() <= mount.size())
        return {};
    return dir.substr(mount.size() + (mount.back() == '/' ? 0 : 1));
}

/// A name a listing lacks, with the directory it is stored under.
struct Removal {
    std::string dir;
    AbsentName name;
};

/// The coverage notes of one write, one row per scope, kind and reason.
struct Notes {
    std::vector<CoverageNote> rows;
    std::map<std::tuple<std::string, int, std::string>, std::size_t> noted; // (scope, kind, reason) -> index
    void add(std::string scope, CoverageKind kind, std::string reason, int64_t entries) {
        const auto [it, added] = noted.try_emplace({scope, static_cast<int>(kind), reason}, rows.size());
        if (added)
            rows.push_back({std::move(scope), kind, std::move(reason), entries});
    }
};

/// What a walk of one directory of a volume is asked for.
struct WalkFrom {
    const std::string& root;
    const fsr::Position& resume;
    std::size_t max_depth;
    bool building; ///< each stamp also reads the file's tag
    const fsr::Position* walking{nullptr}; ///< a walk in hand beside this listing, at this position
    bool alone{false}; ///< the directory is listed alone: what is below it is not asked for, and no gap says so
    CountedThrough* counts_to{nullptr}; ///< a change listing: how far it counts each directory; null counts all
    bool skip_held{false};              ///< a change listing: a name its batch already holds is not answered again
};

/// What one walk collected: what a caller stores in one transaction, and how the walk ended.
struct WalkedRows {
    Notes notes;                     ///< the caller's own, then what the walk skipped
    std::vector<std::string> recount; ///< scopes listed again from their start: this pass's counts for them restart
    /// Single directories listed from their start, and unentered cloud ones: this pass's counts for each are replaced.
    std::vector<std::string> listed;
    std::vector<EnumeratedFile> entries;
    std::map<std::string, int64_t> unreadable;   ///< per directory
    std::map<std::string, int64_t> placeholders; ///< cloud files per directory
    std::vector<Removal> removals;
    fsw::OrderedResult walked;
    std::uint64_t root_dev{0}; ///< the device the walk's root listing named (0: not listed)
    Unanswered missed{Unanswered::none};
    std::string seek;    ///< a directory of the root to look for
    bool sought{false};  ///< the walk saw it
    bool removals_unread{false};
    bool refused{false}; ///< the filesystem scope could not be set: nothing was read
};

/// Another volume came to the drive letter after the sync listed it as `dev` (0 on either side: not listed).
bool another_volume(const WalkedRows& rows, std::uint64_t dev) {
    return rows.root_dev != 0 && dev != 0 && rows.root_dev != dev;
}

std::size_t slice_entries(const StepCtx& ctx) {
    return ctx.boundary.slice_entries != 0 ? ctx.boundary.slice_entries : kSliceEntries;
}
int64_t purge_batch_rows(const StepCtx& ctx) {
    return ctx.boundary.purge_batch_rows != 0 ? ctx.boundary.purge_batch_rows : kPurgeBatchRows;
}
/// A walk that lacks more stored names than one batch ends: those are removed and the range is listed again.
bool over_batch(const StepCtx& ctx, const WalkedRows& rows) {
    return rows.removals.size() > static_cast<std::size_t>(purge_batch_rows(ctx));
}

std::vector<AbsentName> absent_names(const WalkedRows& rows) {
    std::vector<AbsentName> names;
    names.reserve(rows.removals.size());
    for (const auto& r : rows.removals)
        names.push_back(r.name);
    return names;
}

/// The rows that count the entries of a directory a walk could not take.
void note_counts(WalkedRows& rows) {
    for (const auto& [dir, count] : rows.unreadable)
        if (count > 0)
            rows.notes.add(dir, CoverageKind::failed, std::string{kReasonEntryUnreadable}, count);
    for (const auto& [dir, count] : rows.placeholders)
        if (count > 0)
            rows.notes.add(dir, CoverageKind::excluded, std::string{kReasonPlaceholder}, count);
}

bool at_or_under(const std::string& path, const std::string& scope) {
    return path == scope || (path.size() > scope.size() && path.starts_with(scope) &&
                             (scope.ends_with('/') || path[scope.size()] == '/'));
}

/// The name through which a walk at `at` has counted the directory `rel` below its root; nullopt when the walk is not
/// inside it. A listing beside that walk counts no name after it: the walk counts those.
std::optional<std::string_view> counted_through(const fsr::Position& at, std::string_view rel) {
    std::size_t level = 0;
    for (std::size_t from = 0; from < rel.size(); ++level) {
        const std::size_t cut = std::min(rel.find('/', from), rel.size());
        if (level >= at.dirs.size() || at.dirs[level].name != rel.substr(from, cut - from))
            return std::nullopt;
        from = cut + 1;
    }
    return level < at.dirs.size() ? std::string_view{at.dirs[level].name} : std::string_view{at.after};
}

/// The walk stored its own counts from the start of each directory in `listed`, and of each in `recount` with what is
/// under it, as the store replaces them: a change listing partway through one of those counts no more of it.
void walk_counts_on(NotifyState& state, std::span<const std::string> recount, std::span<const std::string> listed) {
    for (NotifyListing& listing : state.pending)
        for (auto& [dir, to] : listing.counts_to)
            if (std::ranges::find(listed, dir) != listed.end() ||
                std::ranges::any_of(recount, [&](const std::string& scope) { return at_or_under(dir, scope); }))
                to = std::string{};
}

/// A listing's row for what it could not enter. A cloud directory's row is a count, so it is replaced, not added to.
void note_gap(WalkedRows& rows, const std::string& path, fsr::GapCause cause) {
    const GapCoverage c = coverage_of(cause);
    if (std::string_view{c.reason} == kReasonPlaceholder)
        rows.listed.push_back(path);
    rows.notes.add(path, c.kind, c.reason, 1);
}

/// The rows for what a walk could not take: its gaps, those it dropped, a replaced directory and the entry counts.
void note_walked(WalkedRows& rows, const std::string& mount) {
    for (const auto& gap : rows.walked.gaps)
        note_gap(rows, gap.path, gap.cause);
    if (rows.walked.gaps_dropped > 0)
        rows.notes.add(mount, CoverageKind::gap, std::string{kReasonGapsDropped},
                       static_cast<int64_t>(rows.walked.gaps_dropped));
    if (rows.walked.restarted)
        rows.notes.add(mount, CoverageKind::gap, std::string{kReasonDirectoryReplaced}, 0);
    note_counts(rows);
}

/// The one walk of a volume's directories: the files stamped, what the listing skipped and the stored names it lacks.
void walk_rows(const StepCtx& ctx, int64_t volume_id, const ImprintUnit& unit, const ExclusionPolicy& policy,
               fsr::SliceGovernor& governor, const WalkFrom& from, WalkedRows& out) {
    const UnitFs fs = ctx.boundary.open_unit(unit, UnitTags{ctx.tag_key, from.building && ctx.tag_key != nullptr});
    bool time_listings = from.resume.dirs.empty() && from.resume.after.empty();
    fsw::FsOps ops = paced(
        excluding(fs.ops, policy,
                  [&](std::string_view scope, std::string_view reason) {
                      out.notes.add(std::string{scope}, CoverageKind::excluded, std::string{reason}, 1);
                  }),
        governor, ctx.boundary.now, time_listings);
    if (ops.list_page)
        ops.list_page = [page = std::move(ops.list_page), &from, &out, &unit](const std::string& dir,
                                                                             const fsw::ListFloor& floor,
                                                                             std::size_t cap,
                                                                             const std::function<bool()>& stop) {
            // A first page replaces the directory's counts, so how far this listing counts them is fixed here, by
            // where the walk stands now: a walk that moves on while the listing is cut counts the rest itself.
            if (from.counts_to && floor.name.empty()) {
                std::optional<std::string> to;
                if (from.walking)
                    if (const auto through = counted_through(*from.walking, relative_dir(dir, unit.walk_root)))
                        to.emplace(*through);
                from.counts_to->insert_or_assign(dir, std::move(to));
            }
            fsw::ListResult listing = page(dir, floor, cap, stop);
            if (dir == from.root && !listing.error)
                out.root_dev = listing.dev;
            return listing;
        };

    std::unordered_set<std::string> seen_dirs;
    int64_t cost = 0;
    const auto charge = [&](const std::string& rel_dir, const std::string& name) {
        cost += 512 + 2 * static_cast<int64_t>(name.size());
        for (std::size_t at = 0; at < rel_dir.size();) {
            const std::size_t cut = std::min(rel_dir.find('/', at), rel_dir.size());
            if (seen_dirs.insert(rel_dir.substr(0, cut)).second)
                cost += 256 + 2 * static_cast<int64_t>(cut - at);
            at = cut + 1;
        }
    };
    const fsw::OrderedVisit visit = [&](const std::string& dir, const fsw::DirEntry& e, std::uint64_t) {
        governor.pace();
        time_listings = true;
        if (e.type != fsw::DirEntry::Type::file) {
            out.sought = out.sought || (dir == from.root && e.name == out.seek);
            return false;
        }
        const StampAnswer answer = fs.stamp(dir, e);
        const std::string rel = relative_dir(dir, unit.mount_path);
        EnumeratedFile file{rel, e.name, {}, {}};
        const auto counted = [&] {
            if (!from.counts_to)
                return true;
            const auto to = from.counts_to->find(dir);
            return to == from.counts_to->end() || !to->second || e.name <= *to->second;
        };
        if (answer.kind == StampAnswer::Kind::stamped && answer.stamp.id != 0) {
            file.file = file_info_of(volume_id, answer.stamp);
            file.file.lead = answer.lead; // a verified tag's digest: a lead for the hash, never a digest
        } else if (answer.kind == StampAnswer::Kind::placeholder && e.file_id != 0) {
            file.file.volume_id = volume_id;
            file.file.file_id = file_id_of(e.file_id);
            file.skipped_reason = std::string{kReasonPlaceholder};
            out.placeholders[dir] += counted() ? 1 : 0;
        } else if (answer.kind == StampAnswer::Kind::link) {
            return false; // a link is never an entry of the index, as when the listing typed it so
        } else {
            out.unreadable[dir] += counted() ? 1 : 0;
            return false;
        }
        charge(rel, e.name);
        out.entries.push_back(std::move(file));
        return true;
    };
    const auto unanswered = [&fs] { return fs.unanswered ? fs.unanswered() : Unanswered::none; };
    // The stored names each accepted directory page lacks. A cut page asks only through its last completed
    // name; a directory that begins again drops what the slice collected at or under it. One past a batch
    // ends the slice: that batch is removed and the same range is listed again.
    fsw::OrderedPageHooks page_hooks;
    page_hooks.before = [&](const std::string& dir, bool begins_again) {
        if (!begins_again)
            return;
        out.recount.push_back(dir);
        std::erase_if(out.unreadable, [&](const auto& kv) { return at_or_under(kv.first, dir); });
        std::erase_if(out.placeholders, [&](const auto& kv) { return at_or_under(kv.first, dir); });
        const std::string rel = relative_dir(dir, unit.mount_path);
        std::erase_if(out.removals, [&](const Removal& r) {
            return rel.empty() || r.dir == rel || (r.dir.size() > rel.size() && r.dir.starts_with(rel) && r.dir[rel.size()] == '/');
        });
    };
    page_hooks.after = [&](const fsw::OrderedPage& page) {
        if (page.floor.name.empty())
            out.listed.push_back(page.dir);
        if (from.counts_to && page.whole && page.last) // done with this directory
            from.counts_to->erase(page.dir);
        if (over_batch(ctx, out) || out.removals_unread)
            return;
        NameRange range{page.floor.name, page.floor.inclusive, std::nullopt};
        if (!page.whole)
            range.through = page.through;
        else if (!page.last)
            range.through = page.entries.empty() ? std::string{} : page.entries.back().name;
        if (range.through && range.through->empty())
            return; // nothing of the page was completed
        std::vector<ListedName> listed;
        listed.reserve(page.entries.size());
        for (const auto& e : page.entries)
            listed.push_back({e.name, e.gap || e.type == fsw::DirEntry::Type::file,
                              e.gap || e.type == fsw::DirEntry::Type::dir});
        const std::string rel = relative_dir(page.dir, unit.mount_path);
        auto absent =
            ctx.db.absent_in_range(volume_id, rel, range, listed,
                                   static_cast<std::size_t>(purge_batch_rows(ctx)), from.skip_held);
        if (!absent) {
            spdlog::warn("Imprint: the stored names of a directory could not be read: {}", absent.error());
            out.removals_unread = true;
            return;
        }
        for (auto& name : *absent)
            out.removals.push_back({rel, std::move(name)});
    };
    const std::function<bool()> rows_full = [&] {
        return ctx.stop() || unanswered() != Unanswered::none || governor.yield_due() ||
               cost >= kSliceBytes || over_batch(ctx, out);
    };

    fsw::WalkLimits limits;
    limits.paged_dirs = true;
    limits.max_depth = from.max_depth;
    limits.max_rows = slice_entries(ctx);
    limits.pass_deeper = from.alone;
    {
        const ScopeGuard hold = ctx.boundary.fs_scope();
        if (!hold) { // the shell could not make filesystem work safe (macOS: a walk could download a cloud file)
            // Logged here on purpose: agent core's refusal of the scope is silent, so this line is the one record
            // that nothing was read.
            spdlog::warn("Imprint: a walk was not started: the filesystem scope could not be set");
            note_stop(ctx, BaselineNote::fs_scope_unavailable);
            out.refused = true;
            return;
        }
        out.walked = fsw::walk_ordered(from.root, from.resume, limits, ops, governor.deadline(), visit,
                                       fsw::kMaxOrderedRetainedBytes, rows_full, &page_hooks);
    }
    out.missed = unanswered();
}

/// Why a capture of a volume's journal answered no position is logged when it changes.
void note_capture(const StepCtx& ctx, const ImprintUnit& unit, int64_t volume_id, const NotifyCapture& answer) {
    if (ctx.notify == nullptr || answer.kind == NotifyCapture::Kind::unanswered)
        return;
    NotifyState& state = (*ctx.notify)[unit.volume_key];
    if (answer.kind == NotifyCapture::Kind::unavailable && state.cause != answer.cause)
        spdlog::info("Imprint: change notifications of volume {} are not available: {}", volume_id, answer.cause);
    state.cause = answer.cause;
}

/// The position to read a stored volume's journal from, captured before the volume is walked; empty when there is none.
std::string capture_position(const StepCtx& ctx, const ImprintUnit& unit, int64_t volume_id) {
    if (!ctx.boundary.notify_capture)
        return {};
    NotifyCapture answer = ctx.boundary.notify_capture(unit);
    note_capture(ctx, unit, volume_id, answer);
    return std::move(answer.position);
}

} // namespace

SliceOutcome enumerate_slice(const StepCtx& ctx, int64_t volume_id, const ImprintUnit& unit,
                             const ExclusionPolicy& policy, fsr::SliceGovernor& governor, bool whole,
                             std::uint64_t dev, NotifyState& notify) {
    if (ctx.stop())
        return SliceOutcome::more;
    const auto stored = ctx.db.progress(volume_id);
    if (!stored || !*stored) {
        spdlog::warn("Imprint: the volume's walk position could not be read: {}",
                     stored ? "none stored" : stored.error());
        return SliceOutcome::store_error;
    }
    BaselineProgress next = **stored;
    if (next.policy != ctx.fence.policy)
        return SliceOutcome::stale; // the exclusion change has not been applied to this volume yet
    if (whole) {
        // Held whole by the operator's list: nothing is opened, listed or stamped, and the pass ends over an empty
        // walk, so the volume keeps its pass record and its reported state.
        next.phase = BaselinePhase::enumerated;
        next.walk_cursor.clear();
        next.stalls = 0;
        next.idle_slices = 0;
        const auto ended = ctx.db.apply_enumeration(ctx.fence, volume_id, {}, {}, next, ctx.now);
        if (!ended) {
            spdlog::warn("Imprint: the pass of a volume the list holds whole could not be ended: {}", ended.error());
            return SliceOutcome::store_error;
        }
        switch (*ended) {
        case EnumerationStore::stored:
            return SliceOutcome::finished;
        case EnumerationStore::stale:
            return SliceOutcome::stale;
        case EnumerationStore::no_space:
            return SliceOutcome::no_space;
        }
    }

    // The position to resume from. A token that does not decode restarts the volume from its root.
    fsr::Cursor previous;
    bool position_lost = false;
    if (!next.walk_cursor.empty()) {
        if (auto decoded = fsr::decode_cursor(next.walk_cursor, fsr::QueryHash{}))
            previous = std::move(*decoded);
        else
            position_lost = true;
    }

    WalkedRows rows;
    if (position_lost) {
        rows.notes.add(unit.mount_path, CoverageKind::gap, std::string{kReasonPositionLost}, 0);
        rows.recount.push_back(unit.walk_root);
    }

    // A volume still being built also reads each file's tag with its stamp: a lead for imprint.find, never a proof.
    const auto record = ctx.db.volume(volume_id);
    if (!record) {
        spdlog::warn("Imprint: the volume could not be read: {}", record.error());
        return SliceOutcome::store_error;
    }
    walk_rows(ctx, volume_id, unit, policy, governor,
              {unit.walk_root, previous.position, fsr::kMaxPositionDepth, record->state == VolumeState::building}, rows);
    if (rows.refused || rows.removals_unread)
        return SliceOutcome::store_error;
    if (another_volume(rows, dev)) { // before any write: the next sync reads the root again
        spdlog::warn("Imprint: another volume answered a walk; the slice was not stored");
        return SliceOutcome::stale;
    }
    const fsw::OrderedResult& walked = rows.walked;
    // A read that never started says nothing: nothing is recorded and the position stands. One past its deadline
    // is a deadline stall of this position, counted in `stalls`; at kMaxStalls the slice is kept, its gap with
    // it, so the walk moves past what does not answer. (A shutdown also ends a wait at TimedOut: no stall.) A
    // slice that answered and moved nothing is counted apart, in `idle_slices`, against the same limit, as is one
    // whose read never started; the third of those in a row is reported as a failed row on the volume.
    const Unanswered missed = rows.missed;
    const bool stalled = missed == Unanswered::timed_out && !ctx.stop();
    const bool never_started = missed == Unanswered::not_asked && !ctx.stop();
    if (missed != Unanswered::none) {
        if (!stalled || (*stored)->stalls + 1 < kMaxStalls) {
            spdlog::warn("Imprint: a read of a volume did not answer; the slice was not stored");
            if (stalled || never_started) {
                BaselineProgress held = **stored;
                std::vector<CoverageNote> reported;
                if (stalled)
                    ++held.stalls;
                else if (++held.idle_slices >= kMaxStalls)
                    reported.push_back({unit.mount_path, CoverageKind::failed, std::string{kReasonReadNotStarted}, 0});
                const auto counted = ctx.db.apply_enumeration(ctx.fence, volume_id, {}, reported, held, ctx.now);
                if (!counted) {
                    spdlog::warn("Imprint: a stalled slice could not be counted: {}", counted.error());
                    return SliceOutcome::store_error;
                }
                switch (*counted) {
                case EnumerationStore::stored:
                    break;
                case EnumerationStore::stale:
                    return SliceOutcome::stale;
                case EnumerationStore::no_space:
                    return SliceOutcome::no_space; // the count is not stored: it is no progress either
                }
            }
            return SliceOutcome::unanswered;
        }
    }

    if (over_batch(ctx, rows)) {
        // A batch of removals and nothing else: the position stands, so the next slice lists the same range
        // again and the removed rows are not found a second time. It is no stall.
        std::vector<AbsentName> batch = absent_names(rows);
        batch.resize(static_cast<std::size_t>(purge_batch_rows(ctx)));
        const auto removed = ctx.db.apply_enumeration(ctx.fence, volume_id, {}, {}, **stored, ctx.now, batch);
        if (!removed) {
            spdlog::warn("Imprint: removed names could not be stored: {}", removed.error());
            return SliceOutcome::store_error;
        }
        switch (*removed) {
        case EnumerationStore::stored:
            return SliceOutcome::removing;
        case EnumerationStore::stale:
            return SliceOutcome::stale;
        case EnumerationStore::no_space:
            return SliceOutcome::no_space;
        }
    }

    note_walked(rows, unit.mount_path);

    const bool ended_by_us = ctx.stop() || governor.yield_due();
    SliceOutcome outcome = SliceOutcome::more;
    if (walked.stop == fsw::Stop::complete) {
        next.phase = BaselinePhase::enumerated;
        next.walk_cursor.clear();
        next.stalls = 0;
        next.idle_slices = 0;
        outcome = SliceOutcome::finished;
    } else if (!walked.advanced && !walked.restarted && !position_lost) {
        if (!ended_by_us && ++(stalled ? next.stalls : next.idle_slices) >= kMaxStalls) {
            rows.notes.add(unit.mount_path, CoverageKind::gap, std::string{kReasonWalkStalled}, 0);
            next.phase = BaselinePhase::enumerated;
            outcome = SliceOutcome::stalled;
        }
    } else {
        const fsr::Cursor moved = fsr::next_cursor(previous, walked.position, walked.restarted || position_lost,
                                                   walked.gaps.size());
        next.walk_cursor = fsr::encode_cursor(moved);
        if (next.walk_cursor.empty()) {
            spdlog::warn("Imprint: a walk position could not be encoded; the slice was not stored");
            return SliceOutcome::store_error;
        }
        next.stalls = 0;
        next.idle_slices = 0;
    }
    if (outcome == SliceOutcome::more && governor.yield_due())
        outcome = SliceOutcome::yielded;

    const auto result = ctx.db.apply_enumeration(ctx.fence, volume_id, rows.entries, rows.notes.rows, next, ctx.now,
                                                 absent_names(rows), rows.recount, rows.listed);
    if (!result) {
        spdlog::warn("Imprint: a baseline slice could not be stored: {}", result.error());
        return SliceOutcome::store_error;
    }
    switch (*result) {
    case EnumerationStore::stored:
        walk_counts_on(notify, rows.recount, rows.listed);
        return outcome;
    case EnumerationStore::stale:
        return SliceOutcome::stale;
    case EnumerationStore::no_space:
        break;
    }
    // The page ceiling: nothing of the slice was kept and the position stands. A full store is not a walk that
    // cannot move, so it is no stall: the volume stays `enumerating` and the slice is tried again once room is
    // made, or at the next tick.
    spdlog::warn("Imprint: the store is full; the slice was not stored");
    return SliceOutcome::no_space;
}

namespace {

/// The volumes a digest pass has opened so far: each is opened once, however many of its files are hashed.
struct DigestVolume {
    const ImprintUnit* unit{nullptr};
    std::uint64_t dev{0};
    std::optional<UnitFs> fs;
};
using DigestVolumes = std::map<int64_t, DigestVolume>;

/// What one batch of per-file hashes keeps from file to file: ONE governor, asked before each file; when the batch
/// began; and the volumes it has opened.
struct DigestRun {
    fsr::GovernorLimits paced; ///< a batch can outlast a listing slice, and pace() does nothing past its deadline
    fsr::SliceGovernor governor;
    fsr::Clock::time_point begun;
    DigestVolumes volumes;

    DigestRun(const StepCtx& ctx, const fsr::GovernorLimits& limits, fsr::LoadTracker* load)
        : paced{[&limits] {
              auto l = limits;
              l.slice = fsr::kMaxSlice;
              return l;
          }()},
          governor{paced, {ctx.boundary.now, ctx.boundary.nap}, load}, begun{ctx.boundary.now()} {}

    /// Whether the batch may take another file: nothing when it may, else how it ends. A busy device, a stop or the
    /// batch's window ends it, and it is asked before a file is touched.
    [[nodiscard]] std::optional<BatchOutcome> admit(const StepCtx& ctx) {
        governor.pace();
        if (ctx.stop())
            return BatchOutcome::more;
        if (governor.yield_due())
            return BatchOutcome::yielded;
        if (ctx.boundary.now() - begun >= kDigestBatchWindow)
            return BatchOutcome::more;
        return std::nullopt;
    }
};

/// One pending file: judged, hashed when it still matches, and its result and the digest position stored in one fenced
/// transaction. Answers the batch's outcome when it ends here, and nothing when the next file is to be taken.
std::optional<BatchOutcome> digest_one(const StepCtx& ctx, const std::vector<SyncedUnit>& synced,
                                       const ExclusionPolicy& policy, DigestRun& run, const PendingFile& file,
                                       const DigestPosition& next, DigestOutcome* seen) {
    if (seen != nullptr)
        *seen = DigestOutcome{file.file_row, false, Verdict::Kind::interrupted, {}, {}};
    auto& volumes = run.volumes;
    auto at = volumes.find(file.volume_id);
    if (at == volumes.end()) {
        DigestVolume found;
        // A volume this step did not confirm (its root could not be read) is not hashed: the stored
        // identity was not compared with the volume ctx.now at that path.
        const auto unit = std::ranges::find(synced, file.volume_id, &SyncedUnit::volume_id);
        if (unit != synced.end()) {
            found.unit = unit->unit;
            found.dev = unit->dev;
            found.fs = ctx.boundary.open_unit(*unit->unit, UnitTags{ctx.tag_key, false});
        }
        at = volumes.emplace(file.volume_id, std::move(found)).first;
    }
    const std::string& path = file.path; // in the walk's own spelling: the volume's mount and the names under it

    HashAnswer answer;
    Verdict verdict{Verdict::Kind::pending, "volume_not_walked", {}};
    if (at->second.unit && policy.reason_for(path)) {
        verdict.reason = "excluded";
    } else if (at->second.unit) {
        std::optional<Verdict> early;
        {
            const ScopeGuard hold = ctx.boundary.fs_scope();
            if (!hold) { // logged here for the same reason as the walk's: agent core's refusal is silent
                spdlog::warn("Imprint: a hash was not started: the filesystem scope could not be set");
                note_stop(ctx, BaselineNote::fs_scope_unavailable);
                return BatchOutcome::yielded;
            }
            // The file is stamped first: what the stored row says must still hold before a byte is read.
            const std::size_t cut = path.rfind('/');
            fsw::DirEntry leaf;
            leaf.name = cut == std::string::npos ? path : path.substr(cut + 1);
            std::string dir = cut == std::string::npos ? std::string{} : path.substr(0, cut);
            if (dir.empty() || dir.back() == ':')
                dir += '/'; // a file at a volume's root
            early = judge_before_hash(file, at->second.fs->stamp(dir, leaf), at->second.dev);
            if (!early)
                answer = at->second.fs->hash(
                    path, paced_hash_deadline(static_cast<uint64_t>(file.size), run.paced));
        }
        verdict = early ? *early : classify(file, answer, at->second.dev);
    }
    if (seen != nullptr)
        *seen = DigestOutcome{file.file_row, true, verdict.kind, verdict.reason, answer.sha256};
    if (verdict.kind == Verdict::Kind::interrupted)
        return BatchOutcome::more; // nothing was hashed to the end: store nothing, keep the position
    if (verdict.kind == Verdict::Kind::busy)
        return BatchOutcome::yielded; // another read holds the volume's hash slot: the batch ends, no row is written

    // One fenced transaction: the result and the position. `true` is a stale ctx.fence.
    const auto stored = [&]() -> std::expected<bool, std::string> {
        const auto stale_of = [](const auto& r) -> std::expected<bool, std::string> {
            if (!r)
                return std::unexpected(r.error());
            return *r == FencedWrite::stale;
        };
        switch (verdict.kind) {
        case Verdict::Kind::hashed: {
            // The tag call after the hash: its closed state token, and whether it proved the volume takes tags.
            const TagRecord tag{std::string{answer.tag}, answer.tag == "written" || answer.tag == "kept"};
            const auto r = ctx.db.record_digest(ctx.fence, file.file_row, file.size, file.mtime_ns, answer.sha256,
                                            continuity_of(answer.before), tag, next, ctx.now);
            if (!r)
                return std::unexpected(r.error());
            return *r == DigestRecord::stale;
        }
        case Verdict::Kind::refresh:
            return stale_of(ctx.db.refresh_file(ctx.fence, file_info_of(file.volume_id, verdict.stamp), next));
        case Verdict::Kind::pending:
            return stale_of(ctx.db.set_hash_state(ctx.fence, file.file_row, DigestState::pending, verdict.reason, next));
        case Verdict::Kind::skipped:
            return stale_of(ctx.db.set_hash_state(ctx.fence, file.file_row, DigestState::skipped, verdict.reason, next));
        case Verdict::Kind::unreadable:
            return stale_of(ctx.db.set_hash_state(ctx.fence, file.file_row, DigestState::unreadable, verdict.reason, next));
        case Verdict::Kind::interrupted:
        case Verdict::Kind::busy:
            break;
        }
        return false;
    }();
    if (!stored) {
        spdlog::warn("Imprint: a digest result could not be stored: {}", stored.error());
        return BatchOutcome::store_error;
    }
    if (*stored)
        return BatchOutcome::stale;

    return std::nullopt;
}

/// Hashes `files` one after another under one governor, for at most kDigestBatchWindow: each file's result is stored
/// with the position `position_of` answers for it, and `done` is told of each file once it is. Answers the batch's
/// outcome when it ends before the files do, and nothing when every file was taken.
std::optional<BatchOutcome> digest_files(const StepCtx& ctx, const std::vector<SyncedUnit>& synced,
                                         const ExclusionPolicy& policy, const fsr::GovernorLimits& limits,
                                         fsr::LoadTracker* load, const std::vector<PendingFile>& files,
                                         const std::function<DigestPosition(const PendingFile&)>& position_of,
                                         const std::function<void(const PendingFile&)>& done,
                                         DigestOutcome* last = nullptr) {
    DigestRun run{ctx, limits, load};
    for (const PendingFile& file : files) {
        if (const auto stopped = run.admit(ctx))
            return stopped;
        if (const auto ended = digest_one(ctx, synced, policy, run, file, position_of(file), last))
            return ended;
        done(file);
    }
    return std::nullopt;
}

/// The tick's outcome for a batch that ended before its files did.
TickOutcome tick_of(BatchOutcome ended) {
    switch (ended) {
    case BatchOutcome::more:
    case BatchOutcome::stale:
        return TickOutcome::more;
    case BatchOutcome::yielded:
    case BatchOutcome::pass_done:
        return TickOutcome::idle;
    case BatchOutcome::store_error:
        return TickOutcome::store_error;
    }
    return TickOutcome::store_error;
}

/// One batch of a lookup's rows, read again, each through the same body as the pass. A file is re-armed (behind the
/// settings fence) just before its own hash, never ahead of it, so a batch cut short by a stop, a deadline or a busy
/// device leaves every file it did not reach holding the digest it was found under; only the file in flight can be
/// left waiting for a hash. What came of each is reported to the ticket. A row that does not hold the digest it was
/// found under, and is not waiting for a hash, is answered `mismatch` without a read. The digest position stays where
/// it was. The file the batch ended on stays waiting for a hash, so it is listed in `left` for the step's next free turn.
TickOutcome serve_rehash(const StepCtx& ctx, const std::vector<SyncedUnit>& synced, const ExclusionPolicy& policy,
                         const fsr::GovernorLimits& limits, fsr::LoadTracker* load, const LookupWork& work,
                         const std::vector<RehashRow>& todo, const DigestPosition& held,
                         std::vector<int64_t>& left) {
    std::vector<TicketRowResult> results;
    TickOutcome outcome = TickOutcome::more;
    DigestRun run{ctx, limits, load};
    DigestOutcome last;
    for (const RehashRow& row : todo) {
        if (run.admit(ctx))
            break;
        const auto armed = ctx.db.rearm_hashed(ctx.fence, row.file_row, row.digest);
        if (!armed) {
            spdlog::warn("Imprint: a file could not be re-armed for a lookup: {}", armed.error());
            outcome = TickOutcome::store_error;
            break;
        }
        if (*armed == Rearm::stale)
            break;
        // one already pending (re-armed by an earlier step) is read through
        const auto pending = ctx.db.pending_of_rows(std::span<const int64_t>{&row.file_row, 1});
        if (!pending) {
            spdlog::warn("Imprint: the file of a lookup could not be read: {}", pending.error());
            outcome = TickOutcome::store_error;
            break;
        }
        if (pending->empty()) {
            results.push_back({row.file_row, "mismatch"});
            continue;
        }
        if (const auto ended = digest_one(ctx, synced, policy, run, pending->front(), held, &last)) {
            if (left.size() < kRehashLeftMax && std::ranges::find(left, row.file_row) == left.end())
                left.push_back(row.file_row);
            // the turn the batch ended on is answered for too, unless it was cut before it was judged
            if (last.judged && last.kind == Verdict::Kind::busy)
                results.push_back({row.file_row, "busy"});
            else if (last.judged && last.kind == Verdict::Kind::interrupted)
                results.push_back({row.file_row, "interrupted"});
            else if (!last.judged && *ended == BatchOutcome::yielded)
                results.push_back({row.file_row, "scope_unavailable"});
            break;
        }
        results.push_back({row.file_row, rehash_token(last, row.digest)});
    }
    ctx.lookups->report(work.ticket, work.after_size, work.after_row, std::move(results));
    return outcome;
}

/// The head lookup ticket, when there is one: hashes a batch of the pending files of the sizes it names, past the
/// position it has reached, and finishes it when none are left. With tags on, the pending files whose tag leads to
/// a digest it asks for are hashed first, on a position of their own (a lead is a place to look, never a digest).
/// The digest position stays where it was, so a lookup never moves the pass. Answers the tick's outcome when this step is spent on the ticket, and nothing when
/// the step is free to go on with the baseline.
std::optional<TickOutcome> serve_lookup(const StepCtx& ctx, const std::vector<SyncedUnit>& synced,
                                        const ExclusionPolicy& policy, const fsr::GovernorLimits& limits,
                                        fsr::LoadTracker* load, bool tags_enabled, std::vector<int64_t>& left) {
    if (ctx.lookups == nullptr)
        return std::nullopt;
    const auto work = ctx.lookups->next();
    if (!work)
        return std::nullopt;
    const auto cursor = ctx.db.digest_cursor();
    if (!cursor) {
        spdlog::warn("Imprint: the digest position could not be read: {}", cursor.error());
        return TickOutcome::store_error;
    }
    const DigestPosition held{cursor->after_size, cursor->after_row};
    // The rows to read again come first: a batch of those the worker has not answered for.
    std::vector<RehashRow> todo;
    for (const RehashRow& row : work->rows) {
        if (todo.size() == static_cast<std::size_t>(kDigestBatchFiles))
            break;
        if (std::ranges::find(work->results, row.file_row, &TicketRowResult::file_row) == work->results.end())
            todo.push_back(row);
    }
    if (!todo.empty())
        return serve_rehash(ctx, synced, policy, limits, load, *work, todo, held, left);
    // Then the files a tag names as leading to an asked digest, to the end of that phase; the size phase after it
    // reads from its own position, which this phase never wrote.
    std::vector<PendingFile> leading;
    if (tags_enabled && !work->digests.empty()) {
        auto led = ctx.db.pending_of_leads(work->digests, work->after_lead_row, kDigestBatchFiles);
        if (!led) {
            spdlog::warn("Imprint: the pending files a lookup's tags lead to could not be read: {}", led.error());
            return TickOutcome::store_error;
        }
        leading = std::move(*led);
    }
    const bool lead_phase = !leading.empty();
    const auto pending = lead_phase
                             ? std::expected<std::vector<PendingFile>, std::string>{std::move(leading)}
                             : ctx.db.pending_of_sizes(work->sizes, work->after_size, work->after_row, kDigestBatchFiles);
    if (!pending) {
        spdlog::warn("Imprint: the pending files of a lookup could not be read: {}", pending.error());
        return TickOutcome::store_error;
    }
    if (pending->empty()) {
        ctx.lookups->finish(work->ticket);
        return std::nullopt;
    }
    const auto ended = digest_files(
        ctx, synced, policy, limits, load, *pending,
        [&](const PendingFile&) { return held; },
        [&](const PendingFile& file) {
            if (lead_phase)
                ctx.lookups->report_lead(work->ticket, file.file_row);
            else
                ctx.lookups->report(work->ticket, file.size, file.file_row, {});
        });
    if (!ended)
        return TickOutcome::more; // a batch of the ticket's files was taken; the next step reads on
    return tick_of(*ended);
}

/// The files a cut rehash batch left waiting, hashed at the step's next free turn: one read of which are still
/// pending (a row that is not is dropped), then the pass's own body for the rest under the held digest position. A
/// row leaves the list only once its result is stored, so one that was cut, found busy or refused as stale stays.
/// Answers the tick's outcome when this step is spent on the list, and nothing when it is free to go on. A drain that
/// yielded (the governor asked for room, the filesystem scope was refused or another read held the volume's hash
/// slot) is not the step's end: it holds back no other volume's walk, so the listed rows stay and the step goes on
/// to the walk and the pass.
std::optional<TickOutcome> drain_rehash_left(const StepCtx& ctx, const std::vector<SyncedUnit>& synced,
                                             const ExclusionPolicy& policy, const fsr::GovernorLimits& limits,
                                             fsr::LoadTracker* load, std::vector<int64_t>& left) {
    if (left.empty())
        return std::nullopt;
    const auto pending = ctx.db.pending_of_rows(left);
    if (!pending) {
        spdlog::warn("Imprint: the files a lookup left waiting could not be read: {}", pending.error());
        return TickOutcome::store_error;
    }
    std::erase_if(left, [&](int64_t row) {
        return std::ranges::find(*pending, row, &PendingFile::file_row) == pending->end();
    });
    if (pending->empty())
        return std::nullopt;
    const auto cursor = ctx.db.digest_cursor();
    if (!cursor) {
        spdlog::warn("Imprint: the digest position could not be read: {}", cursor.error());
        return TickOutcome::store_error;
    }
    const DigestPosition held{cursor->after_size, cursor->after_row};
    const auto ended = digest_files(
        ctx, synced, policy, limits, load, *pending, [&](const PendingFile&) { return held; },
        [&](const PendingFile& file) { std::erase(left, file.file_row); });
    if (ended == BatchOutcome::yielded)
        return std::nullopt;
    return ended ? tick_of(*ended) : TickOutcome::more;
}

} // namespace

BatchOutcome digest_batch(const StepCtx& ctx, const std::vector<SyncedUnit>& synced, const ExclusionPolicy& policy,
                          const fsr::GovernorLimits& limits, fsr::LoadTracker* load, bool& pass_began) {
    pass_began = false;
    if (ctx.stop())
        return BatchOutcome::more;
    const auto cursor = ctx.db.digest_cursor();
    if (!cursor) {
        spdlog::warn("Imprint: the digest position could not be read: {}", cursor.error());
        return BatchOutcome::store_error;
    }
    // A pass begins at the smallest pending file; its start is stamped once, however many batches it takes.
    if (cursor->after_size == 0 && cursor->after_row == 0 && cursor->pass_started_at <= cursor->pass_completed_at) {
        const auto began = ctx.db.mark_digest_pass(ctx.fence, DigestPass::started, ctx.now);
        if (!began) {
            spdlog::warn("Imprint: a digest pass could not be stamped: {}", began.error());
            return BatchOutcome::store_error;
        }
        if (*began == FencedWrite::stale)
            return BatchOutcome::stale;
        pass_began = true;
    }
    const auto pending = ctx.db.pending_batch(cursor->after_size, cursor->after_row, kDigestBatchFiles);
    if (!pending) {
        spdlog::warn("Imprint: the pending files could not be read: {}", pending.error());
        return BatchOutcome::store_error;
    }
    const auto finish_pass = [&] {
        const auto done = ctx.db.mark_digest_pass(ctx.fence, DigestPass::completed, ctx.now);
        if (!done) {
            spdlog::warn("Imprint: a digest pass could not be ended: {}", done.error());
            return BatchOutcome::store_error;
        }
        if (*done == FencedWrite::stale)
            return BatchOutcome::stale;
        // Files waiting for a hash never hold a state, so nothing waits on this pass for the states to read right;
        // each volume is settled from its facts and the device's verdict goes to the log once.
        const auto stored = ctx.db.volumes();
        if (!stored) {
            spdlog::warn("Imprint: the stored volumes could not be read after a digest pass: {}", stored.error());
            return BatchOutcome::store_error;
        }
        for (const VolumeRecord& volume : *stored) {
            const auto settled = ctx.db.settle_volume_state(ctx.fence, volume.volume_id, ctx.now);
            if (!settled) {
                spdlog::warn("Imprint: a volume's state could not be settled after a digest pass: {}", settled.error());
                return BatchOutcome::store_error;
            }
            if (!*settled)
                return BatchOutcome::stale;
        }
        if (const auto facts = ctx.db.device_facts())
            spdlog::info("Imprint: a digest pass ended; the index is {}", describe(verdict_of(*facts)));
        else
            spdlog::warn("Imprint: the verdict could not be read after a digest pass: {}", facts.error());
        return BatchOutcome::pass_done;
    };
    if (pending->empty())
        return finish_pass();

    if (const auto ended = digest_files(
            ctx, synced, policy, limits, load, *pending,
            [](const PendingFile& file) { return DigestPosition{file.size, file.file_row}; }, [](const PendingFile&) {}))
        return *ended;
    // Fewer files than the batch holds: the pass has run off the end of the pending files.
    if (static_cast<int64_t>(pending->size()) < kDigestBatchFiles)
        return finish_pass();
    return BatchOutcome::more;
}

SyncResult sync_volumes(const StepCtx& ctx, const ImprintPlan& plan, const std::vector<std::string>& excluded_dirs,
                        const FoldFn& fold) {
    SyncResult out;
    if (!plan.ok) {
        spdlog::warn("Imprint: the device's volumes could not be read; no volume was changed");
        return out;
    }
    const auto stored = ctx.db.volumes();
    if (!stored) {
        spdlog::warn("Imprint: the stored volumes could not be read: {}", stored.error());
        out.outcome = SyncOutcome::store_error;
        return out;
    }
    const auto failed = [&](const std::string& what) {
        spdlog::warn("Imprint: a volume could not be synced: {}", what);
        out.outcome = SyncOutcome::store_error;
        return out;
    };

    // Coverage rows the plan itself names, by the unit that holds them.
    std::map<std::string, std::vector<CoverageNote>> plan_notes;
    for (const auto& refusal : plan.refusals) {
        const auto parts = detail::components_of(refusal.scope);
        const ImprintUnit* holder = nullptr;
        std::size_t depth = 0;
        for (const auto& unit : plan.units) {
            const auto root = detail::components_of(unit.walk_root);
            if (detail::starts_with_components(parts, root, fold) && (holder == nullptr || root.size() >= depth)) {
                holder = &unit;
                depth = root.size();
            }
        }
        if (holder != nullptr)
            plan_notes[holder->volume_key].push_back({refusal.scope, CoverageKind::excluded, refusal.reason, 1});
    }
    if (plan.partial && !plan.units.empty())
        plan_notes[plan.units.front().volume_key].push_back(
            {plan.units.front().mount_path, CoverageKind::gap, std::string{kReasonPlanPartial}, 0});

    for (const ImprintUnit& unit : plan.units) {
        if (ctx.stop()) {
            out.outcome = SyncOutcome::more;
            return out;
        }
        const auto known = std::ranges::find(*stored, unit.volume_key, &VolumeRecord::volume_key);
        std::optional<BaselineProgress> held;
        if (known != stored->end()) {
            auto progress = ctx.db.progress(known->volume_id);
            if (!progress)
                return failed(progress.error());
            held = std::move(*progress);
        }
        // A unit the operator's list holds whole is decided from the plan alone: nothing of it is opened or
        // listed, so its identity is the one already stored.
        const bool whole = std::ranges::any_of(excluded_dirs, [&](const std::string& dir) {
            return scope_on(dir, unit.walk_root, unit.prune, fold).kind == ExclusionScope::Kind::whole_volume;
        });
        Continuity continuity = Continuity::same;
        std::uint64_t dev = 0;
        std::string identity = held ? held->volume_identity : std::string{};
        if (!whole) {
            fsw::ListResult root;
            {
                const UnitFs fs = ctx.boundary.open_unit(unit, UnitTags{ctx.tag_key, false}); // a listing only: no tag read
                const ScopeGuard hold = ctx.boundary.fs_scope();
                if (hold)
                    root = fs.ops.list(unit.walk_root, 1);
                else
                    note_stop(ctx, BaselineNote::fs_scope_unavailable);
                // A read that never started says nothing about the disk: nothing is written for the volume.
                if (!hold || (fs.unanswered && fs.unanswered() == Unanswered::not_asked))
                    continue;
            }
            continuity = volume_continuity(identity, root);
            if (continuity == Continuity::unknown) {
                spdlog::info("Imprint: the root of a volume could not be read; the volume was not walked");
                // The volume says so in its coverage, stored ctx.now if it was not stored yet. No walk position is
                // written, so the walk begins when the root answers; a stored position and its rows stand.
                VolumeSync unread;
                unread.volume_key = unit.volume_key;
                unread.mount_path = unit.mount_path;
                unread.fs_type = unit.fs_type;
                // What the plan itself says about the unit does not wait for its root to answer.
                unread.retract_plan_partial = !plan.partial;
                if (const auto noted = plan_notes.find(unit.volume_key); noted != plan_notes.end())
                    unread.notes = noted->second;
                unread.notes.push_back({unit.mount_path, CoverageKind::failed, std::string{kReasonRootUnreadable}, 0});
                const auto noted = ctx.db.apply_volume_sync(ctx.fence, unread, ctx.now);
                if (!noted)
                    return failed(noted.error());
                if (noted->stale) {
                    out.outcome = SyncOutcome::stale;
                    return out;
                }
                continue;
            }
            identity = volume_identity_of(root);
            dev = root.dev;
        }

        VolumeSync sync;
        sync.volume_key = unit.volume_key;
        sync.mount_path = unit.mount_path;
        sync.fs_type = unit.fs_type;
        sync.retract_plan_partial = !plan.partial;
        sync.retract_root_unreadable = true; // an unread root has left the loop above, and a list that covers it whole reads nothing
        if (const auto noted = plan_notes.find(unit.volume_key); noted != plan_notes.end())
            sync.notes = noted->second;

        if (whole)
            sync.notes.push_back({unit.mount_path, CoverageKind::excluded, std::string{kReasonOperator}, 1});

        bool restart = !held;
        if (continuity == Continuity::replaced) {
            // Another volume answers to this key: the new identity, the gap row and a mark on the old one's tree
            // are one write, and the removal runs from the step in bounded batches.
            if (known != stored->end()) {
                const auto root_row = ctx.db.root_dir(known->volume_id);
                if (!root_row)
                    return failed(root_row.error());
                if (*root_row)
                    sync.doomed.push_back(**root_row);
            }
            sync.notes.push_back({unit.mount_path, CoverageKind::gap, std::string{kReasonVolumeReplaced}, 0, true});
            sync.reset_tags = true;
            restart = true;
        }
        if (restart) {
            // The list's directories below this unit's root are standing rows from its first sync on.
            for (const std::string& dir : excluded_dirs) {
                if (!whole && scope_on(dir, unit.walk_root, unit.prune, fold).kind == ExclusionScope::Kind::below)
                    sync.notes.push_back({dir, CoverageKind::excluded, std::string{kReasonOperator}, 1});
            }
            sync.recount = true;
            BaselineProgress fresh;
            fresh.phase = whole ? BaselinePhase::enumerated : BaselinePhase::enumerating;
            fresh.policy = ctx.fence.policy;
            fresh.volume_identity = identity;
            sync.progress = std::move(fresh);
        } else if (whole && held && held->policy == ctx.fence.policy && held->phase != BaselinePhase::enumerated) {
            BaselineProgress covered = *held;
            covered.phase = BaselinePhase::enumerated;
            covered.walk_cursor.clear();
            sync.progress = std::move(covered);
        } else if (!whole && held && held->volume_identity.empty()) {
            // Held while the list covered it whole, so its identity was never read: the position stands.
            BaselineProgress learned = *held;
            learned.volume_identity = identity;
            sync.progress = std::move(learned);
        }
        // A walk that starts over reads the journal from here on: the position is taken before its first listing, in
        // the write that starts it. A volume held whole has none. So is one whose pass has listed nothing yet and holds
        // none: a list change began it, or the volume came back.
        const bool unlisted = held && held->phase == BaselinePhase::enumerating && held->walk_cursor.empty() &&
                              !known->notify_position_set;
        std::optional<NotifyCapture> captured;
        if (ctx.boundary.notify_capture && (restart || whole || unlisted)) {
            if (!whole)
                captured = ctx.boundary.notify_capture(unit);
            sync.notify_position = captured ? captured->position : std::string{};
        }
        const auto synced = ctx.db.apply_volume_sync(ctx.fence, sync, ctx.now);
        if (!synced)
            return failed(synced.error());
        if (synced->stale) {
            out.outcome = SyncOutcome::stale;
            return out;
        }
        if (captured)
            note_capture(ctx, unit, synced->volume_id, *captured); // a new volume has its id only now
        out.marked = out.marked || !sync.doomed.empty();
        out.units.push_back({&unit, synced->volume_id, dev, whole});
    }

    for (const auto& entry : plan.unsupported) {
        VolumeSync sync;
        sync.role = VolumeRole::unsupported;
        sync.volume_key = entry.volume_key;
        sync.mount_path = entry.mount_path;
        sync.fs_type = entry.fs_type;
        sync.notes.push_back({entry.mount_path,
                              entry.reason == kReasonNotFixed || entry.reason == kReasonOwnStore ? CoverageKind::excluded
                                                                                                 : CoverageKind::gap,
                              entry.reason, 1});
        const auto synced = ctx.db.apply_volume_sync(ctx.fence, sync, ctx.now);
        if (!synced)
            return failed(synced.error());
        if (synced->stale) {
            out.outcome = SyncOutcome::stale;
            return out;
        }
    }

    // A volume the plan does not name has gone only when the plan says it listed everything.
    if (plan.inventory_complete) {
        for (const VolumeRecord& volume : *stored) {
            const auto named = [&](const auto& list) { return std::ranges::any_of(list, [&](const auto& e) { return e.volume_key == volume.volume_key; }); };
            if (volume.state == VolumeState::detached || named(plan.units) || named(plan.unsupported))
                continue;
            VolumeSync sync;
            sync.role = VolumeRole::detached;
            sync.volume_key = volume.volume_key;
            const auto synced = ctx.db.apply_volume_sync(ctx.fence, sync, ctx.now);
            if (!synced)
                return failed(synced.error());
            if (synced->stale) {
                out.outcome = SyncOutcome::stale;
                return out;
            }
        }
    }
    out.outcome = SyncOutcome::synced;
    return out;
}

PolicyChange apply_policy_change(const StepCtx& ctx, const SyncedUnit& volume, const BaselineProgress& held,
                                 const std::vector<std::string>& excluded_dirs, const FoldFn& fold) {
    const ImprintUnit& unit = *volume.unit;
    const auto failed = [](const std::string& what) {
        spdlog::warn("Imprint: an exclusion change could not be applied: {}", what);
        return PolicyChange::store_error;
    };
    const auto root_row = ctx.db.root_dir(volume.volume_id);
    if (!root_row)
        return failed(root_row.error());

    // What each list entry covers on this volume. The purge is decided without the unit's prune list: rows
    // stored before a mount was nested below the walk root sit under that mount's path, and they go with the
    // entry. The coverage row follows the live plan, so a directory under a nested mount is reported by that
    // mount's own unit.
    bool whole = false;
    std::vector<std::vector<std::string>> below;
    std::vector<CoverageNote> notes;
    for (const std::string& dir : excluded_dirs) {
        const ExclusionScope held_rows = scope_on(dir, unit.walk_root, {}, fold);
        if (held_rows.kind == ExclusionScope::Kind::whole_volume)
            whole = true;
        else if (held_rows.kind == ExclusionScope::Kind::below)
            below.push_back(held_rows.components);
        if (scope_on(dir, unit.walk_root, unit.prune, fold).kind != ExclusionScope::Kind::none)
            notes.push_back({dir, CoverageKind::excluded, std::string{kReasonOperator}, 1});
    }

    // The stored directories to empty. An empty store resolves nothing.
    std::vector<int64_t> targets;
    if (*root_row && !whole) {
        for (const auto& components : below) {
            std::vector<int64_t> frontier{**root_row};
            for (const std::string& component : components) {
                std::vector<int64_t> next;
                for (const int64_t parent : frontier) {
                    std::string after;
                    for (;;) {
                        if (ctx.stop())
                            return PolicyChange::more;
                        const auto page = ctx.db.child_dirs_page(volume.volume_id, parent, after, kChildPage);
                        if (!page)
                            return failed(page.error());
                        for (const ChildDir& child : *page)
                            if (fold(child.name) == fold(component))
                                next.push_back(child.dir_row);
                        if (static_cast<int64_t>(page->size()) < kChildPage)
                            break;
                        after = page->back().name;
                    }
                }
                frontier = std::move(next);
            }
            targets.insert(targets.end(), frontier.begin(), frontier.end());
        }
    }
    if (*root_row && whole)
        targets.push_back(**root_row);
    BaselineProgress fresh;
    fresh.phase = whole ? BaselinePhase::enumerated : BaselinePhase::enumerating;
    fresh.policy = ctx.fence.policy;
    fresh.volume_identity = held.volume_identity;
    // The new list, its coverage rows and the marks on what it covers are ONE fenced write: whatever stops the
    // removal afterwards, a list put back differs from the stored one and the volume is walked again.
    const auto written = ctx.db.apply_exclusion_change(ctx.fence, volume.volume_id, fresh, notes, targets, ctx.now);
    if (!written)
        return failed(written.error());
    return *written == FencedWrite::stale ? PolicyChange::stale : PolicyChange::applied;
}

PolicyChange apply_policy_changes(const StepCtx& ctx, const ImprintPlan& plan,
                                  const std::vector<std::string>& excluded_dirs, const FoldFn& fold) {
    const auto stored = ctx.db.volumes();
    if (!stored) {
        spdlog::warn("Imprint: the stored volumes could not be read for an exclusion change: {}", stored.error());
        return PolicyChange::store_error;
    }
    for (const VolumeRecord& volume : *stored) {
        const auto held = ctx.db.progress(volume.volume_id);
        if (!held) {
            spdlog::warn("Imprint: a walk position could not be read for an exclusion change: {}", held.error());
            return PolicyChange::store_error;
        }
        if (!*held || (*held)->policy == ctx.fence.policy)
            continue;
        // The plan's unit supplies the mounts nested below it, which decide where a coverage row is reported;
        // the purge reaches everything below the walk root. A stored volume the plan does not name is taken
        // to span everything below its mount.
        const auto planned = std::ranges::find(plan.units, volume.volume_key, &ImprintUnit::volume_key);
        const ImprintUnit recorded{volume.volume_key, volume.mount_path, volume.fs_type, volume.mount_path, {}};
        const SyncedUnit target{planned != plan.units.end() ? &*planned : &recorded, volume.volume_id};
        if (const PolicyChange done = apply_policy_change(ctx, target, **held, excluded_dirs, fold);
            done != PolicyChange::applied)
            return done;
    }
    return PolicyChange::applied;
}

namespace {

/// What make_room_for did: an outcome when the step must end, and whether any batch was evicted.
struct RoomMade {
    std::optional<TickOutcome> ended;
    bool evicted{false};
};

/// Makes room while the store reads capped: up to kMaxBatchesPerTick batches, a stop read between them.
RoomMade make_room_for(const StepCtx& ctx) {
    RoomMade made;
    for (int batch = 0; batch < kMaxBatchesPerTick; ++batch) {
        if (ctx.stop()) {
            made.ended = TickOutcome::more;
            return made;
        }
        const auto room = ctx.db.make_room(ctx.fence, ctx.boundary.free_disk(), kBatchRows, ctx.now);
        if (!room) {
            spdlog::warn("Imprint: room could not be made: {}", room.error());
            made.ended = TickOutcome::store_error;
            return made;
        }
        if (*room == MakeRoom::stale) {
            made.ended = TickOutcome::more;
            return made;
        }
        if (*room != MakeRoom::evicted)
            break;
        made.evicted = true;
    }
    return made;
}

} // namespace

namespace {

/// Removes ONE batch of a doomed subtree, from the first stored volume that holds one. `applied`: none is left.
PolicyChange purge_doomed_batch(const StepCtx& ctx) {
    const auto stored = ctx.db.volumes();
    if (!stored) {
        spdlog::warn("Imprint: the stored volumes could not be read for a removal: {}", stored.error());
        return PolicyChange::store_error;
    }
    for (const VolumeRecord& volume : *stored) {
        if (ctx.stop())
            return PolicyChange::more;
        const auto step =
            ctx.db.purge_doomed(ctx.fence, volume.volume_id, purge_batch_rows(ctx), ctx.now);
        if (!step) {
            spdlog::warn("Imprint: a removal could not be applied: {}", step.error());
            return PolicyChange::store_error;
        }
        if (step->stale)
            return PolicyChange::stale;
        if (step->removed > 0 || !step->done)
            return PolicyChange::more; // one batch a step: the budget is enforced before the next
    }
    return PolicyChange::applied;
}

// ---- change notifications ---------------------------------------------------------------------

/// The walk's spelling of `dir`, a path below the volume root ('/'-separated, "" for the root).
std::string volume_path(const ImprintUnit& unit, std::string_view dir) {
    return dir.empty() ? unit.walk_root : fsw::walk_detail::join(unit.walk_root, std::string{dir});
}

/// Why the walk could not list `root` itself, when that is all it has to say.
const fsw::OrderedGap* unlisted_root(const fsw::OrderedResult& walked, const std::string& root) {
    using Cause = fsr::GapCause;
    if (walked.stop != fsw::Stop::complete || walked.stats.entries != 0)
        return nullptr;
    for (const auto& gap : walked.gaps)
        if (gap.path == root && (gap.cause == Cause::dir_unreadable || gap.cause == Cause::permission_denied ||
                                 gap.cause == Cause::dataless || gap.cause == Cause::other_device))
            return &gap;
    return nullptr;
}

/// How a volume's turn at its change journal ended: `busy` when more is at hand now; `unrecorded` when the store would
/// not take the row for lost records.
enum class Drained { idle, busy, stale, no_space, store_error, unrecorded };

/// Publishes the volumes whose lost change records are not stored yet.
void publish_losses(const StepState& state) {
    if (state.loss_cell == nullptr)
        return;
    std::vector<int64_t> volumes;
    for (const auto& [key, journal] : state.notify)
        if (journal.unrecorded)
            volumes.push_back(journal.unrecorded->volume_id);
    state.loss_cell->set(std::move(volumes));
}

/// Whether lost records may start a pass now: at most one a volume an interval.
bool gap_pass_allowed(const StepCtx& ctx, const NotifyState& state) {
    return !state.gap_pass_at || ctx.boundary.now() - *state.gap_pass_at >= kNotifyGapPassInterval;
}

/// The volume's change records were lost: its coverage says so, no position is kept, and the volume is walked again from
/// a fresh one. The pass waits (`pass_owed`) while a walk is in hand, which is not begun again (lost records can arrive
/// faster than a large volume is walked), and inside the interval of the last such pass.
Drained notify_gap(const StepCtx& ctx, const SyncedUnit& volume, const BaselineProgress& held, std::string_view cause,
                   NotifyState& state) {
    const auto lost = ctx.db.record_notify_gap(ctx.fence, volume.volume_id, volume.unit->mount_path, ctx.now);
    if (!lost) {
        spdlog::warn("Imprint: lost change records could not be recorded: {}", lost.error());
        state.unrecorded = UnrecordedLoss{volume.volume_id, cause};
        return Drained::unrecorded;
    }
    if (*lost == FencedWrite::stale)
        return Drained::stale;
    state.unrecorded.reset();
    spdlog::warn("Imprint: change records of volume {} were lost ({}); it is walked again", volume.volume_id, cause);
    state.pending.clear();
    state.in_hand = false; // the names the batch held are dropped before another is read
    state.stored.clear();
    state.stuck = 0;
    state.pass_owed = true;
    if (held.phase == BaselinePhase::enumerating || !gap_pass_allowed(ctx, state))
        return Drained::idle;
    const std::string position = capture_position(ctx, *volume.unit, volume.volume_id);
    const auto begun = ctx.db.begin_pass(ctx.fence, volume.volume_id, held.volume_identity, ctx.now, position);
    if (!begun) {
        spdlog::warn("Imprint: a pass after lost change records could not be started: {}", begun.error());
        return Drained::store_error;
    }
    if (*begun == FencedWrite::stale)
        return Drained::stale;
    state.gap_pass_at = ctx.boundary.now();
    state.pass_owed = false;
    return Drained::busy;
}

/// Whether an ended pass left a pass owed for lost records: it holds no position and the row is its own. The debt is
/// kept in memory (`pass_owed`); this reads it back after a restart.
std::expected<bool, std::string> gap_left_unserved(const StepCtx& ctx, const VolumeRecord& volume, int64_t pass) {
    if (volume.notify_position_set)
        return false;
    const auto rows = ctx.db.coverage(volume.volume_id);
    if (!rows)
        return std::unexpected(rows.error());
    return std::ranges::any_of(*rows, [pass](const CoverageRow& row) {
        return row.reason == kReasonNotifyGap && row.pass == pass;
    });
}

/// A drain step that ended unanswered or stalled. kNotifyStuckSteps of them in a row give the records up.
Drained notify_stuck(const StepCtx& ctx, const SyncedUnit& volume, const BaselineProgress& held, std::string_view cause,
                     NotifyState& state) {
    if (++state.stuck < kNotifyStuckSteps)
        return Drained::idle;
    return notify_gap(ctx, volume, held, cause, state);
}

/// One write of a change batch behind the fence: its rows and, when `write` names one, the position that covers them.
Drained store_batch(const StepCtx& ctx, int64_t volume_id, const WalkedRows& rows, std::span<const AbsentName> gone,
                    const BaselineProgress& held, const NotifyWrite& write, NotifyState& state) {
    const auto stored = ctx.db.apply_enumeration(ctx.fence, volume_id, rows.entries, rows.notes.rows, held, ctx.now,
                                                 gone, rows.recount, rows.listed, &write);
    if (!stored) {
        spdlog::warn("Imprint: a change batch could not be stored: {}", stored.error());
        return Drained::store_error;
    }
    switch (*stored) {
    case EnumerationStore::stale:
        return Drained::stale;
    case EnumerationStore::no_space:
        return Drained::no_space;
    case EnumerationStore::stored:
        break;
    }
    if (!write.position.empty()) {
        state.stored = state.ahead = write.position;
        state.persisted_at = ctx.boundary.now();
    }
    return Drained::idle;
}

/// Lists the directory the batch in hand names next, through the one walker, and stores what it found, holding the
/// names it lacks (drain_volume removes them once the whole batch is listed). `entries` is set when files were stored.
Drained list_pending(const StepCtx& ctx, const SyncedUnit& volume, const BaselineProgress& held,
                     const ExclusionPolicy& policy, fsr::SliceGovernor& governor, bool building, bool first,
                     NotifyState& state, bool& entries) {
    const ImprintUnit& unit = *volume.unit;
    NotifyListing& listing = state.pending.back();
    const auto id = static_cast<int64_t>(state.pending.size()) - 1; // its place in the batch, as held_names keys it
    if (listing.drop_held) {
        const auto dropped =
            ctx.db.drop_held(ctx.fence, volume.volume_id, purge_batch_rows(ctx), id);
        if (!dropped) {
            spdlog::warn("Imprint: held names could not be dropped: {}", dropped.error());
            return Drained::store_error;
        }
        if (dropped->stale)
            return Drained::stale;
        if (!dropped->done)
            return Drained::busy; // the rest goes before this listing is listed again
        listing.drop_held = false;
    }
    const std::string root = volume_path(unit, listing.scope.dir);
    const std::size_t depth =
        listing.scope.dir.empty() ? 0 : 1 + static_cast<std::size_t>(std::ranges::count(listing.scope.dir, '/'));
    if (policy.reason_for(root) || depth > fsr::kMaxPositionDepth) { // the list covers it, or no walk reaches it
        state.pending.pop_back();
        return Drained::busy;
    }
    const bool subtree = listing.scope.subtree;
    const bool from_start = listing.resume.dirs.empty() && listing.resume.after.empty();
    WalkedRows rows;
    if (from_start && subtree)
        rows.recount.push_back(root);
    rows.seek = listing.child;
    std::optional<fsr::Cursor> walking; // an unfinished walk counts past its own position
    if (held.phase == BaselinePhase::enumerating && !held.walk_cursor.empty())
        if (auto decoded = fsr::decode_cursor(held.walk_cursor, fsr::QueryHash{}))
            walking = std::move(*decoded);
    CountedThrough counts_to = listing.counts_to; // kept only once this call's counts are stored
    walk_rows(ctx, volume.volume_id, unit, policy, governor,
              {root, listing.resume, subtree ? fsr::kMaxPositionDepth - depth : 0, building,
               walking ? &walking->position : nullptr, !subtree, &counts_to, true},
              rows);
    if (rows.refused || rows.removals_unread)
        return Drained::store_error;
    if (rows.missed != Unanswered::none) // nothing is stored; the listing is tried again
        return ctx.stop() ? Drained::busy : notify_stuck(ctx, volume, held, kNotifyCauseUnanswered, state);
    if (another_volume(rows, volume.dev)) // nothing of it is stored under this one
        return notify_gap(ctx, volume, held, kNotifyCauseReplaced, state);
    if (rows.walked.restarted) {
        // A directory was replaced under this listing: a name it lacks, in this slice or an earlier one, may be one the
        // new directory has, and the walker does not name every directory it restarts. The slice stores what it found
        // and no removal, and the listing starts again with no name held. A count bounds it: the stall rule counts
        // steps in a row, which a listing replaced every few steps never reaches.
        if (++listing.restarts >= kNotifyStuckSteps)
            return notify_gap(ctx, volume, held, kNotifyCauseStalled, state);
        // ponytail: the whole listing starts again; keep each held name's directory and drop only what lies under the
        // replaced one if a subtree replaced again and again shows up.
        listing.drop_held = true;
        listing.resume = {};
        listing.counts_to = {};
        listing.child_seen = false;
        note_walked(rows, unit.mount_path);
        const Drained stored = store_batch(ctx, volume.volume_id, rows, {}, held, {}, state);
        if (stored != Drained::idle)
            return stored;
        entries = entries || !rows.entries.empty();
        state.stuck = 0;
        return Drained::busy;
    }
    NotifyWrite holding;
    holding.hold_for = id;
    if (over_batch(ctx, rows)) { // a batch of them is held, and the same range listed again
        std::vector<AbsentName> batch = absent_names(rows);
        batch.resize(static_cast<std::size_t>(purge_batch_rows(ctx)));
        const Drained wrote = store_batch(ctx, volume.volume_id, WalkedRows{}, batch, held, holding, state);
        return wrote == Drained::idle ? Drained::busy : wrote;
    }
    if (const fsw::OrderedGap* gap = unlisted_root(rows.walked, root); gap && !listing.scope.dir.empty()) {
        // Gone, or unreadable: its parent says which. A directory its parent's listing does not name is removed with it.
        const std::size_t cut = listing.scope.dir.rfind('/');
        const std::string parent = cut == std::string::npos ? std::string{} : listing.scope.dir.substr(0, cut);
        listing = {{parent, false}, {}, listing.scope.dir.substr(cut + 1), gap->cause, false};
        return Drained::busy;
    }
    listing.child_seen = listing.child_seen || rows.sought;
    note_walked(rows, unit.mount_path);
    const bool done = rows.walked.stop == fsw::Stop::complete;
    if (done && listing.child_seen)
        note_gap(rows, fsw::walk_detail::join(root, listing.child), listing.child_cause);
    // The names it lacks are held until every listing of the batch is stored, so each new path is stored before an old
    // one goes.
    const Drained stored = store_batch(ctx, volume.volume_id, rows, absent_names(rows), held, holding, state);
    if (stored != Drained::idle)
        return stored;
    listing.counts_to = std::move(counts_to);
    entries = entries || !rows.entries.empty();
    if (done) {
        state.stuck = 0;
        state.pending.pop_back();
        return Drained::busy;
    }
    // The step's first listing that did not move counts toward `stuck`; a later one is tried again while the slice
    // lasts. One cut by a stop or by the device's load is no stall.
    if (!rows.walked.advanced) {
        if (ctx.stop())
            return Drained::busy;
        if (governor.yield_due())
            return Drained::idle;
        return first ? notify_stuck(ctx, volume, held, kNotifyCauseStalled, state) : Drained::busy;
    }
    state.stuck = 0;
    listing.resume = rows.walked.position;
    return Drained::busy;
}

/// Drops the names held while no batch is in hand, at most kPurgeBatchRows a write, until none is left: nothing is
/// read or listed before that. Set: the volume's turn ends here, and a later one carries on.
std::optional<Drained> drop_left_held(const StepCtx& ctx, int64_t volume_id, const fsr::SliceGovernor& governor) {
    for (;;) {
        const auto dropped = ctx.db.drop_held(ctx.fence, volume_id, purge_batch_rows(ctx));
        if (!dropped) {
            spdlog::warn("Imprint: held names could not be dropped: {}", dropped.error());
            return Drained::store_error;
        }
        if (dropped->stale)
            return Drained::stale;
        if (dropped->done)
            return std::nullopt;
        if (ctx.stop() || ctx.boundary.now() >= governor.deadline())
            return Drained::busy;
        if (governor.yield_due())
            return Drained::idle; // the device is busy
    }
}

/// One volume's turn: the next journal batch when none is in hand, then the directories it names, inside one slice.
/// The position moves only past what is stored; a batch larger than a slice is finished in later steps. Once every
/// listing is stored the names it held are removed, a bounded batch a write, and the position goes with the last.
Drained drain_volume(const StepCtx& ctx, const SyncedUnit& volume, const ExclusionPolicy& policy,
                     const fsr::GovernorLimits& limits, fsr::LoadTracker& load, NotifyState& state, bool& entries) {
    const ImprintUnit& unit = *volume.unit;
    const auto record = ctx.db.volume(volume.volume_id);
    const auto progress = ctx.db.progress(volume.volume_id);
    if (!record || !progress) {
        spdlog::warn("Imprint: a volume could not be read for its change journal: {}",
                     !record ? record.error() : progress.error());
        return Drained::store_error;
    }
    if (state.unrecorded && *progress) // the row first: nothing is read or listed until it is stored
        return notify_gap(ctx, volume, **progress, state.unrecorded->cause, state);
    const bool readable = record->notify_position_set && *progress && (*progress)->policy == ctx.fence.policy;
    // A pass or a sync captured anew: what was in hand is dropped.
    if (readable && state.stored != record->notify_position) {
        state.stored = state.ahead = record->notify_position;
        state.pending.clear();
        state.in_hand = false;
        state.persisted_at = ctx.boundary.now();
    }
    fsr::SliceGovernor governor(limits, {ctx.boundary.now, ctx.boundary.nap}, &load);
    if (!state.in_hand) // with or without a position: lost records on a journal that is gone leave none
        if (const auto ended = drop_left_held(ctx, volume.volume_id, governor))
            return *ended;
    if (!readable)
        return Drained::idle;
    if (!state.in_hand) {
        const NotifyBatch batch = ctx.boundary.notify_read(
            unit, state.ahead,
            [&](std::string_view path) { return policy.reason_for(volume_path(unit, path)).has_value(); },
            [&] { return ctx.stop() || governor.yield_due() || ctx.boundary.now() >= governor.deadline(); });
        switch (batch.kind) {
        case NotifyBatch::Kind::changes:
            state.stuck = 0;
            break;
        case NotifyBatch::Kind::gap:
            return notify_gap(ctx, volume, **progress, batch.cause, state);
        case NotifyBatch::Kind::unanswered:
            return notify_stuck(ctx, volume, **progress, kNotifyCauseUnanswered, state);
        case NotifyBatch::Kind::stalled: // a full batch whose first record has no place will not get one later
            return batch.more ? notify_gap(ctx, volume, **progress, kNotifyCauseStalled, state)
                              : notify_stuck(ctx, volume, **progress, kNotifyCauseStalled, state);
        }
        state.more = batch.more;
        for (const auto& scope : batch.scopes)
            state.pending.push_back({scope, {}, {}, {}, false});
        state.pending_position = batch.next_position;
        if (state.pending.empty()) { // nothing to list: only the position moves, and not at every batch
            state.ahead = batch.next_position;
            if (state.ahead != state.stored && ctx.boundary.now() - *state.persisted_at >= kNotifyPersistInterval) {
                NotifyWrite write;
                write.position = state.ahead;
                const Drained wrote = store_batch(ctx, volume.volume_id, WalkedRows{}, {}, **progress, write, state);
                if (wrote != Drained::idle)
                    return wrote;
            }
            return state.more ? Drained::busy : Drained::idle;
        }
        state.in_hand = true;
    }
    const bool building = record->state == VolumeState::building;
    for (bool first = true; !state.pending.empty(); first = false) {
        if (ctx.stop() || ctx.boundary.now() >= governor.deadline())
            return Drained::busy;
        if (governor.yield_due())
            return Drained::idle; // the device is busy
        const Drained listed =
            list_pending(ctx, volume, **progress, policy, governor, building, first, state, entries);
        // A gap gave the batch up (only notify_gap clears `stored`): its end position is never stored after it.
        if (listed != Drained::busy || state.stored.empty())
            return listed;
    }
    // Every listing is stored: the names they lack go, at most kPurgeBatchRows a write (a write's removals bound its
    // write-ahead log), and the position with the last.
    while (state.in_hand) {
        if (ctx.stop() || ctx.boundary.now() >= governor.deadline())
            return Drained::busy;
        if (governor.yield_due())
            return Drained::idle; // the device is busy
        auto names = ctx.db.held_names(volume.volume_id,
                                       static_cast<std::size_t>(purge_batch_rows(ctx)) + 1);
        if (!names) {
            spdlog::warn("Imprint: held names could not be read: {}", names.error());
            return Drained::store_error;
        }
        const bool last = names->size() <= static_cast<std::size_t>(purge_batch_rows(ctx));
        NotifyWrite write;
        if (last)
            write.position = state.pending_position;
        else
            names->pop_back();
        const Drained wrote = store_batch(ctx, volume.volume_id, WalkedRows{}, *names, **progress, write, state);
        if (wrote != Drained::idle)
            return wrote;
        state.in_hand = !last;
    }
    return state.more ? Drained::busy : Drained::idle; // the step digests what was listed
}

/// Walk first: a walking volume that answers takes the whole step, and the digests wait for it. A volume whose read
/// does not answer is passed over for this step, so it holds back no other volume; with no answering volume left to walk
/// the step goes on to the digests, so it holds back not the digest pass either.
TickOutcome walk_or_digest(const StepCtx& ctx, StepState& state, fsr::LoadTracker& load,
                           const fsr::GovernorLimits& limits, const std::vector<const SyncedUnit*>& walking,
                           const std::vector<SyncedUnit>& synced, const ExclusionPolicy& policy, bool digest_due) {
    for (const SyncedUnit* unit : walking) {
        if (ctx.stop())
            return TickOutcome::more;
        fsr::SliceGovernor governor(limits, {ctx.boundary.now, ctx.boundary.nap}, &load);
        switch (enumerate_slice(ctx, unit->volume_id, *unit->unit, policy, governor, unit->whole, unit->dev,
                                state.notify[unit->unit->volume_key])) {
        case SliceOutcome::more:
        case SliceOutcome::removing:
        case SliceOutcome::finished:
        case SliceOutcome::stalled:
            state.entries_since_pass = true;
            return TickOutcome::more;
        case SliceOutcome::stale:
            return TickOutcome::more;
        case SliceOutcome::yielded:
            return TickOutcome::idle;
        case SliceOutcome::no_space: {
            // The slice was refused by a full store. It is tried again at once only when room was made for it;
            // otherwise the store has nothing to give back and the next tick waits for its interval.
            const auto made = make_room_for(ctx);
            if (made.ended)
                return *made.ended;
            return made.evicted ? TickOutcome::more : TickOutcome::idle;
        }
        case SliceOutcome::store_error:
            return TickOutcome::store_error;
        case SliceOutcome::unanswered:
            break; // the next volume
        }
    }
    if (!digest_due)
        return TickOutcome::idle;
    bool pass_began = false;
    const BatchOutcome batch = digest_batch(ctx, synced, policy, limits, &load, pass_began);
    // Cleared as a pass begins, never as it ends: it reads past its position, so what is stored behind waits for the next.
    if (pass_began)
        state.entries_since_pass = false;
    switch (batch) {
    case BatchOutcome::more:
    case BatchOutcome::stale:
        return TickOutcome::more;
    case BatchOutcome::pass_done:
        state.pass_ended_at = ctx.boundary.now();
        return TickOutcome::idle; // a pass still due begins at the next tick, never at once
    case BatchOutcome::yielded:
        return TickOutcome::idle;
    case BatchOutcome::store_error:
        return TickOutcome::store_error;
    }
    return TickOutcome::store_error;
}

TickOutcome step_with_load(const StepCtx& ctx, StepState& state, fsr::LoadTracker& load, const Settings& settings) {
    const FoldFn fold = fold_for(kHostOs);
    const ExclusionPolicy policy{settings.excluded_dirs, ctx.boundary.store_dirs, fold};

    ImprintPlan plan = ctx.boundary.plan();
    if (!plan.ok)
        note_stop(ctx, BaselineNote::plan_unreadable);
    else if (plan.partial)
        note_stop(ctx, BaselineNote::plan_partial);
    plan_out_own_store(plan, policy);
    // Nothing is walked until what the list covers is removed, from every stored volume: one the device no
    // longer shows, or whose root cannot be read this step, is brought to the list by row like any other.
    switch (apply_policy_changes(ctx, plan, settings.excluded_dirs, fold)) {
    case PolicyChange::applied:
        break;
    case PolicyChange::more:
    case PolicyChange::stale:
        return TickOutcome::more;
    case PolicyChange::store_error:
        return TickOutcome::store_error;
    }
    // What was marked for removal goes, a bounded batch a step, before any volume is walked again.
    switch (purge_doomed_batch(ctx)) {
    case PolicyChange::applied:
        break;
    case PolicyChange::more:
    case PolicyChange::stale:
        return TickOutcome::more;
    case PolicyChange::store_error:
        return TickOutcome::store_error;
    }
    const SyncResult synced = sync_volumes(ctx, plan, settings.excluded_dirs, fold);
    switch (synced.outcome) {
    case SyncOutcome::idle:
        return TickOutcome::idle;
    case SyncOutcome::more:
    case SyncOutcome::stale:
        return TickOutcome::more;
    case SyncOutcome::store_error:
        return TickOutcome::store_error;
    case SyncOutcome::synced:
        break;
    }
    // A volume whose old tree the sync marked is not walked in this step: the next step removes the marked tree in
    // batches before any walk, so a slice of the new volume is never purged after it was stored.
    if (synced.marked)
        return TickOutcome::more;

    // The volumes still being walked, the first first; with none, the digest pass.
    // A volume whose last pass ended an interval ago begins the next one.
    const auto volumes = ctx.db.volumes();
    if (!volumes) {
        spdlog::warn("Imprint: the stored volumes could not be read: {}", volumes.error());
        return TickOutcome::store_error;
    }
    std::vector<const SyncedUnit*> walking;
    for (const SyncedUnit& unit : synced.units) {
        const auto progress = ctx.db.progress(unit.volume_id);
        if (!progress) {
            spdlog::warn("Imprint: a walk position could not be read: {}", progress.error());
            return TickOutcome::store_error;
        }
        if (!*progress)
            continue;
        if ((*progress)->phase == BaselinePhase::enumerated) {
            NotifyState& journal = state.notify[unit.unit->volume_key];
            const auto ended = std::ranges::find(*volumes, unit.volume_id, &VolumeRecord::volume_id);
            if (!journal.debt_read && ended != volumes->end()) {
                const auto unserved = gap_left_unserved(ctx, *ended, (*progress)->pass);
                if (!unserved) {
                    spdlog::warn("Imprint: a volume's coverage could not be read: {}", unserved.error());
                    return TickOutcome::store_error;
                }
                journal.pass_owed = journal.pass_owed || *unserved;
                journal.debt_read = true;
            }
            const bool owed = journal.pass_owed && gap_pass_allowed(ctx, journal);
            if (!owed && (ended == volumes->end() ||
                          !reconcile_due(ctx.now, ended->last_reconcile_at, kReconcileIntervalSeconds)))
                continue;
            const std::string position =
                unit.whole ? std::string{} : capture_position(ctx, *unit.unit, unit.volume_id);
            const auto begun =
                ctx.db.begin_pass(ctx.fence, unit.volume_id, (*progress)->volume_identity, ctx.now, position);
            if (!begun) {
                spdlog::warn("Imprint: a reconcile pass could not be started: {}", begun.error());
                return TickOutcome::store_error;
            }
            if (*begun == FencedWrite::stale)
                return TickOutcome::more;
            if (owed)
                journal.gap_pass_at = ctx.boundary.now();
            journal.pass_owed = false; // this pass walks what an owed one would
        }
        walking.push_back(&unit);
    }
    if (synced.units.empty())
        return TickOutcome::idle;
    // With nothing left to walk, a digest pass runs when entries were stored since the last one began or the retry
    // interval has passed.
    const bool digest_due = state.entries_since_pass || !state.pass_ended_at ||
                            ctx.boundary.now() - *state.pass_ended_at >= kDigestRetryInterval;
    // A lookup waiting for the worker is a reason to go on whatever the pass is due for.
    const bool lookup_waiting = ctx.lookups != nullptr && ctx.lookups->next().has_value();
    // A volume with a journal position is read every step: only the read says whether there is anything to do.
    const bool journals = ctx.boundary.notify_read && std::ranges::any_of(synced.units, [&](const SyncedUnit& u) {
        const auto held = std::ranges::find(*volumes, u.volume_id, &VolumeRecord::volume_id);
        return !u.whole && (state.notify[u.unit->volume_key].unrecorded ||
                            (held != volumes->end() && held->notify_position_set));
    });
    if (walking.empty() && !digest_due && !lookup_waiting && state.rehash_left.empty() && !journals)
        return TickOutcome::idle;
    const int64_t asking = walking.empty() ? synced.units.front().volume_id : walking.front()->volume_id;

    // Only an active store takes more. A capped one is given room first; every other state waits.
    // Admission is decided on the settings stored ctx.now, behind the ctx.fence: none means a switch or a list changed
    // since this step read them, which ends it like a stale slice.
    const auto decide = [&] { return ctx.db.admit(ctx.fence, asking, ctx.boundary.free_disk(), ctx.now); };
    auto decision = decide();
    if (decision && *decision == IndexingState::capped) {
        if (const auto made = make_room_for(ctx); made.ended)
            return *made.ended;
        decision = decide();
    }
    if (!decision) {
        spdlog::warn("Imprint: admission could not be decided: {}", decision.error());
        return TickOutcome::store_error;
    }
    if (!*decision)
        return TickOutcome::more;
    if (**decision != IndexingState::active)
        return TickOutcome::idle;

    // A lookup waiting for hashes is served before the walk and the pass: it is an operator holding a request open.
    const fsr::GovernorLimits limits = pace_limits();
    if (const auto served =
            serve_lookup(ctx, synced.units, policy, limits, &load, settings.tags_enabled, state.rehash_left))
        return *served;
    if (const auto drained = drain_rehash_left(ctx, synced.units, policy, limits, &load, state.rehash_left))
        return *drained;

    // Then what the journals name, one batch a volume, before any walk.
    bool more_named = false;
    bool unrecorded = false;
    for (const SyncedUnit& unit : synced.units) {
        if (!ctx.boundary.notify_read || ctx.stop())
            continue;
        NotifyState& journal = state.notify[unit.unit->volume_key];
        if (unit.whole) { // the operator's list holds it: no record of it is wanted
            journal.unrecorded.reset();
            publish_losses(state);
            continue;
        }
        bool entries = false;
        const Drained drained = drain_volume(ctx, unit, policy, limits, load, journal, entries);
        publish_losses(state); // at once: no answer reads a volume current while its records are lost
        state.entries_since_pass = state.entries_since_pass || entries;
        switch (drained) {
        case Drained::idle:
            break;
        case Drained::busy:
            more_named = true;
            break;
        case Drained::stale:
            return TickOutcome::more;
        case Drained::no_space: {
            const auto made = make_room_for(ctx);
            if (made.ended)
                return *made.ended;
            break;
        }
        case Drained::store_error:
            return TickOutcome::store_error;
        case Drained::unrecorded:
            unrecorded = true; // the other volumes and the walk go on; the step ends as a failed write
            break;
        }
    }

    const TickOutcome rest = walk_or_digest(ctx, state, load, limits, walking, synced.units, policy,
                                            digest_due || state.entries_since_pass); // what a drain stored too
    if (unrecorded)
        return TickOutcome::store_error;
    return rest == TickOutcome::idle && more_named ? TickOutcome::more : rest;
}

} // namespace

namespace {

/// The tag key for this step, or empty: never opened while the switch is off; opened once on the worker when it is
/// on, held for the plugin's life; an open that gave no key is not repeated until a configure commits (a new
/// settings generation).
std::shared_ptr<const yuzu::agent::TagKey> hold_tag_key(const Boundary& boundary, StepState& state,
                                                        const Settings& settings, const WriteFence& fence) {
    if (!settings.tags_enabled)
        return nullptr;
    TagKeyHold& hold = state.tag_key;
    if (hold.key)
        return hold.key;
    if (hold.tried_generation && *hold.tried_generation == fence.generation)
        return nullptr;
    TagKeyOpened opened;
    if (boundary.open_tag_key)
        opened = boundary.open_tag_key();
    else
        opened.state = "unsupported";
    if (opened.state == "ready" && opened.key) {
        hold.key = std::move(opened.key);
        hold.tried_generation.reset();
    } else {
        hold.tried_generation = fence.generation;
        if (opened.state == "ready") // a key that is not there is a refusal, not a ready key
            opened.state = "unavailable:io_error";
        if (opened.state != "unsupported") // a build with no key is no fault
            spdlog::warn("Imprint: the device tag key is not available: {}", opened.state);
    }
    if (state.tag_key_cell)
        state.tag_key_cell->set(opened.state);
    return hold.key;
}

} // namespace

TickOutcome baseline_step(ImprintDb& db, const Boundary& boundary, StepState& state,
                          const std::function<bool()>& stop, int64_t now) {
    if (stop())
        return TickOutcome::idle;
    const auto read = db.fenced_settings();
    if (!read) {
        spdlog::warn("Imprint: the settings could not be read: {}", read.error());
        state.note = BaselineNote::store_error;
        return TickOutcome::store_error;
    }
    const auto* settings = &read->settings;
    if (!settings->enabled) {
        state.note = BaselineNote::off;
        return TickOutcome::idle;
    }
    state.note = BaselineNote::running;
    // The device's load is the only pace: a busy device ends the step before anything is listed.
    const fsr::GovernorLimits limits = pace_limits();
    fsr::LoadTracker load(limits.load, boundary.load, state.latched);
    TickOutcome outcome = TickOutcome::idle;
    if (!load.precheck(boundary.nap)) {
        auto tag_key = hold_tag_key(boundary, state, *settings, read->fence);
        outcome = step_with_load(
            StepCtx{db, boundary, read->fence, now, stop, &state.note, state.lookups, std::move(tag_key), &state.notify},
            state, load, *settings);
    }
    if (outcome == TickOutcome::store_error && state.note == BaselineNote::running)
        state.note = BaselineNote::store_error; // a scope or plan note says more than the store's failure does
    state.latched = load.report().latched;
    return outcome;
}

} // namespace yuzu::imprint
