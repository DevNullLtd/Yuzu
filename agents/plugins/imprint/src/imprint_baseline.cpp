#include "imprint_baseline.hpp"

#include <file_search_cursor.hpp>

#include <spdlog/spdlog.h>

#include <map>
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

/// The id a placeholder is stored under: its listing's file id, little-endian in the first eight bytes.
FileId id_of_listing(uint64_t id) {
    FileId out{};
    for (int i = 0; i < 8; ++i)
        out[static_cast<std::size_t>(i)] = static_cast<uint8_t>(id >> (8 * i));
    return out;
}

} // namespace

SliceOutcome enumerate_slice(ImprintDb& db, const WriteFence& fence, int64_t volume_id,
                             const ImprintUnit& unit, const ExclusionPolicy& policy,
                             const Boundary& boundary, fsr::SliceGovernor& governor,
                             const std::function<bool()>& stop, int64_t now) {
    if (stop())
        return SliceOutcome::more;
    const auto stored = db.progress(volume_id);
    if (!stored || !*stored) {
        spdlog::warn("Imprint: the volume's walk position could not be read: {}",
                     stored ? "none stored" : stored.error());
        return SliceOutcome::store_error;
    }
    BaselineProgress next = **stored;
    if (next.policy != fence.policy)
        return SliceOutcome::stale; // the exclusion change has not been applied to this volume yet

    // The position to resume from. A token that does not decode restarts the volume from its root.
    fsr::Cursor previous;
    bool position_lost = false;
    if (!next.walk_cursor.empty()) {
        if (auto decoded = fsr::decode_cursor(next.walk_cursor, fsr::QueryHash{}))
            previous = std::move(*decoded);
        else
            position_lost = true;
    }

    std::vector<CoverageNote> notes;
    std::map<std::pair<std::string, int>, std::size_t> noted; // (scope, kind) -> index in notes
    const auto note = [&](std::string scope, CoverageKind kind, std::string reason, int64_t entries) {
        const auto [it, added] = noted.try_emplace({scope, static_cast<int>(kind)}, notes.size());
        if (added)
            notes.push_back({std::move(scope), kind, std::move(reason), entries});
    };
    if (position_lost)
        note(unit.mount_path, CoverageKind::gap, "position_lost", 0);

    const UnitFs fs = boundary.open_unit(unit);
    bool judge = previous.position.dirs.empty() && previous.position.after.empty();
    const fsw::FsOps ops = paced(
        excluding(fs.ops, policy,
                  [&](std::string_view scope, std::string_view reason) {
                      note(std::string{scope}, CoverageKind::excluded, std::string{reason}, 1);
                  }),
        governor, boundary.now, judge);

    std::vector<EnumeratedFile> entries;
    std::map<std::string, int64_t> unreadable; // per directory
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
        judge = true;
        if (e.type != fsw::DirEntry::Type::file)
            return false;
        const StampAnswer answer = fs.stamp(dir, e);
        const std::string rel = relative_dir(dir, unit.mount_path);
        EnumeratedFile file{rel, e.name, {}, {}};
        if (answer.kind == StampAnswer::Kind::stamped && answer.stamp.id != 0) {
            file.file = file_info_of(volume_id, answer.stamp);
        } else if (answer.kind == StampAnswer::Kind::placeholder && e.file_id != 0) {
            file.file.volume_id = volume_id;
            file.file.file_id = id_of_listing(e.file_id);
            file.skipped_reason = "placeholder";
        } else {
            ++unreadable[dir];
            return false;
        }
        charge(rel, e.name);
        entries.push_back(std::move(file));
        return true;
    };
    const std::function<bool()> rows_full = [&] {
        return stop() || governor.yield_due() || cost >= kSliceBytes;
    };

    fsw::WalkLimits limits;
    limits.paged_dirs = true;
    limits.max_depth = fsr::kMaxPositionDepth;
    limits.max_rows = kSliceEntries;
    fsw::OrderedResult walked;
    {
        const ScopeGuard hold = boundary.fs_scope();
        walked = fsw::walk_ordered(unit.walk_root, previous.position, limits, ops, governor.deadline(), visit,
                                   fsw::kMaxOrderedRetainedBytes, rows_full);
    }

    for (const auto& gap : walked.gaps) {
        const GapCoverage c = coverage_of(gap.cause);
        note(gap.path, c.kind, c.reason, 1);
    }
    if (walked.gaps_dropped > 0)
        note(unit.mount_path, CoverageKind::gap, "gaps_dropped", static_cast<int64_t>(walked.gaps_dropped));
    if (walked.restarted)
        note(unit.mount_path, CoverageKind::gap, "directory_replaced", 0);
    for (const auto& [dir, count] : unreadable)
        note(dir, CoverageKind::failed, "entry_unreadable", count);

    const bool ended_by_us = stop() || governor.yield_due();
    SliceOutcome outcome = SliceOutcome::more;
    if (walked.stop == fsw::Stop::complete) {
        next.phase = BaselinePhase::enumerated;
        next.walk_cursor.clear();
        next.stalls = 0;
        outcome = SliceOutcome::finished;
    } else if (!walked.advanced && !walked.restarted && !position_lost) {
        if (!ended_by_us && ++next.stalls >= kMaxStalls) {
            note(unit.mount_path, CoverageKind::gap, "walk_stalled", 0);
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
    }
    if (outcome == SliceOutcome::more && governor.yield_due())
        outcome = SliceOutcome::yielded;

    const auto result = db.apply_enumeration(fence, volume_id, entries, notes, next, now);
    if (!result) {
        spdlog::warn("Imprint: a baseline slice could not be stored: {}", result.error());
        return SliceOutcome::store_error;
    }
    switch (*result) {
    case EnumerationStore::stored:
        return outcome;
    case EnumerationStore::stale:
        return SliceOutcome::stale;
    case EnumerationStore::no_space:
        break;
    }
    // The page ceiling: nothing of the slice was kept. Count it as a slice that went nowhere, so a store
    // that cannot make room does not spin; the position is the one the volume already had.
    BaselineProgress held = **stored;
    std::vector<CoverageNote> ended;
    if (++held.stalls >= kMaxStalls) {
        held.phase = BaselinePhase::enumerated;
        ended.push_back({unit.mount_path, CoverageKind::gap, "walk_stalled", 0});
    }
    if (const auto counted = db.apply_enumeration(fence, volume_id, {}, ended, held, now); !counted)
        spdlog::warn("Imprint: a stalled slice could not be counted: {}", counted.error());
    return SliceOutcome::no_space;
}

} // namespace yuzu::imprint
