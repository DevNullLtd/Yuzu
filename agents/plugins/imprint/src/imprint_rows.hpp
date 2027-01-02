/**
 * imprint_rows.hpp -- what `imprint.find` and `imprint.status` answer, built as rows (ADR-3019 D7, D13): the
 * bounds every answer holds, the rows both actions share, and how a reader decides whether it holds the whole
 * answer. Pure: no I/O, no log call, no filesystem call.
 *
 * Every free-text field passes through the one canonical name encoding (`encode_name`), so a path holding `|`, a
 * newline or an invalid byte makes exactly one line and cannot forge a row or a trailer.
 */
#pragma once

#include "imprint_baseline.hpp"
#include "imprint_db.hpp"
#include "imprint_exclusions.hpp"
#include "imprint_verdict.hpp"
#include "imprint_volumes.hpp" // is_fat_family

#include <file_search_names.hpp> // encode_name: the one canonical spelling of a name in a row
#include <file_search_volume_plan.hpp> // ascii_ieq

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <charconv>
#include <expected>
#include <format>
#include <initializer_list>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::imprint {

// ---- bounds ----

/// Match and unverified rows in one answer, shared between the digests asked for.
inline constexpr std::size_t kMaxMatchRows = 200;
/// Volume rows, remainder (gap) rows and the line length of one row.
inline constexpr std::size_t kMaxVolumeRows = 16;
inline constexpr std::size_t kMaxGapRows = 24;
inline constexpr std::size_t kMaxLineBytes = 4096;
/// Rows of an `imprint.find` answer at most: the capped kinds, `volumes_dropped`, `gaps_dropped`, the
/// `not_indexed` row, the coverage row and the trailer.
inline constexpr std::size_t kMaxAnswerRows = kMaxMatchRows + kMaxVolumeRows + kMaxGapRows + 5;

/// The store's own caps, mirrored from the server: rows kept per (instruction, agent) pair
/// (`kDefaultResponseMaxRowsPerAgent`, response_store.hpp) and bytes kept per row (`kMaxIngestBytes`,
/// response_store.cpp). The proof below holds at the default row cap; a lowered cap drops the tail of an answer,
/// the trailer with it, and the answer reads unknown (`answer_state`).
inline constexpr std::size_t kStoreRowsPerAgent = 256;
inline constexpr std::size_t kStoreBytesPerRow = 2ull * 1024 * 1024;
/// Bytes of one answer at most: every row at its line limit, and a newline after each.
inline constexpr std::size_t kMaxAnswerBytes = kMaxAnswerRows * (kMaxLineBytes + 1);

/// Rows of an `imprint.status` answer at most: indexing, three store figures and the baseline note, the tag key's
/// state, one tag row and one notify row for each shown volume, the capped kinds (exclusions, volumes, gaps), the three
/// dropped counts, the `not_indexed` row, the coverage row and the trailer.
inline constexpr std::size_t kMaxExclusionRows = 32;
inline constexpr std::size_t kMaxStatusRows =
    5 + 1 + 2 * kMaxVolumeRows + kMaxExclusionRows + kMaxVolumeRows + kMaxGapRows + 3 + 1 + 1 + 1;
static_assert(kMaxStatusRows < kStoreRowsPerAgent && kMaxStatusRows * (kMaxLineBytes + 1) <= 1024 * 1024,
              "a status answer fits the store's row and byte caps");

static_assert(kMaxAnswerRows < kStoreRowsPerAgent, "the trailer is never the row the store's row cap drops");
static_assert(kMaxAnswerBytes <= 1024 * 1024, "an answer is at most 1 MiB, so no row is ever cut for bytes");
static_assert(kMaxAnswerBytes < kStoreBytesPerRow, "the whole answer fits the store's per-row byte cap");
static_assert(kStoredRemainderRows == kMaxGapRows + 1, "a volume's stored rows are read one past what an answer states");
static_assert(kMaxGapRows >= kMaxVolumeRows, "every shown volume can fold to one volume-wide gap row");

/// The kinds of row an answer counts, each with its own cap. `fixed` rows are the few the action writes whatever
/// it found (the dropped counts, the `not_indexed` row when a volume keeps other streams, the coverage row); the
/// trailer is appended after the builder's rows and is not one of them.
enum class RowKind : std::uint8_t { match, volume, gap, fixed, exclusion };

/// Rows of an answer by kind, each kind held to its cap. A row past its kind's cap, or longer than a line, is
/// not added and is counted as cut: there is no byte budget, because the caps make one unnecessary.
class AnswerBuilder {
public:
    /// Whether the row was added.
    bool add(RowKind kind, std::string line) {
        auto& n = kept_[index(kind)];
        if (n >= cap(kind) || line.size() > kMaxLineBytes) {
            ++cut_[index(kind)];
            return false;
        }
        ++n;
        rows_.push_back(std::move(line));
        return true;
    }
    [[nodiscard]] std::size_t kept(RowKind kind) const noexcept { return kept_[index(kind)]; }
    [[nodiscard]] std::size_t cut(RowKind kind) const noexcept { return cut_[index(kind)]; }
    [[nodiscard]] const std::vector<std::string>& rows() const noexcept { return rows_; }

    [[nodiscard]] static constexpr std::size_t cap(RowKind kind) noexcept {
        switch (kind) {
        case RowKind::match:
            return kMaxMatchRows;
        case RowKind::volume:
            return kMaxVolumeRows;
        case RowKind::gap:
            return kMaxGapRows;
        case RowKind::fixed:
            return 5;
        case RowKind::exclusion:
            return kMaxExclusionRows;
        }
        return 0;
    }

private:
    static constexpr std::size_t index(RowKind kind) noexcept { return static_cast<std::size_t>(kind); }
    std::array<std::size_t, 5> kept_{};
    std::array<std::size_t, 5> cut_{};
    std::vector<std::string> rows_;
};

/// How an answer ends: its rows (the trailer last), whether it is the failed answer, and whether its coverage row
/// reads complete.
struct Answer {
    std::vector<std::string> rows;
    bool failed{false};
    bool complete{false};
};

// ---- shared rows ----

/// One free-text field of a row.
[[nodiscard]] inline std::string field(std::string_view raw) { return yuzu::shared::file_search::encode_name(raw); }

/// `volume|<mount>|<fstype>|<state>|gen=<coverage generation>|reconciled=<t>|changed=<t>`
[[nodiscard]] inline std::string volume_row(const VolumeRecord& v) {
    return std::format("volume|{}|{}|{}|gen={}|reconciled={}|changed={}", field(v.mount_path), field(v.fs_type),
                       to_string(v.state), v.coverage_generation, v.last_reconcile_at, v.state_changed_at);
}

/// `tags|<mount>|capable=<yes|unproven>|written=<n>|hits=<n>|misses=<n>|refused=<n>`: what the tag work did on one
/// volume (ADR-3019 D10). `capable=yes` once a tag write has succeeded there; `written` counts tags written, `hits`
/// the tags a hash confirmed (a lead it matched, or a tag already right), `misses` the leads a hash refuted, and
/// `refused` the tag writes that set no tag (refused by the file or volume, failed, timed out or busy).
[[nodiscard]] inline std::string tags_row(const VolumeRecord& v) {
    return std::format("tags|{}|capable={}|written={}|hits={}|misses={}|refused={}", field(v.mount_path),
                       v.tag_capable ? "yes" : "unproven", v.tag_writes, v.tag_hits, v.tag_misses, v.tag_refusals);
}

/// `notify|<mount>|<live|reconcile_only>`: whether the volume's change records are read from a stored position, or
/// it is current only after a reconcile pass.
[[nodiscard]] inline std::string notify_row(const VolumeRecord& v) {
    return std::format("notify|{}|{}", field(v.mount_path), v.notify_position_set ? "live" : "reconcile_only");
}

/// The volumes an answer shows: the first kMaxVolumeRows whose row, and tag row, fit a line. Every other volume is dropped,
/// and a dropped volume makes the remainder read as the whole device.
struct ShownVolumes {
    std::vector<std::size_t> shown; ///< indexes into the snapshot's volumes
    int64_t dropped{0};
};

[[nodiscard]] inline ShownVolumes shown_volumes(const std::vector<VolumeRecord>& volumes) {
    ShownVolumes out;
    for (std::size_t i = 0; i < volumes.size(); ++i) {
        if (out.shown.size() < kMaxVolumeRows && volume_row(volumes[i]).size() <= kMaxLineBytes &&
            tags_row(volumes[i]).size() <= kMaxLineBytes)
            out.shown.push_back(i);
        else
            ++out.dropped;
    }
    return out;
}

/// The volume rows, then `volumes_dropped|<n>`.
inline void add_volume_rows(AnswerBuilder& out, const std::vector<VolumeRecord>& volumes, const ShownVolumes& shown) {
    for (const auto i : shown.shown)
        out.add(RowKind::volume, volume_row(volumes[i]));
    out.add(RowKind::fixed, std::format("volumes_dropped|{}", shown.dropped));
}

/// What an answer holds back beside the store's own facts: rows past a digest's share of the answer, matches
/// whose file could not be hashed again, candidates the operator's exclusions cover, and the switch.
struct AnswerReasons {
    int64_t truncated{0};
    int64_t unverified{0};
    int64_t excluded{0};
    bool off{false};
    int64_t loss_unrecorded{0};
};

/// The verdict with the answer's own reasons added: complete only when nothing is left out of what the index holds,
/// which is every file's default data stream.
[[nodiscard]] inline CoverageVerdict verdict_with(CoverageVerdict v, const AnswerReasons& r) noexcept {
    v.counts[static_cast<std::size_t>(Reason::excluded)] += r.excluded;
    v.complete = v.complete && r.truncated == 0 && r.unverified == 0 && r.excluded == 0 && !r.off &&
                 r.loss_unrecorded == 0;
    return v;
}

/// `coverage|<complete|partial>|<reason>=<n>,...`: the verdict's reasons in their fixed order, then `truncated`,
/// `unverified`, `off=1` and `loss_unrecorded`; `-` when there is none.
[[nodiscard]] inline std::string coverage_row(const CoverageVerdict& stored, const AnswerReasons& extra) {
    const CoverageVerdict v = verdict_with(stored, extra);
    std::string reasons;
    const auto put = [&reasons](std::string_view token, int64_t n) {
        if (n == 0)
            return;
        reasons += std::format("{}{}={}", reasons.empty() ? "" : ",", token, n);
    };
    for (std::size_t i = 0; i < kReasonCount; ++i)
        put(to_string(static_cast<Reason>(i)), v.counts[i]);
    put("truncated", extra.truncated);
    put("unverified", extra.unverified);
    put("off", extra.off ? 1 : 0);
    put("loss_unrecorded", extra.loss_unrecorded);
    return std::format("coverage|{}|{}", v.complete ? "complete" : "partial", reasons.empty() ? "-" : reasons);
}

/// One count of a trailer.
struct TrailerCount {
    std::string_view key;
    int64_t value;
};

/// The trailer, last and exactly one: `<action>|<outcome>|<reason>|<key>=<n>|...|rows=<rows before it>`. The counts
/// are what a reader checks the rows against (`answer_state`).
[[nodiscard]] inline std::string trailer_row(std::string_view action, std::string_view outcome,
                                             std::string_view reason, std::initializer_list<TrailerCount> counts,
                                             std::size_t rows_before) {
    std::string out = std::format("{}|{}|{}", action, outcome, reason.empty() ? "-" : reason);
    for (const auto& c : counts)
        out += std::format("|{}={}", c.key, c.value);
    out += std::format("|rows={}", rows_before);
    return out;
}

// ---- the remainder (ADR-3019 D13) ----

/// The scopes an answer cannot vouch for, as gap rows. It errs wide, never narrow: a scope it cannot state is
/// stated as a larger one that holds it, and a volume it cannot show makes the remainder the whole device.
struct Remainder {
    std::vector<std::string> rows;
    int64_t dropped{0};       ///< stored rows folded into a volume-wide row, in no row of their own
    bool whole_device{false}; ///< no volume is shown (none is stored, or one was dropped): no scope names what is left out
    bool other_streams{false}; ///< a stored volume's filesystem keeps content streams the index does not hold
};

/// Whether a volume of this filesystem kind keeps content streams other than the default data stream (NTFS and ReFS
/// alternate data streams, the resource forks of APFS and HFS+). The kinds that keep one stream are a closed
/// list; any other kind, a name this build does not know included, is read as keeping more: it errs wide.
[[nodiscard]] constexpr bool keeps_other_streams(std::string_view fs_type) noexcept {
    for (const std::string_view name : {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "overlay"})
        if (yuzu::shared::file_search::ascii_ieq(fs_type, name))
            return false;
    return !is_fat_family(fs_type);
}

/// The reason a stored coverage row has. A kind this build does not know reads `failed`, which is in the
/// remainder: a row it cannot read is stated, never dropped.
[[nodiscard]] inline Reason reason_of_row(const CoverageRow& row) noexcept {
    for (const auto kind : {CoverageKind::excluded, CoverageKind::evicted, CoverageKind::unadmitted, CoverageKind::gap,
                            CoverageKind::failed}) {
        if (row.kind == to_string(kind))
            return reason_of(kind, row.reason);
    }
    return Reason::failed;
}

/// `gap|<scope>|<reason>|entries=<n|unknown>`
[[nodiscard]] inline std::string gap_row(std::string_view scope, std::string_view reason, int64_t entries) {
    return entries > 0 ? std::format("gap|{}|{}|entries={}", field(scope), reason, entries)
                       : std::format("gap|{}|{}|entries=unknown", field(scope), reason);
}

/// Shows each volume in `lost` (lost change records the store would not take) as `reconciling`, so it is one
/// volume-wide gap and no volume reads `current` while its records are lost (ADR-3019 D6). Applied to a snapshot
/// before any row is built from it.
inline void show_unrecorded_loss(AnswerSnapshot& snap, const std::vector<int64_t>& lost) {
    for (VolumeRecord& v : snap.volumes)
        if (std::ranges::find(lost, v.volume_id) != lost.end()) {
            v.state = VolumeState::reconciling;
            ++snap.loss_unrecorded;
        }
}

/// The remainder of the shown volumes. A volume still being walked, or one the index does not cover, is one
/// volume-wide row with its state as the reason. A walked volume gives its stored remainder rows and, while any
/// file on the device waits for its hash, one volume-wide `pending` row (the store counts pending files for the
/// device, not for a volume). A volume whose rows pass its share of kMaxGapRows, or whose scope does not fit a
/// line, folds to one volume-wide `folded` row, counted in `dropped`. Whether any stored volume, shown or dropped,
/// in any state, keeps other content streams is `other_streams`: a fact about the index, not a gap.
[[nodiscard]] inline Remainder remainder_rows(const AnswerSnapshot& snap, const ShownVolumes& shown) {
    Remainder out;
    out.whole_device = shown.dropped > 0 || shown.shown.empty();
    out.other_streams = std::ranges::any_of(
        snap.volumes, [](const VolumeRecord& v) { return keeps_other_streams(v.fs_type); });
    const std::size_t share = shown.shown.empty() ? 0 : std::max<std::size_t>(1, kMaxGapRows / shown.shown.size());
    const bool pending = snap.facts.counted[static_cast<std::size_t>(Reason::pending)] > 0;
    for (const auto i : shown.shown) {
        const VolumeRecord& v = snap.volumes[i];
        if (v.state == VolumeState::building || v.state == VolumeState::reconciling ||
            v.state == VolumeState::unsupported) {
            out.rows.push_back(gap_row(v.mount_path, to_string(v.state), 0));
            continue;
        }
        if (v.state == VolumeState::detached)
            continue; // unknown until it is attached again: no scope of it is in the remainder (in_remainder)
        std::vector<std::string> own;
        const VolumeRemainder& stored = snap.remainders[i];
        bool fits = true;
        int64_t rows = 0;
        for (const CoverageRow& row : stored.rows) {
            const Reason reason = reason_of_row(row);
            if (!in_remainder(reason))
                continue;
            ++rows;
            own.push_back(gap_row(row.scope_path, to_string(reason), row.entries));
            fits = fits && own.back().size() <= kMaxLineBytes;
        }
        rows = std::max(rows, stored.total); // the read stops one past the rows an answer can carry
        if (pending) {
            ++rows;
            own.push_back(gap_row(v.mount_path, "pending", 0));
        }
        if (static_cast<std::size_t>(rows) > share || !fits || own.size() > share) {
            out.rows.push_back(std::format("gap|{}|folded|entries={}", field(v.mount_path), rows));
            out.dropped += rows;
            continue;
        }
        for (auto& row : own)
            out.rows.push_back(std::move(row));
    }
    return out;
}

/// The gap rows, `gaps_dropped|<n>`, then `not_indexed|other_streams` when a volume keeps other content streams:
/// the index holds every file's default data stream and no other.
inline void add_gap_rows(AnswerBuilder& out, const Remainder& remainder) {
    for (const auto& row : remainder.rows)
        out.add(RowKind::gap, row);
    out.add(RowKind::fixed, std::format("gaps_dropped|{}", remainder.dropped));
    if (remainder.other_streams)
        out.add(RowKind::fixed, "not_indexed|other_streams");
}

// ---- the status answer ----

/// What a status answer holds that the snapshot does not: the shell reads these, so each is as read, or unknown.
struct StatusFacts {
    IndexingState state{IndexingState::off};
    std::optional<int64_t> data_bytes;
    std::optional<int64_t> physical_bytes;
    std::optional<int64_t> entries;
    BaselineNote note{BaselineNote::starting};
    /// The device tag key's state as the worker last saw it (`TagKeyCell`): ready, unsupported, unavailable:<reason>,
    /// timeout, busy; empty before the first step with tags on.
    std::string tag_key_state;
};

/// The failed status answer: the store could not be read, so there is no row but the trailer.
[[nodiscard]] inline Answer status_failed(std::string_view reason) {
    Answer a;
    a.failed = true;
    a.rows.push_back(trailer_row("status", "failed", reason, {{"volumes", 0}, {"gaps", 0}, {"exclusions", 0}}, 0));
    return a;
}

/// Whether a walk has met the excluded directory `dir`: a scope a walk recorded as operator-excluded is `dir`, or
/// lies below it (a directory that holds a volume's mount is recorded as the mount).
[[nodiscard]] inline bool exclusion_seen(const std::string& dir, const std::vector<std::string>& seen,
                                         const FoldFn& fold) {
    const ExclusionPolicy policy{{dir}, {}, fold};
    return std::ranges::any_of(seen, [&policy](const std::string& path) { return policy.reason_for(path).has_value(); });
}

/// The answer to `imprint.status` from `snapshot`, which was read in one store call with the seen exclusions:
///   indexing|state|<state>, store|data_bytes|<n|unknown>, store|physical_bytes|..., store|entries|...,
///   baseline|<note>, tags|key|<off|pending|ready|unsupported|unavailable:<reason>|timeout|busy>, one
///   tags|<mount>|... row for each shown volume (`tags_row`), exclusion|<dir>|not_seen (an excluded directory no walk has reached, at most
///   kMaxExclusionRows, then `exclusions_dropped|<n>`), the volume, gap and `not_indexed` rows of `imprint.find`,
///   the coverage row (`off=1` while the switch is off), and `status|ok|-|volumes=|gaps=|exclusions=|rows=` last.
[[nodiscard]] inline Answer answer_status(const std::expected<AnswerSnapshot, std::string>& snapshot,
                                          const StatusFacts& facts, const FoldFn& fold) {
    if (!snapshot)
        return status_failed("store_unavailable");
    const AnswerSnapshot& snap = *snapshot;
    const auto figure = [](std::string_view name, const std::optional<int64_t>& n) {
        return n ? std::format("store|{}|{}", name, *n) : std::format("store|{}|unknown", name);
    };
    AnswerBuilder out;
    std::vector<std::string> rows{std::format("indexing|state|{}", to_string(facts.state)),
                                  figure("data_bytes", facts.data_bytes), figure("physical_bytes", facts.physical_bytes),
                                  figure("entries", facts.entries), std::format("baseline|{}", to_string(facts.note)),
                                  std::format("tags|key|{}", !snap.settings.tags_enabled     ? std::string{"off"}
                                                             : facts.tag_key_state.empty() ? std::string{"pending"}
                                                                                           : facts.tag_key_state)};
    for (const auto& dir : snap.settings.excluded_dirs) {
        if (!exclusion_seen(dir, snap.seen_exclusions, fold))
            out.add(RowKind::exclusion, std::format("exclusion|{}|not_seen", field(dir)));
    }
    out.add(RowKind::fixed, std::format("exclusions_dropped|{}", out.cut(RowKind::exclusion)));
    const ShownVolumes shown = shown_volumes(snap.volumes);
    for (const auto i : shown.shown)
        rows.push_back(tags_row(snap.volumes[i]));
    for (const auto i : shown.shown)
        rows.push_back(notify_row(snap.volumes[i])); // shorter than its volume row, which fits a line
    add_volume_rows(out, snap.volumes, shown);
    add_gap_rows(out, remainder_rows(snap, shown));
    AnswerReasons reasons;
    reasons.off = !snap.settings.enabled;
    reasons.loss_unrecorded = snap.loss_unrecorded;
    const CoverageVerdict verdict = verdict_of(snap.facts);
    out.add(RowKind::fixed, coverage_row(verdict, reasons));
    Answer answer;
    answer.complete = verdict_with(verdict, reasons).complete;
    answer.rows = std::move(rows);
    answer.rows.insert(answer.rows.end(), out.rows().begin(), out.rows().end());
    answer.rows.push_back(trailer_row("status", "ok", "",
                                      {{"volumes", static_cast<int64_t>(out.kept(RowKind::volume))},
                                       {"gaps", static_cast<int64_t>(out.kept(RowKind::gap))},
                                       {"exclusions", static_cast<int64_t>(out.kept(RowKind::exclusion))}},
                                      answer.rows.size()));
    return answer;
}

// ---- reading an answer back ----

/// What a reader may conclude from an answer's rows.
struct AnswerState {
    bool known{false};         ///< the answer is whole: one trailer, last, and every count equals the rows present
    bool complete{false};      ///< the coverage row reads complete
    bool whole_device{false};  ///< the remainder is the whole device
    bool other_streams{false}; ///< the answer names other content streams as not indexed
    std::vector<std::string> scopes; ///< the scopes of the gap rows, decoded: the rest of the remainder

    /// A digest with no match row is absent from the default data streams the index holds only when the answer is
    /// known AND its coverage row reads complete. Other content streams are named by `other_streams`, not by
    /// `scopes`, which holds the gap rows only.
    [[nodiscard]] bool absent_is_certain() const noexcept { return known && complete; }
};

namespace detail {

[[nodiscard]] inline std::vector<std::string_view> split_fields(std::string_view line, char separator = '|') {
    std::vector<std::string_view> out;
    for (std::size_t from = 0;;) {
        const auto cut = line.find(separator, from);
        out.push_back(line.substr(from, cut == std::string_view::npos ? cut : cut - from));
        if (cut == std::string_view::npos)
            return out;
        from = cut + 1;
    }
}

/// The kinds of row this build writes that answer_state counts nothing from and reads no field of.
[[nodiscard]] inline bool is_ignored_kind(std::string_view kind) noexcept {
    return kind == "indexing" || kind == "store" || kind == "baseline" || kind == "tags" || kind == "notify" ||
           kind == "exclusions_dropped" || kind == "gaps_dropped";
}

[[nodiscard]] inline std::optional<int64_t> whole_number(std::string_view text) {
    int64_t value = 0;
    const auto* end = text.data() + text.size();
    const auto [p, ec] = std::from_chars(text.data(), end, value);
    if (text.empty() || ec != std::errc{} || p != end || value < 0)
        return std::nullopt;
    return value;
}

} // namespace detail

/// Reads an answer's rows. The answer is unknown when no trailer is last, a second trailer is present, a row holds
/// a line break (the store's row-cap marker is appended to the newest retained row), a row's kind is none this
/// build writes (a misspelt kind is never skipped), a `not_indexed` row is anything but one
/// `not_indexed|other_streams`, the trailer states a count twice, or any count it states differs from the rows
/// present (the `rows` count included): a row the store dropped is never read as a row that was not there.
[[nodiscard]] inline AnswerState answer_state(const std::vector<std::string>& lines) {
    AnswerState out;
    const auto is_trailer = [](std::string_view line) { return line.starts_with("find|") || line.starts_with("status|"); };
    if (lines.empty() || !is_trailer(lines.back()))
        return out;
    std::size_t trailers = 0;
    std::size_t matches = 0, unverified = 0, volumes = 0, gaps = 0, exclusions = 0, cut = 0, unnamed = 0, coverage = 0,
                not_indexed = 0;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        const std::string_view line = lines[i];
        if (line.find('\n') != std::string_view::npos || line.find('\r') != std::string_view::npos)
            return out;
        const auto f = detail::split_fields(line);
        if (is_trailer(line)) {
            ++trailers;
        } else if (f[0] == "match" || f[0] == "unverified") {
            (f[0] == "match" ? matches : unverified) += 1;
            cut += line.ends_with("|more=1") ? 1 : 0;
            unnamed += f.size() > 2 && f[2].empty() ? 1 : 0; // the path of a match and of an unverified row is field 2
        } else if (f[0] == "volume") {
            ++volumes;
        } else if (f[0] == "gap") {
            ++gaps;
            if (f.size() < 2)
                return out;
            const auto scope = yuzu::shared::file_search::decode_name(f[1]);
            if (!scope)
                return out;
            out.scopes.push_back(*scope);
        } else if (f[0] == "exclusion") {
            ++exclusions;
        } else if (f[0] == "not_indexed") {
            if (++not_indexed > 1 || f.size() != 2 || f[1] != "other_streams")
                return out;
            out.other_streams = true;
        } else if (f[0] == "coverage") {
            ++coverage;
            if (f.size() != 3 || (f[1] != "complete" && f[1] != "partial"))
                return out;
            out.complete = f[1] == "complete";
            // `off=1`: the index is inert. `no_volume=1`: no volume is indexed, so nothing has verified coverage.
            const auto reasons = detail::split_fields(f[2], ',');
            const auto names = [&reasons](std::string_view token) { return std::ranges::find(reasons, token) != reasons.end(); };
            out.whole_device = out.whole_device || names("off=1") || names("no_volume=1");
        } else if (f[0] == "volumes_dropped") {
            out.whole_device = out.whole_device || f.size() != 2 || detail::whole_number(f[1]).value_or(1) > 0;
        } else if (!detail::is_ignored_kind(f[0])) {
            return out; // a kind this build writes under no spelling: the answer is unknown, never read around
        }
    }
    if (trailers != 1 || coverage != 1)
        return AnswerState{};
    const auto t = detail::split_fields(lines.back());
    if (t.size() < 4 || t[1] != "ok")
        return AnswerState{};
    const bool find = t[0] == "find";
    std::map<std::string_view, int64_t> stated;
    for (std::size_t i = 3; i < t.size(); ++i) {
        const auto eq = t[i].find('=');
        const auto n = eq == std::string_view::npos ? std::nullopt : detail::whole_number(t[i].substr(eq + 1));
        if (!n || !stated.emplace(t[i].substr(0, eq), *n).second)
            return AnswerState{}; // a count stated twice is no count to read, whether or not the two agree
    }
    const auto count = [](std::size_t n) { return static_cast<int64_t>(n); };
    const std::vector<std::pair<std::string_view, int64_t>> expected =
        find ? std::vector<std::pair<std::string_view, int64_t>>{{"matches", count(matches)},
                                                                 {"unverified", count(unverified)},
                                                                 {"cut", count(cut)},
                                                                 {"unnamed", count(unnamed)},
                                                                 {"volumes", count(volumes)},
                                                                 {"gaps", count(gaps)},
                                                                 {"rows", count(lines.size() - 1)}}
             : std::vector<std::pair<std::string_view, int64_t>>{{"volumes", count(volumes)},
                                                                 {"gaps", count(gaps)},
                                                                 {"exclusions", count(exclusions)},
                                                                 {"rows", count(lines.size() - 1)}};
    for (const auto& [key, value] : expected) {
        const auto it = stated.find(key);
        if (it == stated.end() || it->second != value)
            return AnswerState{};
    }
    out.known = true;
    return out;
}

/// A digest as lower-case hex.
[[nodiscard]] inline std::string hex_of(const Sha256Digest& digest) {
    std::string out;
    out.reserve(2 * digest.size());
    for (const auto byte : digest)
        std::format_to(std::back_inserter(out), "{:02x}", byte);
    return out;
}

} // namespace yuzu::imprint
