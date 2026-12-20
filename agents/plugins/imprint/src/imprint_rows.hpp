/**
 * imprint_rows.hpp -- what `imprint.find` and `imprint.status` answer, built as rows (ADR-3019 D7, D13): the
 * bounds every answer holds, the rows both actions share, and how a reader decides whether it holds the whole
 * answer. Pure: no I/O, no log call, no filesystem call.
 *
 * Every free-text field passes through the one canonical name encoding (`encode_name`), so a path holding `|`, a
 * newline or an invalid byte makes exactly one line and cannot forge a row or a trailer.
 */
#pragma once

#include "imprint_db.hpp"
#include "imprint_verdict.hpp"

#include <file_search_names.hpp> // encode_name: the one canonical spelling of a name in a row

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <initializer_list>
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
/// Rows of an `imprint.find` answer at most: the capped kinds, `volumes_dropped`, `gaps_dropped`, the coverage row
/// and the trailer.
inline constexpr std::size_t kMaxAnswerRows = kMaxMatchRows + kMaxVolumeRows + kMaxGapRows + 4;

/// The store's own caps, mirrored from the server: rows kept per (instruction, agent) pair
/// (`kDefaultResponseMaxRowsPerAgent`, response_store.hpp) and bytes kept per row (`kMaxIngestBytes`,
/// response_store.cpp). The proof below holds at the default row cap; a lowered cap drops the tail of an answer,
/// the trailer with it, and the answer reads unknown (`answer_state`).
inline constexpr std::size_t kStoreRowsPerAgent = 256;
inline constexpr std::size_t kStoreBytesPerRow = 2ull * 1024 * 1024;
/// Bytes of one answer at most: every row at its line limit, and a newline after each.
inline constexpr std::size_t kMaxAnswerBytes = kMaxAnswerRows * (kMaxLineBytes + 1);

static_assert(kMaxAnswerRows < kStoreRowsPerAgent, "the trailer is never the row the store's row cap drops");
static_assert(kMaxAnswerBytes <= 1024 * 1024, "an answer is at most 1 MiB, so no row is ever cut for bytes");
static_assert(kMaxAnswerBytes < kStoreBytesPerRow, "the whole answer fits the store's per-row byte cap");
static_assert(kMaxGapRows >= kMaxVolumeRows, "every shown volume can fold to one volume-wide gap row");

/// The kinds of row an answer counts, each with its own cap. `fixed` rows are the few the action always writes
/// (the dropped counts, the coverage row, the trailer).
enum class RowKind : std::uint8_t { match, volume, gap, fixed };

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
            return 4;
        }
        return 0;
    }

private:
    static constexpr std::size_t index(RowKind kind) noexcept { return static_cast<std::size_t>(kind); }
    std::array<std::size_t, 4> kept_{};
    std::array<std::size_t, 4> cut_{};
    std::vector<std::string> rows_;
};

// ---- the snapshot an answer is built from ----

/// One stored name of a file whose stored digest is one asked for, from a file the store holds as `hashed`.
struct DigestMatch {
    Sha256Digest digest{};
    int64_t file_row{0};
    int64_t path_row{0};
    int64_t size{0};
    int64_t hashed_at{0};
    int64_t volume_id{0};
    std::string path; ///< the mount path followed by the names under it, in the walk's spelling
};

/// The stored remainder rows of one volume (reasons `in_remainder` holds for), the first kMaxGapRows + 1 and how
/// many the volume holds.
struct VolumeRemainder {
    std::vector<CoverageRow> rows;
    int64_t total{0};
};

/// Everything an answer is built from, read in ONE store call, so the rows, the verdict, the switch and the
/// trailer all come from the same facts.
struct AnswerSnapshot {
    Settings settings;
    WriteFence fence;
    std::vector<VolumeRecord> volumes;
    std::vector<VolumeRemainder> remainders; ///< one per volume, in the same order
    DeviceFacts facts;
    std::vector<std::vector<DigestMatch>> matches; ///< one list per digest asked for, in the same order
};

// ---- shared rows ----

/// One free-text field of a row.
[[nodiscard]] inline std::string field(std::string_view raw) { return yuzu::shared::file_search::encode_name(raw); }

/// `volume|<mount>|<fstype>|<state>|gen=<coverage generation>|reconciled=<t>|changed=<t>`
[[nodiscard]] inline std::string volume_row(const VolumeRecord& v) {
    return std::format("volume|{}|{}|{}|gen={}|reconciled={}|changed={}", field(v.mount_path), field(v.fs_type),
                       to_string(v.state), v.coverage_generation, v.last_reconcile_at, v.state_changed_at);
}

/// The volumes an answer shows: the first kMaxVolumeRows whose row fits a line. Every other volume is dropped,
/// and a dropped volume makes the remainder read as the whole device.
struct ShownVolumes {
    std::vector<std::size_t> shown; ///< indexes into the snapshot's volumes
    int64_t dropped{0};
};

[[nodiscard]] inline ShownVolumes shown_volumes(const std::vector<VolumeRecord>& volumes) {
    ShownVolumes out;
    for (std::size_t i = 0; i < volumes.size(); ++i) {
        if (out.shown.size() < kMaxVolumeRows && volume_row(volumes[i]).size() <= kMaxLineBytes)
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
};

/// The verdict with the answer's own reasons added: complete only when nothing at all is left out.
[[nodiscard]] inline CoverageVerdict verdict_with(CoverageVerdict v, const AnswerReasons& r) noexcept {
    v.counts[static_cast<std::size_t>(Reason::excluded)] += r.excluded;
    v.complete = v.complete && r.truncated == 0 && r.unverified == 0 && r.excluded == 0 && !r.off;
    return v;
}

/// `coverage|<complete|partial>|<reason>=<n>,...`: the verdict's reasons in their fixed order, then `truncated`,
/// `unverified` and `off=1`; `-` when there is none.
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
    bool whole_device{false}; ///< a volume was not shown, so no scope names what that volume leaves out
};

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

/// The remainder of the shown volumes. A volume still being walked, or one the index does not cover, is one
/// volume-wide row with its state as the reason. A walked volume gives its stored remainder rows and, while any
/// file on the device waits for its hash, one volume-wide `pending` row (the store counts pending files for the
/// device, not for a volume). A volume whose rows pass its share of kMaxGapRows, or whose scope does not fit a
/// line, folds to one volume-wide `folded` row, counted in `dropped`.
[[nodiscard]] inline Remainder remainder_rows(const AnswerSnapshot& snap, const ShownVolumes& shown) {
    Remainder out;
    out.whole_device = shown.dropped > 0;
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

/// The gap rows, then `gaps_dropped|<n>`.
inline void add_gap_rows(AnswerBuilder& out, const Remainder& remainder) {
    for (const auto& row : remainder.rows)
        out.add(RowKind::gap, row);
    out.add(RowKind::fixed, std::format("gaps_dropped|{}", remainder.dropped));
}

/// A digest as lower-case hex.
[[nodiscard]] inline std::string hex_of(const Sha256Digest& digest) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(2 * digest.size());
    for (const auto byte : digest) {
        out += kDigits[byte >> 4];
        out += kDigits[byte & 0x0F];
    }
    return out;
}

} // namespace yuzu::imprint
