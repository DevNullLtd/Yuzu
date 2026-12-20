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

#include <array>
#include <cstddef>
#include <cstdint>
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
