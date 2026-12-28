/**
 * imprint_budget.hpp -- the pure decisions behind Imprint's byte budget (ADR-3019 D8).
 *
 * No SQLite, no filesystem, no clock: every function takes the figures it judges, so the unit
 * suite drives each rule with literals. The SQL that applies a decision is in imprint_db.cpp.
 *
 * The constants below are this build's design, not ADR text: the ADR names a hard byte budget with
 * reserved headroom, a free-disk floor and a smallest workable store, and fixes none of the
 * numbers. docs/imprint.md states them.
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::imprint {

inline constexpr int64_t kMiB = 1024 * 1024;
inline constexpr int64_t kGiB = 1024 * kMiB;

/// The hard byte budget unless an operator sets another (ADR-3019 D8, owner-ruled 4 GiB).
inline constexpr int64_t kDefaultBudgetBytes = 4 * kGiB;
/// Admission pauses when the volume holding the store has less free space than this.
inline constexpr int64_t kDefaultFreeDiskFloorBytes = 1 * kGiB;
/// A budget below this is accepted and reports indexing disabled: the store is not workable.
inline constexpr int64_t kMinBudgetBytes = 64 * kMiB;
/// Room the write-ahead log may hold beyond the data pages (`PRAGMA journal_size_limit`); it is
/// taken out of the budget before the page ceiling is derived.
inline constexpr int64_t kWalAllowanceBytes = 16 * kMiB;
/// Pages kept below the hard ceiling for correctness maintenance (deletes, coverage rows, trim);
/// admission never spends them.
inline constexpr int64_t kMaintenanceHeadroomBytes = 32 * kMiB;
/// Coverage rows kept per volume before sibling rows are coalesced into their parent.
inline constexpr int kMaxCoverageRows = 4096;
/// Directories a coalesced subtree may hold: a parent whose subtree is larger is not coalesced, so
/// one transaction never has to empty an unbounded tree (the volume reads capped instead).
inline constexpr int kMaxCoalesceDirs = 4096;
/// Names one eviction may remove by coalescing, counted before any is deleted: a group holding more
/// is not coalesced and the volume reads capped, exactly as for the directory bound. It bounds the
/// work a join waits for to one batch or one coalesce of this many names.
inline constexpr int64_t kMaxCoalesceNames = 4096;
/// Names removed per transaction while a coalesced subtree is emptied: a batch of this size keeps the
/// transaction's log inside kWalAllowanceBytes (500 names wrote 12 MiB on a store of 4 million files).
inline constexpr int64_t kCoalesceBatchRows = 500;

/// Raw storage figures, read in one pass. The shape of echo_db.hpp's StorageBytes, kept local so
/// this plugin does not edit an Echo file (the shared home is a recorded follow-up).
struct StorageBytes {
    int64_t page_count{0};
    int64_t freelist_count{0};
    int64_t page_size{0};
    int64_t wal_bytes{0}; ///< -wal file size; 0 only when it does not exist
    /// Every figure above was read. A failed measurement is never read as an empty store.
    bool ok{false};

    /// Pages holding data (free pages are reusable and not counted).
    [[nodiscard]] constexpr int64_t used_pages() const noexcept {
        return page_count - freelist_count;
    }
    [[nodiscard]] constexpr int64_t data_bytes() const noexcept { return used_pages() * page_size; }
    /// The main file (used plus free pages) and the log: what the volume holds for the store.
    [[nodiscard]] constexpr int64_t physical_bytes() const noexcept {
        return page_count * page_size + wal_bytes;
    }
};

/// `PRAGMA max_page_count`: the hard ceiling on the main file, the budget less the log allowance.
[[nodiscard]] constexpr int64_t hard_ceiling_pages(int64_t budget_bytes,
                                                   int64_t page_size) noexcept {
    if (page_size <= 0 || budget_bytes <= kWalAllowanceBytes)
        return 0;
    return (budget_bytes - kWalAllowanceBytes) / page_size;
}

/// Used pages at which admission stops: the hard ceiling less the maintenance headroom (rounded up
/// to whole pages), so the headroom is never spent on admission.
[[nodiscard]] constexpr int64_t admission_target_pages(int64_t budget_bytes,
                                                       int64_t page_size) noexcept {
    const int64_t ceiling = hard_ceiling_pages(budget_bytes, page_size);
    if (ceiling == 0)
        return 0;
    const int64_t headroom = (kMaintenanceHeadroomBytes + page_size - 1) / page_size;
    return ceiling > headroom ? ceiling - headroom : 0;
}

/// What the plugin reports for its indexing, most limiting reason first.
enum class IndexingState {
    off,                       ///< the local switch is off: the index is kept and inert
    disabled_budget_too_small, ///< the budget is under kMinBudgetBytes
    measurement_failed,        ///< the store's size could not be read; nothing is admitted
    budget_reduction_pending,  ///< the file is larger than the budget allows; trimming
    capped,                    ///< used pages are at the admission target, or file plus log exceed the budget
    paused_low_disk,           ///< free disk is under the floor, or could not be read
    active,
};

[[nodiscard]] constexpr const char* to_string(IndexingState s) noexcept {
    switch (s) {
    case IndexingState::off:
        return "off";
    case IndexingState::disabled_budget_too_small:
        return "disabled_budget_too_small";
    case IndexingState::measurement_failed:
        return "measurement_failed";
    case IndexingState::budget_reduction_pending:
        return "budget_reduction_pending";
    case IndexingState::capped:
        return "capped";
    case IndexingState::paused_low_disk:
        return "paused_low_disk";
    case IndexingState::active:
        return "active";
    }
    return "active";
}

struct BudgetInputs {
    bool enabled{true};
    int64_t budget_bytes{kDefaultBudgetBytes};
    int64_t free_disk_floor_bytes{kDefaultFreeDiskFloorBytes};
    StorageBytes bytes{};
    /// Free bytes on the volume holding the store; nullopt when the probe failed (read as under
    /// the floor, never as plenty).
    std::optional<int64_t> free_disk_bytes{};
};

/// The file is larger than the budget's page ceiling: a lowered budget is still being trimmed.
[[nodiscard]] constexpr bool reduction_pending(int64_t budget_bytes,
                                               const StorageBytes& bytes) noexcept {
    return bytes.ok && bytes.page_count > hard_ceiling_pages(budget_bytes, bytes.page_size);
}

/// The used pages alone have reached the admission target. Only then can evicting names make room: a log that has
/// outgrown the budget while the pages fit is cleared by a checkpoint.
[[nodiscard]] constexpr bool pages_at_target(int64_t budget_bytes, const StorageBytes& bytes) noexcept {
    return bytes.used_pages() >= admission_target_pages(budget_bytes, bytes.page_size);
}

/// The one decision both admission and the answer to `imprint.configure` read. Only `active`
/// admits; the free-disk floor pauses admission and nothing else (eviction and trim never ask it).
/// The budget covers the database and its log (ADR-3019 D8 item 2), so a store whose file and log
/// together exceed it never reads `active`: a log inside its allowance cannot cause that, a log that
/// has outgrown it (a checkpoint held back) can. Eviction cannot shrink a log; a checkpoint does.
[[nodiscard]] constexpr IndexingState indexing_state(const BudgetInputs& in) noexcept {
    if (!in.enabled)
        return IndexingState::off;
    if (in.budget_bytes < kMinBudgetBytes)
        return IndexingState::disabled_budget_too_small;
    if (!in.bytes.ok)
        return IndexingState::measurement_failed;
    if (reduction_pending(in.budget_bytes, in.bytes))
        return IndexingState::budget_reduction_pending;
    if (pages_at_target(in.budget_bytes, in.bytes) || in.bytes.physical_bytes() > in.budget_bytes)
        return IndexingState::capped;
    if (!in.free_disk_bytes || *in.free_disk_bytes < in.free_disk_floor_bytes)
        return IndexingState::paused_low_disk;
    return IndexingState::active;
}

/// The one spelling of a stored scope path: '/' separates the names on every OS, and a name is
/// plain bytes (UTF-8) that no path library converts. The walker, the exclusion list, the coverage
/// rows and the pending-file paths all read it.
inline constexpr char kScopeSep = '/';

/// `base` with `name` below it: one separator, none doubled when `base` already ends with one
/// (a volume root such as "/" or "C:/").
[[nodiscard]] inline std::string join_scope(std::string_view base, std::string_view name) {
    std::string out{base};
    if (out.empty() || out.back() != kScopeSep)
        out += kScopeSep;
    out += name;
    return out;
}

/// The names of `path` below `root`, top down: empty when `path` is `root` or is not below it
/// (the comparison is on a component boundary, byte for byte, as the stored names are).
[[nodiscard]] inline std::vector<std::string> names_below(std::string_view path, std::string_view root) {
    while (root.size() > 1 && root.back() == kScopeSep)
        root.remove_suffix(1);
    std::vector<std::string> names;
    if (root.empty() || path.size() <= root.size() || path.substr(0, root.size()) != root)
        return names;
    std::string_view rest = path.substr(root.size());
    if (root.back() != kScopeSep) {
        if (rest.front() != kScopeSep)
            return names;
        rest.remove_prefix(1);
    }
    for (std::size_t from = 0; from < rest.size();) {
        const std::size_t cut = std::min(rest.find(kScopeSep, from), rest.size());
        if (cut > from)
            names.emplace_back(rest.substr(from, cut - from));
        from = cut + 1;
    }
    return names;
}

namespace detail {
inline std::string_view strip_trailing(std::string_view p) noexcept {
    while (!p.empty() && p.back() == kScopeSep)
        p.remove_suffix(1);
    return p;
}
} // namespace detail

/// Which parent to replace its evicted children with, when a volume holds kMaxCoverageRows
/// evicted rows. `evicted_paths` are the evicted directories' paths, each below `volume_root`.
/// The sibling group (same parent) with the most rows wins; a tie goes to the parent that sorts
/// first, so the choice is stable. A group whose parent is the volume root is never chosen: a
/// coverage row for the whole volume would hide which subtrees were lost. nullopt means no group
/// may be replaced and the caller stops admission.
[[nodiscard]] inline std::optional<std::string>
choose_coalesce_parent(const std::vector<std::string>& evicted_paths, std::string_view volume_root) {
    const std::string_view root = detail::strip_trailing(volume_root);
    std::map<std::string, std::size_t> groups;
    for (const auto& path : evicted_paths) {
        const std::string_view p = detail::strip_trailing(path);
        const std::size_t cut = p.rfind(kScopeSep);
        if (cut == std::string_view::npos || p.size() <= root.size() ||
            p.substr(0, root.size()) != root)
            continue;
        const std::string_view parent = p.substr(0, cut);
        if (parent.size() <= root.size())
            continue; // the parent is the volume root (or above it)
        ++groups[std::string{parent}];
    }
    std::optional<std::string> best;
    std::size_t best_count = 0;
    for (const auto& [parent, count] : groups) {
        if (count > best_count) {
            best = parent;
            best_count = count;
        }
    }
    return best;
}

} // namespace yuzu::imprint
