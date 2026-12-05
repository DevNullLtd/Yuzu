#pragma once

/**
 * win_ntfs_names_loop.hpp -- the per-id loop of read_file_names_by_id, the answer for a whole call
 * that fails, and the link-path join of one entry. Internal to agent-core. Portable, with no
 * Windows type, so the completeness contract of FileNames is tested on every OS (the precedent is
 * the page loop in win_bounded_run.hpp).
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include <yuzu/agent/win_ntfs_enum.hpp>

namespace yuzu::agent::win::detail {

// Spelled here because the loop has no Windows type; win_ntfs_enum.cpp static_asserts each against
// its ERROR_* name. Prefixed so no other agent-core header's constant of the same value collides.
inline constexpr std::uint32_t kNamesSizeCapCode = 234;     // ERROR_MORE_DATA: the result size cap
inline constexpr std::uint32_t kNamesTimeBudgetCode = 1460; // ERROR_TIMEOUT: the time budget

/// A whole call that failed with `code`: one entry per id, each carrying it, none attempted.
inline FileNames whole_call_failed(std::size_t id_count, std::uint32_t code) {
    FileNames out;
    out.status = BoundedStatus::Completed;
    out.win_error = code;
    out.entries.resize(id_count);
    for (FileNameEntry& entry : out.entries)
        entry.win_error = code;
    return out;
}

/// True once three quarters of `deadline`, counted from `started`, have elapsed: the point after
/// which the names worker takes no new id, so the partial answer returns inside the caller's wait
/// instead of being thrown away as TimedOut. Written as `elapsed >= deadline - deadline / 4`, so it
/// multiplies nothing and converts nothing to a finer period: no deadline overflows it.
[[nodiscard]] constexpr bool names_budget_spent(std::chrono::steady_clock::time_point started,
                                                std::chrono::milliseconds deadline,
                                                std::chrono::steady_clock::time_point now) noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(now - started) >=
           deadline - deadline / 4;
}

/// Resolves `ids` one by one into a Completed FileNames. ALWAYS returns ids.size() entries, in
/// input order.
///   - Before each id after the first it asks stop_now(). Once that is true, every remaining id
///     gets an entry with win_error 1460 and no paths. The first id is always attempted, so a
///     Completed answer to a non-empty batch has processed >= 1 unless win_error is set, and a
///     budget already spent on arrival (a long wait for the slot) cannot be answered with nothing
///     tried on every retry.
///   - After each resolved id it adds the entry's path bytes to a running total. Once the total
///     passes max_result_bytes, every remaining id gets win_error 234 and no paths.
///   - An id whose resolve_one fails keeps that entry's own win_error and the loop goes on.
/// `processed` counts the ids handed to resolve_one, so a caller resumes from ids[processed].
template <typename StopFn, typename ResolveFn>
FileNames resolve_names(const std::vector<NtfsFileId>& ids, StopFn stop_now, ResolveFn resolve_one,
                        std::size_t max_result_bytes) {
    FileNames out;
    out.status = BoundedStatus::Completed;
    out.entries.reserve(ids.size());
    std::size_t bytes = 0;
    std::uint32_t unattempted = 0; // the code every remaining id gets, once one is set
    for (const NtfsFileId& id : ids) {
        if (unattempted == 0 && out.processed != 0 && stop_now())
            unattempted = kNamesTimeBudgetCode;
        if (unattempted != 0) {
            FileNameEntry skipped;
            skipped.win_error = unattempted;
            out.entries.push_back(std::move(skipped));
            continue;
        }
        FileNameEntry entry = resolve_one(id);
        ++out.processed;
        for (const std::u16string& path : entry.paths)
            bytes += path.size() * sizeof(char16_t);
        out.entries.push_back(std::move(entry));
        if (bytes > max_result_bytes)
            unattempted = kNamesSizeCapCode;
    }
    return out;
}

/// The record number of an NTFS file id: its low 48 bits. The high 16 are the sequence number,
/// which the self-link comparison ignores, so `own_id` may carry 0 there.
inline constexpr std::uint64_t kNtfsRecordNumberMask = 0x0000FFFFFFFFFFFFULL;

/// Appends to `entry.paths` one path per link of the file `own_id`: the path of the link's parent
/// directory, from `parent_path_of(parent_id)` (empty when it could not be read), then a separator
/// unless the parent already ends in one, then the name. A link whose parent has the file's own
/// record number is a self link (on a consistent volume only the root directory has one): its path
/// is the parent path alone, since the parent is the file itself. That is keyed on the ids, never
/// on the self link's name ".", so another file given that name does not read as its parent. A
/// link whose parent path is empty is dropped and sets `entry.truncated`: a path is never guessed.
/// So is a link whose own name holds a backslash: the answer joins components with one, so its
/// reader could not tell that name from two. (A parent's stored name holding one is already joined
/// into `parent_path_of`'s answer and cannot be told here.)
/// Before each link after the first it asks stop_now(); once true the remaining links are dropped
/// and `entry.truncated` is set, so one file with many links cannot run past the budget. The first
/// link is always resolved, the same rule as resolve_names.
template <typename StopFn, typename ParentFn>
void append_link_paths(const std::vector<yuzu::shared::ntfs::FileLink>& links,
                       std::uint64_t own_id, StopFn stop_now, ParentFn parent_path_of,
                       FileNameEntry& entry) {
    for (std::size_t i = 0; i < links.size(); ++i) {
        if (i != 0 && stop_now()) {
            entry.truncated = true;
            return;
        }
        const std::u16string& dir = parent_path_of(links[i].parent_id);
        if (dir.empty()) {
            entry.truncated = true;
            continue;
        }
        if (((links[i].parent_id ^ own_id) & kNtfsRecordNumberMask) == 0)
            entry.paths.push_back(dir);
        else if (links[i].name.find(u'\\') != std::u16string::npos)
            entry.truncated = true;
        else
            entry.paths.push_back(dir.back() == u'\\' ? dir + links[i].name
                                                      : dir + u'\\' + links[i].name);
    }
}

} // namespace yuzu::agent::win::detail
