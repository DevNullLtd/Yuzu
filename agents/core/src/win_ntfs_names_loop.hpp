#pragma once

/**
 * win_ntfs_names_loop.hpp -- the per-id loop of read_file_names_by_id, and the answer for a whole
 * call that fails. Internal to agent-core. Portable, with no Windows type, so the completeness
 * contract of FileNames is tested on every OS (the precedent is the page loop in
 * win_bounded_run.hpp).
 */

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include <yuzu/agent/win_ntfs_enum.hpp>

namespace yuzu::agent::win::detail {

inline constexpr std::uint32_t kErrorMoreData = 234; // ERROR_MORE_DATA: the result size cap
inline constexpr std::uint32_t kErrorTimeout = 1460; // ERROR_TIMEOUT: the worker's time budget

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

struct NamesLoopResult {
    std::uint32_t processed = 0; ///< ids handed to resolve_one
    std::vector<FileNameEntry> entries;
};

/// Resolves `ids` one by one. ALWAYS returns ids.size() entries, in input order.
///   - Before each id it asks stop_now(). Once that is true, every remaining id gets an entry with
///     win_error 1460 and no paths.
///   - After each resolved id it adds the entry's path bytes to a running total. Once the total
///     passes max_result_bytes, every remaining id gets win_error 234 and no paths.
///   - An id whose resolve_one fails keeps that entry's own win_error and the loop goes on.
/// `processed` counts the ids handed to resolve_one, so a caller resumes from ids[processed].
template <typename StopFn, typename ResolveFn>
NamesLoopResult resolve_names(const std::vector<NtfsFileId>& ids, StopFn stop_now,
                              ResolveFn resolve_one, std::size_t max_result_bytes) {
    NamesLoopResult out;
    out.entries.reserve(ids.size());
    std::size_t bytes = 0;
    std::uint32_t unattempted = 0; // the code every remaining id gets, once one is set
    for (const NtfsFileId& id : ids) {
        if (unattempted == 0 && stop_now())
            unattempted = kErrorTimeout;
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
            unattempted = kErrorMoreData;
    }
    return out;
}

} // namespace yuzu::agent::win::detail
