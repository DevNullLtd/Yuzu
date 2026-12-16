#pragma once

/**
 * open_descriptors_win.hpp -- the Windows side of the open descriptor listing
 * (open_descriptors.hpp). No Windows call or type: the agent-core reader binds them, and this text
 * is tested with fixtures on every host.
 *
 * The listing starts from one system handle snapshot. A kernel object address in it is an in-memory
 * key only: it never reaches a row, a log line or an error.
 */

#include <open_descriptors.hpp>
#include <process_detail_win.hpp> // detail::load_at, snapshot_capacity_for, win_cause

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace yuzu::shared {

// ── the handle snapshot ─────────────────────────────────────────────────────

/// x64 SYSTEM_HANDLE_INFORMATION_EX offsets: a header that starts with the entry count, then the
/// entries.
namespace syshandle {
inline constexpr std::size_t kHeaderSize = 16, kEntrySize = 40, kObject = 0, kUniqueProcessId = 8,
                             kHandleValue = 16, kObjectTypeIndex = 30;
} // namespace syshandle

/// The most memory the handle snapshot may take: the ceiling snapshot_capacity_for holds.
inline constexpr std::size_t kMaxSystemHandleSnapshotBytes = kMaxSystemProcessSnapshotBytes;

struct WinHandleEntry {
    std::uint64_t object{0}; ///< kernel object address, 0 for a caller that may not read it
    std::uint64_t value{0};  ///< the handle value in its process
    std::uint32_t pid{0};
    std::uint16_t type{0}; ///< object type index
};

enum class HandleWalkEnd {
    malformed, ///< no header, a count the buffer cannot hold, or a pid wider than 32 bits
    empty,     ///< a well-formed snapshot with no entry
    complete   ///< every entry was passed on
};

/// Calls `each(entry)` for the entries of `buf`. What was passed on is a listing only when the
/// answer is `complete`.
template <class Each>
HandleWalkEnd walk_handle_snapshot(std::span<const unsigned char> buf, Each&& each) {
    using detail::load_at;
    if (buf.size() < syshandle::kHeaderSize)
        return HandleWalkEnd::malformed;
    const auto count = load_at<std::uint64_t>(buf, 0);
    if (count > (buf.size() - syshandle::kHeaderSize) / syshandle::kEntrySize)
        return HandleWalkEnd::malformed;
    for (std::size_t i = 0; i < count; ++i) {
        const auto at = buf.subspan(syshandle::kHeaderSize + i * syshandle::kEntrySize);
        const auto pid = load_at<std::uint64_t>(at, syshandle::kUniqueProcessId);
        if (pid > std::numeric_limits<std::uint32_t>::max())
            return HandleWalkEnd::malformed;
        each(WinHandleEntry{.object = load_at<std::uint64_t>(at, syshandle::kObject),
                            .value = load_at<std::uint64_t>(at, syshandle::kHandleValue),
                            .pid = static_cast<std::uint32_t>(pid),
                            .type = load_at<std::uint16_t>(at, syshandle::kObjectTypeIndex)});
    }
    return count == 0 ? HandleWalkEnd::empty : HandleWalkEnd::complete;
}

/// The object type index of this process's handle `own_handle`: the reader holds NUL open there, so
/// the index is the File type's. Nothing when the snapshot is not a listing or lacks the handle.
inline std::optional<std::uint16_t> file_type_index(std::span<const unsigned char> buf,
                                                    std::uint32_t own_pid,
                                                    std::uint64_t own_handle) {
    std::optional<std::uint16_t> found;
    const HandleWalkEnd end = walk_handle_snapshot(buf, [&](const WinHandleEntry& entry) {
        if (entry.pid == own_pid && entry.value == own_handle)
            found = entry.type;
    });
    return end == HandleWalkEnd::complete ? found : std::nullopt;
}

// ── the File handles of each pid ────────────────────────────────────────────

/// A handle value as a handle table holds it: non-zero and a multiple of four, which the
/// current-process and current-thread pseudo-handles are not. No other value is duplicated.
constexpr bool handle_value_is_plain(std::uint64_t value) {
    return value != 0 && value % 4 == 0;
}

/// The File handles of one snapshot, sorted by pid and then value. `listed` false: the snapshot is
/// not a listing, or lacks the probe handle that names the File type; there are no entries then.
struct WinFileHandles {
    bool listed{false};
    std::vector<WinHandleEntry> entries;
};
static_assert(kMaxSystemHandleSnapshotBytes / syshandle::kEntrySize * sizeof(WinHandleEntry) <=
                  kMaxSystemHandleSnapshotBytes,
              "the collected handles stay under the snapshot ceiling");

inline WinFileHandles collect_file_handles(std::span<const unsigned char> buf,
                                           std::uint32_t own_pid, std::uint64_t own_handle) {
    WinFileHandles out;
    const std::optional<std::uint16_t> type = file_type_index(buf, own_pid, own_handle);
    if (!type)
        return out;
    walk_handle_snapshot(buf, [&](const WinHandleEntry& entry) {
        if (entry.type == *type && handle_value_is_plain(entry.value))
            out.entries.push_back(entry);
    });
    std::ranges::sort(out.entries, {},
                      [](const WinHandleEntry& e) { return std::pair{e.pid, e.value}; });
    out.listed = true;
    return out;
}

/// One process's File handles: at most the cap asked for, and whether more exist.
struct WinPidHandles {
    std::span<const WinHandleEntry> handles;
    bool more{false};
};

inline WinPidHandles handles_of(const WinFileHandles& all, std::uint32_t pid,
                                std::size_t per_process_cap) {
    const auto range = std::ranges::equal_range(all.entries, pid, {}, &WinHandleEntry::pid);
    const std::size_t count = range.size();
    return {{range.begin(), std::min(count, per_process_cap)}, count > per_process_cap};
}

} // namespace yuzu::shared
