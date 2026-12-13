/**
 * mount_table_read.hpp -- the bounded reading of a mount table: the chunk and line loop that streams a
 * /proc/<pid>/mountinfo-format table, and the two stream readers over it. One reading of the table for the file
 * search, the component inventory, the certificates walk and the plugins that judge a path against it.
 *
 * Read-only, no process, no network. Header-only (agents/shared is header-only by rule): every function is inline.
 * The whole body is compiled out on Windows, which has no mount table.
 */
#pragma once

#if !defined(_WIN32)

#include <network_fstype.hpp>

#include <cerrno>
#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <sys/types.h>

namespace yuzu::shared::fs_walk {

/// A real mountinfo table runs to tens of megabytes on a container host; past this it is refused.
inline constexpr std::size_t kMaxMountTable = 256u * 1024 * 1024;

/// Test seam: one read(2) of the mount table. Bytes read, 0 at end of table, or -1 with errno set.
using ReadChunk = std::function<ssize_t(char* buf, std::size_t len)>;

/// The most distinct mount points one mount-table read keeps (the entries `keep` accepts, the last entry of
/// a mount point replacing an earlier one: an overmount shadows what it covers). A table with more is a
/// failed read, never a truncated one.
inline constexpr std::size_t kMaxKeptMounts = 16'384;

/// Predicate over one parsed mount: true keeps it.
using MountKeep = std::function<bool(const shared::MountEntry&)>;

namespace posix_detail {

inline constexpr std::size_t kMountChunk = 64 * 1024;
inline constexpr std::size_t kMaxMountLine = 1024 * 1024; // a real line is a few KiB; an overlay ~100 KiB

// A container host's table runs to tens of megabytes, so it is streamed line-wise rather than held
// whole. A line longer than kMaxMountLine is a failure, not skipped: skipping would hide a mount from
// the guard. Every completed line is length-checked, not just the unfinished tail. `take` is handed each
// batch of COMPLETE lines (and last the unterminated tail) and answers false to abandon the read. false
// when the table cannot be had in full.
template <typename Take>
[[nodiscard]] inline bool stream_mount_lines(const ReadChunk& read_chunk, std::size_t max_total, Take&& take) {
    std::string chunk(kMountChunk, '\0');
    std::string pending; // the unfinished last line of what has been read so far
    std::size_t total = 0;
    for (;;) {
        const ssize_t n = read_chunk(chunk.data(), chunk.size());
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false; // never the part read so far
        }
        if (n == 0)
            break;
        total += static_cast<std::size_t>(n);
        if (total > max_total)
            return false;
        pending.append(chunk, 0, static_cast<std::size_t>(n));
        std::size_t start = 0;
        for (std::size_t nl; (nl = pending.find('\n', start)) != std::string::npos; start = nl + 1)
            if (nl - start > kMaxMountLine)
                return false;
        if (start > 0) {
            if (!take(std::string_view{pending}.substr(0, start)))
                return false;
            pending.erase(0, start);
        }
        if (pending.size() > kMaxMountLine)
            return false;
    }
    return take(std::string_view{pending});
}

} // namespace posix_detail

/// Streams a /proc/<pid>/mountinfo-format table through `read_chunk` and returns the mount points of
/// the network filesystems in it. nullopt when the table cannot be had in full: a read fails (EINTR is
/// retried), the table runs past `max_total` bytes (kMaxMountTable; a parameter so a test can use a
/// tiny one), or one line is longer than 1 MiB. A failure after some of the table was parsed is
/// nullopt too, never the part read so far: a mount the guard did not see is not "no mount".
/// Platform-independent (it is also what the tests drive); only Linux feeds it a file.
[[nodiscard]] inline std::optional<std::vector<std::string>>
read_mountinfo_stream(const ReadChunk& read_chunk, std::size_t max_total = kMaxMountTable) {
    std::vector<std::string> out;
    const bool ok = posix_detail::stream_mount_lines(read_chunk, max_total, [&out](std::string_view lines) {
        for (auto& m : shared::network_mount_points(lines))
            out.push_back(std::move(m));
        return true;
    });
    if (!ok)
        return std::nullopt;
    return out;
}

/// The entries a mount-table read has kept so far: the table, and the index of each mount point in it.
struct KeptMounts {
    shared::MountTable table;
    std::unordered_map<std::string, std::size_t> at; // mount point -> its index in table.entries
};

/// THE keep-and-bound rule of a mount-table read, applied to one parsed batch: an entry `keep` accepts (an empty
/// `keep` accepts all) is kept, the last entry of a mount point replacing an earlier one (an overmount shadows what it
/// covers), and the malformed-line count is added up. false when the batch would make more than `max_kept` DISTINCT
/// mount points: the read has then failed, and what `kept` holds is never to be used. Pure: no read, no OS call.
[[nodiscard]] inline bool keep_mounts(KeptMounts& kept, shared::MountTable batch, const MountKeep& keep,
                                      std::size_t max_kept) {
    kept.table.malformed += batch.malformed;
    for (auto& e : batch.entries) {
        if (keep && !keep(e))
            continue;
        std::string().swap(e.super_options); // no kept table holds the options: only the strict rule reads them
        if (const auto it = kept.at.find(e.mount_point); it != kept.at.end()) {
            kept.table.entries[it->second] = std::move(e);
            continue;
        }
        if (kept.table.entries.size() >= max_kept)
            return false;
        kept.at.emplace(e.mount_point, kept.table.entries.size());
        kept.table.entries.push_back(std::move(e));
    }
    return true;
}

/// Streams a /proc/<pid>/mountinfo-format table through `read_chunk` and returns the entries `keep`
/// accepts (an empty `keep` accepts all), with the malformed-line count of the whole table. It shares
/// one chunk and line loop with read_mountinfo_stream and hands every batch of complete lines to
/// shared::mount_entries(), so the table is never held whole. nullopt in the same cases as
/// read_mountinfo_stream (a failed read, a table over `max_total`, a line over 1 MiB) and when more
/// than `max_kept` distinct mount points are kept: a mount the caller did not see is not "no mount".
[[nodiscard]] inline std::optional<shared::MountTable>
read_mount_entries_stream(const ReadChunk& read_chunk, const MountKeep& keep,
                          std::size_t max_total = kMaxMountTable, std::size_t max_kept = kMaxKeptMounts) {
    KeptMounts kept;
    const bool ok = posix_detail::stream_mount_lines(read_chunk, max_total, [&](std::string_view lines) {
        return keep_mounts(kept, shared::mount_entries(lines), keep, max_kept);
    });
    if (!ok)
        return std::nullopt;
    return std::move(kept.table);
}

} // namespace yuzu::shared::fs_walk

#endif // !defined(_WIN32)
