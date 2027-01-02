/**
 * mount_table_read.hpp -- the bounded reading of a mount table: the chunk and line loop that streams a
 * /proc/<pid>/mountinfo-format table, the stream readers over it, and the one read of the host's table per OS
 * (read_mount_table, read_strict_network_mounts, read_network_mounts). One reading of the table for the file search,
 * the component inventory, the certificates walk and the plugins that judge a path against it.
 *
 * Linux reads /proc/<pid>/mountinfo hop by hop from "/", streamed, never held whole. macOS reads
 * getmntinfo_r_np(MNT_NOWAIT), the kernel's cache. Every parsed mount goes to a rule before anything is dropped:
 * keep_mounts for a table, StrictNetworkMounts for the strict reading (the path guard's, and the certificates discover,
 * scan and protocols reads on Linux), which refuses a table with a row the parser cannot take. A table that yields no
 * entry is a failed read on either OS (the kernel always lists the root).
 *
 * Read-only, no process, no network. Header-only (agents/shared is header-only by rule): every function is inline.
 * The whole body is compiled out on Windows, which has no mount table.
 */
#pragma once

#if !defined(_WIN32)

#include <network_fstype.hpp>
#include <proc_visibility.hpp>
#if defined(__linux__)
#include <posix_secure_read.hpp>
#elif defined(__APPLE__)
#include <macos_network_mounts.hpp>
#endif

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
#include <unistd.h>

namespace yuzu::shared::fs_walk {

/// A real mountinfo table runs to tens of megabytes on a container host; past this it is refused.
inline constexpr std::size_t kMaxMountTable = 256u * 1024 * 1024;

/// Test seam: one read(2) of the mount table. Bytes read, 0 at end of table, or -1 with errno set.
using ReadChunk = std::function<ssize_t(char* buf, std::size_t len)>;

/// The most one mount-table read keeps: the entries `keep` accepts, one per mount point (the last entry of a mount
/// point replacing an earlier one: an overmount shadows what it covers), PLUS the covered points kept beside them
/// (MountTable::covered_network). A point that is both kept and covered counts twice; the network-mount read records
/// none (its answer drops them). A table with more is a failed read, never a truncated one.
inline constexpr std::size_t kMaxKeptMounts = 16'384;

/// The most bytes of overlay options one kept table holds for the overlays other than the root's: the layers an
/// overlay root can rest on. Past it an overlay is kept without options, so a layer on it is unjudged, never local.
inline constexpr std::size_t kMaxOverlayOptionBytes = 8u * 1024 * 1024;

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

// stream_mount_lines with each batch parsed (shared::mount_entries) and handed to `take`, which answers false to abandon
// the read. false too when the whole table yielded no entry, whatever `take` kept of them: a table with nothing to
// read in it (no bytes, blank lines, lines the parser refused) is a failed read, never "no mounts" (the kernel always
// lists the root).
template <typename Take>
[[nodiscard]] inline bool stream_mount_tables(const ReadChunk& read_chunk, std::size_t max_total, Take&& take) {
    bool any_entry = false;
    const bool ok = stream_mount_lines(read_chunk, max_total, [&](std::string_view lines) {
        shared::MountTable batch = shared::mount_entries(lines);
        any_entry = any_entry || !batch.entries.empty();
        return take(std::move(batch));
    });
    return ok && any_entry;
}

} // namespace posix_detail

/// The entries a mount-table read has kept so far: the table, and the index of each mount point in it.
struct KeptMounts {
    shared::MountTable table;
    std::unordered_map<std::string, std::size_t> at; // mount point -> its index in table.entries
    std::size_t overlay_bytes{0};                    // options kept for overlays other than the root's
    bool record_covered{true}; // false: the caller drops table.covered_network, so no point is recorded or counted
};

/// THE keep-and-bound rule of a mount-table read, applied to one parsed batch: an entry `keep` accepts (an empty
/// `keep` accepts all) is kept, the last entry of a mount point replacing an earlier one (an overmount shadows what it
/// covers, and one `keep` refuses removes the entry it covers), and the malformed-line count is added up. A kept
/// network or strict-network mount (an autofs trigger excepted) or overlay leaves its mount point in
/// table.covered_network, once, when an entry `keep` refuses covers it, whatever that entry's type, or when a kept
/// entry covers it that is not a network type or is an autofs trigger; a covered autofs trigger leaves none. false
/// when the entries and the covered points together would pass `max_kept`, so a batch of more than `max_kept` DISTINCT
/// mount points does: the read has then failed, and what `kept` holds is never to be used. Pure: no read, no OS call.
[[nodiscard]] inline bool keep_mounts(KeptMounts& kept, shared::MountTable batch, const MountKeep& keep,
                                      std::size_t max_kept) {
    kept.table.malformed += batch.malformed;
    // A covered entry gives the option bytes it holds back to the budget.
    const auto release = [&kept](const shared::MountEntry& gone) {
        if (gone.fstype == "overlay" && gone.mount_point != "/")
            kept.overlay_bytes -= gone.super_options.size();
    };
    // A network type other than an autofs trigger.
    const auto network_share = [](const shared::MountEntry& m) {
        return m.fstype != "autofs" &&
               (shared::is_network_mount_fstype(m.fstype) || shared::is_strict_network_fstype(m.fstype));
    };
    // Which covered entries leave their point: the network types (but for an autofs trigger) and overlays, whose
    // layer list is not kept once covered, so a layer below the point is treated as not local.
    const auto leaves_point = [&network_share](const shared::MountEntry& m) {
        return m.fstype == "overlay" || network_share(m);
    };
    // Records a covered point, once; false when the bound is full.
    const auto cover = [&kept, max_kept](const std::string& point) {
        if (!kept.record_covered || kept.table.covered_network.contains(point))
            return true;
        if (kept.table.entries.size() + kept.table.covered_network.size() >= max_kept)
            return false;
        kept.table.covered_network.insert(point);
        return true;
    };
    for (auto& e : batch.entries) {
        const auto it = kept.at.find(e.mount_point);
        if (keep && !keep(e)) {
            // A later mount the rule refuses still covers the earlier one at its mount point: drop what it shadows.
            if (it != kept.at.end()) {
                const std::size_t gone = it->second;
                const bool was_evidence = leaves_point(kept.table.entries[gone]);
                release(kept.table.entries[gone]);
                kept.table.entries.erase(kept.table.entries.begin() + static_cast<std::ptrdiff_t>(gone));
                kept.at.erase(it);
                for (auto& [point, index] : kept.at)
                    if (index > gone)
                        --index;
                if (was_evidence && !cover(e.mount_point))
                    return false;
            }
            continue;
        }
        // A kept table holds no options but overlays' (the rule of a container's root filesystem reads its layers and
        // those of the overlays they rest on, shared::overlay_backing): the root overlay's always, any other's while
        // the table's total is within kMaxOverlayOptionBytes (a covered overlay's
        // bytes are returned to it). The strict rule reads them as parsed.
        const bool overlay = e.fstype == "overlay";
        if (it != kept.at.end())
            release(kept.table.entries[it->second]);
        if (overlay && e.mount_point != "/" && kept.overlay_bytes + e.super_options.size() <= kMaxOverlayOptionBytes)
            kept.overlay_bytes += e.super_options.size();
        else if (!overlay || e.mount_point != "/")
            std::string().swap(e.super_options);
        if (it != kept.at.end()) {
            if (leaves_point(kept.table.entries[it->second]) && !network_share(e) && !cover(e.mount_point))
                return false;
            kept.table.entries[it->second] = std::move(e);
            continue;
        }
        if (kept.table.entries.size() + kept.table.covered_network.size() >= max_kept)
            return false;
        kept.at.emplace(e.mount_point, kept.table.entries.size());
        kept.table.entries.push_back(std::move(e));
    }
    return true;
}

/// Streams a /proc/<pid>/mountinfo-format table through `read_chunk` and returns the entries `keep`
/// accepts (an empty `keep` accepts all), with the malformed-line count of the whole table. It shares
/// one chunk and line loop with read_strict_network_mounts_stream and hands every batch of complete lines to
/// shared::mount_entries(), so the table is never held whole. nullopt when the table cannot be had in full (a failed
/// read, a table over `max_total`, a line over 1 MiB), when it yields no entry at all (no bytes, blank lines, lines the
/// parser refused: the kernel always lists the root) and when the kept entries plus the covered points
/// (MountTable::covered_network) would pass `max_kept`: a mount the caller did not see is not "no mount".
///
/// `stop` (when set) is asked before EVERY read; once it answers true no further read is made and the answer is
/// nullopt, the same as for a failed read: a caller that needs to tell them apart asks its own stop flag.
[[nodiscard]] inline std::optional<shared::MountTable>
read_mount_entries_stream(const ReadChunk& read_chunk, const MountKeep& keep,
                          std::size_t max_total = kMaxMountTable, std::size_t max_kept = kMaxKeptMounts,
                          const std::function<bool()>& stop = {}, bool record_covered = true) {
    const ReadChunk polled = [&read_chunk, &stop](char* buf, std::size_t len) -> ssize_t {
        if (stop && stop()) {
            errno = ECANCELED; // not EINTR: the stream does not retry it
            return -1;
        }
        return read_chunk(buf, len);
    };
    KeptMounts kept;
    kept.record_covered = record_covered;
    const bool ok = posix_detail::stream_mount_tables(polled, max_total, [&](shared::MountTable batch) {
        return keep_mounts(kept, std::move(batch), keep, max_kept);
    });
    if (!ok)
        return std::nullopt;
    return std::move(kept.table);
}

/// The mount points of the strict network mounts (shared::StrictNetworkMounts) in a /proc/<pid>/mountinfo-format
/// table streamed through `read_chunk`: every batch of complete lines is parsed (shared::mount_entries) and its entries
/// go to the rule, and the answer is asked for once, after the whole table, so an overlay listed before its backing
/// mount is decided against it, whatever the chunking. nullopt when the table cannot be had in full (a failed read, a
/// table over `max_total`, a line over 1 MiB), when a line yields no entry (mount_entries counts it malformed, an
/// unterminated last line included) and when the table yields no entry at all: a caller never reads past a row it
/// cannot parse, and never gets the part read so far.
[[nodiscard]] inline std::optional<std::vector<std::string>>
read_strict_network_mounts_stream(const ReadChunk& read_chunk, std::size_t max_total = kMaxMountTable) {
    shared::StrictNetworkMounts rule;
    const bool ok = posix_detail::stream_mount_tables(read_chunk, max_total, [&rule](const shared::MountTable& batch) {
        if (batch.malformed != 0)
            return false; // a row the parser cannot take abandons the read
        for (const auto& e : batch.entries)
            rule.add(e);
        return true;
    });
    if (!ok)
        return std::nullopt;
    return rule.finish();
}

/// Whether the host's /proc shows every account's processes (proc_visibility.hpp), judged from a /proc/<pid>/mountinfo-format
/// table streamed through `read_chunk`: the LAST entry whose mount point is `/proc` and whose type is `proc` decides,
/// through hidepid_visibility over its super-options. unknown when the table cannot be had in full (a failed read, a
/// table over `max_total`, a line over 1 MiB), when a row the parser cannot take is anywhere in it, when it yields no
/// entry at all and when no entry is a /proc mount: a table read in part never answers visible or hidden.
[[nodiscard]] inline ProcVisibility read_proc_visibility_stream(const ReadChunk& read_chunk,
                                                                std::size_t max_total = kMaxMountTable,
                                                                bool needs_contents = false) {
    std::optional<ProcVisibility> verdict;
    const bool ok = posix_detail::stream_mount_tables(read_chunk, max_total, [&verdict, needs_contents](const shared::MountTable& batch) {
        if (batch.malformed != 0)
            return false; // a row the parser cannot take abandons the read
        for (const auto& e : batch.entries)
            if (e.mount_point == "/proc" && e.fstype == "proc")
                verdict = hidepid_visibility(e.super_options, needs_contents);
        return true;
    });
    return ok ? verdict.value_or(ProcVisibility::unknown) : ProcVisibility::unknown;
}

/// The network mounts one mount-table read found, and whether that is all of them. `mounts` holds every well-formed
/// network mount that was parsed (empty when the read failed). `complete` is false when the read failed or a line
/// could not be parsed: a caller refuses the table on it (whole_mounts), and none keeps `mounts` as a partial guard.
struct NetworkMounts {
    std::vector<std::string> mounts;
    bool complete{false};
};

/// The keep rule of the network-mount reads: an entry of a listed network filesystem type (shared::is_network_fstype).
[[nodiscard]] inline bool keeps_network_mount(const shared::MountEntry& e) {
    return shared::is_network_fstype(e.fstype);
}

/// A mount-table read already kept to the network entries, as the one reduction every consumer shares. Pure: no read,
/// no OS call. A failed read (nullopt) is an incomplete answer with no mounts; a line the parser refused leaves the
/// mounts it did parse and makes the answer incomplete.
[[nodiscard]] inline NetworkMounts network_mounts_of(const std::optional<shared::MountTable>& table) {
    NetworkMounts out;
    if (!table)
        return out;
    out.mounts.reserve(table->entries.size());
    for (const auto& e : table->entries)
        out.mounts.push_back(e.mount_point);
    out.complete = table->malformed == 0;
    return out;
}

/// The network mounts of a /proc/<pid>/mountinfo-format table streamed through `read_chunk`. The covered points are
/// not recorded, since network_mounts_of drops them, so they take no room in the bound.
[[nodiscard]] inline NetworkMounts read_network_mounts_stream(const ReadChunk& read_chunk) {
    return network_mounts_of(read_mount_entries_stream(read_chunk, keeps_network_mount, kMaxMountTable,
                                                       kMaxKeptMounts, {}, /*record_covered=*/false));
}

/// The mounts of a read that is whole: nullopt unless `read.complete`, so a caller that must not plan with part of a
/// guard (a read that failed, or a line the parser refused) gets no list at all. Pure: no read, no OS call.
[[nodiscard]] inline std::optional<std::vector<std::string>> whole_mounts(NetworkMounts read) {
    if (!read.complete)
        return std::nullopt;
    return std::move(read.mounts);
}

#if defined(__linux__)

namespace posix_detail {

/// This process's mountinfo reached hop by hop from an open /proc directory with no link followed (the numeric
/// directory of getpid(), then `mountinfo`), and `use(read_chunk)` over the open file. nullopt when it cannot be opened.
/// `use` answers an optional, which is what this returns.
template <typename Use>
[[nodiscard]] inline auto with_mountinfo_at(int proc_fd, Use&& use) -> decltype(use(std::declval<const ReadChunk&>())) {
    const std::string pid = std::to_string(::getpid());
    const shared::DirOpen mine = shared::open_dir_no_follow_at(proc_fd, pid.c_str());
    if (!mine.opened())
        return std::nullopt;
    const shared::FileOpen table = shared::open_file_no_follow_at(mine.dir.fd(), "mountinfo");
    if (!table.opened())
        return std::nullopt;
    return use(ReadChunk{[fd = table.file.fd()](char* buf, std::size_t len) { return ::read(fd, buf, len); }});
}

/// /proc/<pid>/mountinfo reached hop by hop from "/" with no link followed (/proc/self is itself a link):
/// with_mountinfo_at over the opened /proc directory. nullopt when it cannot be opened.
template <typename Use>
[[nodiscard]] inline auto with_mountinfo(Use&& use) -> decltype(use(std::declval<const ReadChunk&>())) {
    const shared::DirOpen top = shared::open_dir_no_follow("/");
    if (!top.opened())
        return std::nullopt;
    const shared::DirOpen proc = shared::open_dir_no_follow_at(top.dir.fd(), "proc");
    if (!proc.opened())
        return std::nullopt;
    return with_mountinfo_at(proc.dir.fd(), std::forward<Use>(use));
}

} // namespace posix_detail

/// The host's mount table, streamed through `keep` (an empty `keep` accepts all). nullopt when it cannot be had in
/// full and when `stop` answers true before a read: see read_mount_entries_stream.
[[nodiscard]] inline std::optional<shared::MountTable> read_mount_table(const MountKeep& keep,
                                                                       std::size_t max_kept = kMaxKeptMounts,
                                                                       const std::function<bool()>& stop = {}) {
    return posix_detail::with_mountinfo([&](const ReadChunk& chunk) {
        return read_mount_entries_stream(chunk, keep, kMaxMountTable, max_kept, stop);
    });
}

/// The host's strict network mounts (read_strict_network_mounts_stream over its mount table); nullopt when the table
/// cannot be had in full or a line of it cannot be parsed, which a caller must treat as a refusal, never as "no network
/// mounts".
[[nodiscard]] inline std::optional<std::vector<std::string>>
read_strict_network_mounts(std::size_t max_total = kMaxMountTable) {
    return posix_detail::with_mountinfo(
        [&](const ReadChunk& chunk) { return read_strict_network_mounts_stream(chunk, max_total); });
}

/// Whether this process's /proc shows every account's processes: this process's mountinfo, reached from the open /proc
/// directory `proc_fd`, through read_proc_visibility_stream. unknown when the table cannot be opened or read.
[[nodiscard]] inline ProcVisibility read_proc_visibility(int proc_fd, std::size_t max_total = kMaxMountTable,
                                                         bool needs_contents = false) {
    return posix_detail::with_mountinfo_at(
               proc_fd,
               [max_total, needs_contents](const ReadChunk& chunk) -> std::optional<ProcVisibility> {
                   return read_proc_visibility_stream(chunk, max_total, needs_contents);
               })
        .value_or(ProcVisibility::unknown);
}

/// The host's network mounts: /proc/<pid>/mountinfo through read_network_mounts_stream.
[[nodiscard]] inline NetworkMounts read_network_mounts() {
    return posix_detail::with_mountinfo([](const ReadChunk& chunk) -> std::optional<NetworkMounts> {
               return read_network_mounts_stream(chunk);
           })
        .value_or(NetworkMounts{});
}

#elif defined(__APPLE__)

/// The host's mount table: getmntinfo_r_np(MNT_NOWAIT), the kernel's cache, answered without a call into any server.
/// The same keep rule as the Linux read; a table of zero entries is a failed read (the root mount is always listed),
/// as is one whose kept entries plus covered points (MountTable::covered_network) would pass `max_kept`.
[[nodiscard]] inline std::optional<shared::MountTable> read_mount_table(const MountKeep& keep,
                                                                       std::size_t max_kept = kMaxKeptMounts) {
    return shared::with_macos_mount_table([&](const struct statfs* table, int n) -> std::optional<shared::MountTable> {
        KeptMounts kept;
        if (!keep_mounts(kept, shared::macos_mount_entries(table, n), keep, max_kept))
            return std::nullopt;
        return std::move(kept.table);
    });
}

/// The host's strict network mounts: a mount is one when its filesystem type is a network one
/// (shared::is_network_mount_fstype), with the Data-volume spelling of each (macos_network_mounts.hpp). The kernel's
/// table is not a byte stream, so there is no byte bound to take.
[[nodiscard]] inline std::optional<std::vector<std::string>> read_strict_network_mounts(std::size_t = kMaxMountTable) {
    return shared::read_macos_network_mounts();
}

/// The host's network mounts: the kernel's table filtered to the network types, each in both Data-volume spellings
/// (read_macos_network_mounts). The table has no line to fail to parse, so it is complete whenever it was read.
[[nodiscard]] inline NetworkMounts read_network_mounts() {
    auto mounts = shared::read_macos_network_mounts();
    if (!mounts)
        return {};
    return {std::move(*mounts), true};
}

#endif

} // namespace yuzu::shared::fs_walk

#endif // !defined(_WIN32)
