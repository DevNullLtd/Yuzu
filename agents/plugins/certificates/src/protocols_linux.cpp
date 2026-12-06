/**
 * protocols_linux.cpp -- the one translation unit that names the bounded content reader: it defines the
 * reader call every OS shares (read_chunk_call) and the Linux boundaries of the protocol report. Every
 * decision (the status mapping, the mount-table rule, the typing of a directory, the bounds) is in
 * protocols_legs.hpp; this file only makes the OS calls.
 *
 * FILES. One file is read whole through the agent-core bounded content reader
 * (yuzu::agent::read_file_content_chunk, ADR-3008), at most kMaxConfigBytes. The reader reads a regular
 * file only and follows no link or reparse point; it refuses a path on a refused mount and a file on a
 * network, FUSE or pseudo filesystem. file_content_read.hpp has its full statement, and the residuals it
 * cannot close are this report's too:
 *   - a file swapped for a cloud placeholder between the reader's probe and its data open gets a
 *     data-capable open (Windows), and one that becomes a placeholder after the data-handle check is read;
 *   - a hydrated cloud file reads as a plain file, and whether an attribute-only open recalls a file is
 *     unmeasured (#9317);
 *   - the refused-mount list is a test of spelling: a mount nothing names is opened, and a hang on one
 *     holds the reader's one slot until the OS returns (ADR-3008 D7);
 *   - a read can run one chunk call past the slice deadline (the clock is asked between chunks;
 *     kFileContentDeadline bounds the call).
 *
 * DIRECTORIES. One level through the shared no-link walker leg (make_fs_ops), after the one-byte typing
 * call of list_config_dir. The listing runs on the action thread with no deadline on one call, so a dead
 * mount nothing names can hold it (the same residual); the slice clock is asked only between calls.
 *
 * INTEGRITY OF A READ (#9364: the first consumer states its control). A file is read in up to 33 chunk
 * calls (kMaxConfigBytes / 256 KiB, plus the one that carries the byte proving it over-size), the file
 * opened again for each. The control is
 * fs_read::read_bounded's stamp check: every chunk must carry the stamp of the first one (device, file id,
 * size, modification time and the OS's change time), a moved stamp ends the read `changed` with no bytes,
 * and the file is then reported unreadable with none of it parsed. No second control is added: the rows are
 * allow-listed settings scoped to a source, and no hash or certificate identity is derived from the text.
 * What the stamp cannot see is the reader's own list (fs_read.hpp, #9364): a same-size rewrite inside one
 * timestamp tick of the volume; any rewrite on a volume that keeps no change time (FAT, exFAT); a mapped
 * write whose times have not moved yet; and, on Windows, a writer that sets the change time back. Such a
 * rewrite can show a mix of the old and the new settings in one source, which is as far as a read of a
 * configuration file that is being rewritten can be trusted.
 */
#include "protocols_legs.hpp"

#include <yuzu/agent/file_content_read.hpp>

#if defined(__linux__)
#include <fs_walk_posix.hpp>
#include <posix_secure_read.hpp>
#endif

namespace yuzu::certificates_protocols {

ReaderCall read_chunk_call(const std::string& path, const std::vector<std::string>& refused_mounts, std::uint64_t offset,
                           std::size_t max_bytes) {
    const auto r = yuzu::agent::read_file_content_chunk(path, refused_mounts, offset, max_bytes,
                                                        yuzu::agent::kFileContentDeadline);
    return ReaderCall{yuzu::agent::chunk_of(r), r.status};
}

#if defined(__linux__)

Boundaries make_os_boundaries(std::chrono::steady_clock::time_point deadline) {
    // The network mounts of this process's mount table. A table that cannot be read in full refuses every
    // read and listing (mount_table_unreadable): it is not an empty host.
    const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", 16 * 1024 * 1024);
    const RefusedMounts mounts = linux_refused_mounts(table.ok(), table.data);
    const auto ops = std::make_shared<const yuzu::shared::fs_walk::FsOps>(
        yuzu::shared::fs_walk::make_fs_ops(mounts.value_or(std::vector<std::string>{})));
    Boundaries b;
    b.read_file = [mounts, deadline](const std::string& path) {
        return read_config_file(path, mounts, deadline, read_chunk_call, steady_now);
    };
    b.list_dir = [ops, mounts](const std::string& dir, std::size_t max) {
        return list_config_dir(*ops, dir, max, mounts, read_chunk_call);
    };
    b.out_of_time = [deadline] { return steady_now() >= deadline; };
    return b;
}

#endif // defined(__linux__)

} // namespace yuzu::certificates_protocols
