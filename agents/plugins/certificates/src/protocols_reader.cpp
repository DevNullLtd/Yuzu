/**
 * protocols_reader.cpp -- the one translation unit that names the bounded content reader: it defines the
 * reader call every OS shell binds (read_chunk_call). Every decision (the status mapping, the mount-table
 * rule, the typing of a directory, the bounds) is in protocols_legs.hpp; this file only makes the OS call.
 * It is built on every OS.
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
 * INTEGRITY OF A READ (#9364: the first consumer states its control). A file is read in up to 33 chunk
 * calls (kMaxConfigBytes / 256 KiB, plus the one that carries the byte proving it over-size), the file
 * opened again for each. The control is
 * fs_read::read_bounded's stamp check: every chunk must carry the stamp of the first one (device, file id,
 * size, modification time and the OS's change time), a moved stamp ends the read `changed` with no bytes,
 * and the file is then reported unreadable with none of it parsed. No second control is added, for either
 * consumer of this reader: (1) a configuration file, whose rows are allow-listed settings scoped to a source;
 * and (2) a certificate file a binding names (make_cert_file_reader, up to kMaxObjectBytes), whose SHA-256 becomes
 * the binding's cert_id: there the same stamp control applies, and a rewrite it cannot see can give an id no file
 * ever had (or not_a_certificate), never a row of another file's settings.
 * What the stamp cannot see is the reader's own list (fs_read.hpp, #9364): a same-size rewrite inside one
 * timestamp tick of the volume; any rewrite on a volume that keeps no change time (FAT, exFAT); a mapped
 * write whose times have not moved yet; and, on Windows, a writer that sets the change time back. Such a
 * rewrite can show a mix of the old and the new settings in one source, which is as far as a read of a
 * configuration file that is being rewritten can be trusted.
 */
#include "protocols_legs.hpp"

#include <yuzu/agent/file_content_read.hpp>

namespace yuzu::certificates_protocols {

ReaderCall read_chunk_call(const std::string& path, const std::vector<std::string>& refused_mounts, std::uint64_t offset,
                           std::size_t max_bytes) {
    const auto r = yuzu::agent::read_file_content_chunk(path, refused_mounts, offset, max_bytes,
                                                        yuzu::agent::kFileContentDeadline);
    return ReaderCall{yuzu::agent::chunk_of(r), r.status};
}

ReadCertFileFn make_cert_file_reader(const RefusedMounts& refused_mounts, std::chrono::steady_clock::time_point deadline) {
    return [refused_mounts, deadline](const std::string& path, std::string& out) {
        auto r = read_config_file(path, refused_mounts, deadline, read_chunk_call, steady_now, kMaxObjectBytes);
        out = std::move(r.text); // the caller's buffer: the caller wipes it
        return r.status;
    };
}

} // namespace yuzu::certificates_protocols
