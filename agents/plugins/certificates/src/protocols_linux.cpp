/**
 * protocols_linux.cpp -- the Linux boundaries of the protocol report. Every decision (the status mapping,
 * the mount-table rule, the typing of a directory, the bounds) is in protocols_legs.hpp; this file only
 * makes the OS calls. The bounded content read it binds, and what its residuals are, is in
 * protocols_reader.cpp.
 *
 * DIRECTORIES. One level through the shared no-link walker leg (make_fs_ops), after the one-byte typing
 * call of list_config_dir. The listing runs on the action thread with no deadline on one call, so a dead
 * mount nothing names can hold it (the same residual); the slice clock is asked only between calls.
 */
#include "protocols_legs.hpp"

#if defined(__linux__)
#include <fs_walk_posix.hpp>
#include <mount_table_read.hpp>
#endif

namespace yuzu::certificates_protocols {

#if defined(__linux__)

Boundaries make_os_boundaries(std::chrono::steady_clock::time_point deadline) {
    // The strict network mounts of this process's mount table (every FUSE client the list does not know to be local,
    // and an overlay over a network mount, are refused too). A table that cannot be had in full, or has a row the
    // parser cannot take, refuses every read and listing (mount_table_unreadable): it is not an empty host.
    const RefusedMounts mounts = yuzu::shared::fs_walk::read_strict_network_mounts(16 * 1024 * 1024);
    const auto ops = std::make_shared<const yuzu::shared::fs_walk::FsOps>(
        yuzu::shared::fs_walk::make_fs_ops(mounts.value_or(std::vector<std::string>{})));
    Boundaries b;
    b.read_file = [mounts, deadline](const std::string& path) {
        return read_config_file(path, mounts, deadline, read_chunk_call, steady_now);
    };
    b.list_dir = [ops, mounts](const std::string& dir, std::size_t max) {
        return list_config_dir(*ops, dir, max, mounts, read_chunk_call);
    };
    b.read_cert_file = make_cert_file_reader(mounts, deadline);
    b.out_of_time = [deadline] { return steady_now() >= deadline; };
    return b;
}

#endif // defined(__linux__)

} // namespace yuzu::certificates_protocols
