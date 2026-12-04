/**
 * protocols_macos.cpp -- the macOS boundaries of the protocol report. Every decision, including the
 * /etc, /var and /tmp to /private alias (macos_private_alias), is in protocols_legs.hpp; the file and
 * directory binding is shared (protocols_reader.cpp).
 *
 * No argv runner exists: mac.profiles makes no call and reports `profiles_not_readable` until
 * its spike proves `/usr/bin/profiles show -output stdout-xml`; the runner is then added together with its
 * sink-manifest row (docs/agent-spawn-sink-manifest.md).
 */
#include "protocols_legs.hpp"

#if defined(__APPLE__)

#include <fs_walk_posix.hpp>
#include <macos_network_mounts.hpp>

namespace yuzu::certificates_protocols {

Boundaries make_os_boundaries(std::chrono::steady_clock::time_point deadline) {
    // A table that reads zero entries is a failed read: nullopt refuses every read and listing
    // (mount_table_unreadable), it is not an empty host.
    const RefusedMounts mounts = yuzu::shared::read_macos_network_mounts();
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

} // namespace yuzu::certificates_protocols

#endif // defined(__APPLE__)
