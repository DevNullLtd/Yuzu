/**
 * protocols_macos.cpp -- the macOS boundaries of the protocol report. Every decision, including the
 * /etc, /var and /tmp to /private alias (macos_private_alias), is in protocols_legs.hpp; the file and
 * directory binding is shared (protocols_reader.cpp).
 *
 * No process is spawned: mac.profiles and mac.managed_prefs are unsupported sources (a closed reason in
 * their coverage rows) and make no call. A runner would be added together with its row in
 * docs/agent-spawn-sink-manifest.md.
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
    return make_posix_boundaries(mounts, yuzu::shared::fs_walk::make_fs_ops(mounts.value_or(std::vector<std::string>{})),
                                 deadline);
}

} // namespace yuzu::certificates_protocols

#endif // defined(__APPLE__)
