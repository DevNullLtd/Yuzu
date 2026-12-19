// The mount-table fixtures the unit suites share: the generator of a table with a given number of network mounts (the cap
// cases of the consumers), and the listed reading of mountinfo text, pure and portable. Header-only, no I/O.
#pragma once

#include <mount_table_read.hpp>
#include <network_fstype.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::test {

/// `count` well-formed nfs4 lines at /mnt/n<first> ... /mnt/n<first + count - 1>.
[[nodiscard]] inline std::string network_mount_lines(std::size_t count, std::size_t first = 0) {
    std::string text;
    for (std::size_t i = first; i < first + count; ++i)
        text += "30 22 0:25 / /mnt/n" + std::to_string(i) + " rw - nfs4 srv:/e rw\n";
    return text;
}

/// The mount points of the listed network types in `text`, in table order, and the lines the parser refused.
struct ListedMounts {
    std::vector<std::string> points;
    std::size_t malformed{0};
};

[[nodiscard]] inline ListedMounts listed_network_mounts(std::string_view text) {
    const auto table = yuzu::shared::mount_entries(text);
    ListedMounts out;
    out.malformed = table.malformed;
    for (const auto& e : table.entries)
        if (yuzu::shared::is_network_fstype(e.fstype))
            out.points.push_back(e.mount_point);
    return out;
}

#if !defined(_WIN32)
/// What a consumer's composition reads from `table` served whole: the stream reader, the keep rule of the network mounts
/// and the one reduction (network_mounts_of).
[[nodiscard]] inline yuzu::shared::fs_walk::NetworkMounts listed_read_of(std::string table) {
    namespace fw = yuzu::shared::fs_walk;
    const fw::ReadChunk serve = [table = std::move(table), pos = std::size_t{0}](char* buf, std::size_t len) mutable -> ssize_t {
        const std::size_t n = std::min(len, table.size() - pos);
        std::copy_n(table.data() + pos, n, buf);
        pos += n;
        return static_cast<ssize_t>(n);
    };
    return fw::network_mounts_of(fw::read_mount_entries_stream(serve, fw::keeps_network_mount));
}
#endif

} // namespace yuzu::test
