#pragma once

/**
 * mapped_files_linux.hpp -- the files one Linux process has mapped as code, from /proc/<pid>/maps.
 * Portable and pure: the source is fed by fixtures on every host.
 *
 * A row is a line that is executable, has an inode and names a path. Its identity is the line's own
 * device and inode, which is the superblock's device: on btrfs subvolumes it differs from the
 * st_dev of the file, and the digest of such a file reads `path_unavailable`, never a wrong one.
 */

#include <mapped_files.hpp>
#include <open_descriptors_linux.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::shared {

/// st_dev from the kernel's major and minor numbers, as glibc's makedev encodes them.
[[nodiscard]] constexpr std::uint64_t linux_st_dev(std::uint32_t major, std::uint32_t minor) noexcept {
    return (std::uint64_t{major & 0x00000fffu} << 8) | (std::uint64_t{major & 0xfffff000u} << 32) |
           std::uint64_t{minor & 0x000000ffu} | (std::uint64_t{minor & 0xffffff00u} << 12);
}

/// A line that is not one of /proc/<pid>/maps.
struct MapsLineError {};

namespace detail {

template <typename T> std::optional<T> maps_number(std::string_view text, int base) {
    T value{};
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value, base);
    if (text.empty() || ec != std::errc{} || end != text.data() + text.size())
        return std::nullopt;
    return value;
}

} // namespace detail

/// One line without its newline: `address perms offset major:minor inode [path]`. No row for a line
/// that is not executable, has inode 0 or names no path (`[heap]`, `[vdso]`, anonymous memory). The
/// kernel writes a newline in a path as `\012`; a ` (deleted)` it adds stays in the text and marks
/// the file unlinked.
[[nodiscard]] inline std::expected<std::optional<MappedFile>, MapsLineError>
parse_maps_line(std::string_view line) {
    const std::string_view address = detail::next_token(line);
    const std::string_view perms = detail::next_token(line);
    const std::string_view offset = detail::next_token(line);
    const std::string_view device = detail::next_token(line);
    const std::string_view inode_text = detail::next_token(line);

    const auto dash = address.find('-');
    const auto colon = device.find(':');
    if (dash == std::string_view::npos || colon == std::string_view::npos || perms.size() != 4 ||
        !detail::maps_number<std::uint64_t>(address.substr(0, dash), 16) ||
        !detail::maps_number<std::uint64_t>(address.substr(dash + 1), 16) ||
        !detail::maps_number<std::uint64_t>(offset, 16))
        return std::unexpected(MapsLineError{});
    const auto major = detail::maps_number<std::uint32_t>(device.substr(0, colon), 16);
    const auto minor = detail::maps_number<std::uint32_t>(device.substr(colon + 1), 16);
    const auto inode = detail::maps_number<std::uint64_t>(inode_text, 10);
    if (!major || !minor || !inode)
        return std::unexpected(MapsLineError{});

    const auto start = line.find_first_not_of(" \t"); // the path is the rest, spaces and all
    if (perms[2] != 'x' || *inode == 0 || start == std::string_view::npos || line[start] != '/')
        return std::nullopt;
    line.remove_prefix(start);
    std::string path;
    path.reserve(line.size());
    for (std::size_t i = 0; i < line.size(); ++i) {
        if (line.substr(i).starts_with("\\012")) {
            path.push_back('\n');
            i += 3;
        } else {
            path.push_back(line[i]);
        }
    }
    const LinkState link = path.ends_with(" (deleted)") ? LinkState::unlinked : LinkState::linked;
    return MappedFile{.path = std::move(path), .dev = linux_st_dev(*major, *minor), .ino = *inode,
                      .link = link};
}

} // namespace yuzu::shared
