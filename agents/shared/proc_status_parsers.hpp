// proc_status_parsers.hpp -- the process name of a /proc/<pid>/status line. Pure: no OS call.
#pragma once

#include <optional>
#include <string_view>

namespace yuzu::shared {

/// The comm of a `Name:` line of /proc/<pid>/status, byte for byte. The kernel writes `Name:`, one
/// tab, then the comm with only newline and backslash escaped, so every later byte is the
/// process's own, and the length must survive for the filters' cut-name rule (a 15-byte comm).
/// nullopt when the line is not a `Name:` line; an empty name is an empty view.
[[nodiscard]] constexpr std::optional<std::string_view> status_name(std::string_view line) noexcept {
    if (!line.starts_with("Name:"))
        return std::nullopt;
    line.remove_prefix(5);
    if (line.starts_with('\t'))
        line.remove_prefix(1);
    return line;
}

} // namespace yuzu::shared
