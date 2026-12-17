#pragma once

/**
 * dpkg_list_parsers.hpp -- pure parsers for a dpkg package file list
 * (/var/lib/dpkg/info/<package>[:<arch>].list), for the info database's `format` file, and the
 * rule that names the list file one package's list is read from.
 *
 * Header-only, no I/O: the caller hands over the file's text (docs/testing/unit-test-conventions.md
 * "pure core, thin shell"); the no-follow open lives in agents/core/include/yuzu/agent/pkgdb_read.hpp.
 *
 * Format: one absolute path per line, every line ended by a newline, as dpkg writes it (the
 * directory `/.` first for most packages). The line `/.` is dropped; every other line must start
 * with '/'. dpkg's own reader refuses a list whose last byte is not a newline and one holding an
 * empty filename (lib/dpkg/db-fsys-files.c, fsys_list_parse_buffer), and so does this one: a list cut
 * inside a line, an empty line, a relative line and a NUL byte are all corrupt, so a list cut mid-line
 * is never read as a shorter one. A list cut on a line boundary, down to zero bytes, cannot be told
 * from a shorter list by this reader or by dpkg, which reads a zero-byte list as a package with no
 * files; that is an empty answer here too. More than `max_files` kept lines is row_cap; each kept line
 * is charged to the budget's kept bytes (its length plus sizeof(std::string), the string object each
 * path becomes) before it is copied (byte_cap). Diversions (dpkg-divert) are NOT applied: a diverted
 * file is listed at the path dpkg recorded for the package, not where the diversion moved it.
 */

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "pkgdb_budget.hpp"

namespace yuzu::shared {

[[nodiscard]] inline std::expected<std::vector<std::string>, PkgDbCause>
parse_dpkg_list(std::string_view text, PkgDbBudget& budget, std::size_t max_files) {
    if (text.find('\0') != std::string_view::npos || (!text.empty() && text.back() != '\n'))
        return std::unexpected(PkgDbCause::corrupt);
    std::vector<std::string> out;
    std::size_t lines = 0;
    while (!text.empty()) {
        const std::size_t nl = text.find('\n'); // found: the text ends in one
        const std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl + 1);
        if ((++lines & 1023u) == 1)
            if (auto t = budget.check_time(); !t)
                return std::unexpected(t.error());
        if (line == "/.")
            continue;
        if (line.empty() || line.front() != '/') // an empty filename, or a relative one
            return std::unexpected(PkgDbCause::corrupt);
        if (out.size() >= max_files)
            return std::unexpected(PkgDbCause::row_cap);
        if (auto c = budget.charge_kept(sizeof(std::string) + line.size()); !c)
            return std::unexpected(c.error());
        out.emplace_back(line);
    }
    return out;
}

/// A dpkg architecture word: [a-z0-9-]+.
[[nodiscard]] constexpr bool valid_dpkg_architecture(std::string_view a) noexcept {
    if (a.empty())
        return false;
    for (const char c : a)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return false;
    return true;
}

/// The two layouts of /var/lib/dpkg/info this reader understands (info/format).
enum class DpkgInfodbFormat : std::uint8_t {
    legacy,    ///< format 0, or no format file: every list is <package>.list
    multiarch, ///< format 1: a Multi-Arch: same package's list is <package>:<arch>.list
};

/// The text of info/format: a decimal number and a newline (dpkg writes "%d\n"). 0 is legacy and 1 is
/// multiarch; any other number is unsupported_format, and text that is not a number is corrupt. A number
/// is read as far as 1000: anything beyond is just "another number".
[[nodiscard]] inline std::expected<DpkgInfodbFormat, PkgDbCause>
parse_dpkg_infodb_format(std::string_view text) {
    if (!text.empty() && text.back() == '\n')
        text.remove_suffix(1);
    if (text.empty())
        return std::unexpected(PkgDbCause::corrupt);
    unsigned n = 0;
    for (const char c : text) {
        if (c < '0' || c > '9')
            return std::unexpected(PkgDbCause::corrupt);
        if (n < 1000)
            n = n * 10 + static_cast<unsigned>(c - '0');
    }
    if (n > 1)
        return std::unexpected(PkgDbCause::unsupported_format);
    return n == 0 ? DpkgInfodbFormat::legacy : DpkgInfodbFormat::multiarch;
}

/// The one info-directory file a package's list is read from, as dpkg builds it (lib/dpkg/db-ctrl-format.c,
/// pkg_infodb_get_file): `<package>:<arch>.list` when `arch_qualified` (a Multi-Arch: same package in a
/// multiarch info database), else `<package>.list`. dpkg tries no second name, and neither does the caller.
/// This is the one place a path is formed from database text, so it is checked here: nullopt (the caller
/// answers corrupt and opens nothing) for a package holding '/' or NUL, and, when the architecture is
/// part of the leaf, for an architecture that is not a plain architecture word. An architecture that is
/// not part of the leaf is not looked at (dpkg accepts a stanza with an odd or empty one). The leaf always
/// ends in `.list`, so `.` and `..` can never be it and need no rule of their own. Names are used exactly
/// as the stanza spells them (dpkg stores them lowercase; there is no case folding).
[[nodiscard]] inline std::optional<std::string> dpkg_list_leaf(std::string_view package,
                                                               std::string_view arch,
                                                               bool arch_qualified) {
    if (package.find('/') != std::string_view::npos || package.find('\0') != std::string_view::npos)
        return std::nullopt;
    if (arch_qualified && !valid_dpkg_architecture(arch))
        return std::nullopt;
    std::string leaf{package};
    if (arch_qualified)
        leaf.append(1, ':').append(arch);
    leaf.append(".list");
    return leaf;
}

} // namespace yuzu::shared
