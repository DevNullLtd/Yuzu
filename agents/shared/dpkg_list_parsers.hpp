#pragma once

/**
 * dpkg_list_parsers.hpp -- pure parser for a dpkg package file list
 * (/var/lib/dpkg/info/<package>[:<arch>].list) and the name rules that decide which leaf a
 * package's list is read from.
 *
 * Header-only, no I/O: the caller hands over the file's text (docs/testing/unit-test-conventions.md
 * "pure core, thin shell"); the no-follow open lives in agents/core/include/yuzu/agent/pkgdb_read.hpp.
 *
 * Format: one absolute path per line, newline-terminated; dpkg writes the directory `/.` first
 * for most packages. An empty line and the line `/.` are dropped; every other line must start with
 * '/'. A NUL byte anywhere refuses the whole text (corrupt), as does a relative line, so a damaged
 * list is never read as a shorter one. More than `max_files` kept lines is row_cap; each kept line
 * is charged to the budget's kept bytes before it is copied (byte_cap). Diversions
 * (dpkg-divert) are NOT applied: a diverted file is listed at the path dpkg recorded for the
 * package, not where the diversion moved it.
 */

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "pkgdb_budget.hpp"

namespace yuzu::shared {

[[nodiscard]] inline std::expected<std::vector<std::string>, PkgDbCause>
parse_dpkg_list(std::string_view text, PkgDbBudget& budget, std::size_t max_files) {
    if (text.find('\0') != std::string_view::npos)
        return std::unexpected(PkgDbCause::corrupt);
    std::vector<std::string> out;
    std::size_t lines = 0;
    while (!text.empty()) {
        const std::size_t nl = text.find('\n');
        const std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        if ((++lines & 1023u) == 1)
            if (auto t = budget.check_time(); !t)
                return std::unexpected(t.error());
        if (line.empty() || line == "/.")
            continue;
        if (line.front() != '/')
            return std::unexpected(PkgDbCause::corrupt);
        if (out.size() >= max_files)
            return std::unexpected(PkgDbCause::row_cap);
        if (auto c = budget.charge_kept(line.size()); !c)
            return std::unexpected(c.error());
        out.emplace_back(line);
    }
    return out;
}

/// dpkg's package-name rule (Debian policy 5.6.1): [a-z0-9][a-z0-9+.-]+, two characters or more.
[[nodiscard]] constexpr bool valid_dpkg_package_name(std::string_view n) noexcept {
    if (n.size() < 2)
        return false;
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(n.front()))
        return false;
    for (const char c : n)
        if (!alnum(c) && c != '+' && c != '.' && c != '-')
            return false;
    return true;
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

/// The info-directory leaf names a package's list may have, in the order dpkg's own lookup tries them:
/// the architecture-qualified `<package>:<arch>.list` (multi-arch installs), then `<package>.list`.
/// The caller has validated both words, so the leaf can never hold a '/' or a NUL.
[[nodiscard]] inline std::vector<std::string> dpkg_list_leaves(std::string_view package,
                                                               std::string_view arch) {
    std::string qualified{package};
    qualified.append(1, ':').append(arch).append(".list");
    std::string bare{package};
    bare.append(".list");
    return {std::move(qualified), std::move(bare)};
}

} // namespace yuzu::shared
