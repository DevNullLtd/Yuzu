/**
 * imprint_exclusions.hpp -- which directories the baseline never enters (ADR-3019 D3). Pure: no
 * filesystem, no store, no clock; every function takes the strings it judges.
 *
 * The operator names directories in the `excluded_dirs` setting, a JSON array of absolute paths.
 * parse_excluded_dirs validates and normalises it to the spelling the walker reports (`/a/b`, or
 * `X:/a` on Windows), canonical_text writes it back in one stable spelling (sorted, no duplicates),
 * and ExclusionPolicy answers, for one walked path, why it is excluded: the operator named it or one
 * of its ancestors, or it lies in Imprint's own store directory.
 *
 * Matching is on component boundaries in the FOLDED spelling: the macOS name fold (NFC plus case),
 * the Windows upper-case fold, byte-exact on Linux. A path reached through a link excludes nothing:
 * only the spelling the walker lists is compared (macOS /var, /tmp and /etc are also stored as their
 * /private spelling, since the walker reaches them there).
 *
 * `excluding` puts the policy in front of a walk leg: an excluded directory is never listed and is
 * reported once to the caller's note sink, so the walk neither enters it nor stores anything below it.
 */
#pragma once

#include <file_search_volume_plan.hpp> // Os, under(), ascii_lower()
#include <fs_walk.hpp>                  // FsOps, DirEntry, ListResult, join

#if defined(__APPLE__)
#include <macos_name_fold.hpp>
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <expected>
#include <format>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace yuzu::imprint {

using Os = yuzu::shared::file_search::Os;

#if defined(_WIN32)
inline constexpr Os kHostOs = Os::windows;
#elif defined(__APPLE__)
inline constexpr Os kHostOs = Os::macos;
#else
inline constexpr Os kHostOs = Os::linux_os;
#endif

/// The operator's list: at most this many entries, each at most this many bytes.
inline constexpr std::size_t kMaxExcludedDirs = 256;
inline constexpr std::size_t kMaxExcludedDirBytes = 4096;
/// The JSON text of a list: every entry written as \uXXXX escapes, with a margin.
inline constexpr std::size_t kMaxExcludedJsonBytes = kMaxExcludedDirs * kMaxExcludedDirBytes * 6 + 4096;

/// Why a walked path is excluded. The token is what a coverage row carries.
inline constexpr std::string_view kReasonOperator = "operator_excluded";
inline constexpr std::string_view kReasonOwnStore = "own_store";

/// The spelling a path is compared in.
using FoldFn = std::function<std::string(std::string_view)>;

#if defined(_WIN32)
/// The invariant-locale upper-case of a UTF-8 name, as the volume's own upcase table folds it: the shared
/// yuzu::shared::windows_upcase (win_upcase.hpp), reached from imprint_fs_win.cpp, the one file of the plugin
/// that calls the Windows string API.
[[nodiscard]] std::string windows_upcase(std::string_view name);
#endif

/// The name rule of `os`: the macOS NFC-plus-case fold, the Windows upper-case fold, none on Linux. A fold
/// needs its own host's library, so on any other build host ASCII case stands in for it.
[[nodiscard]] inline FoldFn fold_for(Os os) {
    const FoldFn ascii = [](std::string_view s) {
        std::string out(s);
        for (auto& c : out)
            c = yuzu::shared::file_search::ascii_lower(c);
        return out;
    };
    switch (os) {
    case Os::macos:
#if defined(__APPLE__)
        return [](std::string_view s) { return yuzu::shared::macos_canonical_name(s); };
#else
        return ascii;
#endif
    case Os::windows:
#if defined(_WIN32)
        return [](std::string_view s) { return windows_upcase(s); };
#else
        return ascii;
#endif
    case Os::linux_os:
        break;
    }
    return [](std::string_view s) { return std::string{s}; };
}

namespace detail {

/// macOS reaches /var, /tmp and /etc through links into /private: the walker lists the /private
/// spelling, so an operator's /var/x is stored in both.
inline void add_macos_aliases(std::vector<std::string>& dirs) {
    const auto original = dirs;
    for (const auto& d : original) {
        for (const std::string_view link : {"/var", "/tmp", "/etc"}) {
            if (yuzu::shared::file_search::under(d, link))
                dirs.push_back("/private" + d);
        }
    }
}

} // namespace detail

/// One absolute directory in the walker's spelling: `/a/b`, or `X:/a` (drive letter upper-case,
/// either separator accepted). Repeated and trailing separators go; a `.` or `..` component, a NUL,
/// a relative path, a UNC path and a path over kMaxExcludedDirBytes are refused.
[[nodiscard]] inline std::expected<std::string, std::string>
normalise_dir(std::string_view raw, Os os = kHostOs) {
    if (raw.empty() || raw.size() > kMaxExcludedDirBytes)
        return std::unexpected("an excluded directory must be 1 to 4096 bytes");
    if (raw.find('\0') != std::string_view::npos)
        return std::unexpected("an excluded directory holds a NUL byte");
    std::string text{raw};
    std::string prefix;
    std::size_t at = 0;
    if (os == Os::windows) {
        std::ranges::replace(text, '\\', '/');
        const bool drive = text.size() >= 3 && text[1] == ':' && text[2] == '/' &&
                           ((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z'));
        if (!drive)
            return std::unexpected("an excluded directory must be absolute, as X:\\dir");
        prefix = std::string{static_cast<char>(text[0] >= 'a' ? text[0] - 'a' + 'A' : text[0])} + ":";
        at = 2;
    } else if (text.front() != '/') {
        return std::unexpected("an excluded directory must be an absolute path");
    }
    std::string body;
    while (at < text.size()) {
        const std::size_t next = text.find('/', at);
        const std::string_view part =
            std::string_view{text}.substr(at, next == std::string::npos ? next : next - at);
        at = next == std::string::npos ? text.size() : next + 1;
        if (part.empty())
            continue;
        if (part == "." || part == "..")
            return std::unexpected("an excluded directory must have no . or .. component");
        body.append("/").append(part);
    }
    return prefix + (body.empty() ? std::string{"/"} : body);
}

/// The list in `json_text` (a JSON array of strings), validated whole: any bad entry refuses the
/// list. Sorted, with duplicates dropped.
[[nodiscard]] inline std::expected<std::vector<std::string>, std::string>
parse_excluded_dirs(std::string_view json_text, Os os = kHostOs) {
    if (json_text.size() > kMaxExcludedJsonBytes)
        return std::unexpected("excluded_dirs is too long");
    const auto doc = nlohmann::json::parse(json_text, nullptr, /*allow_exceptions=*/false);
    if (doc.is_discarded() || !doc.is_array())
        return std::unexpected("excluded_dirs must be a JSON array of absolute directory paths");
    // The cap counts the entries the operator wrote; the macOS aliases added below are not counted.
    if (doc.size() > kMaxExcludedDirs)
        return std::unexpected(std::format("excluded_dirs holds more than {} entries (the macOS /private spellings the "
                                           "agent adds are not counted)",
                                           kMaxExcludedDirs));
    std::vector<std::string> dirs;
    std::size_t index = 0;
    for (const auto& item : doc) {
        ++index;
        if (!item.is_string())
            return std::unexpected(std::format("excluded_dirs entry {} is not a string", index));
        auto dir = normalise_dir(item.get_ref<const std::string&>(), os);
        if (!dir)
            return std::unexpected(std::format("excluded_dirs entry {}: {}", index, dir.error()));
        dirs.push_back(std::move(*dir));
    }
    if (os == Os::macos)
        detail::add_macos_aliases(dirs);
    std::ranges::sort(dirs);
    dirs.erase(std::ranges::unique(dirs).begin(), dirs.end());
    return dirs;
}

/// The list as JSON text in one stable spelling (ASCII only). It is what the progress rows compare.
[[nodiscard]] inline std::string canonical_text(const std::vector<std::string>& dirs) {
    return nlohmann::json(dirs).dump(-1, ' ', true, nlohmann::json::error_handler_t::replace);
}

/// canonical_text with every `|` written as the JSON escape \u007c, so a pipe-delimited row that
/// carries it keeps its columns, and parse_excluded_dirs reads it back to the same list.
[[nodiscard]] inline std::string wire_text(const std::vector<std::string>& dirs) {
    std::string out;
    for (const char c : canonical_text(dirs)) {
        if (c == '|')
            out.append("\\u007c");
        else
            out.push_back(c);
    }
    return out;
}

/// Why a walked path is excluded: the operator's list and Imprint's own store directory.
class ExclusionPolicy {
public:
    /// `dirs` are normalised (parse_excluded_dirs); `store_dirs` are the normalised directories holding
    /// imprint.db, in every spelling the store is reached by (none for an empty list). A directory is
    /// excluded with everything below it. Both are compared in the spelling `fold` gives.
    ExclusionPolicy(const std::vector<std::string>& dirs, const std::vector<std::string>& store_dirs, FoldFn fold)
        : fold_{std::move(fold)} {
        for (const auto& d : dirs)
            dirs_.insert(fold_(d));
        for (const auto& d : store_dirs)
            store_dirs_.insert(fold_(d));
    }

    /// Whether `dir` is the store's directory or lies below it: every entry of such a directory is the
    /// store's own, a file as much as a subdirectory, so a listing of any other directory tests its
    /// subdirectories only.
    [[nodiscard]] bool holds_store(std::string_view dir) const { return covered(store_dirs_, fold_(dir)); }

    /// kReasonOwnStore when `path` is the store's directory or below it, kReasonOperator when the
    /// operator named `path` or an ancestor of it, else nothing. `path` is absolute in the walker's spelling.
    [[nodiscard]] std::optional<std::string_view> reason_for(std::string_view path) const {
        const std::string folded = fold_(path);
        if (covered(store_dirs_, folded))
            return kReasonOwnStore;
        if (covered(dirs_, folded))
            return kReasonOperator;
        return std::nullopt;
    }

private:
    /// `folded` is one of `dirs` or lies below one. Looked up on component boundaries: the volume root
    /// ("/" or "X:/"), then every ancestor, shortest first, and the path itself last.
    [[nodiscard]] static bool covered(const std::unordered_set<std::string>& dirs, const std::string& folded) {
        if (dirs.empty())
            return false;
        const std::size_t root_len =
            folded.size() >= 3 && folded[1] == ':' && folded[2] == '/' ? 3 : 1;
        if (folded.size() >= root_len && dirs.contains(folded.substr(0, root_len)))
            return true;
        for (std::size_t cut = folded.find('/', root_len);; cut = folded.find('/', cut + 1)) {
            if (dirs.contains(folded.substr(0, cut == std::string::npos ? folded.size() : cut)))
                return true;
            if (cut == std::string::npos)
                break;
        }
        return false;
    }

    FoldFn fold_;
    std::unordered_set<std::string> dirs_;
    std::unordered_set<std::string> store_dirs_;
};

/// Where an excluded directory falls on one volume's walk.
struct ExclusionScope {
    enum class Kind {
        none,         // the directory is not on this volume's walk
        whole_volume, // the directory is the walk root or holds it: the volume is not indexed
        below,        // the directory lies under the walk root: only that subtree is not indexed
    };
    Kind kind{Kind::none};
    std::vector<std::string> components; // below: the components after the walk root, as the operator spelled them
};

namespace detail {

/// The components of an absolute path: `/a/b` gives {a, b}, `C:/a` gives {C:, a}, a root gives none or {C:}.
[[nodiscard]] inline std::vector<std::string> components_of(std::string_view path) {
    std::vector<std::string> out;
    for (std::size_t at = 0; at < path.size();) {
        const std::size_t next = path.find('/', at);
        const std::string_view part = path.substr(at, next == std::string_view::npos ? next : next - at);
        if (!part.empty())
            out.emplace_back(part);
        at = next == std::string_view::npos ? path.size() : next + 1;
    }
    return out;
}

/// `longer` is `prefix` or below it, comparing each component in its folded spelling.
[[nodiscard]] inline bool starts_with_components(const std::vector<std::string>& longer,
                                                 const std::vector<std::string>& prefix, const FoldFn& fold) {
    if (prefix.size() > longer.size())
        return false;
    for (std::size_t i = 0; i < prefix.size(); ++i)
        if (fold(longer[i]) != fold(prefix[i]))
            return false;
    return true;
}

} // namespace detail

/// Maps the operator's directory onto the volume walked from `walk_root`, whose nested units' mount points
/// are `prune`. Every comparison is on components, in the spelling `fold` gives. A directory under one of
/// the prune mounts belongs to that mount's own unit, not to this one.
[[nodiscard]] inline ExclusionScope scope_on(std::string_view excluded_dir, std::string_view walk_root,
                                             const std::vector<std::string>& prune, const FoldFn& fold) {
    const auto dir = detail::components_of(excluded_dir);
    const auto root = detail::components_of(walk_root);
    ExclusionScope out;
    if (detail::starts_with_components(root, dir, fold)) {
        out.kind = ExclusionScope::Kind::whole_volume;
        return out;
    }
    if (!detail::starts_with_components(dir, root, fold))
        return out;
    for (const auto& mount : prune)
        if (detail::starts_with_components(dir, detail::components_of(mount), fold))
            return out;
    out.kind = ExclusionScope::Kind::below;
    out.components.assign(dir.begin() + static_cast<std::ptrdiff_t>(root.size()), dir.end());
    return out;
}

/// Told once per excluded entry the walk meets: its path and the reason token.
using NoteFn = std::function<void(std::string_view scope, std::string_view reason)>;

/// `inner` with the exclusions applied. A listed directory the policy excludes, and every entry of the
/// store's own directory, comes back typed `other`, so the walk neither enters nor visits it, and is passed
/// to `note`; a file open of an excluded path is refused. The stop hook a paged listing is given, and an interrupted
/// page, reach and leave the inner leg unchanged. `policy` must outlive the result.
[[nodiscard]] inline yuzu::shared::fs_walk::FsOps excluding(yuzu::shared::fs_walk::FsOps inner,
                                                           const ExclusionPolicy& policy, NoteFn note) {
    namespace fsw = yuzu::shared::fs_walk;
    const auto hide = [&policy, note = std::move(note)](const std::string& dir, fsw::ListResult r) {
        const bool store_here = policy.holds_store(dir);
        for (auto& e : r.entries) {
            if (e.type != fsw::DirEntry::Type::dir && !store_here)
                continue;
            const std::string path = fsw::walk_detail::join(dir, e.name);
            if (const auto reason = policy.reason_for(path)) {
                e.type = fsw::DirEntry::Type::other;
                note(path, *reason);
            }
        }
        return r;
    };
    fsw::FsOps out = inner;
    out.list = [list = std::move(inner.list), hide](const std::string& dir, std::size_t cap) {
        return hide(dir, list(dir, cap));
    };
    if (inner.list_page)
        out.list_page = [page = std::move(inner.list_page), hide](const std::string& dir, const fsw::ListFloor& floor,
                                                                  std::size_t cap, const std::function<bool()>& stop) {
            return hide(dir, page(dir, floor, cap, stop));
        };
    out.open_file = [open = std::move(inner.open_file), &policy](const std::string& path) -> std::optional<fsw::FileView> {
        if (policy.reason_for(path))
            return std::nullopt;
        return open(path);
    };
    return out;
}

} // namespace yuzu::imprint
