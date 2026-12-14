/**
 * imprint_exclusions.hpp -- which directories the baseline never enters (ADR-3019 D3). Pure: no
 * filesystem, no store, no clock; every function takes the strings it judges.
 *
 * The operator names directories in the `excluded_dirs` setting, a JSON array of absolute paths.
 * parse_excluded_dirs validates and normalises it to the spelling the walker reports (`/a/b`, or
 * `X:/a` on Windows), canonical_text writes it back in one stable spelling (sorted, no duplicates),
 * and ExclusionPolicy answers, for one walked path, why it is excluded: the operator named it or one
 * of its ancestors, or it is one of Imprint's own store files.
 *
 * Matching is on component boundaries in the FOLDED spelling: the macOS name fold (NFC plus case),
 * the Windows ASCII case fold, byte-exact on Linux. A path reached through a link excludes nothing:
 * only the spelling the walker lists is compared (macOS /var, /tmp and /etc are also stored as their
 * /private spelling, since the walker reaches them there).
 */
#pragma once

#include <file_search_volume_plan.hpp> // Os, under(), ascii_lower()

#if defined(__APPLE__)
#include <macos_name_fold.hpp>
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <expected>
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

/// The name rule of `os`: the macOS NFC-plus-case fold, ASCII case on Windows, none on Linux.
[[nodiscard]] inline FoldFn fold_for(Os os) {
    switch (os) {
    case Os::macos:
        return [](std::string_view s) {
#if defined(__APPLE__)
            return yuzu::shared::macos_canonical_name(s);
#else
            std::string out(s); // the Apple fold needs CoreFoundation: ASCII case stands in elsewhere
            for (auto& c : out)
                c = yuzu::shared::file_search::ascii_lower(c);
            return out;
#endif
        };
    case Os::windows:
        return [](std::string_view s) {
            std::string out(s);
            for (auto& c : out)
                c = yuzu::shared::file_search::ascii_lower(c);
            return out;
        };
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
    if (doc.size() > kMaxExcludedDirs)
        return std::unexpected("excluded_dirs holds more than 256 directories");
    std::vector<std::string> dirs;
    for (const auto& item : doc) {
        if (!item.is_string())
            return std::unexpected("excluded_dirs must hold strings only");
        auto dir = normalise_dir(item.get_ref<const std::string&>(), os);
        if (!dir)
            return std::unexpected(std::move(dir.error()));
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

/// Why a walked path is excluded: the operator's list and Imprint's own store files.
class ExclusionPolicy {
public:
    /// `dirs` are normalised (parse_excluded_dirs); `store_dir` is the normalised directory holding
    /// imprint.db (empty for none). Both are compared in the spelling `fold` gives.
    ExclusionPolicy(const std::vector<std::string>& dirs, std::string_view store_dir, FoldFn fold)
        : fold_{std::move(fold)} {
        for (const auto& d : dirs)
            dirs_.insert(fold_(d));
        store_dir_ = store_dir.empty() ? std::string{} : fold_(store_dir);
        for (const std::string_view name : {"imprint.db", "imprint.db-wal", "imprint.db-shm",
                                            "imprint.db-journal"})
            store_names_.push_back(fold_(name));
        corrupt_prefix_ = fold_("imprint.db.corrupt-");
    }

    /// kReasonOperator when the operator named `path` or an ancestor of it, kReasonOwnStore when it
    /// is one of the store's files (or a quarantined copy), else nothing. `path` is absolute in the
    /// walker's spelling.
    [[nodiscard]] std::optional<std::string_view> reason_for(std::string_view path) const {
        const std::string folded = fold_(path);
        if (!store_dir_.empty()) {
            const std::size_t cut = folded.rfind('/');
            if (cut != std::string::npos) {
                const std::string_view parent = cut == 0 ? "/" : std::string_view{folded}.substr(0, cut);
                const std::string_view leaf = std::string_view{folded}.substr(cut + 1);
                if (parent == store_dir_ &&
                    (std::ranges::find(store_names_, leaf) != store_names_.end() ||
                     leaf.starts_with(corrupt_prefix_)))
                    return kReasonOwnStore;
            }
        }
        if (dirs_.empty())
            return std::nullopt;
        // The volume root ("/" or "X:/"), then every ancestor on a component boundary, shortest
        // first, and the path itself last.
        const std::size_t root_len =
            folded.size() >= 3 && folded[1] == ':' && folded[2] == '/' ? 3 : 1;
        if (folded.size() >= root_len && dirs_.contains(folded.substr(0, root_len)))
            return kReasonOperator;
        for (std::size_t cut = folded.find('/', root_len);; cut = folded.find('/', cut + 1)) {
            if (dirs_.contains(folded.substr(0, cut == std::string::npos ? folded.size() : cut)))
                return kReasonOperator;
            if (cut == std::string::npos)
                break;
        }
        return std::nullopt;
    }

private:
    FoldFn fold_;
    std::unordered_set<std::string> dirs_;
    std::string store_dir_;
    std::vector<std::string> store_names_;
    std::string corrupt_prefix_;
};

} // namespace yuzu::imprint
