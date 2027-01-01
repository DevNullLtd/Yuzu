/**
 * processes_filters.hpp -- the filters of the processes plugin's listing actions: parsing the
 * parameters and judging one process against them. Pure: no OS call and no clock, unit-tested on
 * every OS.
 *
 * A verdict has three values. `unevaluated` is a process a set filter could not be checked against
 * (the column it needs was not read); it is neither a match nor a non-match, and the action counts
 * it instead of writing or silently dropping the row.
 */
#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

#include <account_names.hpp> // parse_uid_text, parse_sid_text
#include <proc_perf.hpp>      // sanitize_comm: how a process name is written

namespace yuzu::processes {

/// Every filter parameter, and the ones each action takes.
inline constexpr std::array<std::string_view, 7> kFilterKeys{"pid",    "name",    "user", "path",
                                                             "sha256", "min_age", "kind"};
inline constexpr std::array<std::string_view, 2> kListFilters{"pid", "name"};
inline constexpr std::array<std::string_view, 1> kQueryFilters{"name"};
inline constexpr std::array<std::string_view, 4> kHashedFilters{"pid", "name", "path", "sha256"};
inline constexpr std::array<std::string_view, 4> kDetailFilters{"pid", "name", "user", "min_age"};
inline constexpr std::array<std::string_view, 4> kOpenFilesFilters{"pid", "path", "sha256", "kind"};

/// The values of the `kind` filter: the kinds of an open descriptor, as its rows name them.
inline constexpr std::array<std::string_view, 7> kKindValues{
    "file", "directory", "pipe", "socket", "device", "other", "mapped"};

[[nodiscard]] inline std::string ascii_lower(std::string_view text) {
    std::string out{text};
    for (char& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

/// The longest `user` value, the definition's maxLength: a longer one is refused, so no account
/// lookup is asked for text the definition does not allow.
inline constexpr std::size_t kMaxUserFilterBytes = 512;
/// The longest `name` and `path` values, the definitions' maxLength: a longer one is refused.
inline constexpr std::size_t kMaxNameFilterBytes = 256;
inline constexpr std::size_t kMaxPathFilterBytes = 4096;

/// The set filters. `name`, `path` and `sha256` are held lower-case; `user` as given.
struct Filters {
    std::optional<std::uint32_t> pid;
    std::optional<std::string> name, user, path, sha256;
    std::optional<std::string> kind; ///< one of kKindValues
    std::optional<std::uint64_t> min_age; ///< whole seconds
    /// The id (a decimal uid or an S-1-... SID) of the account `user` names, once the shell has
    /// resolved it. Set, an owner is compared to it by value and needs no name; unset, a `user`
    /// that is not itself an id is compared to the owner's name.
    std::optional<std::string> user_id;
};

/// The filters in the parameters, or the one output row that refuses them: a filter the action does
/// not take is `error|filter_not_supported|<key>`, a value that does not parse
/// `error|filter_invalid|<key>`. `get(key)` returns the parameter's value; an empty value is unset.
template <typename Get>
[[nodiscard]] std::expected<Filters, std::string>
parse_filters(const Get& get, std::span<const std::string_view> taken) {
    for (const std::string_view key : kFilterKeys)
        if (!std::string_view{get(key)}.empty() &&
            std::find(taken.begin(), taken.end(), key) == taken.end())
            return std::unexpected("error|filter_not_supported|" + std::string{key});
    const auto invalid = [](std::string_view key) {
        return std::unexpected("error|filter_invalid|" + std::string{key});
    };
    const auto whole_number = [](std::string_view text, auto& value) {
        const char* const last = text.data() + text.size();
        const auto [end, error] = std::from_chars(text.data(), last, value);
        return error == std::errc{} && end == last;
    };
    Filters out;
    if (const std::string_view text{get("pid")}; !text.empty()) {
        std::uint32_t pid = 0;
        if (!whole_number(text, pid))
            return invalid("pid");
        out.pid = pid;
    }
    if (const std::string_view text{get("min_age")}; !text.empty()) {
        std::uint64_t seconds = 0;
        if (!whole_number(text, seconds))
            return invalid("min_age");
        out.min_age = seconds;
    }
    if (const std::string_view text{get("sha256")}; !text.empty()) {
        if (text.size() != 64 || !std::all_of(text.begin(), text.end(), [](unsigned char c) {
                return std::isxdigit(c) != 0;
            }))
            return invalid("sha256");
        out.sha256 = ascii_lower(text);
    }
    if (const std::string_view text{get("name")}; !text.empty()) {
        if (text.size() > kMaxNameFilterBytes)
            return invalid("name");
        out.name = ascii_lower(text);
    }
    if (const std::string_view text{get("path")}; !text.empty()) {
        if (text.size() > kMaxPathFilterBytes)
            return invalid("path");
        out.path = ascii_lower(text);
    }
    if (const std::string_view text{get("kind")}; !text.empty()) {
        // Lowercase only, as the definition's enum is: another spelling is refused.
        std::string kind{text};
        if (std::find(kKindValues.begin(), kKindValues.end(), kind) == kKindValues.end())
            return invalid("kind");
        out.kind = std::move(kind);
    }
    if (const std::string_view text{get("user")}; !text.empty()) {
        if (text.size() > kMaxUserFilterBytes)
            return invalid("user");
        out.user = std::string{text};
    }
    return out;
}

/// Ordered so that the verdict of several filters is the largest of theirs.
enum class FilterVerdict { yes, unevaluated, no };

/// How an account name is compared: exactly, or without case and also by the part after the
/// domain.
enum class NameRule { posix, windows };

/// Whether two account names are one name. Windows compares them as the OS does, with no case
/// folding of its own: the shell passes that one (processes_name_equal_win.hpp); this default folds
/// ASCII case only.
using NameEqual = bool (*)(std::string_view, std::string_view);

[[nodiscard]] inline bool ascii_name_equal(std::string_view a, std::string_view b) {
    return ascii_lower(a) == ascii_lower(b);
}

#if defined(_WIN32)
inline constexpr NameRule kHostNameRule = NameRule::windows;
#else
inline constexpr NameRule kHostNameRule = NameRule::posix;
#endif

/// Where a process name was read from. Each source keeps a name up to a length of its own.
enum class NameSource {
    linux_comm,    ///< `Name:` of /proc status, or the comm of /proc stat: 15 bytes
    macos_listing, ///< the image path, or p_comm (16 bytes) where there is no path
    macos_detail,  ///< pbi_name (32 bytes), or pbi_comm (16 bytes) where that is empty
    windows,       ///< the image file name, which is not cut
};

#if defined(_WIN32)
inline constexpr NameSource kHostListingNames = NameSource::windows;
inline constexpr NameSource kHostDetailNames = NameSource::windows;
#elif defined(__APPLE__)
inline constexpr NameSource kHostListingNames = NameSource::macos_listing;
inline constexpr NameSource kHostDetailNames = NameSource::macos_detail;
#else
inline constexpr NameSource kHostListingNames = NameSource::linux_comm;
inline constexpr NameSource kHostDetailNames = NameSource::linux_comm;
#endif

/// Whether `name` may be only the start of its process's name: it is as long as its source cuts at
/// (a macOS field with or without room for its NUL), or it is at least that long and holds a
/// backslash, as a name does whose bytes were escaped after the cut.
[[nodiscard]] inline bool may_be_cut(std::string_view name, NameSource source) {
    const std::size_t size = name.size();
    const bool escaped = size >= 15 && name.find('\\') != std::string_view::npos;
    switch (source) {
    case NameSource::linux_comm:
        return size == 15 || escaped;
    case NameSource::macos_listing:
        return size == 16 && !name.starts_with('/');
    case NameSource::macos_detail:
        return size == 15 || size == 16 || size == 31 || size == 32 || escaped;
    case NameSource::windows:
        break;
    }
    return false;
}

/// The whole name of a process whose kept name may be cut, read from its image: the image's file
/// name, when it starts with the kept name (as /proc holds it, or as sanitize_comm writes it, up to
/// three trailing characters standing for a UTF-8 character the cut split). A process whose image is
/// another file (a script run by its interpreter, a name the process set itself) has no such name.
[[nodiscard]] inline std::optional<std::string> uncut_from_image(std::string_view kept,
                                                                 std::string_view image_path) {
    constexpr std::string_view kDeleted = " (deleted)";
    if (image_path.ends_with(kDeleted))
        image_path.remove_suffix(kDeleted.size());
    const std::string_view file = image_path.substr(image_path.find_last_of('/') + 1);
    if (kept.empty() || file.empty())
        return std::nullopt;
    std::string whole = yuzu::shared::proc_perf::sanitize_comm(file);
    if (file.starts_with(kept)) // the kept name as /proc status holds it, split bytes and all
        return whole;
    for (int split = 0; split <= 3 && !kept.empty(); ++split) {
        if (whole.starts_with(kept))
            return whole;
        if (kept.back() != '_' && kept.back() != '?')
            break;
        kept.remove_suffix(1);
    }
    return std::nullopt;
}

/// What was read of one process. An unset member was not read.
struct Subject {
    std::uint32_t pid{0};
    std::optional<std::string_view> name, owner_id, owner_name, path, sha256;
    std::optional<std::uint64_t> age_seconds;
    bool name_may_be_cut{false}; ///< may_be_cut() of the name and the source it was read from
    /// The whole name, read from the image (uncut_from_image) when the kept name may be cut.
    std::optional<std::string_view> uncut_name;
    /// The process has no executable image to read (a Linux kernel thread): a `path` or `sha256`
    /// filter rules it out, and no image path is resolved or hashed for it. An image that could
    /// not be read is NOT this: it stays unevaluated.
    bool no_image{false};
};

/// Fills `subject.uncut_name` for a listed process whose kept name may be cut: the image's file
/// name, read only when a name filter is set, no `pid` filter rules the process out, the kept name
/// does not hold the value and the process has an image. A macOS listing name may be cut only where
/// the listing's own read of the image path gave nothing, and no start stamp ties a later read of
/// that pid to the listed process: the image is not read and the name stays unjudged. `image()`
/// returns the image path, `still_listed()` says the pid is still the listed process, and `uncut`
/// holds the name the subject then views.
template <typename Image, typename StillListed>
void name_from_image(Subject& subject, std::string_view listed_name, const Filters& filters,
                     NameSource source, Image&& image, StillListed&& still_listed,
                     std::string& uncut) {
    const bool ruled_out_by_pid = filters.pid && *filters.pid != subject.pid;
    if (source == NameSource::macos_listing || !filters.name || ruled_out_by_pid ||
        !subject.name_may_be_cut || subject.no_image ||
        ascii_lower(listed_name).find(*filters.name) != std::string::npos)
        return;
    const std::string path = image();
    if (!still_listed())
        return;
    if (auto whole = uncut_from_image(listed_name, path)) {
        uncut = std::move(*whole);
        subject.uncut_name = uncut;
    }
}

namespace detail {

inline FilterVerdict verdict_of(bool matched) {
    return matched ? FilterVerdict::yes : FilterVerdict::no;
}

inline FilterVerdict contains(const std::optional<std::string_view>& text,
                              const std::string& needle_lower) {
    if (!text)
        return FilterVerdict::unevaluated;
    return verdict_of(ascii_lower(*text).find(needle_lower) != std::string::npos);
}

/// Whether `wanted` can start inside `kept` and go on past its end: a proper prefix of it is a
/// suffix of `kept`.
inline bool runs_past(std::string_view kept, std::string_view wanted) {
    for (std::size_t n = std::min(kept.size(), wanted.size() - 1); n > 0; --n)
        if (kept.ends_with(wanted.substr(0, n)))
            return true;
    return false;
}

/// The `name` filter. The kept name is matched first. A name that may be cut is then matched as
/// the image names it; where there is no such name, it cannot rule its process out, since the
/// value can lie wholly after the cut. A process with no image keeps no more name than it has, so
/// for it only a value that starts inside the kept name and goes on past the cut is left open.
inline FilterVerdict name_is(const Subject& subject, const std::string& wanted_lower) {
    const FilterVerdict verdict = contains(subject.name, wanted_lower);
    if (verdict != FilterVerdict::no || !subject.name_may_be_cut)
        return verdict;
    if (subject.uncut_name)
        return contains(subject.uncut_name, wanted_lower);
    if (!subject.no_image)
        return FilterVerdict::unevaluated;
    const std::string held = ascii_lower(*subject.name);
    std::string_view kept{held};
    // A UTF-8 character the cut split leaves up to three bytes: as they are, or written as one '_'
    // (sanitize_comm) or one '?' (scrub_wire_bytes) each.
    for (int split = 0; split <= 3; ++split) {
        if (runs_past(kept, wanted_lower))
            return FilterVerdict::unevaluated;
        if (kept.empty() || (kept.back() != '_' && kept.back() != '?'))
            break;
        if (static_cast<unsigned char>(wanted_lower.front()) >= 0xC0)
            return FilterVerdict::unevaluated; // the value can begin with the split character
        kept.remove_suffix(1);
    }
    return FilterVerdict::no;
}

/// Whether `owner` and `wanted` are one id, however either is spelled; nothing when `wanted` is
/// not an id.
inline std::optional<FilterVerdict> same_id(std::string_view wanted, std::string_view owner,
                                            NameRule rule) {
    if (rule == NameRule::windows) {
        std::string sid{wanted};
        if (sid.starts_with("s-"))
            sid.front() = 'S';
        if (const auto id = yuzu::shared::parse_sid_text(sid))
            return verdict_of(yuzu::shared::parse_sid_text(owner) == id);
    } else if (const auto id = yuzu::shared::parse_uid_text(wanted)) {
        return verdict_of(yuzu::shared::parse_uid_text(owner) == id);
    }
    return std::nullopt;
}

inline FilterVerdict owner_is(const std::string& user, const std::optional<std::string>& user_id,
                              const Subject& subject, NameRule rule, NameEqual equal) {
    if (!subject.owner_id)
        return FilterVerdict::unevaluated;
    // A filter that is itself an id is settled by the ids' values: no name is needed. So is one
    // the shell resolved to the id of the account it names, even for an owner no account has.
    if (const auto settled = same_id(user, *subject.owner_id, rule))
        return *settled;
    if (user_id)
        if (const auto settled = same_id(*user_id, *subject.owner_id, rule))
            return *settled;
    // An owner with no name cannot be ruled out: a lookup that could not reach its directory can
    // answer that no account has the id.
    if (!subject.owner_name)
        return FilterVerdict::unevaluated;
    if (rule == NameRule::posix)
        return verdict_of(*subject.owner_name == user);
    const std::string_view name = *subject.owner_name;
    const std::size_t slash = name.find_last_of('\\');
    return verdict_of(equal(name, user) ||
                      (slash != std::string_view::npos && equal(name.substr(slash + 1), user)));
}

} // namespace detail

/// Whether a `user` value is itself an id (a decimal uid, or a SID on Windows), so that no account
/// lookup can add to it.
[[nodiscard]] inline bool user_is_id(std::string_view user, NameRule rule = kHostNameRule) {
    return detail::same_id(user, user, rule).has_value();
}

/// One process against every set filter. A `no` from any filter is the answer; otherwise one
/// filter that could not be checked makes it `unevaluated`.
[[nodiscard]] inline FilterVerdict matches(const Filters& filters, const Subject& subject,
                                           NameRule rule = kHostNameRule,
                                           NameEqual equal = ascii_name_equal) {
    FilterVerdict out = FilterVerdict::yes;
    const auto add = [&out](FilterVerdict one) { out = std::max(out, one); };
    if (filters.pid)
        add(detail::verdict_of(subject.pid == *filters.pid));
    if (filters.name)
        add(detail::name_is(subject, *filters.name));
    if (filters.path)
        add(subject.no_image ? FilterVerdict::no : detail::contains(subject.path, *filters.path));
    if (filters.sha256)
        add(subject.no_image ? FilterVerdict::no
            : subject.sha256 ? detail::verdict_of(ascii_lower(*subject.sha256) == *filters.sha256)
                             : FilterVerdict::unevaluated);
    if (filters.user)
        add(detail::owner_is(*filters.user, filters.user_id, subject, rule, equal));
    if (filters.min_age)
        add(subject.age_seconds ? detail::verdict_of(*subject.age_seconds >= *filters.min_age)
                                : FilterVerdict::unevaluated);
    return out;
}

/// The result provenance of a listing: an image path that was refused, processes a filter could
/// not be checked against, both, or nothing.
[[nodiscard]] constexpr std::string_view listing_provenance(bool exe_unreadable,
                                                            std::size_t unevaluated) {
    if (unevaluated == 0)
        return exe_unreadable ? "processes:exe_unreadable" : "";
    return exe_unreadable ? "processes:exe_unreadable,filter_unevaluated"
                          : "processes:filter_unevaluated";
}

/// The answer of `list`, `list_hashed`, `list_tree` and `query` when the OS gave no listing to
/// judge, and the provenance that says so. The cause is `os_error_<code>` when the call that starts
/// the enumeration failed, else `empty`: an enumeration that held no process is no listing, since a
/// real one holds the agent itself. `processes` counts the listed processes, before any filter.
struct NotListed {
    std::string row;
    std::string provenance;
};

[[nodiscard]] inline std::optional<NotListed> not_listed(int os_error, std::size_t processes) {
    if (os_error == 0 && processes != 0)
        return std::nullopt;
    const std::string cause = os_error != 0 ? "os_error_" + std::to_string(os_error) : "empty";
    return NotListed{"error|not_listed|" + cause, "processes:not_listed:" + cause};
}

/// How `query` opens its answer and what it returns: true when a process matched, false when every
/// process was judged and none did, and a failure when none matched and the name filter could not
/// be checked against at least one.
struct QueryAnswer {
    std::string_view row;
    int rc;
};

[[nodiscard]] constexpr QueryAnswer query_answer(std::size_t matched, std::size_t unevaluated) {
    if (matched > 0)
        return {"found|true", 0};
    if (unevaluated == 0)
        return {"found|false", 0};
    return {"error|filter_unevaluated|name", 1};
}

/// One row of list_hashed or list_tree, judged: the image path and hash it is written with.
struct HashedRow {
    FilterVerdict verdict{FilterVerdict::no};
    std::string path, hash;
};

/// `listed` is the process as it was enumerated: its pid, its name and whether it has no image.
/// `resolve()` returns the
/// image path, `hash(path)` its digest or a marker, and `settle(path, hash)` may drop or replace
/// either. A pid or name that does not match stops before `resolve`, a resolved path that does not
/// match stops before `hash`, and the verdict is over the path and hash that `settle` left.
template <typename Resolve, typename Hash, typename Settle>
[[nodiscard]] HashedRow judge_hashed_row(const Filters& filters, const Subject& listed,
                                         Resolve&& resolve, Hash&& hash, Settle&& settle) {
    HashedRow out;
    Subject subject = listed;
    Filters before_reads;
    before_reads.pid = filters.pid;
    before_reads.name = filters.name;
    if (matches(before_reads, subject) == FilterVerdict::no)
        return out;
    if (listed.no_image) { // nothing to resolve or hash: the verdict is over the filters alone
        out.verdict = matches(filters, subject);
        return out;
    }
    out.path = resolve();
    if (filters.path && !out.path.empty() &&
        ascii_lower(out.path).find(*filters.path) == std::string::npos)
        return out;
    out.hash = hash(out.path);
    settle(out.path, out.hash);
    if (!out.path.empty())
        subject.path = out.path;
    // Only a whole digest is a digest: an empty value and a hash_unavailable marker were not read.
    if (out.hash.size() == 64)
        subject.sha256 = out.hash;
    out.verdict = matches(filters, subject);
    return out;
}

} // namespace yuzu::processes
