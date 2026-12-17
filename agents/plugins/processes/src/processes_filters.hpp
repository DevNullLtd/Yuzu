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

namespace yuzu::processes {

/// Every filter parameter, and the ones each action takes.
inline constexpr std::array<std::string_view, 6> kFilterKeys{"pid",  "name",   "user",
                                                             "path", "sha256", "min_age"};
inline constexpr std::array<std::string_view, 2> kListFilters{"pid", "name"};
inline constexpr std::array<std::string_view, 1> kQueryFilters{"name"};
inline constexpr std::array<std::string_view, 4> kHashedFilters{"pid", "name", "path", "sha256"};
inline constexpr std::array<std::string_view, 4> kDetailFilters{"pid", "name", "user", "min_age"};

[[nodiscard]] inline std::string ascii_lower(std::string_view text) {
    std::string out{text};
    for (char& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

/// The set filters. `name`, `path` and `sha256` are held lower-case; `user` as given.
struct Filters {
    std::optional<std::uint32_t> pid;
    std::optional<std::string> name, user, path, sha256;
    std::optional<std::uint64_t> min_age; ///< whole seconds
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
    if (const std::string_view text{get("name")}; !text.empty())
        out.name = ascii_lower(text);
    if (const std::string_view text{get("path")}; !text.empty())
        out.path = ascii_lower(text);
    if (const std::string_view text{get("user")}; !text.empty())
        out.user = std::string{text};
    return out;
}

/// Ordered so that the verdict of several filters is the largest of theirs.
enum class FilterVerdict { yes, unevaluated, no };

/// How an account name is compared: exactly, or without case and also by the part after the
/// domain.
enum class NameRule { posix, windows };

#if defined(_WIN32)
inline constexpr NameRule kHostNameRule = NameRule::windows;
#else
inline constexpr NameRule kHostNameRule = NameRule::posix;
#endif

/// What was read of one process. An unset member was not read.
struct Subject {
    std::uint32_t pid{0};
    std::optional<std::string_view> name, owner_id, owner_name, path, sha256;
    std::optional<std::uint64_t> age_seconds;
};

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

/// The `name` filter. On Linux and macOS a process name is kept in a fixed kernel field (15 bytes on
/// Linux), so a name that long which the filter continues may be cut and cannot rule the process
/// out.
inline constexpr std::size_t kCutNameBytes = 15;

inline FilterVerdict name_is(const std::optional<std::string_view>& name,
                             const std::string& wanted_lower, NameRule rule) {
    const FilterVerdict verdict = contains(name, wanted_lower);
    if (verdict != FilterVerdict::no || rule != NameRule::posix)
        return verdict;
    const std::string held = ascii_lower(*name);
    return held.size() >= kCutNameBytes && held.size() < wanted_lower.size() &&
                   wanted_lower.starts_with(held)
               ? FilterVerdict::unevaluated
               : FilterVerdict::no;
}

inline FilterVerdict owner_is(const std::string& user, const Subject& subject, NameRule rule) {
    if (!subject.owner_id)
        return FilterVerdict::unevaluated;
    // A filter that is itself an id is settled by the ids' values, however either is spelled: no
    // name is needed.
    if (rule == NameRule::windows) {
        std::string sid = user;
        if (sid.starts_with("s-"))
            sid.front() = 'S';
        if (const auto wanted = yuzu::shared::parse_sid_text(sid))
            return verdict_of(yuzu::shared::parse_sid_text(*subject.owner_id) == wanted);
    } else if (const auto wanted = yuzu::shared::parse_uid_text(user)) {
        return verdict_of(yuzu::shared::parse_uid_text(*subject.owner_id) == wanted);
    }
    // An owner with no name cannot be ruled out: a lookup that could not reach its directory can
    // answer that no account has the id.
    if (!subject.owner_name)
        return FilterVerdict::unevaluated;
    if (rule == NameRule::posix)
        return verdict_of(*subject.owner_name == user);
    const std::string wanted = ascii_lower(user);
    const std::string name = ascii_lower(*subject.owner_name);
    const std::size_t slash = name.find_last_of('\\');
    return verdict_of(name == wanted ||
                      (slash != std::string::npos && name.substr(slash + 1) == wanted));
}

} // namespace detail

/// One process against every set filter. A `no` from any filter is the answer; otherwise one
/// filter that could not be checked makes it `unevaluated`.
[[nodiscard]] inline FilterVerdict matches(const Filters& filters, const Subject& subject,
                                           NameRule rule = kHostNameRule) {
    FilterVerdict out = FilterVerdict::yes;
    const auto add = [&out](FilterVerdict one) { out = std::max(out, one); };
    if (filters.pid)
        add(detail::verdict_of(subject.pid == *filters.pid));
    if (filters.name)
        add(detail::name_is(subject.name, *filters.name, rule));
    if (filters.path)
        add(detail::contains(subject.path, *filters.path));
    if (filters.sha256)
        add(subject.sha256 ? detail::verdict_of(ascii_lower(*subject.sha256) == *filters.sha256)
                           : FilterVerdict::unevaluated);
    if (filters.user)
        add(detail::owner_is(*filters.user, subject, rule));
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

/// One row of list_hashed or list_tree, judged: the image path and hash it is written with.
struct HashedRow {
    FilterVerdict verdict{FilterVerdict::no};
    std::string path, hash;
};

/// `resolve()` returns the image path, `hash(path)` its digest or a marker, and
/// `settle(path, hash)` may drop or replace either. A pid or name that does not match stops before
/// `resolve`, a resolved path that does not match stops before `hash`, and the verdict is over the
/// path and hash that `settle` left.
template <typename Resolve, typename Hash, typename Settle>
[[nodiscard]] HashedRow judge_hashed_row(const Filters& filters, std::uint32_t pid,
                                         std::string_view name, Resolve&& resolve, Hash&& hash,
                                         Settle&& settle) {
    HashedRow out;
    Subject subject;
    subject.pid = pid;
    subject.name = name;
    Filters before_reads;
    before_reads.pid = filters.pid;
    before_reads.name = filters.name;
    if (matches(before_reads, subject) == FilterVerdict::no)
        return out;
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
