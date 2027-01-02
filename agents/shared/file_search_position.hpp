// file_search_position.hpp -- the ONE walk-position type of the on-demand file search.
//
// A Position names where a depth-first directory walk stands: the directories entered below the
// root (root first, each with the identity seen when it was listed, 0 = unknown) and the last
// completed entry of the innermost directory. The resume cursor (file_search_cursor.hpp) carries
// it over the wire and the ordered walker includes this same header; there is no second
// position or frame type anywhere.
//
// Names here are only ever COMPARED with the entries of a real directory listing. They are never
// joined into a path that is opened, so nothing in this header takes or produces a filesystem
// path.
//
// GapCause is the one vocabulary for a place the walk could not search, shared by the ordered
// walker (OrderedGap) and the coverage envelope; there is no second gap enum.
//
// Platform-agnostic pure C++, no OS call, no I/O: the zero-dependency leaf-helper convention of
// this directory (docs/cpp-conventions.md).
#pragma once

#include <algorithm>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared::file_search {

// The longest directory-entry name a Position can hold: 765 bytes, the UTF-8 form of the longest name
// a Windows or HFS-family volume allows (255 UTF-16 units, at most 3 bytes each); it also covers the
// POSIX NAME_MAX of 255. A longer name is never placed in a Position: the walker reports it as a
// `name_too_long` gap instead.
inline constexpr std::size_t kMaxNameBytes = 765;
// The largest creation time a Position can carry, in microseconds since the epoch: 56 bits, which is a little over 2,284
// years. A creation time that does not fit is unknown (0), never a clamp.
inline constexpr std::uint64_t kBirthMicrosMax = (std::uint64_t{1} << 56) - 1;
// The deepest directory a Position names (a deeper one is a `depth` gap). 61 is the deepest position of
// kMaxNameBytes names that fits kMaxCursorTokenBytes (61 needs 65,356, 62 needs 66,412 against 65,408): file_search_cursor.hpp.
inline constexpr std::size_t kMaxPositionDepth = 61;

enum class GapCause {
    depth,
    dir_unreadable,
    dir_truncated,
    other_device,
    network_mount,
    memory_cap,
    permission_denied,
    dataless,
    private_namespace,
    // an entry whose name a Position cannot hold or the search cannot carry: valid_component false (over
    // kMaxNameBytes, or holding '/' or NUL), a Windows name that cannot round-trip UTF-8, or a name too
    // long to compare or to fit a result row: not searched
    name_too_long,
    // matches in one directory beyond the per-directory cap of one slice were not reported
    match_cap,
    // an entry whose reparse tag is not one the leg understands (or a directory whose kind the leg will
    // not enter): not searched
    reparse_unknown,
    // a file whose name matched but whose header could not be read to a verdict while a version or product
    // filter was set (denied, changed, a placeholder, a bound hit, malformed, or a read that did not
    // complete): neither reported nor ruled out
    version_unreadable,
    // a file whose name matched but whose digest could not be had while a digest was asked for, so it is neither
    // reported nor ruled out: unreadable (denied, changed, a link, not a regular file, a placeholder, gone, a
    // refused mount, an i/o error), over the byte limit, over the time limit, or the one content reader busy
    hash_unreadable,
    hash_too_large,
    hash_timed_out,
    hash_busy,
    // a file whose name matched and that is the agent's own secret: never read
    reserved,
    // matches of a file whose names were left when the slice deadline or stop hook cut the answer
    slice_cut
};

[[nodiscard]] constexpr const char* to_token(GapCause c) noexcept {
    switch (c) {
    case GapCause::depth:
        return "depth";
    case GapCause::dir_unreadable:
        return "dir_unreadable";
    case GapCause::dir_truncated:
        return "dir_truncated";
    case GapCause::other_device:
        return "other_device";
    case GapCause::network_mount:
        return "network_mount";
    case GapCause::memory_cap:
        return "memory_cap";
    case GapCause::permission_denied:
        return "permission_denied";
    case GapCause::dataless:
        return "dataless";
    case GapCause::private_namespace:
        return "private_namespace";
    case GapCause::name_too_long:
        return "name_too_long";
    case GapCause::match_cap:
        return "match_cap";
    case GapCause::reparse_unknown:
        return "reparse_unknown";
    case GapCause::version_unreadable:
        return "version_unreadable";
    case GapCause::hash_unreadable:
        return "hash_unreadable";
    case GapCause::hash_too_large:
        return "hash_too_large";
    case GapCause::hash_timed_out:
        return "hash_timed_out";
    case GapCause::hash_busy:
        return "hash_busy";
    case GapCause::reserved:
        return "reserved";
    case GapCause::slice_cut:
        return "slice_cut";
    }
    return "unknown";
}

inline constexpr std::size_t kGapCauseCount = static_cast<std::size_t>(GapCause::slice_cut) + 1;

/// Whether a gap list bounded by `cap` takes a gap of `cause`: any under the cap, past it only the first of its
/// cause, so the first gap of each cause is never left out for the number of gaps. A list holds at most `cap` plus one
/// per cause.
// ponytail: a linear scan per gap past the cap; a seen-cause mask if a profile shows it.
template <class Gaps>
[[nodiscard]] bool gap_list_takes(const Gaps& gaps, std::size_t cap, GapCause cause) noexcept {
    return gaps.size() < cap || std::ranges::none_of(gaps, [cause](const auto& g) { return g.cause == cause; });
}

/// One directory entered below the root: its name and the (dev, file id) seen when it was listed.
struct Frame {
    std::string name;
    std::uint64_t dev{0};
    std::uint64_t file_id{0};
    std::uint64_t birth{0}; // creation time in microseconds, 0 = unknown, at most kBirthMicrosMax
    bool operator==(const Frame&) const = default;
};

/// `dirs` are the directories entered below the root (root first). `after` is the last completed
/// entry name in the innermost directory (empty = start of that directory).
struct Position {
    std::uint64_t root_dev{0};
    std::uint64_t root_file_id{0};
    std::vector<Frame> dirs;
    std::string after;
    std::uint64_t root_birth{0}; // the root's creation time, as Frame::birth (last, so a position spelled by its first four
                                 // members names a root of unknown creation time)
    bool operator==(const Position&) const = default;
};

/// THE identity rule of a Position, for its root and for every Frame: a half (device, file id or creation time) that
/// is 0 is unknown. The ordered walker and the cursor validator both use these two functions; there is
/// no other identity comparison.
/// known(): what a recorded half becomes after a later reading (an unknown half takes the reading).
[[nodiscard]] constexpr std::uint64_t known(std::uint64_t now, std::uint64_t recorded) noexcept {
    return now != 0 ? now : recorded;
}
/// True when a half the EARLIER identity knows is not the same in the LATER one: another value, or
/// back to unknown. Unknown-to-known is refinement, never a change. The creation time (`birth`, microseconds, 0 =
/// unknown) is the one exception to "back to unknown": it is compared only when both readings know it, since a
/// volume that records none answers 0 on every reading and a leg that cannot read it on one reading is not a
/// replaced directory. A directory made again under the same device and file id (a recycled inode) is told apart by it.
[[nodiscard]] constexpr bool identity_changed(std::uint64_t dev, std::uint64_t id, std::uint64_t later_dev,
                                              std::uint64_t later_id, std::uint64_t birth,
                                              std::uint64_t later_birth) noexcept {
    return (dev != 0 && dev != later_dev) || (id != 0 && id != later_id) ||
           (birth != 0 && later_birth != 0 && birth != later_birth);
}

/// One directory-entry name: 1..kMaxNameBytes bytes, no NUL, no '/', not "." or "..".
[[nodiscard]] inline bool valid_component(std::string_view s) noexcept {
    if (s.empty() || s.size() > kMaxNameBytes || s == "." || s == "..")
        return false;
    for (const char c : s)
        if (c == '\0' || c == '/')
            return false;
    return true;
}

/// Depth at most kMaxPositionDepth, every dir name a valid component, every creation time within 56 bits, `after` empty
/// or valid.
[[nodiscard]] inline bool valid_position(const Position& p) noexcept {
    if (p.dirs.size() > kMaxPositionDepth || p.root_birth > kBirthMicrosMax)
        return false;
    for (const auto& f : p.dirs)
        if (!valid_component(f.name) || f.birth > kBirthMicrosMax)
            return false;
    return p.after.empty() || valid_component(p.after);
}

namespace detail {

[[nodiscard]] inline std::strong_ordering bytes_order(std::string_view a, std::string_view b) noexcept {
    const int c = a.compare(b); // char_traits<char>: unsigned byte order, shorter prefix first
    return c < 0 ? std::strong_ordering::less
                 : (c > 0 ? std::strong_ordering::greater : std::strong_ordering::equal);
}

} // namespace detail

/// Depth-first walk order by NAMES only (identities are ignored), compared level by level. Two
/// dirs at a level compare by name bytes. Where one side has a dir D at the level at which the
/// other has its `after` A, the side inside D is EARLIER when D <= A (A, and so D, is already
/// completed) and LATER when D > A. Two `after` values compare by bytes, empty smallest.
[[nodiscard]] inline std::strong_ordering walk_order(const Position& a, const Position& b) noexcept {
    const std::size_t common = a.dirs.size() < b.dirs.size() ? a.dirs.size() : b.dirs.size();
    for (std::size_t i = 0; i < common; ++i)
        if (const auto c = detail::bytes_order(a.dirs[i].name, b.dirs[i].name); c != 0)
            return c;
    if (a.dirs.size() == b.dirs.size())
        return detail::bytes_order(a.after, b.after);
    if (a.dirs.size() > common) // a is inside dirs[common]; b stands at `after` on that level
        return detail::bytes_order(a.dirs[common].name, b.after) <= 0 ? std::strong_ordering::less
                                                                      : std::strong_ordering::greater;
    return detail::bytes_order(b.dirs[common].name, a.after) <= 0 ? std::strong_ordering::greater
                                                                  : std::strong_ordering::less;
}

} // namespace yuzu::shared::file_search
