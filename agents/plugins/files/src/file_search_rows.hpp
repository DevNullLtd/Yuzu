/**
 * file_search_rows.hpp -- the rows of one search slice, the named budgets that bound them and the
 * user-directory tag. Pure: strings in, strings out; no OS call, no clock, no I/O.
 *
 * ROW KINDS (every row is one '\n'-free line of '|'-separated columns; names go through
 * file_search::encode_name, so a column never holds the delimiter):
 *   match|<path>|<file|directory>|<dev:id>|<size|->|<mtime|->|<system|user>
 *   extents|<dev:id>|<state>|<total>|<list>              (file_search_extents.hpp)
 *   version|<dev:id>|<source>|<version|->|<product version|->|<product name|->|signature=not_checked
 *                                                        (only with a version or product filter, after the
 *                                                        match and extents rows of the file it names)
 *   volume|<mount>|<fstype>|<state>|<reason>|extents=<..>|entries=<n>[,source=<..>]   (file_search_coverage.hpp)
 *   gap|<path>|<cause>                                   (file_search_coverage.hpp)
 *   gaps_dropped|<n>, volumes_dropped|<n>                (file_search_coverage.hpp)
 *   coverage|<complete|partial>|slices=<n>|prior_gaps=<n>|consistency=<..>|load_busy=<set>
 *     |load_unchecked=<set>   (file_search_coverage.hpp)
 *   cursor|<token>
 *   search|<status>|<reason>|<semantics id>|seq=<n>|q=<8 hex>|links_skipped=<n>
 * A match row's directory entries carry no size or time (the search never opens a directory), and a
 * file whose leaf could not be opened carries "-" for both. A version row's values are what the file's own
 * header DECLARES: nothing about them is verified, which the row says in its last column.
 *
 * BUDGETS. The slice's answer must fit under the server's per-pair frame cap (response_store.hpp,
 * agent.cpp), so every part of it is bounded by a named constant and the bounds are checked at compile
 * time against each other: the match and extents rows may use kMatchRowBudget bytes and the tail (gap,
 * volume, coverage and cursor rows, then the trailer) is reserved kTailReserveBytes, which its own
 * worst case cannot exceed.
 */
#pragma once

#include <binary_version.hpp>
#include <file_search_coverage.hpp>
#include <file_search_cursor.hpp>
#include <file_search_names.hpp>
#include <file_search_position.hpp>
#include <file_search_volume_plan.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::file_search {

namespace fsr = yuzu::shared::file_search;

// The platform enum, the volume caps and the path rules are agents/shared/file_search_volume_plan.hpp's; the plugin
// spells them as it always has.
using yuzu::shared::file_search::Os;
using yuzu::shared::file_search::ascii_ieq;
using yuzu::shared::file_search::ascii_lower;
using yuzu::shared::file_search::is_user_profile_path;
using yuzu::shared::file_search::is_windows_user_profile_path;
using yuzu::shared::file_search::kMaxFstypeBytes;
using yuzu::shared::file_search::kMaxVolumePathBytes;
using yuzu::shared::file_search::kMaxVolumes;
using yuzu::shared::file_search::under;
using yuzu::shared::file_search::under_user_root;

// ---- named budgets (code and tests only: the README names a budget, never its figure) ----

/// A search ends, with its own reason, when its next cursor would reach this sequence number.
inline constexpr std::uint64_t kMaxSlices = 5'000;
/// How long past the slice time (and the load check's measuring window, when there is one, and one header read's
/// time limit when the search carries a filter) the pool thread waits for the worker before it abandons it.
inline constexpr std::chrono::milliseconds kSliceGrace{5'000};
/// The whole answer of one slice.
inline constexpr std::size_t kSliceRowBytes = 8u * 1024 * 1024;
/// A gap path longer than this is counted in gaps_dropped, never emitted.
inline constexpr std::size_t kMaxGapPathBytes = 1'024;
/// Matches reported per directory per slice; the next one is a match_cap gap.
inline constexpr std::size_t kMaxMatchesPerDirectory = 500;

/// Bounds on what a row can name: a root (the request parser). A mount point and a filesystem type are bounded by the plan.
inline constexpr std::size_t kMaxRootBytes = 4'096;

/// The most bytes one match row or one extents row can take: an encoded path of a root plus the deepest
/// position, three bytes per byte at worst, plus the other columns.
inline constexpr std::size_t kMaxMatchRowBytes = 192u * 1024;
static_assert(3 * (kMaxRootBytes + (fsr::kMaxPositionDepth + 1) * (fsr::kMaxNameBytes + 1)) + 512 <=
                  kMaxMatchRowBytes,
              "a match row must fit kMaxMatchRowBytes for every path a walk can reach");

/// The most bytes one version row can take: the identity, the source token, two versions of five components
/// of ten digits, a product name of the cap with every byte escaped, and the fixed columns.
inline constexpr std::size_t kMaxVersionRowBytes = 1'024;
static_assert(8 + 33 + 12 + 2 * (5 * 10 + 4) + 3 * yuzu::shared::binary_version::kMaxProductNameBytes + 21 + 6 <=
                  kMaxVersionRowBytes,
              "a version row must fit kMaxVersionRowBytes for every value the reader keeps");
static_assert(kMaxVersionRowBytes <= kMaxMatchRowBytes, "a version row is never longer than a match row's bound");

/// Reserved for everything after the match rows: gap rows, volume rows, coverage, cursor, trailer. The
/// coverage row, its load columns included (under 80 bytes), and the trailer sit in the 1,024 bytes of slack.
inline constexpr std::size_t kTailReserveBytes = 4u * 1024 * 1024;
static_assert((fsr::kMaxGaps + fsr::kGapCauseCount) * (3 * kMaxGapPathBytes + 64) +
                      kMaxVolumes * (3 * kMaxVolumePathBytes + 3 * kMaxFstypeBytes + 128) +
                      fsr::kMaxCursorTokenBytes + 1'024 <=
                  kTailReserveBytes,
              "the tail of a slice must fit its reserve in the worst case");

/// What the match and extents rows may use: the `max_bytes` of the driver's RowByteBudget.
inline constexpr std::size_t kMatchRowBudget = kSliceRowBytes - kTailReserveBytes;

// ---- scope tag ----

enum class Scope { system, user };

[[nodiscard]] constexpr const char* to_token(Scope s) noexcept {
    return s == Scope::user ? "user" : "system";
}

// ---- path tests ----

/// A gap path that may be emitted; a longer one is counted in gaps_dropped.
[[nodiscard]] constexpr bool gap_path_fits(std::string_view path) noexcept {
    return path.size() <= kMaxGapPathBytes;
}

// ---- match row ----

struct MatchInfo {
    std::string path;
    fsr::EntryKind kind{fsr::EntryKind::file};
    fsr::FileIdentity id{};
    std::optional<std::uint64_t> size; // nullopt: not known ("-")
    std::optional<std::int64_t> mtime; // seconds; nullopt: not known ("-")
    Scope scope{Scope::system};
};

[[nodiscard]] inline std::string format_match_row(const MatchInfo& m) {
    std::string row = fsr::format_match_row(m.path, m.kind, m.id);
    row += '|';
    row += m.size ? std::to_string(*m.size) : "-";
    row += '|';
    row += m.mtime ? std::to_string(*m.mtime) : "-";
    row += '|';
    row += to_token(m.scope);
    return row;
}

// ---- version row ----

/// `version|<dev:id>|<source>|<version or ->|<product version or ->|<product name or ->|signature=not_checked`.
/// The name is escaped like a path (a column never holds the delimiter, a control byte or invalid UTF-8; a
/// bidirectional control passes and is isolated on display). Every value is declared by the file and none is
/// verified.
[[nodiscard]] inline std::string format_version_row(fsr::FileIdentity id,
                                                    const yuzu::shared::binary_version::BinaryVersionFacts& f) {
    const auto join = [](const std::vector<std::uint32_t>& v) {
        std::string out;
        for (const std::uint32_t part : v)
            out += (out.empty() ? "" : ".") + std::to_string(part);
        return out.empty() ? std::string{"-"} : out;
    };
    std::string row = "version|" + fsr::format_file_identity(id) + "|" +
                      std::string{yuzu::shared::binary_version::to_token(f.source)} + "|" + join(f.version) + "|" +
                      join(f.product_version) + "|";
    row += f.product_name.empty() ? std::string{"-"} : fsr::encode_name(f.product_name);
    row += "|signature=not_checked";
    return row;
}

// ---- cursor row and trailer ----

[[nodiscard]] inline std::string format_cursor_row(std::string_view token) {
    return "cursor|" + std::string(token);
}

/// The slice's own outcome. `ok`: the slice ran (a cursor, if one is issued, continues the search);
/// `invalid`: the request or cursor was refused before anything ran; `busy`: another search slice holds
/// the agent's one slot or two workers blocked in volumes are recorded (reason busy), or the device is busy
/// (reason device_busy: nothing was searched, or the slice made no progress while it read busy), and the same
/// cursor is retried; `failed`: the slice or the search ended without a result for the reason named.
enum class Status { ok, invalid, busy, failed };

[[nodiscard]] constexpr const char* to_token(Status s) noexcept {
    switch (s) {
    case Status::ok:
        return "ok";
    case Status::invalid:
        return "invalid";
    case Status::busy:
        return "busy";
    case Status::failed:
        return "failed";
    }
    return "failed";
}

/// Why a slice answered without a result, beyond the coverage reasons of file_search_coverage.hpp.
enum class Fault { busy, timed_out, rejected, no_progress, internal_error, cursor_refused };

[[nodiscard]] constexpr const char* to_token(Fault f) noexcept {
    switch (f) {
    case Fault::busy:
        return "busy";
    case Fault::timed_out:
        return "timed_out";
    case Fault::rejected:
        return "rejected";
    case Fault::no_progress:
        return "no_progress";
    case Fault::internal_error:
        return "internal_error";
    case Fault::cursor_refused:
        return "cursor_refused";
    }
    return "internal_error";
}

/// First 4 bytes of the query hash as lowercase hex: names a search in a log line, reveals neither the
/// pattern nor the root.
[[nodiscard]] inline std::string query_prefix(const fsr::QueryHash& h) {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < 4; ++i) {
        out += kDigits[(h[i] >> 4) & 0xf];
        out += kDigits[h[i] & 0xf];
    }
    return out;
}

struct Trailer {
    Status status{Status::failed};
    std::string reason{"none"};   // a closed token: a coverage reason, a Fault or a request error
    std::string semantics{"-"};   // the name rule that ran; "-" when no query was compiled
    std::uint64_t sequence{0};
    std::string query{"-"};       // query_prefix(), "-" when no query was compiled
    std::size_t links_skipped{0};
};

[[nodiscard]] inline std::string format_search_row(const Trailer& t) {
    return std::string("search|") + to_token(t.status) + "|" + t.reason + "|" + t.semantics +
           "|seq=" + std::to_string(t.sequence) + "|q=" + t.query +
           "|links_skipped=" + std::to_string(t.links_skipped);
}

} // namespace yuzu::file_search
