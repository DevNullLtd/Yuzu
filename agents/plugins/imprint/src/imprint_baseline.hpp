/**
 * imprint_baseline.hpp -- the first complete index of a device (ADR-3019 D7 to D9): how a walk's
 * answers become rows in the store, and the steps that walk, hash and keep the position durable.
 *
 * This header is the pure half: the mappings from what a walk or a stamp reports to what the store
 * keeps. Nothing here opens a file, reads a clock or touches the store.
 */
#pragma once

#include "imprint_db.hpp"

#include <file_search_governor.hpp>
#include <file_search_position.hpp>
#include <fs_read.hpp>
#include <fs_walk.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <limits>
#include <vector>

namespace yuzu::imprint {

// ---- what a walk gap means for coverage ----

/// A walk gap as a coverage row: its kind and its reason token.
struct GapCoverage {
    CoverageKind kind;
    const char* reason;
};

/// The coverage row of a walk gap. A mount the walk is told not to enter and a cloud placeholder are
/// excluded (a policy, not a fault); every other cause is a failure to read what the walk wanted.
/// No default: a cause added to the walker fails to compile here until it is mapped.
[[nodiscard]] constexpr GapCoverage coverage_of(yuzu::shared::file_search::GapCause cause) noexcept {
    using yuzu::shared::file_search::GapCause;
    using yuzu::shared::file_search::to_token;
    switch (cause) {
    case GapCause::network_mount:
    case GapCause::private_namespace:
        return {CoverageKind::excluded, to_token(cause)};
    case GapCause::dataless:
        return {CoverageKind::excluded, "placeholder"};
    case GapCause::depth:
    case GapCause::dir_unreadable:
    case GapCause::dir_truncated:
    case GapCause::other_device:
    case GapCause::memory_cap:
    case GapCause::permission_denied:
    case GapCause::name_too_long:
    case GapCause::match_cap:
    case GapCause::reparse_unknown:
    case GapCause::version_unreadable:
        return {CoverageKind::failed, to_token(cause)};
    }
    return {CoverageKind::failed, "unknown"};
}

// ---- what a stamp means for a row ----

namespace detail {

constexpr int64_t kNsPerSecond = 1'000'000'000;

/// seconds * 1e9 + ns, saturating at the int64 range (year 2262): a clock that far out is not a time
/// worth keeping exact, but it must not wrap into the past.
[[nodiscard]] constexpr int64_t saturating_ns(int64_t seconds, int64_t ns) noexcept {
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    constexpr int64_t kMin = std::numeric_limits<int64_t>::min();
    if (seconds > kMax / kNsPerSecond - 1)
        return kMax;
    if (seconds < kMin / kNsPerSecond + 1)
        return kMin;
    return seconds * kNsPerSecond + ns;
}

constexpr void put_le(std::vector<uint8_t>& out, uint64_t value) {
    for (int i = 0; i < 8; ++i)
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

} // namespace detail

/// The row a stamped file is stored as. The 16-byte file id is the stamp's id, little-endian, in the first
/// eight bytes; the incarnation is the birth time in seconds when the filesystem reports one, and unknown
/// otherwise (never a stand-in such as the modification time).
[[nodiscard]] inline FileInfo file_info_of(int64_t volume_id, const yuzu::shared::fs_read::FileStamp& stamp) {
    FileInfo info;
    info.volume_id = volume_id;
    for (int i = 0; i < 8; ++i)
        info.file_id[static_cast<std::size_t>(i)] = static_cast<uint8_t>(stamp.id >> (8 * i));
    if (stamp.birth_s) {
        info.incarnation = *stamp.birth_s;
        info.incarnation_known = true;
    }
    info.size = static_cast<int64_t>(std::min<uint64_t>(stamp.size, std::numeric_limits<int64_t>::max()));
    info.mtime_ns = detail::saturating_ns(stamp.mtime_s, stamp.mtime_ns);
    info.changed_at = stamp.ctime_s;
    return info;
}

/// What a digest is recorded against: the size, the modification time and the change time the hash
/// started under. A version byte leads, so a later layout is told from this one.
inline constexpr uint8_t kContinuityVersion = 1;

[[nodiscard]] inline std::vector<uint8_t> continuity_of(const yuzu::shared::fs_read::FileStamp& stamp) {
    std::vector<uint8_t> out;
    out.reserve(41);
    out.push_back(kContinuityVersion);
    detail::put_le(out, stamp.size);
    detail::put_le(out, static_cast<uint64_t>(stamp.mtime_s));
    detail::put_le(out, static_cast<uint64_t>(stamp.mtime_ns));
    detail::put_le(out, static_cast<uint64_t>(stamp.ctime_s));
    detail::put_le(out, static_cast<uint64_t>(stamp.ctime_ns));
    return out;
}

// ---- pacing ----

/// `inner` with the governor in front of every directory listing. Each listing, a page included, first
/// asks the governor to pace (it naps once a work quantum has passed and reads the device load); the
/// time the listing took is handed to the governor's back-off while `judge` is set. The walker itself
/// never sleeps. The stop hook of a paged listing and an interrupted page pass through unchanged, and an
/// interrupted page is not a latency worth judging. `gov` and `judge` must outlive the result.
[[nodiscard]] inline yuzu::shared::fs_walk::FsOps paced(yuzu::shared::fs_walk::FsOps inner,
                                                        yuzu::shared::file_search::SliceGovernor& gov,
                                                        std::function<yuzu::shared::file_search::Clock::time_point()> now,
                                                        const bool& judge) {
    namespace fsw = yuzu::shared::fs_walk;
    const auto timed = [&gov, now, &judge](auto&& listing) {
        gov.pace();
        const auto before = now();
        fsw::ListResult r = listing();
        const auto took = now() - before;
        if (judge && !(r.error && r.cause == fsw::ListError::interrupted))
            gov.note_listing(took);
        return r;
    };
    fsw::FsOps out = inner;
    out.list = [list = std::move(inner.list), timed](const std::string& dir, std::size_t cap) {
        return timed([&] { return list(dir, cap); });
    };
    if (inner.list_page)
        out.list_page = [page = std::move(inner.list_page), timed](const std::string& dir, const fsw::ListFloor& floor,
                                                                   std::size_t cap, const std::function<bool()>& stop) {
            return timed([&] { return page(dir, floor, cap, stop); });
        };
    out.now = std::move(now);
    return out;
}

} // namespace yuzu::imprint
