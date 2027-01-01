/**
 * file_search_coverage.hpp -- the coverage envelope of the on-demand file search: what was
 * searched, what was not, and why, so an empty answer is never confusable with a search that
 * did not run. Pure value types and a row formatter; no I/O, no clock.
 *
 * Scope. The agent keeps no state between slices, so the volume and gap ROWS describe THIS
 * slice only; a caller that wants the full gap list keeps every slice's rows. The VERDICT on the
 * final coverage row is cumulative: prior_gaps is the running count the resume cursor carries
 * (Cursor::prior_gaps) and any non-zero value makes the search partial. A search of more than
 * one slice is not a point-in-time snapshot and says so (consistency=not_a_snapshot).
 *
 * GapCause (file_search_position.hpp) is the one gap vocabulary, shared with the ordered walker's
 * OrderedGap; permission_denied covers a refused user directory.
 */
#pragma once

#include "file_search_names.hpp"
#include "file_search_position.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::shared::file_search {

enum class VolumeState { complete, partial, not_searched };

enum class Reason {
    none,
    budget_entries,
    budget_time,
    budget_rows,
    cancelled,
    fstype_not_allowed,
    network_mount,
    mount_table_unreadable,
    permission_denied,
    private_namespace,
    other_device,
    stalled,
    unstable,
    unsupported,
    // a second mount of a filesystem another mount already searches (same device label and root)
    duplicate_mount,
    // a filesystem mounted beneath a network mount: reaching it would open a directory on that mount
    behind_network_mount,
    // the search reached its slice maximum
    max_slices,
    // the set of searchable mounts changed between two slices of one search
    mount_table_changed,
    // a macOS data volume, searched only through the firmlinks of the system volume
    firmlinks_only,
    // the device was busy: nothing was started, the slice ended early, or a busy slice made no progress
    device_busy,
    // a read of a volume's NTFS file records failed: the search ends
    ntfs_read_failed,
    // the cursor was issued under the other volume source (the NTFS file records or the walk) for the same
    // mounts: retryable with the same cursor once the choice is the same again
    source_changed,
    // a Windows volume the search could not read: its facts query did not answer inside its bound, is still blocked
    // from an earlier attempt, or could not be read at all. Not searched; the other volumes are
    volume_unreadable,
    // an APFS snapshot mounted away from the root: a read-only past state of a volume, never searched beside the
    // volume itself
    snapshot
};

// Whether a volume's matches carry extents; `unsupported` says a volume cannot report them.
enum class Extents { not_collected, collected, unsupported };

[[nodiscard]] constexpr const char* to_token(VolumeState s) noexcept {
    switch (s) {
    case VolumeState::complete:
        return "complete";
    case VolumeState::partial:
        return "partial";
    case VolumeState::not_searched:
        return "not_searched";
    }
    return "unknown";
}

[[nodiscard]] constexpr const char* to_token(Reason r) noexcept {
    switch (r) {
    case Reason::none:
        return "none";
    case Reason::budget_entries:
        return "budget_entries";
    case Reason::budget_time:
        return "budget_time";
    case Reason::budget_rows:
        return "budget_rows";
    case Reason::cancelled:
        return "cancelled";
    case Reason::fstype_not_allowed:
        return "fstype_not_allowed";
    case Reason::network_mount:
        return "network_mount";
    case Reason::mount_table_unreadable:
        return "mount_table_unreadable";
    case Reason::permission_denied:
        return "permission_denied";
    case Reason::private_namespace:
        return "private_namespace";
    case Reason::other_device:
        return "other_device";
    case Reason::stalled:
        return "stalled";
    case Reason::unstable:
        return "unstable";
    case Reason::unsupported:
        return "unsupported";
    case Reason::duplicate_mount:
        return "duplicate_mount";
    case Reason::behind_network_mount:
        return "behind_network_mount";
    case Reason::max_slices:
        return "max_slices";
    case Reason::mount_table_changed:
        return "mount_table_changed";
    case Reason::firmlinks_only:
        return "firmlinks_only";
    case Reason::device_busy:
        return "device_busy";
    case Reason::ntfs_read_failed:
        return "ntfs_read_failed";
    case Reason::source_changed:
        return "source_changed";
    case Reason::volume_unreadable:
        return "volume_unreadable";
    case Reason::snapshot:
        return "snapshot";
    }
    return "unknown";
}

[[nodiscard]] constexpr const char* to_token(Extents e) noexcept {
    switch (e) {
    case Extents::not_collected:
        return "not_collected";
    case Extents::collected:
        return "collected";
    case Extents::unsupported:
        return "unsupported";
    }
    return "unknown";
}

struct VolumeCoverage {
    std::string mount_point;
    std::string fstype;
    VolumeState state{VolumeState::not_searched};
    Reason reason{Reason::none};
    Extents extents{Extents::not_collected};
    std::uint64_t entries{0};
    // How the volume was searched when it was not walked, a closed token; empty prints nothing. It is written
    // after `entries` in the same column (`entries=<n>,source=<token>`): a volume row stays the seven fields every
    // row is, which the server's result-set matcher needs to read it.
    std::string source{};
};

struct Gap {
    std::string path;
    GapCause cause;
};

inline constexpr std::size_t kMaxGaps = 1000;

struct CoverageEnvelope {
    std::vector<VolumeCoverage> volumes;
    std::vector<Gap> gaps;
    std::size_t gaps_dropped{0};
    // Searchable volumes the plan could not list (more than the per-search maximum): never searched,
    // so the verdict can never read complete. Printed as `volumes_dropped|<n>`.
    std::size_t volumes_dropped{0};
    std::uint32_t slices{1};
    std::uint32_t prior_gaps{0}; // running count carried by the cursor (Cursor::prior_gaps)
    bool has_cursor{false};      // a continuation cursor remains: the search is not finished
    // The slice's device load check, as closed signal-set tokens (file_search_load.hpp load_signals_token):
    // what read busy and what could not be read. Printed on the coverage row when load_unchecked is non-empty.
    std::string load_busy;
    std::string load_unchecked;

    void add_gap(Gap g) {
        if (gap_list_takes(gaps, kMaxGaps, g.cause))
            gaps.push_back(std::move(g));
        else
            ++gaps_dropped;
    }

    // A complete volume carries no reason; a non-complete volume must say why.
    [[nodiscard]] bool valid() const noexcept {
        for (const auto& v : volumes) {
            if ((v.state == VolumeState::complete) != (v.reason == Reason::none))
                return false;
        }
        return true;
    }

    // True only for a finished search that saw every volume completely. Zero volumes is never
    // complete: an empty answer must not be confusable with a search that did not run. An envelope
    // that is not valid() is never complete: a volume that says complete while naming a reason
    // contradicts itself.
    [[nodiscard]] bool complete() const noexcept {
        if (!valid())
            return false;
        if (volumes.empty() || !gaps.empty() || gaps_dropped != 0 || volumes_dropped != 0 ||
            prior_gaps != 0 || has_cursor)
            return false;
        for (const auto& v : volumes) {
            if (v.state != VolumeState::complete)
                return false;
        }
        return true;
    }
};

[[nodiscard]] inline std::vector<std::string> format_coverage_rows(const CoverageEnvelope& e) {
    std::vector<std::string> rows;
    rows.reserve(e.volumes.size() + e.gaps.size() + 2);
    for (const auto& v : e.volumes) {
        rows.push_back("volume|" + encode_name(v.mount_point) + "|" + encode_name(v.fstype) + "|" +
                       to_token(v.state) + "|" + to_token(v.reason) +
                       "|extents=" + to_token(v.extents) + "|entries=" + std::to_string(v.entries));
        if (!v.source.empty())
            rows.back() += ",source=" + v.source;
    }
    for (const auto& g : e.gaps)
        rows.push_back("gap|" + encode_name(g.path) + "|" + to_token(g.cause));
    if (e.gaps_dropped != 0)
        rows.push_back("gaps_dropped|" + std::to_string(e.gaps_dropped));
    if (e.volumes_dropped != 0)
        rows.push_back("volumes_dropped|" + std::to_string(e.volumes_dropped));
    rows.push_back(std::string("coverage|") + (e.complete() ? "complete" : "partial") +
                   "|slices=" + std::to_string(e.slices) +
                   "|prior_gaps=" + std::to_string(e.prior_gaps) + "|consistency=" +
                   (e.slices > 1 || e.has_cursor ? "not_a_snapshot" : "single_pass"));
    if (!e.load_unchecked.empty())
        rows.back() += "|load_busy=" + e.load_busy + "|load_unchecked=" + e.load_unchecked;
    return rows;
}

} // namespace yuzu::shared::file_search
