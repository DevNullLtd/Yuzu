/**
 * disk_actions_volumes_win.hpp -- the portable half of the Windows `volumes` leg.
 *
 * The OS calls run in agent-core's bounded read_volumes (agents/core/include/yuzu/agent/
 * win_volumes.hpp); this header turns what it returned into the leg's rows, cause texts, one typed
 * status and the one provenance token. It takes plain data (the error codes are integers; the
 * Windows TU static_asserts them against the SDK), so every host's unit suite compiles and tests it.
 *
 * PRECEDENCE IS NOT DECIDED HERE. The observed degradations go to summarise_degradation
 * (disk_actions_parsers.hpp), which returns the ONE cause to report; this header only maps that
 * cause to a token. A denial (error 5 from ANY call, the enumeration's later step included)
 * outranks every other cause, the listing cap and an enumeration failure among them.
 *
 * A read that did not complete (deadline, busy, abandoned) writes only a placeholder row and
 * `windows:volumes:<cause>`; it is never a clean answer and never a row set.
 */
#pragma once

#include "disk_actions_legs.hpp"
#include "disk_actions_parsers.hpp"

#include <yuzu/agent/bounded_status.hpp> // forward_bounded_failure
#include <yuzu/agent/win_volumes.hpp>
#include <yuzu/plugin.hpp>

#include <spdlog/spdlog.h>

#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::disk_actions {

/// Windows error codes the leg reads, as integers (the Windows TU pins them to the SDK).
inline constexpr std::uint32_t kErrAccessDenied = 5;          // ERROR_ACCESS_DENIED
inline constexpr std::uint32_t kErrNotReady = 21;             // ERROR_NOT_READY
inline constexpr std::uint32_t kErrUnrecognizedVolume = 1005; // ERROR_UNRECOGNIZED_VOLUME

/// The one row the leg writes when it has no volume to name.
inline void write_volumes_placeholder_row(yuzu::CommandContext& ctx, std::string_view detail) {
    write_volume_row(ctx, "-", "-", "-", "-", std::nullopt, detail);
}

namespace volumes_win_detail {

inline bool is_denied(const std::optional<std::uint32_t>& err) {
    return err && *err == kErrAccessDenied;
}

/// Writes the row for one volume and folds what it saw into `flags`.
inline void write_volume(yuzu::CommandContext& ctx, const agent::win::VolumeFacts& v,
                         DegradationFlags& flags) {
    if (v.unread) {
        flags.list_unread = true;
        write_volume_row(ctx, v.name, "-", "-", "-", std::nullopt,
                         "the volume could not be read");
        return;
    }
    // PER-ROW causes. The typed seam transmits only the short provenance token, so the cause of a
    // "-" travels in the row as well.
    std::vector<std::string> causes;

    std::string mounts = "-";
    if (!v.mount_points.empty()) {
        mounts.clear();
        for (const auto& m : v.mount_points) {
            if (!mounts.empty())
                mounts += ',';
            mounts += m;
        }
    }
    if (v.mounts_error) {
        flags.mounts_unread = true;
        causes.push_back(std::format("mount-point enumeration failed: {}", *v.mounts_error));
    }

    std::string fstype = v.fstype.empty() ? "-" : v.fstype;
    if (v.fstype_error) {
        // An empty optical or card slot (not ready) and an unformatted volume (unrecognised) are
        // normal steady states, not refusals: counting them would fire the token on every run on
        // such a host. The row still carries the cause.
        if (*v.fstype_error != kErrNotReady && *v.fstype_error != kErrUnrecognizedVolume)
            flags.fstype_unread = true;
        causes.push_back(std::format("filesystem type query failed: {}", *v.fstype_error));
    }

    std::string devices = "-";
    std::optional<std::uint64_t> total;
    if (v.open_error) {
        flags.list_unread = true;
        causes.push_back(std::format("volume handle could not be opened: {}", *v.open_error));
    } else if (v.extents_error) {
        flags.list_unread = true;
        causes.push_back(std::format("disk-extent query failed: {}", *v.extents_error));
    } else if (v.extents_short_reply) {
        flags.list_unread = true;
        causes.emplace_back("the disk-extent reply was shorter than its own header");
    } else {
        std::uint64_t bytes = 0;
        std::string joined;
        for (const auto& e : v.extents) {
            if (!joined.empty())
                joined += ',';
            joined += "PhysicalDrive" + std::to_string(e.disk_number);
            bytes += e.length;
        }
        if (!joined.empty()) {
            devices = joined;
            total = bytes;
        }
        if (v.extents_reported > v.extents.size()) {
            // The device claimed more extents than the reply carried: this drive list is
            // incomplete, a wrong answer to this action's only question.
            flags.list_truncated = true;
            causes.push_back(std::format("the device reported {} extents but only {} fit the "
                                         "reply; this drive list is incomplete",
                                         v.extents_reported, v.extents.size()));
        }
    }

    if (is_denied(v.mounts_error) || is_denied(v.fstype_error) || is_denied(v.open_error) ||
        is_denied(v.extents_error))
        flags.denied = true;

    std::string detail = "-";
    for (const auto& c : causes) {
        if (detail == "-")
            detail.clear();
        else
            detail += "; ";
        detail += c;
    }
    write_volume_row(ctx, v.name, mounts, devices, fstype, total, detail);
}

} // namespace volumes_win_detail

/// Writes the leg's rows and its typed status from one bounded read.
inline void report_volumes(yuzu::CommandContext& ctx, const agent::win::Volumes& read) {
    using agent::win::VolumeEnumEnd;

    // The read did not complete: no volume is kept, and the answer is the cause alone.
    if (read.status != agent::BoundedStatus::Completed) {
        write_volumes_placeholder_row(ctx, "the volume read did not complete");
        agent::forward_bounded_failure(ctx, read.status, "windows:volumes");
        return;
    }
    if (read.enum_end == VolumeEnumEnd::Threw) {
        write_volumes_placeholder_row(ctx, "volume enumeration failed");
        mark_result_partial(ctx, "windows:volume_enum", "volume enumeration failed");
        return;
    }
    if (read.enum_end == VolumeEnumEnd::FirstFailed) {
        write_volumes_placeholder_row(ctx,
                                      std::format("FindFirstVolumeW failed: {}", read.enum_error));
        // Qualified tokens, matching the summary block: a consumer alerting on
        // windows:volume_enum:denied must see the TOTAL refusal too.
        if (read.enum_error == kErrAccessDenied)
            mark_result_denied(ctx, "windows:volume_enum:denied",
                               "volume enumeration was refused; this agent account cannot "
                               "enumerate volumes");
        else
            mark_result_partial(ctx, "windows:volume_enum",
                                std::format("FindFirstVolumeW failed: {}", read.enum_error));
        return;
    }

    DegradationFlags flags;
    for (const auto& v : read.volumes)
        volumes_win_detail::write_volume(ctx, v, flags);
    const bool later_step_failed = read.enum_end == VolumeEnumEnd::NextFailed;
    flags.enumeration_incomplete = later_step_failed || read.enum_end == VolumeEnumEnd::Capped;
    if (later_step_failed && read.enum_error == kErrAccessDenied)
        flags.denied = true;

    const auto cause = summarise_degradation(flags);
    if (!cause)
        return;
    switch (*cause) {
    case DegradationKind::Denied:
        mark_result_denied(ctx, "windows:volume_enum:denied",
                           "at least one volume refused a zero-access open or query; this agent "
                           "account cannot fully enumerate volumes");
        break;
    case DegradationKind::EnumerationIncomplete:
        if (read.enum_end == VolumeEnumEnd::Capped)
            mark_result_partial(ctx, "windows:volume_enum:cap",
                                std::format("the listing stopped at {} volumes; a host with more "
                                            "is reported short",
                                            agent::win::kMaxVolumes));
        else
            mark_result_partial(ctx, "windows:volume_enum",
                                std::format("volume enumeration stopped early ({}); this listing "
                                            "is incomplete",
                                            read.enum_error));
        break;
    case DegradationKind::ListUnread:
        mark_result_partial(ctx, "windows:volume_extents:unread",
                            "at least one volume did not report its disk extents; those rows name "
                            "no backing drive");
        break;
    case DegradationKind::ListTruncated:
        mark_result_partial(ctx, "windows:volume_extents:truncated",
                            "at least one volume reported more disk extents than its reply could "
                            "carry; those rows name only some of the drives backing them");
        break;
    case DegradationKind::MountsUnread:
        mark_result_partial(ctx, "windows:volume_mount_paths",
                            "at least one volume's mount-point enumeration failed; those rows "
                            "show \"-\" for mount points without meaning the volume has none");
        break;
    case DegradationKind::FstypeUnread:
        mark_result_partial(ctx, "windows:volume_information",
                            "at least one volume refused its filesystem-type query; those rows "
                            "show \"-\" for fstype without meaning the volume has no filesystem");
        break;
    case DegradationKind::EmptyResult:
    case DegradationKind::IdentityUnread:
    case DegradationKind::ItemDetailUnread:
        break; // not produced by this leg
    }
}

/// A failure inside the leg itself (an allocation failure or a bug), reached only from the shell's
/// catch. The section must still say it failed: an exception would unwind through the plugin
/// trampoline, which does not catch. The typed status goes FIRST and straight through the SDK (an
/// UNDECLARED result with rc 0 is derived as a clean success), then the log line, then the row. Each
/// step has its own guard.
inline void report_volumes_internal_error(yuzu::CommandContext& ctx) noexcept {
    try {
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "windows:volumes:internal_error");
    } catch (...) { // NOLINT(bugprone-empty-catch): the next steps still run
    }
    try {
        spdlog::warn("disk_actions: degraded read (windows:volumes:internal_error)");
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
    try {
        write_volumes_placeholder_row(ctx, "windows:volumes:internal_error");
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

} // namespace yuzu::disk_actions
