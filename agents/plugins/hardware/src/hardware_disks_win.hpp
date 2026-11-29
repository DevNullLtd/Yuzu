/**
 * hardware_disks_win.hpp -- the portable half of the Windows `disks` leg.
 *
 * The bus and the media type come from the storage device, read by agent-core's bounded
 * read_physical_drives (agents/core/include/yuzu/agent/win_physical_drives.hpp), never from the WMI
 * storage-stack label, which reads SCSI for an NVMe drive. This header turns the raw facts into row
 * tokens and writes the answer (rows and typed status) to the command context, with the drive read
 * injected; it takes integers, so every host's unit suite compiles and tests it.
 * hardware_plugin.cpp supplies the WMI rows (twice), what a failed first query left behind and the
 * read, and static_asserts the integers against the SDK's STORAGE_BUS_TYPE.
 */
#pragma once

#include "hardware_estate_emit.hpp" // WmiFailure, report_wmi_failure

#include <yuzu/agent/bounded_status.hpp> // forward_bounded_failure
#include <yuzu/agent/win_physical_drives.hpp>
#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp> // yuzu::util::safe_output_field

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::hardware::windisk {

/// What one drive answered: the STORAGE_BUS_TYPE value, and the seek penalty if it said.
using DiskIdentity = yuzu::agent::win::DriveIdentity;

/// Equal to disk_actions.smart's token for every bus that action names.
constexpr std::string_view bus_token(std::uint32_t bus_type) noexcept {
    switch (bus_type) {
    case 1:  return "scsi";
    case 3:             // ATA
    case 11: return "sata";
    case 7:  return "usb";
    case 8:  return "raid";
    case 9:  return "iscsi";
    case 10: return "sas";
    case 12: return "sd";
    case 13: return "mmc";
    case 14:            // virtual
    case 15: return "virtual"; // file-backed virtual
    case 16: return "spaces";
    case 17: return "nvme";
    default: return "unknown";
    }
}

/// Removable comes from the WMI MediaType text and wins, as on Linux. SSD and HDD come only from
/// the device's own seek-penalty answer: the WMI text says "Fixed hard disk media" for an SSD too.
constexpr std::string_view media_token(std::optional<bool> seek_penalty,
                                       std::string_view wmi_media_type) noexcept {
    if (wmi_media_type.find("Removable") != std::string_view::npos)
        return "Removable";
    if (!seek_penalty)
        return "unknown";
    return *seek_penalty ? "HDD" : "SSD";
}

/// `disk|idx|model|size_gb|media|interface`. nullopt = no answer is kept for the drive. The model is
/// device text, so it is escaped.
inline std::string format_disk_row(std::uint32_t index, std::string_view model,
                                   std::uint64_t size_gb, std::string_view wmi_media_type,
                                   const std::optional<DiskIdentity>& id) {
    return std::format("disk|{}|{}|{}|{}|{}", index, yuzu::util::safe_output_field(model), size_gb,
                       media_token(id ? id->seek_penalty : std::nullopt, wmi_media_type),
                       id ? bus_token(id->bus_type) : "unknown");
}

/// One Win32_DiskDrive row. A row with no Index prints 0 and is not read (drive 0 is not it).
struct WmiDisk {
    std::optional<std::uint32_t> index;
    std::string model;
    std::uint64_t size_gb{0};
    std::string media_type;
    /// PNPDeviceID. It can carry the device serial: compared in memory, never written to a row, a
    /// status or a log line.
    std::string pnp_device_id;
};

/// The whole answer of one `disks` call: the sentinel row when WMI gave none, otherwise the bounded
/// drive read, the re-check of its answers, the typed status when either did not complete, and one
/// row per disk. With the sentinel row, a first query that failed (`query_failure`) has its typed
/// status declared; for one that succeeded with no row, `query_failure` is empty and nothing is.
///
/// `probe(indices)` is agent-core's read_physical_drives (one entry per index asked; a status that
/// is not Completed keeps no answer). It opens a drive by number, and a number can pass to another
/// drive after the WMI row was read. So when it kept any answer, `reread()` reads index and
/// PNPDeviceID again, and an answer is kept only while its number still holds the same, non-empty
/// id. No value from `reread()` means that read failed.
template <class Probe, class Reread>
void emit_disks(yuzu::CommandContext& ctx, const std::vector<WmiDisk>& disks, Probe probe,
                Reread reread, const estate::WmiFailure& query_failure) {
    // Deliberate #3404 divergence from silent-gap-on-empty -- see wmi_query() in
    // hardware_plugin.cpp.
    if (disks.empty()) {
        ctx.write_output("disk|0|unknown|0|unknown|unknown");
        estate::report_wmi_failure(ctx, "disks", query_failure);
        return;
    }
    std::vector<std::optional<std::uint32_t>> indices;
    for (const auto& d : disks)
        indices.push_back(d.index);
    auto drives = probe(indices);
    bool unverified = false;
    if (std::ranges::any_of(drives.identities, [](const auto& id) { return id.has_value(); })) {
        if (const auto now = reread()) {
            for (std::size_t i = 0; i < disks.size(); ++i) {
                const auto& d = disks[i];
                const auto same = [&d](const WmiDisk& n) {
                    return n.index == d.index && n.pnp_device_id == d.pnp_device_id;
                };
                if (d.pnp_device_id.empty() || std::ranges::none_of(*now, same))
                    drives.identities[i].reset();
            }
        } else {
            drives.identities.assign(disks.size(), std::nullopt);
            unverified = true;
        }
    }
    // The rows are still written and rc stays 0 on a gap: a failing rc skips the whole device
    // record cycle (sync_source_device_ci.cpp).
    if (drives.status != yuzu::agent::BoundedStatus::Completed) {
        spdlog::warn("hardware: disk bus and media unread ({})",
                     yuzu::agent::bounded_cause(drives.status));
        yuzu::agent::forward_bounded_failure(ctx, drives.status, "windows:disks");
    } else if (unverified) {
        spdlog::warn("hardware: disk bus and media unread (probe_unverified)");
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "windows:disks:probe_unverified");
    }
    for (std::size_t i = 0; i < disks.size(); ++i) {
        const auto& d = disks[i];
        ctx.write_output(format_disk_row(d.index.value_or(0), d.model, d.size_gb, d.media_type,
                                         drives.identities[i]));
    }
}

} // namespace yuzu::hardware::windisk
