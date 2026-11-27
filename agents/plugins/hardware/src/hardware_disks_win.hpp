/**
 * hardware_disks_win.hpp -- the portable half of the Windows `disks` leg.
 *
 * The bus and the media type come from the storage device (agents/shared/win_storage_identity.hpp),
 * never from the WMI storage-stack label, which reads SCSI for an NVMe drive. This header turns the
 * raw facts into row tokens, runs the bounded drive probe with the device read injected, and writes
 * the answer (rows and typed status) to the command context; it takes integers, so every host's
 * unit suite compiles and tests it. hardware_plugin.cpp supplies the WMI rows (twice), what a
 * failed first query left behind, the read and the module pin, and static_asserts the integers
 * against the SDK's STORAGE_BUS_TYPE.
 */
#pragma once

#include "hardware_estate_emit.hpp" // WmiFailure, report_wmi_failure

#include <bounded_wait.hpp>

#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp> // yuzu::util::safe_output_field

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::hardware::windisk {

/// What one drive answered: the STORAGE_BUS_TYPE value, and the seek penalty if it said.
struct DiskIdentity {
    std::uint32_t bus_type{0};
    std::optional<bool> seek_penalty;
};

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

/// Clears an in-flight flag when its owner is destroyed.
struct ClearFlag {
    void operator()(std::atomic<bool>* flag) const noexcept { flag->store(false); }
};
using InFlightToken = std::unique_ptr<std::atomic<bool>, ClearFlag>;

/// Null when `flag` is already held. The holder is whoever owns the token, so a closure that owns
/// it releases the flag when it is destroyed, whether or not it ever ran.
[[nodiscard]] inline InFlightToken try_acquire_in_flight(std::atomic<bool>& flag) noexcept {
    return InFlightToken{flag.exchange(true) ? nullptr : &flag};
}

/// One probe's answer. `identities` has one entry per index asked; nullopt means no answer is kept
/// for that drive. `gap` is empty when the probe completed. When it is set no answer is kept at all
/// (a timed-out worker may have read some drives; those answers are discarded), and it is the
/// reason token for the result status. emit_disks also sets it when it cannot re-check the answers.
struct ProbeResult {
    std::vector<std::optional<DiskIdentity>> identities;
    std::string_view gap;
};

/// Calls `read_drive(index)` for every index that is present and below `limit`.
///
/// The device read has no deadline and the daily sync thread calls this action, so the WHOLE probe
/// is one bounded call. The worker's closure owns the token, the indices and the reader (which
/// opens and closes its own handles) and captures nothing by reference. A refused call releases the
/// in-flight token when the unrun closure is destroyed, and a wedged worker keeps it, so no second
/// thread joins it in the same storage stack. The worker is detached and runs this plugin's code,
/// so `can_start` is true only when the module is pinned against unload (pin_plugin_module,
/// hardware_plugin.cpp); false starts nothing and answers as a refused call.
template <class ReadDrive>
ProbeResult probe_drives(std::atomic<bool>& in_flight, bool can_start,
                         std::vector<std::optional<std::uint32_t>> indices, std::uint32_t limit,
                         std::chrono::milliseconds timeout, ReadDrive read_drive) {
    const std::vector<std::optional<DiskIdentity>> unread(indices.size());
    if (!can_start)
        return {unread, "windows:disks:probe_rejected"};
    auto token = try_acquire_in_flight(in_flight);
    if (!token)
        return {unread, "windows:disks:probe_busy"};
    auto probed = yuzu::shared::bounded_call_ex(
        timeout, [token = std::move(token), indices = std::move(indices), limit,
                  read_drive = std::move(read_drive)]() mutable {
            // Taken by the body so the flag clears before the result is published, not when the
            // closure is destroyed afterwards.
            const auto held = std::move(token);
            std::vector<std::optional<DiskIdentity>> out(indices.size());
            for (std::size_t i = 0; i < indices.size(); ++i)
                if (indices[i] && *indices[i] < limit)
                    out[i] = read_drive(*indices[i]);
            return out;
        });
    if (probed.value)
        return {std::move(*probed.value), {}};
    return {unread, probed.status == yuzu::shared::BoundedCallStatus::Rejected
                        ? "windows:disks:probe_rejected"
                        : "windows:disks:probe_timeout"}; // also a read that threw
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
/// drive probe, the re-check of its answers, the typed status when either did not complete, and one
/// row per disk. With the sentinel row, a first query that failed (`query_failure`) has its typed
/// status declared; for one that succeeded with no row, `query_failure` is empty and nothing is.
///
/// The probe opens a drive by number, and a number can pass to another drive after the WMI row was
/// read. So when the probe kept any answer, `reread()` reads index and PNPDeviceID again, and an
/// answer is kept only while its number still holds the same, non-empty id. No value from
/// `reread()` means that read failed.
template <class ReadDrive, class Reread>
void emit_disks(yuzu::CommandContext& ctx, const std::vector<WmiDisk>& disks,
                std::atomic<bool>& in_flight, bool can_start, std::uint32_t limit,
                std::chrono::milliseconds timeout, ReadDrive read_drive, Reread reread,
                const estate::WmiFailure& query_failure) {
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
    auto probe = probe_drives(in_flight, can_start, std::move(indices), limit, timeout,
                              std::move(read_drive));
    if (std::ranges::any_of(probe.identities, [](const auto& id) { return id.has_value(); })) {
        if (const auto now = reread()) {
            for (std::size_t i = 0; i < disks.size(); ++i) {
                const auto& d = disks[i];
                const auto same = [&d](const WmiDisk& n) {
                    return n.index == d.index && n.pnp_device_id == d.pnp_device_id;
                };
                if (d.pnp_device_id.empty() || std::ranges::none_of(*now, same))
                    probe.identities[i].reset();
            }
        } else {
            probe = {std::vector<std::optional<DiskIdentity>>(disks.size()),
                     "windows:disks:probe_unverified"};
        }
    }
    if (!probe.gap.empty()) {
        // The rows are still written and rc stays 0: a failing rc skips the whole device record
        // cycle (sync_source_device_ci.cpp).
        spdlog::warn("hardware: disk bus and media unread ({})", probe.gap);
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              probe.gap);
    }
    for (std::size_t i = 0; i < disks.size(); ++i) {
        const auto& d = disks[i];
        ctx.write_output(format_disk_row(d.index.value_or(0), d.model, d.size_gb, d.media_type,
                                         probe.identities[i]));
    }
}

} // namespace yuzu::hardware::windisk
