/**
 * hardware_disks_win.hpp -- the pure half of the Windows `disks` leg.
 *
 * The bus and the media type come from the storage device (agents/shared/win_storage_identity.hpp),
 * never from the WMI storage-stack label, which reads SCSI for an NVMe drive. This header turns the
 * raw facts into row tokens; it takes integers, so every host's unit suite compiles and tests it.
 * hardware_plugin.cpp static_asserts the integers against the SDK's STORAGE_BUS_TYPE.
 */
#pragma once

#include <atomic>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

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

/// `disk|idx|model|size_gb|media|interface`. nullopt = the drive was not read.
inline std::string format_disk_row(std::uint32_t index, std::string_view model,
                                   std::uint64_t size_gb, std::string_view wmi_media_type,
                                   const std::optional<DiskIdentity>& id) {
    return std::format("disk|{}|{}|{}|{}|{}", index, model, size_gb,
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

} // namespace yuzu::hardware::windisk
