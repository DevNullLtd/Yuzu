/**
 * disk_actions_plugin.cpp — drive health and physical-to-logical volume
 * mapping for Yuzu.
 *
 * Actions:
 *   "smart"   — Per-physical-drive health: model, transport, media type and,
 *               where the OS exposes it, wear indicators.
 *   "volumes" — The mapping between physical drives and the logical volumes
 *               they back.
 *   "partitions" — read on Windows (Win32_DiskPartition + Win32_LogicalDiskToPartition,
 *               cross-checked against Win32_LogicalDisk, through bounded WMI), on macOS
 *               (`diskutil list`, internal physical disks) and on Linux
 *               (/proc/self/mountinfo + /sys/class/block).
 *   "topology"   — read on macOS (`diskutil apfs list`: APFS containers on internal physical
 *               disks) and on Linux (LVM, md and multipath from /sys/class/block); PLANNED on
 *               Windows.
 *               A planned action answers one `status|<action>|unsupported|<os>:planned` row
 *               until its leg lands.
 *
 * SCOPE, decided deliberately (Alex ruling, Wave 6 planning). `volumes` is NOT
 * a third volume inventory. `hardware.disks` already enumerates physical
 * devices and `filesystem_posture.mounts` already enumerates mounts; this
 * action carries only the JOIN between them, which neither provides and which
 * is what lets a failing-drive alert name the affected drive letters.
 *
 * This TU is fully portable — no target-OS #if of any kind. All six descriptor
 * legs are declared unconditionally so the capability-matrix generator (#2204)
 * sees a complete, stable shape in a single-OS build, and execute() dispatches
 * to the yuzu::disk_actions::emit_* entry points the per-OS TUs define.
 *
 * Read-only: no action here mutates host state. The mutating half of the
 * original PR6.1-a row (cleanup_temp / cleanup_recycle / trim) is a separate
 * change, split at the read-only/destructive boundary so the file-deleting
 * surface gets its own security review — which is what PR6.0's confined_fs
 * primitive existed to make possible.
 */

#include <yuzu/plugin.hpp>

#include "disk_actions_legs.hpp"

#include <yuzu/string_utils.hpp>

#include <string>
#include <string_view>

namespace {

// The six descriptor legs are FIXED and never wrapped in a preprocessor
// conditional -- a single-OS build still declares the full per-OS shape.
//
// EVERY mechanism string below was BOUND BY A SPIKE against real hardware on
// 2026-09-03, not taken from documentation. The full record, including the
// load-bearing negatives, is at ~/.claude/roadmaps/wave6-smart-spike.md. Two
// of those negatives are worth repeating here, because both are the kind of
// mistake that ships a leg which never works:
//
//   * IOCTL_STORAGE_PREDICT_FAILURE -- the obvious "documented health bit" --
//     FAILS with ERROR_INVALID_FUNCTION on NVMe. It is the ATA-era API. This
//     leg does not use it.
//   * On Windows the device must be opened with ZERO access rights, not
//     GENERIC_READ: GENERIC_READ is ACCESS_DENIED for an unprivileged service
//     account, while a 0-access handle serves both IOCTLs. That single detail
//     is why this leg survives the #1442 move to an unprivileged account.
const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "smart",
        /* .linux_leg   = */
        {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr,
         "not implemented in this change: no mechanism could be bound, because every Linux host "
         "available for the spike exposed virtualised disks only (WSL2 reports four 'Virtual "
         "Disk' SCSI nodes and no /dev/nvme* character devices), and shipping an "
         "NVME_IOCTL_ADMIN_CMD path written from documentation but never exercised is exactly how "
         "a dead leg reaches production. Binding it needs a Linux host with real storage, or a VM with disk passthrough; neither was reachable when this shipped"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1, "IOKit IOBlockStorageDevice device characteristics",
         "reports device identity (model, medium type) and whether the device advertises NVMe "
         "SMART, but NOT the health attributes themselves: wear, available spare and the critical-"
         "warning flag are reachable only through Apple's private IONVMeSMARTUserClient selector "
         "interface, which is undocumented and version-fragile, so health reports 'unknown' on "
         "this platform rather than a guess"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty + "
         "StorageDeviceSeekPenaltyProperty + StorageDeviceProtocolSpecificProperty, "
         "NVMe log page 0x02)",
         "the device handle is opened with zero access rights, which an unprivileged service "
         "account may do; wear and spare figures come from the NVMe SMART/Health log and are "
         "therefore reported only for NVMe devices, with SATA and USB drives reporting identity "
         "and media type but 'unknown' health"},
    },
    {
        /* .action      = */ "volumes",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/proc/self/mountinfo + /sys/class/block/<name>/{dev,size,partition,slaves,dm/name}",
         "one row per mounted block device, with the whole disks under it (a partition's disk; "
         "the disks under a logical volume or md array, walked through slaves) and its mount "
         "points, at most 32 (more answers constrained, mount_points_capped); total_bytes is the raw media size from sysfs. Network mounts, pseudo "
         "filesystems, loop-backed image mounts and zfs datasets are not listed, and nothing "
         "under a mount point is opened. A source or attribute that cannot be read answers a "
         "constrained or unavailable status, never an empty success"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1, "IOKit IOMedia provider walk + getmntinfo_r_np(3) MNT_NOWAIT",
         "one row per IOMedia object, keyed on that object's BSD name, carrying the physical whole "
         "disk that backs it and any mount points it serves; the physical disk is resolved by "
         "walking the IOKit provider chain, so a volume inside a synthesized APFS container "
         "correctly reports the underlying drive rather than the container; a media object that maps "
         "nothing -- a whole disk serving no mount point -- is omitted, because this action "
         "carries only the physical-to-logical join and such a row has no join to carry"},
        /* .windows_leg = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "FindFirstVolumeW + IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS + "
         "GetVolumePathNamesForVolumeNameW",
         "maps volumes to the physical drives backing them; a volume spanning several drives "
         "(a spanned or striped dynamic volume) reports every drive it touches, and a volume with "
         "no assigned drive letter or mount point reports '-' for mount points rather than being "
         "omitted"},
    },
    {
        /* .action      = */ "partitions",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "/proc/self/mountinfo + /sys/class/block/<name>/{dev,size,partition,dm/uuid,slaves}",
         "one row per block device that has a partition number, and per device-mapper partition map "
         "(uuid part<N>-, listed under its one underlying device; one with none or several "
         "underlying devices has disk '-' and constrains the answer), with its disk, size, the "
         "mounted filesystem type and mount points, at most 32 (more answers constrained, "
         "mount_points_capped); the partition type is the mounted filesystem or '-' "
         "(no partition table is read); the partitions of a loop device are not listed. A source or attribute that cannot be read answers a "
         "constrained or unsupported status row, never an empty success"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 2,
         "run_bounded_subprocess(diskutil list -plist internal physical)",
         "one row per partition of an internal physical disk; external disks and disk images are "
         "not listed, and a partition that backs an APFS container shows no mount point (the "
         "volumes inside it are mounted from the synthesized disk, which `volumes` reports). "
         "Measured on one Apple Silicon host; Intel and Fusion Drive layouts are unmeasured"},
        /* .windows_leg = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "WMI Win32_DiskPartition + Win32_LogicalDiskToPartition + Win32_LogicalDisk (bounded)",
         "one row per partition Windows exposes through Win32_DiskPartition, with its drive "
         "letters; the 16 MiB Microsoft Reserved partition is not listed by that class, and a "
         "volume mounted on a folder rather than a drive letter shows no mount point"},
    },
    {
        /* .action      = */ "topology",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1, "/sys/class/block/dm-*/dm/{name,uuid}, md*/md/{level,uuid}, slaves",
         "LVM logical volumes and volume groups, md arrays and multipath maps, from sysfs only; "
         "the members of a logical volume are the physical volumes under its hidden device-mapper "
         "layers, and a cycle in the layer graph or a path of more than 32 devices constrains the "
         "answer (linux:topology:unresolved_member). Constrained because no LVM, md or multipath "
         "layout has been captured on real hardware. Other device-mapper targets are not listed, "
         "and a physical volume with no active logical volume is not listed (sysfs has no "
         "volume-group object)"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 2,
         "run_bounded_subprocess(diskutil apfs list -plist; diskutil list -plist internal "
         "physical)",
         "one row per APFS container on internal physical disks; containers on external disks or "
         "disk images are omitted. An APFS partition with no listed container, or a container on a "
         "whole disk, makes the answer constrained (macos:topology:apfs_store_uncovered), as "
         "does an AppleRAID or CoreStorage partition (macos:topology:non_apfs_set_unread), whose "
         "set is not read. Measured on one Apple Silicon host; Intel and Fusion Drive layouts are "
         "unmeasured"},
        /* .windows_leg = */
        {YUZU_SUPPORT_PLANNED, 1, "no source ruled; stays planned",
         "not read yet: one unsupported status row, windows:planned"},
    },
};

} // namespace

class DiskActionsPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "disk_actions"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Reports physical drive health and the mapping between drives and the logical "
               "volumes they back";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"smart", "volumes", "partitions", "topology", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }
    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& /*ctx*/) override { return {}; }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params /*params*/) override {
        if (action == "smart")
            return yuzu::disk_actions::emit_smart(ctx);
        if (action == "volumes")
            return yuzu::disk_actions::emit_volumes(ctx);
        if (action == "partitions")
            return yuzu::disk_actions::emit_partitions(ctx);
        if (action == "topology")
            return yuzu::disk_actions::emit_topology(ctx);

        // `action` is request-supplied and lands in a pipe-delimited stream, so
        // it goes through the shared escaper like any other untrusted field.
        // This is deliberately NOT a row (no leading kind token), which is why
        // it does not use the legs.hpp wrappers.
        ctx.write_output(std::string{"unknown action: "} + yuzu::util::safe_output_field(action));
        return 1;
    }
};

YUZU_PLUGIN_EXPORT(DiskActionsPlugin)
