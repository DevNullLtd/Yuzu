# disk_actions

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Reports physical drive health and the mapping between drives and the logical volumes they back |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · on-demand |
| **Platforms** | Windows ✅ · macOS 🟡 constrained · Linux ✅ |
| **Actions** | `partitions` (definition `crossplatform.storage.partitions`) · `smart` (definition `crossplatform.storage.smart`) · `topology` (definition `crossplatform.storage.topology`) · `volumes` (definition `crossplatform.storage.volumes`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

Both actions are reads and change nothing. `smart` lists the physical drives the OS exposes and reports each one's model, transport (`bus`) and media type; on Windows, NVMe drives also answer a SMART/Health query whose critical-warning flags become a `health` verdict, with the raw wear and spare-capacity percentages alongside. `volumes` lists logical volumes and, for each, the physical drive that backs it and the mount points or drive letters it serves. On Windows `smart` probes `PhysicalDrive0` to `PhysicalDrive63`; on macOS both actions walk the IOKit registry; on Linux `volumes` reads `/proc/self/mountinfo` and `/sys/class/block`, and `smart` returns a single placeholder row and an `UNAVAILABLE` status.

`volumes` is deliberately not a third volume inventory: `hardware.disks` already lists physical devices and `filesystem_posture.mounts` already lists mounts. This action carries only the join between them, which is what lets a failing-drive alert name the drive letters or mount points it affects. Where a mechanism is unavailable (Linux `smart`) or is reachable only through a private OS interface (macOS health), the leg says so in its result rather than guessing.

`partitions` is read on Windows: one row per partition `Win32_DiskPartition` reports, with the drive letters `Win32_LogicalDiskToPartition` maps to it, through the bounded WMI helper (`agents/shared/wmi_bounded.hpp`), plus a `Win32_LogicalDisk` cross-check; each call has a deadline, but the connect step keeps WMI's own max-wait, so the read is bounded, not instantaneous. On Linux `volumes`, `partitions` and `topology` read `/proc/self/mountinfo` once and `/sys/class/block` once per dispatch, with no privilege, and open nothing under a mount point: sizes come from sysfs, so a stalled network mount cannot hold a dispatch. A `volumes` row is one mounted block device (kernel block name, every mount point, the whole disks underneath it, the filesystem type and the raw media size); network mounts, pseudo filesystems, loop-backed image mounts and zfs datasets are not listed. A `partitions` row is one block device that carries a partition number, with the mounted filesystem as its type (no partition table is read); the partitions of a loop device are not listed. `topology` lists LVM logical volumes and volume groups (device-mapper uuid `LVM-`), multipath maps (`mpath-`) and md arrays; it reads `constrained` whenever it lists a layer or meets an LVM layer it cannot list (the internal layers of a thin pool, snapshot or cache, whose device-mapper uuid carries a layer suffix), because no LVM, md or multipath layout has been captured on real hardware; those layers, other device-mapper targets and a physical volume with no active logical volume are not listed. Everywhere else `partitions` on macOS, and `topology` on macOS and Windows, read nothing yet: each answers with exactly one `status|<action>|unsupported|<os>:planned` row from the shared planned-leg reporter (`agents/shared/planned_leg.hpp`), until its leg PR lands (partitions on macOS; topology on macOS for APFS containers; Windows has no topology source ruled yet).

A Linux read that fails is never a short answer: each block-device attribute is either absent (the file does not exist for that device) or unread (any other error, an over-cap read, or text that does not parse), and the two are never merged. A source that cannot be read answers `UNAVAILABLE` with no rows (the mount table counts as unreadable when any of its lines does not parse, and `topology` does not use the mount table); a listing cut short, an unread attribute, a parent or member that names no device in the snapshot, a `/dev` mount source that matches no block device, or a zfs mount answers `CONSTRAINED` with the rows that were read (tokens in the status table below). A loop device is never listed, in any action, so an attribute of its own that cannot be read does not constrain an answer.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server: Inventory Read, concurrency per device"]
  SRV -- "gRPC mTLS" --> HOST["Agent plugin host"] --> EX["disk_actions.execute"]
  EX --> WIN["Windows: storage IOCTLs on drive and volume handles; bounded WMI for partitions"]
  EX --> MAC["macOS: IOKit registry reads and getmntinfo_r_np"]
  EX --> LIN["Linux: procfs and sysfs reads for volumes, partitions and topology; smart answers a placeholder row and UNAVAILABLE"]
  WIN & MAC & LIN --> ROWS["Pipe rows and typed result status"]
  ROWS -- "CommandResponse" --> RS[("ResponseStore")]
  RS --> API["REST /api/responses"]
```

### What you can decide with it

| Question | Action and column | Windows | macOS | Linux |
|---|---|---|---|---|
| Is a drive reporting a failure or warning? | `smart` `health` | `failing` or `warning` for NVMe drives only (derivation below) | Never; `health` is always `unknown` | Nothing |
| How worn is the drive? | `smart` `pct_used`, `spare_pct` | NVMe drives only. `pct_used` runs 0 to 255 and can exceed 100 | `-` | Nothing |
| What kind of drive is it? | `smart` `model`, `bus`, `media` | All drives the OS lists | All block devices, disk images included (`bus` `virtual`) | Nothing |
| Which drive letters or mount points does this drive serve? | `volumes` `device`, `mount_points` | One row per volume; a spanned volume lists one entry per disk extent, comma-separated, so the same drive can appear more than once | One row per partition or container member that maps a mount or a drive; `device` is the physical disk, for example `disk0` | One row per mounted block device; `device` is the whole disk or disks under it (an LVM logical volume or md array lists every disk), for example `sda` |
| How full is it, or what is its filesystem usage? | not this plugin | Use `crossplatform.storage.mounts` | Use `crossplatform.storage.mounts` | n/a |

How `health` is derived. For an NVMe drive the plugin reads the SMART/Health log page and looks only at its critical-warning byte. If bit 0 (available spare below threshold) or bit 2 (reliability degraded) is set, `health` is `failing`. If any other bit is set (temperature, media read-only, volatile-memory backup failed, or a bit the plugin does not know), it is `warning`. If no bit is set it is `ok`. `pct_used` and `spare_pct` are reported but never change the verdict, so a drive at 100 percent or more of its rated endurance with no warning flag still reads `ok`; set your own wear threshold on `pct_used` if you want one.

What a missing `failing` does and does not prove. Only Windows NVMe drives are ever judged. SATA and USB drives, virtual machine disks and every drive on macOS report `unknown`, and Linux reports `unsupported`, so the absence of a `failing` row says nothing about those devices. Alert on `failing` and `warning`, and track the `unknown` and `unsupported` rows separately to see which devices the fleet cannot judge. `ok` means the drive reported no critical warning at read time, not that it will not fail.

### Diagrams

#### From a drive to a `health` value

```mermaid
flowchart TD
  S["smart: one row per drive"] --> O{"Which OS?"}
  O -- "Linux" --> L["Placeholder row, health unsupported"]
  O -- "macOS" --> M["health unknown, detail says whether the device advertises SMART"]
  O -- "Windows" --> B{"Is the bus NVMe?"}
  B -- "no: SATA, USB, SAS, virtual or unknown" --> U1["health unknown, no wear figures"]
  B -- "yes" --> P{"Did the SMART/Health log page come back?"}
  P -- "no" --> U2["health unknown, CONSTRAINED windows:nvme_health"]
  P -- "yes" --> C{"Critical-warning byte"}
  C -- "bit 0 or bit 2 set" --> F["failing"]
  C -- "any other bit set" --> W["warning"]
  C -- "no bit set" --> OK["ok"]
```

Wear (`pct_used`) and spare (`spare_pct`) come from the same log page and are printed on the row, but the decision uses the critical-warning byte alone. Every path that cannot read the page ends in `unknown`, never in `ok`.

#### How `volumes` joins volumes to drives

```mermaid
flowchart TD
  WV["Windows: volume GUID path from FindFirstVolumeW"] --> WM["Drive letters and mount folders for the volume"]
  WV --> WE["Disk extents of the volume"]
  WE --> WD["PhysicalDriveN, several when the volume is spanned"]
  MP["macOS: IOMedia partition, for example disk3s1"] --> MW["Walk the IOKit providers to the first whole IOMedia"]
  MW --> MD["Physical disk, for example disk0, not the synthesized APFS container"]
  MP --> MM["Mount points matched by BSD name through getmntinfo_r_np"]
  WM & WD --> ROW["volume row: volume, mount_points, device, fstype, total_bytes"]
  MM & MD --> ROW
```

On Windows the physical drive comes from the volume's disk extents, so a spanned or striped volume names every drive it touches. On macOS the drive comes from walking the IOKit provider chain, because trimming the BSD name would stop at a synthesized APFS container that is not a physical device. A whole disk that serves no mount point is left out, since it carries no join.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `partitions` | 🟡 constrained · rung 1 · WMI Win32_DiskPartition + Win32_LogicalDiskToPartition + Win32_LogicalDisk (bounded) | 🟡 planned · rung 1 · diskutil list + getmntinfo | ✅ supported · rung 1 · /proc/self/mountinfo + /sys/class/block/<name>/{dev,size,partition} |
| `smart` | ✅ supported · rung 1 · IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty + StorageDeviceSeekPenaltyProperty + StorageDeviceProtocolSpecificProperty, NVMe log page 0x02) | 🟡 constrained · rung 1 · IOKit IOBlockStorageDevice device characteristics | ⛔ unsupported |
| `topology` | 🟡 planned · rung 1 · no source ruled; stays planned | 🟡 planned · rung 1 · diskutil apfs list | 🟡 constrained · rung 1 · /sys/class/block/dm-*/dm/{name,uuid}, md*/md/{level,uuid}, slaves |
| `volumes` | 🟡 constrained · rung 1 · FindFirstVolumeW + IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS + GetVolumePathNamesForVolumeNameW | 🟡 constrained · rung 1 · IOKit IOMedia provider walk + getmntinfo_r_np(3) MNT_NOWAIT | ✅ supported · rung 1 · /proc/self/mountinfo + /sys/class/block/<name>/{dev,size,partition,slaves,dm/name} |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`partitions` / Windows** — one row per partition Windows exposes through Win32_DiskPartition, with its drive letters; the 16 MiB Microsoft Reserved partition is not listed by that class, and a volume mounted on a folder rather than a drive letter shows no mount point
- **`partitions` / macOS** — not read yet: one unsupported status row, macos:planned
- **`partitions` / Linux** — one row per block device that has a partition number, with its disk, size, the mounted filesystem type and mount points; the partition type is the mounted filesystem or '-' (no partition table is read); the partitions of a loop device are not listed. A source or attribute that cannot be read answers a constrained or unsupported status row, never an empty success
- **`smart` / Windows** — the device handle is opened with zero access rights, which an unprivileged service account may do; wear and spare figures come from the NVMe SMART/Health log and are therefore reported only for NVMe devices, with SATA and USB drives reporting identity and media type but 'unknown' health
- **`smart` / macOS** — reports device identity (model, medium type) and whether the device advertises NVMe SMART, but NOT the health attributes themselves: wear, available spare and the critical-warning flag are reachable only through Apple's private IONVMeSMARTUserClient selector interface, which is undocumented and version-fragile, so health reports 'unknown' on this platform rather than a guess
- **`smart` / Linux** — not implemented in this change: no mechanism could be bound, because every Linux host available for the spike exposed virtualised disks only (WSL2 reports four 'Virtual Disk' SCSI nodes and no /dev/nvme* character devices), and shipping an NVME_IOCTL_ADMIN_CMD path written from documentation but never exercised is exactly how a dead leg reaches production. Binding it needs a Linux host with real storage, or a VM with disk passthrough; neither was reachable when this shipped
- **`topology` / Windows** — not read yet: one unsupported status row, windows:planned
- **`topology` / macOS** — not read yet: one unsupported status row, macos:planned
- **`topology` / Linux** — LVM logical volumes and volume groups, md arrays and multipath maps, from sysfs only; constrained because no LVM, md or multipath layout has been captured on real hardware. Other device-mapper targets are not listed, and a physical volume with no active logical volume is not listed (sysfs has no volume-group object)
- **`volumes` / Windows** — maps volumes to the physical drives backing them; a volume spanning several drives (a spanned or striped dynamic volume) reports every drive it touches, and a volume with no assigned drive letter or mount point reports '-' for mount points rather than being omitted
- **`volumes` / macOS** — one row per IOMedia object, keyed on that object's BSD name, carrying the physical whole disk that backs it and any mount points it serves; the physical disk is resolved by walking the IOKit provider chain, so a volume inside a synthesized APFS container correctly reports the underlying drive rather than the container; a media object that maps nothing -- a whole disk serving no mount point -- is omitted, because this action carries only the physical-to-logical join and such a row has no join to carry
- **`volumes` / Linux** — one row per mounted block device, with the whole disks under it (a partition's disk; the disks under a logical volume or md array, walked through slaves) and every mount point; total_bytes is the raw media size from sysfs. Network mounts, pseudo filesystems, loop-backed image mounts and zfs datasets are not listed, and nothing under a mount point is opened. A source or attribute that cannot be read answers a constrained or unavailable status, never an empty success
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today; the packaged service has not yet moved to the virtual service account) | None measured for `smart`: the drive handle is opened with zero access rights, not `GENERIC_READ`, and both IOCTLs are `FILE_ANY_ACCESS`, so it keeps working when the agent runs as a lower-privileged account. `volumes` opens each volume handle the same way, but that has not been measured under an unprivileged account; a refusal there is reported as denied, never as "the device did not answer" | `smart`: 2026-09-03 on bare metal as `NT AUTHORITY\LOCAL SERVICE`. `volumes`: elevated only (2026-09-06). `partitions`: 2026-11-04 on one bare-metal GPT host, as a non-admin `NT SERVICE` virtual service account, rows identical to the elevated run | `PERMISSION_DENIED` / partial, provenance `windows:physicaldrive:denied` (a drive handle), `windows:volume_enum:denied` (a volume handle or the volume enumeration) or `windows:partitions:wmi_query_failed_0x80041003` (the partitions WMI query) |
| macOS | LaunchDaemon, root today (`docs/agent-privilege-model.md`) | None. IOKit property reads only; no user client is opened, so the leg needs nothing root has | 2026-09-03 and 2026-09-06 at euid 501 (an unprivileged user, a stricter test than the daemon's) | never `PERMISSION_DENIED`: a refused or failed IOKit read, including a failed service match, is `CONSTRAINED` (partial, `macos:iokit` or `macos:iomedia` and their sub-tokens), and `UNAVAILABLE` only when the enumeration returned nothing at all |
| Linux | the agent's own account | None for `volumes`, `partitions` and `topology`: they read world-readable procfs and sysfs attributes and open nothing under a mount point. `smart` is not implemented | Plain-disk reads only; no LVM, md or multipath layout has been captured on real hardware | `UNAVAILABLE` when `/proc/self/mountinfo` or `/sys/class/block` cannot be read (`linux:<action>:mountinfo_unread`, `linux:<action>:sysfs_unread`), never an empty success; `smart` always `UNAVAILABLE` |

`topology` on macOS and Windows, and `partitions` on macOS, read nothing and need no grant. Windows `partitions` reads three `root\cimv2` WMI classes (`Win32_DiskPartition`, `Win32_LogicalDiskToPartition`, `Win32_LogicalDisk`), which grant Authenticated Users local access. No external binaries, no subprocesses, no network access. Do not change the Windows drive open to `GENERIC_READ`: that breaks the leg under an unprivileged account.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows, one per drive, volume or partition. Field 0 is a literal discriminator (`smart` or `volume`; `partitions` on Windows answers one `status|partitions|<level>|<tokens>` row first, then its `partition` rows; the planned actions answer one `status` row, `status|<action>|unsupported|<os>:planned`, and the `topology` row schema is declared in `disk_actions_legs.hpp`) that precedes the columns below; every row of a kind has the same field count, with `-` where a value is inapplicable or was not read. `-` never means zero, and a macOS `smart` row always has `-` for `pct_used` and `spare_pct`. Every free-text field (device, model, volume, mount points, filesystem, detail) passes through `safe_output_field`, which rewrites `\` as `/`; `bus`, `media` and `health` are fixed vocabularies and the numeric fields are digits, so they need no escaping. Windows volume GUID paths read `//?/Volume{…}/` and drive letters `C:/`. The `smart` leg on every OS, and the Windows `volumes` leg when its read did not complete, emit one placeholder row so zero rows can never be misread as "no disks": a `smart` placeholder carries `health=unsupported`, a `volume` placeholder carries `volume=-`, and both are accompanied by a typed status, which is the authoritative signal. The Linux and macOS `volumes` legs and every `partitions` and `topology` leg write no placeholder: they answer through the typed status with the rows they have, possibly none, and `partitions` and `topology` lead with a `status` row. `total_bytes` is media capacity, not filesystem capacity: on macOS every APFS volume in a container reports the container's size, and unmounted members and containers appear with `-` mount points; on Windows it is the sum of the volume's disk extents. Use `crossplatform.storage.mounts` for real capacity.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.storage.partitions` — `row_kind|disk|partition|size_bytes|type|mount_points|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `partition` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), partition (one per record read). |
| `disk` | string | - | Windows, Linux, macOS | `disk0` | Physical disk the partition belongs to (Windows: PhysicalDrive<N>, the spelling smart and volumes use; Linux: the kernel name of the whole disk, "-" when it is not in the snapshot). Status rows: the action name. |
| `partition` | string | - | Windows, Linux, macOS | `disk0s2` | Partition identifier (Windows: the provider's DeviceID, e.g. "Disk #0, Partition #1", 0-based; Linux: the kernel block name, e.g. sda1). Status rows: the level (supported, constrained or unsupported). |
| `size_bytes` | string | - | Windows, Linux, macOS | `494384795648` | Partition size in bytes, or "-" when unread. Status rows: the reason token(s), comma-separated (windows:partitions:..., linux:partitions:..., or <os>:planned), or "-" when clean. |
| `type` | string | - | Windows, Linux, macOS | `apfs` | Partition type or filesystem hint, or "-" (Windows: the Win32_DiskPartition.Type string, e.g. "GPT: Basic Data"; Linux: the mounted filesystem type, "-" when unmounted). Absent on status rows. |
| `mount_points` | string | - | Windows, Linux, macOS | `/` | Comma-separated mount points or drive letters, or "-". On Windows "-" means no drive letter was mapped, unless detail says mount_points_unread or mount_points_partial, in which case the mapping could not be fully read or trusted (including a local fixed drive letter no partition was associated with). Windows shows drive letters only (a folder mount shows "-"). Absent on status rows. |
| `detail` | string | - | Windows, Linux, macOS | `-` | Free text, or "-" (Windows: the fixed token wmi, wmi,mount_points_unread or wmi,mount_points_partial; Linux: sysfs). Absent on status rows. |

**`crossplatform.storage.smart` — `device|model|bus|media|health|pct_used|spare_pct|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `device` | string | - | Windows, macOS | `PhysicalDrive0` | OS device name of the physical drive |
| `model` | string | - | Windows, macOS | `Samsung SSD 970 EVO Plus 1TB` | Drive model string as reported by the OS, escaped |
| `bus` | string | `nvme` `sata` `usb` `sas` `virtual` `unknown` | Windows, macOS | `nvme` | Transport, a closed vocabulary |
| `media` | string | `ssd` `hdd` `unknown` | Windows, macOS | `ssd` | Media type, a closed vocabulary |
| `health` | string | `ok` `warning` `failing` `unknown` `unsupported` | Windows | `ok` | Health verdict. unknown means the device did not say; unsupported means this OS leg cannot ask. Windows reports a verdict for NVMe drives only; macOS always reports unknown; Linux always unsupported. |
| `pct_used` | string | - | Windows | `5` | NVMe "Percentage Used" (0-255 by specification, never clamped), or "-" when not read. |
| `spare_pct` | string | - | Windows | `100` | NVMe "Available Spare" (0-100), or "-" when not read. |
| `detail` | string | - | all | `-` | Free text, or "-". |

**`crossplatform.storage.topology` — `row_kind|kind|name|uuid|members|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `topology` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), topology (one per record read). |
| `kind` | string | - | Windows, Linux, macOS | `lvm_vg` | Layer kind. Values: lvm_vg, lvm_lv, md, multipath, apfs_container. Status rows: the action name. |
| `name` | string | - | Windows, Linux, macOS | `vg0` | Layer name. Status rows: the level (supported, constrained or unsupported). |
| `uuid` | string | - | Windows, Linux, macOS | `-` | Layer UUID, or "-". Status rows: the reason token (<os>:planned, or the Linux tokens linux:topology:...). |
| `members` | string | - | Windows, Linux, macOS | `sda2,sdb2` | Comma-separated member devices, or "-". Absent on status rows. |
| `detail` | string | - | Windows, Linux, macOS | `-` | Free text, or "-". Absent on status rows. |

**`crossplatform.storage.volumes` — `volume|mount_points|device|fstype|total_bytes|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `volume` | string | - | Windows, Linux, macOS | `disk3s1s1` | Volume GUID path (Windows), BSD name (macOS) or kernel block name (Linux); "-" only on the empty-result placeholder row. |
| `mount_points` | string | - | Windows, Linux, macOS | `/System/Volumes/Data` | Comma-separated mount points or drive letters, or "-" when the volume serves none. |
| `device` | string | - | Windows, Linux, macOS | `disk0` | Backing physical drive; several, comma-separated, on a spanned volume (Linux: the whole disks under the mounted device). |
| `fstype` | string | - | Windows, Linux, macOS | `apfs` | Filesystem of the volume (NTFS, FAT32, apfs, ext4, ...), or "-" when unmounted or unknown. |
| `total_bytes` | int64 | - | Windows, Linux, macOS | `494384795648` | Raw media capacity (sum of disk extents on Windows, IOMedia size on macOS, the sysfs size of the block device on Linux), not filesystem capacity. Not comparable with crossplatform.storage.mounts.total_bytes. |
| `detail` | string | - | all | `-` | Free text, or "-" (Linux: sysfs). |
<!-- END GENERATED -->

### Result status

Surfaced as `plugin_result_status` on the command response.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` (derived from `UNDECLARED`) | - | - | clean read: `volumes` on Windows and macOS, `smart` on Windows, `partitions` on Windows (a clean partitions read declares nothing, so it derives `OK` with an empty provenance like the others). A macOS `smart` run is never clean (next row) |
| `CONSTRAINED` | partial | Windows: `windows:partitions:no_rows` (a clean read that returned no partition at all, which a Windows host booted from a disk never legitimately does; a process-isolated container or WinPE image may, and reads constrained by design) · `windows:partitions:row_unparsed` · `windows:partitions:row_cap` · `windows:partitions:mount_points:link_unparsed` · `windows:partitions:mount_points:unmatched_link` · `windows:partitions:mount_points:unplaced_volume` · `windows:partitions:mount_points:row_cap` · `windows:partitions:mount_points:logical_disks:row_cap` · `windows:partitions:mount_points:logical_disks:no_rows` · `windows:partitions:mount_points:logical_disks:row_unparsed` · `windows:partitions:mount_points:logical_disks:<wmi token>` · `windows:partitions:mount_points:<wmi token>` (the drive-letter join could not be trusted: an association row was unusable or named a partition the first query did not list, a local fixed drive letter was placed on no partition, a query was truncated or failed, or the `Win32_LogicalDisk` cross-check answered with nothing usable; the partitions are kept, and each row's `detail` says `wmi,mount_points_unread` after a failed association query or `wmi,mount_points_partial` otherwise) · `windows:partitions:<wmi token>` (a timeout or provider fault) · `windows:partitions:internal_error` (an allocation failure inside the leg) · `windows:physicaldrive` · `windows:physicaldrive_cap` · `windows:storage_device_property` · `windows:nvme_health` · `windows:volume_enum` · `windows:volume_extents:unread` · `windows:volume_extents:truncated` · `windows:volume_mount_paths` · `windows:volume_information` · `windows:volume_enum:cap` · `windows:volumes:deadline_exceeded` · `windows:volumes:call_in_progress` · `windows:volumes:abandoned_call_pending` · `windows:volumes:internal_error`. macOS: `macos:iokit` · `macos:iokit:no_bsd_name` · `macos:iokit:health_unread` · `macos:iomedia` · `macos:iomedia:no_bsd_name` · `macos:provider_walk` · `macos:getmntinfo_r_np` · Linux: `linux:<action>:enumeration_incomplete` · `linux:<action>:attr_unread` · `linux:<action>:unresolved_member` · `linux:volumes:unresolved_device` · `linux:partitions:unresolved_device` · `linux:volumes:zfs_unlisted` · `linux:topology:uncaptured_layout` · `linux:volumes:internal_error` · `linux:partitions:internal_error` · `linux:topology:internal_error` | a per-device read degraded and the row carries `-` for what was not read. Every macOS `smart` run reports `macos:iokit:health_unread` (identity read, health not) unless a stronger cause outranks it. `windows:physicaldrive_cap` means the probe of `PhysicalDrive0` to `PhysicalDrive63` did not end in a run of eight absent indices, so a host with more drives may be reported short. `windows:volume_extents:truncated` means a volume reported more disk extents than the reply could carry, so its `device` lists only some drives. `windows:volume_enum:cap` means the volume listing stopped at 256 volumes, so a host with more is reported short. `windows:volumes:deadline_exceeded` means the volume read did not answer inside its deadline, or no worker could be started; `windows:volumes:call_in_progress` means another volume read is in flight and healthy; `windows:volumes:abandoned_call_pending` means an earlier volume read hit its deadline and its worker is still blocked. These three, and `windows:volumes:internal_error` (a failure inside the leg, as `windows:partitions:internal_error`), carry the placeholder row only. Linux: a source listing stopped at a cap, an attribute could not be read, a member or device could not be resolved, or a ZFS dataset is not listed; the rows read are kept and the token names what is missing. `topology` is always `CONSTRAINED` while it emits a row or meets an unlisted LVM layer, with or without rows (`linux:topology:uncaptured_layout`) |
| `UNAVAILABLE` | partial | `windows:partitions:<wmi token>` (class or namespace missing, 0x80041010 / 0x8004100e) · `linux:smart` · `linux:volumes:mountinfo_unread` · `linux:partitions:mountinfo_unread` · `linux:<action>:sysfs_unread` · `windows:physicaldrive` · `macos:iokit` · `macos:iomedia` | Linux `smart`, always (placeholder row); Linux `volumes`, `partitions` and `topology` when a source cannot be read (for `volumes` and `partitions` this includes a mount table with a line that does not parse; `topology` opens `/proc/self/mountinfo` with every action but does not use it, so an unreadable or malformed mount table never makes it `UNAVAILABLE` and it never reports `mountinfo_unread`; no rows; `partitions` and `topology` lead with `status\|<action>\|unsupported\|<token>`). Windows `smart` and macOS (both actions) when the enumeration ran but produced no device or mapping row at all. Windows `volumes` never reports it. On macOS, a failed IOKit service match is `CONSTRAINED` (`macos:iokit` or `macos:iomedia`), not `UNAVAILABLE`; Windows `partitions`: WMI reports the partition class or namespace missing, which on a stock host means a damaged WMI repository, not an OS that cannot answer (no rows) |
| `UNAVAILABLE` | unknown | `macos:planned` · `windows:planned` (the shared reporter also defines `linux:planned`; no action of this plugin answers it) | `partitions` on macOS, and `topology` on macOS and Windows: a planned action, one unsupported status row, nothing read |
| `PERMISSION_DENIED` | partial | `windows:partitions:<wmi token>` (0x80041003 / 0x80070005; no rows) · `windows:physicaldrive:denied` · `windows:volume_enum:denied` | Windows only: a drive or volume handle open, or the volume enumeration, was refused; outranks every other degradation. The macOS legs never report it; Windows `partitions`: the partition query was refused (the status row's word is `constrained`, the typed status is authoritative) |

### Where the data goes

- **Instruction result only.** Rows travel over the agent's mTLS gRPC channel as the command response, land in the ResponseStore (90-day default retention), and are queryable at `/api/responses/{id}`, aggregatable (`smart` by `health`, `volumes` by `device`) and exportable as JSON from `/api/responses/{id}/export`.
- **Daily-sync consumer for three of the four actions.** The `device_ci` daily-sync source (ADR-0016) invokes `volumes`, `partitions` and `topology` through `LocalDispatcher` on a bounded worker (60 s limit each) in that order while every earlier section answered (a section that does not answer ends the cycle and the stored record stands), and reports them as the `volume`, `partition` and `topology` sections of its device record, each with its own status, so a planned leg's `unsupported` status (`<os>:planned`) is recorded even though it has no rows. On Linux each section reads the same mount table and block device listing independently; a `volumes` answer with no rows and no status is a host with no block-device mount. `smart` is not part of that record. A host without this plugin reports the three sections as unavailable (`agent:plugin_not_loaded`). On Windows the `volumes` leg reads through agent-core's bounded `read_volumes` (ADR-3008): one worker owns the volume handles and a 15-second deadline covers the whole walk. A read that does not complete answers with the placeholder row and `windows:volumes:<cause>`, and the daily sync counts that answer as not answered: it skips that day's report and the stored record stands.
- **Not consumed by** the Echo warehouse, DEX, or metrics. Nothing else runs on a schedule.
- **Sensitivity.** Rows identify hardware, not people: drive models, volume GUIDs and BSD names are device-level identifiers (asset-inventory class, like `device_ci`), and nothing in them names a user, a file or an application, with two exceptions. A mount-point entry reports the path the OS gave, so a volume folder-mounted under a user profile, or an APFS volume mounted at `/Volumes/<label>`, can name an account or carry a personal label. The `device_ci` daily-sync consumer replaces such entries with `[redacted]` before it sends them and marks the section `constrained` (`agent:mount_points_redacted`); a direct `volumes` or `partitions` dispatch returns them unchanged. And the Linux `topology` rows carry names an administrator chose: the `name` column holds the logical-volume, volume-group, md array or multipath map name (a multipath alias, or the WWID when no alias is set), the `uuid` column the uuid or WWID, and the `detail` column `vg=<volume group name>` on a logical-volume row and `level=<md level>` on an md row. The `members` column holds kernel block device names only (for example `sda1`, `dm-0`), never logical-volume, volume-group or md names. The daily sync sends all of these unredacted. The same sync redacts every mount point under `/media` and `/run/media` (`/media/<user>/<label>`) to `[redacted]`; a direct `volumes` or `partitions` dispatch on Linux returns those paths unchanged.
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("crossplatform.storage.smart")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.
- **Siblings:** `device.hardware.disks` (physical inventory), `crossplatform.storage.mounts` (logical mounts, true filesystem capacity), `crossplatform.storage.free`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-12 · interactive user (elevated) · leg-hash 174ef738ec1d

```
== action=smart
smart|PhysicalDrive0|YMTC PC41Q-1TB-B|nvme|ssd|ok|5|100|-
[result_status] UNDECLARED / UNKNOWN

== action=volumes
volume|//?/Volume{a80e25ce-9c06-43bb-bd6b-727c3c3922e2}/|C:/|PhysicalDrive0|NTFS|1021712531456|-
volume|//?/Volume{b2d7db63-dbd0-4f29-bf6f-7c804e1a42c3}/|-|PhysicalDrive0|NTFS|1405091840|-
volume|//?/Volume{2c02618e-7e80-4207-ab5a-9e1ce9ac75ad}/|-|PhysicalDrive0|FAT32|1073741824|-
[result_status] UNDECLARED / UNKNOWN

== action=partitions
status|partitions|supported|-
partition|PhysicalDrive0|Disk #0, Partition #0|1073741824|GPT: System|-|wmi
partition|PhysicalDrive0|Disk #0, Partition #1|1021712531456|GPT: Basic Data|C:/|wmi
partition|PhysicalDrive0|Disk #0, Partition #2|1405091840|GPT: Unknown|-|wmi
[result_status] UNDECLARED / UNKNOWN

== action=topology
status|topology|unsupported|windows:planned
[result_status] UNAVAILABLE / UNKNOWN / windows:planned
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-12-12 · euid 501; per-user temp path component redacted · leg-hash 174ef738ec1d

```
== action=smart
smart|disk0|APPLE SSD AP0512Z|nvme|ssd|unknown|-|-|device advertises SMART; health attributes are not read on macOS (they require Apple's private IONVMeSMARTUserClient interface)
smart|disk4|Disk Image|virtual|unknown|unknown|-|-|device does not advertise SMART capability
[result_status] CONSTRAINED / PARTIAL / macos:iokit:health_unread

== action=volumes
volume|disk0s1|-|disk0|-|524288000|-
volume|disk0s2|-|disk0|-|494384795648|-
volume|disk0s3|-|disk0|-|5368664064|-
volume|disk1|-|disk0|-|524288000|-
volume|disk3|-|disk0|-|494384795648|-
volume|disk2|-|disk0|-|5368664064|-
volume|disk1s1|/System/Volumes/iSCPreboot|disk0|apfs|524288000|-
volume|disk1s2|/System/Volumes/xarts|disk0|apfs|524288000|-
volume|disk1s3|/System/Volumes/Hardware|disk0|apfs|524288000|-
volume|disk1s4|-|disk0|-|524288000|-
volume|disk2s1|-|disk0|-|5368664064|-
volume|disk2s2|-|disk0|-|5368664064|-
… 12 of 21 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=partitions
status|partitions|unsupported|macos:planned
[result_status] UNAVAILABLE / UNKNOWN / macos:planned

== action=topology
status|topology|unsupported|macos:planned
[result_status] UNAVAILABLE / UNKNOWN / macos:planned
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-12 · euid 0; whole-disk filesystems only, so partitions and topology list no rows · leg-hash 174ef738ec1d

```
== action=smart
smart|-|-|unknown|unknown|unsupported|-|-|drive health is not implemented on Linux in this release; no mechanism was bound against real hardware
[result_status] UNAVAILABLE / PARTIAL / linux:smart

== action=volumes
volume|sdb|/usr/src/linux-headers-6.18.58.1-microsoft-standard-WSL2|sdb|ext4|102121472|sysfs
volume|sdd|/,/mnt/wslg/distro,/tmp,/var/lib/docker|sdd|ext4|1099511627776|sysfs
[result_status] UNDECLARED / UNKNOWN

== action=partitions
status|partitions|supported|-
[result_status] UNDECLARED / UNKNOWN

== action=topology
status|topology|supported|-
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **`health` is the drive's own critical-warning flag, and only Windows NVMe drives have one.** Wear and spare percentages never feed the verdict, so a heavily worn drive with no warning flag reads `ok`. SATA, USB and virtual machine disks report `unknown` because `IOCTL_STORAGE_PREDICT_FAILURE` is deliberately not used as a fallback (it fails on NVMe), so a missing `failing` is not evidence of a healthy drive.
2. **macOS reports identity only.** `health` is always `unknown` and `pct_used` and `spare_pct` are always `-`, because the attributes sit behind Apple's private `IONVMeSMARTUserClient` interface, which the plugin does not use; every macOS `smart` run is also `CONSTRAINED` with `macos:iokit:health_unread`.
3. **Linux `smart` is declared, not implemented.** It returns one placeholder row (`health=unsupported`) and `UNAVAILABLE`, and the `smart` definition targets Windows and macOS only. A Linux `smart` leg would bind the NVMe admin get-log-page call, whose log page the Windows decoder already reads, and has not been measured on real storage. `topology` is advertised `planned` on macOS and Windows (and `partitions` on macOS), though Windows has no LVM/md topology source and macOS has no multipath; until their legs land `<os>:planned` means "not read", never "this host has no partitions". The committed Linux sample comes from a virtual machine whose filesystems sit on whole disks, so it carries `volume` rows only: no `partition` row and no `topology` row was captured on real storage. The partition, LVM, md and multipath rows are exercised in unit tests over fixture text and follow the documented sysfs shapes, so `topology` ships `constrained` and says so (`linux:topology:uncaptured_layout`).
4. **No deadline on Windows `smart` device I/O.** The `smart` `DeviceIoControl` calls are synchronous with no timeout, so a wedged device or a disconnected network LUN can park the dispatch worker that called it. The 64-drive probe limit and suppression of the not-ready-volume dialog bound the ordinary case, not a driver that never returns. `volumes` has a deadline: its calls run on a bounded agent-core worker, a volume that wedges ends the read as `windows:volumes:deadline_exceeded` after 15 seconds, and later reads answer `windows:volumes:abandoned_call_pending` until the call returns.
5. **Windows `partitions` is what `Win32_DiskPartition` exposes, not a byte-exact map of the disk.** It omits the 16 MiB Microsoft Reserved partition (measured: three partitions where `MSFT_Partition` shows four), and `mount_points` are drive letters only, so a folder mount or a letterless volume shows `-` (`volumes` reports those). Measured on one bare-metal GPT host with a second GPT disk; unmeasured: dynamic disks, BitLocker-locked volumes, Storage Spaces and non-English `Type` strings. A local fixed drive letter the association cannot place reads `constrained` (`unplaced_volume`), never "no mount point": find the letter with `volumes`, and expect RAM disks, encrypted-container mounts and virtual drives. `disk` is `PhysicalDrive<N>`, as in `smart` and `volumes`, not the device record's integer `idx`. For a `wmi_*` or `no_rows` reason, `winmgmt /verifyrepository` (as administrator) checks the repository.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/disk_actions/src/disk_actions_legs.hpp` · `agents/plugins/disk_actions/src/disk_actions_linux.cpp` · `agents/plugins/disk_actions/src/disk_actions_linux_parsers.hpp` · `agents/plugins/disk_actions/src/disk_actions_macos.cpp` · `agents/plugins/disk_actions/src/disk_actions_parsers.hpp` · `agents/plugins/disk_actions/src/disk_actions_partitions.hpp` · `agents/plugins/disk_actions/src/disk_actions_plugin.cpp` · `agents/plugins/disk_actions/src/disk_actions_volumes_win.hpp` · `agents/plugins/disk_actions/src/disk_actions_win.cpp`
- Definitions: `content/definitions/disk_actions.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_disk_actions.hpp`
- Tests: `tests/test_disk_actions_definition.py` · `tests/unit/test_disk_actions_linux_parsers.cpp` · `tests/unit/test_disk_actions_local_dispatcher.cpp` · `tests/unit/test_disk_actions_partitions.cpp` · `tests/unit/test_disk_actions_volumes_win.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/2026-12-09-disk_actions-windows-volumes-daily-record.changed.md`
<!-- END GENERATED -->
