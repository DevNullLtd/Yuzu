# hardware

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Reports hardware inventory: manufacturer, model, BIOS, CPU, memory, disks, drivers, chassis, baseboard, swap, machine id, model name |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · gathered (device.hardware.manufacturer, device.hardware.model, device.hardware.bios, device.hardware.processors, device.hardware.memory, device.hardware.disks, device.hardware.drivers, device.hardware.system) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `baseboard` (definition `device.hardware.baseboard`) · `bios` (definition `device.hardware.bios`) · `chassis` (definition `device.hardware.chassis`) · `disks` (definition `device.hardware.disks`) · `drivers` (definition `device.hardware.drivers`) · `drivers_inventory` (definition `device.hardware.drivers_inventory`) · `machine_id` (definition `device.hardware.machine_id`) · `manufacturer` (definition `device.hardware.manufacturer`) · `memory` (definition `device.hardware.memory`) · `model` (definition `device.hardware.model`) · `model_name` (definition `device.hardware.model_name`) · `processors` (definition `device.hardware.processors`) · `swap` (definition `device.hardware.swap`) · `system` (definition `device.hardware.system`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

Fourteen independent actions, dispatched by action name (`HardwarePlugin::execute` and `dispatch` in `hardware_plugin.cpp`). `manufacturer`/`model`/`processors`/`system` are single native calls per OS (WMI, `sysctlbyname`/IOKit, or a `/sys`/`/proc` file read) with no subprocess. `bios`, `disks` and the type and manufacturer of `memory` need data no native API on macOS exposes, so those three legs shell out through the agent's bounded subprocess runner (`run_bounded_subprocess`, fixed deadline, no shell) to `system_profiler` and parse its output with a pure header-only parser (`hardware_macos_bios.hpp`, `hardware_disks_macos.hpp`, `hardware_macos_estate.hpp`). `memory` on Linux reads the SMBIOS type-17 records first (per DIMM: size, speed, type, manufacturer, part number, serial), then tries `dmidecode` (also via the bounded runner), then falls back to `/proc/meminfo`'s aggregate total; each rung is all or nothing, so a table that cannot be read in full never yields a partial DIMM list. Each skipped rung is logged at info as `hardware: <action> rung '<rung>' skipped (<reason>)`. On macOS `memory` reads the total from `hw.memsize` and the type and manufacturer from `system_profiler SPMemoryDataType -json` (bounded runner, 20 seconds). A run that does not finish within the deadline answers `deadline_exceeded`, which the daily sync treats as a skipped cycle. `processors` on macOS gives one row per processor package (`hw.packages`). `drivers` enumerates `Win32_PnPSignedDriver` on Windows or reads `/proc/modules` on Linux; it is not implemented on macOS (no public per-driver/kext enumeration API). `drivers_inventory` is its stable-ordered, bounded sibling (the `drivers` action and its rows are unchanged): it adds signer, signed state, INF name and hardware id, sorts every row by (name, INF, hardware id, version), removes exact duplicates, and always leads with one `status|drivers_inventory|<supported|constrained|unsupported>|<tokens or ->` row followed by `driver_inv|<name>|<version>|<date>|<provider>|<class>|<signer>|<signed>|<inf>|<hwid>` rows, `-` standing in for any value that is absent. Windows runs one bounded WMI query on `Win32_PnPSignedDriver` (nine properties, `WHERE DeviceName IS NOT NULL`, a 4096-row cap rather than the 512-row cap the other actions use). Linux reads `/proc/modules` (bounded to 1 MiB, module names validated to `[A-Za-z0-9_-]{1,64}`) and, under one opened `/sys/module` directory descriptor, `<module>/version` and `<module>/taint` with 256-byte no-follow reads; no subprocess runs and no `.ko` file is opened. Ordering, de-duplication, escaping and the status row are one pure header (`hardware_drivers_inventory.hpp`) shared by both legs. The five newest actions (`chassis`, `baseboard`, `swap`, `machine_id`, `model_name`) are read by `hardware_estate_win.cpp` on Windows and by `hardware_estate_linux.cpp` on Linux. On Windows: `chassis` and `baseboard` decode the SMBIOS table (`GetSystemFirmwareTable('RSMB')` through the shared reader `agents/shared/win_rsmb.hpp` and the shared walker `agents/shared/smbios_parsers.hpp`), `machine_id` reads the registry `MachineGuid` and ships only an HMAC of it, and `swap` reads `Win32_PageFileUsage` (plus `Win32_PageFileSetting` for the configured maximum) through the bounded WMI helper. Every decision about a row (placeholder handling, the stable swap total, the outcome) is in the pure `hardware_estate_parsers.hpp`, unit-tested on every host. On Linux `chassis` and `baseboard` read `/sys/class/dmi/id` through one opened directory descriptor (a no-follow read per attribute; the two serial attributes are mode `0400` and are read under a scoped `CAP_DAC_READ_SEARCH` raise on the calling thread). When a serial read is refused and the SMBIOS table can be decoded, the serial comes from the table's type-3 or type-2 structure (`agents/shared/smbios_parsers.hpp`, the same walker the Windows leg uses); the table is the live `/sys/firmware/dmi/tables/DMI` when readable, else the start-up snapshot the packaged unit writes to `<agent.data_dir>/dmi/DMI` (opened without following a link, a regular file only, at most 1 MiB, parsed as untrusted bytes). `machine_id` reads `/etc/machine-id` (32 lowercase hex digits, not all zero) and ships only the same HMAC as Windows. `swap` reads `/proc/swaps` (bounded; the kernel's octal escapes for space, tab, newline and backslash in a path are decoded) and reports each swap file with its size and use in megabytes. Every decision about a row is in the pure headers `hardware_estate_parsers.hpp` and `hardware_linux_estate.hpp`, unit-tested on every host; the Linux translation unit holds only the file and capability calls. `model_name` is the name the machine is sold under: Windows decodes the SMBIOS type-1 structure from the same RSMB read, Linux reads `sys_vendor`, `product_name` and `product_version` under `/sys/class/dmi/id` (all world-readable, no capability raise), and macOS reads `sysctlbyname(hw.model)`. The name is the product field, except that a Lenovo machine (vendor string `LENOVO`, case-insensitive) carries the sold name ("ThinkPad X1 Carbon Gen 11") in the version field and a part number in the product field, so the version is used when it reads as a name (it contains a letter); a revision such as the `07` a ThinkSystem server carries there, a filler or an empty version gives the product field. That is one vendor rule from firmware practice; add a vendor only when a capture shows its product field is not the sold name. A name that is filler or empty is `-` and the section is unavailable (`smbios:model_name_absent`, `linux:dmi:model_name_absent`), an unread `hw.model` is constrained (`macos:sysctl_hw_model:unread`) and a placeholder `hw.model` is unavailable (`macos:sysctl_hw_model:placeholder`). It is separate from `model`, which the daily sync reads and which is unchanged. On macOS `swap` reads `sysctlbyname(vm.swapusage)` (one row, the device being the `vm.swapfileprefix` path), and `chassis`, `baseboard` and `machine_id` read nothing: each answers one `status|<action>|unsupported|<token>` row naming the absent source (the pure half is `hardware_macos_estate.hpp`). The plugin is built only for Windows, Linux and macOS; any other OS fails the build.  `processors` and `memory` also fill their appended columns (`socket_designation`, `stepping`; `manufacturer`, `part_number`, `serial`): on Windows from the WMI classes their rows already come from, on Linux from `/proc/cpuinfo` (`stepping`) and the SMBIOS type-4 and type-17 structures (`socket_designation` only when the type-4 count equals the number of physical packages; DIMM identity from type 17). On Linux the `processors` clock is nominal and does not change between reads: the `@ N GHz` figure in the model name, else the cpufreq `base_frequency`, else `cpuinfo_max_freq`, else `-`; the live `cpu MHz` line is never read. On every OS an unknown `processors` clock is the cell `-`, never `0`, in a row that reports a CPU (the no-CPU sentinel row `cpu|0|unknown|0|0|0|-|-` keeps clock `0`, because the server matches that row byte for byte): Linux with none of those sources, macOS where `hw.cpufrequency` is absent (Apple silicon; the section stays `ok`), Windows where `MaxClockSpeed` is 0. A value past the sanity bound (100,000 MHz), a value that is not a plain number and a cpuinfo id or count past 65,536 are refused before any multiply, add or narrowing, so a corrupt value reads as unknown, never as a wrapped number. On macOS a core or thread count that `sysctlbyname` did not return makes the `processors` section constrained (`macos:sysctl_hw_cpu_counts:unread`) with `0` in those cells.

On Windows `disks` takes the index, model and size from WMI `Win32_DiskDrive`, then asks `\\.\PhysicalDrive<index>` for its bus and seek penalty (`IOCTL_STORAGE_QUERY_PROPERTY`, `agents/shared/win_storage_identity.hpp`, shared with `disk_actions.smart`). If the first query fails, the answer is the sentinel row and the result declares the cause (`wmi:disks:<cause>`, see Result status). The handle is opened with zero access rights. All drives are read in one 5-second bounded call, made by agent-core (`read_physical_drives`, ADR-3008), so the plugin starts no thread of its own. A disk number can pass to another drive between the WMI row and that read, so when any drive answered, `Win32_DiskDrive` is queried a second time and an answer is kept only while its number still holds the same `PNPDeviceID` (used for this comparison only, never written out). If the read does not complete, or an earlier one has not returned (so a `disks` call made while another call's drive read is running first waits for it inside its own 5 seconds, and is answered this way if that read has not finished by then; a read that is still blocked after its deadline is abandoned, and every `disks` call reads no bus or media until that call returns, which needs no agent restart), or the second query fails, every row of that answer still carries index, model and size and only its bus and media read `unknown` (a removable drive still reads `Removable`), the result is `CONSTRAINED` / `PARTIAL` with a reason token (see Result status), and the agent logs a warning. A drive that cannot be opened or queried, has no index or an index of 64 or more, or fails that comparison reads the same way in its own row but sets no typed status. A drive that answers with a bus the tokens do not name (for example Fibre Channel, ATAPI, 1394 or UFS) also reads `unknown` as its interface, while its media type still comes from its answer. The WMI storage-stack label (`SCSI` for an NVMe drive) is never used. Of the bus tokens only `nvme` has been measured on real hardware; the others follow the documented Windows `STORAGE_BUS_TYPE` values and are checked by unit tests only.

Every action that can find nothing still emits one row carrying the literal `unknown` in place of an unread value (the `manufacturer|unknown`, `model|unknown` and `bios_*|unknown` rows in `do_manufacturer`, `do_model` and `do_bios` and equivalents) — never a silent zero-row output — so a consumer can tell "the probe ran and found nothing" from "this action produced no output for an unrelated reason." This plugin is deliberately not a live-monitoring feed: every action is a point-in-time read with no polling, no event stream, and (except `drivers` and `drivers_inventory`, whose WMI query can take several seconds, and Windows `disks`, whose drive read is bounded at 5 seconds) no expectation of taking more than a few milliseconds.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[hardware.execute]
  EX --> WIN[Windows leg<br/>WMI Win32_ComputerSystem/BIOS/Processor/PhysicalMemory/DiskDrive/PnPSignedDriver/PageFileUsage/PageFileSetting; SMBIOS via GetSystemFirmwareTable RSMB; registry MachineGuid; storage property IOCTL for disks]
  EX --> MAC[macOS leg<br/>sysctlbyname + IOKit; system_profiler via bounded runner for bios/disks/memory]
  EX --> LIN[Linux leg<br/>/sys/class/dmi, /proc/cpuinfo, /proc/swaps, /etc/machine-id, /proc/modules; SMBIOS table (live or start-up snapshot) for chassis/baseboard serials, sockets and DIMMs; dmidecode via bounded runner as a memory fallback]
  WIN & MAC & LIN --> ROWS[pipe rows +<br/>typed result status] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `baseboard` | ✅ supported · rung 1 · GetSystemFirmwareTable('RSMB') SMBIOS type 2 via the shared SMBIOS walker | ⛔ unsupported | 🟡 constrained · rung 1 · /sys/class/dmi/id/board_{vendor,name,serial}; SMBIOS type 2 from the DMI table or the start-up snapshot when the serial is refused |
| `bios` | ✅ supported · rung 1 · WMI Win32_BIOS | ✅ supported · rung 2 · run_bounded_subprocess(system_profiler SPHardwareDataType) + native parser (hardware_macos_bios.hpp) | ✅ supported · rung 1 · /sys/class/dmi/id/bios_vendor + bios_version + bios_date |
| `chassis` | ✅ supported · rung 1 · GetSystemFirmwareTable('RSMB') SMBIOS type 3 via the shared SMBIOS walker | ⛔ unsupported | 🟡 constrained · rung 1 · /sys/class/dmi/id/chassis_{type,serial,asset_tag}; SMBIOS type 3 from the DMI table or the start-up snapshot when the serial is refused |
| `disks` | ✅ supported · rung 1 · WMI Win32_DiskDrive; bus and media from IOCTL_STORAGE_QUERY_PROPERTY on a zero-access drive handle | ✅ supported · rung 2 · run_bounded_subprocess(system_profiler SPStorageDataType SPNVMeDataType SPSerialATADataType -json) + native parser (hardware_disks_macos.hpp) | ✅ supported · rung 1 · /sys/block/*/{size,device/model} native walk |
| `drivers` | ✅ supported · rung 1 · WMI Win32_PnPSignedDriver | ⛔ unsupported | ✅ supported · rung 1 · /proc/modules |
| `drivers_inventory` | ✅ supported · rung 1 · WMI Win32_PnPSignedDriver (DeviceName, DriverVersion, DriverDate, DriverProviderName, DeviceClass, Signer, IsSigned, InfName, HardWareID), bounded | ⛔ unsupported | ✅ supported · rung 1 · /proc/modules + /sys/module/<m>/{version,taint} bounded no-follow reads |
| `machine_id` | ✅ supported · rung 1 · HMAC-SHA256 (fixed public label) of the registry MachineGuid | ⛔ unsupported | ✅ supported · rung 1 · HMAC-SHA256 (fixed public label) of /etc/machine-id |
| `manufacturer` | ✅ supported · rung 1 · WMI Win32_ComputerSystem.Manufacturer | ✅ supported · rung 1 · sysctlbyname(hw.manufacturer) | ✅ supported · rung 1 · /sys/class/dmi/id/sys_vendor |
| `memory` | ✅ supported · rung 1 · WMI Win32_PhysicalMemory | 🟡 constrained · rung 2 · sysctlbyname(hw.memsize) + run_bounded_subprocess(system_profiler SPMemoryDataType -json) | 🟡 constrained · rung 2 · SMBIOS type 17 from /sys/firmware/dmi/tables/DMI or the start-up snapshot; else run_bounded_subprocess(dmidecode -t memory) |
| `model` | ✅ supported · rung 1 · WMI Win32_ComputerSystem.Model | ✅ supported · rung 1 · sysctlbyname(hw.model) | ✅ supported · rung 1 · /sys/class/dmi/id/product_name |
| `model_name` | ✅ supported · rung 1 · GetSystemFirmwareTable('RSMB') SMBIOS type 1 via the shared SMBIOS walker | ✅ supported · rung 1 · sysctlbyname(hw.model) | ✅ supported · rung 1 · /sys/class/dmi/id/{sys_vendor,product_name,product_version} |
| `processors` | ✅ supported · rung 1 · WMI Win32_Processor | ✅ supported · rung 1 · sysctlbyname(machdep.cpu.*, hw.*cpu*, hw.packages) | ✅ supported · rung 1 · /proc/cpuinfo + cpufreq base_frequency/cpuinfo_max_freq (nominal clock) + SMBIOS type 4 (socket designation) |
| `swap` | ✅ supported · rung 1 · WMI Win32_PageFileUsage + Win32_PageFileSetting | ✅ supported · rung 1 · sysctlbyname(vm.swapusage) | ✅ supported · rung 1 · /proc/swaps |
| `system` | ✅ supported · rung 1 · WMI Win32_BIOS.SerialNumber + Win32_ComputerSystemProduct.UUID | ✅ supported · rung 1 · IOServiceGetMatchingService(IOPlatformExpertDevice) + IORegistryEntryCreateCFProperty(kIOPlatformSerialNumberKey/kIOPlatformUUIDKey) | ✅ supported · rung 1 · /sys/class/dmi/id/product_serial + product_uuid |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`baseboard` / macOS** — no public SMBIOS API on macOS: one unsupported status row, macos:public_smbios_api:absent
- **`baseboard` / Linux** — the serial is root-only: without CAP_DAC_READ_SEARCH and a snapshot it reads '-' and the section is constrained (linux:dmi:serial_denied)
- **`chassis` / macOS** — no public SMBIOS API on macOS: one unsupported status row, macos:public_smbios_api:absent
- **`chassis` / Linux** — the serial is root-only: without CAP_DAC_READ_SEARCH and a snapshot it reads '-' and the section is constrained (linux:dmi:serial_denied)
- **`drivers_inventory` / macOS** — no public kext/dext enumeration API
- **`drivers_inventory` / Linux** — signed state is derived from the per-module taint flag E only; signer, INF, hardware id and date have no Linux source
- **`machine_id` / macOS** — no OS machine identifier beyond the hardware UUID `system` already reports: one unsupported status row, macos:os_machine_id:absent
- **`memory` / macOS** — one aggregate row, no per-DIMM breakdown (macOS has no public per-DIMM API); type and manufacturer are read where system_profiler reports its two top-level fields (measured on one Apple Silicon host); when only one is reported, that field is kept, the other is unknown or - and the answer is macos:system_profiler_memory:aggregate_fields_absent; a system_profiler run that fails or whose output does not parse keeps the total, shows unknown and -, and answers macos:system_profiler_memory:<cause>
- **`memory` / Linux** — falls back to the aggregate MemTotal from /proc/meminfo (no per-DIMM detail) when the table is unreadable or incomplete and dmidecode is unavailable or unprivileged
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442) | None documented for this plugin (the `hardware.*` row of `docs/agent-privilege-model.md`) | 2026-11-03, bare-metal, `NT SERVICE` virtual service account, not an administrator (sample stamp; the capture author also confirmed the account is not an administrator with the admin-only `net session` command, which failed under it and succeeded for an administrator, a check recorded in the author's capture notes and not committed) | The pre-existing actions: a WMI query that returns `error` falls back to its `unknown` sentinel row (the `wmi_query` helper in `hardware_plugin.cpp`), except that `processors`, `memory` and `disks` also declare a typed status when their WMI query itself failed. The five estate actions instead report a typed `permission_denied` (no rows, no sentinel) for a refused SMBIOS, registry or WMI read. A refused `disks` drive open reads `unknown` bus and media in that drive's row (a removable drive still reads `Removable`) and sets no status, and a failed second `disks` query reports `windows:disks:probe_unverified` instead of a sentinel row |
| macOS | agent daemon, default (no extra entitlement) | None (the `hardware.*` row of `docs/agent-privilege-model.md`) | 2026-11-03, bare-metal, euid 501 (unprivileged, sample stamp); `processors`, `memory` and the estate actions 2026-12-10 on one Apple Silicon host, euid 501, not run as root | native call/subprocess fails, action emits `unknown`/sentinel row; `swap` and `memory` name the failed read in their typed status |
| Linux | agent daemon, default, except `system` needs `cap_dac_read_search` (the `hardware.system` row of `docs/agent-privilege-model.md`) | `system` reads `/sys/class/dmi/id/product_serial` + `product_uuid` (mode `0400`), and `chassis` and `baseboard` read `chassis_serial` and `board_serial` (also `0400`) and the live SMBIOS table (`0400`) the same way; the packaged systemd unit grants the agent `CAP_DAC_READ_SEARCH` as an ambient capability (in the bounding set beside `CAP_SYS_PTRACE`, `NoNewPrivileges` kept), and the dev/UAT launcher (`scripts/start-UAT.sh --as-user`) grants it ambiently with `setpriv` instead (the install script sets no file capability, WP13/F21) (the capability comment in `do_system`, `hardware_plugin.cpp`). The agent clears its inheritable and ambient sets at start, so an exec'd child such as `dmidecode` does not inherit the capability (the in-process read is deliberate). Without the capability (an operator opt-out of the packaged unit's grant, a dev run not launched through `start-UAT.sh --as-user`, or a manual launch) both fields read back `unknown`. The unit also keeps a root-made copy of the firmware tables under `/var/lib/yuzu-agent/dmi/`; `chassis`, `baseboard`, `memory` and `processors` read its `DMI` file (the start-up snapshot) when the live table is refused, and a snapshot that is a link, not a regular file or over 1 MiB is ignored. Not yet tested on systemd 239 (RHEL 8). `memory`'s `dmidecode` branch typically needs root and fails EPERM unprivileged, silently falling through to the `/proc/meminfo` total (the EPERM-fallback comment in `do_memory`, `hardware_plugin.cpp`). | 2026-12-12, vm, euid 65534 with `cap_dac_read_search` as an ambient capability (sample stamp). The VM exposes no DMI, so `system` reads `unknown`, `chassis` and `baseboard` read `unavailable` with `linux:dmi:absent`, and the serial, table and snapshot paths were not exercised; the same five actions (`system`, `chassis`, `baseboard`, `swap` and `machine_id`) read identically without the capability on that VM. `swap` and `machine_id` read `ok`, and `processors` read a clock of 0 (no `@` figure in the model name and no cpufreq directory on that VM). The `manufacturer`, `model`, `bios`, `disks` and `drivers` blocks were measured 2026-11-03 on bare metal as euid 1000 | file read fails, action emits `unknown` |

On Windows the `chassis`, `baseboard`, `machine_id` and `swap` actions needed no grant on the captured host: SMBIOS (`RSMB`), the `MachineGuid` value and the `Win32_PageFile*` classes were all read by a non-administrator virtual service account in the 2026-11-03 capture (`docs/samples/windows.txt`); `model_name` reads the same `RSMB` table as `chassis`, decoding its type 1 structure. A refusal on another host is reported `permission_denied`, never as an absent value. If hardening denies read access to `HKLM\SOFTWARE\Microsoft\Cryptography` (the `MachineGuid` value) or to the `root\cimv2` WMI namespace, only the sections that need that object report `permission_denied`; the others are unaffected. On Linux, `chassis` and `baseboard` need `cap_dac_read_search` only for the serial; every other attribute, `/proc/swaps` and `/etc/machine-id` are world-readable. Without the capability and without a readable snapshot the serial reads `-` and the section is `constrained` with `linux:dmi:serial_denied`. On macOS `swap` reads two `sysctl` values and `model_name` reads `hw.model`, with no grant. `disks` also opens each `\\.\PhysicalDrive<n>` with zero access rights, which `disk_actions` measured to work as `LOCAL SERVICE` without an administrator right, and which `disks` was measured to need nothing more for on 2026-11-27 (bare-metal, `NT SERVICE` virtual service account, not an administrator): the 0-access open and both storage queries answered (`docs/samples/windows.txt`); a refused open reads `unknown` bus and media (a removable drive still reads `Removable`).

Binaries/subprocesses: `/usr/sbin/system_profiler` (macOS `bios`, `disks`, `memory`, via `run_bounded_subprocess`) and `dmidecode` (Linux `memory`, resolved via `probe_tool_path`, also via `run_bounded_subprocess`) — both bounded, no shell. No network access. Windows uses in-process WMI (COM), no child process.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows, one per record via `write_output()`. Scalar actions (`manufacturer`, `model`) emit `key|value`; the rest emit one or more `key|field1|field2|...` rows. A field the underlying probe could not read is the literal string `unknown` rather than an omitted field or an empty row — this applies to every read action's identity/value fields (`manufacturer`, `model`, `bios`, `processors`, `memory`, `disks`, `system`); `processors` rows end in two appended columns (`socket_designation`, `stepping`) and `memory` rows in three (`manufacturer`, `part_number`, `serial`); Windows fills them, and each is the literal `-` where the firmware or module reports filler or nothing; macOS fills the `memory` manufacturer (and its type) and leaves the others `-`; Linux fills the identity columns from the SMBIOS table where it can decode them and writes `-` otherwise. A CPU model and a DIMM slot are free text and are written with a literal pipe as `\|` and a backslash as `/` on every OS, and the Linux `memory` type and speed are written the same way (the Windows type is a fixed name and its speed a number), so a pipe in firmware text never shifts a column. The agent's device-record parse reads that grammar. The Windows disk model is written the same way, with a carriage return or line feed as a space; the record's `disk` section reads it, while its disk summary and the live Disks card still cut the model at an escaped pipe. The five estate actions emit one typed status row first (`status|<action>|<supported|constrained|unsupported>|<token or ->`) and then their data rows; on macOS `chassis`, `baseboard` and `machine_id` answer one unsupported status row and nothing else. Every column of a device-record row (`cpu`, `dimm`, `disk`, the estate rows) is the same on two reads of an unchanged host: nothing live (a sampled clock, a counter, a timestamp) is written into a row, because the device-record hash would then change on every sync; `tests/unit/test_hardware_linux_parsers.cpp` (two cpuinfo texts that differ only in the live clock give identical rows, #6863) and the macOS two-reads case in `tests/unit/test_hardware_macos_estate.cpp` pin it. In an estate data row `-` means *absent* (the firmware reports no value or OEM filler such as `To Be Filled By O.E.M.`), which leaves the section `supported`; a field that could not be read is never written as a value. `drivers` additionally emits `__truncated__` in the name field when the Windows WMI row cap (512, `agents/shared/wmi_bounded.hpp`) is hit (the `__truncated__` comment in `do_drivers`, `hardware_plugin.cpp`).

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`device.hardware.baseboard` — `row_kind|vendor|product|serial|source`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `baseboard` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), baseboard (one per record read). |
| `vendor` | string | - | Windows, Linux, macOS | `ASUSTeK COMPUTER INC.` | Baseboard vendor, or "-" when absent. Status rows: the action name. |
| `product` | string | - | Windows, Linux, macOS | `PRIME B450M-A` | Baseboard product name, or "-" when absent. Status rows: the level (supported, constrained or unsupported). |
| `serial` | string | - | Windows, Linux, macOS | `-` | Baseboard serial number, or "-" when absent. Status rows: the reason token (an absent-source or failure token, or "-"). |
| `source` | string | - | Windows, Linux, macOS | `/sys/class/dmi/id` | Where the value was read from, or "-" when absent: smbios (Windows, and the Linux live table), /sys/class/dmi/id or smbios_snapshot (Linux). Absent on status rows. |

**`device.hardware.bios` — `bios_vendor|bios_version|bios_date`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `bios_vendor` | string | - | Windows, Linux, macOS | `American Megatrends Inc.` | BIOS/firmware vendor name; the fixed literal "Apple" on macOS, or "unknown" when unread. Values: free text, the literal "Apple" (macOS only), or the sentinel "unknown". |
| `bios_version` | string | - | Windows, Linux, macOS | `3801` | BIOS/firmware version string, or "unknown" when unread. Values: free text, or the sentinel "unknown". |
| `bios_date` | string | - | Windows, Linux, macOS | `2021-07-30` | BIOS release date as YYYY-MM-DD on Windows/Linux; the fixed literal "N/A" on macOS (no BIOS date concept); "unknown" when unread. Values: YYYY-MM-DD format, the literal "N/A" (macOS only), or the sentinel "unknown". |

**`device.hardware.chassis` — `row_kind|type|serial|asset_tag|source`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `chassis` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), chassis (one per record read). |
| `type` | string | - | Windows, Linux, macOS | `Desktop` | Chassis type (SMBIOS type 3), or "-" when absent. Status rows: the action name. |
| `serial` | string | - | Windows, Linux, macOS | `-` | Chassis serial number, or "-" when absent. Status rows: the level (supported, constrained or unsupported). |
| `asset_tag` | string | - | Windows, Linux, macOS | `-` | Chassis asset tag, or "-" when absent. Status rows: the reason token (an absent-source or failure token, or "-"). |
| `source` | string | - | Windows, Linux, macOS | `/sys/class/dmi/id` | Where the value was read from, or "-" when absent: smbios (Windows, and the Linux live table), /sys/class/dmi/id or smbios_snapshot (Linux). Absent on status rows. |

**`device.hardware.disks` — `index|model|size_gb|media_type|interface`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `index` | int32 | - | Windows, Linux, macOS | `0` | Enumeration index (Windows Win32_DiskDrive.Index; macOS/Linux assigned during enumeration, not guaranteed stable across runs). Values: integer, 0-based. |
| `model` | string | - | Windows, Linux, macOS | `Samsung SSD 970 EVO Plus 1TB` | Disk model/device string, or "unknown" when nothing was found. Values: free text, or the sentinel "unknown". |
| `size_gb` | int64 | - | Windows, Linux, macOS | `931` | Disk capacity in GB, integer-divided from raw bytes (Windows/macOS) or 512-byte sectors (Linux). |
| `media_type` | string | - | Windows, Linux, macOS | `SSD` | Media classification. Windows reports Removable when the WMI MediaType string says so, and otherwise asks the storage device whether it has a seek penalty (SSD when it answers no, HDD when it answers yes, "unknown" when it does not answer or no answer is kept for it, as under interface); macOS treats every NVMe device as SSD and looks up SATA media from SPStorageDataType; Linux reads the removable/rotational sysfs attributes. Values: SSD, HDD, Removable, or the sentinel "unknown". |
| `interface` | string | - | Windows, Linux, macOS | `nvme` | Bus/interface label. Windows asks the storage device for its bus (the same tokens as disk_actions.smart for the buses that action names) and reads "unknown" when the drive answers with a bus that is not one of the listed tokens (for example Fibre Channel, 1394, ATAPI or UFS), or when no answer is kept for it: it cannot be opened or queried, it has no index or an index of 64 or more, a second WMI query no longer finds the same device at its disk number, or the read of all drives did not complete or could not be re-checked (the result is then constrained); macOS reports "NVMe"/"SATA"; Linux infers a transport from the /sys/block symlink target. Values: nvme, sata, usb, sas, virtual, scsi, raid, iscsi, sd, mmc, spaces, or unknown (Windows); NVMe or SATA (macOS); nvme, usb, virtio, mmc, sata, scsi, or unknown (Linux). |

**`device.hardware.drivers` — `index|name|version|date|provider|device_class`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `index` | int32 | - | Windows, Linux | `0` | Enumeration order; on the truncation-marker row (Windows only), carries the reached row count instead of an index. Values: integer, 0-based, or the reached count on a truncation-marker row. |
| `name` | string | - | Windows, Linux | `Realtek Audio Universal Service` | Driver/module display name; "unknown" when nothing was found; the literal "__truncated__" marks a Windows WMI row-cap hit (512 rows, agents/shared/wmi_bounded.hpp). Values: free text, the sentinel "unknown", or the literal "__truncated__". |
| `version` | string | - | Windows | `6.0.9977.1` | Driver version string (Windows only; Linux /proc/modules carries no version, always empty). Values: free text, or empty. |
| `date` | string | - | Windows | `2026-04-14` | Driver release date as YYYY-MM-DD, parsed from the WMI CIM datetime (Windows only; empty if malformed or on Linux). Values: YYYY-MM-DD format, or empty. |
| `provider` | string | - | Windows, Linux | `Realtek Semiconductor Corp.` | Driver publisher (Windows DriverProviderName; the fixed literal "kernel" on Linux). Values: free text, or the literal "kernel". |
| `device_class` | string | - | Windows, Linux | `MEDIA` | Windows DeviceClass (e.g. NET, SYSTEM, MEDIA); the fixed literal "module" on Linux. Values: free text WMI device class, or the literal "module". |

**`device.hardware.drivers_inventory` — `row_kind|name|version|date|provider|device_class|signer|signed|inf|hwid`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `driver_inv` | Windows, Linux | `driver_inv` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), driver_inv (one per driver). |
| `name` | string | - | Windows, Linux | `AMD Audio CoProcessor` | Driver or module name: the Windows DeviceName, or the Linux kernel module name. Status rows: the action name. |
| `version` | string | - | Windows, Linux | `6.0.0.109` | Driver version (Windows DriverVersion; Linux /sys/module/<m>/version), or "-" when the host reports none. Status rows: the level (supported, constrained or unsupported). |
| `date` | string | - | Windows | `2025-03-26` | Driver date as YYYY-MM-DD (Windows only), or "-" when empty or in a form that cannot be read unambiguously. Status rows: the reason tokens, comma-separated, or "-" when there are none. |
| `provider` | string | - | Windows, Linux | `AMD` | Driver publisher (Windows DriverProviderName; the fixed literal "kernel" on Linux), or "-" when empty. |
| `device_class` | string | - | Windows, Linux | `SYSTEM` | Windows DeviceClass (e.g. SYSTEM, NET, MEDIA); the fixed literal "module" on Linux; "-" when empty. |
| `signer` | string | - | Windows | `Microsoft Windows Hardware Compatibility Publisher` | Windows signer of the driver package (Signer), or "-" when empty. No Linux source. |
| `signed` | string | `signed` `unsigned` `-` | Windows, Linux | `signed` | Signature state. Windows: IsSigned True/False. Linux: "unsigned" only when the module taint flags contain E; "-" otherwise, since no flag proves a module signed. Values: signed, unsigned, or "-" when unknown. |
| `inf` | string | - | Windows | `oem18.inf` | Windows INF name (InfName, e.g. oem18.inf), or "-" when empty. No Linux source. |
| `hwid` | string | - | Windows | `PCI/VEN_1022&DEV_15E2&SUBSYS_15E21022&REV_63` | Windows hardware id (HardWareID); a backslash is written as "/" by the row escaper. "-" when empty. No Linux source. |

**`device.hardware.machine_id` — `row_kind|hash_hex|algorithm|source`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `machine_id` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), machine_id (one per record read). |
| `hash_hex` | string | - | Windows, Linux, macOS | `-` | Keyed hash of the machine identifier, hex, or "-" when absent. Status rows: the action name. |
| `algorithm` | string | - | Windows, Linux, macOS | `-` | Name of the keyed hash used, or "-" when absent. Status rows: the level (supported, constrained or unsupported). |
| `source` | string | - | Windows, Linux, macOS | `/etc/machine-id` | Where the identifier was read from (registry on Windows, /etc/machine-id on Linux), or "-" when absent. Status rows: the reason token (an absent-source or failure token, or "-"). |

**`device.hardware.manufacturer` — `manufacturer`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `manufacturer` | string | - | Windows, Linux, macOS | `PCSpecialist` | The system manufacturer string, or "unknown" when the probe could not read one. Values: free text, or the sentinel "unknown". |

**`device.hardware.memory` — `slot|size_mb|type|speed_mhz|manufacturer|part_number|serial`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `slot` | string | - | Windows, Linux | `DIMM_A2` | DIMM locator on Windows/Linux (the bank locator when a Linux module has no locator), or the fixed literal "total" for an aggregate-only row (macOS always, Linux when neither the table nor dmidecode gives a complete list). Values: free text locator, or the literal "total". |
| `size_mb` | int64 | - | Windows, Linux, macOS | `8192` | Module capacity in MB, or the aggregate total in MB on an aggregate-only row. Values: integer. |
| `type` | string | - | Windows, Linux, macOS | `DDR4` | Memory type (DDR2/DDR3/DDR4/DDR5 on Windows and Linux dmidecode; the system_profiler dimm_type string, e.g. LPDDR5, on macOS); "unknown" when unread, and on the Linux /proc/meminfo fallback. Values: a memory type name, or the sentinel "unknown". |
| `speed_mhz` | int32 | - | Windows, Linux | `3600` | Module speed in MHz; 0 on every aggregate-only row. Values: integer, or 0 on an aggregate-only row. |
| `manufacturer` | string | - | Windows, Linux, macOS | `Micron Technology` | DIMM manufacturer string as the module reports it; "-" when it reports filler or nothing, and on every Linux row that does not come from the SMBIOS table (the dmidecode and /proc/meminfo rows). Windows reads Win32_PhysicalMemory.Manufacturer; macOS reads the system_profiler dimm_manufacturer string. Values: free text, or "-". |
| `part_number` | string | - | Windows, Linux | `CT32G56C46S5.C8BA` | DIMM part number, right-trimmed; "-" when the module reports filler or nothing, and on every Linux row that does not come from the SMBIOS table. Windows reads Win32_PhysicalMemory.PartNumber. Values: free text, or "-". |
| `serial` | string | - | Windows, Linux | `0A1B2C3D` | DIMM serial number as the module reports it; "-" when it reports filler or nothing, and on every Linux row that does not come from the SMBIOS table. Windows reads Win32_PhysicalMemory.SerialNumber. Values: free text, or "-". |

**`device.hardware.model` — `model`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `model` | string | - | Windows, Linux, macOS | `Amd Am4 Gen3` | The system model or product name string, or "unknown" when the probe could not read one. Values: free text, or the sentinel "unknown". |

**`device.hardware.model_name` — `row_kind|name|source|reason`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `model_name` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), model_name (one per record read). |
| `name` | string | - | Windows, Linux, macOS | `ThinkPad X1 Carbon Gen 11` | The sold model name, free text. Status rows: the action name. |
| `source` | string | - | Windows, Linux, macOS | `smbios` | Where the name was read from. Values: smbios, /sys/class/dmi/id, sysctl. Status rows: the level (supported, constrained or unsupported). |
| `reason` | string | - | Windows, Linux, macOS | `-` | Status rows only: the reason token (an absent-source or failure token, or "-"). Data rows have no fourth cell. |

**`device.hardware.processors` — `index|model|cores|threads|clock_mhz|socket_designation|stepping`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `index` | int32 | - | Windows, Linux, macOS | `0` | Physical socket index (Linux DMI "physical id"; processor package order on macOS; enumeration order on Windows). Values: integer, 0-based. |
| `model` | string | - | Windows, Linux, macOS | `AMD Ryzen 9 5900X 12-Core Processor` | CPU brand/model string, or "unknown" when no CPU rows were found. Values: free text, or the sentinel "unknown". |
| `cores` | int32 | - | Windows, Linux, macOS | `12` | Physical core count for this socket. Values: integer. |
| `threads` | int32 | - | Windows, Linux, macOS | `24` | Logical thread count for this socket. Values: integer. |
| `clock_mhz` | string | - | Windows, Linux, macOS | `4200` | Nominal clock speed as a whole number of MHz; "-" when the OS exposes no frequency (e.g. Apple Silicon has no hw.cpufrequency). Linux never reads the live "cpu MHz" sample, which moves with load: it takes the "@ 2.60GHz" figure in the CPU model name, else the cpufreq base_frequency, else the cpufreq cpuinfo_max_freq, else "-", so the figure is the same on every run of an unchanged host. Values: a whole number of MHz, or "-" when unreadable. |
| `socket_designation` | string | - | Windows, Linux, macOS | `FP8` | Socket label as the firmware names it (e.g. "U3E1", "CPU 1"); "-" when the firmware reports filler or nothing, and on macOS (no leg reads it). Windows reads Win32_Processor.SocketDesignation. Linux reads the SMBIOS processor structures (the live table, else the start-up snapshot) and pairs them with the packages by order; "-" for every package when the table is unreadable, or the number of populated sockets differs from the number of packages. Values: free text, or "-". |
| `stepping` | string | - | Windows, Linux, macOS | `10` | CPU stepping as a decimal number; "-" when it cannot be read, and on macOS (no leg reads it). Windows derives it from the low nibble of CPUID EAX in Win32_Processor.ProcessorId on x86/x64, and falls back to the class Stepping value elsewhere; Linux reads the "stepping" line of /proc/cpuinfo, which non-x86 kernels do not print. Values: a decimal number, or "-". |

**`device.hardware.swap` — `row_kind|device|total_mb|used_mb|source`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `swap` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), swap (one per record read). |
| `device` | string | - | Windows, Linux, macOS | `/dev/sda3` | Swap device or page-file path, or "-" when absent. Backslashes are written as "/" (the plugin row escape), so C:\pagefile.sys reads C:/pagefile.sys. Status rows: the action name. |
| `total_mb` | string | - | Windows, Linux, macOS | `8192` | Total size in MB, or "-" when unread. Status rows: the level (supported, constrained or unsupported). |
| `used_mb` | string | - | Windows, Linux, macOS | `512` | Used size in MB, or "-" when unread. Status rows: the reason token (an absent-source or failure token, or "-"). |
| `source` | string | - | Windows, Linux, macOS | `/proc/swaps` | Where the value was read from, or "-" when absent. Absent on status rows. |

**`device.hardware.system` — `serial|system_uuid`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `serial` | string | - | Windows, Linux, macOS | `EXAMPLE0001` | Hardware serial number, or "unknown" when absent (e.g. a VM with no SMBIOS serial) or unreadable. Values: free text, or the sentinel "unknown". |
| `system_uuid` | string | - | Windows, Linux, macOS | `00000000-0000-0000-0000-000000000001` | SMBIOS/firmware system UUID, or "unknown" when absent or unreadable. Values: free text UUID, or the sentinel "unknown". |
<!-- END GENERATED -->

### Result status

On Windows the five estate actions declare a typed status and return 0 for every outcome: a degraded read is a typed result, never a non-zero return code, because a non-zero rc makes the daily record store the whole section as `agent:rc=<n>` unavailable and drop the reason. The one exception is a report that cannot be written at all: that returns 1, so the record stores the section as unavailable instead of a false `ok`. The failure token is the provenance and is also the fourth field of the leading `status` row. On macOS the four declare the same typed status, and `processors` and `memory` declare one when a read is degraded (their rows are still written and the return code stays 0). Every macOS `memory` read is `CONSTRAINED`: there is no per-DIMM source, so its one row is a total. On Linux the four declare the same typed status (the failure tokens are in the table below). `drivers_inventory` declares one on every OS, matching its leading status row (second table below). Every other action leaves the status undeclared on a normal read (on Windows `processors`, `memory` and `disks` declare one when their WMI query failed, and `disks` also when its drive read does not complete or cannot be re-checked; its rows are still written and the return code stays 0); the agent records `UNDECLARED` and the samples show `UNDECLARED / UNKNOWN /` for them.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | `FULL` | none | The read completed. Firmware filler and an empty value are written `-` and do not lower the status; no page file at all is a definitive answer, not a failure. |
| `CONSTRAINED` | `PARTIAL` | `smbios:truncated`, `smbios:malformed`, `smbios:chassis_malformed`, `smbios:baseboard_malformed`, `smbios:oversized`, `smbios:size_race`, `smbios:win32_<n>`, `windows:machine_guid:win32_<n>`, `wmi:<class>:<token>` (`<class>` is `processors`, `memory`, `disks`, `pagefile_usage` or `pagefile_setting`), `wmi:pagefile_usage:row_cap`, `wmi:pagefile_setting:row_cap`, `windows:internal_error`, `linux:dmi:serial_denied`, `linux:dmi:read_failed`, `linux:machine_id:read_failed`, `linux:swap:malformed_rows`, `linux:internal_error`, `windows:disks:call_in_progress`, `windows:disks:abandoned_call_pending`, `windows:disks:deadline_exceeded`, `windows:disks:probe_unverified`, `macos:sysctl_vm_swapusage:unread`, `macos:internal_error`, `macos:per_dimm_api:absent`, `macos:system_profiler_memory:<cause>`, `macos:sysctl_hw_memsize:unread`, `macos:sysctl_hw_packages:unread`, `macos:sysctl_hw_packages:uneven`, `macos:sysctl_hw_cpu_counts:unread`, `macos:sysctl_hw_model:unread`, `smbios:system_malformed` | The read failed or came back partial: on macOS, `per_dimm_api:absent` is the clean `memory` answer (type and manufacturer read, no per-DIMM source); `system_profiler_memory:<cause>` keeps the total (`<cause>` is `spawn_error`, `deadline_exceeded`, `terminated`, `output_truncated`, `exit_<n>`, `json_unparseable` or `aggregate_fields_absent`; a run that fails or whose output does not parse gives type `unknown` and manufacturer `-`, and `aggregate_fields_absent` keeps the type or manufacturer that was read and shows the other as `unknown` or `-`; a run that did not complete is named even when `hw.memsize` was not read, ahead of `macos:sysctl_hw_memsize:unread`, and a `deadline_exceeded` makes the daily collector skip the cycle so the stored record stands); `sysctl_hw_packages` and `sysctl_hw_cpu_counts` give one `cpu` row carrying the totals (`0` for a count that was not read); an unread swap value gives no row; for Windows `disks`, a drive read that did not complete or could not be re-checked (`call_in_progress`: another call's read is still running; `abandoned_call_pending`: an earlier read passed its deadline and its call has not returned; `deadline_exceeded`: no answer within 5 seconds, or it could not be started; `probe_unverified`: the drives answered but the second WMI query failed), with the rows keeping index, model and size; otherwise a truncated or malformed table or structure (including a table whose walk stopped on a framing fault after the chassis or baseboard structure had decoded: that row is kept, but the section is never reported complete), an oversized table, a size race, a Win32 or WMI fault, or a failed `Win32_PageFileSetting` query (rows are kept, the total may then be the allocation). |
| `PERMISSION_DENIED` | `PARTIAL` | `smbios:win32_5`, `windows:machine_guid:win32_5`, `linux:machine_id:denied`, `linux:swap:denied`, `wmi:<class>:<token>` | A read was refused (`ERROR_ACCESS_DENIED`, WBEM access denied). No rows (`processors`, `memory` and `disks` still write their sentinel row). |
| `UNAVAILABLE` | `UNKNOWN` | `smbios:absent`, `windows:machine_guid:absent`, `windows:machine_guid:empty`, `windows:machine_guid:nil`, `wmi:<class>:absent`, `windows:unknown_kind`, `linux:dmi:absent`, `linux:dmi:model_name_absent`, `smbios:model_name_absent`, `macos:sysctl_hw_model:placeholder`, `linux:machine_id:absent`, `linux:machine_id:empty`, `linux:machine_id:invalid`, `linux:swap:absent`, `linux:swap:read_failed`, `linux:swap:unrecognised`, `linux:unknown_kind`, `macos:public_smbios_api:absent`, `macos:os_machine_id:absent` | The source does not exist on this host (no RSMB provider, no `MachineGuid` value, a missing WMI class; on macOS no public SMBIOS API and no operating system machine identifier). No rows (`processors`, `memory` and `disks` still write their sentinel row). |

`drivers_inventory` status row level, typed status and reason tokens:

| Status row level | Typed status | When | Reason tokens (status row field 4, comma-joined) |
|---|---|---|---|
| `supported` | `OK` / `FULL` | the read completed | `-` |
| `constrained` | `CONSTRAINED` / `PARTIAL` | the read was cut short or partly refused; the rows that were read are still emitted | `linux:drivers_inventory:row_cap`, `windows:drivers_inventory:row_cap` (4096 rows reached), `linux:drivers_inventory:permission_denied` (EACCES/EPERM on `/proc/modules` or a `/sys/module` file), `linux:drivers_inventory:read_failed` (any other failed read, including a symlinked attribute), `linux:drivers_inventory:invalid_module_name` (a module name outside the kernel alphabet was skipped), `linux:drivers_inventory:proc_modules_oversized`, `windows:drivers_inventory:<wmi error token>` (the query failed; no rows) |
| `unsupported` | `UNAVAILABLE` / `PARTIAL` | macOS | `macos:no_enumeration_api` |

The provenance of a constrained `drivers_inventory` result is the same token list.

### Where the data goes

- **Instruction result, plus a daily-sync consumer for eleven of the fourteen actions.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`. The `device_ci` daily-sync source (ADR-0016) additionally invokes `manufacturer`, `model`, `system`, `bios`, `processors`, `memory`, `disks`, `chassis`, `baseboard`, `machine_id` and `swap` in-process via `LocalDispatcher` and folds their output into its canonical CI record (`agents/core/src/sync_source_device_ci.hpp`), which the server reconstructs field-for-field (`server/core/src/device_ci_ingestion.cpp`). The four newest actions (`chassis`, `baseboard`, `swap`, `machine_id`) are optional sections of that record: each contributes its own status, an unsupported one included, and a failure in one never stops the report. On macOS the daily record carries no swap total: it is stored as `-` and reads as null, because macOS grows and shrinks swap by itself, so a change in the allocated swap causes no upload. `drivers`, `drivers_inventory` and `model_name` are not part of the record (`model_name` is read on demand only). `drivers_inventory` is its own section of the `installed_software` daily-sync source (ADR-0016, kind `driver`): the agent invokes it in-process (120 s limit) and reports each driver as a software row, ecosystem `windows` on Windows and `kernel_module` on Linux (macOS is `not_collected`). On Linux the fixed provider `kernel` is not carried as a publisher, so a module reads `via:kernel_module`. the `device.hardware.system` description in `content/definitions/hardware.yaml` documents this for the `system` action specifically.
- **Not consumed by** Echo, DEX, or metrics. `manufacturer`/`model`/`bios`/`processors`/`memory`/`disks` gather on a 3600s TTL; `drivers` and `system` on an 86400s TTL (`content/definitions/hardware.yaml`); nothing polls continuously.
- **Sensitivity.** `system` rows carry the hardware serial number and SMBIOS/firmware UUID — direct, stable device identifiers; on Windows and Linux `chassis`, `baseboard` and `memory` rows carry the chassis, board and per-DIMM serial numbers and the asset tag, and `machine_id` carries a stable hash of the OS machine identifier. These identify a device, not a person: by owner ruling (2026-10-30) serial numbers and asset tags are device identifiers, not personal data, and the `machine_id` hash is an HMAC under a fixed public label, so anyone who already holds the raw identifier can recompute it. That ruling covered serial numbers and asset tags, not the hash: the `machine_id` hash is a permanent pseudonym for the device that links to any other data set holding the same `MachineGuid` or `/etc/machine-id` (which any local user can read and other software collects), so treat it as a stable device identifier in a privacy review; `manufacturer`/`model`/`bios`/`disks` name the specific hardware but not a person; `drivers` and `drivers_inventory` rows name installed driver software (`name`/`provider`, plus `signer`, INF name and hardware id on `drivers_inventory`) — a software inventory by another route. No row carries a username or account name.
- **Siblings:** `device_identity` (domain/OU join state, same Wave 3 native-acquisition migration), `disk_actions` (SMART health and volume-to-drive mapping — `hardware.disks` reports the drive inventory, `disk_actions` reports its health and logical mounts).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("device.hardware.system")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-11-03 · NT SERVICE virtual service account (not an administrator); serial numbers, UUID and machine-id hash replaced with synthetic values; the drivers_inventory block was captured 2026-11-04 as an interactive user (elevated) with the computer-device GUID and peripheral BLE addresses redacted; the disks block was captured 2026-11-27 under the same virtual service account, on a host with a different drive; the model_name block was captured 2026-12-23 as an administrator on a different host, so its product name differs from the model block · leg-hash af573d73ad55

```
== action=manufacturer
manufacturer|Micro Computer (HK) Tech Limited
[result_status] UNDECLARED / UNKNOWN

== action=model
model|AI Series
[result_status] UNDECLARED / UNKNOWN

== action=model_name
status|model_name|supported|-
model_name|EliteMini Series|smbios
[result_status] OK / FULL

== action=bios
bios_vendor|American Megatrends International, LLC.
bios_version|1.01
bios_date|2025-06-19
[result_status] UNDECLARED / UNKNOWN

== action=processors
cpu|0|Intel(R) Core(TM) Ultra 5 125H|14|18|1200|U3E1|4
[result_status] UNDECLARED / UNKNOWN

== action=memory
dimm|Controller1-ChannelA-DIMM0|32768|DDR5|5600|Micron Technology|CT32G56C46S5.C8BA|0A1B2C3D
[result_status] UNDECLARED / UNKNOWN

== action=disks
disk|0|YMTC PC41Q-1TB-B|953|SSD|nvme
[result_status] UNDECLARED / UNKNOWN

== action=drivers
driver|0|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|1|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|2|Local Print Queue|10.0.26100.1|2006-06-21|Microsoft|PRINTQUEUE
driver|3|Local Print Queue|10.0.26100.1|2006-06-21|Microsoft|PRINTQUEUE
driver|4|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|5|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|6|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|7|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|8|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|9|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|10|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
driver|11|Generic software device|10.0.26100.1|2006-06-21|Microsoft|SOFTWAREDEVICE
… 12 of 169 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=drivers_inventory
status|drivers_inventory|supported|-
driver_inv|ACP HDA Node|-|-|-|-|-|-|-|ACP/DEVTYPE_0001&DEVREV_0000&VEN_1022&DEV_15E2&SUBSYS_102215E2&REV_63
driver_inv|ACPI Power Button|10.0.26100.1150|2006-06-21|Microsoft|SYSTEM|Microsoft Windows|signed|machine.inf|ACPI/VEN_PNP&DEV_0C0C
driver_inv|ACPI Processor Container Device|10.0.26100.1150|2006-06-21|Microsoft|SYSTEM|Microsoft Windows|signed|machine.inf|ACPI/VEN_ACPI&DEV_0010
driver_inv|ACPI Thermal Zone|10.0.26100.1150|2006-06-21|Microsoft|SYSTEM|Microsoft Windows|signed|machine.inf|ACPI/ThermalZone
driver_inv|ACPI x64-based PC|10.0.26100.1|2006-06-21|Microsoft|COMPUTER|Microsoft Windows|signed|hal.inf|acpiapic
driver_inv|AMD Audio CoProcessor|6.0.0.109|2025-03-26|AMD|SYSTEM|Microsoft Windows Hardware Compatibility Publisher|signed|oem18.inf|PCI/VEN_1022&DEV_15E2&SUBSYS_15E21022&REV_63
driver_inv|AMD Controller Emulation|24.20.0.10|2024-03-21|AMD|SYSTEM|Microsoft Windows Hardware Compatibility Publisher|signed|oem5.inf|ROOT/AMDXE
driver_inv|AMD Crash Defender|25.10.0.1|2025-01-27|Advanced Micro Devices, Inc.|SYSTEM|Microsoft Windows Hardware Compatibility Publisher|signed|oem7.inf|ROOT/AMDLOG
driver_inv|AMD GPIO Controller|2.2.0.130|2022-09-15|Advanced Micro Devices, Inc|SYSTEM|Microsoft Windows Hardware Compatibility Publisher|signed|oem0.inf|ACPI/VEN_AMDI&DEV_0030
driver_inv|AMD High Definition Audio Device|10.0.1.40|2025-03-17|Advanced Micro Devices|MEDIA|Microsoft Windows Hardware Compatibility Publisher|signed|oem13.inf|HDAUDIO/FUNC_01&VEN_1002&DEV_AA01&SUBSYS_00AA0100&REV_1008
driver_inv|AMD Micro PEP Device|1.0.42.0|2023-02-10|Advanced Micro Devices, Inc.|SYSTEM|Microsoft Windows Hardware Compatibility Publisher|signed|oem2.inf|ACPI/VEN_AMDI&DEV_0009
… 12 of 138 rows shown
[result_status] OK / FULL

== action=system
serial|1234567890
system_uuid|00000000-0000-0000-0000-000000000002
[result_status] UNDECLARED / UNKNOWN

== action=chassis
status|chassis|supported|-
chassis|Desktop|-|-|smbios
[result_status] OK / FULL

== action=baseboard
status|baseboard|supported|-
baseboard|Shenzhen Meigao Electronic Equipment Co.,Ltd|ARBSC|EXAMPLEBOARD0001|smbios
[result_status] OK / FULL

== action=swap
status|swap|supported|-
swap|C:/pagefile.sys|2432|0|wmi
[result_status] OK / FULL

== action=machine_id
status|machine_id|supported|-
machine_id|40ac51d528153ea3962cfd69f25d3a9d8c918da8e824fc223d5c96a1c1a2b51c|hmac-sha256-app-v1|registry
[result_status] OK / FULL
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-12-10 · euid 501; serial and UUID replaced with synthetic values; the model_name block and the processors clock cell were captured 2026-12-23 as euid 501 · leg-hash af573d73ad55

```
== action=manufacturer
manufacturer|Apple Inc.
[result_status] UNDECLARED / UNKNOWN

== action=model
model|Mac16,10
[result_status] UNDECLARED / UNKNOWN

== action=model_name
status|model_name|supported|-
model_name|Mac16,10|sysctl
[result_status] OK / FULL

== action=bios
bios_vendor|Apple
bios_version|20457.41.3
bios_date|N/A
[result_status] UNDECLARED / UNKNOWN

== action=processors
cpu|0|Apple M4|10|10|-|-|-
[result_status] UNDECLARED / UNKNOWN

== action=memory
dimm|total|32768|LPDDR5|0|Micron|-|-
[result_status] CONSTRAINED / PARTIAL / macos:per_dimm_api:absent

== action=disks
disk|0|APPLE SSD AP0512Z|465|SSD|NVMe
[result_status] UNDECLARED / UNKNOWN

== action=drivers
driver|0|unknown||||
[result_status] UNDECLARED / UNKNOWN

== action=system
serial|EXAMPLE0001
system_uuid|00000000-0000-0000-0000-000000000001
[result_status] UNDECLARED / UNKNOWN

== action=chassis
status|chassis|unsupported|macos:public_smbios_api:absent
[result_status] UNAVAILABLE / UNKNOWN / macos:public_smbios_api:absent

== action=baseboard
status|baseboard|unsupported|macos:public_smbios_api:absent
[result_status] UNAVAILABLE / UNKNOWN / macos:public_smbios_api:absent

== action=swap
status|swap|supported|-
swap|/System/Volumes/VM/swapfile|4096|3044|sysctl
[result_status] OK / FULL

== action=machine_id
status|machine_id|unsupported|macos:os_machine_id:absent
[result_status] UNAVAILABLE / UNKNOWN / macos:os_machine_id:absent

== action=drivers_inventory
status|drivers_inventory|unsupported|macos:no_enumeration_api
[result_status] UNAVAILABLE / PARTIAL / macos:no_enumeration_api
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-12 · euid 65534 with CAP_DAC_READ_SEARCH (ambient); the system, chassis, baseboard, swap, machine_id, processors and memory blocks were captured on this VM, which exposes no DMI (so chassis and baseboard read linux:dmi:absent and the serial and table paths were not exercised); the manufacturer, model, bios, disks and drivers blocks were captured 2026-11-03 on bare metal as euid 1000; the drivers_inventory block was captured 2026-11-04 on a vm as euid 0; the machine-id hash and the swap device name are synthetic values; the model_name block was produced 2026-12-23 against a synthetic /sys/class/dmi/id directory (vendor Dell Inc., product Latitude 7440, version Not Specified), because the capture host exposes no DMI, so its product name differs from the model block; the processors clock cell was captured 2026-12-23 on the same host · leg-hash af573d73ad55

```
== action=manufacturer
manufacturer|CORSAIR
[result_status] UNDECLARED / UNKNOWN

== action=model
model|CORSAIR AI WORKSTATION 300
[result_status] UNDECLARED / UNKNOWN

== action=model_name
status|model_name|supported|-
model_name|Latitude 7440|/sys/class/dmi/id
[result_status] OK / FULL

== action=bios
bios_vendor|American Megatrends International, LLC.
bios_version|AXB35-02 3.07
bios_date|10/16/2025
[result_status] UNDECLARED / UNKNOWN

== action=processors
cpu|0|AMD Ryzen 9 PRO 8945HS w/ Radeon 780M Graphics|8|16|-|-|2
[result_status] UNDECLARED / UNKNOWN

== action=memory
dimm|total|15993|unknown|0|-|-|-
[result_status] UNDECLARED / UNKNOWN

== action=disks
disk|0|PCIe SSD|1907|SSD|nvme
disk|1|PCIe SSD|1907|SSD|nvme
[result_status] UNDECLARED / UNKNOWN

== action=drivers
driver|0|tcp_diag|||kernel|module
driver|1|inet_diag|||kernel|module
driver|2|xt_connmark|||kernel|module
driver|3|xt_mark|||kernel|module
driver|4|xt_nat|||kernel|module
driver|5|xt_tcpudp|||kernel|module
driver|6|nf_conntrack_netlink|||kernel|module
driver|7|veth|||kernel|module
driver|8|xt_conntrack|||kernel|module
driver|9|xt_MASQUERADE|||kernel|module
driver|10|bridge|||kernel|module
driver|11|stp|||kernel|module
… 12 of 141 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=system
serial|unknown
system_uuid|unknown
[result_status] UNDECLARED / UNKNOWN

== action=chassis
status|chassis|unsupported|linux:dmi:absent
[result_status] UNAVAILABLE / UNKNOWN / linux:dmi:absent

== action=baseboard
status|baseboard|unsupported|linux:dmi:absent
[result_status] UNAVAILABLE / UNKNOWN / linux:dmi:absent

== action=swap
status|swap|supported|-
swap|/dev/sda2|8192|145|/proc/swaps
[result_status] OK / FULL

== action=machine_id
status|machine_id|supported|-
machine_id|3f8a1c5e9b2d47706ae1d4c0b8e5f2a97c3d6b1e4a8f09d25c7b3e6a1d9f4c82|hmac-sha256-app-v1|/etc/machine-id
[result_status] OK / FULL

== action=drivers_inventory
status|drivers_inventory|supported|-
driver_inv|autofs4|-|-|kernel|module|-|-|-|-
driver_inv|br_netfilter|-|-|kernel|module|-|-|-|-
driver_inv|bridge|2.3|-|kernel|module|-|-|-|-
driver_inv|ip_set|-|-|kernel|module|-|-|-|-
driver_inv|ip_tables|-|-|kernel|module|-|-|-|-
driver_inv|llc|-|-|kernel|module|-|-|-|-
driver_inv|nf_conntrack_netlink|-|-|kernel|module|-|-|-|-
driver_inv|nft_compat|-|-|kernel|module|-|-|-|-
driver_inv|sch_fq_codel|-|-|kernel|module|-|-|-|-
driver_inv|stp|-|-|kernel|module|-|-|-|-
driver_inv|tun|-|-|kernel|module|-|-|-|-
… 12 of 19 rows shown
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **The eight read actions do not set a typed result status on a normal read (macOS `memory` is the exception: it is always `CONSTRAINED`).** Windows `disks` also declares `constrained` when its drive read does not complete or cannot be re-checked (see Result status); a single drive that cannot be opened or queried, or fails the re-check, stays undeclared. On Windows `processors`, `memory` and `disks` declare one when their WMI query itself FAILED (`unavailable`, `permission_denied` or `constrained`, with the cause), so a failed query is not mistaken for a host with no CPU, DIMM or disk rows; a query that returned nothing stays undeclared. Every such sample line reads `UNDECLARED / UNKNOWN /` (the macOS `memory` line aside) regardless of whether the underlying probe succeeded, partially failed, or hit an unsupported leg (e.g. Linux `system` reads `unknown` in the sample, because the capture VM exposes no DMI, and gets the same `UNDECLARED` status as a clean Windows read). A consumer must inspect the row content (`unknown` fields, the `drivers` action's `__truncated__` marker), not the status, to tell success from degradation. **A connected-but-empty WMI query emits an explicit `unknown` row, by design (#3404)**, so a consumer can distinguish "the probe ran and found nothing" from a missing section or an unrelated dispatch failure (the `#3404 sentinel-row decision` comment above `wmi_query` in `hardware_plugin.cpp`). Keep it.
2. **Two legs are partial: `drivers` on macOS, `memory` on macOS.** `drivers` is not implemented on macOS. No public per-driver/kext enumeration API exists; the descriptor declares it `YUZU_SUPPORT_UNSUPPORTED` (the macOS `drivers` row of `kActionDescriptors` in `hardware_plugin.cpp`) and the macOS sample shows the house `unknown` row rather than a capture. `memory` is aggregate-only on macOS, which has no public per-DIMM API. Linux reads per-DIMM identity from the SMBIOS table (live, else the start-up snapshot) and falls back to `dmidecode`, then to `/proc/meminfo`'s total, when the table cannot be read in full; a virtual machine's table can describe DIMMs the host does not have, and reports what the hypervisor declares. On macOS the type and manufacturer are read where `system_profiler` reports the two top-level fields (measured on one Apple Silicon host); a field it does not report reads `unknown` (type) or `-` (manufacturer), and the token is `macos:system_profiler_memory:aggregate_fields_absent`. **Some actions can have no source.** On macOS there is no public source for `chassis`, `baseboard` or `machine_id` (the hardware UUID from `system` already identifies the machine), so they are declared `unsupported` with a reason (`macos:public_smbios_api:absent`, `macos:os_machine_id:absent`). A consumer must read an `unsupported` status row as "not read", never as "this host has no value". The appended `cpu`/`dimm` columns (`socket_designation`, `stepping`, `manufacturer`, `part_number`, `serial`) ride on every `cpu`/`dimm` row so downstream schemas are final; Windows and Linux fill them, and on macOS fills the `dimm` manufacturer; the rest are `-` because no leg reads them on macOS. On Linux `socket_designation` is `-` when the SMBIOS type-4 count differs from the number of physical packages, and a hypervisor that reports no per-vCPU socket, or a host whose `/proc/cpuinfo` has no `physical id`, reads one package. **`drivers_inventory` on Linux derives its signed state from one flag, and only toward "unsigned".** `/sys/module/<module>/taint` holds the module's taint letters; `E` (an unsigned module was loaded) maps to `unsigned`. A module without `E` reads `-`, never `signed`: the kernel may not enforce signatures at all, so the absence of the flag proves nothing. Signer, INF name, hardware id and date have no Linux source and are always `-`; provider and class are the fixed literals `kernel` and `module`, as in `drivers`. A built-in module has no `version` file and reads `-`. A module unloaded between the `/proc/modules` read and its `/sys/module` read also reads `-` (a normal race, not recorded as a failure); a refused or failed `/sys` read is recorded as a status token. Windows: Hitting the cap sets `windows:drivers_inventory:row_cap` and a `constrained` status (the rows read are still emitted). Many `Win32_PnPSignedDriver` rows carry only a hardware id (a device with no driver bound, for example `ACP HDA Node` on the capture host): every other field of those rows is `-`. `DriverDate` is accepted only as a CIM datetime or an ISO date; the locale-formatted text a PowerShell session prints (`21/06/2006 01:00:00`) cannot be read unambiguously and gives `-`. The row escaper folds a backslash to `/`, so a hardware id is written `ACPI/VEN_PNP&DEV_0C0C`. The Windows leg was exercised on a real Windows 11 host (an MSVC build, its unit tests and the capture in the Windows sample), with the personal identifiers in that capture redacted.
3. **`machine_id` is a keyed hash, not a secret.** The hash is HMAC-SHA256 under the fixed, public, versioned label `yuzu.machine-id.v1` (`agents/shared/machine_id_hash.hpp`, algorithm token `hmac-sha256-app-v1`), the application-specific derivation `machine-id(5)` recommends. It is NOT byte-compatible with systemd's `sd_id128_get_machine_app_specific` (which keys on the machine-id and returns 128 bits), so the Linux leg calls `hash_machine_id`, never libsystemd. It keeps the raw `MachineGuid` from leaving the host and stays stable across an agent reinstall or state wipe; it does NOT protect against a party that already holds the raw identifier, who can recompute it. It is also only as unique as the identifier: devices cloned from an image that was not generalised share a `MachineGuid` and so a hash, an OS re-image regenerates it, and the nil GUID (WinPE, a broken sysprep) is reported `unavailable` (`windows:machine_guid:nil`) rather than hashed. Do not use it as a primary key. The label and token are a cross-OS contract pinned by `tests/unit/test_hmac_sha256.cpp`.
4. **The Windows estate reads are honest, not complete.** `swap.total_mb` is the configured `MaximumSize` when the page file has one, which is stable. A system-managed page file has none, so the total is `AllocatedBaseSize`, which the OS grows under memory pressure; on such a host the daily value can change between cycles and cause a full upload. It cannot be made stable without inventing a number. Two further flaps can occur: a transient fault on the optional `Win32_PageFileSetting` query on a fixed-maximum host flips the total to the allocation and the section to `constrained` for that cycle, and a temporary page file (`Win32_PageFileUsage.TempPageFile`) can appear and disappear as an extra row; neither is filtered. `used_mb` is in the on-demand row only; the daily record never carries it. A chassis or baseboard serial, an asset tag, a socket label or a DIMM string that is empty or a known OEM filler (`smbios_parsers.hpp` `kPlaceholders`, matched whole and case-insensitively) is written `-` and the section stays `supported`; marking it `constrained` would present most OEM machines as incomplete. A filler string not in the table is reported verbatim, and a vendor serial of `00000000` is not recognised as filler. A string made only of bytes that are not valid UTF-8 (a `0xFF`-filled serial, even one padded with blanks) is treated as filler too, so it does not ship as a shared `????`; a literal `?`-only value is treated the same way. A text field longer than 256 bytes is cut on a character boundary before escaping. `GetSystemFirmwareTable('RSMB')` has no deadline parameter. It copies the SMBIOS table the kernel already holds from boot, with no device I/O, so it cannot wedge the way the synchronous volume ioctls can (#3925); the size is capped at 1 MiB and the probe/fill retry at three attempts (`agents/shared/win_rsmb.hpp`). If a measurement ever shows it blocking, the fix is `bounded_wait.hpp` in that one place. Windows derives `stepping` from the low nibble of CPUID EAX in `Win32_Processor.ProcessorId`; on arm64 it uses the class `Stepping` value when it is a plain decimal, else `-`.
5. **A Windows drive read that does not complete still reaches the daily record.** The record stores the `disk` section as `constrained` with the reason token, so it reads as incomplete, and its disk summary shows `unknown` media (a removable drive still shows `Removable`) until a later read completes. The return code stays 0 on purpose: a failing one skips the whole device record cycle, so a drive that never answers would stop the record until the agent restarts. **The macOS answers are measured on one Apple Silicon host and one account.** Swap is allocated and released by macOS itself, so `swap` is what was allocated at the time of the read. `memory` is one total row. Intel Macs and virtual machines are unmeasured.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/hardware/src/hardware_disks_macos.hpp` · `agents/plugins/hardware/src/hardware_disks_win.hpp` · `agents/plugins/hardware/src/hardware_drivers_inventory.hpp` · `agents/plugins/hardware/src/hardware_estate_emit.hpp` · `agents/plugins/hardware/src/hardware_estate_legs.hpp` · `agents/plugins/hardware/src/hardware_estate_linux.cpp` · `agents/plugins/hardware/src/hardware_estate_linux.hpp` · `agents/plugins/hardware/src/hardware_estate_parsers.hpp` · `agents/plugins/hardware/src/hardware_estate_win.cpp` · `agents/plugins/hardware/src/hardware_estate_win.hpp` · `agents/plugins/hardware/src/hardware_linux_estate.hpp` · `agents/plugins/hardware/src/hardware_linux_parsers.hpp` · `agents/plugins/hardware/src/hardware_macos_bios.hpp` · `agents/plugins/hardware/src/hardware_macos_estate.hpp` · `agents/plugins/hardware/src/hardware_plugin.cpp` · `agents/plugins/hardware/src/hardware_wmi_rows.hpp`
- Definitions: `content/definitions/hardware.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: `tests/test_hardware_definition.py` · `tests/unit/server/test_hardware_actions_model.cpp` · `tests/unit/server/test_hardware_actions_routes.cpp` · `tests/unit/server/test_hardware_ci_read_cap_pg.cpp` · `tests/unit/server/test_hardware_list_model.cpp` · `tests/unit/server/test_hardware_routes.cpp` · `tests/unit/server/test_hardware_sync_routes.cpp` · `tests/unit/server/test_hardware_ui.cpp` · `tests/unit/test_hardware_device_identity_posix_actions.cpp` · `tests/unit/test_hardware_disks_macos.cpp` · `tests/unit/test_hardware_disks_win.cpp` · `tests/unit/test_hardware_drivers_inventory.cpp` · `tests/unit/test_hardware_estate_parsers.cpp` · `tests/unit/test_hardware_linux_estate.cpp` · `tests/unit/test_hardware_linux_parsers.cpp` · `tests/unit/test_hardware_local_dispatcher.cpp` · `tests/unit/test_hardware_macos_bios.cpp` · `tests/unit/test_hardware_macos_estate.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/10248-hardware-cpu-counts-and-clock-bounds.fixed.md` · `changelog.d/2026-12-22-hardware-model-name-cpu-clock.changed.md`
<!-- END GENERATED -->

