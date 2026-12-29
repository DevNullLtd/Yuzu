# bitlocker

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Disk encryption status — BitLocker, LUKS, FileVault |
| **Version** | 0.3.0 |
| **Kind** | Collector · read-only · gathered (security.encryption.state) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `state` (definition `security.encryption.state`) |
| **Security** | securable `Security` · operation Read · risk Medium · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator, security-admin · author: content-author |
<!-- END GENERATED -->

## How it works

The plugin has one action, `state`, which answers in the row schema of the daily-sync `protection` source (ADR-0016): one `status|state|<level>|<reasons>` row first, then one `encryption|<volume>|<state>|<method>` row per volume. It branches to a different acquisition path per OS behind `#ifdef`. On Windows it queries `Win32_EncryptableVolume` in-process over WMI for every BitLocker-encryptable volume, then makes two further in-process WMI method calls per volume, `GetConversionStatus` and `GetEncryptionMethod`; either call failing degrades only that one field (`unknown` state, `-` method) rather than aborting the scan. On Linux it first tries a read-only open of every block device the kernel lists in `/sys/class/block`, because a host that refuses the caller those devices cannot be probed, then enumerates raw `crypto_LUKS` superblocks via libblkid; no subprocess. On macOS it runs `fdesetup status` for the machine-wide FileVault verdict, judged by its exact lines, and `diskutil apfs list` for one row per APFS volume, both as direct argv through the bounded subprocess runner with a 20-second deadline; a tool that is cut short ends the read and the second tool is not run. It is deliberately not an encrypt, decrypt or enable action: every leg is a pure status read, and it never fabricates a value it cannot verify.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Security.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[bitlocker.execute]
  EX --> WIN[Windows leg<br/>Win32_EncryptableVolume WMI +<br/>GetConversionStatus / GetEncryptionMethod]
  EX --> MAC[macOS leg<br/>fdesetup status + diskutil apfs list]
  EX --> LIN[Linux leg<br/>read-only open of /dev nodes +<br/>libblkid crypto_LUKS]
  WIN & MAC & LIN --> ROWS[status row + encryption rows + typed result status] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `state` | ✅ supported · rung 1 · wmi_encryptable_volume | ✅ supported · rung 2 · fdesetup+diskutil | ✅ supported · rung 1 · libblkid |
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | LocalSystem today (#1442; intended target is the virtual service account `NT SERVICE\YuzuAgent`) | The WMI namespace `root\CIMV2\Security\MicrosoftVolumeEncryption` is admin-only per Microsoft's docs; `docs/agent-privilege-model.md` names the `Administrators` group at its rows for `bitlocker.state`, matching that ACL | Read as `NT AUTHORITY\SYSTEM` on a Windows host; sample output below (capture stamp) | typed `PERMISSION_DENIED` with provenance `bitlocker:access_denied`, a `status\|state\|constrained\|bitlocker:access_denied` row and no encryption row; `execute()` returns 0 |
| macOS | root: the shipped LaunchDaemon has no `UserName` key (`docs/agent-privilege-model.md`) | none in this plugin's code: `fdesetup status` and `diskutil apfs list` are reads | Read as a non-root interactive account on a Mac host (root not measured); sample output below (capture stamp) | no distinct denial path: the answer carries the volumes `diskutil` lists for the calling account, and a listing that yields none is constrained (`diskutil:no_volumes_parsed`); a run as a non-root account reads only what that account may list |
| Linux | `yuzu-agent` with `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (`deploy/systemd/yuzu-agent.service`) | read access to the block devices: their nodes are normally readable by root and the `disk` group only, and `CAP_DAC_READ_SEARCH` grants it | Read in a container on an arm64 host with a loopback LUKS volume and block nodes set to `root:disk` mode 0660: an account with the two capabilities and root opened all 43 nodes and answered OK; an account with no capabilities was refused on all 43 and answered `PERMISSION_DENIED`; sample output below (capture stamp) | a read-only open of a listed block device refused with `EACCES` or `EPERM` is typed `PERMISSION_DENIED` with provenance `bitlocker:block_devices_unreadable`, because a probe that found no LUKS device there has not shown there is none; the open reads nothing |

Binaries/subprocesses: macOS only, `/usr/bin/fdesetup status` and `/usr/sbin/diskutil apfs list`, both invoked as direct argv through the bounded subprocess runner (`run_bounded_subprocess`) with a 20-second deadline (`bitlocker_macos_leg.hpp`). Windows and Linux use no subprocess at all: in-process WMI/COM, libblkid and `open(2)` only. No network access on any OS.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
The action takes no parameters.
<!-- END GENERATED -->

### Outputs

Every OS answers the same shape, the AM-12 row schema (`agents/shared/protection_row_schema.hpp`): `status|state|<supported|constrained>|<reasons or ->` first, then `encryption|<volume>|<state>|<method>`, one row per volume.

- **volume**: the drive letter on Windows (`C:`), or the brace-less volume GUID for a volume without a letter; the block-device name on Linux (`sda3`, `dm-0`); the APFS disk id on macOS (`disk3s5`). A volume whose identifier the schema refuses (a path, a label) gets no row and constrains the answer (`bitlocker:volume_id_unreadable`).
- **state**: `encrypted`, `suspended`, `encrypting`, `decrypting`, `not_encrypted` or `unknown`. Windows maps the conversion status and protection status together: a fully encrypted volume with protection on is `encrypted`, with protection off `suspended`; a failed call is `unknown`. Every LUKS device on Linux is `encrypted`. macOS reads each volume's `FileVault:` line (`unknown` when it has none) and skips the Preboot, Recovery and VM volumes, which read `FileVault: No` on an encrypted Mac.
- **method**: one lower-case token from `GetEncryptionMethod` on Windows (`xts_aes_128`, `aes_256`, `hardware`), `-` when the call failed or names none, and always `-` on Linux and macOS.

The schema carries no percentage encrypted, recovery protector, TPM or LUKS detail, so none is reported. A host with no encryptable volume answers a supported status row and no encryption row. No `error|`, `volume|` or `filevault|` line is written; the detail of a failure goes to the agent log and never into the answer.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`security.encryption.state` — `row_kind|volume|state|method`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `encryption` | Windows, Linux, macOS | `encryption` | `encryption` for a volume row, `status` for the leading status row. The status row is as wide as a volume row: there `volume` is `state`, `state` is the level (`supported`, `constrained` or `unsupported`) and `method` is the reason tokens, `-` when there are none. Only a result-set matcher on `row_kind` reads the status row. |
| `volume` | string | - | Windows, Linux, macOS | `C:` | The volume's identifier: the drive letter on Windows (the brace-less volume GUID for a volume without a letter), the block-device name on Linux (`sda3`, `dm-0`), or the APFS disk id on macOS (`disk3s5`). Values: an identifier of at most 64 characters, never a path or a label. |
| `state` | string | `encrypted` `suspended` `encrypting` `decrypting` `not_encrypted` `unknown` | Windows, Linux, macOS | `encrypted` | The volume's encryption state. On Windows, from the conversion status and the protection status of Win32_EncryptableVolume (a fully encrypted volume with protection off is suspended). On Linux, every LUKS device is encrypted. On macOS, from the volume's FileVault line. |
| `method` | string | `-` `aes_128_diffuser` `aes_256_diffuser` `aes_128` `aes_256` `hardware` `xts_aes_128` `xts_aes_256` | Windows, Linux, macOS | `xts_aes_128` | The disk-encryption cipher and mode as one lower-case token, from GetEncryptionMethod() on Windows. `-` when none is named, and always `-` on Linux and macOS. |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | `FULL` | none | the read completed and every volume is reported (zero volumes included) |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:volume_enumeration_truncated` | Windows: the shared bounded-WMI-query row cap truncated the encryptable-volume list |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:volume_id_unreadable` | a volume has no identifier, or one the schema refuses, so it has no row |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:volume_rows_capped` | more volumes than the schema's 64-row cap; the rest are not reported |
| `PERMISSION_DENIED` | `PARTIAL` | `bitlocker:access_denied` | Windows: the WMI namespace refused the caller |
| `UNAVAILABLE` | `PARTIAL` | `bitlocker:wmi_query_failed` | Windows: the volume query failed for another reason |
| `PERMISSION_DENIED` | `PARTIAL` | `bitlocker:block_devices_unreadable` | Linux: the OS refused a read-only open of a block device |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:blkid_unavailable` | Linux: libblkid could not be set up |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:block_listing_failed` | Linux: opening or walking `/sys/class/block` failed (a missing directory included), so the device list may be short |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:device_open_failed` | Linux: a read-only open of a listed block device failed with an error other than `EACCES`, `EPERM` or `ENOENT`, so that device was not read |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:blkid_probe_failed` | Linux: libblkid's scan of the block devices reported an error |
| `CONSTRAINED` | `PARTIAL` | `bitlocker:luks_device_dropped` | Linux: libblkid listed a LUKS device that then could not be verified or had no name, so it has no row |
| `CONSTRAINED` | `PARTIAL` | `filevault:change_in_progress` | macOS: `fdesetup status` reports a pending restart or an encryption or decryption in progress; the volumes are still read |
| `CONSTRAINED` | `PARTIAL` | `filevault:status_unreadable` | macOS: `fdesetup status` printed an error or a line this plugin does not know; the volumes are still read |
| `CONSTRAINED` | `PARTIAL` | `diskutil:no_volumes_parsed`, `diskutil:output_truncated` or `diskutil:exit_nonzero` | macOS: the `diskutil` listing held no volume, was cut off, or `diskutil` exited with a non-zero code; the volumes it did print are still reported |
| `CONSTRAINED` | `PARTIAL` | `fdesetup:output_truncated` | macOS: the `fdesetup status` output was cut off; the volumes are still read. Its exit code is not checked: it is part of the verdict (`FileVault is Off.` exits 1) |
| `UNAVAILABLE` | `PARTIAL` | `subprocess_runner:spawn_error` | macOS: a tool could not be spawned at all |
| `CONSTRAINED` | `PARTIAL` | `subprocess_runner:deadline` | macOS: the 20-second deadline elapsed and the still-running tool was killed |
| `CONSTRAINED` | `PARTIAL` | `subprocess_runner:cancelled` | macOS: the run was cancelled before it finished |
| `CONSTRAINED` | `PARTIAL` | `subprocess_runner:signaled` | macOS: the tool was killed by a signal rather than exiting cleanly |
| `OK` | `PARTIAL` | `subprocess_runner:line_limit` | macOS: the runner capped a tool's output at a line limit (this plugin sets none; a runner outcome is forwarded as it is) |

Reasons join with commas when more than one applies. On macOS a tool cut short ends the read: the second tool is not run, no volume row is returned, and that tool's outcome is the typed result. A constrained or typed answer is status-only for the daily sync, so a degraded read never clears the stored rows.

### Where the data goes

- **Instruction result only.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore at the DSL default 90-day retention (`docs/yaml-dsl-spec.md` `spec.response.retentionDays`, not overridden by this definition), queryable at `/api/responses/{id}` and chartable via the `pie` / `single_series` visualization declared in the YAML (`content/definitions/bitlocker.yaml`).
- **Visualization caveat.** `result_parsing.hpp` treats `bitlocker` as a key|value-schema plugin, and the chart filters on `whereField: 0, whereEquals: encryption`, so the leading status row is not a bucket and every volume row is. Each bucket is one `<volume>|<state>|<method>` descriptor; a pie of the state column alone needs a value extractor on the engine (issue #626).
- **Consumed by** the daily-sync `protection` source (ADR-0016): its `state` action is read once a day. Rows are stored only for an `OK` / `FULL` answer with a `supported` status row; a constrained, unsupported or typed answer is stored as a status-only section, and a call that does not answer, a bounded read that did not complete or a tool that hit its deadline skips that cycle. **Not consumed by** the Echo warehouse, DEX, or metrics. (DEX's `security.bitlocker_error` observation type, `server/core/src/dex_routes.cpp`, is an unrelated tamper/health event taxonomy label, not a consumer of this plugin's rows.)
- **Sensitivity.** A `volume` is a drive letter, block-device name, volume GUID or APFS disk id, never a path, label, device serial, MAC, hostname, username or installed-software name; `state` and `method` describe the encryption state only.
- **Bundled in** (not siblings — instruction-set references, not data producers): `core.security.endpoint-security` (`content/definitions/security_set.yaml:30`) and the visualization demo set `demo.visualization.fleet-posture` (`content/definitions/visualization_demo_set.yaml:48`).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("security.encryption.state")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-29 · SYSTEM · leg-hash c7f0965e7efe

```
== action=state
status|state|supported|-
encryption|C:|suspended|xts_aes_128
[result_status] OK / FULL
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-29 · euid 501 (interactive user) · leg-hash c7f0965e7efe

```
== action=state
status|state|supported|-
encryption|disk3s1|encrypted|-
encryption|disk3s5|encrypted|-
[result_status] OK / FULL
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS aarch64 · container · 2026-12-29 · packaged account (uid 12345, CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE) · leg-hash c7f0965e7efe

```
== action=state
status|state|supported|-
encryption|loop0|encrypted|-
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **The macOS skip list is measured on one host, and a non-root run is narrower.** Preboot, Recovery and VM are the roles skipped, as read on one macOS release; a role spelled differently on another release gets a row, which is the safe direction (an extra volume, never a hidden one). The packaged agent runs as root; an unprivileged run can list fewer containers.
2. **The Linux packaged account may be refused the block devices.** Where it is, the answer is `permission_denied` (`bitlocker:block_devices_unreadable`) and the daily sync stores that status, not a guess that no volume is encrypted. The open of each device node reads nothing.
3. **The Windows grant is the `Administrators` group, not a privilege.** `docs/agent-privilege-model.md` names the `Administrators` group for the `bitlocker.state` rows, matching the admin-ACL'd `root\CIMV2\Security\MicrosoftVolumeEncryption` namespace; an unprivileged caller gets the typed `bitlocker:access_denied`, not a raw WMI error.
4. **WMI calls have no explicit per-call timeout in this plugin.** `run_bounded_wmi_query` / `exec_object_method` are the shared helper's responsibility; a wedged WMI provider is bounded only by whatever deadline `wmi_bounded.hpp` applies.
5. **The schema holds one state and one method per volume.** Percentage encrypted, TPM and recovery-protector presence, LUKS version and key-slot detail, eCryptfs mounts and recovery-key escrow have no slot (#978 asks for them) and are not reported.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/bitlocker/src/bitlocker_linux_parsers.hpp` · `agents/plugins/bitlocker/src/bitlocker_macos_apfs.hpp` · `agents/plugins/bitlocker/src/bitlocker_macos_leg.hpp` · `agents/plugins/bitlocker/src/bitlocker_plugin.cpp` · `agents/plugins/bitlocker/src/bitlocker_windows_wmi.hpp`
- Definitions: `content/definitions/bitlocker.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_d.hpp`
- Tests: `tests/test_bitlocker_definition.py` · `tests/unit/agent/test_bitlocker_macos.cpp` · `tests/unit/test_bitlocker_linux_parsers.cpp` · `tests/unit/test_bitlocker_local_dispatcher.cpp` · `tests/unit/test_bitlocker_windows_wmi.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/8314-bitlocker-filevault-exact-lines.fixed.md` · `changelog.d/978-bitlocker-row-schema.changed.md`
<!-- END GENERATED -->
