# san_inventory

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Fibre Channel adapter and iSCSI session inventory (planned on every OS: no host data is read) |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · on-demand |
| **Platforms** | Windows 🟡 planned · macOS 🟡 planned · Linux 🟡 planned |
| **Actions** | `fc_hba` (definition `crossplatform.san.fc_hba`) · `iscsi` (definition `crossplatform.san.iscsi`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

Both actions are reads and change nothing. `fc_hba` is the Fibre Channel adapter inventory and `iscsi` is the iSCSI session inventory. No operating system is read: on Windows, Linux and macOS each action writes one `status|<action>|unsupported|<os>:planned` row and sets the result status `UNAVAILABLE`. The plugin opens no file or device, starts no process and makes no network call.

The action names are also the `fc_hba` and `iscsi` section kinds of the `device_ci` daily record. The action row layouts are `fc_hba|port_wwn|node_wwn|model|driver|source|speed|state` and `iscsi|initiator_name|target|portal|source|state`, stored columns first. The daily record keeps the first five columns of an `fc_hba` row and the first four of an `iscsi` row.

```mermaid
flowchart LR
  OP[Operator / daily sync] --> HOST[Agent plugin host] --> EX[san_inventory.execute]
  EX --> LEG[every OS: no host read]
  LEG --> ROWS[one status row + UNAVAILABLE] --> RS[(ResponseStore or device_ci section)]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `fc_hba` | 🟡 planned · rung 1 · WMI Fibre Channel adapter classes | 🟡 planned · rung 1 · no source ruled; stays planned | 🟡 planned · rung 1 · /sys/class/fc_host |
| `iscsi` | 🟡 planned · rung 1 · WMI iSCSI initiator session class | 🟡 planned · rung 1 · no source ruled; stays planned | 🟡 planned · rung 1 · /sys/class/iscsi_session + /sys/class/iscsi_connection |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`fc_hba` / Windows** — not read yet: one unsupported status row, windows:planned
- **`fc_hba` / macOS** — not read yet: one unsupported status row, macos:planned
- **`fc_hba` / Linux** — not read yet: one unsupported status row, linux:planned
- **`iscsi` / Windows** — not read yet: one unsupported status row, windows:planned
- **`iscsi` / macOS** — not read yet: one unsupported status row, macos:planned
- **`iscsi` / Linux** — not read yet: one unsupported status row, linux:planned
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account | None: nothing is read | n/a, nothing is read | n/a, always one `unsupported` status row (`windows:planned`) |
| macOS | agent service account | None: nothing is read | n/a, nothing is read | n/a, always one `unsupported` status row (`macos:planned`) |
| Linux | agent service account | None: nothing is read | n/a, nothing is read | n/a, always one `unsupported` status row (`linux:planned`) |

No external binaries, no subprocesses, no network access.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
Neither action takes parameters.
<!-- END GENERATED -->

### Outputs

Rows are pipe-delimited and the first field is the row kind. Every answer is the single row `status|<action>|unsupported|<os>:planned`, so the second field carries the action name, the third the level and the fourth the reason token. The columns below are the row contract of `fc_hba` and `iscsi` rows; no leg emits them. An unknown action answers `unknown action: <name>` with return code 1.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.san.fc_hba` — `row_kind|port_wwn|node_wwn|model|driver|source|speed|state`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `fc_hba` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), fc_hba (one per adapter port read). |
| `port_wwn` | string | - | Windows, Linux, macOS | `0123456789abcdef` | Port World Wide Name, 16 lower-case hex digits with no separators. Status rows: the action name. |
| `node_wwn` | string | - | Windows, Linux, macOS | `fedcba9876543210` | Node World Wide Name, 16 lower-case hex digits with no separators. Status rows: the level (unsupported). |
| `model` | string | - | Windows, Linux, macOS | `-` | Adapter model, or "-". Status rows: the reason token (<os>:planned). |
| `driver` | string | - | Windows, Linux, macOS | `example_fc` | Driver name, or "-". Absent on status rows. |
| `source` | string | - | Windows, Linux, macOS | `sysfs` | Where the row was read from. Absent on status rows. |
| `speed` | string | - | Windows, Linux, macOS | `16 Gbit` | Current link speed as the OS reports it, or "-". Not stored in the device record. Absent on status rows. |
| `state` | string | - | Windows, Linux, macOS | `Online` | Current port state as the OS reports it, or "-". Not stored in the device record. Absent on status rows. |

**`crossplatform.san.iscsi` — `row_kind|initiator_name|target|portal|source|state`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `iscsi` | Windows, Linux, macOS | `status` | Row shape discriminator (the wire row's leading tag). Values: status (exactly one per result, always first), iscsi (one per session read). |
| `initiator_name` | string | - | Windows, Linux, macOS | `iqn.2001-04.com.example:host1` | Initiator name of this device; it can contain the host name. Status rows: the action name. |
| `target` | string | - | Windows, Linux, macOS | `iqn.2001-05.com.example:storage.disk1` | Target name. Status rows: the level (unsupported). |
| `portal` | string | - | Windows, Linux, macOS | `192.0.2.10:3260` | Target portal address, or "-". Status rows: the reason token (<os>:planned). |
| `source` | string | - | Windows, Linux, macOS | `sysfs` | Where the row was read from. Absent on status rows. |
| `state` | string | - | Windows, Linux, macOS | `LOGGED_IN` | Current session state as the OS reports it, or "-". Not stored in the device record. Absent on status rows. |
<!-- END GENERATED -->

### Result status

Surfaced as `plugin_result_status` on the command response.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNAVAILABLE` | unknown | `windows:planned` · `linux:planned` · `macos:planned` | every dispatch of either action: nothing is read |
| `UNAVAILABLE` | unknown | `windows:leg:exception` · `linux:leg:exception` · `macos:leg:exception` | the action failed inside the plugin; it answers one `unsupported` status row with this token |

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response, land in the ResponseStore (90-day default retention), and are queryable at `/api/responses/{id}` and exportable as JSON from `/api/responses/{id}/export`.
- **Daily-sync consumer.** The `device_ci` daily-sync source (ADR-0016) invokes `fc_hba` and then `iscsi` on a bounded worker (60 s limit each), after the other section actions, and records each section's status. A host without this plugin reports both sections as unavailable (`agent:plugin_not_loaded`).
- **Not consumed by** the Echo warehouse, DEX, or metrics.
- **Sensitivity.** The row contract holds device and network identifiers: port and node WWNs, initiator and target names (an initiator name can contain the host name) and target portal addresses. No credential is read: no CHAP user or secret has a column, and no leg opens anything.
- **Siblings:** `crossplatform.storage.topology` (storage layers above the physical disks), `device.hardware.disks` (physical inventory).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
No captures yet — run `plugin-capture` on each supported OS (docs/plugin-readme-standard.md rule 5).
<!-- END GENERATED -->

## Caveats and known gaps

1. **No operating system is read.** Linux (`/sys/class/fc_host`, `/sys/class/iscsi_session` and `/sys/class/iscsi_connection`) and Windows (the WMI Fibre Channel adapter and iSCSI initiator session classes) are planned. An empty section means nothing was read, never that the device has no adapter or session.
2. **macOS has no source ruled.** Its leg stays planned.
3. **The daily-record bounds are assumed.** A record keeps at most 8 `fc_hba` rows and 6 `iscsi` rows, and no capture exists to size them against.
4. **Never read a credential.** A leg reads no CHAP user, secret or other credential attribute, and no row column holds one.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/san_inventory/src/san_inventory_legs.hpp` · `agents/plugins/san_inventory/src/san_inventory_plugin.cpp`
- Definitions: `content/definitions/san_inventory.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_san_inventory.hpp`
- Tests: `tests/test_san_inventory_definition.py` · `tests/unit/test_san_inventory_local_dispatcher.cpp`
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
