# imprint

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Retained file identity index kept on each device: owner-only store, byte budget with eviction, and a local switch (indexes nothing yet) |
| **Version** | 1.0.0 |
| **Kind** | Action · mutating · on-demand |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `configure` (definition `crossplatform.imprint.configure`) |
| **Security** | securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval |
| **Roles** | execute: endpoint-admin · author: content-author |
<!-- END GENERATED -->

## How it works

Imprint is the retained file identity index of ADR-3019. In this build it holds the store, the byte budget and the switch, and indexes no file: there is no walker, no hashing and no read of any file outside the agent's data directory. `init` opens `<agent.data_dir>/imprint.db` (owner-only: POSIX mode 0600, a Windows owner-only DACL) and starts one maintenance worker thread, which `shutdown` joins. A store that cannot be opened leaves the plugin loaded, and every call answers a failed status row.

`configure` is the one action. With no parameter it changes nothing and answers the four settings, the indexing state, the store's size and its entry count. With parameters it checks every one first and stores none if any is malformed; otherwise it stores all of them in one transaction and wakes the worker. Imprint is on by default (`enabled=true`), with a 4 GiB byte budget and a 1 GiB free-disk floor.

The worker keeps the store inside its budget in bounded batches that check for a stop between batches. Over the budget it evicts the coldest directory first; below the free-disk floor it admits nothing new but still evicts and trims; with `enabled=false` it writes nothing.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Infrastructure.Write]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[imprint.execute]
  EX --> CFG[configure: validate all, then store all]
  CFG --> DB[(imprint.db in agent.data_dir)]
  DB --> W[maintenance worker: evict, trim, stay idle when off]
  EX --> ROWS[setting / indexing / store rows + typed result status] --> RS[(ResponseStore)] --> API[REST /api/responses]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `configure` | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite | ✅ supported · rung 1 · sqlite |
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account | None: it reads and writes only its own store in the agent data directory | not measured yet | `error\|store_unavailable: <cause>` with status `UNAVAILABLE`; nothing is moved or recreated |
| macOS | agent service account | None: it reads and writes only its own store in the agent data directory | 2026-12-13, macOS arm64 build host, standard user (euid 501) | `error\|store_unavailable: <cause>` with status `UNAVAILABLE`; nothing is moved or recreated |
| Linux | agent service account | None: it reads and writes only its own store in the agent data directory | not measured yet | `error\|store_unavailable: <cause>` with status `UNAVAILABLE`; nothing is moved or recreated |

A link at the store file or at one of its three sidecar names (`-wal`, `-shm`, `-journal`) is refused, and so is a store that is not a regular file. The data directory is resolved once and the store is opened through the resolved path, so a link at the directory itself is followed (a data directory legitimately sits behind a link on macOS). On Windows a store owned by another account or carrying more than one name is refused as well. No external binaries, no subprocesses, no network access.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.imprint.configure` | `enabled` | string | no | - | pattern: ^(true\|false)$ | "true" (default) keeps Imprint on; "false" stops every index write and all maintenance on the device. Valid: "true" \| "false". |
| `crossplatform.imprint.configure` | `tags_enabled` | string | no | - | pattern: ^(true\|false)$ | Whether Imprint may write and rely on its tag on a file (ADR-3019 D14). "true" is the default. This build writes no tag, so the value is stored and reported and changes nothing else. Valid: "true" \| "false". |
| `crossplatform.imprint.configure` | `budget_bytes` | string | no | - | pattern: ^[0-9]+$ | Cap on what imprint.db holds (used pages plus the write-ahead log), in whole bytes. Default 4294967296 (4 GiB). A value that is not a whole number is refused with an error\| line and nothing changes. A value under 67108864 (64 MiB) is stored, stops admission and reads disabled_budget_too_small, and the store is still trimmed to it: 16777216 (16 MiB) or less every directory below a volume root is evicted. Use enabled=false to stop indexing and keep the index. Lowering it makes maintenance evict the coldest directories until the store fits; raising it again does not restore what was evicted. |
| `crossplatform.imprint.configure` | `free_disk_floor_bytes` | string | no | - | pattern: ^[0-9]+$ | Free bytes the volume holding the store must keep. Below it, Imprint admits no new entry (the state reads paused_low_disk); eviction and trimming carry on. Default 1073741824 (1 GiB). Whole bytes; zero turns the floor off. |
<!-- END GENERATED -->

### Outputs

Rows are pipe-delimited `<row_kind>|<name>|<value>`. `configure` answers four `setting` rows (`enabled`, `tags_enabled`, `budget_bytes`, `free_disk_floor_bytes`), one `indexing|state|<state>` row and three `store` rows (`data_bytes`, `physical_bytes` and `entries`, the number of names the index holds; each is `unknown` when it could not be read, never 0). A failure answers one `error|<text>` row with return code 1; an unknown action answers `unknown action: <name>`.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.imprint.configure` — `row_kind|name|value`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `setting` `indexing` `store` | Windows, Linux, macOS | `setting` | What the row reports. Values: setting \| indexing \| store. |
| `name` | string | - | Windows, Linux, macOS | `budget_bytes` | The setting key (enabled, tags_enabled, budget_bytes, free_disk_floor_bytes), "state" on the indexing row, or the store figure (data_bytes, physical_bytes, entries) on a store row. |
| `value` | string | - | Windows, Linux, macOS | `4294967296` | The value as a string. The indexing state is one of off, disabled_budget_too_small, measurement_failed, budget_reduction_pending, capped, paused_low_disk, active. The store sizes are whole bytes and entries is the number of names the index holds; each is "unknown" when it could not be read. |
<!-- END GENERATED -->

### Result status

Surfaced as `plugin_result_status` on the command response.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | full | none | `configure` answered the settings, with or without a change |
| `UNAVAILABLE` | unknown | `imprint:store_unavailable` | the store could not be opened at start |
| `UNAVAILABLE` | unknown | `imprint:settings_unreadable` | the stored settings could not be read |
| `UNAVAILABLE` | unknown | `imprint:settings_not_saved` | the settings could not be stored; none of the request is kept |
| `UNAVAILABLE` | unknown | `windows:leg:exception` · `linux:leg:exception` · `macos:leg:exception` | the action failed inside the plugin; it answers one `error` row with this token |

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response, land in the ResponseStore (90-day default retention), and are queryable at `/api/responses/{id}` and exportable as JSON from `/api/responses/{id}/export`.
- **Not consumed by** the daily-sync device record, the Echo warehouse, DEX or metrics.
- **Sensitivity.** The rows are the settings, the indexing state, two byte counts and an entry count, and identify no person, file or installed software. The store file sits in the agent data directory and holds the settings in this build; it holds no file entry because nothing is indexed. A copied data directory carries the settings and the index with it.
- **Siblings:** `crossplatform.echo.configure` (another local store with its own byte budget).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-13 · interactive user (elevated) · leg-hash a4739f4dab72

```
== action=configure
setting|enabled|true
setting|tags_enabled|true
setting|budget_bytes|4294967296
setting|free_disk_floor_bytes|1073741824
indexing|state|active
store|data_bytes|69632
store|physical_bytes|139704
store|entries|0
[result_status] OK / FULL
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-12-13 · euid 501 · leg-hash a4739f4dab72

```
== action=configure
setting|enabled|true
setting|tags_enabled|true
setting|budget_bytes|4294967296
setting|free_disk_floor_bytes|1073741824
indexing|state|active
store|data_bytes|69632
store|physical_bytes|139704
store|entries|0
[result_status] OK / FULL
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-13 · euid 0 · leg-hash a4739f4dab72

```
== action=configure
setting|enabled|true
setting|tags_enabled|true
setting|budget_bytes|4294967296
setting|free_disk_floor_bytes|1073741824
indexing|state|active
store|data_bytes|69632
store|physical_bytes|139704
store|entries|0
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Nothing is indexed in this build.** `indexing|state|active` means the store is open and inside its budget, not that files are being recorded. The walker, the hashing and the change feed are not part of this plugin yet.
2. **The switch is local to the device.** `enabled=false` stops index writes and maintenance on that device only. The server kill switch (`PUT /api/v1/plugin-config/imprint/kill-switch?action=configure`) stops the server sending `configure`; it does not turn the index off.
3. **Only proven corruption moves the store.** A store that fails the integrity check or is not a database is set aside beside itself as `imprint.db.corrupt-<time>` and an empty store is built. Any other open failure (busy, I/O, permission, cannot open) fails closed and moves nothing.
4. **A budget under 64 MiB is stored, stops admission and still evicts to the budget.** The state reads `disabled_budget_too_small` until the budget is raised, and at 16 MiB or less (0 included) the ceiling is no pages, so every directory below a volume root is evicted. `enabled=false` is how to stop indexing and keep the index.
5. **Lowering the budget evicts and does not restore.** The coldest directories go first until the store fits, and raising the budget again does not bring them back.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/imprint/src/imprint_budget.hpp` · `agents/plugins/imprint/src/imprint_db.cpp` · `agents/plugins/imprint/src/imprint_db.hpp` · `agents/plugins/imprint/src/imprint_maintenance.cpp` · `agents/plugins/imprint/src/imprint_maintenance.hpp` · `agents/plugins/imprint/src/imprint_plugin.cpp`
- Definitions: `content/definitions/imprint.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_imprint.hpp`
- Tests: `tests/test_imprint_definition.py` · `tests/test_imprint_source_tripwire.py` · `tests/unit/test_imprint_budget.cpp` · `tests/unit/test_imprint_db.cpp` · `tests/unit/test_imprint_local_dispatcher.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/20261213-adr-imprint-and-renumber.changed.md` · `changelog.d/20261213-imprint-plugin-skeleton.added.md`
<!-- END GENERATED -->
