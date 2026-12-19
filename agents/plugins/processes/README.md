# processes

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Process listing — enumerate and query running processes |
| **Version** | 0.1.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.process.list, crossplatform.process.query) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `list` (definition `crossplatform.process.list`) · `list_hashed` · `list_tree` · `query` (definition `crossplatform.process.query`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

All four actions share one native, in-process enumerator (`enumerate_processes()`): `CreateToolhelp32Snapshot`/`Process32NextW` on Windows, an `/proc/<pid>/status` walk on Linux, and the agent-core `sysctl(KERN_PROC_ALL)` wrapper on macOS — no subprocess is ever spawned. `list` emits PID + name only. `query` filters that same list by a case-insensitive substring match on name and prefixes the rows with a `found|true`/`found|false` indicator; a missing `name` parameter is rejected before enumeration runs. `list_hashed` additionally resolves each process's true on-disk executable path (`QueryFullProcessImageNameW` / `readlink(/proc/<pid>/exe)` / `proc_pidpath` — never argv[0], which is spoofable) and SHA-256-hashes the image, bounded to 512 MiB and cached within one action (Windows and macOS by the judged path text, Linux by the opened image's identity) so processes sharing one binary hash it once. On Linux only (Windows and macOS have no pid-reuse guard), a row is kept only when the process start time read before its name and the one read after its image was hashed agree; otherwise the path is empty and a real digest reads `hash_unavailable:pid_reused` (the pid belongs to another process), `hash_unavailable:pid_unverified` (the start time could not be read before the name, so a recycled pid cannot be told from the same process) or `hash_unavailable:pid_exited` (its `/proc/<pid>/stat` is unreadable). A `hash_unavailable:too_large` reading is converted the same way (it describes an image that may be another process's); only an empty hash or a `hash_unavailable:timeout` or `skipped` marker keeps its own reading. A process that replaces its image in place (`exec`) keeps its start time and is not detected. `list_tree` is `list_hashed` plus the parent PID, for server-side tree reconstruction. The plugin deliberately does NOT build the tree itself — it emits flat parent-PID edges and leaves reconstruction to the caller — and does not resolve or hash anything for `list`/`query`, keeping the cheap paths cheap.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[processes.execute]
  EX --> WIN[Windows leg<br/>CreateToolhelp32Snapshot<br/>+ QueryFullProcessImageNameW]
  EX --> MAC[macOS leg<br/>sysctl KERN_PROC_ALL<br/>+ proc_pidpath]
  EX --> LIN[Linux leg<br/>/proc enumeration<br/>+ readlink /proc/pid/exe]
  WIN & MAC & LIN --> ROWS[rows, typed status only for the Linux /proc gap] --> RS[(ResponseStore)] --> API[REST /api/responses · /api/v1/dex/devices/id/live]
```

**Image hashing does not re-open path text.** On Linux `list_hashed`/`list_tree` hash through an open of `/proc/<pid>/exe` itself (the kernel's own reference to the running image, so a `(deleted)` image is hashed from its inode and the readlink text is never opened), with `O_NONBLOCK`, an `fstat` regular-file check, the 512 MiB cap, on a bounded helper (30 s per image, 120 s for all images; a stalled filesystem cannot hold a command-pool worker, though the helper itself can stay blocked; a hash that timed out reads `hash_unavailable:timeout`, and after two helpers are left behind in one dispatch (or the 120 s are used) each further row reads `hash_unavailable:skipped` (including a row whose image was already hashed earlier in the same action: no row is answered from a cache once the cap is reached), never an empty hash), cached for the action by the opened image's identity (device, inode, size, mtime, ctime). The image is read only from a filesystem whose stamp every write moves (ext2/3/4, xfs, btrfs, f2fs, zfs): on any other (overlayfs, tmpfs, FAT, ReFS, a network or FUSE filesystem) the row reads `hash_unavailable:unverifiable_filesystem` and nothing is read. A digest is given only when the size, modification time and change time after the read are those before it and the bytes read equal the size; otherwise the row reads `hash_unavailable:changed`, as does an image whose stamp has no sub-second part and was set less than 2 s ago. **Linux makes no network-mount judgement** (the `path` column shows the readlink text with the `(deleted)` marker stripped). On Windows and macOS an image path that is a UNC/device/non-fixed-drive path or on (or symlinked into) a listed network mount is not opened and reads as an empty `sha256` (the same bounded helper and markers apply), so a process a standard user launched from a share cannot make the agent authenticate to that share; the mount table is read once per action. On Windows the judged path is then opened with no reparse point followed and the image's stamp is taken from that handle before and after the read: an image over the 512 MiB cap reads `hash_unavailable:too_large`, and one whose stamp moved or whose bytes read differ from its size reads `hash_unavailable:changed`; no filesystem list applies on Windows. On macOS the judged path is then opened with no link followed at any hop and the opened file's filesystem is judged, and the descriptor is hashed by the rule the Linux leg uses: an image over the 512 MiB cap reads `hash_unavailable:too_large`, one whose size or stamp moved during the read reads `hash_unavailable:changed`, and one on a filesystem whose stamp does not move with every write (every filesystem but APFS) reads `hash_unavailable:unverifiable_filesystem` and nothing is read.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `list` | ✅ supported · rung 1 · CreateToolhelp32Snapshot | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) | ✅ supported · rung 1 · /proc enumeration |
| `list_hashed` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256 | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256 | ✅ supported · rung 1 · /proc enumeration + readlink(/proc/<pid>/exe) + SHA-256 |
| `list_tree` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256 | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256 | ✅ supported · rung 1 · /proc enumeration + readlink(/proc/<pid>/exe) + SHA-256 |
| `query` | ✅ supported · rung 1 · CreateToolhelp32Snapshot | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) | ✅ supported · rung 1 · /proc enumeration |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`list_hashed` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): processes:exe_unreadable
- **`list_tree` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): processes:exe_unreadable
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442 — `docs/agent-privilege-model.md:70`) | **None** for `list`/`query` (`docs/agent-privilege-model.md:82`). `list_hashed`/`list_tree` open each process with `PROCESS_QUERY_LIMITED_INFORMATION` (`processes_plugin.cpp:204`) — no explicit privilege-model row covers this pair; see Caveats. | 2026-09-07 on the-rig as `SYSTEM` | no typed status; the OS pseudo-processes (PID 0, 4, "Secure System", "Registry", "Memory Compression") return empty hash/path — 5 of 184 rows in the capture — because they cannot be opened by any account, not because of a permission refusal |
| macOS | agent daemon, root by default (`docs/agent-privilege-model.md:14`) — this capture ran unprivileged at euid 501 | **None** for `list`/`query` (`docs/agent-privilege-model.md:82`); `list_hashed`/`list_tree`'s `proc_pidpath` resolved every one of 817 processes in the unprivileged capture, including root-owned system daemons | 2026-09-07 on macOS 26.6.2, Apple silicon, unprivileged (euid 501, jsmith) | no typed status; PID 0 (`kernel_task`) is skipped by the enumerator itself (`processes_plugin.cpp:168`), never emitted as a row |
| Linux | agent daemon, dedicated unprivileged `yuzu` account by design (`docs/agent-privilege-model.md:12`) — this capture ran as container root (euid 0) | **None** for `list`/`query` (`docs/agent-privilege-model.md:82`); `readlink(/proc/<pid>/exe)` needs same-UID or `CAP_SYS_PTRACE`/root to resolve another user's process (the packaged Linux unit grants `CAP_SYS_PTRACE`, ADR-3009) — untested at the production unprivileged account | 2026-09-06, Debian 13 container, euid 0 | no typed status; both processes in the (2-process container) capture resolved cleanly under root — an unprivileged production capture has not been taken |

No external binaries, no subprocesses, no network access — every leg is an in-process OS call.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.process.query` | `name` | string | yes | - | minLength 1 · maxLength 256 | Case-insensitive substring to match against process names, 1-256 characters, e.g. "svchost" or "launchd". All processes whose name contains this string are returned; an empty string is rejected by the plugin as a missing parameter. |
<!-- END GENERATED -->

`list_hashed` and `list_tree` have no definition YAML (no MCP/REST-discoverable parameter shape); they are dispatched with an empty parameter object by the two server callers that use them (see *Where the data goes*).

### Outputs

Pipe-delimited rows via `write_output()`, one line per process (or, for `query`, one `found|` line plus zero or more matching rows). A field is never omitted for width — `list_hashed`/`list_tree` always carry the full field count, with an empty (not `-`) string where the executable path or hash could not be resolved. A process name (or path) containing `|`, CR, or LF has those bytes replaced with a space, and a trailing backslash is folded to `/` (it would otherwise glue onto the next `|`); other backslashes are kept. This applies to `list`, `query`, `list_hashed` and `list_tree` alike (`processes_rows.hpp`), so the pipe format can never desync.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.process.list` — `pid|name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The process's numeric identifier, as assigned by the OS kernel at process creation. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The process's short name (Windows: PROCESSENTRY32W.szExeFile, the image filename only, no path; Linux: /proc/<pid>/status Name:, kernel-truncated to 15 bytes; macOS: the resolved on-disk executable path when it starts with '/', else the 16-byte-truncated p_comm). '\|', CR and LF are replaced with a space and a trailing backslash with '/' before the row is emitted. Values: free text. |

**`crossplatform.process.query` — `found|pid|name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `found` | bool | - | Windows, Linux, macOS | `true` | One leading row: true if at least one process name contains the filter (case-insensitive substring), false otherwise. Values: true, false. |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The matching process's numeric identifier. Absent (no row) when found=false. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The matching process's short name, same format and truncation rules as processes.list's name column. Absent (no row) when found=false. Values: free text. |
<!-- END GENERATED -->

**Empty-field convention.** `sha256`/`path` on `list_hashed`/`list_tree` are an empty string, never `-`, when the path can't be resolved (kernel/pseudo-process, access denied) or the hash is refused (Windows and macOS: the judged path is refused or does not open as a disk file; Linux: the descriptor hash of `/proc/<pid>/exe`). An image over the 512 MiB cap is refused outright rather than hashed as a truncated prefix, and reads `hash_unavailable:too_large` on Linux, macOS and Windows. On Linux an unprivileged agent also gets an empty hash for another user's process (the `/proc/<pid>/exe` open is denied). A hash that timed out or was not started reads `hash_unavailable:timeout` or `hash_unavailable:skipped` instead of an empty string, on Linux, macOS and Windows alike (every leg hashes on a bounded helper); a refused or unreadable image on Windows and macOS stays an empty hash. An image the leg opened and would not vouch for reads `hash_unavailable:changed` (Linux, macOS and Windows) or `hash_unavailable:unverifiable_filesystem` (Linux and macOS). A `query` row set can legitimately be empty (`found|false`, no `proc|` lines) — that is a real "no match", not a read failure, since the plugin sets no typed result status to distinguish the two.

### Result status

On Linux, `list_hashed` and `list_tree` declare a typed status when the agent could not read another user's `/proc` entries (WP13 UP14). Otherwise the agent records `UNDECLARED` (every other leg and OS; a clean read).

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNDECLARED` (default) | UNKNOWN | (empty) | Every Windows and macOS run, and a Linux run where every process was readable. |
| `CONSTRAINED` | PARTIAL | `processes:exe_unreadable` | `list_hashed` and `list_tree` readlink of `/proc/<pid>/exe` was refused (EACCES/EPERM) for at least one process, so its `path` and `sha256` are empty. Rows are still emitted (a kernel thread also renders with an empty path), so the status, not the rows, says the list is incomplete. The packaged Linux unit grants `CAP_SYS_PTRACE` (ADR-3009); this is the expected answer of an agent without it (a dev launch, a container, a unit with it opted out; the dev installer grants none). **Linux only:** a refused read on macOS or Windows can still blank a row while the status stays `OK`, and other `/proc` readers are not tallied; treat `OK` there as not proof of completeness (tracked in #8165). |

### Where the data goes

- **Instruction result (`list`/`query`).** Dispatched via `execute_instruction`/`/api/instructions/{id}/execute`, rows land in the ResponseStore (90-day default retention, `server/core/src/response_store.hpp:152`), queryable at `/api/responses/{id}`.
- **Device "Get live info" (`list_hashed`/`list_tree`).** `POST /api/v1/dex/devices/{id}/live?kind=processes` dispatches `list_hashed` synchronously (the `processes` row of the kind table in `server/core/src/live_model.cpp`, resolved by `resolve_rest_kind`); `kind=process_tree` (and the MCP tool `get_device_live` with that kind) dispatches `list_tree` the same way and, on Windows and macOS only, a second command `network_diag/connections` joined by pid (on Linux the connections carry a socket inode, so the second command is not sent and the answer says `connections_omitted`); the dashboard's Processes card dispatches `list_tree` plus `network_diag/connections` on every OS (the `process_tree` row, resolved by `resolve_dashboard_kind`, dispatched by the live run route in `server/core/src/device_routes.cpp`). All are usage-class behavioral-PII reads, audited under their own verbs (`device.live.processes`, `device.live.process_tree`). The order depends on the surface. The REST route (`kind=processes` or `kind=process_tree`) and the MCP tool `get_device_live` write the `requested` row *before* dispatch and fail closed: REST answers a 503 `Sec-Audit-Failed` and MCP a retryable error, and the command is not sent if the audit row can't persist. The dashboard's Processes card audits *after* dispatch: it sets `Sec-Audit-Failed` on a failed audit write but still renders the result.
- **Not consumed by** daily-sync inventory, Echo, or metrics. Nothing runs on a schedule.
- **Sensitivity.** `name` rows name installed applications on the host (process/executable names — an installed-software inventory by another route, e.g. `Code Helper (Plugin)`, `svchost.exe`); `list_hashed`/`list_tree`'s `path` frequently embeds the owning account's home directory on macOS/Linux (e.g. `/Users/jsmith/.vscode/extensions/...` in the macOS sample), identifying a specific person, while `sha256` alone identifies neither a device nor a person.
- **Siblings:** `procfetch` (the scheduled fleet-wide hash collector, SHA-1, distinct from this plugin's on-demand SHA-256).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("crossplatform.process.list")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}` (list/query), `POST /api/v1/dex/devices/{id}/live?kind=processes` or the MCP tool `get_device_live` with `kind` `processes` (list_hashed via the live-read surface) or `process_tree` (list_tree plus the connections join).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Microsoft Windows NT 10.0.26200.0 x64 · bare-metal · 2026-09-07 · SYSTEM · leg-hash 9139daeb45d2

```
== action=list
proc|0|[System Process]
proc|4|System
proc|332|Secure System
proc|376|Registry
proc|1052|smss.exe
proc|1504|csrss.exe
proc|1596|wininit.exe
proc|1604|csrss.exe
proc|1676|services.exe
proc|1716|winlogon.exe
proc|1724|LsaIso.exe
proc|1740|lsass.exe
… 12 of 184 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=list_hashed
proc|0|[System Process]||
proc|4|System||
proc|332|Secure System||
proc|376|Registry||
proc|1052|smss.exe|f87219d8e2b4a890dc81c52a089ebd9eac660d7ea7c3e0c13082e0c6a3137e3c|C:\Windows\System32\smss.exe
proc|1504|csrss.exe|a958083fd4982697973d1f4a05a8f51b1f5d551a558cfa0097cfb6867fdce3ba|C:\Windows\System32\csrss.exe
proc|1596|wininit.exe|e368636ad52479e832cf51902b520215a5326bc6e4151097a3bd668a02750bed|C:\Windows\System32\wininit.exe
proc|1604|csrss.exe|a958083fd4982697973d1f4a05a8f51b1f5d551a558cfa0097cfb6867fdce3ba|C:\Windows\System32\csrss.exe
proc|1676|services.exe|ea75ad4d7c72a25d7284311e33b8f31a89aa35a779e1ad9b2c81af4fde45af5b|C:\Windows\System32\services.exe
proc|1716|winlogon.exe|8d0719298efb3289c8df3987ff21933a56617a6c6bbbcee392e80b3b56816838|C:\Windows\System32\winlogon.exe
proc|1724|LsaIso.exe|324b4d8c93c46033c24c240cae5c325d4fd12aab2d6e528eb53d4cdd76ddb679|C:\Windows\System32\LsaIso.exe
proc|1740|lsass.exe|b112d00d1b4db2d49d971dbb04484917c673ed747f8811c7d257a81878c7be2a|C:\Windows\System32\lsass.exe
… 12 of 184 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=list_tree
proc|0|0|[System Process]||
proc|4|0|System||
proc|332|4|Secure System||
proc|376|4|Registry||
proc|1052|4|smss.exe|f87219d8e2b4a890dc81c52a089ebd9eac660d7ea7c3e0c13082e0c6a3137e3c|C:\Windows\System32\smss.exe
proc|1504|1496|csrss.exe|a958083fd4982697973d1f4a05a8f51b1f5d551a558cfa0097cfb6867fdce3ba|C:\Windows\System32\csrss.exe
proc|1596|1496|wininit.exe|e368636ad52479e832cf51902b520215a5326bc6e4151097a3bd668a02750bed|C:\Windows\System32\wininit.exe
proc|1604|1588|csrss.exe|a958083fd4982697973d1f4a05a8f51b1f5d551a558cfa0097cfb6867fdce3ba|C:\Windows\System32\csrss.exe
proc|1676|1596|services.exe|ea75ad4d7c72a25d7284311e33b8f31a89aa35a779e1ad9b2c81af4fde45af5b|C:\Windows\System32\services.exe
proc|1716|1588|winlogon.exe|8d0719298efb3289c8df3987ff21933a56617a6c6bbbcee392e80b3b56816838|C:\Windows\System32\winlogon.exe
proc|1724|1596|LsaIso.exe|324b4d8c93c46033c24c240cae5c325d4fd12aab2d6e528eb53d4cdd76ddb679|C:\Windows\System32\LsaIso.exe
proc|1740|1596|lsass.exe|b112d00d1b4db2d49d971dbb04484917c673ed747f8811c7d257a81878c7be2a|C:\Windows\System32\lsass.exe
… 12 of 184 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=query name=svchost.exe
found|true
proc|1936|svchost.exe
proc|1008|svchost.exe
proc|1500|svchost.exe
proc|2128|svchost.exe
proc|2136|svchost.exe
proc|2176|svchost.exe
proc|2192|svchost.exe
proc|2212|svchost.exe
proc|2232|svchost.exe
proc|2448|svchost.exe
proc|2456|svchost.exe
… 12 of 84 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-07 · euid 501 (jsmith) · leg-hash 9139daeb45d2

```
== action=list
proc|1|/sbin/launchd
proc|399|/usr/libexec/logd
proc|400|/usr/libexec/smd
proc|401|/usr/libexec/UserEventAgent
proc|403|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/Support/fseventsd
proc|404|/System/Library/PrivateFrameworks/MediaRemote.framework/Support/mediaremoted
proc|407|/usr/sbin/systemstats
proc|409|/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/Support/accessoryupdaterd
proc|410|/usr/libexec/uarpassetmanagerd
proc|411|/usr/libexec/configd
proc|412|/usr/libexec/endpointsecurityd
proc|413|/System/Library/CoreServices/powerd.bundle/powerd
… 12 of 817 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=list_hashed
proc|1|/sbin/launchd|7b636e967e77705d88aad9ad9ea9af627852d83686cd19ab4d94c6010cd67b09|/sbin/launchd
proc|399|/usr/libexec/logd|8723d187c209d5c40aea1ebb72eb8a77d4d50dc56a339e7c60984be24005fc76|/usr/libexec/logd
proc|400|/usr/libexec/smd|24ce0696b087f04087bb7a5a4eb4c0c05d9b1751267592e8c61fa6b25614173e|/usr/libexec/smd
proc|401|/usr/libexec/UserEventAgent|c07598cce87ff688aeb358aa36bf721357459743d9a3b26f83ef020bcf4c5c83|/usr/libexec/UserEventAgent
proc|403|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/Support/fseventsd|e2a35e8f8ac3af16ebc5efd97ef61796b67ee6ca8f58d6d8931c0180cf6b1db7|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/Support/fseventsd
proc|404|/System/Library/PrivateFrameworks/MediaRemote.framework/Support/mediaremoted|7da659f83dfcfd32e578a475fbadf5539114fd30c66686006b888e7ef76d1b50|/System/Library/PrivateFrameworks/MediaRemote.framework/Support/mediaremoted
proc|407|/usr/sbin/systemstats|d45e873be9e5516f8433f71cba4200ebfae063fe144ea8a35bc632bb720658d0|/usr/sbin/systemstats
proc|409|/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/Support/accessoryupdaterd|b78ced86ea4124b1f5b8106061e9f3d4e2c0b54a95d67fefd25b3ac5b5bd2c2a|/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/Support/accessoryupdaterd
proc|410|/usr/libexec/uarpassetmanagerd|d4adb14c3e59f036fab7b2ccea9ed0109b293369e250c0c66e299385544e7e2d|/usr/libexec/uarpassetmanagerd
proc|411|/usr/libexec/configd|35329b490f724f46bd1a5324c91d76af8416b498e772fe4ed8b0f99fa1760367|/usr/libexec/configd
proc|412|/usr/libexec/endpointsecurityd|3227a07deef4a6970046995557c93fc00e89e4ddc59427ee4d36e82d1daaa53a|/usr/libexec/endpointsecurityd
proc|413|/System/Library/CoreServices/powerd.bundle/powerd|a27da6756b7d513bace5890b0c1a7fd55a18827c8ea30a6bd1cd3b5c5761da72|/System/Library/CoreServices/powerd.bundle/powerd
… 12 of 817 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=list_tree
proc|1|0|/sbin/launchd|7b636e967e77705d88aad9ad9ea9af627852d83686cd19ab4d94c6010cd67b09|/sbin/launchd
proc|399|1|/usr/libexec/logd|8723d187c209d5c40aea1ebb72eb8a77d4d50dc56a339e7c60984be24005fc76|/usr/libexec/logd
proc|400|1|/usr/libexec/smd|24ce0696b087f04087bb7a5a4eb4c0c05d9b1751267592e8c61fa6b25614173e|/usr/libexec/smd
proc|401|1|/usr/libexec/UserEventAgent|c07598cce87ff688aeb358aa36bf721357459743d9a3b26f83ef020bcf4c5c83|/usr/libexec/UserEventAgent
proc|403|1|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/Support/fseventsd|e2a35e8f8ac3af16ebc5efd97ef61796b67ee6ca8f58d6d8931c0180cf6b1db7|/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/Support/fseventsd
proc|404|1|/System/Library/PrivateFrameworks/MediaRemote.framework/Support/mediaremoted|7da659f83dfcfd32e578a475fbadf5539114fd30c66686006b888e7ef76d1b50|/System/Library/PrivateFrameworks/MediaRemote.framework/Support/mediaremoted
proc|407|1|/usr/sbin/systemstats|d45e873be9e5516f8433f71cba4200ebfae063fe144ea8a35bc632bb720658d0|/usr/sbin/systemstats
proc|409|1|/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/Support/accessoryupdaterd|b78ced86ea4124b1f5b8106061e9f3d4e2c0b54a95d67fefd25b3ac5b5bd2c2a|/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/Support/accessoryupdaterd
proc|410|1|/usr/libexec/uarpassetmanagerd|d4adb14c3e59f036fab7b2ccea9ed0109b293369e250c0c66e299385544e7e2d|/usr/libexec/uarpassetmanagerd
proc|411|1|/usr/libexec/configd|35329b490f724f46bd1a5324c91d76af8416b498e772fe4ed8b0f99fa1760367|/usr/libexec/configd
proc|412|1|/usr/libexec/endpointsecurityd|3227a07deef4a6970046995557c93fc00e89e4ddc59427ee4d36e82d1daaa53a|/usr/libexec/endpointsecurityd
proc|413|1|/System/Library/CoreServices/powerd.bundle/powerd|a27da6756b7d513bace5890b0c1a7fd55a18827c8ea30a6bd1cd3b5c5761da72|/System/Library/CoreServices/powerd.bundle/powerd
… 12 of 818 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=query name=launchd
found|true
proc|1|/sbin/launchd
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) aarch64 · container · 2026-09-06 · euid 0 · leg-hash 9139daeb45d2

```
== action=list
proc|1|sh
proc|8|plugin-capture
[result_status] UNDECLARED / UNKNOWN

== action=list_hashed
proc|1|sh|367967c823a0c391e5049b15a67c6a0a629c88b9b6dcdca75ef13ac9d65334b1|/usr/bin/dash
proc|8|plugin-capture|e4afbc5e655b3942d6ee315b307eb4449358d82f0c86fe127bdd5312107cf889|/src/builddir/tools/plugin-capture/plugin-capture
[result_status] UNDECLARED / UNKNOWN

== action=list_tree
proc|1|0|sh|367967c823a0c391e5049b15a67c6a0a629c88b9b6dcdca75ef13ac9d65334b1|/usr/bin/dash
proc|8|1|plugin-capture|e4afbc5e655b3942d6ee315b307eb4449358d82f0c86fe127bdd5312107cf889|/src/builddir/tools/plugin-capture/plugin-capture
[result_status] UNDECLARED / UNKNOWN

== action=query name=sh
found|true
proc|1|sh
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Typed result status only for one Linux gap.** On Linux, `list_hashed` and `list_tree` set `CONSTRAINED`/`PARTIAL` (`processes:exe_unreadable`) when another user's `/proc/<pid>/exe` is unreadable; for an agent without `CAP_SYS_PTRACE` that is the steady state. Every other action and OS reports `UNDECLARED / UNKNOWN /` in every capture (Windows and macOS `list_hashed`/`list_tree` included), so an enumeration failure (a failed `CreateToolhelp32Snapshot` or `opendir("/proc")`) and "this host genuinely has zero processes" are indistinguishable on the wire, and on Windows and macOS a refused image-path read blanks a row's `path`/`sha256` without any status. Likewise `hidepid` hides processes rather than marking them: A pid whose `/proc/<pid>/status` cannot be opened (for example another user's process under `hidepid=1` or `2`) is omitted from the rows of every action. `hash_unavailable:pid_unverified` and `pid_exited` cover only a pid whose `/proc/<pid>/stat` could not be read while its `status` opened.
2. **`list_hashed`/`list_tree` have no privilege-model row.** `docs/agent-privilege-model.md:83` covers `processes.fetch`/`echo.process_tree` (needing `cap_sys_ptrace` on Linux to inspect non-child processes) — that is a different action id, not present in this plugin's descriptor, so it must not be read as documenting `list_hashed`/`list_tree`. Both were captured only as root/SYSTEM/unprivileged-but-same-user, so a capture as the production unprivileged account has not been taken, with `CAP_SYS_PTRACE` (the packaged unit, ADR-3009) or without it (where `readlink(/proc/<pid>/exe)` on another user's process would be denied); add the row when it is.
3. **512 MiB hash cap refuses, not truncates.** An image over the cap is never hashed as a truncated prefix. On Linux (`hash_fd_stable` on `/proc/<pid>/exe`, which also enforces a 30 s per-image deadline), on macOS (`hash_fd_stable` on the opened image) and on Windows it reads `hash_unavailable:too_large`. On Windows and macOS an empty hash on a real, resolved `path` means "refused" (a network, device or non-fixed-drive path) or "unreadable", and the row cannot say which. A helper that timed out or was not started is named (`hash_unavailable:timeout`, `hash_unavailable:skipped`) on every OS.
4. **Row fields are neutralised, and only a trailing backslash is folded.** Every action (`list`, `query`, `list_hashed`, `list_tree`) builds its rows in `processes_rows.hpp`: `|`, CR and LF in a name or path become a space and a trailing backslash becomes `/` (it would otherwise glue onto the next `|`). Interior backslashes are kept, so a Windows path stays readable (the same backslash rule as `procfetch`, `wmi`, `installed_apps`, `network_config` and `filesystem`; unlike them, `processes` folds a `|` to a space because its consumers split rows on a raw `|`).
5. **macOS name field is dual-shaped.** `list`/`list_hashed`/`list_tree` report the full resolved executable path as `name` when one was found, else the 16-byte-truncated `p_comm` (`processes_plugin.cpp:173-174`) — a consumer joining on `name` across OSes gets a path on macOS and a bare filename on Windows/Linux.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/processes/src/processes_plugin.cpp` · `agents/plugins/processes/src/processes_rows.hpp`
- Definitions: `content/definitions/processes.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: none found by name
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
