# processes

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Process listing — enumerate and query running processes |
| **Version** | 0.1.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.process.list, crossplatform.process.query, crossplatform.process.detail) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `detail` (definition `crossplatform.process.detail`) · `list` (definition `crossplatform.process.list`) · `list_hashed` · `list_tree` · `query` (definition `crossplatform.process.query`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

`list`, `list_hashed`, `list_tree` and `query` share one native, in-process enumerator (`enumerate_processes()`): `CreateToolhelp32Snapshot`/`Process32NextW` on Windows, an `/proc/<pid>/status` walk on Linux, and the agent-core `sysctl(KERN_PROC_ALL)` wrapper on macOS — no subprocess is ever spawned. `list` emits PID + name only. `query` filters that same list with the `name` filter of `list` (see *Filters*) and prefixes the rows with a `found|true`/`found|false` indicator, or answers `error|filter_unevaluated|name` when nothing matched and a process could not be judged; a missing `name` parameter is rejected before enumeration runs. When the OS gave no listing — the call that starts the enumeration failed (`os_error_<code>`: the errno, or the `GetLastError` of `CreateToolhelp32Snapshot`) or the enumeration held no process at all (`empty`; a real listing holds the agent itself) — each of the four answers the one row `error|not_listed|<cause>`, reports a typed status (see *Result status*) and returns 1; `query` writes `found|false` only over a listing. `list_hashed` additionally resolves each process's true on-disk executable path (`QueryFullProcessImageNameW` / `readlink(/proc/<pid>/exe)` / `proc_pidpath` — never argv[0], which is spoofable) and SHA-256-hashes the image, bounded to 512 MiB and cached within one action (Windows and macOS by the judged path text, Linux by the opened image's identity) so processes sharing one binary hash it once. On Linux only (Windows and macOS have no pid-reuse guard), a row is kept only when the process start time read before its name and the one read after its image was hashed agree; otherwise the path is empty and a real digest reads `hash_unavailable:pid_reused` (the pid belongs to another process), `hash_unavailable:pid_unverified` (the start time could not be read before the name, so a recycled pid cannot be told from the same process) or `hash_unavailable:pid_exited` (its `/proc/<pid>/stat` is unreadable). A `hash_unavailable:too_large` reading is converted the same way (it describes an image that may be another process's); only an empty hash or a `hash_unavailable:timeout` or `skipped` marker keeps its own reading. A process that replaces its image in place (`exec`) keeps its start time and is not detected. `list_tree` is `list_hashed` plus the parent PID, for server-side tree reconstruction. The plugin deliberately does NOT build the tree itself — it emits flat parent-PID edges and leaves reconstruction to the caller — and does not resolve or hash anything for `list`/`query`, keeping the cheap paths cheap.

`detail` does not use that enumerator. It makes two calls into agent-core, each on a bounded worker with a deadline (ADR-3008): `read_process_details` returns every process with its owner id, times, memory, I/O and state, and `read_account_names` returns the account names behind the owner ids of the rows that can still pass the filters. The plugin then judges the filters, joins each name to its row by owner id and writes one `process` row per match and one closing `summary` row (see *The `detail` answer*). It resolves no image path, hashes nothing and reads no command line.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[processes.execute]
  EX --> WIN[Windows leg<br/>CreateToolhelp32Snapshot<br/>+ QueryFullProcessImageNameW]
  EX --> MAC[macOS leg<br/>sysctl KERN_PROC_ALL<br/>+ proc_pidpath]
  EX --> LIN[Linux leg<br/>/proc enumeration<br/>+ readlink /proc/pid/exe]
  EX --> DET[detail, every OS<br/>agent-core bounded listing<br/>+ bounded name lookup]
  WIN & MAC & LIN & DET --> ROWS[rows, typed status where an answer is partial] --> RS[(ResponseStore)] --> API[REST /api/responses · /api/v1/dex/devices/id/live]
```

**Image hashing does not re-open path text.** On Linux `list_hashed`/`list_tree` hash through an open of `/proc/<pid>/exe` itself (the kernel's own reference to the running image, so a `(deleted)` image is hashed from its inode and the readlink text is never opened), with `O_NONBLOCK`, an `fstat` regular-file check, the 512 MiB cap, on a bounded helper (30 s per image, 120 s for all images; a stalled filesystem cannot hold a command-pool worker, though the helper itself can stay blocked; a hash that timed out reads `hash_unavailable:timeout`, and after two helpers are left behind in one dispatch (or the 120 s are used) each further row reads `hash_unavailable:skipped` (including a row whose image was already hashed earlier in the same action: no row is answered from a cache once the cap is reached), never an empty hash), cached for the action by the opened image's identity (device, inode, size, mtime, ctime). The image is read only from a filesystem whose stamp every write moves (ext2/3/4, xfs, btrfs, f2fs, zfs): on any other (overlayfs, tmpfs, FAT, ReFS, a network or FUSE filesystem) the row reads `hash_unavailable:unverifiable_filesystem` and nothing is read. A digest is given only when the size, modification time and change time after the read are those before it and the bytes read equal the size; otherwise the row reads `hash_unavailable:changed`, as does an image whose stamp has no sub-second part and was set less than 2 s ago. **Linux makes no network-mount judgement** (the `path` column shows the readlink text with the `(deleted)` marker stripped). On Windows and macOS an image path that is a UNC/device/non-fixed-drive path or on (or symlinked into) a listed network mount is not opened and reads as an empty `sha256` (the same bounded helper and markers apply), so a process a standard user launched from a share cannot make the agent authenticate to that share; the mount table is read once per action. On Windows the judged path is then opened with no reparse point followed and the image's stamp is taken from that handle before and after the read: an image over the 512 MiB cap reads `hash_unavailable:too_large`, and one whose stamp moved or whose bytes read differ from its size reads `hash_unavailable:changed`; no filesystem list applies on Windows. On macOS the judged path is then opened with no link followed at any hop and the opened file's filesystem is judged, and the descriptor is hashed by the rule the Linux leg uses: an image over the 512 MiB cap reads `hash_unavailable:too_large`, one whose size or stamp moved during the read reads `hash_unavailable:changed`, and one on a filesystem whose stamp does not move with every write (every filesystem but APFS) reads `hash_unavailable:unverifiable_filesystem` and nothing is read.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `detail` | ✅ supported · rung 1 · NtQuerySystemInformation + limited process and token queries + LookupAccountSidW | ✅ supported · rung 1 · libproc + getsid + getpwuid_r | ✅ supported · rung 1 · /proc/<pid>/stat, status, io and fd + getpwuid_r |
| `list` | ✅ supported · rung 1 · CreateToolhelp32Snapshot | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) | ✅ supported · rung 1 · /proc enumeration |
| `list_hashed` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256 | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256 | ✅ supported · rung 1 · /proc enumeration + readlink(/proc/<pid>/exe) + SHA-256 |
| `list_tree` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256 | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256 | ✅ supported · rung 1 · /proc enumeration + readlink(/proc/<pid>/exe) + SHA-256 |
| `query` | ✅ supported · rung 1 · CreateToolhelp32Snapshot | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) | ✅ supported · rung 1 · /proc enumeration |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`detail` / Windows** — owner_id is the token user's SID; real_uid and controlling_tty are unsupported; CONSTRAINED/PARTIAL when a process refuses a query: processes:detail:permission_denied
- **`detail` / macOS** — integrity_rid and elevated are unsupported; a non-root agent is refused fields of other users' processes: processes:detail:permission_denied; cpu_time_100ns is unsupported in a translated agent
- **`detail` / Linux** — arch, integrity_rid and elevated are unsupported; io and handles of another user's process need CAP_SYS_PTRACE; CONSTRAINED/PARTIAL when a field is refused: processes:detail:permission_denied
- **`list` / Windows** — CONSTRAINED/PARTIAL when the OS gave no listing: processes:not_listed:<cause>
- **`list` / macOS** — CONSTRAINED/PARTIAL when a name filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list` / Linux** — CONSTRAINED/PARTIAL when a name filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_hashed` / Windows** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_hashed` / macOS** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_hashed` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): processes:exe_unreadable; when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_tree` / Windows** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_tree` / macOS** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_tree` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): processes:exe_unreadable; when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`query` / Windows** — when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: processes:not_listed:<cause>
- **`query` / macOS** — when the name filter cannot be checked against a process: CONSTRAINED/PARTIAL beside a match, error|filter_unevaluated|name with none: processes:filter_unevaluated; when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: processes:not_listed:<cause>
- **`query` / Linux** — when the name filter cannot be checked against a process: CONSTRAINED/PARTIAL beside a match, error|filter_unevaluated|name with none: processes:filter_unevaluated; when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: processes:not_listed:<cause>
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442 — `docs/agent-privilege-model.md`) | **None** for `list`/`query` (`docs/agent-privilege-model.md`). `list_hashed`/`list_tree` open each process with `PROCESS_QUERY_LIMITED_INFORMATION` (`resolve_exe_path` in `processes_plugin.cpp`) — no explicit privilege-model row covers this pair; see Caveats. | 2026-09-07 on a local Windows host as `SYSTEM` | no typed status; the OS pseudo-processes (PID 0, 4, "Secure System", "Registry", "Memory Compression") return empty hash/path — 5 of 184 rows in the capture — because they cannot be opened by any account, not because of a permission refusal |
| macOS | agent daemon, root by default (`docs/agent-privilege-model.md`) — this capture ran unprivileged at euid 501 | **None** for `list`/`query` (`docs/agent-privilege-model.md`); `list_hashed`/`list_tree`'s `proc_pidpath` resolved every one of 817 processes in the unprivileged capture, including root-owned system daemons | 2026-09-07 on macOS 26.6.2, Apple silicon, unprivileged (euid 501, jsmith) | no typed status; PID 0 (`kernel_task`) is skipped by the enumerator itself (`enumerate_processes` in `processes_plugin.cpp`), so those four actions never emit it |
| Linux | agent daemon, dedicated unprivileged `yuzu` account by design (`docs/agent-privilege-model.md`) — this capture ran as container root (euid 0) | **None** for `list`/`query` (`docs/agent-privilege-model.md`); `readlink(/proc/<pid>/exe)` needs same-UID or `CAP_SYS_PTRACE`/root to resolve another user's process (the packaged Linux unit grants `CAP_SYS_PTRACE`, ADR-3009) — untested at the production unprivileged account | 2026-09-06, Debian 13 container, euid 0 | no typed status; both processes in the (2-process container) capture resolved cleanly under root — an unprivileged production capture has not been taken |

`detail` needs no grant to run. What the agent's account changes is how much of the answer is filled:

- **Linux.** `handles`, `io_read_bytes` and `io_write_bytes` of another account's process need `CAP_SYS_PTRACE` (the packaged unit grants it, ADR-3009). An agent without it gets `permission_denied` in those cells, so its unfiltered answer is `CONSTRAINED`/`PARTIAL` on any host that runs processes of more than one account. Under `hidepid=2` or above, without that capability, other accounts' processes are not listed at all and nothing is refused: the answer is shorter and cannot say so.
- **macOS.** An agent that is not root is refused fields of other accounts' processes (`permission_denied`), so its unfiltered answer is `CONSTRAINED`/`PARTIAL`. The shipped daemon runs as root.
- **Windows.** The reads ask for limited rights only and enable no privilege. A process that refuses them has `permission_denied` in its handle-backed cells, and the answer is `CONSTRAINED`/`PARTIAL`.

In short: an unprivileged agent's unfiltered `detail` answer is `CONSTRAINED` on most hosts. That is the answer working as intended; the summary row says which causes apply and how many rows they touch.

Account-name lookups go through the OS resolver (`getpwuid_r`, `LookupAccountSidW`), which on a directory-joined host can ask the directory service. Otherwise: no external binaries, no subprocesses, no network access — every leg is an in-process OS call.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.process.detail` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the process with this numeric identifier, e.g. 1936. |
| `crossplatform.process.detail` | `name` | string | no | - | maxLength 256 | Only processes whose name contains this text, compared without regard to ASCII case, e.g. "sshd". On Linux and macOS the kernel cuts a long name (on Linux to 15 bytes). A process whose name may have been cut, and ends with the start of this text ("systemd-resolve" for "resolved"), is left out and counted as unevaluated. Text that lies wholly after the cut is not matched. |
| `crossplatform.process.detail` | `user` | string | no | - | maxLength 512 | Only processes owned by this account: a decimal uid or an account name on Linux and macOS, a SID, DOMAIN\name or name on Windows. Names are compared exactly on Linux and macOS and without regard to ASCII case on Windows. An id is compared by its value. Under an account name, a process whose owner has no name is counted as unevaluated, so a host with owners that no account has reads partial. |
| `crossplatform.process.detail` | `min_age` | int64 | no | - | minimum 0 | Only processes that started at least this many seconds ago, e.g. 3600. |
| `crossplatform.process.list` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the process with this numeric identifier, e.g. 1936. Unset lists every process. |
| `crossplatform.process.list` | `name` | string | no | - | maxLength 256 | Only processes whose name contains this text, compared without regard to ASCII case, e.g. "svchost". Unset lists every process. On Linux and macOS the kernel cuts a long name (on Linux to 15 bytes). A process whose name may have been cut, and ends with the start of this text ("systemd-resolve" for "resolved"), is left out and makes the answer partial. Text that lies wholly after the cut is not matched. |
| `crossplatform.process.query` | `name` | string | yes | - | minLength 1 · maxLength 256 | Case-insensitive substring to match against process names, 1-256 characters, e.g. "svchost" or "launchd". All processes whose name contains this string are returned; an empty string is rejected by the plugin as a missing parameter. On Linux and macOS the kernel cuts a long name (on Linux to 15 bytes). A process whose name may have been cut, and ends with the start of this text ("systemd-resolve" for "systemd-resolved"), cannot be judged: beside a match the answer is partial, and with no match it is the one row error\|filter_unevaluated\|name. So on Linux a value longer than 15 bytes is answered that way while the process it names runs. Text that lies wholly after the cut is not matched. |
<!-- END GENERATED -->

`list_hashed` and `list_tree` have no definition YAML (no MCP/REST-discoverable parameter shape); the two server callers that use them dispatch them with an empty parameter object (see *Where the data goes*).

**Filters.** Every filter is optional, an empty value is unset, and several filters must all hold.

| Parameter | Taken by | A process matches when |
|---|---|---|
| `pid` | `list`, `list_hashed`, `list_tree`, `detail` | its pid equals the value |
| `name` | `list`, `list_hashed`, `list_tree`, `detail` (and `query`, where it is required) | its name contains the value, ignoring ASCII case |
| `path` | `list_hashed`, `list_tree` | its resolved image path contains the value, ignoring ASCII case |
| `sha256` | `list_hashed`, `list_tree` | its image digest equals the 64 hex digits, in either case |
| `user` | `detail` | Linux and macOS: a value that is a decimal uid equals its effective uid, compared as a number, and any other value equals its account name exactly. Windows: a value that is a SID equals its owner SID, compared by value, and any other value equals its `DOMAIN\name` or the part after the backslash, ignoring ASCII case |
| `min_age` | `detail` | it started at least this many whole seconds ago |

- A filter the action does not take is answered with the one row `error|filter_not_supported|<key>`, and a value that does not parse (`pid`, `min_age`, `sha256`) with `error|filter_invalid|<key>`. Nothing is enumerated and the action returns 1. The filters are the six parameters in the table. A parameter name the plugin does not know is ignored; only a known filter that the action does not take is refused.
- A process a set filter cannot be checked against is left out, never counted as a match or as a miss. `list`, `list_hashed` and `list_tree` then set `processes:filter_unevaluated`; `detail` counts it in the summary row's `filter_unevaluated`; `query` sets `processes:filter_unevaluated` beside a match, and with no match answers the one row `error|filter_unevaluated|name` and returns 1 instead of `found|false`. That is a process whose path, digest, owner or start time was not read, and also:
  - under `name`, on Linux and macOS, a process whose name may have been cut by the kernel and ends with the start of the value, since the value can then run on past the cut: `resolved` against the kept name `systemd-resolve`. One byte in common is enough, so on Linux `name=nginx` reads partial on a host that runs `systemd-timesyn`. A name may have been cut only at the length its source cuts at: 15 bytes on Linux; 16 for the name `list`, `list_hashed` and `list_tree` show on macOS for a process with no image path; 15, 16, 31 or 32 for the name `detail` reads on macOS. A name of 15 bytes or more that holds an escaped byte counts too, except in that macOS listing. Text that lies wholly after the cut is not in the kept name and is not matched.
  - under a `user` value that is an account name, a process whose owner id has no name, an id that no account has included: a lookup that could not reach its directory gives the same answer.
  - under `min_age`, a process whose start time is later than the agent's clock.
- On Linux a `path` or `sha256` filter on its own reads partial (`processes:filter_unevaluated`) wherever kernel threads are listed, because a kernel thread has no image. That is its steady state, not a fault.
- `list_hashed` and `list_tree` judge `pid` and `name` before they resolve an image path, and `path` before they hash, so those filters also cut the hashing work.

### Outputs

Pipe-delimited rows via `write_output()`, one line per process (or, for `query`, one `found|` line plus zero or more matching rows, or the one row `error|filter_unevaluated|name`). The four listing actions answer the one row `error|not_listed|<cause>` when the OS gave no listing. A field is never omitted for width — `list_hashed`/`list_tree` always carry the full field count, with an empty (not `-`) string where the executable path or hash could not be resolved. A process name (or path) containing `|`, CR, or LF has those bytes replaced with a space, and a trailing backslash is folded to `/` (it would otherwise glue onto the next `|`); other backslashes are kept. This applies to `list`, `query`, `list_hashed` and `list_tree` alike (`processes_rows.hpp`), so the pipe format can never desync.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.process.detail` — `row_kind|pid|ppid|name|owner_id|owner_name|owner_name_status|real_uid|start_unix_ms|age_seconds|state|cpu_time_100ns|resident_bytes|private_bytes|threads|handles|io_read_bytes|io_write_bytes|session_id|controlling_tty|integrity_rid|elevated|arch|start_token|list_verdict|list_causes|rows_read|rows_matched|rows_written|exited|torn|refused|unidentified|names_unread|filter_unevaluated`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `process` `summary` | Windows, Linux, macOS | `process` | Row shape discriminator (the wire row's leading tag). Values: process (one per process that passed the filters), summary (exactly one, always last, in an answer that was not refused). Both kinds have every column: a process row leaves the summary columns empty and the summary row leaves the process columns empty, so the summary row is a data row to column matchers, with empty process columns. |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | process rows: the process identifier. Values: integer; empty on the summary row. |
| `ppid` | string | - | Windows, Linux, macOS | `1` | process rows: the parent process identifier. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `name` | string | - | Windows, Linux, macOS | `sshd` | process rows: the process's short name (Linux: the kernel's comm, at most 15 bytes; macOS: the kernel's process name; Windows: the image file name); empty when the process could not be identified. Values: free text. |
| `owner_id` | string | - | Windows, Linux, macOS | `1000` | process rows: the id of the account the process runs as: the effective uid on Linux and macOS, the SID of the user of the process token on Windows. Values: a decimal uid or an S-1-... SID, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `owner_name` | string | - | Windows, Linux, macOS | `www-data` | process rows: the account name behind owner_id (Windows: DOMAIN\name); empty unless owner_name_status is ok. Values: free text. |
| `owner_name_status` | string | - | Windows, Linux, macOS | `ok` | process rows: why owner_name has or lacks a value. Values: ok, not_found (no account has the id), lookup_failed, oversized, invalid_id, not_attempted (no lookup was made: no owner id, past the id limit or past the time budget), or the cause of the name read when it did not complete: deadline_exceeded, call_in_progress, abandoned_call_pending. |
| `real_uid` | string | - | Linux, macOS | `1000` | process rows: the real uid; unsupported on Windows. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `start_unix_ms` | string | - | Windows, Linux, macOS | `1765900000000` | process rows: when the process started, in milliseconds since the Unix epoch. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `age_seconds` | string | - | Windows, Linux, macOS | `3600` | process rows: whole seconds from the start time to the moment the answer was built, 0 for a start time later than that. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `state` | string | - | Windows, Linux, macOS | `sleeping` | process rows: the scheduler state. Values: running, sleeping, uninterruptible, idle, stopped, traced, zombie, dead, unknown, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. Windows answers running, sleeping or stopped, from the states of the threads of the process. |
| `cpu_time_100ns` | string | - | Windows, Linux, macOS | `125000000` | process rows: user plus system CPU time so far, in 100 ns units; unsupported in a macOS agent running translated. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `resident_bytes` | string | - | Windows, Linux, macOS | `10485760` | process rows: resident memory in bytes (Windows: the working set). Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `private_bytes` | string | - | Windows, Linux, macOS | `4194304` | process rows: private memory in bytes (Linux: RssAnon; macOS: the physical footprint; Windows: private commit). Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `threads` | string | - | Windows, Linux, macOS | `4` | process rows: the number of threads. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `handles` | string | - | Windows, Linux, macOS | `32` | process rows: open descriptors on Linux and macOS, open handles on Windows. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `io_read_bytes` | string | - | Windows, Linux, macOS | `1048576` | process rows: bytes read (Linux: block I/O; macOS: disk I/O; Windows: every read transfer). Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `io_write_bytes` | string | - | Windows, Linux, macOS | `524288` | process rows: bytes written (Linux: block I/O; macOS: disk I/O; Windows: every write transfer). Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `session_id` | string | - | Windows, Linux, macOS | `1` | process rows: the session id (Linux and macOS: the POSIX session; Windows: the logon session number). Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `controlling_tty` | string | - | Linux, macOS | `34816` | process rows: the device number of the controlling terminal, 0 when there is none; unsupported on Windows. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `integrity_rid` | string | - | Windows | `8192` | process rows: the integrity level of the process token as its RID, e.g. 8192 medium, 12288 high; Windows only, unsupported elsewhere. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `elevated` | string | - | Windows | `false` | process rows: whether the process token is elevated; Windows only, unsupported elsewhere. Values: true, false, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `arch` | string | - | Windows, macOS | `arm64` | process rows: the architecture the process runs as; unsupported on Linux. Values: x86, x64, arm, arm64, unknown, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `start_token` | string | - | Windows, Linux, macOS | `133456789012345678` | process rows: an identity stamp for the process in platform-relative units; compare it only with another stamp of the same pid on the same device. Values: integer as text, or a cause token when not read: unsupported, permission_denied, resource_exhausted, exited, oversized, budget_exhausted, unreadable. |
| `list_verdict` | string | - | Windows, Linux, macOS | `complete` | summary row: whether the answer is whole. Values: complete, partial (see list_causes), not_listed (no process could be listed). Empty on process rows. |
| `list_causes` | string | - | Windows, Linux, macOS | `permission_denied` | summary row: why the answer is partial or not listed, comma-joined; empty when complete and on process rows. Values: row_cap, cut_time_budget, torn (a pid changed hands and has no row), byte_budget, filter_unevaluated, the cause of any field of a matched process that was not read (permission_denied, resource_exhausted, oversized, budget_exhausted, unreadable), unidentified, owner_names_capped, owner_names_cut_time_budget, owner_names_unread, owner_names:<cause>, and for not_listed os_error_<code>, empty, malformed, over_ceiling, exception, deadline_exceeded, call_in_progress, abandoned_call_pending. |
| `rows_read` | int64 | - | Windows, Linux, macOS | `612` | summary row: processes the listing returned, before filters. Values: integer; empty on process rows. |
| `rows_matched` | int64 | - | Windows, Linux, macOS | `3` | summary row: processes that passed every filter. Values: integer; empty on process rows. |
| `rows_written` | int64 | - | Windows, Linux, macOS | `3` | summary row: process rows written; less than rows_matched only when the byte budget stopped the answer. Values: integer; empty on process rows. |
| `exited` | int64 | - | Windows, Linux, macOS | `0` | summary row: listed pids that were gone when they were read. Values: integer; empty on process rows. |
| `torn` | int64 | - | Windows, Linux, macOS | `0` | summary row: pids that changed hands during the read and have no row. Values: integer; empty on process rows. |
| `refused` | int64 | - | Windows, Linux, macOS | `2` | summary row: matched processes with at least one field the OS refused. Values: integer; empty on process rows. |
| `unidentified` | int64 | - | Windows, Linux, macOS | `0` | summary row: matched processes whose identity could not be read: a pid and one cause. Values: integer; empty on process rows. |
| `names_unread` | int64 | - | Windows, Linux, macOS | `0` | summary row: processes whose owner name could not be read and that no filter ruled out. Values: integer; empty on process rows. |
| `filter_unevaluated` | int64 | - | Windows, Linux, macOS | `0` | summary row: processes a set filter could not be checked against; they have no row. Values: integer; empty on process rows. |

**`crossplatform.process.list` — `pid|name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The process's numeric identifier, as assigned by the OS kernel at process creation. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The process's short name (Windows: PROCESSENTRY32W.szExeFile, the image filename only, no path; Linux: /proc/<pid>/status Name:, kernel-truncated to 15 bytes; macOS: the resolved on-disk executable path when it starts with '/', else the 16-byte-truncated p_comm). '\|', CR and LF are replaced with a space and a trailing backslash with '/' before the row is emitted. Values: free text. |

**`crossplatform.process.query` — `found|pid|name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `found` | bool | - | Windows, Linux, macOS | `true` | One leading row: true if at least one process name contains the filter (case-insensitive substring), false if none does and every process could be judged. When none does and a process could not be judged, there is no found row: the answer is the one row error\|filter_unevaluated\|name and the command fails. When the OS gave no listing there is no found row either: the answer is the one row error\|not_listed\|<cause> and the command fails. Values: true, false. |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The matching process's numeric identifier. Absent (no row) when found=false. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The matching process's short name, same format and truncation rules as processes.list's name column. Absent (no row) when found=false. Values: free text. |
<!-- END GENERATED -->

**Empty-field convention.** `sha256`/`path` on `list_hashed`/`list_tree` are an empty string, never `-`, when the path can't be resolved (kernel/pseudo-process, access denied) or the hash is refused (Windows and macOS: the judged path is refused or does not open as a disk file; Linux: the descriptor hash of `/proc/<pid>/exe`). An image over the 512 MiB cap is refused outright rather than hashed as a truncated prefix, and reads `hash_unavailable:too_large` on Linux, macOS and Windows. On Linux an unprivileged agent also gets an empty hash for another user's process (the `/proc/<pid>/exe` open is denied). A hash that timed out or was not started reads `hash_unavailable:timeout` or `hash_unavailable:skipped` instead of an empty string, on Linux, macOS and Windows alike (every leg hashes on a bounded helper); a refused or unreadable image on Windows and macOS stays an empty hash. An image the leg opened and would not vouch for reads `hash_unavailable:changed` (Linux, macOS and Windows) or `hash_unavailable:unverifiable_filesystem` (Linux and macOS). A `query` answer of `found|false` has no `proc|` lines: no listed name contains the value, and every listed process could be judged against it. When none matched and a process could not be judged, there is no `found|` line; the answer is `error|filter_unevaluated|name`.

### The `detail` answer

Every row has the same 35 fields (the columns of `crossplatform.process.detail` above). A `process` row leaves the summary columns empty; the answer's last row is its one `summary` row, which leaves the process columns empty.

**What each OS fills.** A column not named here is filled on all three.

| Column | Linux | macOS | Windows |
|---|---|---|---|
| `owner_id` | effective uid | effective uid | SID of the process token's user |
| `owner_name` | from `getpwuid_r` | from `getpwuid_r` | from `LookupAccountSidW`, as `DOMAIN\name` |
| `real_uid` | yes | yes | `unsupported` |
| `state` | scheduler state | scheduler state | `running`, `sleeping` or `stopped`, from the process's threads |
| `cpu_time_100ns` | yes | yes; `unsupported` in an agent running translated | yes |
| `resident_bytes` | yes; while the first thread is a zombie and others run, read through a thread that still runs; `unsupported` if the first thread exits during the read or no thread answers | yes | working set |
| `private_bytes` | `RssAnon`; as above | physical footprint | private commit |
| `handles` | open descriptors; as above | open descriptors | open handles |
| `io_read_bytes`, `io_write_bytes` | block I/O from `/proc/<pid>/io`; `unsupported` on a kernel without task I/O accounting | disk I/O | every read or write transfer |
| `session_id` | POSIX session | POSIX session; none for pid 0 | logon session number |
| `controlling_tty` | yes | yes | `unsupported` |
| `integrity_rid`, `elevated` | `unsupported` | `unsupported` | yes |
| `arch` | `unsupported` | yes | yes |

`name` is the kernel's process name (Linux: at most 15 bytes) or, on Windows, the image file name. It is not the executable path that `list` prints as `name` on macOS.

**Cells without a value.** A numeric or closed column that was not read holds one cause token, never `0` and never an empty cell:

| Token | Meaning |
|---|---|
| `unsupported` | this OS or this build has no source for the field |
| `permission_denied` | the OS refused the agent's account |
| `resource_exhausted` | the agent or the host had no descriptor or memory left for the read |
| `exited` | the process exited while its row was being read |
| `oversized` | the source was over its size bound |
| `budget_exhausted` | the read's own budget ran out before the field |
| `unreadable` | the read failed for any other reason |

`name` and `owner_name` are free text and hold no token. `owner_name_status` says why a name is or is not there: `ok`, `not_found` (no account has the id), `lookup_failed`, `oversized`, `invalid_id`, `not_attempted` (no owner id, past the id limit or past the time budget), or the name read's own cause when it did not complete (`deadline_exceeded`, `call_in_progress`, `abandoned_call_pending`).

**The summary row.** `list_verdict` is `complete`, `partial` or `not_listed`, and `list_causes` is the comma-joined reasons:

| Cause | Meaning |
|---|---|
| `row_cap` | the listing stopped at its row cap; the rows are the first of them |
| `cut_time_budget` | the listing stopped at its time budget; the rows are those read before that |
| `byte_budget` | the process rows stopped at the answer's byte cap (`rows_written` is below `rows_matched`) |
| `filter_unevaluated` | a set filter could not be checked against some processes; they have no row |
| `torn` | a pid changed hands while its row was read; it has no row, and the summary column `torn` counts it |
| `permission_denied`, `resource_exhausted`, `oversized`, `budget_exhausted`, `unreadable` | at least one field of a matched process holds this token (see the table above) |
| `unidentified` | at least one matched row is a pid and a cause: its identity could not be read. On Linux this includes a process that took a new name while its row was read, as an `exec` does; a kernel thread keeps its row |
| `owner_names_capped`, `owner_names_cut_time_budget`, `owner_names_unread` | at least one owner name was not looked up (id limit), not reached (time budget) or failed to resolve |
| `owner_names:<cause>` | the whole name read did not complete |
| `os_error_<code>`, `empty`, `malformed`, `over_ceiling`, `exception`, `deadline_exceeded`, `call_in_progress`, `abandoned_call_pending` | with `not_listed`: no process was listed, for this reason. The answer is the summary row alone |

An owner id that no account has (`not_found`) is a complete answer, not a cause, except under a `user` filter that is an account name, where the process counts in `filter_unevaluated`.

When every answer from a device carries `owner_names:abandoned_call_pending`, a name lookup is stuck in the host's directory service. Owner names return when that lookup does, or after the agent service is restarted.

**Limits.** The listing holds at most 16,384 processes and has 10 seconds; the name lookup covers at most 1,024 distinct owner ids and has 5 seconds. Each read stops taking new work after three quarters of its deadline. A `detail` answer is at most 8 MiB per agent, so scope a fleet-wide dispatch with a filter; process rows stop at the first one that does not fit and the summary row is always written.

### Result status

The plugin declares a typed status in four cases: on every OS, `list`, `list_hashed`, `list_tree` and `query` when the OS gave no listing (the answer is `error|not_listed|<cause>` and the command returns 1); on Linux, `list_hashed` and `list_tree` when the agent could not read another user's `/proc` entries (WP13 UP14); `list`, `list_hashed`, `list_tree` and a `query` that found a match, when a set filter could not be checked against a process; and on every OS, `detail` when its answer is not whole. Otherwise the agent records `UNDECLARED`.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNDECLARED` (default) | UNKNOWN | (empty) | `list`, `query`, `list_hashed` and `list_tree` with none of the cases below (a `query` that answered `error\|filter_unevaluated\|name` carries its failure in that row and its return code); a `detail` answer whose summary row says `complete`. |
| `CONSTRAINED` | PARTIAL | `processes:exe_unreadable` | `list_hashed` and `list_tree` readlink of `/proc/<pid>/exe` was refused (EACCES/EPERM) for at least one process, so its `path` and `sha256` are empty. Rows are still emitted (a kernel thread also renders with an empty path), so the status, not the rows, says the list is incomplete. The packaged Linux unit grants `CAP_SYS_PTRACE` (ADR-3009); this is the expected answer of an agent without it (a dev launch, a container, a unit with it opted out; the dev installer grants none). **Linux only:** a refused read on macOS or Windows can still blank a row while the status stays `OK`, and other `/proc` readers are not tallied; treat `OK` there as not proof of completeness (tracked in #8165). |
| `CONSTRAINED` | PARTIAL | `processes:filter_unevaluated` | `list`, `list_hashed`, `list_tree` or a `query` that found a match left out at least one process a set filter could not be checked against: a path or digest that was not read or, on Linux and macOS, a name the kernel may have cut. |
| `CONSTRAINED` | PARTIAL | `processes:exe_unreadable,filter_unevaluated` | Both rows above in one run (Linux). |
| `CONSTRAINED` | PARTIAL | `processes:not_listed:<cause>` | `list`, `list_hashed`, `list_tree` or `query` over a listing the OS did not give. The cause is `os_error_<code>` (the call that starts the enumeration failed; the code is its errno, or its `GetLastError` on Windows) or `empty` (the enumeration held no process). The one answer row is `error\|not_listed\|<cause>`, the command returns 1, and `query` writes no `found` row. |
| `CONSTRAINED` | PARTIAL | `processes:detail:<list_causes>` | A `detail` answer whose summary row says `partial` or `not_listed`; the suffix is that row's `list_causes`. |

### Where the data goes

- **Instruction result (`list`/`query`).** Dispatched via `execute_instruction`/`/api/instructions/{id}/execute`, rows land in the ResponseStore (90-day default retention, `server/core/src/response_store.hpp:152`), queryable at `/api/responses/{id}`. The `list` and `query` definitions set `partialWhenConstrained`: in a result set built with a column matcher, a device whose answer was partial and held no matching row is recorded as failed (`agents_failed`), not as a device that does not run the process. A `query` that answered `error|filter_unevaluated|name` is recorded as failed too, and so is any of the four that answered `error|not_listed|<cause>`.
- **Device "Get live info" (`list_hashed`/`list_tree`).** `POST /api/v1/dex/devices/{id}/live?kind=processes` dispatches `list_hashed` synchronously (the `processes` row of the kind table in `server/core/src/live_model.cpp`, resolved by `resolve_rest_kind`); `kind=process_tree` (and the MCP tool `get_device_live` with that kind) dispatches `list_tree` the same way and, on Windows and macOS only, a second command `network_diag/connections` joined by pid (on Linux the connections carry a socket inode, so the second command is not sent and the answer says `connections_omitted`); the dashboard's Processes card dispatches `list_tree` plus `network_diag/connections` on every OS (the `process_tree` row, resolved by `resolve_dashboard_kind`, dispatched by the live run route in `server/core/src/device_routes.cpp`). All are usage-class behavioral-PII reads, audited under their own verbs (`device.live.processes`, `device.live.process_tree`). The order depends on the surface. The REST route (`kind=processes` or `kind=process_tree`) and the MCP tool `get_device_live` write the `requested` row *before* dispatch and fail closed: REST answers a 503 `Sec-Audit-Failed` and MCP a retryable error, and the command is not sent if the audit row can't persist. The dashboard's Processes card audits *after* dispatch: it sets `Sec-Audit-Failed` on a failed audit write but still renders the result.
- **Instruction result (`detail`).** The same ResponseStore path as `list`. The server splits a `processes` row into its first field and the rest, so the results table and its facet filters hold a detail row as its row kind plus one cell with the other 34 fields. Result-set column matchers split on every unescaped `|`, because `row_kind` is declared `discriminator: true`, and read every declared column; the summary row is a data row to them, with empty process columns. The definition sets `partialWhenConstrained`: a device whose answer was partial or not listed and held no matching row is recorded as failed (`agents_failed`), not as a device that does not run the process. An agent without privilege answers partial on most hosts, so it reads failed in such a set unless a row of its answer matched.
- **Data classification of `detail`.** `owner_id` (a uid or a SID), `real_uid`, `owner_name` and `elevated` are personal data: they say which person or account runs what on the device. They are ordinary rows of an `Inventory` action and are not in the Forensics read tier. `detail` is on by default on every OS; the plugin-config kill switch scoped to `processes.detail` turns this one action off.
- **Not consumed by** daily-sync inventory, Echo, or metrics. Nothing runs on a schedule.
- **Sensitivity.** `name` rows name installed applications on the host (process/executable names — an installed-software inventory by another route, e.g. `Code Helper (Plugin)`, `svchost.exe`); `list_hashed`/`list_tree`'s `path` frequently embeds the owning account's home directory on macOS/Linux (e.g. `/Users/jsmith/.vscode/extensions/...` in the macOS sample), identifying a specific person, while `sha256` alone identifies neither a device nor a person.
- **Siblings:** `procfetch` (the scheduled fleet-wide hash collector, SHA-1, distinct from this plugin's on-demand SHA-256).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("crossplatform.process.list")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}` (list/query), `POST /api/v1/dex/devices/{id}/live?kind=processes` or the MCP tool `get_device_live` with `kind` `processes` (list_hashed via the live-read surface) or `process_tree` (list_tree plus the connections join).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Microsoft Windows NT 10.0.26200.0 x64 · bare-metal · 2026-09-07 · SYSTEM; the detail block: Windows 10.0.26300 x86_64, bare-metal, 2026-12-17, interactive user (elevated), filtered to a process of a well-known system account, so it holds no personal name or id · leg-hash 85509cd48634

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

== action=detail name=winlogon.exe
process|9400|7204|winlogon.exe|S-1-5-18|NT AUTHORITY\SYSTEM|ok|unsupported|1796980802822|528464|sleeping|11875000|15265792|2703360|4|279|20480|0|2|unsupported|16384|true|x64|134414544028220911|||||||||||
summary||||||||||||||||||||||||complete||226|1|1|0|0|0|0|0|0
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-07 · euid 501 (jsmith); the detail block: macOS 27.2.1 arm64, bare-metal, 2026-12-17, non-root, with the uid and account name replaced by placeholders · leg-hash 85509cd48634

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

== action=detail pid=3828
process|3828|3813|plugin-capture|1000|jsmith|ok|1000|1797508592971|0|running|2654735|41664512|13435432|2|3|34177024|0|3800|0|unsupported|unsupported|arm64|43341415393751|||||||||||
summary||||||||||||||||||||||||complete||874|1|1|0|0|0|0|0|0
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) aarch64 · container · 2026-09-06 · euid 0; the detail block: Ubuntu 26.04.1 LTS x86_64, vm, 2026-12-17, euid 0, with uids, account names, start times and start tokens replaced by placeholders · leg-hash 85509cd48634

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

== action=detail
process|1|0|sh|<uid>|<account>|ok|<uid>|<start-ms>|0|sleeping|0|1937408|106496|1|6|0|0|0|34816|unsupported|unsupported|unsupported|<start-token>|||||||||||
process|2|1|sleep|<uid>|<account>|ok|<uid>|<start-ms>|0|sleeping|0|8208384|1294336|1|6|0|0|0|34816|unsupported|unsupported|unsupported|<start-token>|||||||||||
process|3|1|plugin-capture|<uid>|<account>|ok|<uid>|<start-ms>|0|sleeping|400000|66273280|3608576|2|9|7843840|0|0|34816|unsupported|unsupported|unsupported|<start-token>|||||||||||
summary||||||||||||||||||||||||complete||3|3|3|0|0|0|0|0|0
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **A listing that stops part-way, or hides processes, reads complete.** `list`, `query`, `list_hashed` and `list_tree` answer `error|not_listed|<cause>` only when the call that starts the enumeration fails or the enumeration holds no process. A walk that stops part-way (a `Process32NextW` or `readdir` failure) reads as a complete listing, and a first `Process32FirstW` failure answers `empty` without its `GetLastError` code. On Linux, `list_hashed` and `list_tree` set `CONSTRAINED`/`PARTIAL` (`processes:exe_unreadable`) when another user's `/proc/<pid>/exe` is unreadable; for an agent without `CAP_SYS_PTRACE` that is the steady state. On Windows and macOS a refused image-path read blanks a row's `path`/`sha256` without any status. `hidepid` hides processes rather than marking them: a pid whose `/proc/<pid>/status` cannot be opened (for example another user's process under `hidepid=1` or `2`) is omitted from the rows of every action. `hash_unavailable:pid_unverified` and `pid_exited` cover only a pid whose `/proc/<pid>/stat` could not be read while its `status` opened. A `detail` listing is short in the same way: under `hidepid=2` or above without `CAP_SYS_PTRACE` nothing is refused, so `list_verdict` can read `complete` over the agent's own processes only. Look for `hidepid=` on the `/proc` line of `/proc/self/mountinfo`.
2. **`list_hashed`/`list_tree` have no privilege-model row.** `docs/agent-privilege-model.md:83` covers `processes.fetch`/`echo.process_tree` (needing `cap_sys_ptrace` on Linux to inspect non-child processes) — that is a different action id, not present in this plugin's descriptor, so it must not be read as documenting `list_hashed`/`list_tree`. Both were captured only as root/SYSTEM/unprivileged-but-same-user, so a capture as the production unprivileged account has not been taken, with `CAP_SYS_PTRACE` (the packaged unit, ADR-3009) or without it (where `readlink(/proc/<pid>/exe)` on another user's process would be denied); add the row when it is.
3. **512 MiB hash cap refuses, not truncates.** An image over the cap is never hashed as a truncated prefix. On Linux (`hash_fd_stable` on `/proc/<pid>/exe`, which also enforces a 30 s per-image deadline), on macOS (`hash_fd_stable` on the opened image) and on Windows it reads `hash_unavailable:too_large`. On Windows and macOS an empty hash on a real, resolved `path` means "refused" (a network, device or non-fixed-drive path) or "unreadable", and the row cannot say which. A helper that timed out or was not started is named (`hash_unavailable:timeout`, `hash_unavailable:skipped`) on every OS.
4. **Row fields are neutralised, and only a trailing backslash is folded.** Every action (`list`, `query`, `list_hashed`, `list_tree`) builds its rows in `processes_rows.hpp`: `|`, CR and LF in a name or path become a space and a trailing backslash becomes `/` (it would otherwise glue onto the next `|`). Interior backslashes are kept, so a Windows path stays readable (the same backslash rule as `procfetch`, `wmi`, `installed_apps`, `network_config` and `filesystem`; unlike them, `processes` folds a `|` to a space because its consumers split rows on a raw `|`).
5. **macOS name field is dual-shaped.** `list`/`list_hashed`/`list_tree` report the full resolved executable path as `name` when one was found, else the 16-byte-truncated `p_comm` (`enumerate_processes` in `processes_plugin.cpp`) — a consumer joining on `name` across OSes gets a path on macOS and a bare filename on Windows/Linux. `detail` reports the kernel's process name on every row, so its `name` filter and `list`'s can select different processes on macOS.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/processes/src/processes_detail_answer.hpp` · `agents/plugins/processes/src/processes_detail_rows.hpp` · `agents/plugins/processes/src/processes_filters.hpp` · `agents/plugins/processes/src/processes_plugin.cpp` · `agents/plugins/processes/src/processes_rows.hpp`
- Definitions: `content/definitions/processes.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: `tests/test_processes_definition.py` · `tests/unit/test_processes_detail_answer.cpp` · `tests/unit/test_processes_detail_rows.cpp` · `tests/unit/test_processes_filters.cpp` · `tests/unit/test_processes_local_dispatcher.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/2026-12-16-processes-detail-and-filters.added.md` · `changelog.d/2026-12-16-processes-filter-refusals.changed.md` · `changelog.d/2026-12-17-processes-list-cut-names.changed.md` · `changelog.d/2026-12-17-processes-query-cut-names.fixed.md` · `changelog.d/2026-12-20-processes-failed-listing.fixed.md`
<!-- END GENERATED -->
