# processes

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Process listing — enumerate and query running processes; inspect one process |
| **Version** | 0.1.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.process_introspect.inspect, crossplatform.process.list, crossplatform.process.query, crossplatform.process.detail, crossplatform.process.list_hashed, crossplatform.process.list_tree, crossplatform.process.open_files) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `detail` (definition `crossplatform.process.detail`) · `inspect` (definition `crossplatform.process_introspect.inspect`) · `list` (definition `crossplatform.process.list`) · `list_hashed` (definition `crossplatform.process.list_hashed`) · `list_tree` (definition `crossplatform.process.list_tree`) · `open_files` (definition `crossplatform.process.open_files`) · `query` (definition `crossplatform.process.query`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

`list`, `list_hashed`, `list_tree` and `query` share one native, in-process enumerator (`enumerate_processes()`): `CreateToolhelp32Snapshot`/`Process32NextW` on Windows, an `/proc/<pid>/status` walk on Linux, and the agent-core `sysctl(KERN_PROC_ALL)` wrapper on macOS — no subprocess is ever spawned. `list` emits PID + name only. `query` filters that same list with the `name` filter of `list` (see *Filters*) and prefixes the rows with a `found|true`/`found|false` indicator, or answers `error|filter_unevaluated|name` when nothing matched and a process could not be judged; a missing `name` parameter is rejected before enumeration runs. When the OS gave no listing — the call that starts the enumeration failed (`os_error_<code>`: the errno, or the `GetLastError` of `CreateToolhelp32Snapshot`) or the enumeration held no process at all (`empty`; a real listing holds the agent itself) — each of the four answers the one row `error|not_listed|<cause>`, reports a typed status (see *Result status*) and returns 1; `query` writes `found|false` only over a listing. `list_hashed` additionally resolves each process's true on-disk executable path (`QueryFullProcessImageNameW` / `readlink(/proc/<pid>/exe)` / `proc_pidpath` — never argv[0], which is spoofable) and SHA-256-hashes the image, bounded to 512 MiB and cached within one action (Windows and macOS by the judged path text, Linux by the opened image's identity) so processes sharing one binary hash it once. On Linux only (Windows and macOS have no pid-reuse guard), a row is kept only when the process start time read before its name and the one read after its image was hashed agree; otherwise the path is empty and a real digest reads `hash_unavailable:pid_reused` (the pid belongs to another process), `hash_unavailable:pid_unverified` (the start time could not be read before the name, so a recycled pid cannot be told from the same process) or `hash_unavailable:pid_exited` (its `/proc/<pid>/stat` is unreadable). A `hash_unavailable:too_large` reading is converted the same way (it describes an image that may be another process's); only an empty hash or a `hash_unavailable:timeout` or `skipped` marker keeps its own reading. A process that replaces its image in place (`exec`) keeps its start time and is not detected. `list_tree` is `list_hashed` plus the parent PID, for server-side tree reconstruction. The plugin deliberately does NOT build the tree itself — it emits flat parent-PID edges and leaves reconstruction to the caller — and hashes nothing for `list`/`query`, keeping the cheap paths cheap. Their one image read belongs to the `name` filter (see *Filters*): on Linux, when a `name` filter is set and a process's kept name may have been cut and does not hold the value, that process's image path is resolved once to read its whole name; the path is judged and never returned. On macOS the listed name is the image path wherever the enumeration could read it.

`detail` does not use that enumerator. It makes two calls into agent-core, each on a bounded worker with a deadline (ADR-3008): `read_process_details` returns every process with its owner id, times, memory, I/O and state, and `read_account_names` returns the account names behind the owner ids of the rows that can still pass the filters. The plugin then judges the filters, joins each name to its row by owner id and writes one `process` row per match and one closing `summary` row (see *The `detail` answer*). It hashes nothing and reads no command line. It reads an image path only under a `name` filter, to name a process whose name may have been cut (Linux and macOS); on macOS that read is agent-core's `read_process_image_path`, followed by a second `read_process_details` of the one pid that checks the start time.

`open_files` also does not use that enumerator. It makes one call into agent-core's bounded descriptor read (`read_open_descriptors`, ADR-3012), for the one process named by `pid` or for every process, and then one call into its bounded descriptor hash (`hash_open_descriptor`) for each row of a regular file that passed the filters judged before hashing (ADR-3008). The plugin itself opens no process, descriptor or file. On Windows it first reads the volume names (`read_volume_names`, which opens no volume) so that a path that the OS names under `\Device\HarddiskVolumeN` is shown under its drive letter. One time budget, the one the image hashes of `list_hashed` share, covers the listing, the volume names and every hash. A hash has no deadline of its own: it asks for the largest file the time left covers, by the rule agent-core's constants set, and passes the deadline that rule gives that limit, so no hash starts once the time left is no more than that rule's base. The plugin writes one `descriptor` row per match and one closing `summary` row (see *The `open_files` answer*). One digest cache, scoped to this action by a token that agent-core allocates, serves the files that several descriptors name.

With `kind=mapped` the same action answers with the files processes have mapped as code (the executable and the libraries loaded into it) instead of their descriptors. It makes one call into agent-core's bounded mapped-file read (`read_mapped_files`) in place of the descriptor read, and hashes each row through `hash_mapped_file`, which takes the listed path and identity and no process. The rows come from `/proc/<pid>/maps` on Linux, from libproc's region records on macOS and from `VirtualQueryEx` with `GetMappedFileNameW` on Windows; the memory of the process is not read. There is one row per distinct file per process and no address. A call without `kind=mapped` returns no mapped row.

`inspect` answers one question about one process: its security posture on one axis. It does not use that enumerator. A request names a numeric `pid` and one closed-enum `facet`, and the answer holds validated numbers, masks and fixed tokens only; the process name, command line, environment, memory, open files and sockets are not read. The leg of each OS is described in *The `inspect` answer*.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Inventory.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[processes.execute]
  EX --> WIN[Windows leg<br/>CreateToolhelp32Snapshot<br/>+ QueryFullProcessImageNameW]
  EX --> MAC[macOS leg<br/>sysctl KERN_PROC_ALL<br/>+ proc_pidpath]
  EX --> LIN[Linux leg<br/>/proc enumeration<br/>+ readlink /proc/pid/exe]
  EX --> DET[detail, every OS<br/>agent-core bounded listing<br/>+ bounded name lookup]
  EX --> OPN[open_files, every OS<br/>agent-core bounded descriptor or<br/>mapped-file listing + bounded hash]
  EX --> INS[inspect, one pid and one facet<br/>/proc, libproc or one<br/>limited-rights process handle]
  WIN & MAC & LIN & DET & OPN & INS --> ROWS[rows, typed status where an answer is partial] --> RS[(ResponseStore)] --> API[REST /api/responses · /api/v1/dex/devices/id/live]
```

**Image hashing does not re-open path text.** On Linux `list_hashed`/`list_tree` hash through an open of `/proc/<pid>/exe` itself (the kernel's own reference to the running image, so a `(deleted)` image is hashed from its inode and the readlink text is never opened), with `O_NONBLOCK`, an `fstat` regular-file check, the 512 MiB cap, on a bounded helper (30 s per image, 120 s for all images; a stalled filesystem cannot hold a command-pool worker, though the helper itself can stay blocked; a hash that timed out reads `hash_unavailable:timeout`, and after two helpers are left behind in one dispatch (or the 120 s are used) each further row reads `hash_unavailable:skipped` (including a row whose image was already hashed earlier in the same action: no row is answered from a cache once the cap is reached), never an empty hash), cached for the action by the opened image's identity (device, inode, size, mtime, ctime). The image is read only from a filesystem whose stamp every write moves (ext2/3/4, xfs, btrfs, f2fs, zfs): on any other (overlayfs, tmpfs, FAT, ReFS, a network or FUSE filesystem) the row reads `hash_unavailable:unverifiable_filesystem` and nothing is read. A digest is given only when the size, modification time and change time after the read are those before it and the bytes read equal the size; otherwise the row reads `hash_unavailable:changed`, as does an image whose stamp has no sub-second part and was set less than 2 s ago. **Linux makes no network-mount judgement** (the `path` column shows the readlink text with the `(deleted)` marker stripped). On Windows and macOS an image path that is a UNC/device/non-fixed-drive path or on (or symlinked into) a listed network mount is not opened and reads as an empty `sha256` (the same bounded helper and markers apply), so a process a standard user launched from a share cannot make the agent authenticate to that share; the mount table is read once per action. On Windows the judged path is then opened with no reparse point followed and the image's stamp is taken from that handle before and after the read: an image over the 512 MiB cap reads `hash_unavailable:too_large`, and one whose stamp moved or whose bytes read differ from its size reads `hash_unavailable:changed`; no filesystem list applies on Windows. On macOS the judged path is then opened with no link followed at any hop and the opened file's filesystem is judged, and the descriptor is hashed by the rule the Linux leg uses: an image over the 512 MiB cap reads `hash_unavailable:too_large`, one whose size or stamp moved during the read reads `hash_unavailable:changed`, and one on a filesystem whose stamp does not move with every write (every filesystem but APFS) reads `hash_unavailable:unverifiable_filesystem` and nothing is read.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `detail` | ✅ supported · rung 1 · NtQuerySystemInformation + limited process and token queries + LookupAccountSidW | ✅ supported · rung 1 · libproc + getsid + getpwuid_r | ✅ supported · rung 1 · /proc/<pid>/stat, status, io and fd + getpwuid_r |
| `inspect` | 🟡 constrained · rung 1 · OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE only, then GetProcessId, WaitForSingleObject, GetProcessTimes, GetPriorityClass and GetProcessAffinityMask on that one handle, in agent-core's bounded worker | 🟡 constrained · rung 1 · libproc proc_pidinfo(PROC_PIDTBSDINFO) and proc_pid_rusage(RUSAGE_INFO_V0), and the kern.bootsessionuuid sysctl; no task port | 🟡 constrained · rung 1 · bounded reads of /proc/<pid>/{stat,status,limits,oom_score,oom_score_adj} through one directory descriptor opened once per dispatch |
| `list` | ✅ supported · rung 1 · CreateToolhelp32Snapshot | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) | ✅ supported · rung 1 · /proc enumeration |
| `list_hashed` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256 | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256 | ✅ supported · rung 1 · /proc enumeration + readlink(/proc/<pid>/exe) + SHA-256 |
| `list_tree` | ✅ supported · rung 1 · CreateToolhelp32Snapshot + QueryFullProcessImageNameW + SHA-256 | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) + proc_pidpath + SHA-256 | ✅ supported · rung 1 · /proc enumeration + readlink(/proc/<pid>/exe) + SHA-256 |
| `open_files` | ✅ supported · rung 1 · the handle snapshot (File-object handles only) and the volume names through agent core's bounded reads + the bounded descriptor hash; kind=mapped opens each process with PROCESS_QUERY_LIMITED_INFORMATION, names its image mappings (VirtualQueryEx, GetMappedFileNameW) and opens each file by that name for its attributes | ✅ supported · rung 1 · libproc through agent core's bounded descriptor read + the bounded descriptor hash; kind=mapped walks each process's regions with proc_pidinfo(PROC_PIDREGIONPATHINFO) | ✅ supported · rung 1 · /proc/<pid>/fd and /proc/net tables through agent core's bounded descriptor read + the bounded descriptor hash; kind=mapped reads /proc/<pid>/maps and hashes each file by its path while it is still that file |
| `query` | ✅ supported · rung 1 · CreateToolhelp32Snapshot | ✅ supported · rung 1 · sysctl(KERN_PROC_ALL) | ✅ supported · rung 1 · /proc enumeration |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`detail` / Windows** — owner_id is the token user's SID; real_uid and controlling_tty are unsupported; CONSTRAINED/PARTIAL when a process refuses a query: processes:detail:permission_denied
- **`detail` / macOS** — integrity_rid and elevated are unsupported; a non-root agent is refused fields of other users' processes: processes:detail:permission_denied; cpu_time_100ns is unsupported in a translated agent
- **`detail` / Linux** — arch, integrity_rid and elevated are unsupported; io and handles of another user's process need CAP_SYS_PTRACE; CONSTRAINED/PARTIAL when a field is refused: processes:detail:permission_denied
- **`inspect` / Windows** — constrained: of the six facets only sched is read: the priority class and the CPU list of the process's primary processor group (nice and realtime priority read as a dash); resource_limits is not exposed for another process and sigmasks, caps, seccomp and oom have no Windows equivalent here, so each answers one unsupported status row and reads nothing; these answers and the constrained sched status are permanent, not a degraded read: do not retry or alert on them; permission_denied only when the kernel refuses the open; for sched, a supplied start_time that does not match is refused as pid_reused (the other five facets are answered before any read and never check it) and a process that exits during the read as torn_read; the read has a 5 second deadline: an unanswered call reads deadline_exceeded, while that call is still blocked the next dispatch reads abandoned_call_pending instead of starting another, and a dispatch that overlaps another's healthy read reads call_in_progress (each is one constrained status row and no other row); the token's boot part is 00000000 and the rest is the process creation time, so two processes with one pid and one 100 ns creation time are not told apart
- **`inspect` / macOS** — constrained: of the six facets only sched is read, and of it only the nice value (policy, realtime priority and CPU list read as a dash); resource_limits, sigmasks and oom are not exposed by libproc and caps and seccomp have no macOS equivalent, so each answers one unsupported status row and reads nothing; these answers and the constrained sched status are permanent, not a degraded read: do not retry or alert on them; a process of another account answers permission_denied unless the agent runs as root (root not measured); for sched, a supplied start_time that does not match is refused as pid_reused (the other five facets are answered before any read and never check it); both libproc calls share one 5 second deadline: an unanswered call reads deadline_exceeded, while that call is still blocked in the kernel the next dispatch reads abandoned_call_pending instead of starting another, and a dispatch that overlaps another's healthy read reads call_in_progress (each is one constrained status row and no other row); the token folds the wall-clock start with the monotonic start stamp (one more libproc call, proc_pid_rusage(RUSAGE_INFO_V0)), so a pid recycled after a wall-clock step still reads pid_reused; the start time survives an exec, so the token does not tell a program from the one it exec'd into
- **`inspect` / Linux** — constrained: six facets (resource_limits, sigmasks, caps, seccomp, oom, sched), one facet per dispatch; numbers, masks and fixed tokens only; a supplied start_time that does not match is refused as pid_reused and a process that changed during the read as torn_read; on a /proc mounted with hidepid 2 or above a pid that is not found answers no_such_process_or_hidden (the mount table is read only then), and another account's process is hidden there only from an agent without CAP_SYS_PTRACE, which the packaged unit holds; a thread id reads that thread; an exec during the read is not detected
- **`list` / Windows** — CONSTRAINED/PARTIAL when the OS gave no listing: processes:not_listed:<cause>
- **`list` / macOS** — CONSTRAINED/PARTIAL when a name filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list` / Linux** — CONSTRAINED/PARTIAL when a name filter cannot be checked against a process: processes:filter_unevaluated, which reads processes:exe_unreadable,filter_unevaluated when the cause is another user's /proc/<pid>/exe of a cut name (no CAP_SYS_PTRACE); when the OS gave no listing: processes:not_listed:<cause>
- **`list_hashed` / Windows** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_hashed` / macOS** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_hashed` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): processes:exe_unreadable; when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_tree` / Windows** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_tree` / macOS** — CONSTRAINED/PARTIAL when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`list_tree` / Linux** — CONSTRAINED/PARTIAL when another user's /proc/<pid>/exe is unreadable (no CAP_SYS_PTRACE): processes:exe_unreadable; when a filter cannot be checked against a process: processes:filter_unevaluated; when the OS gave no listing: processes:not_listed:<cause>
- **`open_files` / Windows** — CONSTRAINED/PARTIAL when a listing, process, handle, hash or filter could not be read or judged, or the answer is cut: processes:open_files:<list_causes>; when the OS gave no listing: processes:open_files:not_listed:<cause>
- **`open_files` / macOS** — CONSTRAINED/PARTIAL when a listing, process, descriptor, hash or filter could not be read or judged, or the answer is cut: processes:open_files:<list_causes>; when the OS gave no listing: processes:open_files:not_listed:<cause>
- **`open_files` / Linux** — CONSTRAINED/PARTIAL when a listing, process, descriptor, hash or filter could not be read or judged, or the answer is cut: processes:open_files:<list_causes>; when the OS gave no listing: processes:open_files:not_listed:<cause>
- **`query` / Windows** — when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: processes:not_listed:<cause>
- **`query` / macOS** — when the name filter cannot be checked against a process: CONSTRAINED/PARTIAL beside a match, error|filter_unevaluated|name with none: processes:filter_unevaluated; when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: processes:not_listed:<cause>
- **`query` / Linux** — when the name filter cannot be checked against a process: CONSTRAINED/PARTIAL beside a match, error|filter_unevaluated|name with none: processes:filter_unevaluated, which reads processes:exe_unreadable,filter_unevaluated beside a match when the cause is another user's /proc/<pid>/exe of a cut name (no CAP_SYS_PTRACE); when the OS gave no listing: CONSTRAINED/PARTIAL with error|not_listed|<cause>: processes:not_listed:<cause>
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442 — `docs/agent-privilege-model.md`) | **None** for `list`/`query` (`docs/agent-privilege-model.md`). `list_hashed`/`list_tree` open each process with `PROCESS_QUERY_LIMITED_INFORMATION` (`resolve_exe_path` in `processes_plugin.cpp`) — no explicit privilege-model row covers this pair; see Caveats.<br>`inspect`: none added: only `PROCESS_QUERY_LIMITED_INFORMATION \| SYNCHRONIZE` on the target, checked by the kernel against that process; no privilege is enabled or adjusted by the plugin. As LocalSystem the token has `SeDebugPrivilege` enabled and every process tried opened, whatever its owner or protection, so the `Inventory` securable, the audit and the kill switch are the control, not the target's security descriptor. Under a virtual service account (`SeDebugPrivilege` absent) another account's process answers `permission_denied` | 2026-09-07 on a local Windows host as `SYSTEM`<br>`inspect`: Measured 2026-11-28 on one host, Windows build 10.0.26200, with a read-only PowerShell probe of the open and the wait (not the leg), in an elevated session with `SeDebugPrivilege` enabled, against child processes it started: an exited child with no handle left open answered `ERROR_INVALID_PARAMETER` (87, 50 of 50); with a handle still open it opened and the wait was signalled (50 of 50); a live pid plus 1, 2 or 3 opened the same process and `GetProcessId` returned the real pid (5 children). Measured through the leg on the same host (16 logical processors): as LocalSystem and as an elevated administrator (both with `SeDebugPrivilege` enabled), a same-account process and all twelve other-account system processes tried answered `constrained`, `sched:class_and_affinity`: six protected-light (`services`, the antimalware service, `csrss`, `lsass`, `smss`, `wininit`), three protected (`Registry`, `Secure System`, `System`) and three unprotected (`spoolsv`, `winlogon`, `sshd`). As a throwaway virtual service account: its own child answered `constrained`; those twelve and a live process of another user answered `permission_denied` (`OpenProcess` error 5); an exited process of another user answered `no_such_process` (error 87). On Windows build 10.0.26300, through the leg (`facet=sched`), a process of the caller's own account and `csrss`, `spoolsv` and a `netsvcs` `svchost` were asked by three identities: LocalSystem answered `constrained` (`sched:class_and_affinity`) for all four; `LOCAL SERVICE` and a temporary service registered as `NT SERVICE\YuzuAgent` answered `constrained` for their own process and `permission_denied` for the other three. Not measured: the installed agent service itself, a host with more than 64 logical processors, an isolated user-mode trustlet such as the isolated LSA process (none was among the targets tried; `Secure System` was) | no typed status; the OS pseudo-processes (PID 0, 4, "Secure System", "Registry", "Memory Compression") return empty hash/path — 5 of 184 rows in the capture — because they cannot be opened by any account, not because of a permission refusal.<br>`inspect`: `status\|inspect\|permission_denied\|windows:processes:inspect:permission_denied`, result `PERMISSION_DENIED` / partial; only an `ERROR_ACCESS_DENIED` from the kernel's `OpenProcess` produces it, never a refusal made up by the plugin |
| macOS | agent daemon, root by default (`docs/agent-privilege-model.md`) — this capture ran unprivileged at euid 501 | **None** for `list`/`query` (`docs/agent-privilege-model.md`); `list_hashed`/`list_tree`'s `proc_pidpath` resolved every one of 817 processes in the unprivileged capture, including root-owned system daemons<br>`inspect`: none: libproc `proc_pidinfo` of a process of the same account needs no grant, and neither does the sysctl. SIP and TCC do not gate this read; the kernel's same-account check does, so another account's process answers `permission_denied` unless the agent runs as root | 2026-09-07 on macOS 26.6.2, Apple silicon, unprivileged (euid 501, jsmith)<br>`inspect`: Measured 2026-11-22 on one host, macOS 26.6.2 arm64, SIP enabled, as uid 501 (an ordinary account, not root; root and a negative nice value were not measured). Against a same-account process: `constrained`, `sched:nice_only` with the nice value (a throwaway `sleep` at nice 5, and a same-account Apple platform daemon at nice 0). Against pid 1 (root-owned): `permission_denied`. For `caps` on the sleeper: `unsupported`, `caps:no_os_equivalent`. A pid that does not exist answers `no_such_process`. The nice value read through libproc was checked against `ps` for the throwaway process | no typed status; PID 0 (`kernel_task`) is skipped by the enumerator itself (`enumerate_processes` in `processes_plugin.cpp`), so those four actions never emit it.<br>`inspect`: `status\|inspect\|permission_denied\|macos:processes:inspect:permission_denied`, result `PERMISSION_DENIED` / partial; only a real EPERM or EACCES from the kernel produces it, never a refusal made up by the plugin |
| Linux | agent daemon, dedicated unprivileged `yuzu` account by design (`docs/agent-privilege-model.md`) — this capture ran as container root (euid 0) | **None** for `list`/`query` (`docs/agent-privilege-model.md`); `readlink(/proc/<pid>/exe)` needs same-UID or `CAP_SYS_PTRACE`/root to resolve another user's process (the packaged Linux unit grants `CAP_SYS_PTRACE`, ADR-3009) — untested at the production unprivileged account<br>`inspect`: none: the five per-process files, `boot_id` and the mount table are world-readable. `CAP_SYS_PTRACE`, which the packaged unit grants (ADR-3009), passes `hidepid`; `CAP_DAC_READ_SEARCH` alone does not. For an agent without `CAP_SYS_PTRACE`, under `hidepid=1` another account's process answers `permission_denied`; under `hidepid=2` or above it answers `no_such_process_or_hidden`. An operator can tell by looking for `hidepid=` on the `/proc` line of `/proc/self/mountinfo` | 2026-09-06, Debian 13 container, euid 0<br>`inspect`: Measured 2026-11-17 on one disposable test host, Ubuntu 26.04.1 LTS under WSL2, kernel 6.18.58.1-microsoft-standard-WSL2 x86_64, in a private pid and mount namespace; none of this was measured on another kernel or distribution. As uid 65534 against a root-owned sleeper, with `hidepid` off, all six facets answered `supported`. In throwaway pid and mount namespaces on the same host, as uid 65534 against a root-owned sleeper: `hidepid=2` answered `no_such_process_or_hidden`, and `hidepid=1` answered `permission_denied`, so the `/proc/<pid>` open is refused rather than reported as not found; as uid 65534 with `boot_id` masked by a mode-000 bind mount, `permission_denied`. As euid 0, a `tmpfs` over `/proc` answered `no_such_process_or_hidden` and a `/proc` mounted `subset=pid` (no `boot_id`) answered `identity_unreadable`. The `yuzu-agent` account itself was not measured | no typed status; both processes in the (2-process container) capture resolved cleanly under root — an unprivileged production capture has not been taken.<br>`inspect`: `status\|inspect\|permission_denied\|linux:processes:inspect:permission_denied`, result `PERMISSION_DENIED` / partial; a facet source refused after the target opened is `linux:processes:inspect:<facet>:permission_denied` and the answer is `constrained` (or `permission_denied` when no facet row was produced) |

`detail` needs no grant to run. What the agent's account changes is how much of the answer is filled:

- **Linux.** `handles`, `io_read_bytes` and `io_write_bytes` of another account's process need `CAP_SYS_PTRACE` (the packaged unit grants it, ADR-3009). An agent without it gets `permission_denied` in those cells, so its unfiltered answer is `CONSTRAINED`/`PARTIAL` on any host that runs processes of more than one account. Under `hidepid=2` or above, without that capability, other accounts' processes are not listed at all and nothing is refused: the answer is shorter and cannot say so.
- **macOS.** An agent that is not root is refused fields of other accounts' processes (`permission_denied`), so its unfiltered answer is `CONSTRAINED`/`PARTIAL`. The shipped daemon runs as root.
- **Windows.** The reads ask for limited rights only and enable no privilege. A process that refuses them has `permission_denied` in its handle-backed cells, and the answer is `CONSTRAINED`/`PARTIAL`.

In short: an unprivileged agent's unfiltered `detail` answer is `CONSTRAINED` on most hosts. That is the answer working as intended; the summary row says which causes apply and how many rows they touch.

`open_files` adds no grant on any OS (ADR-3012 D8). What the agent's account changes is how many processes' descriptors it may read; a process it may not read is counted in the summary row and the answer is `CONSTRAINED`/`PARTIAL` (cause `process_refused`):

- **Linux.** Another account's `/proc/<pid>/fd` needs the ptrace access check ADR-3009 describes; the packaged unit grants `CAP_SYS_PTRACE`. Under `hidepid=2` or above, without that capability, other accounts' processes are not listed and nothing is refused.
- **macOS.** An agent that is not root is refused the descriptors of other accounts' processes. The shipped daemon runs as root. No task port is taken.
- **Windows.** The read opens each process with `PROCESS_DUP_HANDLE` and `PROCESS_QUERY_LIMITED_INFORMATION` only and enables no privilege. It duplicates each handle with no access to describe it, so EDR products that watch handle duplication into other processes can see the agent doing so on every `open_files` run; allow-list the agent's own image rather than the action. A process the account may not open is `process_refused`.

The hash opens the file behind a descriptor again, for reading, through a new open of its own: the target's file position and flags are untouched. It takes the file only from a filesystem whose stamp every write moves, and answers `hash_unavailable:unverifiable_filesystem` on any other.

`kind=mapped` adds no grant either; what it asks of another process differs on one OS:

- **Linux.** `/proc/<pid>/maps` needs the same ptrace access check as `fd`.
- **macOS.** libproc only, as for the descriptors. No task port is taken.
- **Windows.** Each process is opened with `PROCESS_QUERY_LIMITED_INFORMATION` and nothing else. EDR products can log the open. No memory is read, no handle is duplicated and no privilege is enabled. A process the account may not open is `process_refused`. Each mapped file on a local disk is opened by its kernel name for its attributes only.

`inspect` adds no subprocess and no network use. On Linux it opens one directory and makes at most five bounded reads (`stat` twice, `boot_id`, and the facet's one or two sources); when the `/proc/<pid>` open is not found it reads only the mount table. On macOS it makes one `proc_pidinfo` call and one `proc_pid_rusage` call (both on the one bounded worker) and one `kern.bootsessionuuid` sysctl read. On Windows it makes one `OpenProcess` call and, on that handle, four queries and two zero-timeout waits, all on the one bounded worker.

Account-name lookups go through the OS resolver (`getpwuid_r`, `LookupAccountSidW`), which on a directory-joined host can ask the directory service. Otherwise: no external binaries, no subprocesses, no network access — every leg is an in-process OS call.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.process.detail` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the process with this numeric identifier, e.g. 1936. |
| `crossplatform.process.detail` | `name` | string | no | - | maxLength 256 | Only processes whose name contains this text, compared without regard to ASCII case, e.g. "sshd". On Linux and macOS the kernel cuts a long name (on Linux to 15 bytes), so the agent reads the whole name from the process's image path when it can and matches against that. A process whose name may have been cut and does not contain this text, and whose image path cannot be read or does not name it whole, is left out and counted as unevaluated. A Linux kernel thread has no image: it is left out that way only when its cut name ends with the start of this text, and text that lies wholly after its cut is not matched. On Windows the name is compared without regard to ASCII case by the OS's own ordinal comparison. |
| `crossplatform.process.detail` | `user` | string | no | - | maxLength 512 | Only processes owned by this account: a decimal uid or an account name on Linux and macOS, a SID, DOMAIN\name or name on Windows. An id is compared by its value. A name is resolved once to the account's id, and processes are compared by that id (on Windows by its SID, for a bare name and for DOMAIN\name alike). A name that no account has is compared with each owner's name instead: exactly on Linux and macOS, without regard to ASCII case on Windows. A process whose owner has no name is then counted as unevaluated, so a host with owners that no account has reads partial. A value over 512 bytes is refused. |
| `crossplatform.process.detail` | `min_age` | int64 | no | - | minimum 0 | Only processes that started at least this many seconds ago, e.g. 3600. |
| `crossplatform.process.list` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the process with this numeric identifier, e.g. 1936. Unset lists every process. |
| `crossplatform.process.list` | `name` | string | no | - | maxLength 256 | Only processes whose name contains this text, compared without regard to ASCII case, e.g. "svchost". Unset lists every process. On Linux and macOS the kernel cuts a long name (on Linux to 15 bytes), so the agent reads the whole name from the process's image path when it can and matches against that. A process whose name may have been cut and does not contain this text, and whose image path cannot be read or does not name it whole, is left out and makes the answer partial; on Linux, when the image path of another user's process was refused, the provenance reads processes:exe_unreadable,filter_unevaluated. A Linux kernel thread has no image: it is left out that way only when its cut name ends with the start of this text, and text that lies wholly after its cut is not matched. |
| `crossplatform.process.list_hashed` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the process with this numeric identifier, e.g. 1936. Unset lists every process. |
| `crossplatform.process.list_hashed` | `name` | string | no | - | maxLength 256 | Only processes whose name contains this text, compared without regard to ASCII case, e.g. "svchost". The agent reads the whole name from the process's image path when it can; a process whose cut name cannot be judged is left out and makes the answer partial. |
| `crossplatform.process.list_hashed` | `path` | string | no | - | maxLength 4096 | Only processes whose image path contains this text, compared without regard to ASCII case, e.g. "/usr/sbin". A process whose image path cannot be read is left out and makes the answer partial. |
| `crossplatform.process.list_hashed` | `sha256` | string | no | - | pattern: ^[0-9A-Fa-f]{64}$ | Only processes whose image has this SHA-256, 64 hexadecimal digits in either case. A process whose image could not be hashed is left out and makes the answer partial. |
| `crossplatform.process.list_tree` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the process with this numeric identifier, e.g. 1936. Unset lists every process. |
| `crossplatform.process.list_tree` | `name` | string | no | - | maxLength 256 | Only processes whose name contains this text, compared without regard to ASCII case, e.g. "svchost". The agent reads the whole name from the process's image path when it can; a process whose cut name cannot be judged is left out and makes the answer partial. |
| `crossplatform.process.list_tree` | `path` | string | no | - | maxLength 4096 | Only processes whose image path contains this text, compared without regard to ASCII case, e.g. "/usr/sbin". A process whose image path cannot be read is left out and makes the answer partial. |
| `crossplatform.process.list_tree` | `sha256` | string | no | - | pattern: ^[0-9A-Fa-f]{64}$ | Only processes whose image has this SHA-256, 64 hexadecimal digits in either case. A process whose image could not be hashed is left out and makes the answer partial. |
| `crossplatform.process.open_files` | `pid` | int64 | no | - | minimum 0 · maximum 4294967295 | Only the descriptors of the process with this numeric identifier, e.g. 1936. Unset covers every process. |
| `crossplatform.process.open_files` | `path` | string | no | - | maxLength 4096 | Only descriptors whose path contains this text, compared without regard to ASCII case, e.g. "/var/log". On Windows the path is under its drive letter when a volume maps it, and a value in device form does not match such a path. The text is matched against the path before and after the row rewrites it (CR, LF and NUL as a space, a trailing `\` as `/`). On Windows a file on a share also matches its `\\server\share` spelling. A descriptor whose path could not be read is left out and makes the answer partial. A mapped file that was deleted reads on Linux with " (deleted)" after its path. |
| `crossplatform.process.open_files` | `sha256` | string | no | - | pattern: ^[0-9A-Fa-f]{64}$ | Only regular files whose content has this SHA-256, 64 hexadecimal digits in either case. Anonymous memory and objects that are not regular files never match. A file whose content could not be hashed is left out and makes the answer partial. Mapped files are searched only with kind mapped. |
| `crossplatform.process.open_files` | `kind` | string | no | - | enum: file, directory, pipe, socket, device, other, mapped | Only descriptors of this kind: file, directory, pipe, socket, device or other. mapped lists, in place of descriptors, the files a process has mapped as code; no mapped row appears without it. Any other value is refused. |
| `crossplatform.process.query` | `name` | string | yes | - | minLength 1 · maxLength 256 | Case-insensitive substring to match against process names, 1-256 characters, e.g. "svchost" or "launchd". All processes whose name contains this string are returned; an empty string is rejected by the plugin as a missing parameter. On Linux and macOS the kernel cuts a long name (on Linux to 15 bytes), so the agent reads the whole name from the process's image path when it can and matches against that. A process whose name may have been cut and does not contain this text, and whose image path cannot be read or does not name it whole, cannot be judged: beside a match the answer is partial, and with no match it is the one row error\|filter_unevaluated\|name; beside a match on Linux, when the image path of another user's process was refused, the provenance reads processes:exe_unreadable,filter_unevaluated. A Linux kernel thread has no image: it cannot be judged only when its cut name ends with the start of this text, and text that lies wholly after its cut is not matched. |
| `crossplatform.process_introspect.inspect` | `pid` | string | yes | - | pattern: ^([1-9][0-9]{0,8}\|1[0-9]{9}\|20[0-9]{8}\|21[0-3][0-9]{7}\|214[0-6][0-9]{6}\|2147[0-3][0-9]{5}\|21474[0-7][0-9]{4}\|214748[0-2][0-9]{3}\|2147483[0-5][0-9]{2}\|21474836[0-3][0-9]\|214748364[0-7])$ | The numeric process id to inspect, 1 to 2147483647 with no leading zero (e.g. 4242). One process per request; names are never matched. |
| `crossplatform.process_introspect.inspect` | `facet` | string | yes | - | enum: resource_limits, sigmasks, caps, seccomp, oom, sched | Which part of the process to read: resource_limits, sigmasks, caps, seccomp, oom or sched. One facet per request. |
| `crossplatform.process_introspect.inspect` | `start_time` | string | no | - | pattern: ^([0-9a-f]{8}\.[0-9]{1,20})?$ | Optional identity guard. The token is field 2 of the `target` row of an earlier inspect of the same pid; no other plugin or action emits it, so the first inspect of a pid is always unguarded and the guard only links one inspect to the next. If the pid now belongs to a different process the request is refused as pid_reused (on macOS and Windows for sched only; the other five facets answer unsupported without checking it). Leave empty for no guard. |
<!-- END GENERATED -->

`list_hashed` and `list_tree` each have a definition (`crossplatform.process.list_hashed` and `crossplatform.process.list_tree`) with the `pid`, `name`, `path` and `sha256` filters. The two server callers, the device page's live `processes` and `process_tree` reads, send an empty parameter object, so each lists and hashes every process (see *Where the data goes*).

**Filters.** Every filter is optional, an empty value is unset, and several filters must all hold.

| Parameter | Taken by | A process matches when |
|---|---|---|
| `pid` | `list`, `list_hashed`, `list_tree`, `detail`, `open_files` | its pid equals the value |
| `name` | `list`, `list_hashed`, `list_tree`, `detail` (and `query`, where it is required) | its name contains the value, ignoring ASCII case |
| `path` | `list_hashed`, `list_tree`, `open_files` | `list_hashed`, `list_tree`: its resolved image path contains the value, ignoring ASCII case. `open_files`: the path of the descriptor, before or after the row rewrites it (CR, LF and NUL as a space, a trailing `\` as `/`), contains the value, ignoring ASCII case; on Windows the path is under its drive letter when a volume maps it, and a value in device form does not match such a path; a file on a share also matches a value in its `\\server\share` form |
| `sha256` | `list_hashed`, `list_tree`, `open_files` | the digest equals the 64 hex digits, in either case: of the process's image for `list_hashed` and `list_tree`, of the file behind the descriptor for `open_files` |
| `user` | `detail` | a value that is an id equals its owner id, compared by value: a decimal uid (Linux and macOS) or a SID (Windows). Any other value is an account name, resolved once, through the OS's bounded lookup, to the id of the account it names; the owners are then compared by that id, so an owner that no account has is judged. When the lookup does not answer (no such account, an error or a timeout) the name comparison stands: Linux and macOS compare the owner's account name exactly, Windows compares its `DOMAIN\name`, or the part after the backslash, with the OS's own case-insensitive comparison, and an owner with no name is counted as unevaluated. On Windows a bare name that resolves selects the one account it names, not a second domain's account of the same name. A value over 512 bytes is refused |
| `kind` | `open_files` | the descriptor's kind is the value, spelled in lowercase: `file`, `directory`, `pipe`, `socket`, `device`, `other` or `mapped`; any other spelling is refused. `mapped` selects the mapped-file listing; the other six filter the descriptor listing |
| `min_age` | `detail` | it started at least this many whole seconds ago |

- A filter the action does not take is answered with the one row `error|filter_not_supported|<key>`, and a value that does not parse (`pid`, `min_age`, `sha256`, `kind`, `user`), a `name` over 256 bytes or a `path` over 4,096 bytes with `error|filter_invalid|<key>`. Nothing is enumerated and the action returns 1. The filters are the seven parameters in the table. `open_files` takes `pid`, `path`, `sha256` and `kind`; its rows carry no owner, name or age column, so it refuses `name`, `user` and `min_age` the same way. A parameter name the plugin does not know is ignored; only a known filter that the action does not take is refused.
- A process a set filter cannot be checked against is left out, never counted as a match or as a miss. `list`, `list_hashed` and `list_tree` then set `processes:filter_unevaluated`; `detail` counts it in the summary row's `filter_unevaluated`; `query` sets `processes:filter_unevaluated` beside a match, and with no match answers the one row `error|filter_unevaluated|name` and returns 1 instead of `found|false`. That is a process whose path, digest, owner or start time was not read, and also:
  - under `name`, on Linux and macOS, a process whose name may have been cut by the kernel and does not contain the value. Its whole name is read from the image's file name when that file name starts with the kept name, and the value is then judged against it (except in a macOS listing: `list`, `query`, `list_hashed` and `list_tree` keep the 16-byte name only where the enumeration could not read the image path, do not read it again, and count the process): `resolved` against the kept name `systemd-resolve` of the image `systemd-resolved` is a match, and `nginx` against the same is a definite no. A process whose image cannot be read, or whose image name does not start with the kept name (a script run by its interpreter, a name the process set itself), cannot be ruled out, since the value can lie wholly after the cut, and is counted. A Linux kernel thread has no image and keeps no more name than it has, so only a value that starts inside its kept name and runs on past the cut is counted. A name may have been cut only at the length its source cuts at: 15 bytes on Linux; 16 for the name `list`, `list_hashed` and `list_tree` show on macOS for a process with no image path; 15, 16, 31 or 32 for the name `detail` reads on macOS. A name of 15 bytes or more that holds an escaped byte counts too, except in that macOS listing.
  - under a `user` value that is an account name that did not resolve, a process whose owner id has no name, an id that no account has included: a lookup that could not reach its directory gives the same answer.
  - under `min_age`, a process whose start time is later than the agent's clock.
- A process with no image is judged `no` under a `path` or `sha256` filter. That is a Linux kernel thread, known by the kernel's own flag on its stat line, so a `path` or `sha256` filter reads partial only for a process whose image could not be read. A process whose image path was not read stays counted.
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

**`crossplatform.process.list` — `row_kind|pid|name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `proc` | Windows, Linux, macOS | `proc` | Row shape discriminator (the wire row's leading tag). Values: proc (one per process that passed the filters). |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The process's numeric identifier, as assigned by the OS kernel at process creation. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The process's short name (Windows: PROCESSENTRY32W.szExeFile, the image filename only, no path; Linux: /proc/<pid>/status Name:, kernel-truncated to 15 bytes; macOS: the resolved on-disk executable path when it starts with '/', else the 16-byte-truncated p_comm). '\|', CR and LF are replaced with a space and a trailing backslash with '/' before the row is emitted. Values: free text. |

**`crossplatform.process.list_hashed` — `row_kind|pid|name|sha256|path`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `proc` | Windows, Linux, macOS | `proc` | Row shape discriminator (the wire row's leading tag). Values: proc (one per process that passed the filters). |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The process's numeric identifier, as assigned by the OS kernel at process creation. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `sshd` | The process's short name, as the list action gives it. '\|', CR and LF are replaced with a space before the row is emitted. Values: free text. |
| `sha256` | string | - | Windows, Linux, macOS | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | SHA-256 of the process's on-disk image, lowercase hex. Empty when the image path could not be resolved or the file is gone. Values: 64 hex digits, empty, or hash_unavailable:<cause> (timeout, skipped, too_large, changed, unverifiable_filesystem, pid_reused, pid_unverified, pid_exited). |
| `path` | string | - | Windows, Linux, macOS | `/usr/sbin/sshd` | The process's resolved image path. Empty when it could not be read. Values: free text. |

**`crossplatform.process.list_tree` — `row_kind|pid|ppid|name|sha256|path`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `proc` | Windows, Linux, macOS | `proc` | Row shape discriminator (the wire row's leading tag). Values: proc (one per process that passed the filters). |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The process's numeric identifier, as assigned by the OS kernel at process creation. Values: integer. |
| `ppid` | int64 | - | Windows, Linux, macOS | `1` | The parent process's identifier; 0 for a root or a parent that could not be read. Values: integer. |
| `name` | string | - | Windows, Linux, macOS | `sshd` | The process's short name, as the list action gives it. '\|', CR and LF are replaced with a space before the row is emitted. Values: free text. |
| `sha256` | string | - | Windows, Linux, macOS | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | SHA-256 of the process's on-disk image, lowercase hex. Empty when the image path could not be resolved or the file is gone. Values: 64 hex digits, empty, or hash_unavailable:<cause> (timeout, skipped, too_large, changed, unverifiable_filesystem, pid_reused, pid_unverified, pid_exited). |
| `path` | string | - | Windows, Linux, macOS | `/usr/sbin/sshd` | The process's resolved image path. Empty when it could not be read. Values: free text. |

**`crossplatform.process.open_files` — `row_kind|pid|descriptor|kind|path|link_state|sha256|endpoint_state|proto|local_addr|local_port|remote_addr|remote_port|tcp_state|verdict|list_causes|processes|processes_unread|descriptors|descriptors_unread|hash_unavailable|filter_unevaluated`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `descriptor` `summary` | Windows, Linux, macOS | `descriptor` | Row shape discriminator (the wire row's leading tag). Values: descriptor (one per open descriptor that passed the filters, and one per socket endpoint Windows could not tie to a handle), summary (exactly one, always last). Both kinds have every column: a descriptor row leaves the summary columns empty and the summary row leaves the descriptor columns empty. |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | descriptor rows: the identifier of the process that holds the descriptor. Values: integer; empty on the summary row. |
| `descriptor` | string | - | Windows, Linux, macOS | `3` | descriptor rows: the descriptor number (Linux and macOS) or the handle value (Windows). Values: integer; empty on a mapped row, on a socket row Windows could not tie to one handle and on the summary row. |
| `kind` | string | - | Windows, Linux, macOS | `file` | descriptor rows: what the descriptor refers to; mapped is a file mapped as code, which holds no descriptor. Values: file, directory, pipe, socket, device, other, mapped; empty on the summary row. |
| `path` | string | - | Windows, Linux, macOS | `/var/log/syslog` | descriptor rows: the object's path as the OS names it (on Windows under its drive letter when a volume maps it, otherwise in device form). When the path was not read this carries the cause token of the field (permission_denied, resource_exhausted, oversized, budget_exhausted, unreadable). Values: free text; empty on the summary row. |
| `link_state` | string | - | Windows, Linux, macOS | `linked` | descriptor rows: whether the file the descriptor names has a directory entry. Values: linked, unlinked, unknown; empty on the summary row. |
| `sha256` | string | - | Windows, Linux, macOS | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | descriptor rows of kind file or mapped: SHA-256 of the content of the file on disk, lowercase hex, taken only for a regular file on a trusted filesystem. Values: 64 hex digits, empty when the row was not hashed, or hash_unavailable:<cause> where <cause> is one of exited, exited_or_hidden, pid_reused, descriptor_closed, descriptor_reused, permission_denied, not_regular, memfd, named_stream, unverifiable_filesystem, too_large, changed, timeout, read_failed, path_unavailable, sharing_violation, stalled, placeholder, unsupported, failed, skipped, deadline_exceeded, call_in_progress, abandoned_call_pending. Empty on the summary row. |
| `endpoint_state` | string | - | Windows, Linux, macOS | `none` | descriptor rows: how a socket was tied to its endpoint. Values: none (not a socket), joined, not_ip, not_in_tables, unavailable, pid_only (Windows: the process owns the endpoint and no one handle is tied to it); empty on the summary row. |
| `proto` | string | - | Windows, Linux, macOS | `tcp` | socket rows: the transport. Values: free text such as tcp or udp; empty when the descriptor is no joined socket and on the summary row. |
| `local_addr` | string | - | Windows, Linux, macOS | `10.0.0.5` | socket rows: the local address. Values: free text; empty when the descriptor is no joined socket and on the summary row. Personal data. |
| `local_port` | int64 | - | Windows, Linux, macOS | `22` | socket rows: the local port. Values: integer; empty when the descriptor is no joined socket and on the summary row. |
| `remote_addr` | string | - | Windows, Linux, macOS | `10.0.0.9` | socket rows: the remote address; a listening socket reads the zero address of its family and its remote port is 0. Values: free text; empty when the descriptor is no joined socket and on the summary row. Personal data. |
| `remote_port` | int64 | - | Windows, Linux, macOS | `51234` | socket rows: the remote port. Values: integer; empty when the descriptor is no joined socket and on the summary row. |
| `tcp_state` | string | - | Windows, Linux, macOS | `ESTABLISHED` | socket rows: the TCP state of the endpoint. Values: free text such as ESTABLISHED or LISTEN; the names are per OS (Linux spells the closed state CLOSE, macOS and Windows CLOSED, and only Windows has DELETE_TCB), so compare within one OS; empty when the descriptor is no joined socket and on the summary row. |
| `verdict` | string | - | Windows, Linux, macOS | `complete` | summary row: whether the answer is whole. Values: complete, partial (see list_causes), not_listed (no process could be listed). Empty on descriptor rows. |
| `list_causes` | string | - | Windows, Linux, macOS | - | summary row: why the answer is partial or not listed, comma-joined; empty when complete and on descriptor rows. Values: list_process_cap, list_row_cap, list_time_budget, processes_not_read, descriptors_vanished, descriptors_refused, handles_stalled, endpoint_tables, hash_unavailable, hash_budget, byte_budget, filter_unevaluated, volume_names, process_descriptor_cap, process_row_cap, process_time_budget, process_enumeration_error, process_name_cap, process_refused, process_exited, process_changed, process_leader_exited, process_unreadable, and for not_listed not_listed:<cause>. |
| `processes` | int64 | - | Windows, Linux, macOS | `212` | summary row: processes the listing returned, before filters. Values: integer; empty on descriptor rows. |
| `processes_unread` | int64 | - | Windows, Linux, macOS | `0` | summary row: processes the OS gave no descriptor list for. Values: integer; empty on descriptor rows. |
| `descriptors` | int64 | - | Windows, Linux, macOS | `1840` | summary row: descriptors the listing returned, before filters. Values: integer; empty on descriptor rows. |
| `descriptors_unread` | int64 | - | Windows, Linux, macOS | `0` | summary row: descriptors that vanished or whose read failed; those never reached because a cap or the time budget stopped the walk are named by the process_* and list_* causes and are not counted. Under kind mapped, the mappings that could not be read or named. Values: integer; empty on descriptor rows. |
| `hash_unavailable` | int64 | - | Windows, Linux, macOS | `0` | summary row: file and mapped rows whose digest could not be obtained. Values: integer; empty on descriptor rows. |
| `filter_unevaluated` | int64 | - | Windows, Linux, macOS | `0` | summary row: rows a set filter could not be checked against; they have no row. Values: integer; empty on descriptor rows. |

**`crossplatform.process.query` — `row_kind|pid|name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `found` `proc` | Windows, Linux, macOS | `proc` | Row shape discriminator (the wire row's leading tag). Values: found (one leading row of two fields, found\|true when at least one process name contains the filter (case-insensitive substring), found\|false when none does and every process could be judged; true or false sits under pid, and a result-set column matcher reads no found row), proc (one per matching process). When none matches and a process could not be judged, there is no found row: the answer is the one row error\|filter_unevaluated\|name and the command fails. When the OS gave no listing there is no found row either: the answer is the one row error\|not_listed\|<cause> and the command fails. |
| `pid` | int64 | - | Windows, Linux, macOS | `1936` | The matching process's numeric identifier on a proc row; true or false on the found row. Values: integer (proc), true or false (found). |
| `name` | string | - | Windows, Linux, macOS | `svchost.exe` | The matching process's short name, same format and truncation rules as processes.list's name column. Proc rows only. Values: free text. |

**`crossplatform.process_introspect.inspect` — `row_kind|field_1|field_2|field_3|field_4`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `target` `limit` `sigmask` `cap` `seccomp` `oom` `sched` | Windows, Linux, macOS | `sigmask` | Row shape discriminator (field 0). Values: status, target, limit, sigmask, cap, seccomp, oom, sched. A result-set column matcher reads limit and sched rows only, and no status, target, seccomp, sigmask, cap or oom row. |
| `field_1` | string | - | Windows, Linux, macOS | `blocked` | status: the literal "inspect". target: the pid inspected. limit: the limit name (cpu_time, file_size, data_size, stack_size, core_file_size, resident_set, processes, open_files, locked_memory, address_space, file_locks, pending_signals, msgqueue_size, nice_priority, realtime_priority, realtime_timeout). sigmask: pending, shared_pending, blocked, ignored or caught. cap: inheritable, permitted, effective, bounding or ambient. seccomp: the mode (disabled, strict, filter) or "-". oom: the OOM score, or "-". sched: the scheduling policy (Linux: other, fifo, rr, batch, idle, deadline, ext, unknown; Windows, the priority class: win_idle, win_below_normal, win_normal, win_above_normal, win_high, win_realtime), or "-" on macOS. |
| `field_2` | string | - | Windows, Linux, macOS | `0000000000000000` | status: supported, constrained, permission_denied, unavailable or unsupported (the permanent macOS and Windows facet answers, and a leg that threw). target: the start-time token, <8 hex of the boot id>.<process start time> (on Windows 00000000.<process creation time>), to pass back as start_time. limit: the soft limit, a number or unlimited. sigmask and cap: the 16-digit hex mask. seccomp: the number of installed filters, or "-". oom: the OOM score adjustment, or "-". sched: the nice value (on macOS the only value read), or "-" on Windows. |
| `field_3` | string | - | Windows, Linux, macOS | `unlimited` | status: reason token(s) for a non-supported read, "-" when complete; tokens look like linux:processes:inspect:pid_reused, macos:processes:inspect:sched:nice_only or windows:processes:inspect:sched:class_and_affinity. target: the facet inspected. limit: the hard limit, a number or unlimited. seccomp: NoNewPrivs, 0 or 1, or "-". sched: the realtime priority, 0 to 99, or "-" on macOS and Windows. |
| `field_4` | string | - | Windows, Linux, macOS | `bytes` | limit: the unit (seconds, bytes, count, microseconds, none). sched: the allowed-CPU list such as 0-7 or 0,2,4, or "-" when it could not be read. On macOS always "-". On Windows the list covers the primary processor group, and is "-" when the threads run outside it. Not used by the other kinds. |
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

### The `open_files` answer

Every row has the same 22 fields (the columns of `crossplatform.process.open_files` above). A `descriptor` row leaves the summary columns empty and the one closing `summary` row leaves the descriptor columns empty. The answer is the descriptor rows of the processes read, in the listing's order, and last the summary row, which is always written.

**The descriptor row.**

| Column | Holds |
|---|---|
| `pid` | the process |
| `descriptor` | the descriptor number (Windows: the handle value); empty for a mapped row, and for a socket row Windows could not tie to one handle (`endpoint_state` `pid_only`) |
| `kind` | `file`, `directory`, `pipe`, `socket`, `device` or `other`; `mapped` for every descriptor row of a `kind=mapped` answer |
| `path` | what the descriptor names, in the OS's own text: the link text on Linux (a deleted file's text ends in ` (deleted)`; a pipe reads `pipe:[N]`, a socket `socket:[N]`), the vnode path on macOS, the NT path on Windows, shown under its drive letter when a volume's NT device name starts it; the cause token of a name that was not read, never an empty cell. A pipe or socket on macOS, and an anonymous pipe on Windows, have an empty name |
| `link_state` | `linked`, `unlinked` or `unknown` |
| `sha256` | for a `file` or `mapped` row, the SHA-256 of the file or `hash_unavailable:<cause>`; empty for every other kind |
| `endpoint_state`, `proto`, `local_addr`, `local_port`, `remote_addr`, `remote_port`, `tcp_state` | for a socket: whether its endpoint was joined to the OS's socket tables (`joined`, `not_ip`, `not_in_tables`, `unavailable`, `pid_only`) and, when it was, the protocol, the two addresses and ports and the TCP state |

The TCP state names are per OS: Linux spells the closed state `CLOSE`, macOS and Windows `CLOSED`, and only Windows has `DELETE_TCB`, so compare `tcp_state` within one OS. A listening socket has the zero address and port 0 as its remote end. A UNIX-domain socket is listed with no path and no peer. On Windows a socket's endpoints are the process's, not the handle's: the handle row says `pid_only` and the process's endpoints follow as rows of their own with no descriptor number.

**What `sha256` says.** A digest is given for a regular file on a filesystem whose stamp every write moves, whose bytes read are its size and whose stamp is the same after the read. Otherwise the cell is `hash_unavailable:<cause>`: `unverifiable_filesystem`, `changed`, `too_large` (over the largest file the time left covers, or over the byte ceiling), `not_regular`, `memfd` (anonymous memory, never a file), `descriptor_reused`, `pid_reused`, `named_stream`, `sharing_violation`, `permission_denied`, `timeout` and `skipped` among them; a hash call that did not complete reads `deadline_exceeded`, `call_in_progress` or `abandoned_call_pending`. `skipped` is a row the time budget or the helper cap kept the plugin from hashing: after two hashes that did not complete in one action, or with no more time than a hash's base, each further file row reads `hash_unavailable:skipped`. `not_regular` and `memfd` say the object is no file; every other marker is a gap and makes the answer partial.

For a `mapped` row the digest is of the file on disk that the row names, never of the pages in the process's memory. The listed path is opened again and hashed only while it is the listed file (device and file id); a path that is gone, goes through a link or names another file reads `hash_unavailable:path_unavailable`, as does a row with no identity. On Windows a name off the local disks reads `hash_unavailable:unverifiable_filesystem` with nothing opened: the name is judged before the identity.

**The summary row.** `verdict` is `complete`, `partial` or `not_listed`, and `list_causes` the comma-joined reasons. `processes` and `descriptors` count what the OS gave for the processes asked for, before the `path`, `sha256` and `kind` filters; `processes_unread` counts the processes it gave no row for, and `descriptors_unread` the descriptors that vanished or whose read failed, or, under `kind=mapped`, the mappings that could not be read or named (those never reached because a cap or the time budget stopped the walk are not in it: the `process_*` and `list_*` causes name them); `hash_unavailable` the file and mapped rows whose digest is a gap; `filter_unevaluated` the descriptors a set filter could not be checked against, which have no row.

Under `kind=mapped` a cause below that names descriptors or file rows covers mappings and mapped rows.

| Cause | Meaning |
|---|---|
| `list_process_cap`, `list_row_cap`, `list_time_budget` | the listing stopped at its process cap, its row or name-byte cap, or its time budget; `processes_unread` counts the processes not reached |
| `processes_not_read` | at least one process was never reached |
| `process_refused`, `process_exited`, `process_unreadable`, `process_changed`, `process_leader_exited` | a process the OS refused, that was gone before the read, that could not be read, whose identity changed during the read, or whose thread-group leader exited |
| `process_descriptor_cap`, `process_row_cap`, `process_time_budget`, `process_enumeration_error`, `process_name_cap` | a process whose descriptors were read in part: it holds more than the per-process cap, the list's cap filled, the time ran out, its descriptor directory could not be fully walked, or a name filled its buffer |
| `descriptors_vanished`, `descriptors_refused` | descriptors that closed or changed under the read, or that the OS refused; no row |
| `handles_stalled` | Windows handles that did not answer in time, or are held by a probe that has not returned; each is a row of kind `other` with an unreadable name |
| `endpoint_tables` | an OS socket table could not be read in full, so the sockets it would hold read `unavailable` |
| `hash_unavailable` | at least one file row holds a gap marker other than `not_regular` and `memfd` |
| `hash_budget` | a file row was kept from its hash by the time left (`skipped`, or `too_large` under a limit the time left set) |
| `byte_budget` | the answer stopped at its 8 MiB cap; rows after the first that did not fit are not written and not hashed |
| `filter_unevaluated` | a set filter could not be checked against some descriptors (a name that was not read; a file whose digest was not obtained, under `sha256`) |
| `volume_names` | Windows: a path is in device form and the volume names read did not give a complete map, so a `path` filter could not rule it out |
| `not_listed:<cause>` | with `not_listed`: the listing did not complete (`deadline_exceeded`, `call_in_progress`, `abandoned_call_pending`) or failed (`os_error_<code>`, `empty`). The answer is the summary row alone |

**Filter judging.** `pid`, `kind` and `path` are judged before a file is hashed, so they cut the hashing work; a `path` filter on a name that was not read is counted, and on Windows a path left in device form under an incomplete volume map is counted unless it already holds the text. A name below `\Device\Mup\` with no `\\server\share` spelling (a redirector's own form) is counted too unless it already holds the text, so it makes the answer partial. Under `sha256` only regular files can match, as `file` or `mapped` rows: a directory, pipe, socket, device or `other` row, an endpoint row, and a file row that is no file (`not_regular`, `memfd`) are a definite no; a file row whose digest could not be obtained is counted. Anonymous memory is never hashed and never matches.

**What a host-wide call costs.** With no `pid` the listing covers every process the account may read, and each file row of every one is hashed. The time budget cannot cover every open file of a busy host, so a host-wide `open_files` usually ends `partial` with the cause `hash_budget`, and the files past the budget read `hash_unavailable:skipped`. That is the stated cost of the host-wide reverse lookups by `path` and `sha256`; name a `pid`, a `path` or a `kind` to cut it.

**How long the server waits.** The 120 s budget is the agent's. The server's response window for a run is at least 660 s and a gateway's command call ends at 300 s by default, so neither ends before the budget, and every row the filters keep is hashed by default. A hash reads through the operating system's page cache, so a host-wide call can push other cached data out.

A host-wide `kind=mapped` call hashes a file that several processes map once, from the action's digest cache of up to 8,192 files, and the same time budget applies.

**Limits.** The listing holds at most 16,384 processes and 262,144 descriptor rows (ADR-3012 D6). An `open_files` answer is at most 8 MiB per agent, so scope a fleet-wide dispatch with a filter; the summary row is always written.

### The `inspect` answer

The status of each read is in *Result status*.

A request is `pid` (decimal, 1 to 2147483647, no leading zero), `facet` (`resource_limits`, `sigmasks`, `caps`, `seccomp`, `oom` or `sched`; there is no `all` and no list, and names are never matched) and an optional `start_time` token. One request reads one process per device. A dispatch may name one device, a group or every device, and a pid is per device, so each device reads whichever process holds that pid there. It runs on the `Inventory` securable with no approval and is on by default; the plugin-config kill switch scoped to `processes.inspect` turns it off.

#### How each OS reads

On Linux the leg opens `/proc/<pid>` once as a directory descriptor, without following a link, and reads every per-process file relative to that descriptor, so a recycled pid cannot be read through a stale path. The only reads by absolute path are the host-wide `boot_id` and, on the not-found path only, the mount table. It reads identity first: `stat` gives the process start time and `boot_id` the machine boot, and together they form the token `<boot_id first 8 hex>.<start time>`. If the request carries a `start_time` that differs, the answer is `pid_reused` and nothing else is read. Then the one facet's sources are read and parsed by pure functions, and `stat` is read again: a process that has gone, or a pid now owned by another process, discards every row (`torn_read`). The status row is written first, then the `target` row, then the facet rows.

A pid that is not found is not proof that the process is gone. On a `/proc` mounted with `hidepid=2` or above, an agent without `CAP_SYS_PTRACE` gets the same not-found answer for another account's live process (the packaged Linux unit holds that capability, ADR-3009), so on the not-found path only the leg reads `/proc/self/mountinfo` once; unless the `/proc` mount is shown without hiding, the answer is `no_such_process_or_hidden`, never a bare `no_such_process`. No subprocess, ptrace, `/proc/<pid>/mem`, task port or write is used.

On macOS the leg uses libproc only and never requests a task port (`task_for_pid` and every `mach_vm_*` call are banned and pinned by `tests/test_processes_inspect_no_task_port_lexical.py`). One `proc_pidinfo(PROC_PIDTBSDINFO)` call yields the wall-clock start time and the nice value, one `proc_pid_rusage(RUSAGE_INFO_V0)` call in the same bounded worker yields the monotonic start stamp (mach absolute time, which a wall-clock step cannot move), and the `kern.bootsessionuuid` sysctl yields the boot identity. The token keeps the same shape, `<first 8 hex of the boot session id, lower case>.<1 to 20 digits>`, where the digits are one 64-bit FNV-1a fold of the wall-clock start (seconds * 1000000 + microseconds) and the monotonic stamp, in decimal (an opaque number, not a time). Both stamps are fixed at fork and survive an exec (measured: unchanged across one `sh` to `sleep` exec on one host), and no other field of `proc_bsdinfo` qualifies: `ppid`, `uid`/`gid` and their real and saved forms, `flags`, `status`, the process group and the tty can all change legitimately in one process's life and would refuse a live process as `pid_reused`, and the process name is never read. Identity and the nice value come from one dispatch, there is no re-read and the macOS leg never answers `torn_read`. A supplied `start_time` that differs answers `pid_reused` and nothing else is emitted (the nice value arrives in the same snapshot and is discarded). Only the nice value of `sched` is read; the other five facets are decided before any read and answer one `unsupported` status row, so they give no way to probe whether a pid exists, and a `start_time` is not checked for them. These three macOS answers (`sched:nice_only`, `not_exposed_by_libproc`, `no_os_equivalent`) are permanent, not a degraded read: do not retry or alert on them. libproc exposes no such read, or macOS has no such concept. The process name in the kernel's struct is never copied.

On Windows the leg opens the requested pid once, with `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` and a handle that is not inheritable; it asks for no other right and enables or adjusts no privilege. The handle and every call on it live in agent-core's bounded worker (`agents/core/src/proc_snapshot_read.cpp`), in this order: `GetProcessId` (the handle must name the requested pid, because a number between two pids opens the process below it), `WaitForSingleObject` with a zero timeout (already exited), `GetProcessTimes`, `GetPriorityClass`, `GetProcessAffinityMask`, and the zero-timeout wait again. Only numbers and flags leave agent-core, and no call returns the image path, the name or any other process text. The token keeps the shape `<8 hex>.<1 to 20 digits>`: Windows documents no per-boot identifier, so the first part is `00000000`, and the digits are the process creation time (FILETIME, 100 ns units since 1601) in decimal. A supplied `start_time` that differs answers `pid_reused`; a process that exits during the read answers `torn_read` and no data row. Only `sched` is read: the priority class as a `win_` token and the CPU list of the process's primary processor group; Windows has no counterpart to the nice value or the Linux realtime priority, so both read `-`. The other five facets are decided before any read, answer one `unsupported` status row and check no `start_time`, so they give no way to probe whether a pid exists. These Windows answers (`sched:class_and_affinity`, `not_exposed_for_another_process`, `no_os_equivalent`) are permanent, not a degraded read: do not retry or alert on them.

On Linux the mount table is read only when the pid is not found, up to 1 MiB; a table over that size reads as unknown and gives the weaker answer.

| Facet | Source (Linux) | Rows | Disclosed | Bounds | macOS answer | Windows answer |
|---|---|---|---|---|---|---|
| `resource_limits` | `limits` | `limit` per kernel limit, 16 names | soft and hard limit as a number or `unlimited`, unit from a fixed table | 8,192 bytes read | `unsupported`, `not_exposed_by_libproc` | `unsupported`, `not_exposed_for_another_process` |
| `sigmasks` | `status` | `sigmask` x5 | pending, shared pending, blocked, ignored and caught signal masks, 16 hex digits (which thread's: see *Limits* below) | 16,384 bytes read | `unsupported`, `not_exposed_by_libproc` | `unsupported`, `no_os_equivalent` |
| `caps` | `status` | `cap` x5 | inheritable, permitted, effective, bounding and ambient capability sets, 16 hex digits | 16,384 bytes read | `unsupported`, `no_os_equivalent` | `unsupported`, `no_os_equivalent` |
| `seccomp` | `status` | `seccomp` | mode (`disabled`, `strict`, `filter`), installed filter count and `NoNewPrivs` when the kernel reports them | 16,384 bytes read | `unsupported`, `no_os_equivalent` | `unsupported`, `no_os_equivalent` |
| `oom` | `oom_score`, `oom_score_adj` | `oom` | the two integers | 64 bytes each | `unsupported`, `not_exposed_by_libproc` | `unsupported`, `no_os_equivalent` |
| `sched` | `stat`, `status` | `sched` | policy token, nice value, realtime priority, allowed-CPU list | 4,096 and 16,384 bytes; CPU list at most 4,096 characters | `constrained`, `sched:nice_only`: the nice value only, `sched\|-\|<nice>\|-\|-` | `constrained`, `sched:class_and_affinity`: priority class and CPU list, `sched\|<win_ class>\|-\|-\|<cpus>` |

macOS exposes no per-process resource-limit or signal-mask read through libproc (`libproc.h` and `sys/proc_info.h` carry none, and `proc_pid_rusage` returns usage, not limits), and has no capability sets, seccomp or OOM score. The policy libproc reports for a task is a kernel constant, so it is not emitted. The leg reports no realtime priority, because the Linux 0 to 99 range has no counterpart in what libproc reports for the process, and no CPU list, because macOS has no CPU affinity list.

Windows resource limits belong to job objects, and no documented call maps another process to its job. Windows has no POSIX signals, capability sets, seccomp or OOM score; token privileges and mitigation policy are different reads and are not part of this action.

#### Rows

The first row is always `status|inspect|<state>|<reason or ->`. A completed read then writes one `target|<pid>|<start_time token>|<facet>` row and the facet's rows; a refusal writes the status row alone. Row grammars by `row_kind`: `limit|<name>|<soft>|<hard>|<unit>`, `sigmask|<which>|<hex16>`, `cap|<which>|<hex16>`, `seccomp|<mode>|<filters>|<no_new_privs>`, `oom|<score>|<score_adj>` and `sched|<policy>|<nice>|<rt_priority>|<cpus>`. A `-` marks a value the kernel did not report or that could not be validated; on macOS the `sched` row is always `sched|-|<nice>|-|-`, the policy, realtime priority and CPU list being dashes by design. On Windows it is `sched|<win_ class>|-|-|<cpus>`, the class being one of `win_idle`, `win_below_normal`, `win_normal`, `win_above_normal`, `win_high` or `win_realtime`. Field 2 of the `target` row is the only source of a `start_time` token: no other plugin or action emits it, so the first inspect of a pid is always unguarded and the token only links one inspect to the next. The row grammars of all six facets are covered by the unit fixtures.

#### What to do about a token

| Token | Terminal or retryable | Action |
|---|---|---|
| `no_such_process` | Terminal for that pid | The process exited, or never existed; list processes again. On macOS a zombie also answers this (measured on macOS 26.6.2, uid 501). On Windows an exited process that is still referenced, and a number that opens another process (between two pids), answer it too |
| `no_such_process_or_hidden` | Terminal on this host | A hidden process and a missing one cannot be told apart under `hidepid=2` or above; `gid=` and `CAP_SYS_PTRACE` exemptions are not evaluated, so an exempt agent (the packaged unit) answers this for a missing pid too |
| `pid_reused` | Terminal for that token | The pid was recycled; inspect again without `start_time` |
| `torn_read` | Retryable (Linux and Windows) | The process changed during the read (Windows: it exited during it); run again. macOS never answers it |
| `permission_denied`, `<facet>:permission_denied` | Retryable after a mount or policy change | `hidepid=1` hides other accounts' processes from an agent without `CAP_SYS_PTRACE`. On macOS: a process of another account, refused by the kernel; a retry does not help unless the agent runs as root. On Windows: the kernel refused the open; a retry as the same account does not help |
| `<facet>:read_failed` | Usually terminal for that kernel; retry once | The read failed. A descriptor or memory shortage or an I/O error also lands here and may clear, so retry once before treating it as permanent. A source file that is absent after identity was read answers `torn_read` instead |
| `<facet>:malformed` | Terminal for that kernel | A required key is missing or has an unexpected value on this kernel. On macOS only `sched:malformed` exists: the nice value is outside -20 to 20, the answer is `CONSTRAINED` with the `target` row only, and a retry reads the same value. On Windows only `sched:malformed` exists: an unknown priority class or an inconsistent affinity mask, also with the `target` row only |
| `<facet>:oversized` | Terminal for that process on the status-backed facets | The source is over its byte cap. For `sigmasks`, `caps`, `seccomp` and `sched` the size follows the process's `Groups` line (see *Limits* below), so another process may read fine |
| `identity_unreadable` | Retryable once; if it repeats for every pid, a host condition | `stat` or `boot_id` could not be read or parsed, or the `/proc/<pid>` open failed for a reason other than not found or refused. Repeated for every pid it means a restricted `/proc` or an unreadable `boot_id`. On macOS: `proc_pidinfo` failed with an errno other than ESRCH, EPERM or EACCES, the start stamp was unusable, or the boot-session sysctl failed or was not a hex id. On Windows: the open failed with an error other than access denied or invalid parameter, a wait or the creation-time query failed, or the opened handle names no pid |
| `deadline_exceeded`, `abandoned_call_pending`, `call_in_progress` | Retryable later; the last two clear by themselves | macOS and Windows. `deadline_exceeded`: the libproc call (Windows: the process-handle read) did not answer in 5 seconds (on macOS, the target is stuck in the kernel exec step, see *Limits* below), or the worker could not be started or the read threw (answered at once); a deadline abandons its worker. `abandoned_call_pending`: that worker has not returned yet, so no new call was started, for any pid. `call_in_progress`: another dispatch's healthy read is in flight; retry shortly. If `abandoned_call_pending` never clears, the agent thread is held until the kernel releases it (see *Limits* below) |
| `resource_limits:unknown_row` | Terminal for that kernel | The kernel's limits file holds a row this plugin does not know; the known rows are returned and the unknown ones are not shown |
| `processes:inspect:invalid_pid`, `processes:inspect:invalid_facet`, `processes:inspect:invalid_start_time` | Terminal for that request | The request failed validation on the agent and nothing was read; fix the parameter and send again |
| `sched:nice_only` (macOS) | Permanent, not a degraded read | A completed `sched` read on macOS answers `CONSTRAINED` with this token because libproc exposes only the nice value; do not retry or alert on it |
| `<facet>:not_exposed_by_libproc`, `<facet>:no_os_equivalent` (macOS) | Permanent, not a degraded read | libproc has no such read (`resource_limits`, `sigmasks`, `oom`) or macOS has no such concept (`caps`, `seccomp`); a later run answers the same: do not retry or alert on them |
| `sched:class_and_affinity` (Windows) | Permanent, not a degraded read | A completed `sched` read on Windows answers `CONSTRAINED` with this token because there is no nice value or realtime priority; do not retry or alert on it |
| `sched:affinity_outside_primary_group` (Windows) | Terminal while the process runs there | The process's threads run outside its primary processor group, so no CPU list is reported (see *Limits* below) |
| `sched:unreadable` (Windows) | Retry once | The priority-class or affinity query failed on the open handle; the `target` row only |
| `<facet>:not_exposed_for_another_process`, `<facet>:no_os_equivalent` (Windows) | Permanent, not a degraded read | No documented read of another process's limits (`resource_limits`), or Windows has no such concept (`sigmasks`, `caps`, `seccomp`, `oom`); do not retry or alert on them |
| `<os>:leg:exception` | Retryable once | The leg threw. Ignore any rows earlier in that response: a leg that threw part-way can leave rows it had already written. The command returns 0 |

#### Limits

**A result-set column matcher reads `limit` and `sched` rows only.** It reads no `status`, `target`, `seccomp`, `sigmask`, `cap` or `oom` row, so a set cannot be built on those.

**A hidden process reads as not found (Linux); macOS refuses by account.** On a `/proc` mounted `hidepid=2` or above, a not-found pid answers `no_such_process_or_hidden` because the two cannot be told apart. `gid=` and `CAP_SYS_PTRACE` exemptions are not evaluated, and a mount table over 1 MiB reads as unknown, so those hosts get the weaker, still true answer. The packaged agent holds `CAP_SYS_PTRACE` (ADR-3009), so another account's live process is not hidden from it. On macOS SIP and TCC do not gate this read: on the measured host a same-account Apple platform process read normally, and only another account's process (pid 1) was refused, by the kernel's same-account check (`permission_denied`). The macOS leg reports what the kernel answers and never refuses on its own; root, which is what the shipped macOS agent runs as, and negative nice values were not measured (a nice value is read as the signed 32-bit value the SDK declares and accepted from -20 to 20). A bare numeric pid addresses the agent's own `/proc` and pid namespace, so a pid that exists only in a sibling pid namespace is not found there and answers `no_such_process` (`no_such_process_or_hidden` under `hidepid=2` or above).

**Torn reads and exec.** A process that exits during the read gives `torn_read`. An exec keeps the pid and start time, so values may straddle it and that is not detected. On macOS the start time is the kernel's wall-clock creation stamp at microsecond resolution and survives an exec (measured as unchanged across three execs of one same-account process on one host, macOS 26.6.2, uid 501; a setuid or translated exec was not measured), so, as on Linux, the token does not tell a program from the one it exec'd into. A wall-clock step cannot make two processes share a token: the token also folds the monotonic start stamp (`ri_proc_start_abstime`, from the public `proc_pid_rusage`), which strictly increases within a boot session, so a recycled pid reads `pid_reused` even when the wall clock was stepped back and the new wall-clock start equals the old one to the microsecond. What remains, stated exactly: two distinct processes with the same pid, the same wall-clock start to the microsecond, the same monotonic stamp (impossible within one boot session for processes started at different times; across a reboot it also needs the first 8 hex digits of the boot session id to match), or an accidental collision of the 64-bit fold (about 2^-64; FNV-1a is not a cryptographic hash, but neither stamp is attacker-chosen); plus one race, a pid recycled in the microseconds between the `proc_pidinfo` and `proc_pid_rusage` calls, which yields a token that matches neither process (a supplied token then reads `pid_reused`, an unguarded inspect carries the first process's nice value under a token that names neither). The monotonic stamp was measured on one host only (macOS 26.6.2, uid 501) and, like `proc_pidinfo`, answers EPERM for another account's process, so the permission behaviour is unchanged. A zombie answers `no_such_process` (measured on macOS 26.6.2, uid 501). A thread id is accepted by `/proc` and reads that thread. The pending and blocked signal masks, the capability sets, the seccomp state and the scheduling values (policy, nice, realtime priority and allowed CPUs) belong to the thread the id names, which is the main thread for a process id; the shared pending, ignored and caught masks, the limits and the OOM values are process-wide. On macOS the libproc call is bounded: the kernel makes `proc_pidinfo` wait, uninterruptibly, while the target pid is inside its exec step, and it stalls only if another thread that holds a reference on that pid is itself blocked (read from the public kernel source, not reproduced). The call runs on one worker owned by agent-core with a 5 second deadline. At the deadline the dispatch answers `deadline_exceeded` (`CONSTRAINED`, never an empty success) and the worker is abandoned, because a blocked kernel call cannot be cancelled: it holds one agent thread (not a command worker) until the kernel releases it, and while it does, every further dispatch to any pid answers `abandoned_call_pending` instead of starting a second blocked thread. A dispatch that overlaps a healthy read of another dispatch answers `call_in_progress` instead (nothing is wrong; retry shortly). `deadline_exceeded` also answers at once, not after 5 seconds, when the worker could not be started (the agent's outstanding bounded-call ceiling or a thread-creation failure) or the read threw. When the abandoned worker returns, dispatches read normally again with no restart. The bounded call lives in agent-core because a detached thread in a plugin that can be unloaded would be a use-after-unload; the general bound for every other plugin's calls remains #3925.

**Linux masks and the status cap.** A platform with 128 signals would report `sigmasks:malformed` and no mask rows, never `OK`. A process with more than about a thousand supplementary groups can push `status` past the 16,384-byte cap, so `sigmasks`, `caps` and `seccomp` answer `<facet>:oversized` with the `target` row only and `sched` keeps its `stat`-derived row with the CPU list `-` (measured 2026-11-17 as euid 0 against a process with 5000 groups, a 25,293-byte file, on one Ubuntu 26.04.1 LTS WSL2 host, kernel 6.18.58.1-microsoft-standard-WSL2: `oom` was unaffected and other processes on the host read fine; not measured on another kernel).

**What each OS does not read.** Listing facets for Linux is a later change. On macOS this action reads only the nice value of `sched` and the other five facets are permanent `unsupported` answers (see the facet table); a mechanism that reads more (code-signing flags, sandbox state, jetsam band, per-thread scheduling) needs its own ruling and design note (#8580): the macOS SDK declares a per-thread scheduling read (another libproc flavour) and a code-signing status read (the Security framework), neither measured here and both outside this action's libproc allow-list. Windows reads only `sched`, through one limited-rights handle. On a host with more than 64 logical processors the affinity mask covers the process's primary processor group, numbered within that group, and the group is not named; both masks read zero for a process whose threads were placed outside it (as `GetProcessAffinityMask` is documented; neither was measured). The token's first part is the constant `00000000`, so two processes with one pid and the same 100 ns creation time are not told apart, which needs the system clock set back to that exact instant. Every call runs on the one agent-core worker with a 5 second deadline and the tokens of the exec limit above (`deadline_exceeded`, `abandoned_call_pending`, `call_in_progress`); no time bound is documented for these calls, and none was seen slow: 10,000 rounds of the open and the four queries over 170 live pids as LocalSystem on the measured host took at worst 560 microseconds and none took 5 seconds, in an in-process harness and not through 10,000 dispatches. An abandoned worker holds the target's process handle until the call returns, which keeps the exited process object alive until then.

#### Recorded rulings for the Windows leg

- **No `NtQueryObject` and no other `Nt*`/`Zw*` call.** No facet needs a handle's name or type and the leg opens no handle but the target process; only two `NtQueryObject` classes are documented, and a name query can block (measured in a harness on one host, never shipped code: on a synchronous pipe handle with a pending read it returned only when the read completed, about 8 seconds). A handle-listing facet needs its own design note.
- **No `DuplicateHandle`.** It is not acceptable for a read-only action: it needs `PROCESS_DUP_HANDLE`, which the process-rights documentation says lets the holder duplicate the target's own process handle and so gain full access, a duplicated handle is a live capability on the target's object, and protected processes refuse the right.
- **Protected processes are read like any other, and the plugin never refuses on its own.** The two rights asked for are not among those a protected process refuses; the Privileges row records the measured result.
- **The environment and `ReadProcessMemory` are out.** Another process's environment is reachable only by reading its memory (`PROCESS_VM_READ`), which would bring value bytes into the agent even if only key names were emitted. This leg reads no environment, and clause 6 of the routed-concern row bans the call without a new design note.

### Result status

The plugin declares a typed status in five cases: on every OS, `list`, `list_hashed`, `list_tree` and `query` when the OS gave no listing (the answer is `error|not_listed|<cause>` and the command returns 1); on Linux, `list_hashed` and `list_tree` when the agent could not read another user's `/proc` entries (WP13 UP14), and `list` and a `query` that found a match when a `name` filter had to read the image of a process whose name is cut and the read was refused; `list`, `list_hashed`, `list_tree` and a `query` that found a match, when a set filter could not be checked against a process; on every OS, `detail` when its answer is not whole; and on every OS, `open_files` when its answer is not whole. `inspect` is outside these five: it sets a status on every read, `OK` included (the rows below that begin `inspect:`), and a degraded read is `CONSTRAINED`, never an empty `OK`. Otherwise the agent records `UNDECLARED`.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNDECLARED` (default) | UNKNOWN | (empty) | `list`, `query`, `list_hashed` and `list_tree` with none of the cases below (a `query` that answered `error\|filter_unevaluated\|name` carries its failure in that row and its return code); a `detail` or `open_files` answer whose summary row says `complete`. |
| `CONSTRAINED` | PARTIAL | `processes:exe_unreadable` | `list_hashed` and `list_tree` readlink of `/proc/<pid>/exe` was refused (EACCES/EPERM) for at least one process, so its `path` and `sha256` are empty. Rows are still emitted (a kernel thread also renders with an empty path), so the status, not the rows, says the list is incomplete. The packaged Linux unit grants `CAP_SYS_PTRACE` (ADR-3009); this is the expected answer of an agent without it (a dev launch, a container, a unit with it opted out; the dev installer grants none). **Linux only:** a refused read on macOS or Windows can still blank a row while the status stays `OK`, and other `/proc` readers are not tallied; treat `OK` there as not proof of completeness (tracked in #8165). |
| `CONSTRAINED` | PARTIAL | `processes:filter_unevaluated` | `list`, `list_hashed`, `list_tree` or a `query` that found a match left out at least one process a set filter could not be checked against: a path or digest that was not read or, on Linux and macOS, a name the kernel may have cut. |
| `CONSTRAINED` | PARTIAL | `processes:exe_unreadable,filter_unevaluated` | Both rows above in one run (Linux). A `list` or a `query` that found a match with a `name` filter reads it when the image of another user's process whose name is cut was refused: that process is then left out as unevaluated, so the two causes come together. |
| `CONSTRAINED` | PARTIAL | `processes:not_listed:<cause>` | `list`, `list_hashed`, `list_tree` or `query` over a listing the OS did not give. The cause is `os_error_<code>` (the call that starts the enumeration failed; the code is its errno, or its `GetLastError` on Windows) or `empty` (the enumeration held no process). The one answer row is `error\|not_listed\|<cause>`, the command returns 1, and `query` writes no `found` row. |
| `CONSTRAINED` | PARTIAL | `processes:detail:<list_causes>` | A `detail` answer whose summary row says `partial` or `not_listed`; the suffix is that row's `list_causes`. |
| `CONSTRAINED` | PARTIAL | `processes:open_files:<list_causes>` | An `open_files` answer whose summary row says `partial` or `not_listed`; the suffix is that row's `list_causes` (for `not_listed`, `not_listed:<cause>`). The command returns 0: the summary row is the answer. |
| `OK` | FULL | (empty) | `inspect`: The target was read, identity held across the read, and every source the facet needs was read and parsed, so at least one facet row was produced |
| `CONSTRAINED` | PARTIAL | `macos:processes:inspect:sched:nice_only` (permanent on macOS: a completed `sched` read answers `CONSTRAINED` with this token, never `OK`) / `macos:processes:inspect:sched:malformed` (a nice value outside -20 to 20, with the `target` row only) / `linux:processes:inspect:<facet>:permission_denied` / `linux:processes:inspect:<facet>:read_failed` / `linux:processes:inspect:<facet>:malformed` / `linux:processes:inspect:<facet>:oversized` / `linux:processes:inspect:resource_limits:unknown_row` | `inspect`: A source of the requested facet was refused, failed, was over its byte cap, or was missing a required key or had an invalid value; the rows that were produced are returned. A required key (every `Sig*`, every `Cap*`, `Seccomp`, `Cpus_allowed_list`, both OOM values, the limits header) that is absent or invalid reads `<facet>:malformed`, so no facet answers `OK` with nothing in it. `resource_limits:unknown_row` means a limits line this plugin does not know was counted and not shown |
| `CONSTRAINED` | PARTIAL | `windows:processes:inspect:sched:class_and_affinity` (permanent on Windows: a completed `sched` read answers `CONSTRAINED` with this token, never `OK`) / `windows:processes:inspect:sched:affinity_outside_primary_group` / `windows:processes:inspect:sched:unreadable` / `windows:processes:inspect:sched:malformed` | `inspect`: `affinity_outside_primary_group`: both affinity masks read zero, so the `sched` row carries the class and a `-` CPU list. `unreadable`: the priority-class or affinity query failed. `malformed`: a priority class outside the six, or a zero process mask beside a non-zero system mask. The last two return the `target` row only |
| `CONSTRAINED` | PARTIAL | `macos:processes:inspect:deadline_exceeded` / `macos:processes:inspect:abandoned_call_pending` / `macos:processes:inspect:call_in_progress` (and the `windows:processes:inspect:` forms) | `inspect`: The libproc call (Windows: the process-handle read) did not answer within its 5 second deadline, could not be started, or threw (`deadline_exceeded`); an earlier call hit its deadline and its worker is still blocked in the kernel, so none was started (`abandoned_call_pending`); another dispatch's healthy read is in flight, so none was started (`call_in_progress`). One `status\|inspect\|constrained\|<token>` row and no target or facet rows; never an empty success. This call read nothing, though an abandoned worker may have completed its own first call |
| `PERMISSION_DENIED` | PARTIAL | `linux:processes:inspect:permission_denied` / `linux:processes:inspect:<facet>:permission_denied` / `macos:processes:inspect:permission_denied` / `windows:processes:inspect:permission_denied` | `inspect`: The `/proc/<pid>` open or the identity read was refused (macOS: the kernel refused `proc_pidinfo` or the boot-session sysctl with EPERM or EACCES; Windows: `OpenProcess` was refused with `ERROR_ACCESS_DENIED`), or every source of the facet was refused and no facet row was produced |
| `UNAVAILABLE` | UNKNOWN | `processes:inspect:invalid_pid` / `processes:inspect:invalid_facet` / `processes:inspect:invalid_start_time` | `inspect`: The request failed validation on the agent (the command also returns 1); nothing was read |
| `UNAVAILABLE` | UNKNOWN | `linux:processes:inspect:no_such_process` / `linux:processes:inspect:no_such_process_or_hidden` / `linux:processes:inspect:identity_unreadable` / `linux:processes:inspect:pid_reused` / `linux:processes:inspect:torn_read` (and the `macos:processes:inspect:` forms of `no_such_process`, `identity_unreadable` and `pid_reused`, macOS never answering `torn_read`, and the `windows:processes:inspect:` forms of `no_such_process`, `identity_unreadable`, `pid_reused` and `torn_read`) | `inspect`: No such process (or, with `_or_hidden`, not visible to this account); identity could not be read; the pid now belongs to another process than the supplied `start_time`; or the process exited or was replaced during the read and every row was discarded |
| `UNAVAILABLE` | UNKNOWN | `macos:processes:inspect:<facet>:not_exposed_by_libproc` (`resource_limits`, `sigmasks`, `oom`) / `macos:processes:inspect:<facet>:no_os_equivalent` (`caps`, `seccomp`) | `inspect`: Permanent, not a degraded read: do not retry or alert on them. One `status\|inspect\|unsupported\|<token>` row and nothing else; nothing was read, even when a `start_time` was supplied |
| `UNAVAILABLE` | UNKNOWN | `windows:processes:inspect:resource_limits:not_exposed_for_another_process` / `windows:processes:inspect:<facet>:no_os_equivalent` (`sigmasks`, `caps`, `seccomp`, `oom`) | `inspect`: Permanent, not a degraded read: do not retry or alert on them. One `status\|inspect\|unsupported\|<token>` row and nothing else; nothing was read, even when a `start_time` was supplied |
| `UNAVAILABLE` | UNKNOWN | `linux:leg:exception` / `macos:leg:exception` / `windows:leg:exception` | `inspect`: The leg threw: one `status\|inspect\|unsupported\|<os>:leg:exception` row and the command returns 0 |

### Where the data goes

- **Instruction result (`list`/`query`).** Dispatched via `execute_instruction`/`/api/instructions/{id}/execute`, rows land in the ResponseStore (90-day default retention, `server/core/src/response_store.hpp:152`), queryable at `/api/responses/{id}`. The `list` and `query` definitions set `partialWhenConstrained`: in a result set built with a column matcher, a device whose answer was partial and held no matching row is recorded as failed (`agents_failed`), not as a device that does not run the process. A `query` that answered `error|filter_unevaluated|name` is recorded as failed too, and so is any of the four that answered `error|not_listed|<cause>`.
- **Device "Get live info" (`list_hashed`/`list_tree`).** `POST /api/v1/dex/devices/{id}/live?kind=processes` dispatches `list_hashed` synchronously (the `processes` row of the kind table in `server/core/src/live_model.cpp`, resolved by `resolve_rest_kind`); `kind=process_tree` (and the MCP tool `get_device_live` with that kind) dispatches `list_tree` the same way and, on Windows and macOS only, a second command `network_diag/connections` joined by pid (on Linux the connections carry a socket inode, so the second command is not sent and the answer says `connections_omitted`); the dashboard's Processes card dispatches `list_tree` plus `network_diag/connections` on every OS (the `process_tree` row, resolved by `resolve_dashboard_kind`, dispatched by the live run route in `server/core/src/device_routes.cpp`). All are usage-class behavioral-PII reads, audited under their own verbs (`device.live.processes`, `device.live.process_tree`). The order depends on the surface. The REST route (`kind=processes` or `kind=process_tree`) and the MCP tool `get_device_live` write the `requested` row *before* dispatch and fail closed: REST answers a 503 `Sec-Audit-Failed` and MCP a retryable error, and the command is not sent if the audit row can't persist. The dashboard's Processes card audits *after* dispatch: it sets `Sec-Audit-Failed` on a failed audit write but still renders the result.
- **Instruction result (`detail`).** The same ResponseStore path as `list`. The server splits a `processes` row into its first field and the rest, so the results table and its facet filters hold a detail row as its row kind plus one cell with the other 34 fields. Result-set column matchers split on every unescaped `|`, because `row_kind` is declared `discriminator: true`, and read every declared column; the summary row is a data row to them, with empty process columns. The definition sets `partialWhenConstrained`: a device whose answer was partial or not listed and held no matching row is recorded as failed (`agents_failed`), not as a device that does not run the process. An agent without privilege answers partial on most hosts, so it reads failed in such a set unless a row of its answer matched.
- **Data classification of `detail`.** `owner_id` (a uid or a SID), `real_uid`, `owner_name` and `elevated` are personal data: they say which person or account runs what on the device. They are ordinary rows of an `Inventory` action and are not in the Forensics read tier. `detail` is on by default on every OS; the plugin-config kill switch scoped to `processes.detail` turns this one action off.
- **Instruction result (`open_files`).** The same ResponseStore path as `list`. The definition sets `partialWhenConstrained`: a device whose answer was partial or not listed and held no matching row is recorded as failed (`agents_failed`), not as a device that has no such descriptor open. A host-wide `open_files` is partial on most busy hosts (see *The `open_files` answer*), so it reads failed in such a set unless a row of its answer matched.
- **Data classification of `open_files`.** A `path` that embeds a home directory names an account, and the addresses and ports of a socket say what a process talks to: both are personal data. They are ordinary rows of an `Inventory` action and are not in the Forensics read tier. `open_files` is on by default on every OS; the plugin-config kill switch scoped to `processes.open_files` turns this one action off.
- **Instruction result (`inspect`).** The same ResponseStore path as `list`, read with `Response:Read`. The definition sets `partialWhenConstrained`: in a result set built with a column matcher, a device whose answer was `constrained` (a completed macOS or Windows `sched` read is), `unavailable` (an `unsupported` facet answer is) or `permission_denied` and held no matching row is recorded as failed (`agents_failed`), not as a device that does not match. Not consumed by the daily sync, Echo, DEX or metrics: it runs on demand.
- **Data classification of `inspect`.** Rows are ordinary rows of an `Inventory` action and are not in the Forensics read tier. `inspect` needs no approval and is on by default on every OS; the plugin-config kill switch scoped to `processes.inspect` turns this one action off.
- **Not consumed by** daily-sync inventory, Echo, or metrics. Nothing runs on a schedule.
- **Sensitivity.** `name` rows name installed applications on the host (process/executable names — an installed-software inventory by another route, e.g. `Code Helper (Plugin)`, `svchost.exe`); `list_hashed`/`list_tree`'s `path` frequently embeds the owning account's home directory on macOS/Linux (e.g. `/Users/jsmith/.vscode/extensions/...` in the macOS sample), identifying a specific person, while `sha256` alone identifies neither a device nor a person.
- **Sensitivity of `inspect`.** Rows give the security posture of one named process on one named machine (its capability sets, seccomp state and signal handling), which is reconnaissance material. The `start_time` token embeds 8 hex digits of the per-boot random id of the machine (on macOS, of `kern.bootsessionuuid`). On macOS the second half of the token is a one-way fold of the process's wall-clock and monotonic creation stamps (not a readable time), and the rows carry only a nice value, that token and whether the pid exists; under the shipped root LaunchDaemon that read is expected not to be limited to one account's processes (root was not measured, only an ordinary account), and the capability-set, seccomp and signal-handling content described above is Linux only. On Windows the rows carry only a priority class, a CPU list, whether the pid exists and a token whose digits are the process creation time (a readable timestamp); as LocalSystem that read is not limited to one account's processes and reached protected processes on the measured host. No process name, path, command-line argument, environment value or content appears in any row.
- **Siblings:** `procfetch` (the scheduled fleet-wide hash collector, SHA-1, distinct from this plugin's on-demand SHA-256).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("crossplatform.process.list")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}` (list/query), `POST /api/v1/dex/devices/{id}/live?kind=processes` or the MCP tool `get_device_live` with `kind` `processes` (list_hashed via the live-read surface) or `process_tree` (list_tree plus the connections join).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Microsoft Windows NT 10.0.26200.0 x64 · bare-metal · 2026-09-07 · SYSTEM; the detail block: Windows 10.0.26300 x86_64, bare-metal, 2026-12-17, interactive user (elevated), filtered to a process of a well-known system account, so it holds no personal name or id; the open_files block: Windows 10.0.26300 x86_64, bare-metal, 2026-12-29, interactive user (elevated), one process of a system service, so it holds no personal name or id; the inspect block: Windows 10.0.26300 x86_64, bare-metal, 2027-01-01, LocalSystem (elevated) · leg-hash fc0aa21a90fa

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

== action=open_files pid=4036
descriptor|4036|92|directory|C:\Windows\System32|linked||none||||||||||||||
descriptor|4036|304|device|\Device\CNG|unknown||none||||||||||||||
descriptor|4036|352|file|C:\Windows\System32\en-US\svchost.exe.mui|linked|52bec445d9e2d9ece5478a5a5586fd4adbde22e75179a6d1db49f0d03a5b6d45|none||||||||||||||
descriptor|4036|592|file|C:\Windows\Registration\R000000000002.clb|linked|1d9a8b2bd5507443b53f0e5d1f9f6246a7d54417af5252098c51a20c1c9c33cb|none||||||||||||||
descriptor|4036|612|file|C:\Windows\System32\es.dll|linked|4d856b8a94abd0ce998e14119c56d74fd9c0d6c10155157ba63651ecbd1366ce|none||||||||||||||
descriptor|4036|672|file|C:\Windows\System32\stdole2.tlb|linked|815d6c50ad934a42800e52faef5207dd9352ab8c386793422682084c8f604c5d|none||||||||||||||
summary||||||||||||||complete||1|0|6|0|0|0
[result_status] UNDECLARED / UNKNOWN

== action=inspect pid=4912 facet=sched
status|inspect|constrained|windows:processes:inspect:sched:class_and_affinity
target|4912|00000000.134432397955240434|sched
sched|win_below_normal|-|-|0-15
[result_status] CONSTRAINED / PARTIAL / windows:processes:inspect:sched:class_and_affinity
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-07 · euid 501 (jsmith); the detail block: macOS 27.2.1 arm64, bare-metal, 2026-12-17, non-root, with the uid and account name replaced by placeholders; the open_files blocks: macOS 27.3.1 arm64, bare-metal, 2026-12-28, euid 501, with a home-directory path replaced by a placeholder; the inspect block: macOS 27.3.1 arm64, bare-metal, 2027-01-01, euid 501 · leg-hash fc0aa21a90fa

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

== action=open_files pid=4466
descriptor|4466|0|device|/dev/null|linked||none||||||||||||||
descriptor|4466|1|file|/Users/jsmith/work/capture.log|linked|9a65281174e7c4d34f05d01479d4f55871ea1233e796169f00e3c2893248f52b|none||||||||||||||
descriptor|4466|2|file|/Users/jsmith/work/capture.log|linked|9a65281174e7c4d34f05d01479d4f55871ea1233e796169f00e3c2893248f52b|none||||||||||||||
descriptor|4466|3|file|/private/etc/hosts|linked|c7dd0e2ed261ce76d76f852596c5b54026b9a894fa481381ffd399b556c0e2da|none||||||||||||||
summary||||||||||||||complete||1|0|4|0|0|0
[result_status] UNDECLARED / UNKNOWN

== action=inspect pid=98256 facet=sched
status|inspect|constrained|macos:processes:inspect:sched:nice_only
target|98256|774e1a60.214998440821622051|sched
sched|-|0|-|-
[result_status] CONSTRAINED / PARTIAL / macos:processes:inspect:sched:nice_only
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) aarch64 · container · 2026-09-06 · euid 0; the detail block: Ubuntu 26.04.1 LTS x86_64, vm, 2026-12-17, euid 0, with uids, account names, start times and start tokens replaced by placeholders; the open_files block: Ubuntu 26.04.1 LTS x86_64, vm, 2026-12-29, uid 990 with CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE, private PID namespace, with the lane's log and working paths replaced by placeholders; the inspect block: Ubuntu 26.04.1 LTS x86_64, vm, 2027-01-01, euid 0 · leg-hash fc0aa21a90fa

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

== action=open_files pid=2
descriptor|2|0|device|/dev/null|linked||none||||||||||||||
descriptor|2|1|device|/dev/null|linked||none||||||||||||||
descriptor|2|2|device|/dev/null|linked||none||||||||||||||
descriptor|2|3|file|/var/tmp/capture/held.log|linked|ba8b22dd0d5397b17ffd605cde668d40929fced62697b44d90beaac07459c0f7|none||||||||||||||
descriptor|2|4|file|/var/tmp/capture/big.so|linked|hash_unavailable:too_large|none||||||||||||||
descriptor|2|5|file|/var/tmp/capture/with space.so|linked|913a39cd38f353497086bcf317b12f91f93c23b51869cea763b8340b4f84cfd3|none||||||||||||||
descriptor|2|6|file|/var/tmp/capture/gone.so (deleted)|unlinked|913a39cd38f353497086bcf317b12f91f93c23b51869cea763b8340b4f84cfd3|none||||||||||||||
descriptor|2|7|file|net:[4026531833]|linked|hash_unavailable:unverifiable_filesystem|none||||||||||||||
descriptor|2|8|file|mnt:[4026532213]|linked|hash_unavailable:unverifiable_filesystem|none||||||||||||||
descriptor|2|9|file|/root/lane.lock|linked|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855|none||||||||||||||
descriptor|2|10|pipe|/var/tmp/capture/fifo|linked||none||||||||||||||
descriptor|2|11|socket|socket:[117510753]|linked||joined|tcp|127.0.0.1|45433|0.0.0.0|0|LISTEN||||||||
… 12 of 15 rows shown
[result_status] CONSTRAINED / PARTIAL / processes:open_files:hash_unavailable,hash_budget

== action=inspect pid=43 facet=caps
status|inspect|supported|-
target|43|81259134.181518312|caps
cap|inheritable|0000000000000000
cap|permitted|000001ffffffffff
cap|effective|000001ffffffffff
cap|bounding|000001ffffffffff
cap|ambient|0000000000000000
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **A listing that stops part-way, or hides processes, reads complete.** `list`, `query`, `list_hashed` and `list_tree` answer `error|not_listed|<cause>` only when the call that starts the enumeration fails or the enumeration holds no process. A walk that stops part-way (a `Process32NextW` or `readdir` failure) reads as a complete listing, and a first `Process32FirstW` failure answers `empty` without its `GetLastError` code. On Linux, `list_hashed` and `list_tree` set `CONSTRAINED`/`PARTIAL` (`processes:exe_unreadable`) when another user's `/proc/<pid>/exe` is unreadable; for an agent without `CAP_SYS_PTRACE` that is the steady state. `list` and `query` set it, as `processes:exe_unreadable,filter_unevaluated`, only when a `name` filter had to read the image of another user's process whose name is cut. On Windows and macOS a refused image-path read blanks a row's `path`/`sha256` without any status. `hidepid` hides processes rather than marking them: a pid whose `/proc/<pid>/status` cannot be opened (for example another user's process under `hidepid=1` or `2`) is omitted from the rows of every action. `hash_unavailable:pid_unverified` and `pid_exited` cover only a pid whose `/proc/<pid>/stat` could not be read while its `status` opened. A `detail` listing is short in the same way: under `hidepid=2` or above without `CAP_SYS_PTRACE` nothing is refused, so `list_verdict` can read `complete` over the agent's own processes only. Look for `hidepid=` on the `/proc` line of `/proc/self/mountinfo`.
2. **`list_hashed`/`list_tree` have no privilege-model row.** `docs/agent-privilege-model.md:83` covers `processes.fetch`/`echo.process_tree` (needing `cap_sys_ptrace` on Linux to inspect non-child processes) — that is a different action id, not present in this plugin's descriptor, so it must not be read as documenting `list_hashed`/`list_tree`. Both were captured only as root/SYSTEM/unprivileged-but-same-user, so a capture as the production unprivileged account has not been taken, with `CAP_SYS_PTRACE` (the packaged unit, ADR-3009) or without it (where `readlink(/proc/<pid>/exe)` on another user's process would be denied); add the row when it is.
3. **512 MiB hash cap refuses, not truncates.** An image over the cap is never hashed as a truncated prefix. On Linux (`hash_fd_stable` on `/proc/<pid>/exe`, which also enforces a 30 s per-image deadline), on macOS (`hash_fd_stable` on the opened image) and on Windows it reads `hash_unavailable:too_large`. On Windows and macOS an empty hash on a real, resolved `path` means "refused" (a network, device or non-fixed-drive path) or "unreadable", and the row cannot say which. A helper that timed out or was not started is named (`hash_unavailable:timeout`, `hash_unavailable:skipped`) on every OS.
4. **Row text and names.** Every action (`list`, `query`, `list_hashed`, `list_tree`) builds its rows in `processes_rows.hpp`: `|`, CR and LF in a name or path become a space and a trailing backslash becomes `/` (it would otherwise glue onto the next `|`). Interior backslashes are kept, so a Windows path stays readable (the same backslash rule as `procfetch`, `wmi`, `installed_apps`, `network_config` and `filesystem`; unlike them, `processes` folds a `|` to a space because its consumers split rows on a raw `|`). `list`/`list_hashed`/`list_tree` report the full resolved executable path as `name` when one was found, else the 16-byte-truncated `p_comm` (`enumerate_processes` in `processes_plugin.cpp`) — a consumer joining on `name` across OSes gets a path on macOS and a bare filename on Windows/Linux. `detail` reports the kernel's process name on every row, so its `name` filter and `list`'s can select different processes on macOS.
5. **`open_files` gaps.** On Windows it lists File-object handles only (keys, events, sections and the like are not listed, what Windows cannot describe reads as kind `other`, and a handle that does not answer inside its stall wait is a row of kind `other` with an unreadable name, counted as `handles_stalled`). A UNIX-domain socket is listed with no path and no peer; ADR-3012 keeps this limit, since the Linux table of them is an unbounded text read and the other route to it is a new syscall surface. A Windows path is shown under its drive letter only when a volume's NT device name starts it and the names read gave that volume a mount point: a path on another volume, a network path (`\Device\Mup\...`) or a path read while the names read did not complete stays in the NT form. A host-wide `open_files` is usually partial, since the time budget cannot hash every open file of a busy host, and the largest file one hash reads follows the action time left, so a file that was hashable early in a run can read `hash_unavailable:too_large` late in it. The `sha256` filter covers regular files only: anonymous memory (a memfd, a shared-memory object) is never hashed and never matches, and a file on a filesystem the hash does not trust is counted as unevaluated, not as a miss. On a kernel that cuts kernel-thread names at 15 bytes, a `name` value that lies wholly after the cut is not matched for a kernel thread, which has no image to name it whole, and is not counted as unevaluated.

   **Under `kind=mapped`.** On Windows a mapping has only the kernel's name for its file, so the file is identified by opening that name between two reads of it. A row whose two reads differ carries no digest. The reads are not one atomic step: a local actor who can rename files in that folder between them can make one listing identify another file (ADR-3012 D4). Only names on a local disk volume are opened. The digest is of the file on disk, never of pages in memory, so code changed in memory is not seen. A process that runs `exec` during its walk has no rows and reads `process_changed` on macOS when the image differs and on Linux when the code or stack addresses differ; a macOS process that runs the same image again, and a Linux process whose addresses do not move (address randomisation off), are not seen.

   On Linux, a file that is reachable only in another mount namespace (a container) or that sits on a btrfs subvolume reads `hash_unavailable:path_unavailable`, and one on an overlay reads `hash_unavailable:unverifiable_filesystem`; both make the answer partial. The kernel adds ` (deleted)` to a deleted file's path and the row reads `unlinked`; a file whose own name ends that way reads the same, and a newline is written by the kernel as `\012` and read back as a newline. On macOS a library served from the dyld shared cache has no row: on the measured host a listing held the executable and the libraries loaded from their own files.

   On Linux and macOS only executable mappings of a file are listed, never anonymous memory, `[vdso]` or data mappings. On Windows every file mapped as an image is listed, whatever its page protection and whether or not the loader mapped it; a data file mapped executable is not. A process with more than 4,096 distinct mapped files is cut (`process_descriptor_cap`), as is a Linux process whose `maps` file is over 16 MiB, which then has no row.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/processes/src/processes_detail_answer.hpp` · `agents/plugins/processes/src/processes_detail_rows.hpp` · `agents/plugins/processes/src/processes_filters.hpp` · `agents/plugins/processes/src/processes_inspect_legs.hpp` · `agents/plugins/processes/src/processes_inspect_linux.cpp` · `agents/plugins/processes/src/processes_inspect_macos.cpp` · `agents/plugins/processes/src/processes_inspect_parsers.hpp` · `agents/plugins/processes/src/processes_inspect_windows.cpp` · `agents/plugins/processes/src/processes_name_equal_win.hpp` · `agents/plugins/processes/src/processes_open_files_answer.hpp` · `agents/plugins/processes/src/processes_open_files_rows.hpp` · `agents/plugins/processes/src/processes_plugin.cpp` · `agents/plugins/processes/src/processes_rows.hpp`
- Definitions: `content/definitions/process_introspect.yaml` · `content/definitions/processes.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: `tests/test_processes_definition.py` · `tests/test_processes_inspect_definition.py` · `tests/test_processes_inspect_no_task_port_lexical.py` · `tests/unit/test_processes_detail_answer.cpp` · `tests/unit/test_processes_detail_rows.cpp` · `tests/unit/test_processes_filters.cpp` · `tests/unit/test_processes_inspect_legs.cpp` · `tests/unit/test_processes_inspect_local_dispatcher.cpp` · `tests/unit/test_processes_inspect_parsers.cpp` · `tests/unit/test_processes_local_dispatcher.cpp` · `tests/unit/test_processes_open_files_answer.cpp` · `tests/unit/test_processes_open_files_rows.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/10952-processes-list-query-row-kind.fixed.md` · `changelog.d/10952-processes-stat-read-exit.fixed.md` · `changelog.d/2026-12-16-processes-detail-and-filters.added.md` · `changelog.d/2026-12-16-processes-filter-refusals.changed.md` · `changelog.d/2026-12-17-processes-list-cut-names.changed.md` · `changelog.d/2026-12-17-processes-query-cut-names.fixed.md` · `changelog.d/2026-12-20-processes-failed-listing.fixed.md` · `changelog.d/2026-12-22-processes-filter-judging.fixed.md` · `changelog.d/2026-12-22-processes-open-descriptors-action.added.md` · `changelog.d/2026-12-28-processes-mapped-kind.added.md` · `changelog.d/2026-12-28-processes-open-descriptors-gaps.fixed.md` · `changelog.d/2026-12-31-processes-inspect-action.changed.md` · `changelog.d/2026-12-31-processes-inspect-fixes.fixed.md`
<!-- END GENERATED -->
