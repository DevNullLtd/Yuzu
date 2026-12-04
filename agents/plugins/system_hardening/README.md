# system_hardening

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Exploit-mitigation and kernel-hardening posture, and Windows ETW trace sessions (read-only) |
| **Version** | 1.1.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.system_hardening.posture, windows.system_hardening.trace_sessions) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `posture` (definition `crossplatform.system_hardening.posture`) · `trace_sessions` (definition `windows.system_hardening.trace_sessions`) |
| **Security** | securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator, security-admin · author: content-author |
<!-- END GENERATED -->

## How it works

`posture` reads a fixed list of exploit-mitigation and kernel-hardening settings and writes one row per setting: `posture|<os>|<key>|<raw>|<state>`. It takes no parameters, so no request text reaches a path or a registry name, and it never starts a process. Linux reads 13 `/proc/sys` files, macOS reads 4 `sysctl` values with `sysctlbyname`, and Windows decodes two system-wide mitigation registry values and asks Windows about the agent's own process. Each key reads as a **value** with a state, as **`absent`** (the OS definitively says the key is not there) or as **`unreadable`** (the read failed). A failed read is never reported as absent, and a not-found counts as absence only where the surface being read is itself confirmed present. The state describes the hardening, not the raw number: `kernel.sysrq=0` is `enabled`, `kern.coredump=1` is `disabled`.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server, authz Security Read"]
  SRV -->|"gRPC over mTLS"| EX["system_hardening execute: posture or trace_sessions"]
  EX --> WIN["Windows leg: RegQueryValueExW on MitigationOptions and MitigationAuditOptions under Session Manager kernel, GetProcessMitigationPolicy on the agent process"]
  EX --> MAC["macOS leg: sysctlbyname on 4 allowlisted keys"]
  EX --> TRC["Windows trace_sessions: bounded QueryAllTracesW in agent-core, names only from a closed allowlist, a count for every other session"]
  EX --> LIN["Linux leg: reads of 13 allowlisted proc sys files, statfs procfs check before a not-found counts as absent"]
  WIN & MAC & LIN --> ROWS["posture rows with raw value and state, status OK, CONSTRAINED or PERMISSION_DENIED"]
  TRC --> TROWS["session and summary rows, status OK, CONSTRAINED restricted_view or PERMISSION_DENIED"]
  TROWS --> RS
  ROWS --> RS[("ResponseStore")] --> API["REST /api/responses"]
```

`trace_sessions` (Windows only; Linux and macOS answer one `unsupported` row) lists the host's Event Tracing for Windows sessions. It makes one `QueryAllTracesW` read, which has no timeout of its own, so the read runs in agent-core on a detached worker with a 5 second deadline and a single call in flight at a time. The array holds the lesser of the kernel's logger limit (`TraceMaxLoggersQuery`) and 256 entries, and 64 when that limit cannot be read or is reported as zero. A session name is other software's identifier, so a name reaches a row only when it is on a closed list: the Windows built-in sessions (`NT Kernel Logger`, `Circular Kernel Context Logger`, `EventLog-Application`, `EventLog-System`, `Eventlog-Security`, `DiagLog`, `GlobalLogger`, matched ASCII case-insensitively and written in the table's spelling) and Yuzu's own Echo sessions (`YuzuEchoProcEtw-`, `YuzuEchoModuleEtw-` or `YuzuEchoRegistryEtw-` followed by digits). Every other session the query returned is only counted, as `other_sessions`. No provider, log file path, GUID or process is read into a row. The rows are `session|<name>|<logger_mode>|<events_lost>|<rt_buffers_lost>|<buffers>|-|-|-` for each listed session and one `summary|-|-|-|-|-|<other_sessions>|<slots_used>|<slots_max>`; `logger_mode` is the session's raw mode bits as read, the secure-mode bit (`0x80`) included.

### What is read and how absence is decided

- **Linux.** `kernel.randomize_va_space`, `kernel.kptr_restrict`, `kernel.yama.ptrace_scope`, `kernel.dmesg_restrict`, `kernel.unprivileged_bpf_disabled`, `kernel.sysrq`, `fs.protected_hardlinks`, `fs.protected_symlinks`, `fs.protected_fifos`, `fs.protected_regular`, `fs.suid_dumpable`, `kernel.perf_event_paranoid`, `kernel.bpf_stats_enabled`. The BPF JIT hardening key is deferred until the agent has a privileged read path (#8971). One table maps each key to its path; there is no directory walk. A file that opens but is not a regular file (a FIFO, device or directory mounted at the path) is never read and reads `unreadable` with `<key>:not_regular`. An `ENOENT` is `absent` only when `statfs` confirms that the key's nearest existing directory, up to `/proc/sys`, is a mounted procfs; otherwise it becomes `ENODEV` and the key reads `unreadable` with `<key>:errno_19`. If that confirmation `statfs` is itself refused (`EACCES` or `EPERM`, as a seccomp profile or an LSM can do), the refusal is kept and the key reads `unreadable` with `<key>:eacces`.
- **macOS.** `kern.securelevel`, `kern.coredump`, `kern.sugid_coredump`, `kern.bootargs`. `kern.nx` is deliberately not read: it is an unknown oid on Apple Silicon. An empty `kern.bootargs` is a successful read of an empty string, not a failure.
- **Windows.** The `MitigationOptions` and `MitigationAuditOptions` values under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel`, decoded into `mitigation.<policy>` and `mitigation_audit.<policy>` rows, and `GetProcessMitigationPolicy` on the agent's own process for the `self.*` rows (DEP, ASLR, CFG). No other process is enumerated. A not-found VALUE is `absent`, but a not-found `Session Manager\kernel` KEY, which exists on every install, reads `unreadable` with `<name>:key_missing`. From `GetProcessMitigationPolicy`, `ERROR_NOT_SUPPORTED` is `absent`, while `ERROR_INVALID_PARAMETER` reads `unreadable` with `<name>:win32_87`, because every supported target (Windows 10 and later, x64) implements the three policies and the error can only mean a malformed call.

Absence is not a failure: an `absent` row adds no reason token and does not lower the result status. A host that lacks an optional key (Linux without Yama, a default Windows install with no `MitigationOptions`) reports `OK`. Each `unreadable` row carries one reason token. The one token that belongs to no row is the Linux backstop `proc_sys:not_visible`: every Linux key `ENOENT` on a confirmed procfs keeps every row `absent` but reports `CONSTRAINED`.

### What you can decide with it

| Question | Where to look | What a result means |
|---|---|---|
| Is memory-layout randomization and exploit hardening on? | Linux `kernel.randomize_va_space`, `kernel.kptr_restrict`, `fs.suid_dumpable`; Windows `mitigation.dep`, `mitigation.aslr_*`, `mitigation.cfg` | Linux and macOS states read directly (`enabled`, `partial`, `disabled`). On Windows, `default` or `absent` means no system-wide override is set and the OS defaults apply; it does not mean unprotected |
| Can local users inspect or attach to other processes? | Linux `kernel.yama.ptrace_scope`, `kernel.dmesg_restrict`, `kernel.kptr_restrict`, `kernel.unprivileged_bpf_disabled` | `ptrace_scope` `absent` means the kernel does not expose the Yama setting (not built in or not active); the plugin cannot tell which |
| Can local users profile the kernel, and is BPF run-statistics accounting on? | Linux `kernel.perf_event_paranoid`, `kernel.bpf_stats_enabled` | `perf_event_paranoid` reads as a state; `bpf_stats_enabled` is informational, so read its raw value |
| Are link and temp-directory tricks blocked? | Linux `fs.protected_*` | The four keys are independent; `disabled` on any one leaves that class open |
| Are core dumps and boot overrides locked down? | macOS `kern.coredump`, `kern.sugid_coredump`, `kern.bootargs`; Linux `fs.suid_dumpable` | A non-empty macOS `kern.bootargs` is `unmodelled` and the raw column carries the whole string |
| Can the keyboard trigger kernel functions (reboot, crash dump, process kill)? | Linux `kernel.sysrq` | `enabled` is `0` (all off), `disabled` is `1` (all on), `partial` is a bitmask of allowed functions |
| Is the agent process itself hardened? | Windows `self.*` | These describe the agent process only, not the host |

**Linux keys.** The state follows the kernel's documented value meanings.

| Key | What it limits | `enabled` | `partial` | `disabled` |
|---|---|---|---|---|
| `kernel.randomize_va_space` | Predictable memory addresses for exploits (ASLR) | `2` full randomization | `1` | `0` off |
| `kernel.kptr_restrict` | Kernel addresses visible to local users | `2` hidden from all | `1` hidden from unprivileged users | `0` exposed |
| `kernel.yama.ptrace_scope` | One process attaching to another's memory | `1` to `3` (descendants only, admin only, or none) | - | `0` any same-user process |
| `kernel.dmesg_restrict` | Reading the kernel log without privilege | `1` | - | `0` |
| `kernel.unprivileged_bpf_disabled` | Unprivileged eBPF programs | `1` or `2` | - | `0` allowed |
| `kernel.sysrq` | Keyboard-triggered kernel functions | `0` all off | `2` to `511` a function bitmask | `1` all on |
| `kernel.perf_event_paranoid` | Performance-monitoring events for users without `CAP_PERFMON` | `2` or higher | `0` or `1` | `-1` all events allowed |
| `kernel.bpf_stats_enabled` | Not a protection: an accounting switch, `0` off and `1` collecting per-program run statistics; always `unmodelled`, read the raw column | - | - | - |
| `fs.protected_hardlinks` | Hard-link abuse in world-writable sticky directories | `1` | - | `0` |
| `fs.protected_symlinks` | Symlink-following abuse in world-writable sticky directories | `1` | - | `0` |
| `fs.protected_fifos` | Opening other users' FIFOs in sticky directories | `2` (also group-writable) | `1` (world-writable) | `0` |
| `fs.protected_regular` | Opening other users' regular files in sticky directories | `2` (also group-writable) | `1` (world-writable) | `0` |
| `fs.suid_dumpable` | Core dumps of setuid programs leaking memory | `0` no dump | `2` root-readable only | `1` any dump |

**macOS keys.** `kern.securelevel`: `2` is `enabled`, `1` is `partial`, `-1` or `0` is `disabled` (the captured Mac reads `0`, so its row is `disabled`). `kern.coredump` and `kern.sugid_coredump`: `0` is `enabled` (dumps off), `1` is `disabled`. `kern.bootargs`: empty is `enabled` (no boot-argument overrides), anything else is `unmodelled`.

**Windows policies.** One registry value decodes into one row per policy, because the first 8 bytes are a map of 16 two-bit nibbles in the kernel's policy order: `dep`, `sehop`, `force_relocate_images`, `heap_terminate`, `aslr_bottom_up`, `aslr_high_entropy`, `strict_handle_checks`, `win32k_system_call_disable`, `extension_point_disable`, `prohibit_dynamic_code`, `cfg`, `block_non_microsoft_binaries`, `font_disable`, `image_load_no_remote`, `image_load_no_low_label`, `image_load_prefer_system32`. A nibble is a tri-state override: `0` is `default` (not set), `1` is `on`, `2` is `off`, and `3` to `15` are `unmodelled`. Only `dep`, `sehop`, `aslr_bottom_up`, `aslr_high_entropy` and `cfg` (and the value `1`) are confirmed on hardware; the other positions are inferred by order. Each further 8 bytes of a longer value appear as an `ext_q<n>` row (`default` when zero, otherwise `unmodelled`). The `self.*` rows read the agent's own mitigation flags: `self.dep`, `self.aslr_bottom_up`, `self.aslr_force_relocate`, `self.aslr_high_entropy`, `self.cfg`, `self.cfg_export_suppression`, `self.cfg_strict_mode`, each `on` or `off`, with the raw flags word in decimal.

**What `trace_sessions` tells you.** Whether the trace sessions Windows itself depends on are running (the EventLog sessions, `DiagLog`, the kernel loggers) and whether they are losing events or buffers (`events_lost`, `rt_buffers_lost`), whether Yuzu's own Echo sessions are present, how many other sessions exist, and how close the host is to its session limit (`slots_used` of `slots_max`). It does not say who owns an unlisted session or what it traces, and it does not report providers.

**What it cannot tell you.** The plugin does not report Linux LSM state (SELinux, AppArmor), macOS SIP or Gatekeeper (see `platform_security`), the mitigations of any process other than the agent, or whether a Windows override is effective on a given binary. `OK` means no key failed to read; it is not a hardening score.

### Diagrams

#### Linux read of one key

```mermaid
flowchart TD
  A["open the key file read-only and non-blocking"] --> B{"open result"}
  B -->|"opened"| C{"regular file?"}
  C -->|"no"| U1["unreadable, key:not_regular"]
  C -->|"yes"| V["read at most 256 bytes, trim, map to a state"]
  B -->|"ENOENT"| D{"nearest existing directory up to /proc/sys is procfs?"}
  D -->|"yes"| AB["absent, no token"]
  D -->|"no"| U2["unreadable, key:errno_19"]
  D -->|"statfs refused"| U3["unreadable, key:eacces"]
  B -->|"EACCES or EPERM"| U4["unreadable, key:eacces, status PERMISSION_DENIED"]
  B -->|"other errno"| U5["unreadable, key:errno_n"]
  AB --> Z["every key absent adds proc_sys:not_visible"]
```

This is the check that stops a hidden or replaced `/proc/sys` (a `ProcSubset=pid` mount, a tmpfs overmount, a container that does not expose it) from reading as "every mitigation absent". The every-key-absent backstop covers the remaining case of a confirmed procfs that has none of the keys. A FIFO or device placed at a key path is handled without blocking.

#### Windows decode

```mermaid
flowchart TD
  K["open Session Manager kernel key"] -->|"not found"| KM["both registry rows unreadable, name:key_missing"]
  K -->|"opened"| Q["read MitigationOptions and MitigationAuditOptions"]
  Q -->|"value not found"| A["absent row, no token"]
  Q -->|"REG_BINARY or 8-byte REG_QWORD"| N["first QWORD into 16 nibbles, extra QWORDs as ext_q rows"]
  Q -->|"other type or bad size"| U["unreadable, name:type_n or a decoder token"]
  P["GetProcessMitigationPolicy for DEP, ASLR, CFG on the agent process"] -->|"success"| S["self.dep, self.aslr_*, self.cfg* rows"]
  P -->|"ERROR_NOT_SUPPORTED"| A2["absent row"]
  P -->|"ERROR_INVALID_PARAMETER"| U2["unreadable, name:win32_87"]
```

The registry half reports the system-wide override; the process half reports the agent's own effective flags. On a default install the two registry values do not exist, so both rows read `absent` and the run is `OK`.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `posture` | ✅ supported · rung 1 · HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel mitigation registry + GetProcessMitigationPolicy (agent process) | ✅ supported · rung 1 · allowlisted sysctlbyname reads (kern.securelevel/coredump/sugid_coredump/bootargs) | ✅ supported · rung 1 · allowlisted /proc/sys reads (open/read, errno-classified absent/unreadable; a missing key is absent only when statfs confirms its nearest existing directory is procfs) |
| `trace_sessions` | 🟡 constrained · rung 1 · QueryAllTracesW over an array sized from the kernel's logger limit (bounded read in agent-core); a session is named only when it is on a closed allowlist, every other session is a count | ⛔ unsupported | ⛔ unsupported |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`posture` / Windows** — Rig-verified 2026-09-21: MitigationOptions/MitigationAuditOptions are ABSENT on a default Windows 11 install (rows read `absent`, not a failure); a present value decodes as 16 two-bit nibbles (dep, sehop, aslr_bottom_up, aslr_high_entropy and cfg confirmed on hardware); GetProcessMitigationPolicy succeeds for DEP/ASLR/CFG on x64.
- **`trace_sessions` / Windows** — Names outside the allowlist are a count only; private in-process sessions and sessions the account may not query are not returned or counted; the listing is complete only as LocalSystem or an elevated administrator and any other account is reported restricted_view. Probed 2026-11-28 on one Windows 11 host: LocalSystem and an elevated administrator read 32 sessions, a virtual service account in Performance Log Users, Event Log Readers and Performance Monitor Users read 25, a virtual account with no group read 0 (return code 0).
- **`trace_sessions` / macOS** — Windows-only: ETW sessions are a Windows feature
- **`trace_sessions` / Linux** — Windows-only: ETW sessions are a Windows feature
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442) | None documented for `posture` (`docs/agent-privilege-model.md`). `trace_sessions` is complete only as LocalSystem or an elevated administrator; no group the privilege model plans for the service account (Performance Log Users, Event Log Readers, Performance Monitor Users) makes it complete | `NT AUTHORITY\SYSTEM` on a bare-metal Windows 11 Pro host (10.0.26200): probe 2026-09-21, posture sample captured 2026-09-24 and recaptured 2026-12-02 with `trace_sessions` (`docs/samples/windows.txt`); the mitigation probe summary is in the `system_hardening_win.cpp` banner. `trace_sessions`, measured on one Windows 11 host (10.0.26200) on 2026-11-28, three runs each, identical every run: as LocalSystem, 32 sessions (all five allowlisted built-ins present there, 9 with the secure-mode bit); as an elevated administrator, the same 32 names in three back-to-back runs; as a virtual service account in Performance Log Users, Event Log Readers and Performance Monitor Users (the group set planned for `NT SERVICE\YuzuAgent`), 25 of those 32 (7 missing, none extra), 1 of the 5 allowlisted built-ins present and 3 secure-mode sessions, reported `restricted_view`; as a virtual account with no group, 0 sessions with return code 0 (the raw API probe: the built plugin was not run as this account, and by the status rule below it would report `restricted_view`). Microsoft's documented query class (Performance Log Users and the service principals) is therefore not sufficient on that host. LocalService and NetworkService are unmeasured and report `restricted_view`. The kernel logger limit read 128 under every identity, and the worst healthy call took 35 ms. The built plugin run as a local account in those three groups (a scheduled task) read 26 sessions and reported `restricted_view`; that run is recorded in the pull request, not a committed sample | `ERROR_FILE_NOT_FOUND`/`ERROR_PATH_NOT_FOUND` on a registry value reports that row `absent` with no token (the default state of a fresh install), as does `ERROR_NOT_SUPPORTED` from `GetProcessMitigationPolicy` for that `self.*` row; `ERROR_INVALID_PARAMETER` reports it `unreadable` with `<name>:win32_87`; `ERROR_ACCESS_DENIED` reports it `unreadable` with `<name>:access_denied` and the action reports `PERMISSION_DENIED`/`PARTIAL`; any other Win32 error reports `unreadable` with `<name>:win32_<n>`. A not-found on the `Session Manager\kernel` key itself reports both registry rows `unreadable` with `<name>:key_missing` and the action reports `CONSTRAINED`/`PARTIAL`: that key exists on every install, so its absence is never a clean answer. For `trace_sessions`, `ERROR_ACCESS_DENIED` from the query reports `PERMISSION_DENIED`/`PARTIAL` with `trace_sessions:access_denied`; a successful read by any account that is not LocalSystem or an elevated administrator reports `CONSTRAINED`/`PARTIAL` with `trace_sessions:restricted_view` (the OS refused nothing, so this is never `PERMISSION_DENIED`) |
| macOS | agent daemon, root today (LaunchDaemon carries no `UserName` key, `docs/agent-privilege-model.md` TL;DR); this plugin's reads need no elevation beyond that default | None; `sysctlbyname` reads of these keys are unprivileged | 2026-09-23, bare-metal Mac, unprivileged (euid 501): real capture (`docs/samples/macos.txt`). No root-privileged run has been captured, so the root identity above is the documented production default, not a measured one | `EPERM` reports the key `unreadable` with reason `<key>:eacces` and the action reports `PERMISSION_DENIED`/`PARTIAL`; an unknown oid (`ENOENT`) reports it `absent` with no token and leaves the result unchanged |
| Linux | agent daemon, dedicated unprivileged account (the agent never runs as root on Linux) | None; the thirteen allowlisted `/proc/sys` files are world-readable on the measured kernel 6.18.58.1 (2026-11-28). On older kernels the four `fs.protected_*` files were root-only (mode 0600), so a non-root agent there reads them `unreadable` (`<key>:eacces`) and the action reports `PERMISSION_DENIED`; that is from kernel history and was not measured here | 2026-11-30, Ubuntu 26.04.1 x86_64 VM, kernel 6.18.58.1, non-root (`euid 65534`, host network namespace): a real live capture of the built `.so` with the shipped thirteen-key allowlist (`docs/samples/linux.txt`), ending `OK`/`FULL`; one further key is held back pending #8971. Further hand runs during development (with the then eleven keys, a tmpfs over `/proc/sys` and a `subset=pid` procfs each gave eleven `errno_19` rows and `CONSTRAINED`/`PARTIAL`; a tmpfs over `/proc/sys/kernel` made only the six `kernel.*` keys `unreadable`; the ten keys then present on kernel 7.0 read world-readable, mode 0644, as a non-root user, uid 65534, in a container) are not captured in a committed file; the surface check itself is covered by a fake-statfs unit test (`tests/unit/test_system_hardening_parsers.cpp`) | `EACCES`/`EPERM` reports the key `unreadable` with reason `<key>:eacces` and the action reports `PERMISSION_DENIED`/`PARTIAL`; a leaf that is not a regular file reports `unreadable` with `<key>:not_regular`; any other errno reports `unreadable` with `<key>:errno_<n>`; a missing file (`ENOENT`, for example `kernel.yama.ptrace_scope` on a kernel that does not expose Yama) reports it `absent` with no token, but only once `statfs` confirms the nearest existing directory above it is a mounted procfs, otherwise it is remapped to `ENODEV` and reads `unreadable` with `<key>:errno_19` (a refused confirmation `statfs` is never downgraded to `ENODEV`; it reads `unreadable` with `<key>:eacces`). If EVERY key reads `ENOENT` on a confirmed procfs, one additional `proc_sys:not_visible` token downgrades the result to `CONSTRAINED` (each row still reads `absent`) |

Binaries and subprocesses: none. Every leg is an in-process read (`/proc/sys`, `sysctlbyname`, the Windows registry API and `GetProcessMitigationPolicy`); no `sysctl`, `reg` or PowerShell binary is run. Network: none.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
Neither action takes parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows, one per allowlisted key, in allowlist order, written via `write_output()`. The first field is the fixed literal `posture`, then `<os>`, `<key>`, `<raw>` and `<state>`. `<raw>` is `-` when nothing was read (`absent` or `unreadable`); a raw value that was read passes through the shared untrusted-output escaper, with newlines and NULs folded to spaces so no value can split or cut a row. A Linux value is judged whole (whitespace trimmed from both ends), never on its first line, and emptiness on macOS is judged on the whole value, so `"\n-v"` is `unmodelled`, not `enabled`.

- **Windows row names.** A value that was not decoded (absent or unreadable) reports one row under its registry row name, `mitigation_options` or `mitigation_audit_options`, and a failed self policy one row under `self.dep`, `self.aslr` or `self.cfg`. Windows rows can outnumber the allowlist, because one registry value decodes into one row per policy field.
- **`unmodelled`.** A value that was read but cannot be interpreted, or that is not a protection (`kernel.bpf_stats_enabled` always reads `unmodelled`; read its raw column): non-numeric, empty or out-of-range text on Linux and macOS, or a Windows nibble with no modelled meaning. A Windows blob whose structure cannot be decoded at all (empty, odd length, not QWORD-aligned, oversized) is `unreadable` with a reason token.
- **Return codes.** The action returns 0 for every data-level outcome: an unreadable key is a degraded result and an absent key is not a failure. Return 1 happens in two cases. An unknown action name returns 1 with the single row `unknown action: <name>`. An internal exception (any leg) returns 1, adding a `constrained|<os>|internal_error|-|unreadable` row (the same five fields as every other row) after any rows already written.

`trace_sessions` writes nine pipe-delimited fields on every row, `-` where a field does not apply: `session` rows (one per listed session, in the OS's order) fill the name, mode and counters; exactly one `summary` row fills `other_sessions`, `slots_used` and `slots_max`. `other_sessions` is the number of sessions the query returned whose names are not on the list; under `trace_sessions:restricted_view` it is a lower bound, because the account can only query some sessions. `slots_used` is the kernel's count of sessions on the host, and is `-` under `restricted_view` (the count is then only what that account may query). When the array was full (`trace_sessions:session_array_full`), `slots_used` minus the session rows and `other_sessions` is the number of sessions never returned, whose listing is unknown. When the read gave no answer the summary row is all dashes and the status says why. Non-Windows hosts answer one `unsupported|-|-|-|-|-|-|-|-` row, and an internal error adds a `constrained|-|-|-|-|-|-|-|-` row.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.system_hardening.posture` — `row_kind|os|key|raw|state`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `posture` `constrained` | Windows, Linux, macOS | `posture` | Row family: `posture` (one per allowlisted key) or `constrained` (an internal-error row: `os` is the host leg, `key` is `internal_error`, `state` is `unreadable`). |
| `os` | string | `linux` `macos` `windows` | Windows, Linux, macOS | `linux` | The leg that produced the row. |
| `key` | string | - | Windows, Linux, macOS | `kernel.randomize_va_space` | Allowlisted key: a sysctl name (Linux, macOS) or a policy name (Windows: mitigation.<policy> and mitigation_audit.<policy> from the registry, self.<policy> from the agent process; a registry value that was not decoded (absent or unreadable) reports under mitigation_options or mitigation_audit_options, and a failed self policy under self.dep, self.aslr or self.cfg; the trailing QWORDs of a longer registry blob appear as ext_q<n> rows). |
| `raw` | string | - | Windows, Linux, macOS | `2` | The raw value read (integer, string, or 0x-prefixed hex on Windows); "-" when nothing was read (absent or unreadable). An empty macOS kern.bootargs is a successful read and an empty column. |
| `state` | string | `enabled` `disabled` `partial` `on` `off` `default` `unmodelled` `absent` `unreadable` | Windows, Linux, macOS | `enabled` | Linux and macOS: enabled/disabled/partial describe the hardening (enabled = protection on, partial = on at a weaker level), not the sysctl value. Windows: on/off/default, because a system-wide mitigation nibble is a tri-state override (not set / always on / always off), not a hardening level. unmodelled = a value was read that this table has no interpretation for. absent = the key does not exist here (only where the surface being read is confirmed present). unreadable = the read failed, or the surface itself (a hidden /proc/sys, a missing Session Manager\kernel key) was not there. |

**`windows.system_hardening.trace_sessions` — `row_kind|name|logger_mode|events_lost|rt_buffers_lost|buffers|other_sessions|slots_used|slots_max`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `session` `summary` `unsupported` `constrained` | Windows | `session` | Row family: `session` (one per allowlisted session), `summary` (exactly one; all dashes when the read gave no answer), `unsupported` (an OS with no ETW) or `constrained` (an internal error). |
| `name` | string | - | Windows | `EventLog-System` | The session name, only on a `session` row and only for an allowlisted name (a Windows built-in in its table spelling, or a Yuzu Echo session name); "-" elsewhere. |
| `logger_mode` | string | - | Windows | `0x98800180` | The session's raw LogFileMode bits as 0x-prefixed 8-digit hex, reported as read (the secure-mode bit 0x80 included); "-" on a non-session row. |
| `events_lost` | string | - | Windows | `0` | Events the session lost (decimal); "-" on a non-session row. |
| `rt_buffers_lost` | string | - | Windows | `0` | Real-time buffers the session lost (decimal); "-" on a non-session row. |
| `buffers` | string | - | Windows | `2` | The session's buffer count (decimal); "-" on a non-session row. |
| `other_sessions` | string | - | Windows | `3` | summary: the number of sessions the query returned whose names are not on the allowlist (a lower bound under `trace_sessions:restricted_view`; a session the array could not hold is not counted here). "-" on every other row. |
| `slots_used` | string | - | Windows | `12` | summary: the number of session slots in use on the host, "-" when the caller is not LocalSystem or an elevated administrator (the kernel's count is then only what that account may query) and when no read happened. |
| `slots_max` | string | - | Windows | `128` | summary: the host's session limit as the kernel reports it, "-" when it could not be read or is reported as zero (the session array then holds 64 entries). |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | `FULL` | — | No key was `unreadable`: every key was either read or `absent`, except that every Linux key `absent` on a confirmed procfs is the `proc_sys:not_visible` backstop (`CONSTRAINED`, next row). An absent key adds no reason token, so a host that lacks an optional key (Yama not exposed by the Linux kernel, `MitigationOptions` never written on a default Windows install) still reports `OK`. |
| `CONSTRAINED` | `PARTIAL` | `<key>:errno_<n>`, `<key>:not_regular`, `<name>:win32_<n>`, `<name>:key_missing`, `<name>:type_<n>`, `<name>:oversized`, `proc_sys:not_visible` | At least one key was `unreadable`, or the Linux backstop fired, and none was refused. The reason lists one `<key>:<cause>` token per unreadable key, whose row reads `unreadable`; `proc_sys:not_visible` alone means every Linux key read `absent` on a confirmed procfs, with no `unreadable` row. Windows decoder failures (`empty_blob`, `odd_length`, `not_qword_aligned`, `oversized`) appear as `<name>:<token>`. |
| `CONSTRAINED` | `PARTIAL` | `internal_error` | Any leg: an unexpected exception escaped a leg and was contained in `execute()`; the action returns 1 with the row `constrained\|<os>\|internal_error\|-\|unreadable`. |
| `CONSTRAINED` | `PARTIAL` | `trace_sessions:restricted_view` | `trace_sessions` read successfully as an account that is not LocalSystem or an elevated administrator. The session rows and `other_sessions` are true of what that account may query; `slots_used` is `-`. A read that returned no sessions at all with return code 0 takes this same status. |
| `CONSTRAINED` | `PARTIAL` | `trace_sessions:session_array_full` | `trace_sessions`: the host has more sessions than the array held (the lesser of the kernel limit and 256). Never retried with a larger array. |
| `CONSTRAINED` | `PARTIAL` | `trace_sessions:win32_<n>`, `slots_max:win32_<n>` | `trace_sessions`: the session query failed with another Win32 error (the summary row is all dashes), or only the logger-limit query failed or answered a zero limit (the sessions are listed and `slots_max` is `-`; `<n>` of `slots_max:win32_<n>` is then 0 for a zero limit). |
| `CONSTRAINED` | `PARTIAL` | `trace_sessions:deadline_exceeded`, `trace_sessions:call_in_progress`, `trace_sessions:abandoned_call_pending` | `trace_sessions`: the bounded read did not answer in 5 seconds, another read was in flight, or an earlier read is still blocked. The summary row is all dashes. |
| `UNAVAILABLE` | `UNKNOWN` | `trace_sessions:windows_only` | `trace_sessions` on Linux or macOS: one `unsupported` row. |
| `PERMISSION_DENIED` | `PARTIAL` | `trace_sessions:access_denied` | `trace_sessions`: `QueryAllTracesW` answered `ERROR_ACCESS_DENIED`. |
| `PERMISSION_DENIED` | `PARTIAL` | `<key>:eacces`, `<name>:access_denied` | Any leg: a read was refused — `EACCES`/`EPERM` on Linux and macOS (token `<key>:eacces`) or `ERROR_ACCESS_DENIED` on Windows (token `<name>:access_denied`). A refusal outranks every other unreadable cause in the same run; the reason still lists every unreadable key's token. |

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`. `posture` is also a gathered definition (`crossplatform.system_hardening.posture`, 300s TTL).
- **Not consumed by** daily-sync, Echo, DEX, or metrics. `trace_sessions` is a gathered definition too (`windows.system_hardening.trace_sessions`, 300s TTL).
- **Sensitivity.** Rows carry kernel and mitigation settings only: no username, path, process name or installed-software name. The values are a security-posture baseline of the host (for example ASLR off, ptrace unrestricted, core dumps enabled), which is useful to an attacker choosing an exploit, so the rows warrant the same handling as other `Security` data. `kern.bootargs`, where non-empty, echoes the host's whole boot-argument string (newlines and NULs shown as spaces).
- **`trace_sessions` sensitivity.** Rows name only sessions on the closed list and count the rest, so no other software's session name leaves the endpoint. The counts and the session limit still say how much tracing a host runs, and the logger mode and loss counters say which of the built-in logs is degraded, which is useful to an attacker choosing what to blind; the rows warrant the same handling as other `Security` data. Providers, log file paths, GUIDs and processes are never read into a row.
- **On by default, and how to turn it off.** The server seeds no kill switch for `trace_sessions`, so it dispatches on Windows unless an operator runs `PUT /api/v1/plugin-config/system_hardening/kill-switch?action=trace_sessions {"enabled":false}` (`PluginConfig:Write`, audited as `plugin_config.kill_switch.set`). The server never writes that row; it exists only when an operator sets it. The action is `Security`:Read with no approval gate.
- **Siblings:** `vuln_scan` (its configuration checks read two of the same Linux keys, `kernel.randomize_va_space` and `fs.suid_dumpable`, as pass/fail findings; this plugin reports the raw value and state) and `bitlocker` (disk encryption posture).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-12-02 · LocalSystem (elevated) · leg-hash 876faf1912b4

```
== action=posture
posture|windows|mitigation_options|-|absent
posture|windows|mitigation_audit_options|-|absent
posture|windows|self.dep|3|on
posture|windows|self.aslr_bottom_up|5|on
posture|windows|self.aslr_force_relocate|5|off
posture|windows|self.aslr_high_entropy|5|on
posture|windows|self.cfg|0|off
posture|windows|self.cfg_export_suppression|0|off
posture|windows|self.cfg_strict_mode|0|off
[result_status] OK / FULL

== action=trace_sessions
session|Circular Kernel Context Logger|0x02800480|0|0|32|-|-|-
session|Eventlog-Security|0x188001c0|0|0|2|-|-|-
session|DiagLog|0x10800180|0|0|2|-|-|-
session|EventLog-Application|0x19800180|0|0|3|-|-|-
session|EventLog-System|0x98800180|0|0|2|-|-|-
summary|-|-|-|-|-|28|33|128
[result_status] OK / FULL
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-23 · euid 501 · leg-hash 876faf1912b4

```
== action=posture
posture|macos|kern.securelevel|0|disabled
posture|macos|kern.coredump|1|disabled
posture|macos|kern.sugid_coredump|0|enabled
posture|macos|kern.bootargs||enabled
[result_status] OK / FULL
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-11-30 · euid 65534 in the host network namespace · leg-hash 876faf1912b4

```
== action=posture
posture|linux|kernel.randomize_va_space|2|enabled
posture|linux|kernel.kptr_restrict|1|partial
posture|linux|kernel.yama.ptrace_scope|1|enabled
posture|linux|kernel.dmesg_restrict|0|disabled
posture|linux|kernel.unprivileged_bpf_disabled|2|enabled
posture|linux|kernel.sysrq|176|partial
posture|linux|fs.protected_hardlinks|1|enabled
posture|linux|fs.protected_symlinks|1|enabled
posture|linux|fs.protected_fifos|1|partial
posture|linux|fs.protected_regular|2|enabled
posture|linux|fs.suid_dumpable|0|enabled
posture|linux|kernel.perf_event_paranoid|2|enabled
… 12 of 13 rows shown
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Two state vocabularies, and `absent` is reported only where the surface is confirmed present.** Linux and macOS report `enabled`, `disabled` or `partial`, while Windows reports `on`, `off` or `default` because a system-wide mitigation nibble is a tri-state override, not a hardening level, so consumers key on the `<os>` column. The three non-value states (`unmodelled`, `absent`, `unreadable`) are the same on every OS. A missing optional key (no Yama, no `MitigationOptions` on a default Windows install) adds no token and the run stays `OK`, while a hidden Linux surface or a missing Windows `Session Manager\kernel` key reads `unreadable`. The one exception is the Linux backstop: every key `absent` on a confirmed procfs adds `proc_sys:not_visible` and reports `CONSTRAINED`.
2. **`trace_sessions` cannot show everything the host traces.** Three separate statements. (1) Private in-process sessions are not returned by the query and are not counted. (2) A session the account has no permission to query is not returned and not counted: any account other than LocalSystem or an elevated administrator is flagged `restricted_view`, while a per-session deny entry against LocalSystem or an administrator leaves no signal and the read still reports `OK`. (3) The action lists sessions, not providers, so it cannot say whether the protected (PPL-only) threat-intelligence provider is in use or by whom. A session's own secure-mode bit (`0x80` in `logger_mode`) is reported as read: on the measured host all 9 sessions with the bit were returned as LocalSystem and 3 of the 9 to the group-account identity, and no rule about what the bit hides is claimed (one session without the bit was hidden from that account too). Sessions not on the list are a count only, and an Echo session with a new name prefix counts as `other_sessions` until the table is extended. This was measured on one host and one build.
3. **Windows: the self rows are the agent process only, and only part of the mitigation layout is hardware-confirmed.** The `self.*` rows describe the agent's own process, while the system-wide policy is the `mitigation.*` registry rows. Five of the sixteen nibble positions and the nibble value `1` were confirmed on hardware; the other positions and values, trailing `ext_q<n>` QWORDs, every `MitigationAuditOptions` row, a `REG_QWORD` value and Windows on ARM64 (x64 emulation) are unmeasured.
4. **Fixed allowlists, no discovery; a container reads the kernel the agent runs on.** The plugin reads only the keys listed above. The Linux keys are kernel-global, so a containerised agent (including the shipped `deploy/docker/Dockerfile.agent` image) reports the kernel it runs on: the host's under a shared-kernel runtime such as runc, the guest kernel's under Kata or a microVM, and under gVisor a synthetic procfs that may implement only some of the keys (unmeasured here; the rest would read `absent`).
5. **A privileged local actor can still mislead the Linux read.** The surface check detects a hidden or replaced `/proc/sys`, but root or `CAP_SYS_ADMIN` in the agent's mount namespace can bind a real procfs directory or a forged regular file over a key, so the value reads as that file says. A filesystem that never answers, such as an unresponsive FUSE daemon, can make the read block, and no in-plugin bound can cancel a hung system call.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/system_hardening/src/system_hardening_legs.hpp` · `agents/plugins/system_hardening/src/system_hardening_linux.cpp` · `agents/plugins/system_hardening/src/system_hardening_macos.cpp` · `agents/plugins/system_hardening/src/system_hardening_parsers.hpp` · `agents/plugins/system_hardening/src/system_hardening_plugin.cpp` · `agents/plugins/system_hardening/src/system_hardening_trace_parsers.hpp` · `agents/plugins/system_hardening/src/system_hardening_win.cpp` · `agents/plugins/system_hardening/src/system_hardening_win_parsers.hpp`
- Definitions: `content/definitions/system_hardening.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_system_hardening.hpp`
- Tests: `tests/unit/test_system_hardening_local_dispatcher.cpp` · `tests/unit/test_system_hardening_parsers.cpp` · `tests/unit/test_system_hardening_trace_parsers.cpp` · `tests/unit/test_system_hardening_win_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/2026-11-28-system_hardening-trace-sessions.added.md`
<!-- END GENERATED -->
