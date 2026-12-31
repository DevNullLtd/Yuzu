# os_info

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Reports OS name, version, build, architecture, system uptime, display version, time zone, last boot and install date |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · gathered (device.os_info.os_name, device.os_info.os_version, device.os_info.os_build, device.os_info.os_arch, device.os_info.uptime, device.os_info.os_display_version, device.os_info.timezone, device.os_info.last_boot, device.os_info.install_date, device.os_info.support_end) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `install_date` (definition `device.os_info.install_date`) · `last_boot` (definition `device.os_info.last_boot`) · `os_arch` (definition `device.os_info.os_arch`) · `os_build` (definition `device.os_info.os_build`) · `os_display_version` (definition `device.os_info.os_display_version`) · `os_name` (definition `device.os_info.os_name`) · `os_version` (definition `device.os_info.os_version`) · `support_end` (definition `device.os_info.support_end`) · `timezone` (definition `device.os_info.timezone`) · `uptime` (definition `device.os_info.uptime`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

Ten actions, each a single read with no parameters. `os_name` builds the human-facing product name: Linux reads `PRETTY_NAME` from `/etc/os-release`, else `/usr/lib/os-release`; macOS reads `ProductName`/`ProductVersion` from `SystemVersion.plist` (sysctl and literal fallbacks); Windows reads the registry `ProductName` and corrects the Windows 10→11 naming lie for builds ≥ 22000. `os_version` reports the kernel/OS version — `uname(2)` release on Linux/macOS, `RtlGetVersion` on Windows (avoids `GetVersionEx`'s manifest-dependent lies) — and on macOS additionally emits a second row, the user-facing `os_product_version`. `os_build` reads `/proc/version` (Linux), `SystemVersion.plist`'s `ProductBuildVersion` (macOS), or `CurrentBuildNumber`+`UBR` from the registry (Windows). `os_arch` reads `uname(2).machine` on Linux/macOS (raw, unnormalized) or maps `GetNativeSystemInfo` to a fixed token set on Windows. `uptime` reads `/proc/uptime`, the `KERN_BOOTTIME` sysctl, or `GetTickCount64`, and always emits both a raw second count and a formatted display string.

Four fact actions each answer exactly one `key|value` row and a typed result status:

- `os_display_version` — the release name the vendor shows: `VERSION_ID` from `/etc/os-release`, else `/usr/lib/os-release` (Linux), `ProductVersion` (macOS), `DisplayVersion` else `ReleaseId` (Windows). A system that defines no such field answers `-`.
- `timezone` — the operating system's own zone name, never an offset or an abbreviation (both change at a clock change on an unchanged host): the target of the `/etc/localtime` link after the last `zoneinfo/` on Linux and macOS (Linux answers `UTC` when the link is absent and reads the first line of `/etc/timezone` when `/etc/localtime` is a regular file), `TimeZoneKeyName` on Windows. A Windows name (`GMT Standard Time`) is not an IANA name.
- `last_boot` — the boot time in unix seconds: `btime` from `/proc/stat` (Linux), `KERN_BOOTTIME` (macOS, the same helper `uptime` uses), `SystemTimeOfDayInformation` boot time less the time spent suspended or hibernated (Windows). It does not drift between reads.
- `install_date` — unix seconds: the registry `InstallDate` (Windows), the birth time of `/` through `statx(2)` (Linux) and of `/var/db/.AppleSetupDone` (macOS). The Linux and macOS values are not installer records (see the caveats).

`support_end` reads the end-of-support date the operating system itself declares. On Linux it reads `ID`, `VERSION_ID` and `SUPPORT_END` from `/etc/os-release`, or from `/usr/lib/os-release` when the first file is missing, and answers three rows, `os_id`, `os_version_id` and `support_end` (`YYYY-MM-DD`), each `-` when there is no value. Most distributions declare no `SUPPORT_END`: the row is `-` with status `OK`, and so are all three rows on a host with neither file. A file that is there and cannot be read, or any other text in `SUPPORT_END`, answers `-` with a constrained status. Windows and macOS declare no such date: the action answers one `status|support_end|unsupported|<token>` row with status `UNAVAILABLE`.

Every Windows registry read goes through agent-core's bounded `read_hklm_values`, so a stalled registry cannot hold a dispatch worker. A registry value is read as present, absent (not found) or failed, and a failed value is never read as absent: a refused `InstallDate` is `-` with a constrained status, not "no install date", and a refused `DisplayVersion` does not fall through to `ReleaseId`. `os_name` and `os_build` answer their literal fallbacks (`Windows`, `unknown`) for an absent or failed value, and a failed value (refused, capped at 64 KiB, or of the wrong type) also sets a constrained status, so the fallback row is never read as a measured one; an absent value sets none. `os_name` reads `ProductName` and `CurrentBuildNumber`, `os_build` reads `CurrentBuildNumber` and `UBR`. A read that does not complete writes no row and returns 1.

Every leg is native in-process (ADR-3002 rung 1, zero subprocesses). The plugin does not persist OS identity as a typed daily-sync inventory record. `os_name`, `os_version`, `os_build` and `os_arch` are read in process by the `device_ci` daily sync (`sync_source_device_ci.cpp`); `os_display_version`, `timezone`, `last_boot` and `install_date` are read by it too, each on a bounded worker.

```mermaid
flowchart LR
  OP["Operator / workflow / live panel"] --> SRV["Server - authz: Inventory.Read"]
  SRV -->|"gRPC mTLS"| HOST["Agent plugin host"] --> EX["os_info.execute"]
  EX --> WIN["Windows leg - bounded registry read (CurrentVersion, TimeZoneInformation) + RtlGetVersion, NtQuerySystemInformation, GetNativeSystemInfo + GetTickCount64"]
  EX --> MAC["macOS leg - SystemVersion.plist + sysctlbyname, uname(2) + sysctl KERN_BOOTTIME, readlink, stat"]
  EX --> LIN["Linux leg - /etc/os-release + /proc/version + /proc/stat, uname(2) + /proc/uptime, readlink, statx"]
  WIN & MAC & LIN --> ROWS["key|value rows + typed status (fact actions)"] --> RS[("ResponseStore")] --> API["REST /api/responses, live JSON"]
```

### What you can decide with it

| Question | Where the answer is | What it does not tell you |
|---|---|---|
| Which release is this device on, as the vendor names it? | `os_display_version` row `os_display_version\|<value>` | The kernel or the build (`os_version`, `os_build`). `-` with status `OK` means the system defines no such field; `-` with `CONSTRAINED` means the read failed |
| Which time zone is it set to? | `timezone` row `timezone\|<name>` | A UTC offset or an abbreviation. A Windows name (`GMT Standard Time`) and an IANA name for the same place are different strings |
| When did it last start? | `last_boot` row `last_boot_epoch\|<unix seconds>` | Why it started. The value also moves when the system clock is stepped, and on Linux in a container it is the host's boot time |
| When was the operating system installed? | `install_date` row `install_date_epoch\|<unix seconds>` | An installer record on Linux or macOS: Linux gives the root filesystem's creation time and macOS the last Setup Assistant completion. Windows rewrites its value at each feature update |
| When does the operating system say its support ends? | `support_end` rows `os_id`, `os_version_id`, `support_end` (Linux) | A vendor's published lifecycle calendar. `-` with status `OK` means the distribution declares no date; Windows and macOS answer unsupported |
| Why is a fact `-`? | The result status: `CONSTRAINED` with `<os>:os_info:<fact>:<cause>` names the cause | A `-` the system defines no value for carries no cause and status `OK` |

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `install_date` | ✅ supported · rung 1 · bounded registry read: CurrentVersion InstallDate | 🟡 constrained · rung 1 · stat(2) birth time of /var/db/.AppleSetupDone | 🟡 constrained · rung 1 · statx(2) birth time of / |
| `last_boot` | ✅ supported · rung 1 · NtQuerySystemInformation SystemTimeOfDayInformation | ✅ supported · rung 1 · sysctl(2) KERN_BOOTTIME | ✅ supported · rung 1 · /proc/stat btime |
| `os_arch` | ✅ supported · rung 1 · GetNativeSystemInfo | ✅ supported · rung 1 · uname(2) | ✅ supported · rung 1 · uname(2) |
| `os_build` | ✅ supported · rung 1 · bounded registry read: CurrentVersion CurrentBuildNumber + UBR | ✅ supported · rung 1 · SystemVersion.plist + sysctlbyname | ✅ supported · rung 1 · /proc/version |
| `os_display_version` | ✅ supported · rung 1 · bounded registry read: CurrentVersion DisplayVersion, else ReleaseId | ✅ supported · rung 1 · SystemVersion.plist + sysctlbyname | ✅ supported · rung 1 · /etc/os-release VERSION_ID, else /usr/lib/os-release |
| `os_name` | ✅ supported · rung 1 · bounded registry read: CurrentVersion ProductName + build-number correction | ✅ supported · rung 1 · SystemVersion.plist + sysctlbyname | ✅ supported · rung 1 · /etc/os-release, else /usr/lib/os-release |
| `os_version` | ✅ supported · rung 1 · RtlGetVersion (ntdll) | ✅ supported · rung 1 · uname(2) + SystemVersion.plist + sysctlbyname | ✅ supported · rung 1 · uname(2) |
| `support_end` | ⛔ unsupported | ⛔ unsupported | ✅ supported · rung 1 · /etc/os-release SUPPORT_END, else /usr/lib/os-release |
| `timezone` | ✅ supported · rung 1 · bounded registry read: TimeZoneInformation TimeZoneKeyName | ✅ supported · rung 1 · readlink /etc/localtime | ✅ supported · rung 1 · readlink /etc/localtime, else /etc/timezone |
| `uptime` | ✅ supported · rung 1 · GetTickCount64 | ✅ supported · rung 1 · sysctl(2) KERN_BOOTTIME | ✅ supported · rung 1 · /proc/uptime |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`install_date` / Windows** — Windows rewrites the value at each feature update
- **`install_date` / macOS** — when Setup Assistant last completed (first setup or the last erase); an OS update does not move it
- **`install_date` / Linux** — root filesystem creation time, not an installer record: an image-deployed host reports when the image filesystem was made and a container when its root layer was made; no value where the filesystem keeps no birth time
- **`last_boot` / Windows** — moves only on a restart or when the system clock is stepped
- **`last_boot` / macOS** — moves only on a restart or when the system clock is stepped
- **`last_boot` / Linux** — moves only on a restart or when the system clock is stepped
- **`support_end` / Linux** — a date only where the distribution declares one
- **`timezone` / Windows** — the name is the operating system's own; Windows names are not IANA names
- **`timezone` / macOS** — the name is the operating system's own
- **`timezone` / Linux** — the name is the operating system's own
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account — registered as **LocalSystem** today (#1442; `docs/agent-privilege-model.md` Correction, 2026-07-03) | None — `os_info.*` row is `default` (`docs/agent-privilege-model.md:84`) | 2026-12-19, bare-metal, elevated interactive user — the capture did **not** run as the deployed LocalSystem service (windows.txt sample stamp) | `os_name` and `os_build` fall back to their literals (`Windows`, `unknown`) for a refused value and set a constrained status with `windows:os_info:<action>:win32_<n>`; a fact action answers `-` with a constrained status and `windows:os_info:<fact>:win32_<n>` |
| macOS | agent LaunchDaemon — runs as **root** today (no `UserName` key; `docs/agent-privilege-model.md` TL;DR) | None — `os_info.*` row is `default` | 2026-12-19, bare-metal, euid 501 — the capture ran **unprivileged**, not as the deployed root daemon (macos.txt sample stamp) | the affected field falls back to its literal (`unknown`, or the bare `macOS` name); a fact action answers `-` with a constrained status and `macos:os_info:<fact>:errno_<n>` |
| Linux | agent daemon — unprivileged `yuzu` account by design (`docs/agent-privilege-model.md` TL;DR); `os_info.*` needs nothing beyond default | None | 2026-12-19, VM, euid 0 — the capture ran as **root**, not the intended unprivileged account, and not inside the agent container (linux.txt sample stamp) | the affected field falls back to its literal (`unknown`, or the bare `Linux` name); a fact action answers `-` with a constrained status and `linux:os_info:<fact>:errno_<n>` |

None — every leg reads native OS surfaces in-process (files, the bounded registry read, sysctl, `uname`, `readlink`, `stat`, `statx`); zero subprocesses anywhere. No network access.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited `key|value` lines via `write_output()` — no row discriminator (unlike a multi-row action, each call emits one fixed set of known keys). A key is always present. `os_name`, `os_version`, `os_build`, `os_arch` and `uptime` write a literal for a value they could not read (`unknown`, or the bare OS name for `os_name`). A fact action (`os_display_version`, `timezone`, `last_boot`, `install_date`) writes exactly one row and writes `-` for a value it could not read or that the system does not define; its value cannot add a column or a row (a pipe is escaped, a line break is a space). The `last_boot` row key is `last_boot_epoch` and the `install_date` row key is `install_date_epoch`. `support_end` writes three rows on Linux (`os_id`, `os_version_id`, `support_end`), and one `status|support_end|unsupported|<token>` row on Windows and macOS.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`device.os_info.install_date` — `install_date_epoch`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `install_date_epoch` | int64 | - | Windows, Linux, macOS | `1700000000` | Unix seconds of the install date as each OS keeps it (see the instruction description). "-" when none could be read. Values: integer, or "-". |

**`device.os_info.last_boot` — `last_boot_epoch`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `last_boot_epoch` | int64 | - | Windows, Linux, macOS | `1766000000` | Unix seconds of the last boot. "-" when the read failed. Values: integer, or "-". |

**`device.os_info.os_arch` — `os_arch`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `os_arch` | string | - | Windows, Linux, macOS | `x86_64` | CPU architecture. Linux and macOS report the raw uname(2) machine string unnormalized (e.g. "aarch64", "arm64" -- not the same token); Windows maps GetNativeSystemInfo to a fixed set: x86_64, aarch64, x86, arm, or unknown. Values: free text (Linux/macOS); "x86_64", "aarch64", "x86", "arm", "unknown" (Windows). |

**`device.os_info.os_build` — `os_build`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `os_build` | string | - | Windows, Linux, macOS | `26200.9278` | The OS build identifier: registry CurrentBuildNumber.UBR on Windows; the third whitespace field of /proc/version on Linux; SystemVersion.plist's ProductBuildVersion (sysctl kern.osversion fallback) on macOS. Values: free text. |

**`device.os_info.os_display_version` — `os_display_version`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `os_display_version` | string | - | Windows, Linux, macOS | `23H2` | The vendor release name: DisplayVersion else ReleaseId on Windows, VERSION_ID on Linux, ProductVersion on macOS. "-" when the system defines none or the value could not be read. Values: free text, or "-". |

**`device.os_info.os_name` — `os_name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `os_name` | string | - | Windows, Linux, macOS | `Windows 11 Pro` | The OS product name as read by the platform-specific leg (registry ProductName on Windows, corrected for the Windows 11 naming quirk; PRETTY_NAME from /etc/os-release, else /usr/lib/os-release, on Linux; ProductName + ProductVersion from SystemVersion.plist on macOS). Values: free text. |

**`device.os_info.os_version` — `os_version|os_product_version`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `os_version` | string | - | Windows, Linux, macOS | `10.0.26200` | The kernel/version string: Major.Minor.Build from RtlGetVersion on Windows; the uname(2) kernel release on Linux and macOS. Values: free text. |
| `os_product_version` | string | - | macOS | `26.6.2` | macOS-only: the user-facing product version read from SystemVersion.plist's ProductVersion key (sysctl kern.osproductversion fallback); not emitted on Windows or Linux. Values: free text. |

**`device.os_info.support_end` — `os_id|os_version_id|support_end`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `os_id` | string | - | Linux | `fedora` | ID from /etc/os-release, else /usr/lib/os-release. "-" when absent or unreadable. Values: free text, or "-". |
| `os_version_id` | string | - | Linux | `41` | VERSION_ID from /etc/os-release, else /usr/lib/os-release. "-" when absent or unreadable. Values: free text, or "-". |
| `support_end` | string | - | Linux | `2026-12-15` | SUPPORT_END from /etc/os-release, else /usr/lib/os-release, as YYYY-MM-DD. "-" when the distribution declares none or the value could not be read. Values: a date, or "-". |

**`device.os_info.timezone` — `timezone`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `timezone` | string | - | Windows, Linux, macOS | `Europe/London` | The zone name the operating system reports: an IANA name on Linux and macOS (Europe/London), a Windows zone key name on Windows (GMT Standard Time). "-" when none could be read. Values: free text, or "-". |

**`device.os_info.uptime` — `uptime_seconds|uptime_display`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `uptime_seconds` | int64 | - | Windows, Linux, macOS | `69193` | Seconds since boot. Emitted as the literal string "unknown" instead of an integer if the platform read fails (/proc/uptime unreadable on Linux, the KERN_BOOTTIME sysctl failing on macOS) -- never observed in this capture set. Values: integer, or the literal "unknown". |
| `uptime_display` | string | - | Windows, Linux, macOS | `0d 19h 13m` | Human-readable uptime formatted "<days>d <hours>h <minutes>m"; "unknown" if the platform read failed. Values: free text ("<n>d <n>h <n>m"), or the literal "unknown". |
<!-- END GENERATED -->

### Result status

`os_version`, `os_arch` and `uptime` set no typed status; the agent records `UNDECLARED`, as it does for `os_name` and `os_build` on Linux and macOS and on Windows when no registry value failed. `os_display_version`, `timezone`, `last_boot`, `install_date` and `support_end` set one on every call and return 0.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | `FULL` | none | the fact has a value, or the system defines none (`os_display_version` answers `-` on a Linux system with no `VERSION_ID`) |
| `CONSTRAINED` | `PARTIAL` | `<os>:os_info:<fact>:<cause>` | the row is `-` because the read failed. Causes: `no_zone_name` (no name in the source), `no_birth_time` (the filesystem keeps no birth time), `setup_marker_absent` (macOS marker file missing), `value_absent` (Windows `InstallDate` not present), `win32_<n>` (a registry value failed with that code), `errno_<n>` (a path read failed; `27` is a file over its byte cap), `bad_value` (a value of the wrong type or one that does not parse) |
| `CONSTRAINED` | `PARTIAL` | `windows:os_info:<action>:<cause>` | Windows `os_name` or `os_build`: a registry value the action reads failed, and the row still carries the fallback literal (`Windows`, `unknown`) or, for a failed `UBR`, the build with revision `0`. Causes: `win32_<n>` (the value was refused, or capped at 64 KiB: `234`) or `bad_value` (a value of the wrong type). A value that is not present sets no status |
| `UNAVAILABLE` | `PARTIAL` | `<windows\|macos>:os_info:support_end:unsupported` | `support_end` on Windows or macOS |
| `CONSTRAINED` | `PARTIAL` | `os_info:registry:<cause>` | the bounded Windows registry read did not complete; `<cause>` is `deadline_exceeded`, `call_in_progress` or `abandoned_call_pending`, and the row is `-` |

### Where the data goes

- **Instruction result.** Rows land in the ResponseStore over the agent's command-response channel; `os_info` is in the `kKeyValuePlugins` set (`server/core/src/result_parsing.hpp:63`), so SSE row rendering, ResponseStore facet extraction, and DashboardRoutes fragment rendering all render it as an `Agent · Key · Value` table.
- **Live snapshot / device dashboard.** `uptime` is one of the 22 "Get live info" kinds served on the dashboard, REST and MCP (the `uptime` row of the kind table in `server/core/src/live_model.cpp`, `resolve_rest_kind("uptime")` / `resolve_dashboard_kind("uptime")` → a `LiveKind` for `os_info`/`uptime`), dispatched as a real, deliberately **untracked** instruction (no `ExecutionTracker` row: the live run route passes an empty execution id) and rendered as a KPI tile (the `uptime` branch of `render_live_result` in `server/core/src/device_routes.cpp`). Reachable via `POST /api/v1/dex/devices/{id}/live?kind=uptime` (the `postDexDevicesByIdLive` route in `server/core/src/rest_api_v1.cpp`) and over MCP as `get_device_live` with `kind` `uptime`.
- **Pre-flight (`/auto`) gate.** `os_version` and `os_arch` are two of the five blocking Slice-1 checks, parsed by raw pipe-field index — bypassing `result.columns` entirely (`server/core/src/preflight_parse.hpp:13-15,51-52`).
- **Daily sync.** The `device_ci` source reads `os_name`, `os_version`, `os_build` and `os_arch` in process (`sync_source_device_ci.cpp`); a Windows read that does not complete returns 1 and writes no row, so that cycle is skipped. It reads their rows only and does not read their result status: a device whose `os_name` or `os_build` value failed stores the fallback literal like any other value, and the constrained status is on the on-demand result alone. The four fact actions feed its `os_display_version`, `timezone`, `last_boot` and `os_install_date` values: a failed read leaves that value blank with a typed section status and the record is still sent. `support_end` is read once a day by the `os_support` source (`sync_source_os_support.cpp`), which sends nothing unless the OS declares a date; the server records a declared date as a lifecycle fact for the reporting device only. **Not consumed by** the Echo warehouse: `os_info` rows are never stored as generic or typed inventory rows (the `os_support` record carries only the OS id, version and declared date).
- **Sensitivity.** Rows carry only OS name/version/build/architecture, uptime, display version, time zone, last boot, install date and declared support-end date — no device id, MAC, hostname, username, or installed-software identifier appears in any field.
- **Siblings:** `device_identity` (the typed `device_ci` daily-sync source), `hardware.*` (also a `kKeyValuePlugins` entry).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("device.os_info.uptime")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}` for an instruction dispatch; `/api/v1/dex/devices/{id}/live?kind=uptime` for the live KPI path.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-31 · interactive user (elevated) · leg-hash 3f729fd29101

```
== action=os_name
os_name|Windows 11 Pro
[result_status] UNDECLARED / UNKNOWN

== action=os_version
os_version|10.0.26300
[result_status] UNDECLARED / UNKNOWN

== action=os_build
os_build|26300.10251
[result_status] UNDECLARED / UNKNOWN

== action=os_arch
os_arch|x86_64
[result_status] UNDECLARED / UNKNOWN

== action=uptime
uptime_seconds|1726805
uptime_display|19d 23h 40m
[result_status] UNDECLARED / UNKNOWN

== action=os_display_version
os_display_version|26H2
[result_status] OK / FULL

== action=timezone
timezone|GMT Standard Time
[result_status] OK / FULL

== action=last_boot
last_boot_epoch|1796954443
[result_status] OK / FULL

== action=install_date
install_date_epoch|1777276105
[result_status] OK / FULL

== action=support_end
status|support_end|unsupported|windows:os_info:support_end:unsupported
[result_status] UNAVAILABLE / PARTIAL / windows:os_info:support_end:unsupported
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-30 · euid 501 · leg-hash 3f729fd29101

```
== action=os_name
os_name|macOS 27.3.1
[result_status] UNDECLARED / UNKNOWN

== action=os_version
os_version|27.3.0
os_product_version|27.3.1
[result_status] UNDECLARED / UNKNOWN

== action=os_build
os_build|26C91
[result_status] UNDECLARED / UNKNOWN

== action=os_arch
os_arch|arm64
[result_status] UNDECLARED / UNKNOWN

== action=uptime
uptime_seconds|521500
uptime_display|6d 0h 51m
[result_status] UNDECLARED / UNKNOWN

== action=os_display_version
os_display_version|27.3.1
[result_status] OK / FULL

== action=timezone
timezone|Europe/London
[result_status] OK / FULL

== action=last_boot
last_boot_epoch|1798107894
[result_status] OK / FULL

== action=install_date
install_date_epoch|1787151343
[result_status] OK / FULL

== action=support_end
status|support_end|unsupported|macos:os_info:support_end:unsupported
[result_status] UNAVAILABLE / PARTIAL / macos:os_info:support_end:unsupported
```

**Linux** — captured: linux Fedora Linux 44 (Container Image) x86_64 · container · 2026-12-30 · euid 0 · leg-hash 3f729fd29101

```
== action=os_name
os_name|Fedora Linux 44 (Container Image)
[result_status] UNDECLARED / UNKNOWN

== action=os_version
os_version|6.18.58.1-microsoft-standard-WSL2
[result_status] UNDECLARED / UNKNOWN

== action=os_build
os_build|6.18.58.1-microsoft-standard-WSL2
[result_status] UNDECLARED / UNKNOWN

== action=os_arch
os_arch|x86_64
[result_status] UNDECLARED / UNKNOWN

== action=uptime
uptime_seconds|1707105
uptime_display|19d 18h 11m
[result_status] UNDECLARED / UNKNOWN

== action=os_display_version
os_display_version|44
[result_status] OK / FULL

== action=timezone
timezone|Etc/UTC
[result_status] OK / FULL

== action=last_boot
last_boot_epoch|1796954483
[result_status] OK / FULL

== action=install_date
install_date_epoch|1798661589
[result_status] OK / FULL

== action=support_end
os_id|fedora
os_version_id|44
support_end|2027-05-19
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **The Linux and macOS path reads are byte-capped but have no deadline of their own (#4875).** `/etc/os-release` or `/usr/lib/os-release` (64 KiB cap), `/etc/timezone` (4 KiB), `/proc/stat` (1 MiB) and the Linux and macOS `readlink` of `/etc/localtime`, `statx` of `/` and `stat` of `/var/db/.AppleSetupDone` are opened non-blocking where they open a file, and a path on a dead hard network mount can still hold the dispatch worker until the kernel returns. A read over its cap is `errno_27`, never a guessed value. The Windows registry reads are bounded.
2. **What each fact means, and when it moves.** `timezone` is the operating system's own name, so a Windows zone name and an IANA name for the same place are different strings. `last_boot` moves only on a restart or when the system clock is stepped; on Linux in a container it is the host's boot time. `install_date` on Windows is rewritten by each feature update; on Linux it is the creation time of the root filesystem (an image-deployed host reports when the image filesystem was made, a container when its root layer was made, and a filesystem with no birth time answers `-` with `no_birth_time`); on macOS it is when Setup Assistant last completed (first setup or the last erase) and an OS update does not move it.
3. **`uptime_seconds` can emit a non-numeric string despite its declared `int64` type.** When the platform read fails (`/proc/uptime` unreadable on Linux, the `KERN_BOOTTIME` sysctl failing on macOS), the leg writes the literal `unknown` instead of an integer; no sample in this capture set hit that path.
4. **`os_arch` is not normalized on Linux/macOS.** Those legs return the raw `uname().machine` string verbatim (e.g. `aarch64` vs `arm64` — not the same token); only the Windows leg maps to a fixed `x86_64`/`aarch64`/`x86`/`arm`/`unknown` set.
5. **The plist parser is deliberately not a general XML parser.** `os_info_macos.hpp` scans for a flat `<dict>` of sibling `<key>/<string>` pairs only, because `SystemVersion.plist` is Apple-authored and not adversarial input; it returns `nullopt` on any nesting or a nearer sibling tag rather than guessing.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/os_info/src/os_info_macos.hpp` · `agents/plugins/os_info/src/os_info_parsers.hpp` · `agents/plugins/os_info/src/os_info_plugin.cpp`
- Definitions: `content/definitions/os_info.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: `tests/unit/test_os_info_macos.cpp` · `tests/unit/test_os_info_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
