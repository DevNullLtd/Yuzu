# services

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | System services — enumerate, query, and configure service startup types |
| **Version** | 0.2.0 |
| **Kind** | Action · mutating · gathered (crossplatform.service.list, crossplatform.service.running) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `list` (definition `crossplatform.service.list`) · `running` (definition `crossplatform.service.running`) · `set_start_mode` (definition `crossplatform.service.set_start_mode`) |
| **Security** | `list`: securable `Infrastructure` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `running`: securable `Infrastructure` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `set_start_mode`: securable `Infrastructure` · operation Write · risk High · dispatch Mutating · approval gate AdminOrApproval |
| **Roles** | execute: `list`: endpoint-admin, endpoint-operator; `running`: endpoint-admin, endpoint-operator; `set_start_mode`: endpoint-admin · author: content-author |
<!-- END GENERATED -->

## How it works

`list` and `running` read the host's service registry and return one `svc|` row per service: the Service Control Manager on Windows (Win32 services only, not kernel drivers), `systemctl list-units` on Linux (`--type=service` units that systemd has loaded, which is not every unit file on disk and excludes timers, sockets and other unit types) and `launchctl list` on macOS. `running` is the same read narrowed to services that are up: Windows asks the Service Control Manager for every state except stopped, Linux keeps systemd's `running` sub-state, and macOS keeps rows that have a PID (`launchctl` has no filter of its own, so the plugin filters after parsing). On Linux a unit that systemd reports as `not-found` and `inactive` (another unit only names it) is not listed. `launchctl list` shows only the launchd domain the agent runs in (as the packaged root daemon, the system domain: LaunchDaemons); a per-user LaunchAgent is not in it. On macOS one extra call, `launchctl print-disabled system`, supplies each row's startup type; a label that domain holds no override for reads `unknown`.

The agent's `protection` daily-sync source also calls `list` once a day, for the service names an admin lists in the collection settings; it keeps the name and running state of those names only. It passes them as `resolve`, the one parameter of `list` (service names joined by `,`; no instruction definition declares it). On Linux, after `list-units`, one more `systemctl show` read gives the names and state of those units. `list` adds one `svc|` row for each installed unit among them that `list-units` did not print (`show` loads it, so a disabled, stopped service is reported), and one `alias|<name>|<unit>` row for each name besides the unit's own, so a watched alias reads the state of its unit. A name whose answer is `not-found` adds no row; an instance name of an installed template (`getty@tty9`) is installed and gets one. A name reaches that command only if it passes the service-name check (`:` allowed as well), with `.service` added unless it ends in a unit type suffix; a unit of another type, a template, a leading `@` and every name past the thirty-second are left out. On Windows the enumeration omits a service the agent may not query, so of the names of `resolve` that no listed service has, the first thirty-two that pass the watched-name check (1 to 96 letters, digits, spaces, `.`, `_`, `@`, `:`, `$` or `-`, no space at either end) are opened: one is absent only when the Service Control Manager says it does not exist (or it is a driver); one that gives its state gets a `svc|` row with its name as display name and startup `unknown`; anything else fails the read. On macOS a loaded label outside the label set (one holding a space, `:` or `$`) is listed when `resolve` names it exactly.

`set_start_mode` is the only mutation. It checks the service name and mode, then changes one service's boot-time start setting and nothing else: it does not start, stop or restart the service. Windows sets the Service Control Manager start type. Linux runs `unmask` then `enable` for `automatic`, `unmask` then `disable` for `manual`, and `mask` for `disabled` (the `unmask` is best-effort, so a masked unit can be set back), then reads the unit's state back with `systemctl is-enabled`. macOS runs `launchctl enable` or `disable` against `system/<label>` and refuses `manual`, because launchd only has enabled and disabled. Linux and macOS commands run as shell-free argv under a 20 second deadline, prefixed with `sudo -n --` unless the agent is already root. The plugin is deliberately not a change history; the Echo service collector does that separately.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server<br/>Infrastructure.Read for list and running<br/>Infrastructure.Write with AdminOrApproval for set_start_mode"]
  SRV -- "gRPC mTLS" --> HOST["Agent plugin host"] --> EX["services.execute"]
  EX --> WIN["Windows<br/>EnumServicesStatusExW, QueryServiceConfigW, ChangeServiceConfigW"]
  EX --> LIN["Linux<br/>systemctl list-units, sudo -n -- systemctl enable, disable, mask, unmask"]
  EX --> MAC["macOS<br/>launchctl list, print-disabled, sudo -n -- launchctl enable, disable"]
  WIN & LIN & MAC --> ROWS["pipe rows and result status"] --> RS[("ResponseStore")] --> API["REST /api/responses and MCP"]
```

### What you can decide with it

| Question | Action | Windows | macOS | Linux |
|---|---|---|---|---|
| Which services exist? | `list` | Every Win32 service the agent may query, running or not | Every launchd job `launchctl list` reports, up to 512 rows | Every `.service` unit systemd has loaded (`--type=service --all`); a unit that is not loaded does not appear, unless `resolve` names it |
| Is a service up right now? | `running` or `list` | `status` is the SCM state; `running` returns every service that is not stopped | The PID column is the answer (`-` means not running); `status` is a last-exit code, not a state | `status` is systemd's sub-state (`running`, `dead`, `exited`, `failed`) |
| Will it start at boot? | `list` (`startup_type`) | `automatic`, `boot`, `manual`, `disabled`, `system` or `unknown`; delayed-start reads as `automatic` | `automatic` (explicit enable override), `disabled`, or `unknown` (no override recorded, which is the common case) | Not answered: Linux rows have no startup field |
| Change how it starts | `set_start_mode` | Exact: automatic, manual or disabled | `automatic` or `disabled` only | `disabled` is a systemd mask, stronger than the other platforms' disabled |

What it cannot tell you: whether a service is healthy, why it stopped, what depends on it, or what changed since last time. A `list` or `running` result whose status is not `OK` is not the whole answer.

Safe workflow for `set_start_mode`:

1. Run `list` and record the service's current `startup_type` (Windows and macOS only; Linux gives no startup type to record).
2. Run `set_start_mode` with the target `name` and `mode`. The change takes effect at the next boot or login; a running service keeps running.
3. Run `list` again and confirm the new `startup_type` (Windows and macOS). On Linux `set_start_mode` itself reads `systemctl is-enabled` back (stderr not merged) and fails unless the state is in the accepted set for the requested mode (automatic: `enabled`, `static`, `indirect`, `alias`, `generated`; manual: `disabled`, `static`, `indirect`, `alias`, `generated`; disabled: `masked`), so a success answer has already been checked and carries a `state|` line (a `note|` line for `static`, `indirect`, `alias` and `generated` units, which `systemctl` cannot enable or disable).
4. To undo, call `set_start_mode` with the value recorded in step 1. Windows `boot` and `system` start types cannot be restored, because the action only accepts `automatic`, `manual` and `disabled`.

Target restrictions: `name` is 1 to 256 characters from letters, digits, `.`, `_`, `@` and `-`, so a Windows service name containing a space, or a systemd instance name with escaped characters, cannot be targeted. The action needs the `endpoint-admin` role and passes the `AdminOrApproval` gate.

### Diagrams

```mermaid
sequenceDiagram
  participant S as Server
  participant P as services plugin
  participant O as OS service manager
  S->>P: set_start_mode(name, mode)
  P->>P: reject unsafe name or unknown mode
  alt Windows
    P->>O: open SCM (connect), open service (change config)
    P->>O: ChangeServiceConfigW(start type only)
  else Linux
    P->>O: sudo -n -- systemctl enable, or unmask then disable, or mask
  else macOS
    P->>P: refuse manual
    P->>O: sudo -n -- launchctl enable or disable system/label
  end
  O-->>P: success or failure
  P-->>S: status ok, service, mode (Linux adds state, and note for some units)  or  one error line
```

The plugin validates input first, then makes exactly one start-setting change per call (Linux `automatic` and `manual` add a best-effort `unmask` beforehand). Nothing starts or stops the service, and a failure produces one `error|` line and none of the success lines (`status|`, `service|`, `mode|`, and on Linux `state|` and, for a unit that cannot be enabled or disabled, `note|`). On Linux that `error|` line can be followed by one `note|` line: when `automatic` or `manual` found the unit masked, unmasked it and the change then failed, the plugin puts the mask back and writes `note|remasked: ...` (or `note|remask_failed: ...` if the mask could not be restored, in which case the unit may be left unmasked), so a failed call does not leave a masked unit less restricted. If the first state read cannot be trusted (it did not run, hit the deadline or gave an unknown state) `automatic` and `manual` are refused before anything is changed.

```mermaid
flowchart TD
  A["list or running"] --> B{"Windows?"}
  B -- "yes" --> C["Enumerate via SCM"]
  C --> D{"Open or enumerate failed?"}
  D -- "yes" --> E["No rows, UNAVAILABLE, rc 1"]
  D -- "no" --> W{"A name of resolve that the list lacks cannot be read?"}
  W -- "yes" --> X["Rows read, CONSTRAINED, rc 1"]
  W -- "no" --> R["Rows, OK and FULL"]
  B -- "no" --> F["Run systemctl or launchctl (20 s)"]
  F --> G{"Runner failed, cut, non-zero exit or malformed?"}
  G -- "yes" --> H["Typed UNAVAILABLE or CONSTRAINED, rc 1"]
  G -- "no" --> M{"More than 512 jobs (macOS)?"}
  M -- "yes" --> N["512 rows and a sentinel, CONSTRAINED"]
  M -- "no" --> R
```

Every leg types a read that is not the whole answer, so a status other than `OK` means the rows are incomplete or absent.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `list` | ✅ supported · rung 1 · win32_service_api | ✅ supported · rung 2 · runner argv 'launchctl list' | ✅ supported · rung 2 · runner argv 'systemctl list-units', plus 'systemctl show --property=Id,Names' with resolve |
| `running` | ✅ supported · rung 1 · win32_service_api | ✅ supported · rung 2 · runner argv 'launchctl list' | ✅ supported · rung 2 · runner argv 'systemctl list-units' |
| `set_start_mode` | ✅ supported · rung 1 · win32_service_api | ✅ supported · rung 3 · sh: the root-owned yuzu-svc-helper, runner argv 'sudo -n -- yuzu-svc-helper launchctl enable\|disable' (a root agent runs launchctl directly) | ✅ supported · rung 3 · sh: the root-owned yuzu-svc-helper, runner argv 'sudo -n -- yuzu-svc-helper systemctl enable\|disable\|mask\|unmask' (a root agent runs systemctl directly) |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`set_start_mode` / Linux** — CONSTRAINED/PARTIAL (services:start_mode_unchangeable) for static, indirect, alias or generated units; CONSTRAINED/PARTIAL (services:start_mode_runtime_mask) for a unit masked for this boot only; CONSTRAINED/PARTIAL (services:start_mode_prior_unreadable) when the unit's prior state cannot be read
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account, LocalSystem today (#1442) | `list`/`running`: none beyond the default account. A `list` given `resolve` also asks for `SC_MANAGER_CONNECT`, and `SERVICE_QUERY_STATUS` on each named service it opens. `set_start_mode`: the plugin asks the Service Control Manager for `SC_MANAGER_CONNECT` and the target service for `SERVICE_CHANGE_CONFIG`, so the right is decided by that service's access-control list. The plugin enables or checks no privilege itself; the `SeAssignPrimaryTokenPrivilege` entry in `docs/agent-privilege-model.md` is not exercised by this code. | 2026-12-31, bare-metal, captured as an elevated interactive user, not the `LocalSystem` identity the service runs under; `list` and `running` only, `set_start_mode` stopped at parameter validation | `list`/`running`: a failed `OpenSCManagerW` or `EnumServicesStatusExW` writes no row, sets `UNAVAILABLE` (`services:enumeration_failed`) and returns 1. A single service whose configuration cannot be opened reports `startup_type` `unknown`. A service that `resolve` names, that the enumeration lacks and that cannot be read (or a refused connect for that pass) sets `CONSTRAINED` (`services:service_unreadable`) and returns 1. `set_start_mode`: failures are explicit `error\|...` rows (`access denied changing service '<name>'`, `service '<name>' not found`, or the Win32 error code). |
| macOS | agent daemon, root (the shipped LaunchDaemon has no `UserName` key) | None as root: the `sudo -n --` prefix is skipped when the agent's effective uid is 0. A non-root agent needs the sudoers grant for the root-owned helper `/Library/PrivilegedHelperTools/yuzu-svc-helper` (written by `scripts/install-agent-user.sh`, named in sudoers with no argument and no wildcard), which takes `launchctl enable\|disable <label>` and runs `/bin/launchctl enable\|disable system/<label>` for a label of 1 to 256 letters, digits and `- _ . @`; it runs nothing else. On a host provisioned without this build's installer, `set_start_mode` fails on a non-root agent with sudo's own message. | 2026-12-31, bare-metal, captured as an unprivileged interactive user, not the root identity the daemon runs under | `list`/`running`: a failed `launchctl list` or `launchctl print-disabled`, a non-zero exit included, sets a typed `UNAVAILABLE` or `CONSTRAINED` status and returns 1. `set_start_mode`: a `sudo -n` denial is captured (stderr merged into the output) and appended to the `error\|launchctl command failed for '<name>' (exit=<n>)` line. |
| Linux | agent daemon, dedicated unprivileged account by design (`docs/agent-privilege-model.md`) | `list`/`running`: none. `set_start_mode`: the sudoers grant for the root-owned helper `/usr/local/sbin/yuzu-svc-helper` (written by `scripts/install-agent-user.sh`, named in sudoers with no argument and no wildcard), which takes `systemctl enable\|disable\|mask\|unmask <unit>` and runs `systemctl <verb> -- <unit>` for a unit name of 1 to 256 letters, digits and `- _ . @`; it runs nothing else. On a host provisioned without this build's installer, `set_start_mode` fails on a non-root agent with sudo's own message. The `sudo -n --` prefix is skipped when the agent is root. Under the packaged unit's `NoNewPrivileges=true`, `sudo` cannot escalate, so this grant takes effect only on a unit without that setting. | 2026-12-31, VM, captured as root (`euid 0`), not the deployed unprivileged identity; `list` and `running` only, `set_start_mode` stopped at parameter validation | `list`/`running`: a typed `UNAVAILABLE` or `CONSTRAINED` status. `set_start_mode`: a missing grant surfaces as `error\|systemctl command failed for '<name>' (exit=1): sudo: a password is required`. |

Binaries and network: Linux runs `systemctl` (`list-units` for reads, and `show` for a `list` given `resolve`; `enable`, `disable`, `mask`, `unmask` through `sudo -n -- /usr/local/sbin/yuzu-svc-helper systemctl` for the mutation, or directly as root). macOS runs `launchctl` (`list` and `print-disabled` for reads; `enable`, `disable` through `sudo -n -- /Library/PrivilegedHelperTools/yuzu-svc-helper launchctl` for the mutation, or directly as root). Both go through the bounded, shell-free runner with a 20 second deadline. Windows uses the Service Control Manager API only, with no subprocess. No network access on any OS.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.service.set_start_mode` | `name` | string | yes | - | pattern: ^[a-zA-Z0-9._@-]+$ · minLength 1 · maxLength 256 | The service identifier. On Windows, the short service name (e.g. "Spooler"). On Linux, the systemd unit name (e.g. "nginx.service"). On macOS, the launchd label (e.g. "com.apple.metadata.mds"). |
| `crossplatform.service.set_start_mode` | `mode` | string | yes | - | enum: automatic, manual, disabled | Target startup type. "automatic" starts the service at boot. "manual" prevents auto-start but allows on-demand start. "disabled" prevents the service from starting entirely (Linux: systemctl mask; macOS: launchctl disable). |
<!-- END GENERATED -->

### Outputs
Rows are pipe-delimited, prefixed `svc|`, one per service. The row **shape** differs by OS, not just the values: Windows and macOS emit the four fields the schema names (`name|display_name|status|startup_type`, where macOS puts the PID in the second slot), but Linux emits only **three** (`name|status|description`), because that leg never derives a startup type. A consumer must branch on OS before indexing a row (the server's own device-page parser does). A Linux `list` given `resolve` writes, after the `list-units` rows, a `svc|` row for each installed unit asked about that those rows lack, then `alias|<name>|<unit>` rows: `<name>` is another name of the unit `<unit>`. A Windows `list` given `resolve` writes, after the enumerated rows, a `svc|` row for each named service the enumeration leaves out. `set_start_mode` never writes a `svc|` row: on success it writes `status|ok`, `service|<name>` and `mode|<mode>` on every OS, and on Linux also `state|<state>` (the unit's `systemctl is-enabled` state) and, for a `static`, `indirect`, `alias` or `generated` unit, a `note|<text>` line with a typed `CONSTRAINED`/`PARTIAL` result (`services:start_mode_unchangeable`) and return code 0. `status|ok` means the command completed: an unchangeable unit completes without the mode being applied, so a Linux caller reads `state|` and the typed status, not `status|ok` alone. On any failure it writes one `error|<message>` line and none of the success lines, with return code 1; on Linux a `note|remasked: ...` or `note|remask_failed: ...` line can follow it. There is no placeholder-row convention for the reads. A clean, complete `list` or `running` is declared `OK` with `FULL` completeness. A failed read sets a typed `UNAVAILABLE` or `CONSTRAINED` status and returns code 1 (Linux and macOS set it before whatever rows were parsed; Windows writes none for a failed enumeration). On macOS the row cap (512) ends the list with a `svc|__truncated__|-|<total>|-` sentinel row, types the result `CONSTRAINED` (`services:row_cap`) and keeps return code 0. The Windows row writes `?` for `|`, CR and LF in a service name or display name, so one service is one line.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.service.list` — `name|display_name|status|startup_type`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `name` | string | - | Windows, Linux, macOS | `ADPSvc` | The service's short identifier: a Win32 service name, a systemd unit name, or a launchd label. Values: free text. |
| `display_name` | string | - | Windows, macOS | `Aggregated Data Platform Service (windows) · 1111 (darwin)` | Column 2, whose meaning is OS-specific. On Windows it is the Service Control Manager's human-readable display name. On macOS it holds the launchd job's numeric PID as a string, or "-" when not running (the platform has no per-service display name in `launchctl list`). It is NOT emitted on Linux at all -- the Linux leg's row carries only 3 pipe fields (name, status, description), so this column is absent from the wire, not merely empty. Values: free text (windows) · integer PID or "-" (darwin) · field absent (linux). |
| `status` | string | - | Windows, Linux, macOS | `stopped (windows) · 0 (darwin)` | Column 3, whose meaning is OS-specific. On Windows it is the service's current SCM state. On Linux it is systemd's SUB state from `systemctl list-units`. On macOS it is launchctl's raw last-exit-status code for the job -- an integer as a string, NOT a running/stopped word; use the display_name (PID) column to tell whether a macOS service is currently running. Values: stopped, start_pending, stop_pending, running, continue_pending, pause_pending, paused, unknown (windows) · free text systemd SUB state, e.g. running, dead, exited, failed (linux) · integer exit-status code as a string (darwin). |
| `startup_type` | string | - | Windows, macOS | `manual (windows) · unknown (darwin)` | Column 4: the service's configured startup type. On Windows this is the SCM's 5-state taxonomy. On macOS it is an honest 3-value read derived from a bulk `launchctl print-disabled` join -- a label with no explicit override reports "unknown" rather than a guessed default. It is NOT emitted on Linux at all (no 4th column on the wire), because the systemctl leg does not derive a startup type. Values: automatic, boot, manual, disabled, system, unknown (windows) · automatic, disabled, unknown (darwin) · field absent (linux). |

**`crossplatform.service.running` — `name|display_name|status|startup_type`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `name` | string | - | Windows, Linux, macOS | `AppXSvc` | The service's short identifier: a Win32 service name, a systemd unit name, or a launchd label. Values: free text. |
| `display_name` | string | - | Windows, macOS | `AppX Deployment Service (AppXSVC) (windows) · 1111 (darwin)` | Column 2, whose meaning is OS-specific. On Windows it is the Service Control Manager's human-readable display name. On macOS it holds the launchd job's numeric PID as a string, or "-" when not running (the platform has no per-service display name in `launchctl list`). It is NOT emitted on Linux at all -- the Linux leg's row carries only 3 pipe fields (name, status, description), so this column is absent from the wire, not merely empty. Values: free text (windows) · integer PID or "-" (darwin) · field absent (linux). |
| `status` | string | - | Windows, Linux, macOS | `running (windows) · 0 (darwin)` | Column 3, whose meaning is OS-specific. On Windows it is the service's current SCM state (always "running" for this action's filtered result). On Linux it is systemd's SUB state from `systemctl list-units --state=running`. On macOS it is launchctl's raw last-exit-status code for the job -- an integer as a string, NOT a running/stopped word; this action's own running-filter is applied on the PID column, not this one. Values: running (windows, this action always filters to it) · free text systemd SUB state (linux) · integer exit-status code as a string (darwin). |
| `startup_type` | string | - | Windows, macOS | `automatic (windows) · unknown (darwin)` | Column 4: the service's configured startup type. On Windows this is the SCM's 5-state taxonomy. On macOS it is an honest 3-value read derived from a bulk `launchctl print-disabled` join -- a label with no explicit override reports "unknown" rather than a guessed default. It is NOT emitted on Linux at all (no 4th column on the wire), because the systemctl leg does not derive a startup type. Values: automatic, boot, manual, disabled, system, unknown (windows) · automatic, disabled, unknown (darwin) · field absent (linux). |

**`crossplatform.service.set_start_mode` — `status|service|mode|state|note`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `status` | string | - | Windows, Linux, macOS | `ok` | Literal "ok" on a successful mode change. On any failure the plugin instead writes a single "error\|<message>" line and this row does not appear at all. Values: ok (the only value ever emitted). |
| `service` | string | - | Windows, Linux, macOS | `-` | The `name` parameter echoed back unmodified, on a successful mode change only. Values: free text — echoes the name parameter. |
| `mode` | string | - | Windows, Linux, macOS | `-` | The `mode` parameter echoed back unmodified, on a successful mode change only. Values: automatic, disabled (all OS) · manual additionally on windows/linux (darwin rejects it before this row is ever written). |
| `state` | string | - | Linux | `enabled` | Linux only, on a successful mode change: the unit's state read back with `systemctl is-enabled` (the first line). Values: enabled, disabled, masked, static, indirect, alias, generated (the only states that can follow a successful change). |
| `note` | string | - | Linux | `-` | Linux only; a free-text line that can follow either outcome. On success it is written when `state` is static, indirect, alias or generated: those units cannot be enabled or disabled, so the requested mode does not change whether they start at boot, and the result status is then CONSTRAINED/PARTIAL (`services:start_mode_unchangeable`) while the exit code stays 0. After a failed change it is `note\|remasked: ...` (a unit found masked was masked again) or `note\|remask_failed: ...` (it could not be masked again; the unit may be left unmasked), written after the `error\|` line. Values: free text naming the unit. |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | FULL | (empty) | `list`/`running` on every OS: a clean, complete read |
| `UNDECLARED` (default) | UNKNOWN | (empty) | A successful `set_start_mode` on Windows and macOS and on Linux for a unit whose state can change, and every `set_start_mode` validation or platform-decision error (missing `name`/`mode`, unsafe name, invalid mode, macOS `manual`, a command that ran and exited non-zero). The plugin sets no status on these paths. |
| `UNAVAILABLE` | PARTIAL | `services:enumeration_failed` | Windows `list`/`running`: `OpenSCManagerW` or `EnumServicesStatusExW` failed; no rows, rc 1 |
| `UNAVAILABLE` | PARTIAL | `services:tool_failed` | Linux/macOS `list`/`running`: `systemctl` or `launchctl` exited non-zero; rc 1 |
| `CONSTRAINED` | PARTIAL | `services:alias_read_incomplete` | Linux `list` with `resolve`: the `systemctl show` answer lacks a unit asked about, or a block lacks `Id`, `Names`, `LoadState` or `SubState`, repeats a key or holds another line; no `alias\|` row and no further `svc\|` row, rc 1. A `show` run that does not complete, is cut or exits non-zero is typed as such a `list-units` run is |
| `CONSTRAINED` | PARTIAL | `services:malformed_unit_list` | Linux `list`/`running`: a `list-units` line lacks one of `UNIT`, `LOAD`, `ACTIVE`, `SUB`, or its unit is not a `.service`. That line is no row; the other rows are written, rc 1 |
| `CONSTRAINED` | PARTIAL | `services:service_unreadable` | Windows `list` with `resolve`: a named service the enumeration left out could not be opened or its state read, so its absence cannot be told. The other rows are written, rc 1 |
| `CONSTRAINED` | PARTIAL | `services:row_cap` | macOS `list`/`running`: more than 512 jobs; the first 512 and the sentinel row are written, rc 0 |
| `UNAVAILABLE` | PARTIAL | `subprocess_runner:spawn_error` | Linux/macOS `list`/`running`/`set_start_mode`: `systemctl`/`launchctl` (or `sudo`) could not be started or was not found |
| `CONSTRAINED` | PARTIAL | `services:start_mode_unchangeable` | Linux `set_start_mode` succeeded (exit 0, `status\|ok`) but the unit's `systemctl is-enabled` state is `static`, `indirect`, `alias` or `generated`: `systemctl` cannot enable or disable such a unit, so the requested mode does not change whether it starts at boot. `state\|` and `note\|` lines say which. The typed status is stored with the result and carried on the event payload; it is not yet shown on the REST, MCP or dashboard surfaces. |
| `CONSTRAINED` | PARTIAL | `services:start_mode_prior_unreadable` | Linux `set_start_mode` `automatic` or `manual`: the first `systemctl is-enabled` read (taken before the unmask) did not run, was cut by the 20 second deadline, or answered with a state this plugin does not know, so whether the unit is masked is unknown. Refused with rc 1 before any change, so a masked unit is never unmasked on a guess. |
| `CONSTRAINED` | PARTIAL | `services:start_mode_runtime_mask` | Linux `set_start_mode` `automatic` or `manual` on a unit whose `systemctl is-enabled` state is `masked-runtime` (masked for this boot only): refused up front with rc 1 and nothing changed, because the helper's `unmask` removes a persistent mask only. Remove the runtime mask on the host (`systemctl unmask --runtime` as root) or reboot. |
| `CONSTRAINED` | PARTIAL | `subprocess_runner:deadline` | The 20 second runner deadline elapsed and the child was killed |
| `CONSTRAINED` | PARTIAL | `subprocess_runner:cancelled` | The `systemctl`/`launchctl` run was cancelled before it finished |
| `CONSTRAINED` | PARTIAL | `subprocess_runner:signaled` | The child was killed by a signal rather than exiting cleanly |
| `OK` | PARTIAL | `subprocess_runner:line_limit` | Defined by the shared runner for a capped line count. This plugin sets no line limit, so it does not occur here. |
| `CONSTRAINED` | PARTIAL | `services:output_truncated` | Linux/macOS `list`/`running`: the captured output hit the runner's byte cap but the tool itself exited cleanly |
| `CONSTRAINED` | PARTIAL | `services:malformed_launchctl_capture` | macOS `list`/`running`: `launchctl list` exited cleanly but its output has no lines or no `PID\tStatus\tLabel` header (no `svc\|` rows, so a failed read is distinguishable from a host with nothing running), or holds a damaged row: no label, a tab in it, or a PID that is neither `-` nor a number (the other rows are written). Reported only when no runner failure has already set a status. |

### Where the data goes

- **Instruction result only.** Rows travel the agent's mTLS gRPC channel as the command response into the ResponseStore (`response_retention_days`, default 90), queryable at `/api/responses/{id}`; the dashboard's generic result viewer renders `services` through its key/value fallback schema (`result_parsing.hpp`).
- **Device pages "Get live info".** The `services` live-snapshot kind (`device.live.services` audit verb) dispatches `list` directly and re-parses the same 3-versus-4-field row shape to render the device card (`parse_services` in `live_model.cpp`, rendered via `device_routes.cpp` and `device_ui.cpp`). The REST route and the MCP tool (`kind=services`) read the device's OS first and render the per-OS shape from the kind table (Windows `name`, `display_name`, `status`, `startup`; Linux `name`, `status`, `description`; macOS `label`, `pid`, `last_exit_status`, `startup`), behind a global `Infrastructure:Read` grant.
- **Daily sync.** The agent's `protection` source calls `list` to report the services an admin lists; nothing else of this plugin is consumed by daily sync. Echo, DEX and metrics do not consume it.
- **Sensitivity.** `name`/`display_name` rows name installed services and applications on the host. Windows service display names, macOS launchd labels and Linux unit names are an installed-software inventory by another route. `status`/`startup_type` carry nothing beyond that service's own state. Nothing in any row identifies a specific device or person.
- **Siblings:** `agents/plugins/echo/src/echo_service_collector.cpp` performs its own, independently implemented service enumeration (the same three OS mechanisms) for Echo's diff-based change detection; it shares no code with this plugin.
- **MCP / REST.** Discover: `discover_plugins` (summary), then `yuzu://plugin-docs` (this page as data), then `discover_instructions` / `get_definition("crossplatform.service.list")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`; live snapshot via the device page's `services` kind.
## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-31 · interactive user (elevated); third-party service names redacted · leg-hash a36abb459696

```
== action=list
svc|ADPSvc|Aggregated Data Platform Service|stopped|manual
svc|ALG|Application Layer Gateway Service|stopped|manual
svc|ExampleService1|Example third-party service 1|running|automatic
svc|ExampleService2|Example third-party service 2|running|automatic
svc|AppIDSvc|Application Identity|stopped|manual
svc|Appinfo|Application Information|running|manual
svc|AppMgmt|Application Management|stopped|manual
svc|AppReadiness|App Readiness|stopped|manual
svc|AppVClient|Microsoft App-V Client|stopped|disabled
svc|AppXSvc|AppX Deployment Service (AppXSVC)|stopped|automatic
svc|ApxSvc|Windows Virtual Audio Device Proxy Service|stopped|manual
svc|AssignedAccessManagerSvc|AssignedAccessManager Service|stopped|manual
… 12 of 285 rows shown
[result_status] OK / FULL

== action=running
svc|ExampleService1|Example third-party service 1|running|automatic
svc|ExampleService2|Example third-party service 2|running|automatic
svc|Appinfo|Application Information|running|manual
svc|AudioEndpointBuilder|Windows Audio Endpoint Builder|running|automatic
svc|Audiosrv|Windows Audio|running|automatic
svc|BDESVC|BitLocker Drive Encryption Service|running|manual
svc|BFE|Base Filtering Engine|running|automatic
svc|BrokerInfrastructure|Background Tasks Infrastructure Service|running|automatic
svc|BTAGService|Bluetooth Audio Gateway Service|running|manual
svc|BthAvctpSvc|AVCTP service|running|manual
svc|bthserv|Bluetooth Support Service|running|manual
svc|camsvc|Capability Access Manager Service|running|automatic
… 12 of 117 rows shown
[result_status] OK / FULL

== action=set_start_mode
error|missing required parameter: name
[result_status] UNDECLARED / UNKNOWN
[rc] 1
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-31 · euid 501; third-party service labels redacted · leg-hash a36abb459696

```
== action=list
svc|com.example.service1|-|0|unknown
svc|com.apple.SafariHistoryServiceAgent|-|0|unknown
svc|com.apple.progressd|-|-9|unknown
svc|com.apple.enhancedloggingd|-|0|unknown
svc|com.apple.cloudphotod|64774|-9|unknown
svc|com.apple.MENotificationService|57085|-9|unknown
svc|com.apple.Finder|725|0|unknown
svc|com.apple.homed|19412|-9|unknown
svc|com.apple.dataaccess.dataaccessd|74495|-9|unknown
svc|com.apple.quicklook|-|0|unknown
svc|com.apple.parentalcontrols.check|-|0|unknown
svc|com.apple.mediaremoteagent|926|0|unknown
… 12 of 513 rows shown
[result_status] CONSTRAINED / PARTIAL / services:row_cap

== action=running
svc|com.apple.cloudphotod|64774|-9|unknown
svc|com.apple.MENotificationService|57085|-9|unknown
svc|com.apple.Finder|725|0|unknown
svc|com.apple.homed|19412|-9|unknown
svc|com.apple.dataaccess.dataaccessd|74495|-9|unknown
svc|com.apple.mediaremoteagent|926|0|unknown
svc|com.apple.FontWorker|691|0|unknown
svc|com.example.service2|1049|0|unknown
svc|com.apple.bird|51527|-9|unknown
svc|com.apple.inputanalyticsd|14744|-9|unknown
svc|com.apple.GameController.gamecontrolleragentd|86396|0|unknown
svc|com.apple.universalaccessAuthWarn|1328|0|unknown
… 12 of 263 rows shown
[result_status] OK / FULL

== action=set_start_mode
error|missing required parameter: name
[result_status] UNDECLARED / UNKNOWN
[rc] 1
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-31 · euid 0; third-party service names redacted · leg-hash a36abb459696

```
== action=list
svc|apparmor.service|dead|Load AppArmor profiles
svc|apport-autoreport.service|dead|Process error reports when automatic reporting is enabled
svc|apport.service|dead|automatic crash report generation
svc|apt-daily-upgrade.service|dead|Daily apt upgrade and clean activities
svc|apt-daily.service|dead|Daily apt download activities
svc|chrony.service|running|chrony, an NTP client/server
svc|console-getty.service|dead|console-getty.service
svc|console-setup.service|exited|Set console font and keymap
svc|example-service1.service|running|Example third-party service 1
svc|cron.service|running|Regular background program processing daemon
svc|dbus.service|running|D-Bus System Message Bus
svc|example-service2.service|running|Example third-party service 2
… 12 of 124 rows shown
[result_status] OK / FULL

== action=running
svc|chrony.service|running|chrony, an NTP client/server
svc|example-service1.service|running|Example third-party service 1
svc|cron.service|running|Regular background program processing daemon
svc|dbus.service|running|D-Bus System Message Bus
svc|example-service2.service|running|Example third-party service 2
svc|example-service4.service|running|Example third-party service 4
svc|getty@tty1.service|running|Getty on tty1
svc|networkd-dispatcher.service|running|Dispatcher daemon for systemd-networkd
svc|polkit.service|running|Authorization Manager
svc|example-service6.service|running|Example third-party service 6
svc|rsyslog.service|running|System Logging Service
svc|systemd-journald.service|running|Journal Service
… 12 of 17 rows shown
[result_status] OK / FULL

== action=set_start_mode
error|missing required parameter: name
[result_status] UNDECLARED / UNKNOWN
[rc] 1
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Linux rows have three fields, not four.** The Linux leg emits `svc|name|status|description`; Windows and macOS emit four. A consumer that indexes by the schema's column names misreads Linux `status` and `description` as `display_name` and `status`, and has no startup type to read at all.
2. **macOS `status` is an exit code, and some labels never appear.** `status` is launchctl's last-exit code (`0` for nearly every row), so use the PID in the second field to tell whether a job is running. The list is capped at 512 rows with the `__truncated__` sentinel, and a launchd label containing a character outside letters, digits, `.`, `_`, `@` and `-` is dropped silently, without a status and without counting toward the sentinel's total, unless the `resolve` parameter names it exactly and it adds only spaces (none at either end), `:` or `$` to those characters, in at most 96 bytes.
3. **The macOS startup type is rarely known.** The join uses the `system` domain's override list only, so any label with no recorded override reads `unknown`; every row in the captured sample is `unknown`. That capture ran as an unprivileged user against the user's job list, so it does not show what the root daemon sees.
4. **`set_start_mode` has never been captured past validation.** Every OS sample stops at `error|missing required parameter: name`, so the `sudo`-wrapped and Win32 changes are verified from source and unit tests only.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/services/src/services_macos_launchd.hpp` · `agents/plugins/services/src/services_parsers.hpp` · `agents/plugins/services/src/services_plugin.cpp` · `agents/plugins/services/src/services_set_start_mode.hpp`
- Definitions: `content/definitions/services.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_d.hpp`
- Tests: `tests/test_services_readback_wiring_lexical.py` · `tests/unit/agent/test_services_macos.cpp` · `tests/unit/test_services_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/am-13-watched-services.added.md`
<!-- END GENERATED -->
