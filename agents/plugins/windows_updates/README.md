# windows_updates

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Updates/packages: installed, available, pending-reboot, patch connectivity |
| **Version** | 1.1.0 |
| **Kind** | Collector · read-only · gathered (device.windows_updates.patch_connectivity, device.windows_updates.installed, device.windows_updates.missing, device.windows_updates.pending_reboot) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `installed` (definition `device.windows_updates.installed`) · `missing` (definition `device.windows_updates.missing`) · `patch_connectivity` (definition `device.windows_updates.patch_connectivity`, `workflow.patch_connectivity_audit`) · `pending_reboot` (definition `device.windows_updates.pending_reboot`) |
| **Security** | securable `SoftwareDeployment` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

`installed` reports one row shape on every OS, `<kind>|identifier|description|install_date|source`,
read from a different source per OS. Windows merges the Windows Update Agent history
(`IUpdateSearcher::QueryHistory`, read by a bounded agent-core function) with the bounded
`Win32_QuickFixEngineering` WMI query; Linux reads the dpkg and rpm package databases in-process (a
bounded agent-core read, no subprocess); macOS runs `system_profiler SPInstallHistoryDataType -json`.
`missing` has no shared schema and uses a different mechanism per OS (WUA COM search, `apt`/`yum`, `softwareupdate -l`). On Windows this is not a
single blocking call: `do_missing` calls `IUpdateSearcher::BeginSearch` (async) then polls
`ISearchJob::get_IsCompleted` every 500ms until it returns true or a 120s deadline elapses
(`windows_updates_plugin.cpp:381-398`) — the real WUA search against the Windows Update service is what
makes this action's measured runtime (~12s in the capture below) far longer than every other action
here, all of which are local reads. `pending_reboot` is
independent of both — three-to-four per-OS existence/comparison checks, each written as its own row,
folded into one trailing `reboot_required` summary row. `patch_connectivity` is the odd one out: a pure
network probe (DNS + TCP, no update-manager call at all) against either the caller's `targets` parameter
or a built-in per-OS default list, so it is the plugin's only action that takes parameters and the only
one whose mechanism is identical on every OS.

This plugin is deliberately never a mutator: it has no install/patch-apply action anywhere in it (that
lives in other plugins, e.g. `sccm`, `software_actions`). It is also deliberately not an exhaustive
log of everything that ever happened to the endpoint: `installed` is bounded (2000 history entries and
512 QFE rows on Windows, 2000 rows on macOS, the whole of both package databases on Linux), and a read cut at a
cap says so in its result status.

What is a row: on Windows, a successful installation in the update history (a removal, or a failed,
aborted or unfinished attempt, is not a row) and each QFE hotfix whose KB the history does not carry;
on macOS, each entry of the install history; on Linux, each installed package of the dpkg and of the
rpm database. What is not a row: anything the source does not hold. A cell is cut at 4096 bytes and
then ends in `...`, with the answer `CONSTRAINED`, and a NUL byte is written as a space. Date rules: `install_date` is ISO 8601 UTC
(`YYYY-MM-DDTHH:MM:SSZ`), `YYYY-MM-DD` where the source holds only a date (a QFE hotfix), or `-` where
the source holds none or holds one this plugin cannot read as a date. On Linux the rpm date is the
package header's install time; the dpkg database holds no install time, so the date is the modification
time of the package's `info/<name>.list` file, which may differ from the time of the install or upgrade
(a missing, non-regular or symlinked list file gives `-`, and the row is kept; with no `info`
directory at all every dpkg row is `-` and the result status says so). Windows history rows come first,
newest first; macOS and Linux rows are newest first, undated rows last.
Measured on one bare-metal Windows 11 host (2026-12-24): 2 KBs were listed by both the QFE list and the update
history; the history date equalled the QFE date for one and fell one day earlier for the other. A KB the history
carries is shown once, from the history.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: SoftwareDeployment.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[windows_updates.execute]
  EX --> WIN[Windows leg<br/>WUA update history<br/>WMI Win32_QuickFixEngineering<br/>WUA COM async search<br/>registry presence checks<br/>BSD sockets]
  EX --> MAC[macOS leg<br/>system_profiler install history JSON<br/>softwareupdate -l<br/>BSD sockets]
  EX --> LIN[Linux leg<br/>dpkg / rpm database read<br/>apt / yum for missing<br/>filesystem + uname + needs-restarting<br/>BSD sockets]
  WIN & MAC & LIN --> ROWS[rows + typed result status<br/>only on installed/missing] --> RS[(ResponseStore)] --> API[REST /api/responses]
  ROWS -.-> PF["/auto Pre-flight<br/>reboot readiness check"]
```

**`patch_connectivity` with a `targets` parameter is a network probe and is bounded accordingly.** At most 16 caller-supplied targets are accepted per dispatch (more is an `error` row), a target whose resolved address is loopback, unspecified, link-local, multicast or reserved, or a cloud metadata address (`169.254.169.254`, `100.100.100.200`, `168.63.129.16`, `192.0.0.192`, all of `fd00:ec2::/32`, `fd20:ce::254` and `fd00:c1::a9fe:a9fe`), is answered `refused|address_not_probeable` with no resolved address shown and no connect attempt (RFC 1918 stays allowed because a WSUS server is routinely private), and the TCP probe connects to the address that was just classified rather than resolving the name a second time. The built-in default targets are not judged. The name lookup itself (`getaddrinfo`) has no timeout of its own, so it runs on a bounded helper (the target's timeout) and a name that does not answer is a failed lookup. One 60 s budget covers the whole dispatch: the lookup and the connect are each clamped to what is left of it (the connect timeout is recomputed after the lookup), a target reached after it is reported `skipped|dispatch_deadline_exceeded`, and a dispatch therefore ends by about 60 s. It still holds a command worker for that long, and as many such dispatches as the agent has ordinary command workers delay other ordinary commands for that long (the reserved protective worker stays free); the helper itself can stay blocked in the kernel after a timeout (the unload drain barrier is tracked as #8204). Server-side, a dispatch with a non-empty `targets` parameter is authorised as `Infrastructure:Read`; the built-in default targets stay `SoftwareDeployment:Read`; there is no approval gate. The escalation is enforced where the command is sent; the pre-dispatch dry run (which sees no parameters) judges the row's own `SoftwareDeployment` securable, so a caller holding only that grant can pass the dry run and be refused at send. The refused/`dns_ok` rows are a weak oracle for which internal names resolve to a refused address.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `installed` | ✅ supported · rung 1 · wua_history+wmi_bounded_query | ✅ supported · rung 2 · system_profiler_json | ✅ supported · rung 1 · pkgdb_in_process_read |
| `missing` | ✅ supported · rung 1 · wua_com_async_search | ✅ supported · rung 2 · softwareupdate | ✅ supported · rung 2 · apt+yum |
| `patch_connectivity` | ✅ supported · rung 1 · raw_sockets | ✅ supported · rung 1 · raw_sockets | ✅ supported · rung 1 · raw_sockets |
| `pending_reboot` | ✅ supported · rung 1 · registry | 🟡 constrained · rung 2 · softwareupdate | ✅ supported · rung 3 · filesystem+uname+vmlinuz_ls+needs_restarting |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`pending_reboot` / macOS** — bounded (60s deadline) since this migration, but still a slow network call -- no longer able to hang indefinitely on an offline/headless Mac
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442) | None documented in this plugin's code: the update-history read, the WMI query and the WUA COM search are daemon-mediated broker calls, and the three registry reads are presence-only `RegOpenKeyExA(..., KEY_READ)` calls against HKLM. | 2026-12-24, bare-metal, `SYSTEM` | `installed`: when one source failed, the other source's rows plus `CONSTRAINED`; when both failed, a sentinel row (`status\|none\|<reason>`) plus `UNAVAILABLE` if neither came up (the history read completed with a stage failure or no API, and the WMI connection itself failed), else `CONSTRAINED`; `missing`: `Failed to ... (0x...)` rows plus `UNAVAILABLE`/`CONSTRAINED`; `pending_reboot`: the affected check's row reads `false` (key not found reads the same as key inaccessible — no distinct refusal shape) |
| macOS | agent daemon, unprivileged | None measured: `system_profiler` (install history and software update), `softwareupdate -l`, and the DNS/TCP probes all returned real data unprivileged. | 2026-12-24, bare-metal, euid 501 | tool spawn/timeout is forwarded via `forward_runner_failure`; a fully-filtered `softwareupdate -l` output returns zero `missing` rows with no explicit refusal marker (see Caveats) |
| Linux | agent daemon (`_yuzu`/`yuzu` per `docs/agent-privilege-model.md`'s general convention — no dedicated row exists for this plugin) | None measured: the package-database read, `apt`/`yum` and the filesystem/kernel checks all ran successfully. Sample was captured as `euid 0` on a dpkg virtual machine, so this is not evidence the agent's usual non-root identity is sufficient — only that the code makes no explicit privilege check. | 2026-12-24, virtual machine, `euid 0` | `installed`: a package database that cannot be read, that changed while dpkg ran, or whose read did not complete is a sentinel row plus `CONSTRAINED` (`windows_updates:pkgdb:<bounded cause>` for a read that did not complete, the reader's own token for one that failed, for example `dpkg_list:unreadable` or `dpkg_updates:locked`); `missing`: a spawn/timeout failure is forwarded via `forward_runner_failure`, and a clean "nothing to report" exit (e.g. `apt` finding no upgrades) is not distinguishable from a refusal in the row data alone |

No row exists in `docs/agent-privilege-model.md` for `windows_updates`.

Binaries/subprocesses: Linux — `/usr/bin/apt`, `/usr/bin/yum` for `missing` (argv, ADR-3002 rung 2;
`installed` spawns nothing: it reads the dpkg and rpm databases in-process) plus `uname -r` / `ls -t /boot/vmlinuz-*` / `needs-restarting -r` (rung 3 shell strings via `popen`,
grandfathered, tracked #2380). macOS — `/usr/sbin/system_profiler` (`installed`: `SPInstallHistoryDataType -json`), `/usr/sbin/softwareupdate` (argv).
Windows — none (in-process WUA COM/WMI/registry). Network: `patch_connectivity`'s DNS resolution + TCP
connect on every OS; `missing`'s Windows WUA search and macOS `softwareupdate -l` call also reach a
vendor update service.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `device.windows_updates.patch_connectivity` | `targets` | string | no | - | - | Comma-separated list of URLs to test connectivity against. If empty, uses platform-default patch servers (e.g. Windows Update endpoints, apt/yum/dnf repos, macOS Software Update). At most 16 targets (more is refused). A target that resolves to a loopback, unspecified, link-local, multicast or reserved address, or to a cloud metadata address (169.254.169.254, 100.100.100.200, 168.63.129.16, 192.0.0.192, any of fd00:ec2::/32, fd20:ce::254, fd00:c1::a9fe:a9fe), is answered `refused\|address_not_probeable` with no connect attempt; RFC 1918 targets (a WSUS server) are allowed. Example: "https://update.microsoft.com,https://download.windowsupdate.com" |
| `device.windows_updates.patch_connectivity` | `timeout_seconds` | int32 | no | 10 | minimum 1 · maximum 60 | TCP connection timeout per target. Default: 10, min: 1, max: 60. Out-of-range values are rejected with a 400 by POST /api/instructions/{id}/execute. |
| `workflow.patch_connectivity_audit` | `targets` | string | no | - | - | Comma-separated list of patch server URLs to test. Leave empty to use platform defaults. |
| `workflow.patch_connectivity_audit` | `timeout_seconds` | int32 | no | 10 | minimum 1 · maximum 60 | TCP connection timeout per target, 1-60 seconds. Out-of-range values are rejected with a 400 by POST /api/instructions/{id}/execute. |
| `workflow.patch_connectivity_audit` | `upload_log_path` | string | no | - | maxLength 4096 | Optional. Path to a local diagnostic log file to upload to the server after the connectivity test. If provided, the log will be uploaded via agent.content_dist.upload_file in a chained step. |
<!-- END GENERATED -->

`patch_connectivity`'s definition (`device.windows_updates.patch_connectivity`) is declared in
`content/definitions/t2_capabilities.yaml`, not in this plugin's own `windows_updates.yaml` — see
Siblings below.

### Outputs

Pipe-delimited rows, one `write_output()` call per line. An `installed` data row is one five-cell shape on every
OS (`<kind>|identifier|description|install_date|source`; the kind is the `row_kind` column, `update`
on Windows and macOS and `package` on Linux; a failed or empty read writes the three-cell row `status|none|<reason>`,
which no result-set column matcher reads; a `|` inside a cell is
written `\|`). `missing` is **not** a single stable schema: the field count and the meaning of each
field vary by OS, and on Linux by which tool ran (`apt` vs its `yum` fallback). `pending_reboot`
is a stable 3-field `source|pending|detail` shape for every row including the summary. `patch_connectivity`
multiplexes three distinct row shapes (DNS, TCP, summary) as `tag|value` pairs after a shared
`target|<url>|` (or `summary|`) prefix — an unpopulated field is simply absent from that row, never a `-`
placeholder.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`device.windows_updates.installed` — `row_kind|identifier|description|install_date|source`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `update` `package` `status` | Windows, Linux, macOS | `update` | Which kind of item the row is: update on Windows and macOS, package on Linux; status marks the row a failed or empty read writes, which is not an item. Values: update, package, status. |
| `identifier` | string | - | Windows, Linux, macOS | `KB5122385` | The updated item's identifier: the KB number on Windows (the update's id when its title names none, or - when it has neither), the package name on Linux, the update or app name on macOS. Values: free text. |
| `description` | string | - | Windows, Linux, macOS | `2026-09 Cumulative Update for Windows 11 (KB5122385)` | What the item is: the update title on Windows, the package version on Linux (rpm: epoch:version-release), the installed version on macOS. Values: free text or empty. |
| `install_date` | string | - | Windows, Linux, macOS | `2026-09-01T10:22:31Z` | When the item was installed or last changed, as ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ), a bare date (YYYY-MM-DD) where the source holds only a date, or - when the source gives none. Windows: the update history's date, or the QFE InstalledOn date. Linux: rpm's install time, or the modification time of dpkg's package list file (which may differ from the time of the install or upgrade; a restored or imaged system carries the image's times). macOS: the install history's date. Removals are not rows. |
| `source` | string | - | Windows, Linux, macOS | `wua_history` | Where the row came from. Windows: wua_history or qfe. Linux: dpkg or rpm. macOS: install_history. A failed or empty read writes no such row: it writes the three-cell row `status\|none\|<reason>` instead, which no column matcher reads. Values: wua_history, qfe, dpkg, rpm, install_history. |

**`device.windows_updates.missing` — `title|severity`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `title` | string | - | Windows, Linux, macOS | `Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.459.91.0) - Current Channel (Broad)` | The available update's title or name. Windows: the WUA update Title. Linux: the package name (apt path) or the raw yum check-update line (yum fallback). macOS: the raw softwareupdate -l line. Values: free text. |
| `severity` | string | - | Windows | `(empty)` | The MSRC severity rating. Populated only on Windows (IUpdate::MsrcSeverity, itself often empty for a non-security update); Linux and macOS have no equivalent field, so this column is always empty there. Values: free text or empty. |

**`device.windows_updates.patch_connectivity` — `target|dns_ok|dns_ms|ip|tcp_ok|tcp_ms|tcp_error|targets_tested|targets_reachable|targets_failed`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `target` | string | - | Windows, Linux, macOS | `https://windowsupdate.microsoft.com` | The target URL tested for connectivity; repeated across its own DNS and TCP result rows. Values: free text (URL). |
| `dns_ok` | bool | - | Windows, Linux, macOS | `True` | Whether DNS resolution of the target host succeeded. |
| `dns_ms` | int32 | - | Windows, Linux, macOS | `3` | DNS resolution time in milliseconds. Values: integer (milliseconds). |
| `ip` | string | - | Windows, Linux, macOS | `128.85.102.70` | Resolved IP address when dns_ok is true; carries the DNS error text instead when dns_ok is false (windows_updates_plugin.cpp:990-992). Values: IP address string, or free-text DNS error on failure. |
| `tcp_ok` | bool | - | Windows, Linux, macOS | `True` | Whether the TCP connect to the target succeeded within timeout_seconds. |
| `tcp_ms` | int32 | - | Windows, Linux, macOS | `160` | TCP connect time in milliseconds. Values: integer (milliseconds). |
| `tcp_error` | string | - | Windows, Linux, macOS | `not observed in any capture (every capture's TCP connects succeeded)` | TCP connect error text, emitted as an additional row only when tcp_ok is false; the row is omitted entirely on a successful connect (windows_updates_plugin.cpp:1002). Values: free text. |
| `targets_tested` | int32 | - | Windows, Linux, macOS | `3` | Total number of targets tested in this run. Values: integer. |
| `targets_reachable` | int32 | - | Windows, Linux, macOS | `3` | Count of targets whose DNS and TCP checks both succeeded. Values: integer. |
| `targets_failed` | int32 | - | Windows, Linux, macOS | `0` | Count of targets that failed DNS resolution or TCP connect. Values: integer. |

**`device.windows_updates.pending_reboot` — `source|pending|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `source` | string | - | Windows, Linux, macOS | `pending_file_rename` | Which check produced this row: a per-check probe name for every row but the last, or the literal "reboot_required" for the trailing summary row. Values: windows_update_reboot, cbs_reboot, pending_file_rename, reboot_required_file, kernel_mismatch, needs_restarting, softwareupdate_restart, reboot_required. |
| `pending` | bool | - | Windows, Linux, macOS | `true` | Whether this specific check (or, on the summary row, any check) found a pending reboot. Values: true, false. |
| `detail` | string | - | Windows, Linux, macOS | `Non-empty value` | Free text explaining a true `pending` on a per-check row (which registry key existed, which kernel versions mismatched); a comma-separated list of the triggering check names on the summary row; empty when `pending` is false. Values: free text or empty. |

**`workflow.patch_connectivity_audit` — `target|dns_ok|dns_ms|tcp_ok|tcp_ms|targets_tested|targets_reachable|targets_failed`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `target` | string | - | all | - | - |
| `dns_ok` | bool | - | all | - | - |
| `dns_ms` | int32 | - | all | - | - |
| `tcp_ok` | bool | - | all | - | - |
| `tcp_ms` | int32 | - | all | - | - |
| `targets_tested` | int32 | - | all | - | - |
| `targets_reachable` | int32 | - | all | - | - |
| `targets_failed` | int32 | - | all | - | - |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `CONSTRAINED` | PARTIAL | `wmi_bounded:<token>` or `windows_updates:wua_history:<cause>` | `installed`/Windows — one source failed (the QFE query, or the update-history read, whose cause is a bounded-call cause or `<stage>_hresult_<hex8>`); the other source's rows are kept |
| `UNAVAILABLE` | PARTIAL | `windows_updates:wua_history:<cause>,wmi_bounded:<token>` | `installed`/Windows — neither source came up: the history read completed with a stage failure or no API, and the WMI connection itself failed (`com_init_failed`, `wbem_locator_failed`, `wmi_connect_failed_<hr>`); one sentinel row |
| `CONSTRAINED` | PARTIAL | `windows_updates:wua_history:<cause>,wmi_bounded:<token>` | `installed`/Windows — both sources failed and one of them did not come up whole: the history read timed out, was busy, was abandoned or was rejected, or the WMI connection worked and the query failed; one sentinel row |
| `CONSTRAINED` | PARTIAL | `windows_updates:wua_history:row_cap` | `installed`/Windows — the 2000-entry history cap was hit; the newest 2000 entries are kept |
| `CONSTRAINED` | PARTIAL | `windows_updates:wua_history:short_collection` | `installed`/Windows — the history collection held fewer entries than the service's count; the entries it held are kept |
| `CONSTRAINED` | PARTIAL | `wmi_bounded:row_cap_truncated` | `installed`/Windows — the 512-row QFE cap was hit and the history was not cut |
| `CONSTRAINED` | PARTIAL | `windows_updates:pkgdb:<bounded cause>` (`deadline_exceeded`, `call_in_progress`, `abandoned_call_pending`) | `installed`/Linux — the package database read did not complete: its deadline passed, another read held the slot, an earlier read is still blocked, or the call was refused; a sentinel row, never a shortened list |
| `CONSTRAINED` | PARTIAL | `windows_updates:<reader token>`, for example `dpkg_updates:locked`, `dpkg_status:changed_during_read`, `dpkg_list:not_regular`, `rpm_sqlite:locked`, `pkgdb:timeout` | `installed`/Linux — the read completed and failed with the reader's own token (a dpkg run in progress or between the status read and the list files, an `info` directory or database that cannot be read, a lapsed clock); a sentinel row. A failure of either database withholds both lists: a host with dpkg packages and an unreadable rpm database lists none |
| `CONSTRAINED` | PARTIAL | `windows_updates:dpkg_list:unreadable`, `windows_updates:dpkg_status:corrupt`; both at once are one prefix and a comma-joined tail, `windows_updates:dpkg_list:unreadable,dpkg_status:corrupt` | `installed`/Linux — every package is listed but the rows are short: there is no dpkg `info` directory (dpkg rows are undated), or an installed stanza has no Version |
| `CONSTRAINED` | PARTIAL | `windows_updates:pkgdb:empty` | `installed`/Linux — a package database was found and lists no package; one sentinel row |
| `UNAVAILABLE` | PARTIAL | `windows_updates:pkgdb:no_database` | `installed`/Linux — neither a dpkg nor an rpm database was found |
| `CONSTRAINED` | PARTIAL | `windows_updates:system_profiler:exit_nonzero` / `output_cap` / `unreadable_json` / a runner outcome | `installed`/macOS — `system_profiler` did not finish or its output was not the install-history document; a sentinel row |
| `OK` | PARTIAL | (forwarded runner outcome, e.g. `subprocess_runner:line_limit`) | `missing`/Linux — `apt list --upgradable` output hit the runner's line cap |
| `CONSTRAINED` | PARTIAL | `windows_updates:install_history:row_cap` | `installed`/macOS — the 2000-row cap was hit |
| `CONSTRAINED` | PARTIAL | `windows_updates:install_history:unreadable_entry` | `installed`/macOS — an entry of the document has no readable name; the readable rows are kept, or one sentinel row when there is none |
| `CONSTRAINED` | PARTIAL | `windows_updates:installed:cell_cut`, after any other token of the same answer | `installed`/every OS — a cell was over 4096 bytes and is written cut; every row is kept |
| `UNAVAILABLE` | PARTIAL | `windows_updates:com_init_failed` / `windows_updates:cocreate_updatesession_failed` / `windows_updates:create_searcher_failed` / `windows_updates:begin_search_failed` / `windows_updates:end_search_failed` / `windows_updates:get_updates_failed` | `missing`/Windows — a WUA COM stage failed outright: COM init, update-session creation, searcher creation, `BeginSearch`, `EndSearch`, or enumerating the result's updates collection |
| `CONSTRAINED` | PARTIAL | `windows_updates:search_deadline_exceeded` / `windows_updates:get_result_code_failed` / `windows_updates:search_result_failed` / `windows_updates:get_update_count_failed` | `missing`/Windows — the 120s search deadline elapsed before completion, or a result/count accessor itself failed, leaving the outcome unknown rather than confirmed-zero |
| `OK` | PARTIAL | `windows_updates:search_result_partial` | `missing`/Windows — the search partially succeeded (`orcSucceededWithErrors` or a per-item read failure) |
| `UNAVAILABLE` | PARTIAL | `subprocess_runner:spawn_error` | `missing`/Linux, `missing`/macOS — the child process (apt/yum, softwareupdate) could not be spawned at all, forwarded via `forward_runner_failure` |
| `CONSTRAINED` | PARTIAL | `subprocess_runner:deadline` / `subprocess_runner:cancelled` / `subprocess_runner:signaled` | `missing`/Linux, `missing`/macOS — the runner's deadline elapsed and the child was killed still running, the run was cancelled before finishing, or the child was killed by a signal rather than a clean exit, forwarded via `forward_runner_failure` |
| (forwarded runner outcome, or none) | — | — | `missing`/Linux, `missing`/macOS — `forward_runner_failure` only reports a status for a genuine spawn/deadline/truncation degradation; a clean tool exit leaves the status `UNDECLARED` |
| — | — | — | `pending_reboot` (all OSes) and `patch_connectivity` (all OSes) never call `set_result_status`; the agent records `UNDECLARED` and every sample shows `UNDECLARED / UNKNOWN /` for these two actions |

### Where the data goes

- **Instruction result only.** Rows travel over the agent's mTLS gRPC channel as the command response
  and land in the ResponseStore, queryable at `/api/responses/{id}`. The dashboard renders this plugin generically
  as Agent/Key/Value rows (`result_parsing.hpp`'s `kKeyValuePlugins`), except where the definition declares a row
  discriminator (`installed`), whose rows show one cell per declared column.
- **`pending_reboot` also feeds `/auto` Pre-flight.** `preflight_parse.hpp` parses its trailing
  `reboot_required|<bool>|<reasons>` row as an unconditional summary for the "reboot" readiness check.
- **Not consumed by** the daily-sync inventory framework (ADR-0016), Echo, DEX, or metrics.
- **Sensitivity.** `installed`/`missing` rows can name specific installed software indirectly (on Linux
every installed package) — a
  Windows KB title/description often embeds a product name (e.g. "...for Microsoft Defender
  Antivirus...") — an installed-software signal by another route; `pending_reboot` and
  `patch_connectivity` rows carry nothing beyond boolean/timing/target-URL data and the device id.
- **Siblings:** `content/definitions/t2_capabilities.yaml` (`device.windows_updates.patch_connectivity`,
  the definition that actually declares this action's parameters and result columns) and
  `content/definitions/t2_chaining_examples.yaml` (`workflow.patch_connectivity_audit`, a two-step
  compliance workflow chaining `patch_connectivity` into a log upload). `sccm` and `software_actions`
  cover the mutating side (deploying/applying updates) this plugin deliberately does not.
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) →
  `discover_instructions` / `get_definition("device.windows_updates.installed")`. Run:
  `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`, plus the `/auto`
  Pre-flight page for `pending_reboot`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-24 · SYSTEM · leg-hash ad14061e6587

```
== action=installed
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.147.0) - Current Channel (Broad)|2026-12-24T06:18:22Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.146.0) - Current Channel (Broad)|2026-12-24T05:08:06Z|wua_history
update|dcfe0e79-869b-4d07-9fcc-d540aaa73229|9NRZT3Q9R3DL-Microsoft.WindowsAppRuntime.2|2026-12-23T19:53:07Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.136.0) - Current Channel (Broad)|2026-12-23T16:11:19Z|wua_history
update|dcfe0e79-869b-4d07-9fcc-d540aaa73229|9NRZT3Q9R3DL-Microsoft.WindowsAppRuntime.2|2026-12-23T09:53:22Z|wua_history
update|dcfe0e79-869b-4d07-9fcc-d540aaa73229|9NRZT3Q9R3DL-Microsoft.WindowsAppRuntime.2|2026-12-23T09:53:16Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.130.0) - Current Channel (Broad)|2026-12-23T03:09:25Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.123.0) - Current Channel (Broad)|2026-12-22T15:08:03Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.117.0) - Current Channel (Broad)|2026-12-22T06:18:18Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.113.0) - Current Channel (Broad)|2026-12-22T02:08:36Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.106.0) - Current Channel (Broad)|2026-12-21T14:08:15Z|wua_history
update|KB2267602|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.102.0) - Current Channel (Broad)|2026-12-21T06:18:19Z|wua_history
… 12 of 266 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=missing
available|Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.152.0) - Current Channel (Broad)|
available|Intel net Driver Update (24.40.0.4)|
available|Intel Corporation Bluetooth Driver Update (24.90.0.3)|
[result_status] UNDECLARED / UNKNOWN

== action=pending_reboot
windows_update_reboot|false|
cbs_reboot|false|
pending_file_rename|true|Non-empty value
reboot_required|true|pending_file_rename
[result_status] UNDECLARED / UNKNOWN

== action=patch_connectivity
target|https://windowsupdate.microsoft.com|dns_ok|true|dns_ms|15|ip|128.85.102.70
target|https://windowsupdate.microsoft.com|tcp_ok|true|tcp_ms|157
target|https://update.microsoft.com|dns_ok|true|dns_ms|8|ip|128.85.102.70
target|https://update.microsoft.com|tcp_ok|true|tcp_ms|152
target|https://download.windowsupdate.com|dns_ok|true|dns_ms|9|ip|109.61.19.21
target|https://download.windowsupdate.com|tcp_ok|true|tcp_ms|15
summary|targets_tested|3|targets_reachable|3|targets_failed|0
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-24 · euid 501 · leg-hash ad14061e6587

```
== action=installed
update|RosettaUpdateAuto||2026-12-22T13:09:54Z|install_history
update|macOS 27.3.1|27.3.1|2026-12-22T13:09:46Z|install_history
update|Yuzu Agent 0.0.1||2026-12-22T11:52:35Z|install_history
update|Command Line Tools for Xcode 27.3|27.3|2026-12-21T19:05:01Z|install_history
update|XProtectPlistConfigData|5380|2026-12-18T11:21:39Z|install_history
update|Microsoft Teams|26334.2006.5488.1498|2026-12-18T05:19:46Z|install_history
update|Microsoft AutoUpdate||2026-12-18T05:19:15Z|install_history
update|Microsoft Teams|26334.2006.5488.1498|2026-12-15T12:19:50Z|install_history
update|Command Line Tools for Xcode 27.2|27.2|2026-11-27T13:04:00Z|install_history
update|XProtectPayloads|171|2026-11-27T11:21:05Z|install_history
update|MRTConfigData|1.93|2026-11-27T11:21:02Z|install_history
update|Gatekeeper Compatibility Data|1.0|2026-11-27T11:20:57Z|install_history
… 12 of 100 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=missing
[result_status] UNDECLARED / UNKNOWN

== action=pending_reboot
softwareupdate_restart|false|
reboot_required|false|
[result_status] UNDECLARED / UNKNOWN

== action=patch_connectivity
target|https://swscan.apple.com|dns_ok|true|dns_ms|4|ip|2.16.176.247
target|https://swscan.apple.com|tcp_ok|true|tcp_ms|18
target|https://swdist.apple.com|dns_ok|true|dns_ms|2|ip|17.253.77.203
target|https://swdist.apple.com|tcp_ok|true|tcp_ms|15
summary|targets_tested|2|targets_reachable|2|targets_failed|0
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-24 · euid 0 · leg-hash ad14061e6587

```
== action=installed
package|liberror-perl|0.17030-1ubuntu0.26.04.1|2026-12-24T06:12:13Z|dpkg
package|krb5-locales|1.22.1-2ubuntu4.4|2026-12-22T06:04:40Z|dpkg
package|libgssapi-krb5-2|1.22.1-2ubuntu4.4|2026-12-22T06:04:40Z|dpkg
package|libk5crypto3|1.22.1-2ubuntu4.4|2026-12-22T06:04:40Z|dpkg
package|libkrb5-3|1.22.1-2ubuntu4.4|2026-12-22T06:04:40Z|dpkg
package|libkrb5support0|1.22.1-2ubuntu4.4|2026-12-22T06:04:40Z|dpkg
package|perl-modules-5.40|5.40.1-7ubuntu0.7|2026-12-19T06:25:53Z|dpkg
package|perl-base|5.40.1-7ubuntu0.7|2026-12-19T06:25:52Z|dpkg
package|libperl5.40|5.40.1-7ubuntu0.7|2026-12-19T06:25:51Z|dpkg
package|perl|5.40.1-7ubuntu0.7|2026-12-19T06:25:51Z|dpkg
package|libcurl3t64-gnutls|8.18.0-1ubuntu2.9|2026-12-19T06:25:47Z|dpkg
package|curl|8.18.0-1ubuntu2.9|2026-12-19T06:25:46Z|dpkg
… 12 of 741 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=missing
available|apt|3.2.2ubuntu0.1
available|base-files|14ubuntu6.3
available|dirmngr|2.4.8-4ubuntu3.2
available|distro-info|1.15ubuntu0.1
available|glycin-loaders|2.1.5+ds-0ubuntu0.2
available|glycin-thumbnailers|2.1.5+ds-0ubuntu0.2
available|gnupg-l10n|2.4.8-4ubuntu3.2
available|gnupg-utils|2.4.8-4ubuntu3.2
available|gnupg|2.4.8-4ubuntu3.2
available|gpg-agent|2.4.8-4ubuntu3.2
available|gpg-wks-client|2.4.8-4ubuntu3.2
available|gpg|2.4.8-4ubuntu3.2
… 12 of 59 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=pending_reboot
reboot_required_file|false|
needs_restarting|false|
reboot_required|false|
[result_status] UNDECLARED / UNKNOWN

== action=patch_connectivity
target|https://archive.ubuntu.com|dns_ok|true|dns_ms|19|ip|91.189.91.81
target|https://archive.ubuntu.com|tcp_ok|true|tcp_ms|88
target|https://security.ubuntu.com|dns_ok|true|dns_ms|16|ip|185.125.190.82
target|https://security.ubuntu.com|tcp_ok|true|tcp_ms|25
summary|targets_tested|2|targets_reachable|2|targets_failed|0
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **macOS `missing` can return zero rows with no placeholder.** `do_missing`'s macOS branch only
   writes an `available|none|...` placeholder when `softwareupdate -l`'s raw output is empty
   (`windows_updates_plugin.cpp:569-575`); when the raw output is non-empty but entirely banner/status
   text, `parse_softwareupdate_list` filters every line out (`windows_updates_parsers.hpp:228-243`,
   drops `"Software Update"`/`"Finding"`/`"No new"` lines) and nothing is written at all — exactly what
   the macOS sample above shows for `missing`. A consumer cannot distinguish "no updates" from "the tool
   produced nothing recognisable" for this action on macOS.
2. **`missing` has no single field schema.** It emits the raw tool line on Linux (`apt`, then `yum`)
   and macOS and three fields on Windows; `installed` data rows are the one five-cell shape on every OS.
3. **A row is evidence of what the source holds, not of what is installed now.** The Windows update
   history lists installations that a later removal may have undone, and the QFE list is the servicing
   stack's own view; a Linux row dated from a dpkg `.list` file's modification time is that file's
   modification time, which may differ from the time of the install or upgrade. A date of `-` means the source held none,
   not that the item is undated in fact. An empty answer is a sentinel row saying no history was
   reported, never a statement that nothing is installed.
4. **The `raw_sockets` mechanism name is ordinary TCP, not `SOCK_RAW`.** `test_dns`/`test_tcp`
   (`windows_updates_plugin.cpp:788-881`) use `getaddrinfo` + a plain `SOCK_STREAM` `connect()`; the
   descriptor's mechanism string is a convention shared across plugins for "direct BSD/Winsock sockets",
   not a literal raw-socket claim.
5. **`missing`'s Windows leg is unverified on real Windows.** The header comment above `do_missing`'s
   WUA branch (`windows_updates_plugin.cpp:309-320`) states it "could not be verified on this
   (non-Windows) host" and was written from the documented COM API surface; `test_windows_updates_win_actions.cpp`
   deliberately exercises only `installed`, not `missing`, to avoid a network-dependent unit test.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/windows_updates/src/windows_updates_parsers.hpp` · `agents/plugins/windows_updates/src/windows_updates_plugin.cpp`
- Definitions: `content/definitions/t2_capabilities.yaml` · `content/definitions/t2_chaining_examples.yaml` · `content/definitions/windows_updates.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_d.hpp`
- Tests: `tests/test_windows_updates_definition.py` · `tests/unit/test_windows_updates_parsers.cpp` · `tests/unit/test_windows_updates_posix_actions.cpp` · `tests/unit/test_windows_updates_win_actions.cpp`
- Privilege row: `docs/agent-privilege-model.md` (no row yet)
<!-- END GENERATED -->
