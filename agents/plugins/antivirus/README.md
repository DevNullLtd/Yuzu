# antivirus

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Antivirus product detection, status, and Defender exclusions |
| **Version** | 0.4.0 |
| **Kind** | Collector · read-only · gathered (security.antivirus.products, security.antivirus.defender_status, security.antivirus.xprotect_status, security.antivirus.av_exclusions) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `av_exclusions` (definition `security.antivirus.av_exclusions`) · `products` (definition `security.antivirus.products`) · `status` (definition `security.antivirus.defender_status`, `security.antivirus.xprotect_status`) |
| **Security** | `products`: securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `status`: securable `Security` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `av_exclusions`: securable `Security` · operation Read · risk Medium · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator, security-admin · author: content-author |
<!-- END GENERATED -->

## How it works

`products` and `status` answer in the protection row schema (ADR-0016, the daily-sync `protection` source): one leading `status|<action>|<supported|constrained|unsupported>|<tokens or ->` row, then `av_product|<name>|<state>` rows for `products` or one `av_status|<realtime>|<date or ->` row for `status`. The status row is written first on every OS, including a failed or empty read, so a reader can tell "nothing installed" from "could not read".

`products` lists installed or running AV products. Windows queries `root\SecurityCenter2` for `AntiVirusProduct` rows in-process via WMI and decodes each `productState` into `active`, `inactive` or `unknown` (an unrecognised protection code is `unknown`). On Linux and macOS a product with a process probe is `active` only when the process runs and one of the vendor's install paths exists, `installed` when only the files exist, and `unknown` when a process of that name runs with no install path there. On Linux, where `/proc` is not known to show every account's processes, an installed product with a process probe that is not seen is `unknown` and the answer is `constrained` with `antivirus:processes_hidden`. A process counts only when its real and effective uid are both root or a system account (Linux, below 1000) or both root (macOS), so neither an ordinary program nor a set-uid program an ordinary account starts under a vendor's process name is counted. Linux checks ClamAV, CrowdStrike Falcon and Sophos by exact process name (`pgrep -x`, never a command-line match; a defunct process does not count) and ClamAV, CrowdStrike Falcon, Sophos, SentinelOne and ESET by install path. macOS reads the XProtect definition bundle for identity (one whose version cannot be read reports XProtect `unknown` and answers `constrained` with `xprotect:bundle_unreadable`), enumerates endpoint-security system extensions for third-party EDR/AV, and falls back to a vendor probe for each vendor with no extension under its bundle id prefix: CrowdStrike Falcon by exact process name and install path, Sophos and SentinelOne by install path alone. Names are normalised (control characters folded, 128-byte clamp), de-duplicated after the clamp with the strongest state kept, and capped at 16 rows; a longer list answers `constrained` with `antivirus:products_truncated`, and a product with no name gets no row and answers `constrained` with `antivirus:product_unnamed`. An extension listing that is capped, or whose rows do not number what it announces, is a failed read.

`status` reports real-time protection and definitions freshness in one `av_status` row. Windows queries `MSFT_MpComputerStatus` and reports `enabled` or `disabled` with the signature-updated date; a truncated result, or an instance with no readable real-time property, answers `constrained`. Linux reports `unknown` real-time protection with the newer of the ClamAV `daily.cvd` and `daily.cld` modification dates, with no spawn. macOS reports `unknown` real-time protection with the XProtect bundle's modification date, plus `definition_version`, `remediator_version` and `mrt_version` lines; an unreadable bundle answers `constrained` with `xprotect:bundle_unreadable`. Only Windows exposes a real-time-protection field.

Every install-path, database and bundle check is agent-core's bounded `stat()` (2 seconds, ADR-3008). One that does not answer constrains the answer with `antivirus:deadline_exceeded`, `antivirus:call_in_progress` or `antivirus:abandoned_call_pending`, and the daily sync skips that cycle. A Windows WMI query past its deadline answers `antivirus:deadline_exceeded`, with the same skip.

`av_exclusions` is Windows-only: it reads Defender's Paths/Processes/Extensions exclusion keys from both the operator-editable local hive and the GPO/MDM policy hive, merges the two with per-entry provenance, and reports the worst of six subkey-read outcomes as the action's status. Linux and macOS have no equivalent exclusion store to read, so the action reports `unsupported` there rather than guessing. It keeps its own row kinds and is not part of the protection schema.

The plugin deliberately stops at raw posture: a disabled product is reported honestly, never normalized into a compliance verdict, since that judgment belongs to a downstream policy engine.

```mermaid
flowchart LR
  OP[Operator / workflow] --> SRV[Server<br/>authz: Security.Read]
  SRV -- gRPC mTLS --> HOST[Agent plugin host] --> EX[antivirus.execute]
  EX --> WIN[Windows leg<br/>in-process WMI SecurityCenter2/Defender<br/>+ registry exclusion keys]
  EX --> MAC[macOS leg<br/>PlistBuddy + systemextensionsctl + pgrep + stat<br/>bounded subprocess]
  EX --> LIN[Linux leg<br/>pgrep + stat + filesystem probe<br/>bounded subprocess]
  WIN & MAC & LIN --> ROWS[status row first, then schema rows<br/>+ typed result status]
  ROWS --> RS[(ResponseStore)]
  RS --> API[REST /api/responses]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `av_exclusions` | ✅ supported · rung 1 · win32_registry | ⛔ unsupported | ⛔ unsupported |
| `products` | ✅ supported · rung 1 · wmi_securitycenter2 | ✅ supported · rung 2 · plistbuddy+systemextensionsctl+pgrep | ✅ supported · rung 2 · pgrep+filesystem_probe |
| `status` | ✅ supported · rung 1 · wmi_defender_status | ✅ supported · rung 2 · plistbuddy+stat | ✅ supported · rung 1 · stat |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`av_exclusions` / Windows** — permission_denied sentinel on ACL'd key, never a silent empty list
- **`av_exclusions` / macOS** — Windows-only concept
- **`av_exclusions` / Linux** — Windows-only concept
- **`status` / macOS** — XProtect bundle file time; realtime protection is not readable
- **`status` / Linux** — ClamAV database file time; realtime protection is not readable
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442; the sample was captured as an elevated user over SSH) | None observed. In-process WMI queries against SecurityCenter2/Defender and the Defender exclusion registry keys all succeeded under the elevated identity. | 2026-12-29, bare-metal host, elevated user, SSH session | `products`/`status`: a refused WMI query gives a `constrained` status row with `antivirus:securitycenter2_access_denied` or `antivirus:defender_access_denied` and a `PERMISSION_DENIED`/`PARTIAL` result; a query past its deadline gives `antivirus:deadline_exceeded` and `CONSTRAINED`/`PARTIAL`; any other failed query gives `antivirus:securitycenter2_unavailable` or `antivirus:defender_namespace_unavailable` and `UNAVAILABLE`/`PARTIAL`. `av_exclusions`: a per-subkey `ERROR_ACCESS_DENIED` open renders `permission_denied\|exclusions <kind> access denied` and the action's status becomes `PERMISSION_DENIED`/`PARTIAL`. |
| macOS | agent daemon (docs describe default/unprivileged; sample was captured as an interactive user, euid 501, not the daemon identity) | None — `PlistBuddy`, `systemextensionsctl list`, and `pgrep` are all unprivileged reads. | 2026-12-29, bare-metal, euid 501 (interactive user) | An unreadable XProtect bundle answers a `constrained` status row with a token (`xprotect:bundle_unreadable` for `products` and `status`) — never assumed active/healthy. `status` answers the same when an XProtect or MRT bundle that is there gives no version. A `systemextensionsctl` exit other than 0 (its listing is not parsed), a `pgrep` exit other than 0 or 1, or an install path that cannot be examined answers `constrained` with `antivirus:probe_failed`, never a shorter product list. |
| Linux | agent daemon (docs describe default/unprivileged; sample was captured as root on a VM) | None — `pgrep` and the `/opt/*` existence checks need no capability. | 2026-12-29, VM, euid 0 | A failed `pgrep` or `PlistBuddy` invocation is classified once and forwarded as the action's typed result with the worst runner failure kept; the answer is `constrained` with the runner's token, never a fabricated product list. A `pgrep` exit other than 0 or 1, or an install path or ClamAV database file that cannot be examined (any stat error but not-found), answers `constrained` with `antivirus:probe_failed`, never an empty `supported` list or a `-` date. A `/proc` that hides other accounts' processes, or a mount table that cannot be read or names no `/proc`, answers `constrained` with `antivirus:processes_hidden`. |

Binaries/subprocesses: macOS — `/usr/libexec/PlistBuddy`, `/usr/bin/systemextensionsctl`, `/usr/bin/pgrep` (bounded subprocess, 5s deadline). Linux — `/usr/bin/pgrep` or `/bin/pgrep` (bounded subprocess, 5s deadline; the Linux agent packages depend on `procps`). Windows — none; WMI and registry access are in-process. Linux also reads `/proc/<pid>/status` for each pid `pgrep` lists, checks for `clamd` at `/usr/sbin/clamd` and `/usr/local/sbin/clamd`, and reads `/proc/self/mountinfo` through the shared mount-table reader (ADR-3020). No network access on any OS.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows with the first field a literal row-type discriminator. `products` and `status` begin with `status|<action>|<level>|<tokens or ->` and follow with schema rows only: `av_product|<name>|<state>` (state one of `active`, `inactive`, `installed`, `unknown`; the schema also holds `snoozed`, which no leg reports) for `products`, and one `av_status|<realtime>|<date or ->` row (realtime one of `enabled`, `disabled`, `unknown`; date `YYYY-MM-DD` or `-`) for `status`. Ancillary single-purpose rows ride along where the OS has them: `edr|<bundle_id>|<version>` per macOS endpoint-security extension and `xprotect_version|<n>|-` on macOS `products`; `definition_version`, `last_quick_scan`, `remediator_version` and `mrt_version` rows on `status`, each `<kind>|<value>|-`. A missing WMI property is omitted, never fabricated. `av_exclusions` emits `exclusion_count|0` (clean empty read), or a typed `permission_denied|...` / `not_available|...` / `partial|...` row when a subkey read failed, or `unsupported|av_exclusions is Windows-only` on Linux/macOS.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`security.antivirus.av_exclusions` — `kind|source|value`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `kind` | string | `path` `process` `extension` | Windows | `path` | Which Defender exclusion list the value belongs to. |
| `source` | string | `local` `policy` `both` | Windows | `local` | Which registry hive the exclusion came from; "both" means it is present in both. |
| `value` | string | - | Windows | `D:\yuzu-dev` | The excluded path, process, or extension, sanitized. Vendor/operator-controlled free text. |

**`security.antivirus.defender_status` — `row_kind|value|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `av_status` `definition_version` `last_quick_scan` | Windows | `av_status` | Row shape discriminator. Values: status (exactly one per result, always first; four fields, the fourth the comma-joined constraint tokens or "-"), av_status (one), definition_version and last_quick_scan (detail rows). |
| `value` | string | - | Windows | `enabled` | av_status rows: whether real-time protection is on. Status rows: the action name, always status. definition_version rows: the signature version string from MSFT_MpComputerStatus. last_quick_scan rows: the last quick-scan completion time, WMI CIM datetime format (not ISO-8601). Values: enabled, disabled, unknown; free text. |
| `detail` | string | - | Windows | `2026-09-06` | av_status rows: the date of the last signature update, YYYY-MM-DD, or "-". Status rows: the completeness level (supported, constrained, unsupported). Detail rows: "-". |

**`security.antivirus.products` — `row_kind|name|state`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `av_product` `xprotect_version` `edr` | Windows, Linux, macOS | `av_product` | Row shape discriminator. Values: status (exactly one per result, always first; four fields, the fourth the comma-joined constraint tokens or "-"), av_product (one per distinct product), xprotect_version and edr (macOS detail rows). |
| `name` | string | - | Windows, Linux, macOS | `Windows Defender` | av_product rows: the product display name, at most 128 bytes. Status rows: the action name, always products. xprotect_version rows: the XProtect bundle version. edr rows: the extension bundle id. Values: free text. |
| `state` | string | `active` `snoozed` `inactive` `installed` `unknown` `supported` `constrained` `unsupported` | Windows, Linux, macOS | `active` | av_product rows: the product state. Status rows: the completeness level. edr rows: the extension version. xprotect_version rows: "-". Values: active, snoozed, inactive, installed, unknown; supported, constrained, unsupported. |

**`security.antivirus.xprotect_status` — `row_kind|value|detail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `av_status` `definition_version` `remediator_version` `mrt_version` | macOS | `av_status` | Row shape discriminator. Values: status (exactly one per result, always first; four fields, the fourth the comma-joined constraint tokens or "-"), av_status (one), definition_version, remediator_version and mrt_version (detail rows). |
| `value` | string | - | macOS | `5358` | av_status rows: the real-time protection state, always unknown on macOS. Status rows: the action name, always status. Detail rows: the version token (CFBundleShortVersionString) of the XProtect bundle, XProtect Remediator or MRT. Values: unknown; free text. |
| `detail` | string | - | macOS | `2026-08-28` | av_status rows: the XProtect bundle Info.plist modification date, YYYY-MM-DD, in UTC. Status rows: the completeness level (supported, constrained). Detail rows: "-". |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | `FULL` | none | a clean `products` or `status` answer on any OS (the status row reads `supported`) |
| `UNAVAILABLE` | partial | `antivirus:securitycenter2_unavailable` | Windows `products`: the SecurityCenter2 WMI query failed for a reason other than a refusal |
| `PERMISSION_DENIED` | partial | `antivirus:securitycenter2_access_denied` | Windows `products`: WMI refused the SecurityCenter2 query |
| `PERMISSION_DENIED` | partial | `antivirus:defender_access_denied` | Windows `status`: WMI refused the Defender query |
| `CONSTRAINED` | partial | `antivirus:securitycenter2_truncated` | Windows `products`: the WMI result set was truncated |
| `UNAVAILABLE` | partial | `antivirus:defender_namespace_unavailable` | Windows `status`: the Defender WMI namespace/query failed for a reason other than a refusal |
| `CONSTRAINED` | partial | `defender:no_status_instance` | Windows `status`: the Defender namespace answered with no status instance |
| `CONSTRAINED` | partial | `antivirus:products_truncated` | any OS `products`: more than 16 distinct products, the first 16 kept |
| `CONSTRAINED` | partial | `antivirus:product_unnamed` | any OS `products`: a product with no name, which gets no row |
| `CONSTRAINED` | partial | `antivirus:defender_status_truncated` | Windows `status`: the WMI result set was truncated |
| `CONSTRAINED` | partial | `defender:realtime_unreadable` | Windows `status`: the status instance has no readable `RealTimeProtectionEnabled` |
| `CONSTRAINED` | `PARTIAL` | `antivirus:deadline_exceeded`, `antivirus:call_in_progress`, `antivirus:abandoned_call_pending` | a path check (macOS/Linux) or a WMI query (Windows, `antivirus:deadline_exceeded`) did not answer in its deadline; the daily sync skips the cycle |
| `CONSTRAINED` | partial | `antivirus:processes_hidden` | Linux `products`: `/proc` is mounted with `hidepid` other than `0`/`off`, or the mount table could not be read or names no `/proc`, so another account's process may not be seen. A product with a process to look for that is installed and not seen is `unknown`. A `gid=` exemption is not evaluated |
| `CONSTRAINED` | partial | `xprotect:bundle_unreadable` | macOS: the XProtect bundle could not be read, or (`status`) an XProtect or MRT bundle that is there gave no version. With the XProtect bundle itself unreadable, `status` sends no row and spawns nothing; `products` reports XProtect `unknown`, and carries this token unless another read also failed |
| `CONSTRAINED` | `PARTIAL` | `antivirus:probe_failed` | macOS/Linux legs: a read did not answer: a path that could not be examined (any stat error but not-found), a `pgrep` exit other than 0 or 1, an unreadable or unparseable `/proc/<pid>/status`, a capped `pgrep` listing with no counted process, a `systemextensionsctl` exit other than 0, or an extension listing that is capped or does not number what it announces |
| `PERMISSION_DENIED` | partial | `antivirus:av_exclusions_access_denied` | Windows `av_exclusions`: any of the six subkey opens returned `ERROR_ACCESS_DENIED` (outranks the other two outcomes below) |
| `UNAVAILABLE` | partial | `antivirus:av_exclusions_open_failed` | Windows `av_exclusions`: a subkey open failed for a reason other than access-denied/not-found |
| `OK` | partial | `antivirus:av_exclusions_enumeration_incomplete` | Windows `av_exclusions`: a subkey opened but its value-name enumeration could not be confirmed complete |
| `UNAVAILABLE` | `PARTIAL` | `subprocess_runner:spawn_error` | macOS/Linux legs: a `pgrep`/`PlistBuddy`/`systemextensionsctl` child process could not be spawned at all |
| `CONSTRAINED` | `PARTIAL` | `subprocess_runner:deadline` | macOS/Linux legs: the runner's 5s deadline elapsed and the still-running child was killed |
| `CONSTRAINED` | `PARTIAL` | `subprocess_runner:cancelled` | macOS/Linux legs: the run was cancelled before it finished |
| `CONSTRAINED` | `PARTIAL` | `subprocess_runner:signaled` | macOS/Linux legs: the child was killed by a signal rather than exiting cleanly |
| `OK` | `PARTIAL` | `subprocess_runner:line_limit` | macOS/Linux legs: the runner deliberately capped output at its line limit and killed a still-producing child, a bounded stop and not a failure |

When several runner failures occur in one answer, the worst is forwarded once (deadline, then cancelled, signaled, spawn_error, line_limit), and it outranks `antivirus:probe_failed`. A path check that did not answer outranks both. A read that did not answer is never read as "nothing installed": a `constrained` section keeps the rows already stored, where a `supported` section with fewer rows would clear them.

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`. `defender_status`'s `av_status` row also drives a fleet-wide pie chart of real-time protection, and its status row a second chart that counts status reads, failed ones included; both are defined in the YAML.
- **Consumed by** the daily-sync `protection` source (ADR-0016): its `products` and `status` actions are read once a day, and a call that does not answer, a cancelled or signaled run, or a subprocess that hit its deadline skips that cycle and sends nothing. A spawn failure or a line-limit stop sends the section with its own status, and a status row of any width but four reads as a bad status. **Not consumed by** the Echo warehouse, DEX, or metrics. The other actions run only when an operator or workflow dispatches one of this plugin's definitions.
- **Sensitivity.** `products`' `name` field is an installed-software inventory by another route — OS-supplied AV/EDR product or extension display names (e.g. `Windows Defender`, `CrowdStrike Falcon`). `av_exclusions`' `value` field is a free-text, operator/vendor-controlled path, process, or extension name that can embed a Windows username or other host-specific detail (the sample row itself is a filesystem path). `av_status` rows carry only a real-time state, version strings and dates — nothing that identifies a device or a person.
- **Siblings:** none — no other shipped plugin covers AV product/status/exclusion detection.
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("security.antivirus.products")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26300 x86_64 · bare-metal · 2026-12-30 · elevated user, SSH session; account name redacted and the exclusion list shortened to the product's own entries · leg-hash c9afa7068bfb

```
== action=products
status|products|supported|-
av_product|Windows Defender|active
[result_status] OK / FULL

== action=status
status|status|supported|-
av_status|enabled|2026-12-29
definition_version|1.469.20.0|-
last_quick_scan|20261223120241.368000+000|-
[result_status] OK / FULL

== action=av_exclusions
exclusion|path|local|C:\Program Files (x86)\Yuzu
exclusion|path|local|C:\Program Files\Yuzu
exclusion|path|local|C:\ProgramData\Yuzu
exclusion|path|local|C:\Users\*\AppData\Local\Temp\yuzu_test*
exclusion|process|local|yuzu-agent.exe
exclusion|process|local|yuzu-gateway.exe
exclusion|process|local|yuzu-server.exe
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-29 · euid 501 (interactive user) · leg-hash c9afa7068bfb

```
== action=products
status|products|supported|-
av_product|XProtect|active
xprotect_version|5380|-
[result_status] OK / FULL

== action=status
status|status|supported|-
av_status|unknown|2026-12-14
definition_version|5380|-
remediator_version|171|-
mrt_version|1.93|-
[result_status] OK / FULL

== action=av_exclusions
unsupported|av_exclusions is Windows-only
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · vm · 2026-12-29 · euid 0 · leg-hash c9afa7068bfb

```
== action=products
status|products|supported|-
[result_status] OK / FULL

== action=status
status|status|supported|-
av_status|unknown|-
[result_status] OK / FULL

== action=av_exclusions
unsupported|av_exclusions is Windows-only
[result_status] UNDECLARED / UNKNOWN
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **The Windows `productState` decode is a reverse-engineered convention, not a documented API.** `decode_wsc_product_state` and `wsc_product_state` (`antivirus_parsers.hpp`) read a community convention — Microsoft has never published this layout. The middle byte `0x10` or `0x11` reads `active`, `0x00` or `0x01` reads `inactive`, anything else `unknown`. `0x11` (397568) was read beside Defender's `RealTimeProtectionEnabled=True` on one Windows 10.0.26300 host; `0x10`, `0x00` and `0x01` rest on community references only.
2. **No content definition targets the Linux `status` leg.** The Linux `status` leg is real and the descriptor declares it supported at rung 1 (`stat`), but `security.antivirus.defender_status` is `platforms: [windows]` and `security.antivirus.xprotect_status` is `platforms: [darwin]`, so no definition in `content/definitions/antivirus.yaml` targets Linux for the `status` action. The daily-sync `protection` source reads the action directly and does not need one.
3. **A single ACL'd exclusion subkey degrades the whole `av_exclusions` run.** The worst-of-six aggregation (`antivirus_plugin.cpp`, `read_exclusion_subkey`) means one policy-hive key denied to the reading account reports `PERMISSION_DENIED` for the entire action, even if the other five subkey reads succeeded and returned real exclusions.
4. **`docs/agent-privilege-model.md`'s Windows cell now matches the code.** It describes in-process WMI/COM queries against `root\SecurityCenter2` and `root\Microsoft\Windows\Defender`, no PowerShell subprocess (`docs/agent-privilege-model.md:97`) — matching the plugin's actual mechanism since PR #3369 (2026-08-23). Earlier revisions of that row described a PowerShell `Get-MpComputerStatus` CIM query; treat any remaining reference to it elsewhere as stale.
5. **Vendor products are presence-only outside Windows.** Linux and macOS report `active`, `installed` or `unknown` for CrowdStrike, Sophos, SentinelOne and ESET with no definitions-freshness data; a vendor with no process probe reads `installed` or is not listed. The process name and the install path are checked separately, so an install on disk plus another program of the same process name running wholly as root or a system account reads `active`, a vendor daemon run under an ordinary account reads `installed`, and an install outside the listed paths reads `unknown` (or is not listed where there is no process probe); this plugin has no rung-1 or rung-2 mechanism to read their own signature state there (`antivirus_legs.hpp`, the vendor probe tables). Real-time protection is likewise only known on Windows: Linux and macOS `status` always answer `unknown` for it, and the date is the definitions file or bundle modification time, not a scan time.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/antivirus/src/antivirus_legs.hpp` · `agents/plugins/antivirus/src/antivirus_parsers.hpp` · `agents/plugins/antivirus/src/antivirus_plugin.cpp`
- Definitions: `content/definitions/antivirus.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_d.hpp`
- Tests: `tests/test_antivirus_definition.py` · `tests/unit/test_antivirus_legs.cpp` · `tests/unit/test_antivirus_local_dispatcher.cpp` · `tests/unit/test_antivirus_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/977-antivirus-row-schema.changed.md`
<!-- END GENERATED -->
