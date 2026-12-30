# device_identity

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Reports device hostname, domain membership, AD organizational unit and directory site |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · gathered (device.device_identity.device_name, device.device_identity.domain, device.device_identity.ou, device.device_identity.site) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `device_name` (definition `device.device_identity.device_name`) · `domain` (definition `device.device_identity.domain`) · `ou` (definition `device.device_identity.ou`) · `site` (definition `device.device_identity.site`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

`device_name` is a single native call on every OS — `gethostname(3)` on Linux/macOS, `GetComputerNameExA` on Windows — with no fallback and no subprocess. `domain`, `ou` and `site` are directory lookups, and each platform has its own chain.

**Windows** makes one native call per fact: `NetGetJoinInformation` (`domain`), `GetComputerObjectNameW` with `NameFullyQualifiedDN` (`ou`) and `DsGetSiteNameW` (`site`). None has a deadline of its own, so agent-core runs each bounded to 5 s, one read of each kind in flight at a time (`yuzu/agent/win_join_info.hpp`, `yuzu/agent/win_directory_read.hpp`). `ou` asks the join read first: a host that is not joined to a domain reports `N/A` with no directory call, and a joined host reads its computer object's distinguished name and reports it from the first `OU=`, or `N/A` when the name has no `OU=`. Those are two bounded reads one after the other, so a joined host's `ou` can take about 10 s when neither answers. The name is the text up to its first NUL, and a name over 4,096 characters is refused.

**Linux** `domain` is the directory domain the host is joined to, never a value from DNS configuration, so it does not change with the network a host roams on. Only an Active Directory domain is a join. It asks sssd's D-Bus InfoPipe (zero subprocesses) for its domains and the `provider` of each, and decodes the object path of the first domain whose provider is `ad` into its name; an InfoPipe that lists no domain means not joined, and a domain of another provider names no join. When InfoPipe cannot be asked, or none of its AD domains decodes, the next source is a bounded `realm list` call (the `domain-name:` of the first realm whose `server-software` is `active-directory`), then a read of `/etc/sssd/sssd.conf` capped at 64 KiB (the first `[domain/<name>]` section, in file order, that names one: its `ad_domain`, else its own name when `id_provider = ad`; a section's own `enabled = true` always counts and `enabled = false` never does; with `enabled` unset, `[sssd] domains=` (comma separated) decides when present, and `/etc/sssd/conf.d` is not read). A later source is read only when the earlier ones did not name a domain. A `realm list` or `sssd.conf` that was read and named no domain reads `N/A` with `joined|false`; when no source could be read, or InfoPipe listed an AD domain it could not decode and nothing else answered, there is no row and the return code is 1. Linux's `ou` skips InfoPipe (it has no OU surface) and goes straight to `realm list`, falling back to the same `sssd.conf` file.

**macOS** `domain` and `ou` each independently run the bounded `dsconfigad -show` subprocess and parse it with the shared `device_identity_macos.hpp` parser; `domain` additionally falls back to a native `gethostname()` + `getaddrinfo(AI_CANONNAME)` lookup when the device isn't AD-bound.

**`site`** is a Windows fact. Linux and macOS write no row and declare `UNAVAILABLE` with the provenance `device_identity:site:unsupported_os`. `DsGetSiteNameW` reports the site the host's last domain controller discovery found; what it reports for a host moved between sites has not been measured (caveat 4).

A failed Windows read is never read as "not joined": see Result status for what each failure writes.

```mermaid
flowchart LR
  OP["Operator / workflow"] --> SRV["Server - authz: Inventory.Read"]
  SRV -->|"gRPC mTLS"| HOST["Agent plugin host"]
  HOST --> EX["device_identity.execute"]
  EX --> WIN["Windows leg - GetComputerNameExA / NetGetJoinInformation / GetComputerObjectNameW / DsGetSiteNameW"]
  EX --> MAC["macOS leg - gethostname(3) / dsconfigad -show via bounded runner"]
  EX --> LIN["Linux leg - gethostname(3) / sd-bus InfoPipe / realm list / sssd.conf"]
  WIN & MAC & LIN --> ROWS["key|value rows"] --> RS[("ResponseStore")] --> API["REST /api/responses"]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `device_name` | ✅ supported · rung 1 · GetComputerNameExA | ✅ supported · rung 1 · gethostname(3) | ✅ supported · rung 1 · gethostname(3) |
| `domain` | ✅ supported · rung 1 · NetGetJoinInformation (bounded, in agent-core) | ✅ supported · rung 2 · run_bounded_subprocess(dsconfigad -show) + native parser (device_identity_macos.hpp) [fallback: gethostname(3) + getaddrinfo(AI_CANONNAME)] | ✅ supported · rung 1 · sd-bus org.freedesktop.sssd.infopipe ListDomains + Domain provider [fallback: run_bounded_subprocess(realm list); further fallback: /etc/sssd/sssd.conf byte-capped read] |
| `ou` | ✅ supported · rung 1 · GetComputerObjectNameW (bounded, in agent-core) | ✅ supported · rung 2 · run_bounded_subprocess(dsconfigad -show) + native parser (device_identity_macos.hpp) | ✅ supported · rung 2 · run_bounded_subprocess(realm list) [fallback: /etc/sssd/sssd.conf read] |
| `site` | ✅ supported · rung 1 · DsGetSiteNameW (bounded, in agent-core) | ⛔ unsupported | ⛔ unsupported |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`site` / macOS** — the directory site is read on Windows only
- **`site` / Linux** — the directory site is read on Windows only
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442 — `docs/agent-privilege-model.md:12`) | None. All four calls are unprivileged native APIs. | 2026-12-23, bare-metal, `SYSTEM` (sample stamp) | `domain` and `ou` write no row and return non-zero when a call fails or does not answer, `site` writes `-`, and each declares a typed status (see Result status) |
| macOS | agent daemon, root (no `UserName` key in the LaunchDaemon — `docs/agent-privilege-model.md:8`) | None. `dsconfigad -show` runs unprivileged (`docs/agent-spawn-sink-manifest.md:77-78`). | 2026-12-22, bare-metal, euid 501 (jsmith) — i.e. captured unprivileged, not as the daemon's real root identity | `domain` falls through to the `gethostname()`+`getaddrinfo` fallback; `ou` reports `N/A` |
| Linux | unprivileged `yuzu` account (`docs/agent-privilege-model.md`, Linux account section) | None for the sd-bus call and `realm list`, which are unprivileged (`docs/agent-spawn-sink-manifest.md:76,79`). The `sssd.conf` read (mode 0600 root) needs read access: the packaged unit grants `CAP_DAC_READ_SEARCH` as an ambient capability by default, so it succeeds there (not measured for this plugin). | 2026-12-22, container, euid 0 (root) — captured privileged, not as the daemon's real unprivileged identity | can fail closed on a stock host where the agent lacks `CAP_DAC_READ_SEARCH` (an operator opt-out, a dev install, or a manual launch): sssd's InfoPipe defaults to root-only (a D-Bus ACL the capability does not change) and `/etc/sssd/sssd.conf` ships mode 0600, so `realm list` is the source that answers there; a host where no source can be read writes no `domain` row and returns non-zero (BR-011) |

Subprocesses: `realm list` (Linux, `domain` second source and the `ou` first source, path resolved via `probe_tool_path`) and `/usr/sbin/dsconfigad -show` (macOS, `domain` and `ou`, each its own call), both via the bounded runner with a 10s deadline. Local IPC: one sd-bus `ListDomains` call to sssd's InfoPipe and one `provider` property read per listed domain, all within one 3 s budget (Linux `domain`, only when built with `YUZU_HAVE_LIBSYSTEMD`). No outbound network.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Each action writes one or more `key|value` lines via `write_output()`; there is no shared multi-field row shape. `device_name`, `ou` and `site` each write exactly one line; `domain` writes two (`domain|...` then `joined|...`). On Windows `domain` and `ou` write no row when their read fails or gets no answer, and on Linux `domain` writes none when no source could be read; `site` writes `site|-` when its read fails or gets no answer. A value of `N/A` means the read answered and there was nothing to report: a host in no site, a host not joined to a domain, or a name with no `OU=`. The value `-` and the absence of a row both mean the read did not answer. The Windows `domain`, `ou` and `site` values and the Linux `domain` value are neutralised for the row form (a pipe is escaped, a newline reads as a space, a backslash reads as `/`); `device_name`, the macOS `domain` and `ou` and the Linux `ou` are written as the OS returns them.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`device.device_identity.device_name` — `device_name`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `device_name` | string | - | Windows, Linux, macOS | `DESKTOP-04DNSIG` | The device's hostname as reported by the OS. Values: free text. |

**`device.device_identity.domain` — `domain|joined`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `domain` | string | - | Windows, Linux, macOS | `WORKGROUP` | The DNS or Active Directory domain name the device reports, or "N/A" if none was found. Values: free text (or the literal "N/A"). |
| `joined` | bool | - | Windows, Linux, macOS | `false` | Whether the device is currently joined to a domain or realm. |

**`device.device_identity.ou` — `ou`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `ou` | string | - | Windows, Linux, macOS | `N/A` | The Active Directory organizational unit distinguished-name path, or "N/A" if the device is not domain-joined or the OU could not be read. Values: free text (AD DN fragment) or the literal "N/A". |

**`device.device_identity.site` — `site`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `site` | string | - | Windows | `Default-First-Site-Name` | The Active Directory site name, "N/A" if the device is in no site, or "-" if the read failed. Values: free text, "N/A" or "-". |
<!-- END GENERATED -->

### Result status

Windows `domain`, `ou` and `site` set a typed result status when a read does not answer or answers with an error. `domain` and `ou` then return non-zero with no row; `site` returns 0 with `site|-`. A bounded read that did not answer carries the cause token below (a deadline hit and a refused start share `deadline_exceeded`). A read that answered with a Win32 error carries `win32_<code>`. The Linux and macOS legs of `domain`, the Linux and macOS `ou`, and every `device_name` set none (`UNDECLARED / UNKNOWN`); the Linux `domain` that no source answered returns non-zero with no row and no status.

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNDECLARED` (no call made) | UNKNOWN | - | every case not listed below, on every OS |
| `CONSTRAINED` | PARTIAL | `windows:device_identity:join_information:<cause>` | Windows `domain` (and `ou` for a join read that failed), rc non-zero, no rows. `<cause>` is `deadline_exceeded` (no answer within 5 s, or the read could not be started), `call_in_progress` (another join read was in flight for the whole 5 s), `abandoned_call_pending` (an earlier one passed its deadline and is still blocked) or `win32_<code>` (the call answered with that error, for example `win32_1717`) |
| `CONSTRAINED` | PARTIAL | `windows:device_identity:computer_object_name:<cause>` | Windows `ou` on a domain-joined host, rc non-zero, no row. `<cause>` is one of the three bounded causes above, `win32_<code>`, or `empty` (the call answered with no name) |
| `CONSTRAINED` | PARTIAL | `windows:device_identity:directory_site:<cause>` | Windows `site`, rc 0, row `site\|-`, for the three bounded causes |
| `UNAVAILABLE` | PARTIAL | `windows:device_identity:directory_site:win32_<code>` | Windows `site`, rc 0, row `site\|-`: the call answered with an error other than 1919 (ERROR_NO_SITENAME, which reads `N/A`) |
| `UNAVAILABLE` | UNKNOWN | `device_identity:site:unsupported_os` | `site` on Linux and macOS, rc 0, no row |

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, rendered as `Agent · Key · Value` (`device_identity` is in `kKeyValuePlugins`, `server/core/src/result_parsing.hpp:63`) for SSE, ResponseStore facet extraction, and dashboard fragments.
- **Daily sync.** The `device_ci` source runs `device_name`, `domain` and `ou` as required actions (`agents/core/src/sync_source_device_ci.cpp:801-802`); a non-zero return from any of them skips that cycle, so a failed read leaves the stored record in place. `site` is read on a bounded worker for `directory_site`: a failed or unsupported read leaves it blank with a typed `site` section status and the record is still sent.
- **Not consumed by** the Echo warehouse, DEX, or metrics.
- **Sensitivity.** `device_name` is the host's own hostname, and `domain`/`ou`/`site` report its AD domain membership, organizational-unit placement and directory site — all four directly identify the specific device (and, via the OU and site, where it sits in the directory); nothing here names a person or installed software.
- **Siblings:** `os_info`, `hardware`, `status` — other inventory/system plugins declared alongside `device_identity` in the same ABI4 capability pass (`changelog.d/2204-declarations-group-b.added.md`).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("device.device_identity.domain")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Microsoft Windows NT 10.0.26300.0 x64 · bare-metal · 2026-12-23 · SYSTEM · leg-hash c6ca58839480

```
== action=device_name
device_name|DESKTOP-04DNSIG
[result_status] UNDECLARED / UNKNOWN

== action=domain
domain|WORKGROUP
joined|false
[result_status] UNDECLARED / UNKNOWN

== action=ou
ou|N/A
[result_status] UNDECLARED / UNKNOWN

== action=site
site|N/A
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 27.3.1 arm64 · bare-metal · 2026-12-22 · euid 501 (jsmith) · leg-hash c6ca58839480

```
== action=device_name
device_name|workstation1.local
[result_status] UNDECLARED / UNKNOWN

== action=domain
domain|local
joined|false
[result_status] UNDECLARED / UNKNOWN

== action=ou
ou|N/A
[result_status] UNDECLARED / UNKNOWN

== action=site
[result_status] UNAVAILABLE / UNKNOWN / device_identity:site:unsupported_os
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · container · 2026-12-22 · euid 0 · leg-hash c6ca58839480

```
== action=device_name
device_name|d7023653759f
[result_status] UNDECLARED / UNKNOWN

== action=domain
domain|N/A
joined|false
[result_status] UNDECLARED / UNKNOWN

== action=ou
ou|N/A
[result_status] UNDECLARED / UNKNOWN

== action=site
[result_status] UNAVAILABLE / UNKNOWN / device_identity:site:unsupported_os
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Linux domain detection can find no source on a host where the agent lacks `CAP_DAC_READ_SEARCH`.** sssd's InfoPipe defaults to root-only access and `/etc/sssd/sssd.conf` ships mode 0600. The packaged unit grants the agent `CAP_DAC_READ_SEARCH` by default, which makes `sssd.conf` readable; the InfoPipe D-Bus ACL stays root-only, so that path is still denied to the agent account. Where the capability is absent (an operator opt-out, a dev install, or a manual launch; see `docs/user-manual/upgrading.md`, "Behaviour change: the packaged Linux agent can read root-only files") both paths can be denied on a stock SSSD host. `realm list` is the confirmed-unprivileged source that covers this (BR-011). A host where InfoPipe, `realm list` and `sssd.conf` all cannot be read writes no `domain` row and returns non-zero, so the daily sync keeps the stored record. A host that is not joined but has `sssd-common` installed (`/etc/sssd` is not world-searchable, as on the RHEL family) answers `EACCES`, not `ENOENT`, when an agent without the capability opens the `sssd.conf` that does not exist: that read counts as unreadable, so `domain` writes no row and returns 1, and the daily sync's required `domain` row is missing. The operator grants the agent the capability the packaged unit grants, or runs the agent where `/etc/sssd/sssd.conf` is readable. The grant is not measured for this plugin.
2. **A Windows host that cannot reach a domain controller writes no `ou` row.** The directory name read can fail or not answer on a joined host, and `ou` then returns non-zero with a typed status, so the daily sync skips that cycle and the stored record stands. `N/A` means the host is not joined, or its name has no `OU=`.
3. **A Linux or macOS failure other than the ones above reads as `N/A` / `joined=false`.** On macOS, and on Linux `ou`, a permission failure or an error the lookup returns reads the same to a consumer as a genuine "not joined" answer and carries no typed status. macOS runs `dsconfigad -show` twice per full identity read (`domain` and `ou` each make their own bounded-subprocess call, with no caching between them), and stays at rung 2: an OpenDirectory native implementation is deferred, so do not add a raw `popen(dsconfigad)` in its place (`changelog.d/2380-hardware-device-identity-native-acquisition.changed.md`).
4. **The directory site is the one Netlogon last found.** `DsGetSiteNameW` reports the site of the host's last domain controller discovery. Yuzu has not measured what it reports for a host moved to another site, and no test covers it.
5. **The macOS and Linux samples were captured at the extremes of privilege, not the daemon's real identity.** The macOS sample ran unprivileged (euid 501); the Linux sample ran as root in a container (euid 0). Neither matches the daemon's actual runtime account (root on macOS, unprivileged `yuzu` on Linux) — see the Privileges table.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/device_identity/src/device_identity_linux.hpp` · `agents/plugins/device_identity/src/device_identity_macos.hpp` · `agents/plugins/device_identity/src/device_identity_plugin.cpp` · `agents/plugins/device_identity/src/device_identity_win.hpp`
- Definitions: `content/definitions/device_identity.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: `tests/unit/test_device_identity_linux.cpp` · `tests/unit/test_device_identity_macos.cpp` · `tests/unit/test_device_identity_win.cpp`
- Privilege row: `docs/agent-privilege-model.md` (no row yet)
<!-- END GENERATED -->
