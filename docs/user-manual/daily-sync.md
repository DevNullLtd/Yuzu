# The daily sync

Every agent sends a small, bounded, read-only summary of its machine once a day. That is the
**daily sync** (ADR-0016): seven **sources**, each on its own schedule, each answered by the server
with either "stored" or "send that in full". This page is the reference for how it behaves. The
data each source produces is described in its own manual page; this page says what is collected and
sent, when, under which bounds, how to steer it and how to switch it off.

**What it is.** A push from the agent to the server over `ReportInventory` (relayed by the gateway
as `ProxyInventory` for gateway-attached agents), spread across the fleet so no moment carries the
whole load, and quiet on the network: a source that has not changed sends a content hash and
nothing else.

**What it is not.** It is not a live query: reading a device on demand is an instruction, run when
an operator asks, and its rows are instruction results, not inventory. It is not per-user data: the
sync collects machine scope only (see "What is redacted or never sent"). It is not a command
channel: the server cannot make the sync run anything but the collectors the agent already
carries. `--inventory-disable` on the agent stops the whole daily-sync thread, every source with it.

## The sources

| Source | What it carries | Where it runs | Caps (agent side) | Server store |
|---|---|---|---|---|
| `installed_software` | The machine's installed software: eleven software facets and the component facet, reported as one section each (below) | Linux, macOS, Windows; each facet's OS coverage is in the next table | 20,000 rows per facet, 20,000 components, 3 MiB and 32 sections per report; 24 hours, in a 01:00 to 05:00 local window | `software_inventory_store` (rows, facet state, change history, components) |
| `device_ci` | The device's stable hardware and OS identity as one record (serial, system UUID, BIOS, CPU, memory, disks, primary MAC, OS) with typed sections for CPUs, DIMMs, disks, volumes and more; no volatile figures | Linux, macOS, Windows; the four identity plugins must be loaded (`disk_actions`, `san_inventory`, `bitlocker`, `mgmt_posture` and `virtualization` are optional) | 100 KiB per report; 24 hours, at the agent's stable moment of the day | `device_inventory_store` (table `device_ci`, plus one table of sections) |
| `app_usage` | Per-executable run counts, total seconds, first and last seen and a distinct-user count over a 30-day window, read from Echo's usage fold | Where the `app_usage` plugin and Echo's usage source run | 5,000 executables, 512 KiB per report; 24 hours | `app_usage_store` |
| `app_perf` | Per-application, per-version, per-day CPU and working-set summaries of the last 2 completed UTC days, rolled up from Echo's performance warehouse | Windows (the warehouse is Windows-only; other OSs send nothing) | 1 MiB per report; 24 hours | The app-performance daily store |
| `software_licensing` | Detected software licences: type, channel, status, expiry; the per-user reference is hashed by default | Where the `license_scan` plugin runs | 10,000 licence records and 1 MiB per report; 24 hours | The software-licensing store (`/api/v1/sle`) |
| `protection` | Anti-virus products (name, state), the real-time protection state and definitions date, per-volume disk encryption (volume, state, method) and the running state of the services an admin lists, as four sections with a status each (see "Protection state (`protection`)") | Where the `antivirus`, `bitlocker` and `services` plugins run | 16 products, 1 status row, 64 volumes and 16 watched services; 16 KiB per report; 24 hours | `protection_store` |
| `os_support` | The support-end date the operating system itself declares, with the OS id and version (see "OS declared support-end date (`os_support`)") | Linux, where the `os_info` plugin runs and `/etc/os-release` (else `/usr/lib/os-release`) states `SUPPORT_END`; Windows and macOS declare no date and send nothing | One record per report; 24 hours | `software_lifecycle_store` |

A source whose plugin is not loaded is idle: it sends nothing and checks again at its next slot. A
source that cannot answer one day (`app_perf` with no rollup rows, `device_ci` with a failed
required read, a report over its cap) skips that cycle and tries again one interval later; the
server keeps what it holds. Each later change to a source updates its row in this table and its
section below.

### The installed-software report: eleven software facets and the component facet

The `installed_software` report is **sectioned**: one section per facet, so one collector's failure
costs its own section only. A facet is `<plugin>.<action>`; its section carries that action's
rows. Where each action runs, with the worker limit it gets (a limit passed is a `timeout` section,
below):

| Facet | Linux | macOS | Windows | Worker limit |
|---|---|---|---|---|
| `installed_apps.list_inventory` | dpkg and rpm databases read in-process; pacman and apk as bounded tools | `system_profiler` and package receipts | the Uninstall registry keys | 120 s |
| `pkg_inventory.managers` | read; Linux package managers are not software rows, so no rows | Homebrew presence | Chocolatey and winget presence | 60 s |
| `pkg_inventory.packages` | not collected (`unsupported`; the package databases above own the roster) | Homebrew formulae and casks | Chocolatey packages | 60 s |
| `pkg_inventory.store_packages` | snaps and flatpaks | not collected (`unsupported`) | Appx packages | 60 s |
| `windows_optional_features.list` | not collected | not collected | optional Windows features | 120 s |
| `msi_packages.list_inventory` | not collected | not collected | machine-context MSI products | 60 s |
| `runtimes.python` | installed Python (major.minor only) | installed Python | installed Python | 60 s |
| `middleware.ibm_mq` | MQ installations | not collected (planned) | MQ installations | 60 s |
| `runtimes.dotnet` | .NET runtimes and SDKs | .NET runtimes and SDKs | .NET runtimes, SDKs and Framework | 60 s |
| `runtimes.jvm` | Java JDKs and JREs | Java JDKs and JREs | Java JDKs and JREs | 60 s |
| `hardware.drivers_inventory` | loaded kernel modules | not collected (`unsupported`) | PnP signed drivers | 120 s |
| `components` | Java archives, native libraries, Python distributions and Node packages found inside applications: one dispatch of `sweep` | all four kinds | Java archives and native libraries (Python and Node are not read yet) | 60 s for each slice, at most 8 slices and 6 minutes for the collection |

The mechanism behind each cell is in the [OS capability matrix](../os-capability-matrix.md), the
fields each row carries are in [Installed-software inventory](inventory.md), and the component
facet has [its own section](#components-in-the-daily-sync) below. Each facet's rows are capped at
20,000 and its section at the report's byte budget; a facet over either is `oversize` (the token
carries `rows=<n>` or `bytes=<n>`) and sends no rows. The component facet is the one exception: it
never answers `oversize`, it cuts (see "When a walk stops at a limit").

## How the sync behaves (and why it's quiet on the network)

- **Daily, per source.** Every source syncs about every 24 hours. The interval of installed
  software is a collection setting (1 hour to 7 days); the others are fixed.
- **Spread, not lockstep.** Each endpoint picks a stable, per-agent time offset,
  so a fleet does not all report at once (installed software: see the nightly
  window below). A freshly enrolled agent does its first sync shortly after connecting,
  delayed by a stable offset of up to 10 minutes to avoid a mass-enrollment thundering herd.
- **Nightly window for installed software.** The regular daily installed-software
  sync runs at a stable per-agent moment between 01:00 and 05:00 on the
  endpoint's own clock and time zone. The first sync after enrolment, retries
  after a skipped or refused sync, and an operator's Sync now can still land
  outside it. Because the window is local, a fleet in one time zone reports
  within four hours of the day, about six times the per-second rate of an even
  spread. An endpoint with no time zone configured (a container, a VDI image, a
  service with `TZ` unset) uses UTC, and 01:00 to 05:00 UTC can be working hours
  where its users are. A laptop that is off during its window syncs when it next
  wakes (see Gentle catch-up) and then returns to the next window. The window
  is a collection setting (see Collection settings below); the agent's own
  moment between 01:00 and 05:00 applies until the agent has applied a saved
  document.
- **Gentle catch-up.** An agent that was switched off, or a laptop that slept
  through its sync, does not report the moment it wakes. A sync more than 15
  minutes overdue is spread over the next 30 minutes by a stable per-agent
  offset, and a schedule more than two days ahead (a clock stepped back) is
  corrected the same way. The rule also applies while the server is
  unreachable: an agent retries every 30 seconds for up to 15 minutes, then
  pauses for its offset (up to 30 minutes) before the next burst.
- **Sync now can be spread too.** See "Sync now" below.
- **Sections and deltas.** The installed-software report is sectioned per source (see
  [The per-source report (blob v3)](inventory.md#install-type-scope-and-location-and-the-sectioned-report)).
  The first report, and any section the server asks for again, is
  sent in full; after that a changed source sends only a delta (the rows that left by hash, the
  rows that arrived) and an unchanged source sends nothing. A source that did not answer sends a
  status-only section naming why; the server keeps its previous rows (see "Bounded collection and
  what a timeout does"). A first report larger than one
  call (20,000 rows or 3 MiB) is split across successive calls 30 seconds apart. A source whose
  rows alone cannot fit in one report is `oversize` and sends no rows. Sync now and a server request
  for the whole source resend every section in full; there is no weekly full resend of this report,
  because a section that has drifted is refused by the server and asked for again on its own. The
  component facet is one more section of this report, with its own rules (see "Components in the
  daily sync").
- **Weekly full, for the other sources.** `device_ci`, `app_usage`, `app_perf`,
  `software_licensing` and `protection` send a full payload at least every 7 days even when their hash has not moved,
  as defence in depth against a cold server cache. `os_support` sends its full record every cycle.
- **A skipped cycle.** A source that cannot answer (its plugin not loaded, a required read that
  failed, a payload over its cap) skips the cycle, keeps its last hash and tries again one
  interval later; the reason is in the agent log. The installed-software source never skips: a
  failing facet is a status-only section instead.
- **A refused or lost send.** If the server asks for a source again (`need_full`), the agent resends
  it in full after a delay that doubles from 30 seconds, up to 10 minutes, plus a stable per-device
  offset of up to 5 minutes, so a server restored from backup is not stampeded; the ladder resets
  on the next clean sync, and an operator's Sync now skips it. A send that fails outright (the
  server is unreachable) leaves the state unchanged and is retried on the next tick.
- **Hash-skip.** If a device's installed software hasn't changed since its last
  successful sync, the agent sends only a small **content hash** (the `v3:` report hash, over the
  sections it holds) instead of any section. The server replies asking for the full list only when it can't match
  the hash (e.g. a fresh/restored server). Unlike the other sources, the installed-software
  report has no weekly full resend: the server checks every delta against the section it holds
  and asks for the full section again when they differ.
- **Install dates.** `install_date` is `YYYY-MM-DD` or empty. It is one of the hashed fields of a
  row, so a changed date (a package reinstalled on another day, for example) sends that row
  again in the next delta.
- **Resilient.** Sync state is kept on the agent and survives reconnects and
  reboots; a failed sync simply retries on the next cycle.


## Bounded collection and what a timeout does

Collection never holds the agent. Every installed-software action runs on its own detached worker
under the limit in the table above, one at a time, in table order; the sync thread waits for the
limit and moves on. What happens next depends on how the action ended:

| Outcome | Section sent | Rows on the server |
|---|---|---|
| Answered in full | `full` the first time and after any request for the whole section; a `delta` after that; nothing when nothing changed | Replaced, or changed by the delta |
| Answered but incomplete (a non-zero exit `rc=<n>`, truncated output `truncated`, the action's own `constrained` tokens, a result that declares no completeness `unknown`, an empty `installed_apps` list `no_rows`) | `constrained`, with the token | Kept, and read `unconfirmed` |
| Did not return within its limit (`timeout`), an earlier worker of the same plugin is still inside it (`busy`), or no worker could be started (`rejected`) | `timeout`, with the token | Kept, and read `unconfirmed` |
| More rows than one report can carry | `oversize` (`rows=<n>` or `bytes=<n>`) | Kept, and read `unconfirmed` |
| Plugin not loaded, or the action has nothing to collect on this OS | `not_collected` (`not_loaded`, `unsupported`) | Kept |
| Collector switched off by the collection settings | `disabled` (`switched_off`) | Kept; the rows read `disabled` |

A worker that passes its limit is left to finish: it is not killed, and its plugin is not entered
again, by any of its actions, until it returns (`busy`). A status-only section is sent when its
status or token changes and again after Sync now, a server request, or a restart or reconnect of
the agent, not on every quiet day. The component walk has its own 45-second budget inside the
60-second stop of the sync thread (see "Bounds, per collection cycle").

**`device_ci` sections.** The seventeen optional section actions of `device_ci` each run on a detached
worker under 60 seconds, one at a time, through the same call and the same agent-lifetime set of
single-flight flags as the installed-software actions:

| Section action | Plugin | Where it runs | Limit |
|---|---|---|---|
| `chassis`, `baseboard`, `swap`, `machine_id` | `hardware` | Worker | 60 seconds |
| `volumes`, `partitions`, `topology` | `disk_actions` | Worker | 60 seconds |
| `fc_hba` (every OS answers `planned`) | `san_inventory` | Worker | 60 seconds |
| `iscsi` (every OS answers `planned`) | `san_inventory` | Worker | 60 seconds |
| `os_display_version`, `timezone`, `last_boot`, `install_date` | `os_info` | Worker | 60 seconds |
| `site` | `device_identity` | Worker | 60 seconds |
| `state` | `bitlocker` | Worker | 60 seconds |
| `posture` | `mgmt_posture` | Worker | 60 seconds |
| `host` | `virtualization` | Worker | 60 seconds |

A `bitlocker`, `mgmt_posture` or `virtualization` plugin that the fleet settings switch off is not
dispatched: its section (`encryption`, `mgmt` or `virt`) reads `disabled` with the reason
`switched_off`. A device that has not yet received a settings document reads every switch as on.

On Windows the `volumes` action makes its OS calls on a separate bounded worker in the agent core,
under a 15-second deadline for the whole walk of the host's volumes.

A section that does not answer ends the `device_ci` collection for that day: its action did not
return within 60 seconds (`timeout`), an earlier worker of any action of that plugin is still inside
it (`busy`), no worker could be started (`rejected`), or the reason list of its answer holds, in any
position, a token that ends `:deadline_exceeded`, `:call_in_progress` or `:abandoned_call_pending`,
or the token `subprocess_runner:deadline` (a tool the plugin runs passed its deadline). Such tokens
come from:

- the Windows volume read (`windows:volumes:<cause>`);
- a `diskutil` call for `partitions` or `topology` on a Mac that passed its deadline or was cancelled
  (`macos:diskutil_list:deadline_exceeded`, `macos:diskutil_apfs_list:deadline_exceeded`);
- the BitLocker reads on Windows (`bitlocker:deadline_exceeded`);
- the LUKS device scan on Linux (`luks:<cause>`). A block device that never answers holds back the
  whole record, serial number, system UUID and MAC addresses included, until it answers or the agent
  is restarted;
- the Windows registry, join-information and directory-site reads of `os_info`, `site` and
  `mgmt_posture` (for example `os_info:registry:<cause>` or
  `windows:device_identity:directory_site:<cause>`).

The same applies to the `system_profiler` run of `memory` on a Mac when it passes its deadline or is
cancelled (`macos:system_profiler_memory:deadline_exceeded`). The agent
logs a warning that names the action and the
cause (`sync: device_ci section action '<action>' did not complete (<cause>) — skipping this cycle`
for a section, and `sync: device_ci action 'memory' did not complete (<cause>) — skipping this cycle`
for the `memory` run),
sends no device inventory report
and runs no later section, so the record the server holds is kept: the server replaces a device's
stored values with whatever a report says. The scheduler leaves the last acknowledged report hash as
it was, so the first collection after the worker returns is an ordinary one, and it sends the hash
alone when the record is unchanged. A skipped collection is retried one interval later. A plugin
that never returns keeps `device_ci` skipping until it returns or the agent is restarted, so a tool
that never answers leaves a device with no record until it does (a record already stored stands). A
Mac `system_profiler` run that completes and fails (a non-zero exit, a cut-short output or JSON that
does not parse) is not a skip: the `memory` row is still sent, its section is `constrained` with the
cause, and the type reads `unknown`. A section
whose action answers with a failure or a truncation, or whose optional plugin (`disk_actions`,
`san_inventory`, `bitlocker`, `mgmt_posture` or `virtualization`) is absent, is sent as a section
status (`unavailable` with its reason), and the rest of the record is unaffected. Without the
`hardware`, `device_identity`, `os_info` or `network_config` plugin, `device_ci` is not collected.

The flag is per plugin and shared across sources. A stuck `hardware` section worker makes the
`hardware.drivers_inventory` action of installed software report `timeout` with the token `busy`,
and a stuck `drivers_inventory` worker makes `device_ci` skip its collection at its first `hardware`
section. The `bitlocker` flag is shared with the `protection` source in the same way, and the
`os_info` flag by the `os_support` source and the `os_info` sections of `device_ci`. The flag keeps out the other bounded collector calls; the
fifteen required `device_ci`
actions and the operator-triggered dispatch do not take it.

The other three sources and the fifteen required `device_ci` actions are not collected on workers:
their plugins are called in process on the sync thread, and each is bounded by its own caps in the
table of sources (a blob over its cap skips the cycle) and, on Windows, by the 5-second bounds on
the domain and adapter reads of `device_ci`. A collection that has to be skipped is retried one
interval later.

**Reconnect wait.** The sync thread is joined when the agent reconnects, so a reconnect waits for a
`device_ci` collection in progress. A section that does not answer ends the collection after its own
60-second limit; when every section answers just inside its limit the section reads take at most
1,020 seconds, and the fifteen required actions are not in that figure. A `protection`
collection in progress is waited out too: at most 240 seconds, four calls of 60 seconds (180 seconds
with no watched service). So is an
`os_support` collection: at most 60 seconds, one call.
These figures come on top of the installed-software collection: the
`hardware` flag is shared by both sources, so one stalled `hardware` worker is waited out once per
pass, by whichever source reaches it first. The fifteen required actions have no limit of their own.

**Shutdown with a worker still inside a plugin.** A worker abandoned at its limit, of any
source, is left to finish inside its plugin. At shutdown the agent waits up to 3 seconds for such
workers, then exits with code 3 rather than unload a plugin under one (the log carries a critical
`collector worker(s) still inside a plugin` line). A stop that lands while a source is still
waiting out its limit ends in the 20-second shutdown watchdog (exit code 4). On Windows that exit
happens before the service reports stopped, so the Service Control Manager's recovery action
restarts the agent after 60 seconds even when an operator asked for the stop (bounded to three
restarts a day; a later stop with no worker inside a plugin stops cleanly).

## Collection settings

How often installed software is collected, in which local-time window, in which
time zone, and which collectors run is set per management group. Each group
holds one document (an interval of 1 hour to 7 days, an optional window, a zone,
a switch per collector and a priority), written through
`PUT /api/v1/inventory/software/collection-settings/{group_id}`
([REST API](rest-api.md#software-collection-settings)). Settings are managed by
fleet administrators (the global `ManagementGroup:Write` grant, or the
administrator role while RBAC enforcement is off); group-scoped delegation is
not part of this build. Deleting a group also removes its document and its change
history (see [Collection settings the delete removes](management-groups.md#collection-settings-the-delete-removes)).

A device belongs to many groups, so the server resolves one document for it:
each group the device belongs to is a branch (a group that is an ancestor of
another of its groups gives way to the nearer one), the nearest group with a
document wins inside a branch, priority decides between branches, and the root
group's document is the fleet-wide default layer. The plugin kill switches
always win over a document, and registered apps collection cannot be turned off
by a document. A window needs a whole-day interval because the agent fires a
window once per local day.

The server shows the effective result for a device
(`GET /api/v1/inventory/software/hosts/{agent_id}/collection-settings`), and
saving a document never starts a collection. How a saved document reaches the
machines is described next.

### How saved settings reach machines

Delivery is driven by the agent's heartbeat; there is no push when a document is
saved and no background job. Each heartbeat carries the version of the settings
the agent last applied (the status tag `yuzu.inv_settings_version`: a 64-character
hex digest, or `none` when nothing has been applied). The server works out which
document applies to that agent and, when the two versions differ, sends it once.
The agent checks the document, stores it, and from then on reports the new version.

- **How soon.** A change reaches a device on its first heartbeat after the server
  re-reads the stored settings, which it does when its copy is older than 60
  seconds. A change in a device's group membership is picked up when the server's
  copy of that device's groups is older than 10 minutes. Settings and kill
  switches are therefore effective on machines within about a minute of a save,
  plus one heartbeat, and a membership change within about ten.
- **The fleet default is not pushed.** A device that has never applied a document
  and whose effective settings are the built-in default (24 hours, 01:00 to
  05:00, every collector on) is left alone: it already behaves that way. When the
  last document that applied to a device is removed, the default is sent so the
  device returns to it. A kill switch is part of the effective settings, so a device
  whose effective settings carry one is sent them even though it has never applied a
  document.
- **Gateway-attached agents.** The server hands the document to the gateway, which
  queues it for the agent. A send that the server counts as `sent` is accepted,
  not confirmed; the heartbeat that follows is the confirmation, because the
  agent then reports the new version.
- **The re-push gap.** The same version is not sent to one agent again within 5
  minutes. A document that changed in the meantime is sent at once. If a send is
  lost, or the agent could not apply it, the next heartbeat after the gap sends
  it again. An agent whose daily sync is not running (disabled with
  `--inventory-disable`, or still starting after a reconnect) stores the document
  and reports its version all the same, so it is not sent again; with
  `--inventory-disable` nothing is collected, whatever the document says.
- **Restarts.** Server state is in memory and is rebuilt from heartbeats, so a
  restart loses nothing; an agent whose version differs is simply sent the
  document. The agent keeps the applied document across a restart and re-checks it
  at start-up; a stored copy that fails the check is dropped, the agent reports
  `none` and the server sends it again.
- **Agents refuse what they cannot apply.** A document that is malformed, over 4096
  bytes, out of range, missing a collector switch, or whose version is not the
  SHA-256 of its text is refused, nothing changes, and the agent keeps the
  settings it had. Nothing is ever partly applied.

**What the agent does with a document.** It sets how often installed software is
collected and in which window, and which collectors run. It does not start a
collection: an interval or window that changes re-places a future sync to the
agent's own next slot, and a sync that is already due still goes. A collector
switched off is not run, its rows are not served from a cache, and its section of
the report is `disabled` (switched off on purpose, not a failure). A collector
that is on but whose plugin is not loaded, or that has nothing to collect on the
OS, is `not_collected`. Switching a collector back on collects afresh.

**Registered apps and the kill switch.** A document cannot turn registered apps
collection off, but a plugin kill switch on it is carried into the delivered
settings, and the agent honours it as sent: collection stops on the machine and
the agent still reports the version it really applied. For the six collectors only
the plugin-wide, all-OS kill switch is carried: a switch set for one operating system
or one action does not stop that collector's daily collection. A kill switch also
has an operating-system dimension, and only the all-OS switch is ever carried. The
`components` plugin is the exception for actions: its plugin-wide switch,
its `sweep` switch and the switch of each component kind are carried as extra
`plugin.components`, `plugin.components_<java|python|node|native>` lines, one per
switch that is set (see "How to opt out" under "Components in the daily sync"). A
per-group switch is not carried either: a stored document holds the six collector
switches and no component switch. The plugin-wide, all-OS switches of the `antivirus`,
`bitlocker`, `mgmt_posture`, `services` and `virtualization` plugins are carried as `plugin.<name>`
lines, one per switch that is set. `antivirus`, `bitlocker` and `services` feed the `protection`
source (see "Protection state (`protection`)"); `bitlocker`, `mgmt_posture` and `virtualization`
also gate the `device_ci` reads of those plugins, plugin-wide and all-OS only. The same settings
carry the watched service names of the document that applies, one `watch.service=` line each, in
ascending order.

**Intervals of several days.** Without a window, a device syncs one interval after
its last clean sync, at the agent's own offset. With a window (which needs a
whole-day interval), the device syncs inside the window on the day one interval
after its last clean sync, at the agent's own moment in it; a 7-day interval with
a 01:00 to 05:00 window therefore syncs once a week, overnight. A retry after a
skipped sync still comes in the next daily window.

**Time zones.** In this release a named time zone is stored, delivered and shown,
but the window runs in the machine's own local time; the agent does not convert
between zones. A device given a named zone reports `yuzu.inv_settings_tz` as
`machine_local` in its heartbeat to say so. Choose windows with that in mind for
fleets that span zones.

The delivery is counted by `yuzu_server_inventory_settings_push_total`,
`yuzu_server_inventory_settings_push_degrade_total` and
`yuzu_server_inventory_settings_reconcile_exceptions_total` (see
[Metrics](metrics.md)), and an alert, `YuzuInventorySettingsPushLoop`, fires when
the server keeps re-sending settings.

The same documents are reachable by agentic clients over MCP, and each tool returns what its REST
route returns: `list_software_collection_settings`, `get_software_collection_settings`,
`set_software_collection_settings` (supervised tier, approval-gated, audited ahead of the write
like the REST `PUT`) and `get_software_host_collection_settings`.


## Sync now

An operator can ask devices to send now instead of waiting for the next slot. On the agent the
request is the reserved command `__sync__.now`: it takes one source, a comma-separated list or
`all`, and an optional `delay_max_s` (0 to 86,400 seconds). It arms the named sources to send at
once, or at a stable per-device offset inside `delay_max_s`, and it forces every section of an
installed-software report to be sent in full. An unknown source name arms nothing and fails the
command. A forced source is collected and sent in its own report, ahead of the next scheduled one;
the installed-software source is registered last so the faster sources report first.

From the server, the Software page's **Sync now** button, `POST /api/v1/hardware/sync` and the MCP
tool `sync_hardware_software` run installed software for one device, a group, a scope expression or
the whole fleet, paced so a fleet run does not stampede the server; each device of a run is sent
the command above. The permissions, confirmation, pacing, joining and cooldown of those routes
are described under "Sync now" in [Installed-software inventory](inventory.md#dashboard-inventory--hardware--software),
and `POST /api/v1/hardware/{id}/sync` sends the device-identity record as well (see "Device-identity
inventory" below).

Three rules matter for collection:

- **Spreading.** A Sync now for a group, a scope or the whole fleet sends `delay_max_s` whenever the
  run needs spreading: an estimate of the spread that keeps the fleet's reports under one budget.
  The agent keeps a sync it already armed sooner, so a device may still report earlier. A single
  device stays immediate. If a device's first send fails (the server is unreachable), the retries
  follow the pattern of the gentle catch-up above, so it can arrive up to about 45 minutes after
  the click.
- **A forced pass reuses a recent collection.** An installed-software facet that was collected in
  the last 10 minutes is not collected again: the forced pass rebuilds its report from the rows
  already collected, against the current state of the server. A Sync now sent within 10 minutes of
  the last collection therefore re-sends and does not re-read the host. This is also how a new
  device's component facet behaves: see "The first collection of a new device".
- **A first send larger than one call is split.** A first report over 20,000 rows or 3 MiB goes out
  in successive calls 30 seconds apart; the rest of the device's sections follow.

## Components in the daily sync

The `components` plugin finds software that no package manager owns: Java archives and
the libraries nested in them, versioned native libraries (ELF `.so`, Mach-O `.dylib`, PE `.dll`)
shipped inside applications, installed Python distributions and installed Node packages. The four
on-demand actions (`java`, `native`, `python`, `node`) answer an operator who asks. The daily sync
sends the same rows to the server on its own, as one more section of the installed-software
report, from a fifth action, `sweep`. Rows, kinds and what each reads are described in
[Installed-software inventory](inventory.md#java-components-components); this section is
how they are collected for the sync, the bounds that hold, what a limit does, who is listed as
incomplete and how to switch the collection off.

### What one collection does

- **One pass for all kinds.** A collection is a pass of `sweep` slices, with the `kinds` the sync
  is allowed to read. Each slice lists a directory at most once and reads each candidate as it finds
  it, with the same reader as the on-demand action of that kind; there is no second copy of a reader.
  A slice answers one `sweep` status row, one status row per requested kind, the component rows and
  the pass rows (`gap`, `gaps_dropped`, `coverage` and, while work remains, `cursor`). The sync passes
  each slice the `cursor` the one before handed back, and holds it in memory between two calls only:
  it is never logged, cached or stored.
- **One section.** The answer becomes the `components` section. A device sends the full
  list the first time and after a request for the whole section, and a delta of what changed
  after that; a device whose list and token did not change sends nothing. Component rows are
  software inventory under `Inventory:Read`, the same tier as installed software, and appear in
  `GET /api/v1/inventory/software/components` and the MCP tool `query_software_components`.
- **`first_seen`.** On a component row it is when the server stored the row: a full section (after
  Sync now, a nack, a status-only day or a resync) rewrites it, and a delta keeps it for unchanged
  rows.
- **Not for operators.** The server never dispatches `sweep` and refuses an operator who tries; it
  is the sync's own call.
- **Scope / privacy.** Machine roots only: the roots are fixed by the OS leg, no user profile is
  walked and no per-user data is sent. A row whose path is not under a machine root is dropped
  before it is sent (see "What is redacted or never sent").

### Bounds, per slice and per collection

One `sweep` call is one slice, and a collection is the slices of one pass. The slice bounds are per
slice, not per kind and not per day; the sync does not run four walks, one per kind.

| Bound | Value | Applies to | When it is reached |
|---|---|---|---|
| Time | 43 seconds of walking inside a 45 second slice, one deadline taken before the roots are planned (`SweepLimits`, `kWalkWall`) | all kinds together | the slice ends at its position and hands back a cursor |
| Directory entries | 2,000,000, one counter, counted from the call (`SweepLimits`) | all kinds together | the slice ends at its position, as for time |
| Hard stop | 60 s (the sync thread's limit on one `sweep` call) | one slice | the section is `timeout`; nothing is deleted |
| Slices and time of a collection | at most 8 slices and 6 minutes; no slice starts with less than 60 seconds of the 6 minutes left | the pass | the pass ends unfinished: `<kind>=part` for every kind with a reader, and `lim=1` |
| One directory listing | 50,000 names a page (`max_dir_entries`) | each directory | a larger directory is read page by page; where it cannot be paged, `dir_truncated` and the walk goes on |
| Depth | 32 levels from each kind's own root; 8 for Python; at most 8 nested `node_modules` | per kind | `depth`; the other kinds go on |
| Rows per application folder | 3,000 | per kind, root and folder | `anchor_rows`; the walk goes on |
| Rows per kind | 20,000 (5,000 for native) | per kind | `section_rows`; the kind closes, the others go on |
| Rows and row text of a slice | 20,000 rows and 3 MiB of row text, with the floor below | all kinds together | `section_rows` for the kind whose row did not fit |
| One section | at most 20,000 rows and the report's byte budget (the 3 MiB report less its header and status records) | the section | the tail is cut (`cut=rows` or `cut=bytes`) |

- **The 43 seconds are checked between operations.** No directory listing, file open or file read
  starts after the deadline; a candidate still being read when it passes gives no row and is
  offered again by the next slice. One blocked call is not interrupted. The hard stop of 60
  seconds is the sync thread's own wait; a call that passes it is `timeout` and the walk is left
  to finish.
- **A slice that reaches a bound goes on.** The slice answers with its position (`slice_end`) and
  the sync calls again with the cursor. A kind's rows, its rows per application folder and its
  first cause are carried across the slices of a pass, so the last slice reports the pass.
- **A slice the device refuses ends the collection.** While another walk holds the plugin the
  call answers `walk_in_progress`, and while the device is busy it answers `device_busy`; each is
  one status row and searched nothing. The same `device_busy` answers a slice the device's load
  ended after it began: that answer carries its rows, with a cursor while the pass goes on; the
  collection keeps the rows and ends unfinished. A token the plugin cannot use for the next slice
  (the mounts or roots changed between two slices) answers `bad_cursor`, which also ends the pass
  unfinished. A refusal
  of the first slice is a status-only section (see "When a walk stops at a limit"); a refusal of a
  later slice ends the pass unfinished.
- **A stopping agent ends the collection.** The agent reads its stop flag before each slice. A stop
  ends the collection before its next slice; the agent sends nothing once it is stopping, and the
  stored rows are kept.
- **An on-demand action is a separate walk of one kind.** `java`, `native`, `python` and `node`
  each have their own 43 seconds and 2,000,000 directory entries per slice, and an operator carries
  a pass with `cursor`; they do not share the collection's budget and do not change it.
- **No oversize.** A cycle's rows are bounded by the rows above and the section's cut, so the
  component facet never answers `oversize`.
- **Memory.** One collection reads at most 28 MiB of `sweep` text (8 slices of the 3.5 MiB capture
  cap) and holds at most 160,008 parsed rows before it cuts them to 20,000.
- **Not measured.** How long a cycle takes on a real host, how many entries it examines and how
  often each bound is reached are not measured. There is no pilot figure and no percentile in this
  document. The cost of the latest pass is published per device (see "Cost, the gauge and the
  alert") so the fleet can measure it.

### The row-budget floor

The 20,000 rows and 3 MiB of row text of a cycle are shared by every kind walked, and they hold
with a floor: **a sixteenth of each budget is kept for every walked kind** (`SharedBudget`), and
rows take what is left as they are found. With four kinds walked, one dense kind can therefore use
at most 13/16 of each budget (16,250 rows and 2.4375 MiB), however many rows the other kinds find;
a kind that finds little leaves its floor unused. The first row that does not fit closes its kind
with `section_rows`. Fewer kinds walked leave a dense kind more: with n kinds walked it can use
(17 - n)/16, so on Windows, where only Java archives and native libraries are walked, 15/16.

### When a walk stops at a limit

A kind whose walk did not finish is **partial**, and the sync says so. The token of the section
carries `<kind>=part` for it (and `cut=rows` or `cut=bytes` when the section itself was cut), and
`lim=1` when the pass ended unfinished: it was still going at the collection's 8-slice or 6-minute
bound, or its next slice was refused, or the device's load ended a slice, or the plugin gave it up.
A pass whose kinds all finished but whose `coverage` row says `partial`, or that named a `gap` the kind rows do not own, marks every kind
that has a reader `=part`, because the answer does not say which kind lost the place. The rule has
three parts and no softer form:

- **The list is what the last walk reached.** A partial kind sends the rows it reached, none
  included.
- **Rows the walk did not reach are removed.** When a walk stops at a limit, the rows it did not
  reach this time are **removed** from that device's list, and **all of a kind's rows when it
  reached none**. They return when a later walk reaches them. The agent holds acknowledged hashes
  only and cannot vouch for a row it did not read, so it does not keep the row. One shared budget
  for all kinds makes this more frequent on large hosts. An unfinished pass is the same: the rows of the
  slices it ran are sent and the rest are removed.
- **The device reads `unconfirmed`.** A device whose section is partial reads `unconfirmed`, not
  `current`, on every read: in the software list, the component search, the hosts list and the
  exports. It is listed by the coverage filter (below). **Absence from a component search is not
  proof for such a device**: the component may be on the host and unreached.

A status-only section, in contrast, deletes nothing: a refusal of the first slice (`walk_in_progress`,
`device_busy`; nothing was searched), a timed-out call, a non-zero exit, truncated
output, a malformed answer, an unreadable mount table (nothing was walked) or an answer that
declares no completeness keeps the rows the server holds and they read `unconfirmed` (see the
tokens below). Only a walk that ran and reported what it reached can remove rows.

A cycle that ends status-only is followed by one full section: after any status-only answer the
next row-bearing section is sent in full, so the list is rebuilt from a complete picture.

### The first collection of a new device

A newly enrolled device sends **no components in its first collection**. Its component section
reads `not_collected` with the token `awaiting_settings`, the device is listed by the coverage
filter, and its components arrive at its second collection: up to a day later, or with Sync now
once ten minutes have passed (a forced pass inside ten minutes reuses the held answer).

This is deliberate. A new device holds no settings document, so an absent switch reads as on, and
walking would start a kind that is switched off fleet-wide before the switch has reached the
device. The component facet therefore dispatches nothing until some installed-software section of
the agent has been acknowledged by the server. The settings are delivered by the heartbeat, so the
device normally holds them by its second collection (see the limit below).

- **A restarted agent is not held** when its acknowledged sets are stored: the hold is released
  from the start.
- **The limit.** The hold covers the window only when one heartbeat reaches a healthy server
  between the first acknowledgement and the second collection. A server that is unreachable for
  that whole span can let the second collection run before the settings arrive. Delivering the
  switches at registration is a protocol change that is not built (#9054).

### Status-only tokens and what they mean

A component section that carries no rows is status-only, and the token says why. The
status-only forms are `constrained` (`rc=<n>`, `truncated`, `malformed`, `unknown`, or the cause
of a sweep that walked nothing such as `mount_table_unreadable`, `walk_in_progress` or `device_busy`), `timeout` (`timeout`, `busy`,
`rejected`), `not_collected` (`not_loaded`, `unsupported`, `awaiting_settings`) and `disabled` (`switched_off`).
`awaiting_settings` is the first-collection hold above. A row-bearing section carries a token of
its own, built from these words, in this order:

| Token | Meaning |
|---|---|
| `<kind>=part` | That kind's walk did not finish, a row of it was dropped by the parser (#9130), or two of its rows shared a path (one is kept): it sends what it reached; the rows it did not reach are removed. The device reads `unconfirmed` |
| `<kind>=off` | That kind is switched off (see "How to opt out"): it is not walked and its rows are not in the list. Not a partial marker |
| `<kind>=na` | That kind has no reader on this OS (`python=na,node=na` on Windows). Not a partial marker |
| `lim=1` | The pass ended unfinished: the plugin gave it up, or it was still going at the collection's 8-slice or 6-minute bound, or its next slice was refused (`walk_in_progress`, `device_busy`, `bad_cursor`) or ended by the device's load. Not a partial marker on its own; every kind that has a reader is `=part` |
| `cut=rows` | The section was cut at 20,000 rows. A partial marker |
| `cut=bytes` | The section was cut to fit the report's byte budget. A partial marker |

The kinds are `java`, `python`, `node` and `native`. Tokens are comma-joined: the kind markers in
kind order, then `lim=1`, then a `<kind>=part` added for a kind two of whose rows shared a path (when
that kind is not already marked), then `cut=`. Match a token by its words, not by its position.

### Which devices have incomplete coverage

The hosts read lists the devices that report installed software but have no component section
that reads `current`: a device that never sent one, one whose collection is switched off, one
whose last section was status-only, one flagged `=part` or `cut=`, one silent for more than 72
hours (its last accepted installed-software report), and a newly enrolled device until its
second collection.

```bash
# Devices whose component inventory is incomplete (within your scope):
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software/hosts?component_coverage=incomplete"
# The same, also listing devices whose current section marks native libraries partial, off or
# not applicable (add component_kind java, python, node or native):
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software/hosts?component_coverage=incomplete&component_kind=native"
```

Page with `next_cursor`; a cursor is bound to the filter. Each listed device carries its
`components` facet with its `status` and `token`, which says which of the cases above it
is. With `component_kind`, a device whose section is otherwise current is also listed when its
token marks that kind, so a Windows device (`python=na,node=na`) is listed for `python` and
`node` and a device with a kind switched off is listed for that kind: a listed device may simply
have nothing to collect for that kind. The filter is REST only: the MCP tool `list_software_hosts`
does not take it yet. The component search itself (`GET /api/v1/inventory/software/components`)
does not yet carry a count of the devices with incomplete coverage, so a search answer alone
never says how many devices it could not see.

### Windows

On Windows the sweep walks the two Program Files trees for Java archives and `.dll` files; Python
and Node are not collected yet. A Windows device's section carries `python=na,node=na`, reads
`current` when the walk finished, and is listed by the coverage filter only for `component_kind`
`python` or `node`. The on-demand `python` and `node` actions answer one `unsupported` row
(`windows:planned`) there.

### How to opt out

Every component collection is **on by default**, and each of these switches turns it off. The
daily collection follows the kill switches of the `components` plugin
(`PUT /api/v1/plugin-config/components/kill-switch` with `enabled` false in the body;
add `?action=<action>` for one action). They reach the agents as extra lines of the collection-settings document (see
"How saved settings reach machines"), within about a minute of the change plus one heartbeat.

- **The whole daily collection.** The plugin-wide switch (no `action`) stops the daily component
  collection on every device, whatever action-level rows exist. The facet sends `disabled`
  (`switched_off`), nothing is walked, and the stored rows are kept and read `disabled`.
- **The daily collection alone.** A switch on the `sweep` action does the same for the daily
  collection and leaves the four on-demand actions as they are.
- **One kind.** A switch on `java` (Java archives), `python`, `node` or `native` stops that kind
  in the daily collection: it is not walked, the token carries `<kind>=off`, and that kind's rows
  leave the device's list at its next report. A native-only opt-out is
  `{"enabled": false}` with `?action=native`. If every kind is off the facet sends `disabled`.
- **The on-demand actions follow the kill-switch precedence.** An action's own row wins over the
  plugin-wide row, so a plugin-wide switch stops an on-demand action only when that action has no
  row of its own. An action that has its own enabled row still answers on demand until that
  action is switched off as well. To stop every on-demand action, switch each of the four off
  as well as the plugin; the daily collection needs only the plugin or `sweep`.
- **What is not carried.** A per-OS switch and a per-group switch are not carried. Kill switches
  have an operating-system dimension, and only the all-OS switch reaches the daily collection: a
  row set for one OS (`?os=`) does not stop it. A per-group opt-out is a later change; the
  opt-out of the daily collection is fleet-wide, plus the per-kind switches.

A switch set on the server before any agent of this build connects keeps every device from ever
walking the kind (see [Upgrading](upgrading.md)).

### Cost, the gauge and the alert

- **Cost of a pass.** The plugin publishes two heartbeat tags,
  `yuzu.plugin.components.cycle_entries` (directory entries examined) and
  `yuzu.plugin.components.cycle_ms` (milliseconds): the totals so far of the pass whose slice
  answered last. A refused slice writes neither.
  `java` publishes six more of its own; the other actions publish none, and these are all the keys a
  plugin may publish.
- **Refused and busy slices.** The agent publishes two counters of its own,
  `yuzu.sync.installed_software.components_refused_slices_total` (slices refused before anything was
  walked) and `yuzu.sync.installed_software.components_busy_slices_total` (slices the device's load
  ended part-way). No server page, API or fleet gauge returns them.
- **The gauge.** `yuzu_software_facet_devices_at_limit{facet}` counts the devices whose `full` or
  `delta` section of the facet carries `lim=1`: a collection that ended unfinished, at a
  slice, time, entry, device-load or refusal bound. It is set with the other facet gauges and is 0 for the facets that never
  carry the marker.
- **The alert.** `YuzuInventoryComponentCycleAtLimit` (warning, 24-hour hold) fires when more than
  5% of the devices that sent component rows ended their last cycle at a limit, with at least 20
  such devices. It is the kill criterion for the daily component collection, with one exception: a
  device whose section was cut at the row or byte cap (`cut=`) is not counted for that cut alone
  (it is counted only if its token also carries `lim=1`); find those with the coverage filter
  (#9059, #9060). See the runbook below.

### The component cycle at the limit

Alert `YuzuInventoryComponentCycleAtLimit` (warning).

**What fired.** For the `components` facet, more than 5% of the devices whose last section was
`full` or `delta` ended their last collection unfinished, at a slice, time, entry, device-load or refusal bound,
with at least 20 such devices, for 24 hours. Each replica judges the share and the 20-device floor
on its own snapshot of the fleet.

**Check first.**

1. List the devices with the hosts filter above (`component_coverage=incomplete`) and read each
   device's `token`: `lim=1` with a `=part` kind is a pass that ended unfinished; `cut=` is a section cut
   at the row or byte limit.
2. Are they one OS, one kind or one application tree? A Mac with very large applications under
   `/Applications` takes more slices to reach the later roots; read the answer as the part
   of the host reached.
3. Read `yuzu.plugin.components.cycle_entries` and `.cycle_ms` of a few devices to see
   how far from the limit the others are.

**Fix.** The limits are fixed in the agent and change only with an agent release. If the share
stays above 5%, switch kinds off fleet-wide, native first, with the action-level kill switch (see
"How to opt out"); the other kinds keep collecting, and a switched-off kind is removed from each
device's list at its next report. Kinds share one walk, so read each kind's own on-demand action
on a few at-limit devices to see which walk is largest.

## What is redacted or never sent

- **Machine scope only.** The sync collects machine-wide facts. No per-user software, no user
  name, no command line and no process id is sent by any source. `app_usage` sends a distinct-user
  count only.
- **The machine-root allowlist.** An install location, and the path of a component, is kept only
  when it sits under a known machine root; otherwise it is blanked (a software row is still
  reported with its name and version) or the component row is dropped and counted. The roots,
  compared in lower case on segment boundaries, are: Windows `Program Files`,
  `Program Files (x86)`, `ProgramData` and `Windows` under any drive letter; macOS
  `/Applications`, `/Library`, `/System/Applications` and `/Developer`; macOS and Linux `/opt` and
  `/usr`; Linux `/snap`, `/var/lib/flatpak`, `/nix` and `/app`. UNC paths, drive-relative paths,
  environment variables and anything the canonicaliser does not recognise are blanked: the writer
  fails closed.
- **Component paths.** A component path is a plain path under a machine root, or a nested
  `<archive>!<member>` path whose archive half is under one and whose member name is plain (not
  empty, no control byte, no `\`, no empty, `.` or `..` segment). A row whose path is outside a
  machine root is dropped, and the agent logs how many. `anchor_app` is one folder name, never a
  path. Every text field of a component row comes from the host's files and is attacker-plantable:
  it is clamped to the field limit on the wire and must stay escaped wherever it is shown.
- **Mount points.** `device_ci` replaces a volume or partition mount point under a user profile,
  under `/Volumes`, or under `/media` or `/run/media` with `[redacted]`.
- **Licences.** `software_licensing` replaces the per-user reference with a keyed hash by default;
  the key never leaves the agent.

## Device-identity inventory (`device_ci`)

The `device_ci` source collects the machine's stable hardware and OS identity as one record. What the server stores and how it is read is in [Installed-software inventory](inventory.md#device-identity-inventory-device_ci); this is the agent's side, one contiguous block.

It is collected via the existing `hardware` (incl. a new `system` action for
serial + UUID), `device_identity`, `os_info`, and `network_config` plugins, with
`disk_actions`, `san_inventory`, `bitlocker`, `mgmt_posture` and `virtualization` for the optional
sections. It
**excludes volatile telemetry** — free disk space, uptime, the device's own IP addresses —
deliberately: those change between cycles and would flip the content hash every
sync, defeating the hash-skip protocol. `last_boot` is carried, so a restart changes the content
hash and `changed_at`; uptime itself is not sent.

- **Windows domain, OU and adapter reads.** On Windows, if the domain-join read, the
  computer object read behind `ou` (made only for a host joined to a domain) or the
  network adapter read gets no answer within 5 seconds, or one of them answers with an
  error, the agent skips that `device_ci` cycle; the stored record stays as it was, and a
  read that stays hung or keeps failing keeps it from updating.
- **Linux domain.** On Linux, `domain` is the Active Directory domain named by sssd's
  InfoPipe, `realm list` or `/etc/sssd/sssd.conf`. When none of those can be read, `domain`
  returns 1 and the agent skips that `device_ci` cycle in the same way.
- **Scope / privacy.** Machine-scope only (no per-user data), but serial/UUID/MAC
  are device-persistent identifiers — treat as potentially personal data where a
  device is person-assigned. The `fc_hba` and `iscsi` sections declare Fibre Channel port and
  node WWNs and iSCSI initiator, target and portal values, identifiers of the same kind; no OS is
  read for them in this build. The same **`--inventory-disable`** flag suppresses
  `device_ci` along with the other sources (it gates the whole daily-sync thread). The
  `bitlocker`, `mgmt_posture` and `virtualization` fleet switches stop their five posture values.
  Only the plugin-wide, all-OS switch reaches the collection, and a new device's first collection
  reads every switch as on, so it can collect those values and the server stores them until the
  device's next report replaces the record. A volume
  or partition mount point under a user profile, under `/Volumes`, or under `/media` or
  `/run/media` is replaced with `[redacted]` before it is sent. That removes one route to a personal name and is not a
  consent mechanism; other folder mounts, free text in the other columns, and the device
  name, domain and OU are sent as the machine reports them. The record also carries ten OS and
  posture values, collected by default: the OS release name, the time zone and the directory site
  (both location-indicative), the last boot time (activity-indicative), the OS install date, an
  encryption summary, MDM enrolment and MDM server host, a virtual-machine flag and the
  hypervisor. The `bitlocker`, `mgmt_posture` and `virtualization` fleet switches stop their five
  posture values; `--inventory-disable` is the only opt-out for the other five.
- **Pipes in firmware text.** The `hardware` plugin writes a literal `|` in a CPU model or a
  memory slot as `\|` and a backslash as `/`, on every OS, so the record's cores, threads and RAM are
  summed from the right columns whatever the firmware text holds (#7040). A pipe, backslash or line
  break in those fields changes the device's record once: it re-uploads with the corrected figures.
  Known limit: a pipe in a disk model or the scalar fields of the record is split on every
  pipe, so a disk model with one reads wrongly (#7957). The `network_config` adapter rows write a
  pipe in an adapter name as `\|` and the record reads them on an unescaped pipe, so a pipe in an
  adapter name does not move the MAC column (#8152).
- **What the agent sends.** The agent always sends the versioned
  record; there is no flag that selects another format, and `--inventory-disable`
  still stops the collection. Each section reports one of five levels:
  `disabled` (the fleet settings switch the plugin off), `ok`, `constrained` (partial: read the reason), `unavailable` (the data could not be
  read on this host) and `permission_denied` (the agent was refused). A section that is
  `unavailable` or `permission_denied` carries **no rows**, so an empty list under those
  levels means "not collected", not "the device has none". A reason of the form
  `<os>:planned` means the collector for that OS is not shipped yet; `agent:action_absent`
  means the loaded plugin does not have the action; `agent:plugin_not_loaded` means the plugin
  that serves the section (`disk_actions`, `san_inventory`, `bitlocker`, `mgmt_posture` or
  `virtualization`) is not loaded on that host;
  `agent:mount_points_redacted` means at least one mount point under a user profile, under
  `/Volumes`, or under `/media` or `/run/media` was replaced with `[redacted]` and the rest of the row is unchanged. A Windows volume
  read that does not complete is not a section state: the agent skips that day's collection and the
  stored record stands. To see how many devices report each state, query
  `SELECT kind, level, reason, count(*) FROM device_inventory_store.device_ci_section GROUP BY kind, level, reason ORDER BY kind, count(*) DESC;`.
  A reason ending `agent_cap:<kept>/<total>`
  means the agent kept only the first `kept` of `total` rows (it caps each list to
  the same limits the server applies, and trims the least valuable lists first if the whole
  record would be too large); `server_cap:<n>` is the server's own cap. Sections fail
  independently: one section being unavailable never stops the others, or the base device
  fields, from being reported.

On Windows the `chassis`, `baseboard`, `swap` and `machine_id` sections report data (and the `cpu` and `dimm` rows carry the socket, stepping and DIMM identity columns); on Linux the same four sections report data (from `/sys/class/dmi/id` or the SMBIOS table, `/proc/swaps` and `/etc/machine-id`), and the `cpu` and `dimm` rows carry the socket, stepping and DIMM identity columns. A Linux section that could not be read reports `constrained`, `permission_denied` or `unavailable` with a reason token such as `linux:dmi:serial_denied`, `linux:dmi:absent`, `linux:swap:denied` (a refused `/proc/swaps` read, `permission_denied`), `linux:swap:malformed_rows`, `linux:swap:unrecognised` or `linux:machine_id:invalid`. A Mac reports `swap` as one row that names the swap device and carries no sizes (its `total_mb` reads null: macOS grows swap on demand, so the total moves between collections), and reads `unavailable` for `chassis` and `baseboard` (`macos:public_smbios_api:absent`) and `machine_id` (`macos:os_machine_id:absent`). A Mac's `dimm` section is always `constrained` with `macos:per_dimm_api:absent` (macOS has no per-DIMM source; the one row is the memory total), which is the expected answer; any other reason token means the total, type or manufacturer could not be read. A Mac's `cpu` section is `constrained` when the physical core count, the logical thread count or the CPU brand string could not be read (`macos:sysctl_hw_physicalcpu:unread`, `macos:sysctl_hw_logicalcpu:unread` or `macos:sysctl_machdep_cpu_brand_string:unread`; one token, the first in that order, when several are unread), and when the package count could not be read or does not divide the counts (`macos:sysctl_hw_packages:unread` or `macos:sysctl_hw_packages:uneven`). A Windows section that could not be read reports `constrained`, `permission_denied` or `unavailable` with a reason token such as `smbios:win32_5`, `windows:machine_guid:absent` or `wmi:<class>:<cause>` (where `<class>` is `processors`, `memory`, `disks`, `pagefile_usage` or `pagefile_setting`); the full token list is in the Result status table of the hardware plugin README (`agents/plugins/hardware/README.md`). On Windows the `cpu`, `dimm` and `disk` sections also carry a non-`ok` status (with the reason token) when their WMI query fails, instead of reading as an empty `ok` section. The Windows `disk` section reads `constrained` (reason `windows:disks:call_in_progress`, `windows:disks:abandoned_call_pending`, `windows:disks:deadline_exceeded` or `windows:disks:probe_unverified`) when the read of the drives' bus and media does not complete or cannot be re-checked: its rows keep index, model and size, the interface reads `unknown`, the media type reads `unknown` or `Removable`, and the disk summary shows that until a later read completes (a drive that answers late keeps this until its call returns, and one that never answers keeps it until the agent restarts). All section values are stored in the device record and returned by `GET /api/v1/hardware/{id}` (the chassis, baseboard and machine-id values in `ci`, and every section's status, reason, source and rows in `ci.sections`; a `constrained` section reads as incomplete, and an `unavailable` or `permission_denied` one shows its reason and no rows). The MCP `get_hardware_ci` tool returns the same body and its output schema declares these keys. They are not yet shown on the Hardware pages. The Hardware list search (`q`) also matches the chassis asset tag, chassis serial and board serial.


## Protection state (`protection`)

The `protection` source reports the machine's anti-virus and disk-encryption state, and the running
state of the services an admin lists. What the server
stores and how it is read is in [Installed-software inventory](inventory.md#protection-state-protection);
this is the agent's side.

- **What it reads.** Four plugin calls, one per section: `antivirus.products` for `av_product`
  (one row per product: name and state), `antivirus.status` for `av_status` (the real-time
  protection state and the definitions date, or `-` when the plugin reports none),
  `bitlocker.state` for `encryption` (one row per volume: volume, state, method) and
  `services.list` for `service` (one row per watched name). Rows are read only from an answer the
  plugin declares `OK` with `FULL` completeness; the first three also need the answer in the
  protection row schema, and `services.list` declares that result on a clean, complete read. The
  source adds no collector of its own. Definition versions, scan timestamps and the percentage
  encrypted are not carried.
- **Watched services.** The settings document that applies to the device may list up to 16 names in
  `watched_services` ([REST API](rest-api.md#software-collection-settings)). A name is 1 to 96 bytes
  of letters, digits, space and `. _ @ : $ -`, with no space at either end. For each name the report
  holds `running`, `stopped` or `not_found`, and the agent sends a row only for a listed name. The
  server stores the rows a valid report carries; it does not compare them with the device's list.
  With an applied document that lists no name, `services.list` is not called and the section is `ok`
  with no rows. A change to the list takes effect at the device's next `protection` collection, not
  when the settings arrive.
- **How a name matches.** Windows: the service name, not the display name, without regard to case.
  A watched service the agent may not query is left out of the enumeration, so the plugin opens each
  listed name the enumeration lacks; one that cannot be read leaves the section `unavailable` rather
  than `not_found`. Linux: the unit's own name as `systemctl list-units --type=service` prints it
  (`systemd-journald`, say) or an alias of that unit, with or without `.service`: on Debian and
  Ubuntu the SSH server's unit is `ssh.service`, and `sshd` reads its state while that unit is
  enabled. A name ending in another unit type suffix (`.socket`, `.timer` and so on) is that unit
  and is never completed with `.service`, so it reads `not_found`. systemd holds the alias only for an enabled unit, so list
  `ssh` where the server is started by `ssh.socket`. The plugin asks `systemctl show` for the names
  of each watched unit. A name `systemctl` cannot be asked about (a space or `$`, a template such as
  `getty@`, a leading `@`) is compared with the listed unit names only. macOS: the exact launchd
  label. A loaded job whose label holds a space, `:` or `$` is listed when it is watched. The agent
  sees only the launchd domain it runs in (as the packaged root daemon, the system domain:
  LaunchDaemons), so a per-user LaunchAgent is not in that list and reads `not_found` even while it
  runs.
- **What the states mean.** `running`: on Windows and Linux the plugin's status field is exactly
  `running`; on macOS the job has a process id. On Linux that field is systemd's SUB state, so a
  finished oneshot unit (`active (exited)`) reads `stopped`. `stopped`: the service is listed and is
  not running; on Windows that covers every other state (stopped, paused, start or stop pending).
  `not_found`: no listed service has that name. On Linux the list holds the units systemd has
  loaded, and the plugin adds each watched unit that `systemctl show` finds installed, so a
  disabled, stopped service reads `stopped` (a masked one too), and so does an instance of an
  installed template that is not running (`getty@tty9`). An alias that systemd holds only for an
  enabled unit reads `not_found` while the unit is disabled: list the unit's own name. A service
  that socket activation starts reads `stopped` until a connection starts it (a socket that starts
  one instance per connection never starts the service itself); the `.socket` name reads
  `not_found`, since only service units are read. A name compared with the listed units only (see the matching rules above) reads `not_found`
  unless systemd has its unit loaded. On macOS `launchctl list` holds loaded jobs only, so a job
  that is installed but not loaded (a disabled LaunchDaemon, for one) reads `not_found`. On Windows
  kernel and file-system drivers are not listed, so a driver name reads `not_found`.
- **A status per section.** The report holds one status record per section, with a level (`ok`,
  `constrained`, `unsupported`, `unavailable`, `permission_denied` or `disabled`) and a short
  reason token, and rows only at level `ok`. A section that is not `ok` is status only: the server
  keeps the rows it already holds for that section and shows them with the status, so a plugin
  that fails one day does not erase the last good answer. One section failing does not stop the
  others when each plugin call answered. An `antivirus` or `bitlocker` call that gets no answer
  within 60 seconds, or whose run was cut short by a deadline, a cancellation or a signal, skips the
  whole cycle: nothing is sent and the stored report stands (`skip_backoff`, a retry one hour
  later). An `antivirus` path check that does not answer within its deadline does the same, as does
  a Windows anti-virus WMI query that runs past its deadline. So do these `bitlocker` answers:
  `bitlocker:deadline_exceeded` (a Windows WMI deadline), `luks:deadline_exceeded`,
  `luks:call_in_progress` and `luks:abandoned_call_pending` (the Linux scan) and
  `subprocess_runner:deadline` (a macOS tool cut at its deadline). A check that stays blocked, such
  as a Linux block device that stops answering, skips every cycle and every section until it returns
  or the agent restarts. The skip is counted on
  `yuzu_fleet_inventory_sync_skipping{source="protection"}`. A plugin that is not loaded is not a
  skip: its section reads `unavailable` and the report is still sent. A `services.list` call that
  gets no answer does not skip either: the report is sent, and only the `service` section reads not
  answered.
- **The `service` section's levels.** Only `ok` carries rows.
  - No settings document applied yet: `unavailable` with `agent:awaiting_settings`, and
    `services.list` is not called. A device that holds no settings document and whose effective
    settings equal the built-in fleet default is sent none, so its section stays at this level.
  - An applied document that lists no name: `ok`, whatever the switch or the plugin says.
  - A name is listed and the `services` switch is off: `disabled` with `switched_off`; the plugin is
    not loaded: `unavailable` with `agent:plugin_not_loaded`.
  - `unavailable` with `agent:rc=<n>`: the plugin's read failed. `systemctl` or `launchctl` could
    not run or exited non-zero, its output was cut or could not be trusted (a damaged row, and on
    Linux the alias read, included), or on Windows the enumeration failed or a watched service could
    not be read.
  - `constrained` with `services:row_cap`: more than 512 jobs on macOS. `constrained` with
    `agent:truncated`: the plugin's answer is over the agent's capture limit.
  - `unavailable` with `agent:result_undeclared` (the plugin declared no result),
    `agent:rows_dropped=<n>` (a row of the wrong shape) or `agent:empty_list` (no service row at
    all).

  - `unavailable` with `agent:no_answer`: `services.list` gave no answer (still busy, refused or
    past 60 seconds), or a `systemctl` or `launchctl` run hit the plugin's 20 second deadline, was
    cancelled or was killed by a signal. The other sections are sent as usual.
- **Where it runs.** Where the `antivirus`, `bitlocker` and `services` plugins are loaded. A plugin
  that is not loaded gives its section the level `unavailable` and the reason
  `agent:plugin_not_loaded`. In this build the `antivirus` and `bitlocker` plugins answer in the row
  schema, so a stored report carries rows for the two anti-virus sections and a row per volume the
  `bitlocker` plugin reports (each encryptable volume on Windows, each LUKS device on Linux, each
  APFS volume except Preboot, Recovery, VM, xART, Hardware and Update on macOS).
- **How to opt out.** Switch off the `antivirus`, `bitlocker` or `services` plugin with the plugin
  kill switches. The switch is carried to the device with its other collection settings (see
  "Registered apps and the kill switch"), and the section it feeds reads `disabled` (the `service`
  section only while a name is listed). Only the
  plugin-wide, all-OS switch is carried. `--inventory-disable` stops the whole daily sync. A device
  that has not yet received its settings document reads every switch as on, so its first collection
  reads the `antivirus` and `bitlocker` plugins even when they are switched off fleet-wide (see "The
  first collection of a new device"; delivering the switches at registration is not built, #9054).
  The watched names arrive the same way, so until a document is applied no service is read.
- **On demand.** `POST /api/v1/hardware/{id}/sync` with `source` set to `protection` or `all` arms
  the source on one device to collect and send at once. A forced pass that
  gets no answer from `antivirus` or `bitlocker`, as listed under "A status per section", sends
  nothing, records no skip and retries on the next tick. A `services.list` call that gets no answer,
  and a plugin that is not loaded, do not stop the report.
- **Bounds.** The blob is capped at 16 KiB; the schema's caps keep the widest possible report
  within 80 % of it, and the server refuses a larger one. Equal sections give equal bytes, so an
  unchanged state sends a content hash only, and a full report goes at least every 7 days.
- **Privacy.** Machine scope only. The agent reads the plugin's service list (on macOS each line
  carries the job's process id) and sends only each watched name and its state. No user name, file
  path or process id is sent or stored.

## OS declared support-end date (`os_support`)

Some operating systems state when their support ends. On Linux that is `SUPPORT_END` in
`/etc/os-release`, else `/usr/lib/os-release`. Windows and macOS declare no such date.

- **What is sent.** The agent reads the `os_info` plugin's `support_end` action and sends one record
  with the OS id, the OS version and the date. When any of the three is missing, nothing is sent.
- **Where it goes.** The server stores it as a declared end-of-support date for the reporting device
  only ([Software lifecycle](inventory.md#software-lifecycle-server-store)). The next report
  replaces it. A host that stops stating a date sends nothing, so the stored date stays until the
  device is decommissioned. Decommissioning erases it, but a still-running agent's next report
  stores it again: stop the agent first and run the decommission again. No route, MCP tool or page
  returns it.
- **A refused report.** A report that breaks the record grammar is acknowledged, not stored and
  counted `yuzu_inventory_ingest_total{source="os_support",outcome="dropped"}`. The agent sends it
  again each daily cycle, and it is refused again until the host's os-release values change. The
  other outcomes are `stored`, `need_full` and `error`. The source is counted, not timed:
  `yuzu_inventory_ingest_duration_seconds` has no `os_support` series.
- **A skipped cycle.** When the `os_info` call gets no answer the cycle is skipped, retried on the
  shared backoff, and named `os_info.support_end:<cause>`.
- **On demand.** `POST /api/v1/hardware/{id}/sync` with `source` set to `os_support` or `all`.

## App usage inventory (`app_usage`)

The `app_usage` source derives machine-scope executable usage evidence read-only from Echo's `usage` fold (`usage_daily`, `usage_daily_user` and `usage_live` inside `echo.db`). What the server stores, how it is read and what it counts is in [Installed-software inventory](inventory.md#app-usage-inventory-app_usage); this is the agent's side.

- **Scope / privacy.** No pid, command line, or user name is ever emitted —
  `distinct_users` is a `COUNT(DISTINCT user)` only. Even so, executable names and
  run times are a working-hours/presence proxy: a host whose interactive tools
  cluster their usage in a narrow daily window says something about when its
  operator is active, regardless of who that operator is — treat this source as
  behaviorally sensitive. The same **`--inventory-disable`** flag suppresses
  `app_usage` along with the other sources (it gates the whole daily-sync thread).
- **Per-host executable cap.** The agent-side `last_used` action is capped at 5000
  distinct executables in the usage window; a host past the cap still reports
  5000 of them (lexicographically first by `exe_key`, not by recency or any usage
  metric) plus a trailing truncation marker (never a silent drop). Known
  limitation, tracked in
  [#4489](https://github.com/DevNullLtd/Yuzu/issues/4489): a host that stays
  *continuously* over the cap has its whole daily-sync cycle skipped rather than
  syncing a partial result — build servers, CI runners and dev workstations with
  heavy toolchain churn are the plausible case. There is currently no
  operator-facing alert for this state.


## Server ingest, stores and decommission

- **Ingest.** The server takes the report on `ReportInventory` (directly or through the gateway's
  `ProxyInventory`) and applies each source through one shared seam: it compares the hash and
  answers `need_full` for a source it cannot match, which makes the agent send that source in
  full. An installed-software report is applied per section, in one transaction, so a section the
  server cannot accept is asked for again by name (`installed_software:<facet>`) while the others
  are stored.
- **Stores.** Installed software, its facet state, change history and components are in
  `software_inventory_store`; the device record in `device_inventory_store`; usage in
  `app_usage_store`; protection state in `protection_store`; the OS declared support-end date in
  `software_lifecycle_store`; licences and application performance
  in their own stores; any other source in the generic inventory store. Component rows are one per device, kind and path, and the
  facet's status and token are kept beside them, which is what the `current` and `unconfirmed`
  reads and the coverage filter use.
- **Decommission.** Removing a device through `DELETE /api/v1/sle/agents/{agent_id}` erases its
  rows from every store above, including its component rows, change history, protection state and
  declared support-end date (see
  [REST API](rest-api.md)). Absence from a list is not decommission: a device that stops
  reporting keeps its last rows until then.
- **Freshness.** `yuzu_inventory_stale_agents{source}` counts agents that have not synced a
  source in two missed daily cycles, from the server's receipt time.

## Metrics and troubleshooting

| What | Where |
|---|---|
| Per-source ingest outcomes and apply time | `yuzu_inventory_ingest_total{source,outcome}`, `yuzu_inventory_ingest_duration_seconds{source,phase}` |
| Per-section outcomes of the installed-software report | `yuzu_inventory_section_ingest_total{facet,outcome}` (the `components` facet included) |
| Devices by section status; the share at a limit | `yuzu_software_facet_devices{facet,status}`, `yuzu_software_facet_devices_at_limit{facet}` |
| Collection time | `yuzu_software_facet_duration_ms{facet,quantile}`: it covers every measured section, status-only ones included (a section whose status is `full`, `delta`, `constrained`, `timeout` or `oversize` on an enabled facet), and it is each device's last **sent** section: a device whose facet did not change sends nothing, so its figure is that of the day it last sent one, not refreshed daily |
| Settings delivery | `yuzu_server_inventory_settings_push_total` and the two related counters, alert `YuzuInventorySettingsPushLoop` |
| Staleness | `yuzu_inventory_stale_agents{source}` |
| Per-device skip tags | `yuzu.sync.<source>.skip_streak` and `.last_skip` heartbeat tags, set by the sources that name a skip reason (`protection` and `os_support`); the fleet gauge `yuzu_fleet_inventory_sync_skipping{source}` counts the devices whose streak is above 0 for `installed_software` and `protection` |

Definitions, labels and the alerts are in [Metrics](metrics.md). Symptoms, causes and fixes for a
quiet or failing sync (a plugin not loaded, a section stuck `constrained` or `timeout`, a refused
section, a `need_full` spike, a Mac's Homebrew software marked unconfirmed) are under
"Troubleshooting" in [Installed-software inventory](inventory.md#troubleshooting). For a device
that shows no components: check its `components` facet on
`GET /api/v1/inventory/software/hosts/{agent_id}`. `not_collected` with `awaiting_settings` is the
first-collection hold and with `not_loaded` the plugin is not loaded; `disabled` is a switch; `constrained` or `timeout` names the cause in its
token; a `full` section with `=part` is a partial walk.

## Figures and the constants they come from

Every number in this document, with the named constant it comes from, where the code names one.

| Figure | Constant | File |
|---|---|---|
| 24 hours, the interval of every source | `SyncSource::interval`, set to `std::chrono::hours{24}` in each source's `make_*_source` | `agents/core/src/sync_source_installed_software.cpp`, `sync_source_device_ci.cpp`, `sync_source_app_usage.cpp`, `sync_source_app_perf.cpp`, `sync_source_software_licensing.cpp`, `sync_source_protection.cpp`, `sync_source_os_support.cpp` |
| 01:00 to 05:00 local, the installed-software window | `src.window = SyncWindow{60, 300}` (minutes after midnight); the fleet default `kFleetDefault` | `agents/core/src/sync_source_installed_software.cpp`; `server/core/src/collection_settings_resolve.hpp` |
| 1 hour to 7 days, the interval a setting may take | `kSettingsMinIntervalS` (3,600), `kSettingsMaxIntervalS` (604,800); server `kMinIntervalS`, `kMaxIntervalS` | `agents/core/src/collection_settings_agent.hpp`; `server/core/src/collection_settings_resolve.hpp` |
| 4096 bytes, the largest settings document | `kSettingsDocumentMaxBytes` | `agents/core/src/collection_settings_agent.hpp` |
| 64 characters, a settings version | `settings_detail::is_hex64` | `agents/core/src/collection_settings_agent.hpp` |
| 60 seconds, the server's settings snapshot age | `kSnapshotTtlSecs` | `server/core/src/collection_settings_push.hpp` |
| 10 minutes, a device's group membership age | `kMembershipTtlSecs` | `server/core/src/collection_settings_push.hpp` |
| 5 minutes, the gap before the same settings are re-sent | `kMinRepushGapSecs` | `server/core/src/collection_settings_push.hpp` |
| 10 minutes, the first-sync offset | `SyncScheduler::kStartupJitterWindow` | `agents/core/src/sync_scheduler.hpp` |
| 15 minutes, the longest sleep and the overdue threshold | `SyncScheduler::kMaxTickSeconds` | `agents/core/src/sync_scheduler.hpp` |
| 30 minutes, the catch-up spread | `SyncScheduler::kCatchUpWindow` | `agents/core/src/sync_scheduler.hpp` |
| 45 minutes after a click, with the server unreachable | `kMaxTickSeconds` (15 minutes of retries) plus `kCatchUpWindow` (up to 30 minutes) | `agents/core/src/sync_scheduler.hpp` |
| Two days, a schedule too far ahead | `kFarFutureSlack` | `agents/core/src/sync_scheduler.cpp` |
| 30 seconds, the shortest sleep, the split-call gap and the first resend delay | `SyncScheduler::kMinTickSeconds` | `agents/core/src/sync_scheduler.hpp` |
| 5 minutes, the resend offset after `need_full` | `SyncScheduler::kNeedFullJitterWindow` | `agents/core/src/sync_scheduler.hpp` |
| 10 minutes, the resend delay cap | `kMaxTickSeconds - kNeedFullJitterWindow` (`max_backoff` in `apply_ack`) | `agents/core/src/sync_scheduler.cpp` |
| 7 days, the full resend of the other sources | `SyncScheduler::kFullFloor` | `agents/core/src/sync_scheduler.hpp` |
| 0 to 86,400 seconds, `delay_max_s` | `kSyncNowMaxDelaySeconds` | `agents/core/src/sync_now_decision.hpp` |
| 10 minutes, a collected facet is reused | `kPassCooldown` | `agents/core/src/sync_source_installed_software.hpp` |
| 60 seconds, the limit of a `device_ci` section action | `kDeviceCiSectionLimit` | `agents/core/src/sync_source_device_ci.hpp` |
| 120 seconds and 60 seconds, the worker limits | `kSlowActionLimit`; `InventoryAction::time_limit` (default 60) | `agents/core/src/sync_source_installed_software.cpp` |
| 3 seconds, the shutdown wait; exit code 3 | `kOrphanDrainGrace`; `hard_exit(3)` | `agents/core/src/hard_exit.hpp`; `agents/core/src/agent.cpp` |
| 20 seconds, the shutdown watchdog; exit code 4 | `kShutdownDeadlineGrace`; `hard_exit(4)` | `agents/core/src/agent.cpp` |
| 60 seconds before the service restarts, three restarts, a day | the three `SC_ACTION_RESTART` actions of 60,000 ms and `dwResetPeriod` 86,400 | `agents/core/src/main.cpp` |
| 5 seconds, the Windows adapter and domain reads of `device_ci` | `kAdapterListDeadline`, `kJoinInfoDeadline` | `agents/core/include/yuzu/agent/win_adapter_list.hpp`, `win_join_info.hpp` |
| 20,000 rows per facet and per call | `kV3MaxRows` | `agents/core/src/installed_software_v3.hpp` |
| 20,000 components per call, and per section | `kV3MaxComponents` | `agents/core/src/installed_software_v3.hpp` |
| 3 MiB per report | `kV3MaxBlobBytes` | `agents/core/src/installed_software_v3.hpp` |
| 32 sections per report | `kV3MaxSections` | `agents/core/src/installed_software_v3.hpp` |
| The section's byte budget (the report less its header and a 256-byte status record for each of the 32 sections) | `kV3SectionByteBudget`, `kV3StatusRecordReserve` | `agents/core/src/installed_software_v3.hpp` |
| 100 KiB, the `device_ci` report | `kDeviceCiMaxBlobBytes` | `agents/core/src/sync_source_device_ci.hpp` |
| 5,000 executables and 512 KiB, the `app_usage` report | `kMaxRecords`, `kMaxBlobBytes`; the plugin's `kMaxLastUsedRows` (5000) | `agents/core/src/sync_source_app_usage.cpp`; `agents/plugins/app_usage/src/app_usage_parsers.hpp` |
| 30 days, the `app_usage` window | `kDefaultDays` | `agents/plugins/app_usage/src/app_usage_parsers.hpp` |
| 1 MiB, the `app_perf` report; 2 completed UTC days | `kMaxBlobBytes`; `window_start = today_start - 2 * 86400` | `agents/core/src/sync_source_app_perf.cpp` |
| 10,000 records and 1 MiB, the `software_licensing` report | `kMaxRecords`, `kMaxBlobBytes` | `agents/core/src/sync_source_software_licensing.cpp` |
| 16 KiB, the `protection` report | `kProtectionMaxBlobBytes` | `agents/core/src/sync_source_protection.hpp` |
| 16 watched services of 96 bytes | `kProtectionMaxWatchedServices`, `kProtectionMaxServiceNameBytes` | `agents/shared/protection_row_schema.hpp` |
| 16 products, 1 status row, 64 volumes; 128, 64, 32 and 64 bytes for a product name, a volume, a method and a reason | `kProtectionMaxAvProducts`, `kProtectionMaxAvStatusRows`, `kProtectionMaxVolumes`, `kProtectionMaxNameBytes`, `kProtectionMaxVolumeBytes`, `kProtectionMaxMethodBytes`, `kProtectionMaxReasonBytes` | `agents/shared/protection_row_schema.hpp` |
| 60 seconds, the limit of one `protection` plugin call | `kProtectionActionLimit` | `agents/core/src/sync_source_protection.hpp` |
| 45 seconds, one slice (43 seconds of walking, 2 seconds to build the answer) | `kSliceWall`, `kWalkWall`, `kAnswerReserve` | `agents/plugins/components/src/component_slice.hpp` |
| 2,000,000 directory entries, one slice | `SweepLimits::max_entries` | `agents/plugins/components/src/component_sweep.hpp` |
| 8 slices and 6 minutes, one collection | `kComponentMaxSlices`, `kComponentPassWall` | `agents/core/src/sync_source_installed_software.hpp`, `sync_source_installed_software.cpp` |
| 28 MiB of captured `sweep` text, one collection | `kComponentPassCaptureBytes` | `agents/core/src/sync_source_installed_software.hpp` |
| 50,000 names read from one directory page | `SweepLimits::max_dir_entries`, `WalkLimits::max_dir_entries` | `agents/plugins/components/src/component_sweep.hpp`, `component_walk.hpp` |
| 20,000 rows, one slice and per kind | `SweepLimits::max_rows`, `WalkLimits::max_rows` | `agents/plugins/components/src/component_sweep.hpp`, `component_walk.hpp` |
| 3 MiB of row text, one slice | `SweepLimits::max_output_bytes` | `agents/plugins/components/src/component_sweep.hpp` |
| A sixteenth of each budget kept for every walked kind; with n kinds walked one dense kind gets at most (17 - n)/16: 13/16 with four kinds walked (16,250 rows and 2.4375 MiB), 15/16 with two | `SharedBudget::floor` (`cap / 16`), `SharedBudget::pool` (`cap - walked * floor`) | `agents/plugins/components/src/component_sweep.hpp` |
| 60 seconds, the hard stop of the sweep call | `kComponentLimit` | `agents/core/src/sync_source_installed_software.cpp` |
| 32 levels of depth | `WalkLimits::max_depth` | `agents/plugins/components/src/component_walk.hpp` |
| 8 levels of depth for Python | `python_limits()` | `agents/plugins/components/src/component_pkg_scan.hpp` |
| At most 8 nested `node_modules` | `kMaxNodeNesting` | `agents/plugins/components/src/component_node_parsers.hpp` |
| 3,000 rows per application folder | `WalkLimits::max_rows_per_anchor` | `agents/plugins/components/src/component_walk.hpp` |
| 5,000 rows for native | `native_limits()` | `agents/plugins/components/src/component_native_scan.hpp` |
| `budget_time`, `budget_entries`, `lim=1` | `kComponentBudgetTime`, `kComponentBudgetEntries` | `agents/core/src/sync_source_installed_software.hpp` |
| `cycle_entries`, `cycle_ms` | `heartbeat.cycle_entries`, `heartbeat.cycle_ms`, published as `yuzu.plugin.components.*` | `agents/plugins/components/src/component_sweep.hpp`; `agents/core/src/plugin_heartbeat_tags.hpp` |
| `components_refused_slices_total`, `components_busy_slices_total` | `kComponentRefusedSlicesTotalKey`, `kComponentBusySlicesTotalKey` | `agents/core/src/sync_scheduler.hpp` |
| 8 heartbeat keys a plugin may publish | `kPluginHeartbeatMaxKeys` | `agents/core/src/plugin_heartbeat_tags.hpp` |
| 5%, 20 devices, 24 hours, the alert | `> 0.05`, `>= 20`, `for: 24h` of `YuzuInventoryComponentCycleAtLimit` | `docs/prometheus/yuzu-alerts.yml` |
