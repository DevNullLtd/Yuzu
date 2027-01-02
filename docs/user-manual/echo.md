# Echo

The Echo plugin continuously captures system state snapshots and records changes as timestamped events in a local SQLite database on each endpoint. It enables retrospective investigation of "what happened on this machine" without requiring pre-configured logging or SIEM integration.

> Engineers maintaining or extending Echo should also read [`docs/echo-implementer.md`](../echo-implementer.md) — it covers the on-disk format, persistence semantics across upgrade/uninstall/reinstall, the post-restart double-capture caveat, and device-impact expectations.

## What Echo captures

Echo monitors these categories of system activity. **Every capture source is on by default on every OS** — each can be disabled per host with `<source>_enabled=false` (see Configuration). **power** and **removable media** (Wave 6) **ship collecting in this release**: **power** (Windows/Linux live subscription; macOS retrospective replay bounded by `power_lookback_seconds`) — an empty `$Power_Hourly` means no transitions occurred, not that collection has not started; **removable media** (Windows retrospective event-log replay bounded by `removable_lookback_seconds`; Linux/macOS live-only) — an empty `$Removable_Hourly` means no removable-media activity occurred, not that collection has not started. **usage** (Wave 7) also ships enabled by default alongside them: it derives per-executable run history directly from the always-on `process` source (no separate collector of its own), starting from the first tick after enablement or upgrade — see the `usage_enabled` row below for the access-limitations note. **software**, **ARP**, **DNS**, and **mapped drives** are on by default — software/DNS are Windows-only today (software is machine scope only — ADR-3016 covers ARP/DNS), while **ARP** also runs on Linux (`/proc/net/arp`) and macOS (constrained — a sysctl route-table dump, `entry_type` always reported `unknown`), and **mapdrive** (network-share mappings in both directions, §3.8) also runs on Linux and macOS (constrained on macOS — outbound-live only via `getfsstat`; the username column is always blank, but a credentialed SMB mount source is stored verbatim in `remote_path`; no inbound, no history). **registry** (Windows only) records changes to a curated set of registry keys — Run/RunOnce, Services, Image File Execution Options, AppInit_DLLs, Winlogon, LSA, Policies and Defender under HKLM, and the Run, RunOnce, Policies and Winlogon keys of every loaded user hive and, read hourly, of the hives of logged-off users whose profile path the agent can resolve (see *Logged-off users* under *Registry table*) — with each change's new value and the type and size of the old value; the process that made a change is named by correlation where the agent can (a lead to verify, not proof, and only with an elevated agent — see *Registry table* under Key columns); **its values are stored as read, except `DefaultPassword` and `AltDefaultPassword`, which are masked** (see *Registry tables* under Key columns). Further sources — per-app performance, module loads, per-connection network quality (`netqual`), and connectivity-transition history (`netconn` — network/Wi-Fi connect/disconnect + internet-capability changes, including a retrospective backfill of OS-retained history from before Echo was enabled; ADR-3017) — are covered under Configuration and the OS compatibility matrix below.

| Category | Collection interval | Events detected |
|----------|-------------------|-----------------|
| **Processes** | **event-driven on Windows** (ETW) **and macOS** (Endpoint Security), gap-free; 60 s poll on Linux | Process started, process stopped |
| **Network connections** | 60 seconds (fast) | Connection opened, connection closed |
| **Services** | 300 seconds (slow) | Service started, stopped, state changed |
| **User sessions** | 300 seconds (slow) | User login, user logout |
| **Software** | 3600 seconds (software) | Application installed, removed, upgraded |
| **Performance** | 30 seconds (perf) | Device CPU/memory/disk/network sample (a scalar reading, not a diff) |
| **ARP** *(Windows/Linux/macOS)* | 60 seconds (fast) | ARP / neighbour binding appeared, removed |
| **DNS cache** *(Windows)* | 60 seconds (fast) | DNS resolver-cache entry appeared, removed |
| **Registry** *(Windows)* | change-driven key watch plus a full re-read every 12 slow ticks (hourly at the default 300 s); a change is read at the slow tick that sees it (every `slow_interval`, 300 s by default) and written in that same tick, or in the next one when the write happened within a few seconds of the tick or the hourly full re-read found it | Registry value added, changed, removed; key removed |

Every source except **Performance** and the cursor-model sources (**power**, **removable**, which track a durable log position instead) takes a snapshot of the current state each cycle, compares it to the previous snapshot, and records only the differences as events. This keeps the database compact while providing full visibility into system changes.

The **Software** source diffs the installed-software inventory to record install / uninstall / upgrade events over time — the historical "what was installed or removed on this box, and when" that the point-in-time `installed_apps` inventory cannot answer. On Windows it captures **machine-wide** installs only (the HKLM Uninstall keys, 64-bit and 32-bit) — **machine scope only, no user identity / no PII**. It runs on its own slower trigger (hourly by default — installs are infrequent) and is **on by default**: disable it per host with `software_enabled=false` (see `software_enabled` below). The inventory it gathers is asset-management and vulnerability-relevance data with no user identity, like Services and User sessions. It records names, versions, and publisher only — no command lines, no usage data.

The **first run on a host seeds the baseline silently** (it records no events) so an `installed` event always means "installed now", not "was already present when the agent started watching". Linux (dpkg/rpm) and macOS (pkgutil) collectors are planned; the `$Software_*` tables are queryable but stay empty on those platforms until then.

The **Performance** source is different: it is a fixed-cadence *scalar sample*, not an event diff. Each 30-second tick records one row of derived device metrics — CPU busy %, memory used % and commit-charge %, per-IO disk service time (µs) and read/write throughput, and non-loopback network rx/tx throughput. It is collected from raw kernel counters (no PDH, no WMI, no shell-out) and, like all Echo data, **stays on the device** — only aggregates leave the edge. On Windows and Linux it is fully supported (Windows: kernel counters; Linux: procfs); the macOS collector is planned. The first sample after the agent starts is a baseline (it establishes the counter reference and records no row); every subsequent tick records one sample.

## Querying Echo data

### From the Yuzu dashboard

Use the **Echo Query** instruction to search events by time range and type.

### From the REST API

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "query",
  "parameters": {
    "from": "1711000000",
    "to": "1711100000",
    "type": "process",
    "limit": "500"
  }
}
```

### Query parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `from` | No | 0 | Start of time range (Unix epoch seconds) |
| `to` | No | now | End of time range (Unix epoch seconds) |
| `type` | No | all | Filter: `process`, `network`, `service`, or `user` |
| `limit` | No | 1000 | Maximum results (max 10000) |

### Output format

Each event is output as a pipe-delimited line:

```
timestamp|event_type|event_action|snapshot_id|detail_json
```

Example:

```
1711050123|process|started|1711050123001|{"pid":1234,"ppid":1,"name":"nginx","cmdline":"nginx -g daemon off;","user":"www-data"}
1711050123|network|connected|1711050123001|{"proto":"tcp","local_addr":"0.0.0.0","local_port":80,"remote_addr":"10.0.0.5","remote_port":54321,"state":"ESTABLISHED","pid":1234}
1711050423|service|state_changed|1711050423002|{"name":"sshd","display_name":"OpenSSH","status":"stopped","prev_status":"running","startup_type":"automatic","prev_startup_type":"automatic"}
1711050423|user|login|1711050423002|{"user":"admin","domain":"CORP","logon_type":"remote","session_id":"pts/0"}
```

> The `cmdline` field above is shown populated for a **Linux** example. **On Windows (ETW) and macOS, the process feeder is names-only, so `cmdline` is empty** — see the OS compatibility matrix below. On macOS this holds on **both paths**: when the Endpoint Security stream is unavailable the agent falls back to the `KERN_PROC_ALL` sysctl poll, which also blanks `cmdline` (only Linux populates it).

### JSON export

Use the `export` action for JSON output suitable for integration with Splunk, ClickHouse, or ELK:

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "export",
  "parameters": { "type": "process", "limit": "100" }
}
```

## Configuration

Use the `configure` action to adjust Echo behavior.

| Setting | Valid range | Default | Description |
|---------|-----------|---------|-------------|
| `db_budget_bytes` | whole bytes, 33554432 (32 MiB) or more | 262144000 (250 MiB) | Cap on what `echo.db` holds (used pages plus the write-ahead log). When the database is over it, the maintenance pass removes the oldest hourly rows older than 48 hours (5 days for `procperf`) (see [The database byte budget](#the-database-byte-budget)). Lowering `db_budget_bytes` deletes history on the next maintenance pass (within 15 minutes) and cannot be undone. A value below the minimum or that is not a whole number is refused with an `error\|` line and nothing changes. |
| `fast_interval` | 10-3600 | 60 | Seconds between process/network collections |
| `slow_interval` | 30-7200 | 300 | Seconds between service/user collections |
| `software_interval` | `0` or 300-86400 | 3600 | Seconds between software install/uninstall scans. `0` disables the scan trigger entirely (no collection until re-set or agent restart). |
| `redaction_patterns` | JSON array | See below | Patterns for command-line redaction (case-insensitive). **Merged with** the built-in defaults — added to, never replacing them; the defaults cannot be disabled. |
| `process_enabled` | `true` / `false` | `true` | Toggle the process collector on this host |
| `tcp_enabled` | `true` / `false` | `true` | Toggle the network collector on this host |
| `service_enabled` | `true` / `false` | `true` | Toggle the service collector on this host |
| `user_enabled` | `true` / `false` | `true` | Toggle the user-session collector on this host |
| `perf_enabled` | `true` / `false` | `true` | Toggle the device performance sampler on this host |
| `software_enabled` | `true` / `false` | **`true`** | Toggle the software install/uninstall source (`software` → `$Software_*`) on this host. **On by default**; set to `false` to opt out. On Windows it covers **machine-wide** installs (HKLM) only: **machine scope only, no user identity / no PII** — asset-management and vulnerability-relevance data like Services and User sessions. Disabling leaves existing rows queryable. |
| `procperf_enabled` | `true` / `false` | **`true`** | Toggle the per-application top-N sampler on this host. **On by default**; set to `false` to opt out. Independent of `perf_enabled` (device-level `perf` carries no per-app identity). |
| `netqual_enabled` | `true` / `false` | **`true`** | Toggle the per-connection TCP-quality sampler (`netqual` source → `$NetQual_Hourly`, plus the per-boot retrospective baseline `$NetQual_Boot`) on this host. **On by default**. Only a coarse destination *class* (`loopback`/`private`/`public`) is stored; raw remote addresses are dropped at the edge and never persisted, and the owning process is recorded as its image name only. Linux, and Windows via TCP ESTATS (ADR-3017) — **Windows needs an elevated agent** (non-elevated records nothing; `echo.status` reports `netqual_capture_method|none`). Set to `false` to opt out; independent of `tcp_enabled`. |
| `netconn_enabled` | `true` / `false` | **`true`** | Toggle the connectivity-transition source (`netconn` → `$NetConn_Hourly`, ADR-3017). **On by default**. Windows reads the OS-retained NetworkProfile / NCSI / WLAN-AutoConfig event logs, so the FIRST read backfills history from **before Echo was enabled** (or installed) — network connect/disconnect, internet-capability changes, Wi-Fi connect/fail/disconnect with reason codes. Only closed enum tokens and numeric reason codes are stored: **no SSID, BSSID, profile name, interface GUID, or MAC is ever extracted**. Linux/macOS are planned (schema registered, queryable-empty). Set to `false` to opt out. |
| `netconn_lookback_seconds` | integer seconds | **`604800`** (7 days) | How far **before enablement** the `netconn` backfill reads OS-retained connectivity history (ADR-3017 privacy note). Because the *timing* of network/Wi-Fi connect/disconnect events is a presence/working-hours proxy — behavioral data even with SSIDs stripped — enabling `netconn` retroactively ingests a window that predates any monitoring disclosure. Set to **`0`** to disable the retrospective read entirely (the source then records only forward connectivity from the moment it is enabled), for jurisdictions or works-council agreements where pre-notice collection is not permitted. Clamped to `[0, 90 days]`. Applies to the first read after enablement (and after a late enable); once caught up the source reads only forward. <!-- cutover-ok: time before a monitoring notice, not a build --> |
| `module_enabled` | `true` / `false` | **`true`** | Toggle the image-load / module-stream capture source (`module` source → `$Module_*`). **On by default** — module-load capture is high-volume (every DLL/dylib/`.so` load and driver/kext/kmod load per process, with a code-signing verdict). Loaded-image **directories are captured** (the search-order-hijack signal is the path) but the user-profile segment of a path is scrubbed at the edge (`C:\Users\<redacted>\…`); no command line is ever captured. **Windows records image loads today** (ETW, with the code-signing verdict resolved at drain); the macOS (Endpoint Security, M4/M5) and Linux (auditd, M6) collectors are planned, and there the `$Module_*` tables are queryable but return zero rows (see [`echo-module-loads.md`](../echo-module-loads.md)). Set to `false` to opt out. |
| `arp_enabled` | `true` / `false` | **`true`** | Toggle the ARP / neighbour-table capture source (`arp` source → `$ARP_Hourly`) on this host (ADR-3016). **On by default**. Captures IP↔MAC bindings per interface for Layer-2 adjacency / ARP-spoofing forensics. Windows (`GetIpNetTable2`, full interface/IP/MAC/entry_type) and Linux (`/proc/net/arp`, same detail) are fully supported; macOS is constrained (`sysctl NET_RT_FLAGS` route-table dump — `entry_type` always reported `unknown`, no interface field). Set to `false` to opt out; collected at `fast_interval`. |
| `power_enabled` | `true` / `false` | **`true`** | Toggle the power capture source (`power` → `$Power_Hourly`): AC attach/detach and sleep/wake transitions. **On by default**, like every other capture source. The *timing* of sleep/wake and AC events is a presence/working-hours proxy: set `power_lookback_seconds=0` for forward-only collection where a retrospective read is not lawful. |
| `power_lookback_seconds` | `0` or up to 7776000 (90 days) | 604800 | How far back the first macOS read replays OS-retained power history (Windows/Linux ignore this key — they are live subscriptions with no history API). **`0` = forward-only** — the control to use where retrospective collection is not lawful; a value that cannot be read is treated as `0`, never as the default. |
| `removable_enabled` | `true` / `false` | **`true`** | Toggle the removable-media capture source (`removable` → `$Removable_Hourly`): USB/removable attach and detach with device identity, plus executed-from-removable evidence. **On by default**, like every other capture source. Records vendor/product/serial and executed-binary paths, which is identity/usage-class data. |
| `removable_lookback_seconds` | `0` or up to 7776000 (90 days) | 604800 | How far back the first Windows read backfills OS-retained removable history (Linux/macOS ignore this key — they are live-only, no history API). **`0` = forward-only** — a value that cannot be read is treated as `0`, never as the default. |
| `registry_enabled` | `true` / `false` | **`true`** | Toggle the Windows registry change source (`registry` → `$Registry_Hourly` / `$Registry_Daily`). **On by default**, like every other capture source; on Linux and macOS the source is listed as unsupported and records nothing. **Values are stored as read, except two credential names**: the newest value of every value added or changed under a watched key is readable through `echo.sql` as `last_data` in `$Registry_Hourly` and `$Registry_Daily` (the first 512 bytes), for the tier's retention (90 days hourly, 180 days daily by default), never the old value, its type or its size. A value named `DefaultPassword` or `AltDefaultPassword` is masked instead, and no other secret-bearing value is detected (see *Registry tables* under Key columns). A value that has not changed is not readable, because the per-key baseline in `echo_state` holds only its type, size and an unsalted hash (a baseline written by an older build also holds a rendered prefix of each value until a complete read of that root rewrites it; a key under a subtree the read could not open keeps its earlier entry) — so treat the tiers and the cursor row accordingly or set `false`. Rows name the acting process by correlation where the agent can (a lead, not proof; it needs an elevated agent, otherwise no writer is named — see *Registry tables* under Key columns). The roots of logged-off users' unloaded hives are read on the hourly tick through the guarded offline-hive mount and counted in the same tiers, never naming a process; the offline marker is not retained (see *Logged-off users*). Setting `false` pauses capture; a later `true` re-baselines every watched key and records a `capture_gap` rather than inventing rows for what changed while paused. Disabling leaves existing rows queryable until `echo.purge_source` (on the paused source) erases them — the rows, the per-key baselines and the cursor row. Retention is time-based per tier, not a row count. The `Services\bam\State` subtree (the Background Activity Moderator rewrites a per-user value for every program launch) is excluded: it is neither read nor recorded. Set `false` to opt out. |
| `usage_enabled` | `true` / `false` | **`true`** | Toggle the derived app-usage fold (`usage` source → the open-run table `usage_live` and `$Usage_Daily`): pairs the process source's started/stopped events into per-executable runs (`run_usage_fold`, no collector of its own — see `echo-implementer.md` §8). **On by default**, like every other capture source. What a device runs and when is a presence/working-hours proxy even though `usage` carries no user column of its own (open runs record a `user` field, folded into a `distinct_users` count on write). Coverage begins once the source reaches its `Active` lifecycle state after enablement or upgrade — strictly forward-only, never a retrospective fold over history that accrued before that point. Set to `false` to opt out; disabling freezes retention rather than accelerating it (like every other Echo source, #539), and existing `usage_daily`/`usage_daily_user`/`usage_live` rows stay queryable until they age out on their own schedules (31-day `usage_daily`/`usage_daily_user`; the fold's own 20000-run open-run cap on `usage_live`). **Access posture (enforced): `usage_live`/`usage_daily`/`usage_daily_user` are queryable ONLY through the Forensics-gated `app_usage` reads**, never through the generic `echo.sql` action — `echo.sql` (`Infrastructure:Read`) denies all three tables (direct name, `$Usage_*` placeholder, alias, or JOIN/subquery), matching the posture this section already documents for `tar_events`. `usage_enabled` and the `echo.status` usage counters are unaffected by this — they report on the fold regardless of how (or whether) the data is subsequently read (issue #4260). |
| `dns_enabled` | `true` / `false` | **`true`** | Toggle the DNS resolver-cache capture source (`dns` source → `$DNS_Hourly`) on this host (ADR-3016). **On by default** — the DNS cache reveals which domains a host resolved. **Device-level state only — no per-process attribution** (the cache carries no PID). **Windows only today** (`DnsGetCacheDataTable`, cache-only — never issues a wire query); Linux/macOS planned. Set to `false` to opt out; collected at `fast_interval`. |
| `mapdrive_enabled` | `true` / `false` | **`true`** | Toggle the mapped-drive capture source (`mapdrive` source → `$MapDrive_Hourly`) on this host (capability-map §3.8). **On by default** — rows expose usernames and remote share paths. Records network-share mappings in **both** directions (`direction` column): **outbound** (drives this host maps to remote shares) and **inbound** (remote hosts mapping this host's shares — the lateral-movement signal). Windows + Linux fully; macOS is constrained — outbound live only via `getfsstat` (the username column is always blank, but a credentialed SMB mount source is stored verbatim in `remote_path`; no inbound, no history: honestly out of reach for an unprivileged agent). Inbound needs local-admin/Server-Operator on Windows and Samba on Linux, degrading to empty otherwise. Collected at `slow_interval`. **A one-time historical backfill** seeds *previously* mapped drives (from the registry / fstab / event logs) as `origin='historical'` rows — it runs at agent init, so it materializes on the **first agent restart after the source is enabled** (on an upgraded agent, the same first start that applies the v8 migration). Set to `false` to opt out. |
| `perf_interval_seconds` | ≥ 1 | 30 | Seconds between performance samples (device **and** per-app, when each is enabled — they share the tick). `0` disables registration of the perf trigger entirely. **Read at agent startup (trigger registration), not via `echo.configure`** — change it through the agent's KV config / install profile; a running agent picks it up on restart. (To stop perf collection at runtime without a restart, use `perf_enabled=false`.) |
| `network_capture_method` | `polling` (always accepted) plus the methods accepted on the **running host's OS** — e.g. `iphlpapi` on Windows, `procfs` on Linux, `proc_pidfdinfo` on macOS (run `compatibility` for the live list) | `polling` | Network capture mechanism. `polling` is the platform default — the only mechanism actually wired today. Other values are accepted for pre-staging when the corresponding kernel-event collector lands; the agent emits a `warn` line and continues polling. Methods from a *different* OS are rejected. The `status` action reports `network_capture_method_effective` alongside the configured value so the configured-vs-active discrepancy is always explicit. |
| `process_stabilization_exclusions` | JSON array (≤256 × ≤256 chars) | `[]` | Process-name **substrings** (case-insensitive; leading/trailing `*` stripped; `?` and `[abc]` are literals; effective substring must be ≥3 chars) to drop before diffing. Useful for noisy short-lived helpers (CI runners, IDE indexers) that dwarf real activity. **Trade-off: forensic completeness is reduced — anything matching these patterns is invisible to Echo.** |

There is no retention setting: each tier is pruned against its own window (see [Maintenance cycle](#maintenance-cycle)), and `db_budget_bytes` bounds the whole database. Two stores are bounded by count or identity, not age. The registry, removable-device and power sources each keep their newest 4096 record keys in a replay ring so a re-read does not record the same event twice; the mapped-drive source keeps one entry per historical (backfilled) drive identity, with no age limit. A key carries the same text the tiers carry (a registry key path and value name, a device or image path, a hashed mapped-drive identity), so on a quiet source those keys outlive the tiers; `echo.purge_source` on the paused source erases them.

**Validation rules:**

- When both `fast_interval` and `slow_interval` are provided, `fast_interval` must be less than `slow_interval`.
- `redaction_patterns` and `process_stabilization_exclusions` must each be a JSON array of non-empty strings, with at most **256 elements** of at most **256 characters** each (both feed an O(patterns × command-line-length) scan per process per cycle).
- `process_stabilization_exclusions` matching is **case-insensitive substring**, not real glob. Leading and trailing `*` are stripped; `?` and `[abc]` are treated as literals. The **effective substring** (after stripping `*`) must be at least **3 characters** — a shorter one (e.g. `"a"`, or `"*a*"`, which strips to `"a"`) would match almost every process and is **rejected**. Use a longer substring (`"-helper"`, `"chrome-helper"`). Matching is on the **process name only**, so a binary renamed to contain an approved substring evades capture — exclusions are a noise-reduction convenience, **not a threat-hunting control**.
- `network_capture_method` is validated against the **running host's OS** accept-list, not the union across all platforms — e.g. a Linux agent rejects the Windows-only `iphlpapi`. `polling` is always accepted (the platform default). Run the `compatibility` action to see the live accepted list for a given agent.
- Disabling a collector (`<source>_enabled=false`) **atomically** stops new captures — the disable runs under the collection lock, so an in-flight cycle either completes before the stop takes effect or observes the disabled flag and skips (no extra snapshot slips through). Existing rows remain queryable. On re-enable the source starts from a **clean baseline**: the snapshot-diff state is cleared on disable, so the first collection cycle after re-enable emits a `started` event for every entity currently running/open (an expected one-time rebaseline, not a real-time burst) and **never** ghost `stopped` events for entities that exited during the pause. If the agent database is momentarily busy and the baseline cannot be cleared, the disable is **refused** — the source stays enabled and `configure` returns an error — so a disabled source can never be left with a stale baseline; retry the disable.
  - The interval samplers (`perf` and `procperf`) report the **delta** between consecutive readings rather than started/stopped events, and keep that previous reading in memory. Disabling them resets that in-memory baseline under the same collection lock, and the sampler re-checks the disabled flag after taking the lock — so disabling them is equally atomic, and the **first** sample after a re-enable establishes a fresh baseline rather than reporting one row whose averaged rate covers the entire paused window. This matters most for `procperf` (per-application CPU/memory): no usage row ever spans the period it was disabled. Recovering a source from `errored` (a corrupt `<source>_enabled` flag) by sending `true` also starts from a fresh baseline: the snapshot-diff state is cleared in the same step as the flag, and the interval samplers drop their in-memory reading, so the errored interval is never diffed into events or into one averaged row.

**Partial results.** Every setting is checked as it is saved. If a save fails (for example the database is busy), `configure` stops and exits `1` with an `error|` line. When earlier settings in the same call had already been saved, the reply first carries `partial|applied|<key1,key2,...>` listing the keys that did persist, and the result status is `constrained` (`echo:configure_partial_commit`). So a non-zero exit means at least one requested change did not persist, and `constrained` means some did; read `status` and re-send the rest. An interval (`fast_interval`, `slow_interval`, `software_interval`) listed under `partial|applied` is saved, but collection keeps its previous schedule until the agent restarts or that interval is sent again in a call that succeeds, so include it when re-sending. If nothing was saved, only the `error|` line is returned.

Example:

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "configure",
  "parameters": {
    "fast_interval": "30",
    "user_enabled": "false",
    "process_stabilization_exclusions": "[\"*-helper*\",\"*ide-language-server*\"]"
  }
}
```

## OS compatibility matrix

Echo runs on Windows, Linux, and macOS, but each capture source has platform-specific constraints. Run the `compatibility` action to print the live matrix from the agent itself; the table below is a snapshot for documentation purposes.

### macOS Endpoint Security development bundle

An opt-in development package can wrap the existing Echo process collector in a
signed `YuzuAgent.app`. It is not a release/notarization lane. Packaging requires
an explicit current macOS App ID profile with the ES entitlement set to Boolean
`true`, a matching signer and provisioned Mac, plus an SDK that ships the Endpoint Security
header and library stub (both the Command Line Tools and full Xcode SDKs do). The root
LaunchDaemon always disables bare-executable OTA updates. External plugins remain
subject to Apple library validation and Yuzu final-byte CMS policy. These artifact
checks do not establish live ES: verify `echo.status` reports
`process_capture_method|endpoint_security`, then observe a unique exec/exit pair
and check both drop counters. Polling is an honest fallback, never ES proof.

| Source | Windows | Linux | macOS |
|--------|---------|-------|-------|
| **process** | supported (`etw`) — `Microsoft-Windows-Kernel-Process` real-time session: **gap-free** start/stop (catches short-lived processes the poll misses), exact timestamps + exit code. **Names only — no command line** (the start event carries none; aligns with the privacy posture). Owning user resolved from the SID at start (empty for processes that exit faster than ETW's ~1s buffer flush — the same limit the poll has). Falls back to the `toolhelp32` poll if the ETW session cannot start. **Boot gap:** processes that start *and* exit before the agent's live session opens are backfilled from a boot **AutoLogger** (a circular, FlushTimer-enabled Kernel-Process `.etl` configured by the InnoSetup installer and `install-agent-user.ps1`, started by the kernel early each boot); the agent reads it directly at startup for events before the live session began (no session stop / no elevation — read access only), de-duplicated per boot. Takes effect from the next boot after install. Boot-window events are **names-only with no user** (the start event carries no user SID — precise attribution would need the Security-Auditing 4688 provider); if the AutoLogger isn't configured, that narrow window is simply not captured. | supported (`procfs`) — `/proc/<pid>/status` and `/proc/<pid>/cmdline`. | constrained (`endpoint_security`) — Endpoint Security `NOTIFY_EXEC`/`NOTIFY_EXIT` stream: **gap-free** start/stop, full image path, accurate ppid, owning user from the audit token. **Names only — no command line** (parity with the Windows ETW posture). Requires a build with the ES SDK present (shipped in both the Command Line Tools and full Xcode SDKs — "needs full Xcode" is a myth), the `com.apple.developer.endpoint-security.client` entitlement, and root. Falls back to the `KERN_PROC_ALL` sysctl poll when the stream is unavailable (ES SDK not detected at build time, missing entitlement, or non-root) — **the poll is also names-only** (it blanks the `proc_pidpath` image it would otherwise place in `cmdline`), so macOS process rows carry no command line on either path. **Boot gap** (as on Windows): processes alive before the agent's session opens get no `started` row — macOS has no AutoLogger-equivalent backfill. **Not active in released builds**, so released macOS agents poll. The entitlement can only be granted to a signed app bundle through its provisioning profile. The release package ships a bare `yuzu-agent` executable, which cannot carry it. Running ES in a release therefore means shipping the app-bundle lane, which updates by package (MDM) rather than over the air and needs a Full Disk Access (PPPC) profile, which ES clients require on any Mac, together with the organisation's Apple entitlement (#1455). The opt-in development bundle above can run the ES path, but only on a Mac provisioned under a developer's own ES entitlement; it is not a release lane. Check `process_capture_method` in `echo.status` to see the live path. |
| **tcp** | supported (`iphlpapi`) — `GetExtendedTcpTable` polled at `fast_interval`. ETW (`Microsoft-Windows-Kernel-Network`) is **planned** for sub-second fidelity; not yet wired. Sockets first seen already closing (`TIME_WAIT` and the like) are recorded once per hour per process and remote (see [Raw capture row volume](#raw-capture-row-volume)). | supported (`procfs`) — `/proc/net/{tcp,tcp6,udp,udp6}`. Connection lifetime below `fast_interval` may be missed. Sockets first seen already closing (`TIME_WAIT` and the like) are recorded once per hour per process and remote (see [Raw capture row volume](#raw-capture-row-volume)). | constrained (`proc_pidfdinfo` + `nstat`) — `proc_listallpids` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` via `libproc` remains the fallback/seed poll (same TOCTOU caveat: short-lived sockets that close before the per-fd query may produce empty rows). Connection **lifecycle is event-driven** via the same `nstat` kernel-control client that serves netqual: `SRC_ADDED`/`SRC_REMOVED` messages fire on open/close. **Not Endpoint Security** — ES has no TCP/socket event notifications, only process exec/exit. |
| **service** | supported (`scm`) — `EnumServicesStatusEx` / `QueryServiceConfig`; full status + startup_type. | constrained (`systemctl`) — `systemctl list-units`; `startup_type` reported as `unknown`. Hosts without systemd (Alpine sysvinit, OpenRC) are unsupported. | constrained (`launchctl`) — `launchctl list`; no startup_type, status binary running/stopped only. |
| **user** | supported (`wts`) — `WTSEnumerateSessionsW` + `WTSQuerySessionInformationW`; interactive, RDP, console. Server Core 2008 R2 minimal installs lack Terminal Services. | constrained (`utmp`) — `getutent`. Containers without `/var/run/utmp` produce no events. `logon_type` is `remote` when `ut_host` is set and is not an X display (`:0`, `:1.0`), else `interactive`; the tty name is not used. | constrained (`utmpx`) — `getutxent`. `logon_type` follows the same `ut_host` rule (every Terminal.app tab is a `ttysNNN`, so the tty name said nothing). GUI logins are not always reflected. |
| **perf** | supported (`ntcounters`) — `GetSystemTimes`, `GlobalMemoryStatusEx`/`GetPerformanceInfo`, `IOCTL_DISK_PERFORMANCE`, `GetIfTable2`. No PDH, no WMI, no shell-out. Some virtual disks do not answer `IOCTL_DISK_PERFORMANCE` — disk columns read 0 there. | supported (`procfs`) — `/proc/stat`, `/proc/meminfo` (`MemAvailable`), `/proc/diskstats` (whole disks only, fixed 512-byte ABI sectors), `/proc/net/dev` (loopback excluded). No shell-out. `commit_pct` reads 0 under `vm.overcommit_memory=1` (CommitLimit is advisory there); a host with no recognised whole-disk device (some containers) reads 0 in the disk columns — same per-domain degrade as a Windows virtual disk. **Containerized agents report host-wide readings** (`/proc/stat`, `/proc/meminfo` and the CPU count are not cgroup-scoped), so a cgroup-throttled workload can look idle in device perf — run the agent on the host for container fleets. | planned (`host_statistics`) — `host_processor_info` / `host_statistics64` + IOKit. Records nothing until wired. |
| **procperf** | supported (`ntsysinfo`), on by default — one `NtQuerySystemInformation(SystemProcessInformation)` snapshot per tick: image name, CPU times, working set for every process. No PDH, no WMI, no per-process handles. Records image **names only — never command lines**; redaction patterns apply to the name (as bare case-insensitive substrings — a pattern meant for a command-line argument can match an image name, so over-matching drops a process from the warehouse entirely). `version` is the image's on-disk file version, or `""` (the unknown-version bucket) when it has none or the image is not on a local fixed volume: a network-path image is never opened. | supported (`procfs`), on by default — one `/proc/<pid>/stat` read per process per tick: comm, utime+stime, rss, starttime; no ptrace, no per-process handles. Kernel threads (e.g. `kworker/*`) are included, matching Windows recording the `System` process — they are kernel scheduling infrastructure, not user-app usage, and rss 0 keeps them out of the working-set top-N; one appears in the CPU top-N only when genuinely hot. Names are the kernel's **15-character comm** (at most 15 characters before escaping — `\` and newline are stored kernel-escaped) — the same value the process source records, so procperf rows join `$Process_Hourly` by name. **Redaction here is best-effort against the 15-byte comm, not a guarantee:** a pattern only redacts reliably when its sensitive substring is a **≤15-byte, prefix-aligned** slice of the comm — the kernel truncates the name to 15 bytes, so a token that falls past byte 15 (`averylongprefix_leak` → comm `averylongprefix`) is physically gone and cannot be matched, and a Windows-style core like `outlook.exe` does not match the extension-less comm `outlook`. As a partial mitigation a pattern core longer than 15 bytes is also matched by its 15-byte prefix, which only ever *adds* redaction (and can over-suppress an unrelated same-prefix app — e.g. `SensitiveApp` also hides `SensitiveAppliance`). Write Linux patterns as ≤15-byte prefix-aligned comm fragments, and treat comm redaction as reducing — not eliminating — per-app exposure; the durable fix (matching a fuller name source than the 15-byte comm) is a tracked follow-up. `version` is always `""` (on-disk version capture is a follow-up). | planned (`libproc`) — `proc_pid_rusage`/`proc_taskinfo`. Records nothing until wired. |
| **module** | supported (`etw`), on by default — `Microsoft-Windows-Kernel-Process` image-load events with the code-signing verdict resolved at drain (`WinVerifyTrust`). An image on a network path (UNC, `\Device\Mup` or another redirector) is never opened: the row is kept with an `unknown` verdict. An NT volume path on any local volume, removable included, is opened: once, through a handle that follows no reparse point (`NtCreateFile` with `OBJ_DONT_REPARSE`). A symbolic link or junction anywhere in the path, or any open failure, leaves the verdict `unknown` and the row kept; an `unknown` row is not counted risky, so it is stored like a normal load (once per hour per loader, module and folder). An image with no embedded signature is looked up in the system catalogs (`CryptCATAdmin`, SHA-256 then SHA-1): listed and valid reads `signed` with the catalog's signer, not listed reads `unsigned`, and any lookup error reads `unknown` and is never counted risky. Unload events are not stored. Compressed (CompactOS), deduplicated and cloud-placeholder images verify normally. | planned (`auditd`) — kernel-module loads via `init_module`/`finit_module` (M6). Records nothing until wired. | planned (`endpoint_security`) — `NOTIFY_KEXTLOAD`/`KEXTUNLOAD` + dylibs (M4/M5). Records nothing until wired. |
| **power** | constrained (`powerbroadcast`) — suspend/resume + AC transitions via `PowerRegisterSuspendResumeNotification`/`PowerSettingRegisterNotification`; a live subscription, so no history before the agent starts (or before it was last unarmed — a disabled window or restart is reported as an explicit `capture_gap`, never silently backfilled). | constrained (`logind`) — systemd-logind `PrepareForSleep` over sd-bus plus power-supply sysfs; live-only, gated on the optional libsystemd dependency (unarmed without it — reported, not silent). | supported (`pmset_log`) — `pmset -g log` retrospective replay, the only leg with real history, bounded by `power_lookback_seconds` (default 7 days; `0` = forward-only). **On by default.** |
| **removable** | supported (`wevtapi`) — OS event log, so this leg has real retained history bounded by `removable_lookback_seconds`. | constrained (`udev_netlink`) — udev netlink subscription; live-only, no history. | constrained (`diskarbitration`) — DiskArbitration attach/detach callbacks plus a `getfsstat` baseline; live-only, no history API. **On by default.** |
| **registry** | supported (`regnotify+etw`), on by default — `RegNotifyChangeKeyValue` subtree watch over a curated key list plus a baseline diff (what changed: the new value and its type; the old value is not kept). A write-only Kernel-Registry ETW session adds the writing process by correlation (a lead, not proof; elevated agent only, else no writer is named). The per-user roots of logged-off users' unloaded hives are read on the hourly tick (every 12 slow ticks, hourly at the default 300 s) through the guarded offline-hive mount, never naming a writer; a change found there is counted in the same tiers as a loaded hive's, and the offline marker is not retained (see *Logged-off users*). Values are stored as read, except `DefaultPassword` and `AltDefaultPassword`, which are masked. | unsupported — the Windows registry does not exist on this platform; the source is listed but records nothing. | unsupported — the Windows registry does not exist on this platform; the source is listed but records nothing. |
| **software** | supported (`registry`), on by default — diffs the registry Uninstall keys on the `echo.software` tick: HKLM 64-bit + WOW6432Node 32-bit (**machine scope only, no user identity / no PII**). `SystemComponent` entries (canonically a `REG_DWORD` set to a non-zero value) are excluded — system components and OS patches are not reported as installed software; names, versions, and publisher only. First run seeds the baseline silently. | planned (`dpkg_rpm`) — dpkg/rpm/pacman diff. Records nothing until wired. | planned (`pkgutil`) — `system_profiler` + pkgutil diff. Records nothing until wired. |
| **arp** | supported (`iphlpapi`), on by default — `GetIpNetTable2(AF_UNSPEC)`: ARP + IPv6 neighbour cache; full interface/IP/MAC/entry_type (ADR-3016). | supported (`procfs`), on by default — `/proc/net/arp`: IP/MAC/interface, `entry_type` (static/dynamic/incomplete/other) mapped from the Flags column. Capped at 2048 live entries. | constrained (`route_sysctl`), on by default — reuses the shared `NET_RT_FLAGS`/`RTF_LLINFO` routing-socket dump; MAC available, `entry_type` always `unknown` (this source distinguishes neither static/permanent nor dynamic/stale/probe entries), no interface field. Capped at 2048 live entries. |
| **dns** | supported (`dnsapi`), on by default — `DnsGetCacheDataTable` + cache-only `DnsQuery_W`: name/record_type/data/TTL (ADR-3016). Device-level resolver-cache state; **no per-process attribution**. | planned (`systemd-resolved`) — resolve1 D-Bus / `/etc/hosts` fallback (constrained). Records nothing until wired. | planned (`dscacheutil`) — subprocess; TTL unavailable (`ttl_remaining_s = -1`, constrained). Records nothing until wired. |
| **netqual** | constrained (`estats`) — TCP ESTATS (`GetPerTcpConnectionEStats`) per ESTABLISHED connection (ADR-3017). **Requires an elevated agent**: enabling per-connection stats is admin-only, so a non-elevated agent records nothing and `echo.status` reports `netqual_capture_method=none`. RTT is **ms-resolution** (sub-ms LAN RTTs read 0); `retrans`/`segs_out` count **since stats-enable**, not connection start; `lost`/`ca_state` are delta-derived approximations of the Linux gauges. The per-boot `$NetQual_Boot` baseline (since-boot OS counters) is captured non-elevated. | supported (`inetdiag`) — netlink `SOCK_DIAG`/`INET_DIAG` `TCP_INFO`, joined to the owning process by 4-tuple. | constrained (`nstat`) — per-socket `tcp_connection_info` read from the private `com.apple.network.statistics` kernel control (no framework, no entitlement). **Requires root for system-wide flow visibility**: an unprivileged agent sees only its own process's flows, so it records nothing and `echo.status` reports `netqual_capture_method=none` (mirrors the Windows admin-only posture). RTT is **already microsecond-resolution** (no `*1000` conversion needed, unlike Windows ms). `lost` is a **per-tick delta**, like Windows — nstat exposes cumulative `rxretransmit`/`txretransmit`, not an instantaneous loss gauge. `retrans`/`segs_out` are cumulative-since-flow-open context. The struct layout is private/version-unstable; a runtime self-check falls back to `capture_method=none` on mismatch rather than emit wrong values (`docs/darwin-compat.md`). Behavior pending validation on real hardware. |
| **netconn** | supported (`wevtapi`) — `EvtQuery` over the OS-retained NetworkProfile / NCSI / WLAN-AutoConfig operational channels (ADR-3017): network connect/disconnect, internet-capability changes, Wi-Fi connect/fail/disconnect + reason codes. The first read **backfills history from before Echo (or the agent) existed** — reach is bounded by `netconn_lookback_seconds` (default 7 days; 0 disables retrospective reads). **Only closed enum tokens + numeric reason codes are stored — no SSID, BSSID, profile name, interface GUID, or MAC.** A missing channel (Server SKU without WLAN) or an ACL-denied channel is skipped (warned once). | planned (`journald`) — NetworkManager/systemd-networkd transitions. Records nothing until wired. | planned (`oslog`) — configd/Wi-Fi subsystem transitions. Records nothing until wired. |
| **mapdrive** | constrained (`wnet`/`netapi32`/`registry`), on by default — both directions (§3.8). Outbound live `WNetEnumResourceW` runs in the agent service's own logon session, so a signed-in user's live connections are not seen (`network_config.mapped_drives` is that user's on-demand read); outbound history registry `Network`/MRU/`MountPoints2` across offline profiles — reads each logged-out profile's registry hive, mounting it offline via the same ladder `registry.get_user_value` uses (#2771), capped at 512 profiles like every other consumer of that ladder (a host with more loses outbound history for the profiles past the cap, logged once, not per profile). This is part of the **one-time historical backfill** (§3.8, `mapdrive_enabled` row below) — it runs once, at init, gated by a durable `mapdrive_backfill_done` key, not on a recurring cadence; enabling mapdrive means one pass over every logged-out profile's `NTUSER.DAT` on the first agent (re)start after enabling, not an ongoing background job. Inbound live `NetSessionEnum` (needs local-admin/Server-Operator, degrades to empty); inbound history Security log 4624 network logons. | constrained (`procfs`) — outbound live `/proc/mounts` (no username) + history `/etc/fstab` (ts=0); inbound `smbstatus` + `/var/log/samba` connect logs, both requiring Samba (empty otherwise). | constrained (`getfsstat`) — outbound live only: `getfsstat(2)` mount table filtered to `{nfs, smbfs, cifs, afpfs, webdav}`; the username **column** is always blank (getfsstat exposes no separate credential field), but a credentialed SMB mount source (e.g. `//alice@host/share`) is stored verbatim in `remote_path`, so the account name can still be recovered from there even though the username column is empty — unlike Linux, whose `/proc/mounts` device string never carries a username. No inbound (no `smbutil` integration) and no history (`getfsstat` exposes only the current mount table). |
| **procperf** | supported (`ntsysinfo`), **opt-in (off by default)** — one `NtQuerySystemInformation(SystemProcessInformation)` snapshot per tick: image name, CPU times, working set for every process. No PDH, no WMI, no per-process handles. Records image **names only — never command lines**; redaction patterns apply to the name (as bare case-insensitive substrings — a pattern meant for a command-line argument can match an image name, so over-matching drops a process from the warehouse entirely). | supported (`procfs`), **opt-in (off by default)** — one `/proc/<pid>/stat` read per process per tick: comm, utime+stime, rss, starttime; no ptrace, no per-process handles. Kernel threads (e.g. `kworker/*`) are included, matching Windows recording the `System` process — they are kernel scheduling infrastructure, not user-app usage, and rss 0 keeps them out of the working-set top-N; one appears in the CPU top-N only when genuinely hot. Names are the kernel's **15-character comm** (at most 15 characters before escaping — `\` and newline are stored kernel-escaped) — the same value the process source records, so procperf rows join `$Process_Hourly` by name. **Redaction here is best-effort against the 15-byte comm, not a guarantee:** a pattern only redacts reliably when its sensitive substring is a **≤15-byte, prefix-aligned** slice of the comm — the kernel truncates the name to 15 bytes, so a token that falls past byte 15 (`averylongprefix_leak` → comm `averylongprefix`) is physically gone and cannot be matched, and a Windows-style core like `outlook.exe` does not match the extension-less comm `outlook`. As a partial mitigation a pattern core longer than 15 bytes is also matched by its 15-byte prefix, which only ever *adds* redaction (and can over-suppress an unrelated same-prefix app — e.g. `SensitiveApp` also hides `SensitiveAppliance`). Write Linux patterns as ≤15-byte prefix-aligned comm fragments, and treat comm redaction as reducing — not eliminating — per-app exposure; the durable fix (matching a fuller name source than the 15-byte comm) is a tracked follow-up. `version` is always `""` (on-disk version capture is a follow-up). | planned (`libproc`) — `proc_pid_rusage`/`proc_taskinfo`. Records nothing until wired. |
| **module** | planned (`etw`), **opt-in (off by default)** — `Microsoft-Windows-Kernel-Process` image-load events with the code-signing verdict resolved at drain. **Schema registered + queryable now (M1); records nothing until the collector ships (M2).** | planned (`auditd`) — kernel-module loads via `init_module`/`finit_module` (M6). Records nothing until wired. | planned (`endpoint_security`) — `NOTIFY_KEXTLOAD`/`KEXTUNLOAD` + dylibs (M4/M5). Records nothing until wired. |
| **power** | supported (`powerbroadcast`) — suspend/resume + AC transitions via `PowerRegisterSuspendResumeNotification`/`PowerSettingRegisterNotification`; a live subscription, so no history before the agent starts (or before it was last unarmed — a disabled window or restart is reported as an explicit `capture_gap`, never silently backfilled). | supported (`logind`) — systemd-logind `PrepareForSleep` over sd-bus plus power-supply sysfs; live-only, gated on the optional libsystemd dependency (unarmed without it — reported, not silent). | supported (`pmset_log`) — `pmset -g log` retrospective replay, the only leg with real history, bounded by `power_lookback_seconds` (default 7 days; `0` = forward-only). **On by default.** |
| **removable** | supported (`wevtapi`) — OS event log, so this leg has real retained history bounded by `removable_lookback_seconds`. | supported (`udev_netlink`) — udev netlink subscription; live-only, no history. | supported (`diskarbitration`) — DiskArbitration attach/detach callbacks plus a `getfsstat` baseline; live-only, no history API. **On by default.** |
| **software** | supported (`registry`), **opt-in (off by default)** — diffs the registry Uninstall keys on the `echo.software` tick: HKLM 64-bit + WOW6432Node 32-bit (**machine scope only, no user identity / no PII**). `SystemComponent` entries (canonically a `REG_DWORD` set to a non-zero value) are excluded — system components and OS patches are not reported as installed software; names, versions, and publisher only. First run seeds the baseline silently. | planned (`dpkg_rpm`) — dpkg/rpm/pacman diff. Records nothing until wired. | planned (`pkgutil`) — `system_profiler` + pkgutil diff. Records nothing until wired. |
| **arp** | supported (`iphlpapi`), **opt-in (off by default)** — `GetIpNetTable2(AF_UNSPEC)`: ARP + IPv6 neighbour cache; full interface/IP/MAC/entry_type (ADR-3016). | supported (`procfs`), **opt-in (off by default)** — `/proc/net/arp`: IP/MAC/interface, `entry_type` (static/dynamic/incomplete/other) mapped from the Flags column. Capped at 2048 live entries. | constrained (`route_sysctl`), **opt-in (off by default)** — reuses the shared `NET_RT_FLAGS`/`RTF_LLINFO` routing-socket dump; MAC available, `entry_type` always `unknown` (this source distinguishes neither static/permanent nor dynamic/stale/probe entries), no interface field. Capped at 2048 live entries. |
| **dns** | supported (`dnsapi`), **opt-in (off by default)** — `DnsGetCacheDataTable` + cache-only `DnsQuery_W`: name/record_type/data/TTL (ADR-3016). Device-level resolver-cache state; **no per-process attribution**. | planned (`systemd-resolved`) — resolve1 D-Bus / `/etc/hosts` fallback (constrained). Records nothing until wired. | planned (`dscacheutil`) — subprocess; TTL unavailable (`ttl_remaining_s = -1`, constrained). Records nothing until wired. |
| **netqual** *(opt-in)* | constrained (`estats`) — TCP ESTATS (`GetPerTcpConnectionEStats`) per ESTABLISHED connection (ADR-3017). **Requires an elevated agent**: enabling per-connection stats is admin-only, so a non-elevated agent records nothing and `echo.status` reports `netqual_capture_method=none`. RTT is **ms-resolution** (sub-ms LAN RTTs read 0); `retrans`/`segs_out` count **since stats-enable**, not connection start; `lost`/`ca_state` are delta-derived approximations of the Linux gauges. The per-boot `$NetQual_Boot` baseline (since-boot OS counters) is captured non-elevated. | supported (`inetdiag`) — netlink `SOCK_DIAG`/`INET_DIAG` `TCP_INFO`, joined to the owning process by 4-tuple. | constrained (`nstat`) — per-socket `tcp_connection_info` read from the private `com.apple.network.statistics` kernel control (no framework, no entitlement). **Requires root for system-wide flow visibility**: an unprivileged agent sees only its own process's flows, so it records nothing and `echo.status` reports `netqual_capture_method=none` (mirrors the Windows admin-only posture). RTT is **already microsecond-resolution** (no `*1000` conversion needed, unlike Windows ms). `lost` is a **per-tick delta**, like Windows — nstat exposes cumulative `rxretransmit`/`txretransmit`, not an instantaneous loss gauge. `retrans`/`segs_out` are cumulative-since-flow-open context. The struct layout is private/version-unstable; a runtime self-check falls back to `capture_method=none` on mismatch rather than emit wrong values (`docs/darwin-compat.md`). Behavior pending validation on real hardware. |
| **netconn** *(opt-in)* | supported (`wevtapi`) — `EvtQuery` over the OS-retained NetworkProfile / NCSI / WLAN-AutoConfig operational channels (ADR-3017): network connect/disconnect, internet-capability changes, Wi-Fi connect/fail/disconnect + reason codes. The first read **backfills history from before Echo (or the agent) existed** — reach is bounded by `netconn_lookback_seconds` (default 7 days; 0 disables retrospective reads). **Only closed enum tokens + numeric reason codes are stored — no SSID, BSSID, profile name, interface GUID, or MAC.** A missing channel (Server SKU without WLAN) or an ACL-denied channel is skipped (warned once). | planned (`journald`) — NetworkManager/systemd-networkd transitions. Records nothing until wired. | planned (`oslog`) — configd/Wi-Fi subsystem transitions. Records nothing until wired. |
| **mapdrive** | supported (`wnet`/`netapi32`/`registry`), **opt-in (off by default)** — both directions (§3.8). Outbound live `WNetEnumResourceW`; outbound history registry `Network`/MRU/`MountPoints2` across offline profiles — reads each logged-out profile's registry hive, mounting it offline via the same ladder `registry.get_user_value` uses (#2771), capped at 512 profiles like every other consumer of that ladder (a host with more loses outbound history for the profiles past the cap, logged once, not per profile). This is part of the **historical backfill** (§3.8, `mapdrive_enabled` row below) — its first pass runs once, at init, gated by a durable `mapdrive_backfill_done` key; enabling mapdrive means one pass over every logged-out profile's `NTUSER.DAT` on the first agent (re)start after enabling. Each offline mount is behind the shared default hive-file guard (related issue #5291): a profile whose hive the first pass could not read (not_found included) is retried individually afterwards — bounded, 24 hours apart, up to 7 attempts in total — until it resolves or is abandoned, so this is not a pure one-shot, ongoing-background-job-free source once a host has any unreadable profile. Inbound live `NetSessionEnum` (needs local-admin/Server-Operator, degrades to empty); inbound history Security log 4624 network logons. | constrained (`procfs`) — outbound live `/proc/mounts` (no username) + history `/etc/fstab` (ts=0); inbound `smbstatus` + `/var/log/samba` connect logs, both requiring Samba (empty otherwise). | constrained (`getfsstat`) — outbound live only: `getfsstat(2)` mount table filtered to `{nfs, smbfs, cifs, afpfs, webdav}`; the username **column** is always blank (getfsstat exposes no separate credential field), but a credentialed SMB mount source (e.g. `//alice@host/share`) is stored verbatim in `remote_path`, so the account name can still be recovered from there even though the username column is empty — unlike Linux, whose `/proc/mounts` device string never carries a username. No inbound (no `smbutil` integration) and no history (`getfsstat` exposes only the current mount table). |

Status values:

- **supported** — fully wired and exercised in CI.
- **constrained** — works but with a documented limitation.
- **planned** — not yet implemented; `network_capture_method` accepts the value so you can pre-stage configuration.
- **unsupported** — platform cannot supply the data at all (e.g., `service` on a kernel without a service manager).

To get the matrix at runtime (returns one `row|...` line per source/OS pair):

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "compatibility"
}
```

## Security: command-line redaction

Echo automatically redacts sensitive command-line arguments before storing process events. Any command line matching a redaction pattern has its `cmdline` field replaced with `[REDACTED by Echo]`. Redaction applies to command lines only. The `registry` source masks two credential value names instead, `DefaultPassword` and `AltDefaultPassword`, as `[REDACTED by Echo]` with no size or hash; every other registry value is stored as read (see *Registry tables* under Key columns).

**The process baseline holds no command line.** The state row the process poll diffs against (`echo_state`, readable through `echo.sql`) keeps only each process's pid, parent pid, name and user. A row written by an earlier build, which also held command lines, is rewritten without them when the agent starts. The roll-up tiers hold no command line, so which processes are reported as started or stopped, and the stored rows, are unchanged.

> **Windows + macOS (stream) scope.** On Windows the process source is the ETW Kernel-Process feeder; on macOS with the Endpoint Security stream active it is likewise names-only — both capture **image names only, never a command line**. The `cmdline` column is therefore empty for those process rows, and these redaction patterns have **no effect on them** (there is nothing to redact). They still apply to **per-app perf** rows (`procperf`, matched against the image *name*) on all platforms and to **Linux** process command lines (always poll-captured). On Linux, procperf redaction is **best-effort against the kernel's 15-byte comm** — reliable only for a pattern whose sensitive substring is a ≤15-byte, prefix-aligned slice of the comm; a token past byte 15 is truncated away and cannot be matched, and a Windows-style core like `outlook.exe` does not match the extension-less comm `outlook` (see the procperf row in the OS compatibility matrix for the full rules and the over-suppression caveat). Patterns are matched in the **stored, sanitized** spelling: `|` and control bytes are stored as `_` and `\`/newline as `\\`/`\n`, and the operator's pattern is put through that same transform before matching, so `*evil|app*` correctly redacts a process that named itself `evil|app`. Redaction is a **`cmdline` + per-app-perf control only**: it never applies to the process source's `name` column or to netqual owner-process names — an app redacted out of `$ProcPerf_*`/`app_perf` still appears by name in `$Process_Hourly` (and `$NetQual_Hourly` if enabled), on every OS. **macOS is names-only on both paths** (ES stream and sysctl poll), so these patterns have nothing to redact there either. If your threat model depends on never storing command-line secrets on Windows/macOS, both the streaming feeder and the macOS poll guarantee that structurally.

Default redaction patterns:

```json
["*password*", "*secret*", "*token*", "*api_key*", "*credential*"]
```

Patterns use case-insensitive substring matching. Leading and trailing `*` are **optional** — they are stripped before matching, so the effective match is always a bare substring (`*password*`, `password*`, and `password` all match any command line containing "password" in any case). Interior `?` and `[abc]` are treated as literals, not glob metacharacters.

**The built-in default patterns always apply and cannot be disabled.** `configure` lets you **add** patterns, but the baseline set (`password`, `secret`, `token`, `api_key`, `credential`) is enforced on every collect path regardless of what is stored. If `redaction_patterns` is set to an array whose elements are all invalid (over-long, non-string) or to `[]`, the built-in defaults are silently restored as the active list rather than leaving redaction disabled — so a corrupt, tampered, or empty config can never cause secrets to be written in plaintext.

To customize:

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "configure",
  "parameters": {
    "redaction_patterns": "[\"*password*\",\"*secret*\",\"*token*\",\"*private_key*\"]"
  }
}
```

## Checking Echo status

The `status` action returns database health information:

```
storage_state|ok
db_health|ok|0
config|schema_version|10
config|warehouse_tables_ok|true
record_count|15234
oldest_timestamp|1710950000
newest_timestamp|1711050423
db_size_bytes|2097152
db_budget_bytes|262144000
budget_over_bytes|0
budget_evicted_hourly_rows_total|0
db_auto_vacuum|incremental
module_dedup_overflow_total|0
tcp_closing_dedup_overflow_total|0
config|process_enabled|true
config|process_paused_at|0
config|process_rows|18402
config|process_oldest_ts|1710950000
config|tcp_enabled|true
config|tcp_paused_at|0
config|tcp_rows|4193
config|tcp_oldest_ts|1710955000
config|service_enabled|true
config|service_paused_at|0
config|service_rows|812
config|service_oldest_ts|1710901000
config|user_enabled|true
config|user_paused_at|0
config|user_rows|97
config|user_oldest_ts|1710900100
config|module_enabled|true
config|module_paused_at|0
config|module_rows|0
config|module_oldest_ts|0
config|software_enabled|true
config|software_paused_at|0
config|software_rows|0
config|software_oldest_ts|0
config|arp_enabled|true
config|arp_paused_at|0
config|arp_rows|0
config|arp_oldest_ts|0
config|dns_enabled|true
config|dns_paused_at|0
config|dns_rows|0
config|dns_oldest_ts|0
retention_guard_declines_total|0
retention_guard_failures_total|0
config|network_capture_method|polling
config|network_capture_method_effective|polling
config|software_interval_seconds|3600
config|software_last_run_ts|1711050000
config|perf_capture_method|procfs
config|procperf_procs_seen|412
config|process_last_status|events_recorded
config|process_consecutive_failures|0
config|process_last_status_at|1711050400
config|tcp_last_status|events_recorded
config|tcp_consecutive_failures|0
config|tcp_last_status_at|1711050400
```

(The sample is abbreviated: `<source>_last_status`, `<source>_consecutive_failures`
and `<source>_last_status_at` appear once per capture source, in registry order.)

**Byte budget.** `db_size_bytes` is the used database pages plus the write-ahead log, the figure `db_budget_bytes` is compared with; it is not the file's size on disk. `db_budget_bytes|<n>` is the configured cap, and `unknown` when the setting could not be read (that pass is skipped and retried). `budget_over_bytes|<n>` is how far used pages plus the log sit above the budget when `status` runs (0 within budget); it is measured then, not cached from the last pass, and reads `unknown` when the size or the setting cannot be read. `budget_evicted_hourly_rows_total` counts the rows the budget has removed over the life of the database. There is no raw tier to evict, so `status` carries no raw-row eviction counter. `db_auto_vacuum` is `incremental`, `none` or `deferred`. All four are explained under [The database byte budget](#the-database-byte-budget). `module_dedup_overflow_total` and `tcp_closing_dedup_overflow_total` count how often the hourly de-duplication sets filled and were cleared (see [Raw capture row volume](#raw-capture-row-volume)).

**Internal errors.** An exception inside any action ends the reply with a fixed `error|internal` line and exit code 1; the cause is in the agent log. The line can follow lines already written, so a consumer must not assume `error|` is first on that path.

**Database health (`db_health`).** `db_health|ok|<epoch>` reports the epoch of
the last echo.db quarantine ever recorded on the device (`0` = never);
`db_health|quarantined|<epoch>` is reported only by the agent process whose
startup quarantined a corrupt database (see "Corrupt-database quarantine" below).
The fact is persisted in `echo_config` (`db_health_last_quarantine_epoch` /
`db_health_last_quarantine_file`, basename only) once the quarantine completed and
the fresh database opened, so it then survives restarts. When the corrupt file
could not be moved aside, or was kept under its `.corrupt-<epoch>` name because
`echo.db` was replaced after the claim (see "Corrupt-database quarantine" below),
the open fails before that write and nothing is persisted: the fact is then in
the agent log and the kept file only, and the next start judges the file at
`echo.db` afresh.

**Store shape (`config|schema_version`, `config|warehouse_tables_ok`).** Both lines are always present after `db_health`. `config|schema_version|<N>` is the store's schema version. `config|warehouse_tables_ok|false` means the database opened but the agent could not create every warehouse table, so collectors and roll-ups that need the missing ones fail on every pass. The create runs as one batch at every open and fails as a whole. The usual causes are an existing table that lacks a column one of its indexes needs, a name already taken by another object, a database that was busy (locked by another process) at open, or a full disk; an existing table that merely has different columns does not fail the create and is not reported here. The store is otherwise usable, so this is the line to alert on rather than a failed `status`. **What to do:** read the agent log, which carries the SQLite error at `error` level (`EchoDatabase::create_warehouse_tables failed: ...`), clear the cause (free disk space, stop whatever holds the file) and restart the agent: the create is retried only at the next open, and the value does not change while the agent runs. If it is still `false` after a restart, the file itself holds the conflicting table or index. Only then, as a last resort, stop the agent and move `echo.db` (with its `-wal` and `-shm` files) aside so that a fresh store is created; the fresh store starts with no history, and the rows in the moved file are no longer served by the agent.

**Per-source health.** `<source>_last_status` is the terminal outcome token of
the source's most recent collection (`never_ran` until it has run in this agent
process), `<source>_consecutive_failures` counts back-to-back failures, and
`<source>_last_status_at` is the epoch of that outcome (`0` if never). The failure
tokens are `capture_incomplete`, `counters_unavailable`, `cursor_lost`,
`state_unreadable`, `insert_failed` and `state_save_failed`. `state_unreadable` means
the `<source>_enabled` flag (or, for `software`, the stored baseline) could not be
read; the tick is skipped and counted as a failure. Every other token
(including `source_disabled`, `unsupported_platform` and baseline resets) resets
the streak. The ledger is **process memory only**: an agent restart resets every
source to `never_ran` / `0`, which is not a recovery. When one source hits a fatal
early return in a tick, the sources after it do not run that tick, so read
`<source>_last_status_at` to spot a source that is frozen by an upstream failure
rather than healthy. `perf_capture_method` is the registry capture method for the
running OS (`procfs` on Linux, `ntcounters` on Windows, `none` where there is no
perf collector), and `procperf_procs_seen` is the process count in the last valid
per-process counter snapshot.

**A cursor source in backoff.** When a cursor source (`power`, `removable`,
`registry`) fails a tick, it is not retried on every tick: the next attempt is
one tick later after the first failure, then 2, 4 and 8 ticks later, and every
12 ticks (one hour at the default 300 s `slow_interval`) from then on. On a tick
where it is not attempted, it writes `echo|collect_<source>|0|retry_backoff` to the
collect output, and `status` adds `config|<source>_next_retry_at|<epoch>` after
the source's three health lines for as long as the backoff lasts. A skipped tick
is not an attempt: `<source>_last_status`, `<source>_last_status_at` and
`<source>_consecutive_failures` keep describing the last real attempt, so the
failure count rises only when the source is actually tried. The first tick that
completes ends the backoff and the line disappears (a tick that returns
`cursor_lost` counts as completing). Disabling or re-enabling the source, or
restarting the agent, also ends it. Running `collect_slow` or `snapshot` by hand
does not force a retry: a backed-off source is skipped there too, and `snapshot`
reports it among its skipped sources (a partial result) until
`<source>_next_retry_at`. Power and removable re-read from an unchanged cursor,
so a backed-off source is normally only late, by at most one backoff interval.
Two limits apply while it waits: subscription events are held in a queue of
4,096 that drops its oldest entry when full, and an OS log can wrap past the
stored cursor. Either is counted and recorded as a `capture_gap` row on the next
tick that completes, never dropped silently.

**Write failures.** Snapshot-diff sources (`process`, `tcp`, `service`, `user`,
`software`, `arp`, `dns`, `mapdrive`) commit a tick's events and their baseline in
one transaction, so a failed save can never leave events durable against a stale
baseline. When a tick that had events fails, the collector emits
`error|<source> insert failed`; when only a baseline-only save fails (no events
in the diff, the process fallback seed) it emits
`error|<source> state_save_failed`; the software cold-start seed reports on the
software collector's own line, `echo|collect_software|0|state_save_failed`. Either way nothing was persisted and the
next tick re-derives the same delta. `arp`, `dns` and `mapdrive` are non-fatal:
they emit no `error|` line and record the token in the ledger instead.

A block is emitted for every capture source. Every source reports
`<source>_enabled|true` on a fresh agent — including `module`, `software` (both
shown above), `procperf`, `netqual`, `netconn`, `arp`, `dns`, and `mapdrive`; a
source reads `false` only after an operator disables it via `configure` (see the
configuration table above). `netqual_capture_method` reports the per-connection quality
mechanism actually in effect — `inetdiag` (Linux), `estats` (Windows once the
elevation gate has latched active), `estats_pending` (Windows, netqual enabled
but the first collect tick has not yet tested elevation — or netqual is off), or
`none` (Windows non-elevated after the access-denied latch, macOS) — so "enabled
but the agent can't collect" is distinguishable from "off", and a non-elevated
agent never briefly advertises `estats` before flipping to `none`.
`module_rows` stays `0` until a collector for the
host's OS ships; likewise `dns` is **Windows-only today** (planned on
Linux/macOS), so on a Linux or macOS agent `dns_enabled|true` still reports
`dns_rows|0`. `arp` is wired on every OS (Linux via `/proc/net/arp`; macOS
constrained via the `NET_RT_FLAGS` sysctl route dump — `entry_type` always
`unknown` there), so `arp_enabled|true` reports real rows there — run the
`compatibility` action to distinguish a supported-but-empty source from a
planned-but-unimplemented one.
`<source>_rows` counts the rows of the source's finest tier (its hourly tier; `usage_daily` for `usage`), and `<source>_oldest_ts` is the start of that tier's oldest bucket, not an event's own time. For `usage`, `usage_rows` is the `usage_daily` row count and `usage_oldest_ts` the oldest day, not the number of open runs in `usage_live`. `netqual_boot_rows` counts the per-boot baseline table. When the storage is offline the reply leads with `error|` and then `storage_state|offline`. The line always carries the reason as a third field: `storage_state|offline|free_space` (the migration was refused for lack of free space), `storage_state|offline|migration_failed` (the v10 roll-up step, or an earlier step, failed or ran out of time), `storage_state|offline|open_failed` (any other failure met on a later retry) or `storage_state|offline|rollback_wedged` (the database opened, then was closed at run time after a rollback failed). The first three are an open that failed: the `error|` line says the open is retried automatically, 1, 5 and 15 minutes after the first failure and then hourly, so no restart is needed once the cause is cleared (the exception is a collection start that fails after a late open: nothing more is retried and the line asks for an agent restart). `rollback_wedged` is never retried: the line asks for an agent restart; see [Upgrading an existing database](#upgrading-an-existing-database).
`software_last_run_ts` is the wall-clock of the last `collect_software` tick (`0`
if it has not run yet); it is the heartbeat that distinguishes "healthy but no
software changed" (where `software_rows` stays low) from "the hourly trigger
never fired".

A `<source>_enabled` value can also read `errored` — automation that scrapes
this output should match three values, not two:

```
config|process_enabled|errored
```

`errored` means the stored value is not the literal `true`/`false` the agent
ever writes (corruption or tampering); the source is fail-closed until it is
re-`configure`d. Collection stops, and the rows of a source that was not paused age out under normal retention while paused ones are kept. See the tri-state description below.

`retention_guard_declines_total` counts retention passes this agent declined
(see [The retention clock guard](#the-retention-clock-guard) for the four
triggers and which of them are benign), and
`retention_guard_failures_total` counts failures: a table that
could not be retained at all -- whether the probes could not be read or the
delete itself failed -- and the three conditions that are not tables,
`__clock_state__`, `__implausible_stored__` and `__implausible_now__`, described
below (see "The retention clock guard" below). Both
are always emitted. **Read them together**: a zero declines total only means the
clock is behaving if the failures total is also zero -- a table whose probes fail
every pass has silently stopped being retained, and would otherwise report as
healthy. When either is non-zero, one extra line per affected warehouse table
names the table and its own count:

```
retention_guard|process_hourly|3
retention_guard|tcp_hourly|3
retention_guard_failed|module_hourly|2
retention_guard_failed|__clock_state__|1
retention_guard_declines_total|6
retention_guard_failures_total|2
```

Only tables with a non-zero count appear, so a healthy agent emits just the two
totals. `__clock_state__` is not a table: it reports that the agent could not
persist its own clock reading, which leaves the guard without a comparison point
after the next restart. `__budget__` is not a table either: the byte-budget pass was skipped because the retention clock guard refused this pass's clock (it is counted in neither total, because the decline or failure that caused it is already counted). `__implausible_stored__` is not a table either: the stored comparison point was unparseable, negative or ahead of the clock. It is counted once per pass in which that was found, whether or not any table had rows to remove, and that pass also skips the byte-budget pass (so `retention_guard|__budget__` rises with it). The pass then writes the current reading over the bad one, so a single count heals itself and needs no action; a clock that was legitimately set back produces exactly one. A count that rises on every pass means the bad reading keeps coming back: either something keeps rewriting the `retention_guard_last_pass` row in `echo_config`, or the write of the new reading is failing, in which case `__clock_state__` rises with it and the store is read-only or full (check the disk and the file's permissions). The byte budget stays skipped for as long as it recurs. `__implausible_now__` is also not a table: it reports
that the clock reading **handed to a pass** (not the stored comparison point)
was too far ahead to trust, so the whole pass declined before touching any
table -- see "The retention clock guard" below. The per-table counters are in-memory and reset when the agent restarts
(the clock reading they compare against is persisted, so restarting does not
blind the guard). Scrape this across the fleet to find endpoints whose clocks
need attention -- the agent has no `/metrics` endpoint, so this action is the
fleet-readable signal. The retention-guard counters are **not yet fleet-aggregated**: there is no shipped
instruction or heartbeat tag that rolls these up server-side; surfacing them via
the agent heartbeat is a tracked follow-up. (echo.db corruption, by contrast, is fleet-visible: see "Corrupt-database quarantine" below.)

The four `<source>_*` blocks are emitted per capture source. `<source>_enabled` is one of three values: `true` (collector active), `false` (disabled via `configure`), or `errored`. `errored` means the stored value is not a recognised boolean — `configure` only ever writes `true`/`false`, so an `errored` value indicates the agent's `echo.db` was tampered with or was corrupt and re-initialised (see "Corrupt-database quarantine" below). While an `errored` value persists the agent applies a **fail-closed policy**: the affected source stops collecting (it is treated as `false`, not enabled) and retention applies the normal ceiling to a source that was never paused, so a flag that stays bad cannot hold its rows for ever. Rows of a source that was paused when its value went bad (`<source>_paused_at` above 0, or unreadable or malformed) are preserved, and so are those of a source an operator paused with `false`. The agent logs a warning on each maintenance pass while a source stays errored and unpaused. The source stays paused until you re-issue an explicit `configure` for it on that device to clear the value. `<source>_paused_at` is `0` when the source has never been disabled and the wall-clock UTC seconds when it was last transitioned `enabled → disabled`. The reverse transition resets it to `0` — and this includes recovery from `errored`: issuing `configure <source>_enabled=true` on a source whose stored value is `errored` clears `paused_at` to `0` in the same transition, so a recovered source never reports `enabled=true` alongside a stale paused timestamp. `<source>_rows` and `<source>_oldest_ts` are the row count and the oldest bucket start of the source's finest tier at the moment of the status call. Agents older than v0.12.0 do not emit the per-source `paused_at` / `live_rows` / `oldest_ts` lines. In the retention-paused list the dashboard renders a "schema older than server" badge for such an agent's disabled source (and sorts it as the oldest, at the top of the list) rather than hiding it behind a bare `—`; elsewhere a missing `live_rows` / `oldest_ts` still renders `—`.

### Corrupt-database quarantine

When an agent's `echo.db` fails its `PRAGMA integrity_check` at startup, the agent quarantines the corrupt file rather than trusting it: the database and its `-wal`/`-shm`/`-journal` sidecars are renamed aside to `echo.db.corrupt-<epoch>` (etc.) in the same directory, a fresh empty database is initialised in its place, and the agent logs `echo.db.corruption_detected`. `echo.db.corruption_detected` is an agent-local log line (`spdlog`, error level); the quarantine itself reaches the server as an `echo.db.corruption_quarantined` audit row via the heartbeat — see "Fleet visibility" below. Consequences an operator should know:

- **All Echo history on that device is reset** — the new database is empty; prior events live only in the `.corrupt-<epoch>` sidecar.
- **Per-source enable/disable state is reset to defaults** — a source previously paused for forensic preservation is collecting again. After the agent recovers, re-issue any required `configure` toggles, and `status` may briefly show `errored` for a source whose value could not be read.
- **The newest three quarantined files are kept** (a stray `.partial-` file left by a crashed copy is not counted and not pruned). Recover data from `echo.db.corrupt-<epoch>` before the new database's retention overwrites the device's storage budget — e.g. `sqlite3 echo.db.corrupt-<epoch> ".recover" | sqlite3 recovered.db`, or open it read-only with any SQLite tool — then remove the sidecar manually once recovered. Repeated corruption produces multiple timestamped quarantine files, but only the newest three groups (the file and its `-wal`/`-shm`/`-journal` sidecars) are kept: each new quarantine deletes the older ones, so a recurring storage fault cannot fill the volume, and the group just made is never removed. A deleted copy cannot be recovered by the agent, so an operator who must retain corruption evidence copies it off the device before the next quarantine. Deletion is best effort: a file that cannot be removed (for example one another process holds open) is logged and left, the rest of its group is still removed, and it is tried again at the next quarantine, so it can outlive its group until then. Only names of the exact form `echo.db.corrupt-<epoch>[-<n>]` (and its sidecars) are touched.

**Fleet visibility.** A quarantine is reported off-device: the echo plugin
publishes `heartbeat.db_corruption_total` (cumulative per agent, monotonic in the
common case; it restarts at 1 if the agent's KV store is reset) and `heartbeat.db_quarantine_last` (`<epoch>:<file>`) in its plugin
storage, which the
agent forwards on every heartbeat as `yuzu.plugin.echo.db_corruption_total` /
`yuzu.plugin.echo.db_quarantine_last`. The server exposes
`yuzu_fleet_echo_db_corruption_agents` (agents that have ever quarantined: a
population, which rises when an agent with an old quarantine reconnects) and
`yuzu_server_echo_db_quarantines_total` (new quarantines: one per audit row
written; the `YuzuEchoDbCorruptionDetected` alert watches its increase over an
hour, and any increase fires, a starting default not sized from fleet data) — see
the metrics reference — and writes a
`echo.db.corruption_quarantined` audit row per (agent, quarantine identity),
deduplicated against the audit store and bounded to one row per agent per 10
minutes per server process (intermediate quarantines inside that window collapse
to the newest identity; another HA node can add a second row for the same
identity; once the per-process table of 65,536 agents is full the limit is best
effort, and an agent inside its window can be forgotten early and get a second
row sooner) — see the audit-log reference. Devices are not queued behind one
another, but at most 4 are admitted at a time: each holds one connection of the
shared PostgreSQL pool (default 16) for its lookup and write, so a quarantine
that hits many devices at once writes the rows over successive heartbeats while
the audit store is healthy, not all on the first. A report is deferred to a later
heartbeat if the same device's lookup is already in flight, if 4 devices are
already in flight, or if it arrives inside the server-wide 60 s back-off that
follows a failed lookup (including one that throws) or failed write. The one
exception is a device the server already remembers as failing: the first failure
by a device it does not remember opens the back-off for every device and the
server remembers that device, and a later failure by a remembered device makes
only that device wait 60 s from its failure. So a device whose own lookup or
write fails every time pauses the others once, not on every retry. The server
remembers up to 16 failing devices, each until its own lookup finds the row or its
write succeeds, with no time limit. With more than 16 devices failing and none
succeeding it forgets the one whose wait ends earliest, and a forgotten device's
next failure opens the back-off again, so other devices' rows are delayed, not
lost. While the audit store itself is failing, each remembered device tries at
most once per 60 s. The back-off is dated from the failure and a later failure never
shortens it; there is no separate probe, so when it ends, up to 4 devices look up
at once and the first failure by a device that is not remembered re-opens it. Each
failure is counted in `yuzu_server_echo_corruption_audit_degraded_total{reason}`
and logged. A plugin that
failed to initialise (including Echo when the corrupt file cannot be moved
aside) is reported in the `yuzu.plugins_failed` heartbeat tag and `yuzu_fleet_plugin_init_failed{plugin}`,
which distinguishes "failed to load" from "not installed". An Echo that loads
*offline* at open (`free_space`, `migration_failed` or `open_failed`; see
[Upgrading an existing database](#upgrading-an-existing-database)) did load, so it
is not counted there: it retries by itself, and it is visible as the
`yuzu.plugin.echo.storage_offline` heartbeat tag, the
`yuzu_fleet_echo_storage_offline{reason}` gauge and the `YuzuEchoStorageOffline`
alert. A database closed at run time after a rollback failed is reported the same
way with reason `rollback_wedged`; it is not retried, and only an agent restart
recovers it. The plugin keeps its
count in a private storage record; if that record is present but unreadable the
plugin logs `ECHO: db_health.ledger unreadable; not overwriting` and stops updating
the two heartbeat keys rather than resetting the count — `status` still reports
`db_health`, and the agent log carries the warning on every collect_slow tick. If
instead the record write itself fails persistently (as opposed to a read of it),
there is currently no fleet-visible signal beyond that same local warning — a
device stuck this way is silently excluded from `yuzu_fleet_echo_db_corruption_agents`
until the fault clears; tracked as a follow-up. The count is not monotonic in one
further edge case: a *transient* fault on the read that decides whether a prior
record exists (rather than the read above) is indistinguishable in-plugin from
"no prior record," so a faulted read followed by a successful write on a later
tick restarts the count at 1 for that device rather than resuming it — the fleet
gauge counts affected agents, not events, so this narrows to a small undercount
rather than a lost signal; tracked as #5037.

Two things worth knowing about the timing of this signal. **A mass event** (many
devices quarantining near-simultaneously, e.g. a bad storage-driver rollout) updates
the fleet gauge in real time, and each device's audit row lands as its heartbeat
is ingested while the audit store is healthy. The trail can still lag the gauge
during the server-wide 60 s back-off that follows a failed lookup or write, and
by up to the 10-minute per-device limit for a device whose quarantine identity
keeps rotating — don't read row latency as gauge inaccuracy. **A device already quarantined
before this fleet-visibility mechanism shipped** has no durable epoch/basename
recorded yet, so it produces no fleet signal until its *next* corruption event —
there is no backfill of pre-existing quarantines.

If `echo.db` is corrupt **and** cannot be moved aside (read-only mount, locked file, permissions, or a data directory on a filesystem without hard links), the agent fails closed — it refuses to load Echo rather than silently trusting the corrupt database — and logs `echo.db failed integrity_check and could not be quarantined (corrupt and unmovable)` after a line naming the cause. Other agent plugins continue running; only Echo is unavailable on that device until the underlying fault is cleared and the agent restarted. On Linux and macOS the move is bound to the file the agent opened for the check (its identity is read at the name right after the open, before the check runs): a link swapped in at `echo.db`, or a different file placed there, between that read and the last re-check before the move is left where it is, nothing is moved or re-secured through it, and the open fails closed the same way (the log then says the name is not, or no longer holds, the file that was judged); if the name was replaced only after the claim was taken, the judged main file stays under its `.corrupt-<epoch>` name while its `-wal`, `-shm` and `-journal` files are left where they were found, at the live names (the next open may remove them, as SQLite deletes a WAL beside an empty database, or replay them into the file then at the name; nothing is copied and nothing is quarantined a second time), the file now at `echo.db` is left in place and the open still fails closed; the next start judges that file. That identity check narrows the window to two instants: between the open and that read, and between the last re-check and the drop of the original name (the original is dropped by name, as POSIX has no unlink-if-same-inode, so a file placed there in that instant is unlinked and the move completes; two agent processes on one data directory are unsupported, and this is a recorded residual of the shared quarantine routine), and two planted-link cases the routine also records: a hard link already at the name is judged as its target, and a name in the quarantine set swapped for a hard link has that file's mode tightened. A link swapped in at a sidecar name (`echo.db-wal`, `-shm` or `-journal`) is carried into the quarantine set as the link itself when it can be renamed, never resolved, copied through or re-secured through, and its target is untouched; one that cannot be renamed is removed and not kept, because the copy fallback never copies through a link. On Windows the agent reads no such identity: the move is bound only by the no-follow regular-file checks (a database the agent has open cannot lose its name there, because SQLite holds it without delete sharing; not yet verified on a Windows host). Each of these refusals, and the busy, unreadable and link refusals below, counts the device in the `yuzu.plugins_failed` heartbeat tag and `yuzu_fleet_plugin_init_failed{plugin="echo"}` on the server; the cause is in the agent log only. On Windows, a quarantine interrupted between linking the file under its `.corrupt-<epoch>` name and removing the original leaves the file under two names and the next open refuses it as hard-linked; remove the `echo.db.corrupt-<epoch>` name (never `echo.db`: its `-wal` would be lost) and restart; the next start quarantines it again (the full remedy is in `docs/user-manual/upgrading.md`). On Linux and macOS no action is needed for that interrupted state: the next start opens the file at `echo.db` normally, judges it again and quarantines it under the next free name (`echo.db.corrupt-<epoch>-1`), the earlier `echo.db.corrupt-<epoch>` name remaining a second name for the same file. The quarantine never overwrites an earlier one: the name is claimed with a hard link, which every supported data directory (NTFS, ReFS, ext4, xfs, APFS) provides, and a `-wal`, `-shm` or `-journal` file that cannot be renamed is copied into the quarantine set before the original is removed. If the quarantine name for a sidecar is already taken by another file, that sidecar is not kept and the agent log says so. A copy that fails part-way (a full volume) is removed from the quarantine set and the log says so; if the log instead says `the partial copy could not be removed from <path>`, the file at that path (a `<name>.partial-<pid>-<n>` file beside the quarantine set) is an incomplete copy, not the sidecar: delete it by hand. If it says `the complete copy was kept as <path>`, that file is the whole sidecar under a temporary name (the directory had no room to give it its quarantine name): keep it and recover from it. A `.partial-<pid>-<n>` file that no log line names is usually an unfinished copy left by a process that died; it is never counted or pruned. Before deleting one, check that the quarantine set already holds a sidecar of the same kind (`-wal`, `-shm` or `-journal`) for that `echo.db.corrupt-<epoch>`: if it does not, the file may be the only copy of that sidecar (a copy kept after its log line has rotated away), so keep it.

**A busy database is not a corrupt one.** If another connection holds `echo.db` for longer than the five-second busy timeout when the integrity check runs, the agent does not quarantine it: moving a healthy file away from its holder would reset the device's history and per-source pause state for no reason. Echo refuses to load with `echo.db is busy ... not quarantined and not opened`, and the next agent start retries; each start waits the five seconds before refusing. If it persists, find the process holding `echo.db` (a previous agent instance that has not exited, a backup tool or a security scanner: `lsof <data-dir>/echo.db` on Linux and macOS, Resource Monitor or Sysinternals Handle on Windows), stop it or exclude the data directory from it, and restart the agent.

**Only an explicit integrity failure quarantines.** A non-`ok` integrity result, `SQLITE_CORRUPT` and `SQLITE_NOTADB` move the file aside. Any other failure to read it (an I/O error, `SQLITE_CANTOPEN`, a permission or read-only fault, a full disk, a persistent write-ahead-log protocol fault) says nothing about the file's health, and a quarantine would replace a healthy database with a fresh one that re-enables every source an operator had paused. Echo refuses to load with `echo.db could not be checked (sqlite rc N): not quarantined and not opened`, quarantines nothing, and the next agent start retries. On Linux and macOS the same refusal, worded `echo.db could not be checked (its identity could not be read after the open)`, applies when the agent cannot read the file's identity right after opening it. If it persists, the sqlite result code `N` in the log names the class of fault (10 is an I/O error, 14 cannot open, 13 a full disk, 8 a read-only file or directory, 3 a permission fault): check the disk, the free space, and that the agent's account owns and can write `echo.db`, its `-wal`, `-shm` and `-journal` files and the data directory (an agent whose service account changed since the files were created hits this on every start), then restart the agent. A database file the agent's account cannot open at all (for example one with no permissions) is refused earlier, by SQLite's own open, and the log reads `failed to open echo.db: unable to open database file` with no result code and no path; nothing is quarantined, the fix is the same ownership and permissions check, and the same text also appears when a link is swapped in at `echo.db` (next paragraph).

**A symbolic link or reparse point is refused.** If `echo.db`, `echo.db-wal`, `echo.db-shm` or `echo.db-journal` is a symbolic link (on Windows, also a junction or any other reparse point), the agent does not open, move or secure anything and Echo refuses to load with `is a symbolic link or reparse point`. Remove the link and restart the agent; the agent then creates a regular file. The check is by name and runs again before the reopen that follows a quarantine. On Linux and macOS the agent also opens the database with SQLite's no-follow option, so a link swapped in after the check is refused by SQLite itself, and the agent log then reads `failed to open echo.db: unable to open database file`. On Windows SQLite follows a reparse point, so a link swapped in between the check and the open is not caught. The state directory is not locked down by this check or by the installer beyond what `C:\ProgramData` grants by inheritance (see `docs/agent-privilege-model.md`), so the limits are these: a local user can only use a name that is free, because it holds no delete right over the four protected files; an entry found at a free name is examined and refused or replaced; a file symbolic link needs the create-symbolic-link privilege or Developer Mode, while a hard link needs neither and is caught only by that examination, so inside the window below it is not caught; and the free names nothing examines before SQLite opens them are the `-wal` and `-journal` files SQLite deletes and recreates on an empty database (a first start, and the start after a quarantine), which the agent re-secures afterwards. This has not yet been verified on a Windows host.

`network_capture_method` is the **configured** value (which may be a value pre-staged ahead of a forthcoming kernel-event collector, or a cross-OS platform API); `network_capture_method_effective` is the mechanism **actually collecting**, which is always `polling` today — no kernel-event collector is wired yet, so every configured value currently collects via polling. The two are reported side by side so `status` can never misrepresent the active capture mechanism to a forensic analyst.

### Process roll-ups stopped while usage is enabled

The process roll-ups and the app-usage fold commit in one transaction, so a persistent fault in the usage fold stops both: `process_rows` in `echo.status` does not move while `usage_enabled` is `true`, and the agent log repeats a usage error on every fast tick (for example `usage_generation read failed`).

An unreadable or malformed `usage_generation` is one cause. Echo fails closed on it: the usage lifecycle reads `baseline_pending` (`config|usage_lifecycle_state` in `echo.status`), a `usage_enabled` change is refused (it is reported as a failed transition, and the agent log line names `usage_generation`), and no baseline is stamped, so the open usage runs are kept. To recover, stop the agent and delete both generation rows (`DELETE FROM echo_config WHERE key IN ('usage_generation', 'usage_active_generation');`). With both rows gone, usage re-baselines on its first tick on every install, which forgets the open usage runs; coverage restarts from that moment. Deleting `usage_generation` alone is not enough: it reads as generation 0, which matches a stored active generation of 0, so usage would resume without a re-baseline.

If the read still fails after the delete, the fault is a damaged database page and not a bad row. Deleting rows does not repair that; follow [Corrupt-database quarantine](#corrupt-database-quarantine).

A fault elsewhere in the usage fold (a damaged `usage_live` page, for example) is the same symptom with a different log line. Unless `usage_generation` is the damaged row, setting `usage_enabled` to `false` stops the fold touching usage and lets the process roll-ups resume while the fault is repaired.

## Echo dashboard page

The Yuzu dashboard includes a dedicated Echo page at `/echo`, reachable from the **Echo** entry in the sidebar's **Posture** group (visible after authentication). The page is the central operator surface for Echo across the fleet. Phase 15.A delivers the retention-paused source list as the first frame; the process tree viewer and the capture sources frame sit below it. The capture sources frame locks the five core sources (process, tcp, service, user, perf), so pause or resume them with `configure`, and shows each as **paused** when the agent reports `<source>_enabled=false` and **always on** for any other reported value (an `errored` value still reads always on; the retention-paused list above flags it with its value-error badge). Ad-hoc Echo SQL is not on this page: it starts from **Result sets** (`/result-sets`), where **From Echo query** runs a SELECT on a scope and keeps the devices that answer, behind a confirm that shows the SQL.

### Retention-paused source list

The first frame surfaces every device × source pair where the collector has been disabled (`<source>_enabled=false`). Rows are sorted paused-longest-first so devices accumulating non-aging data the longest float to the top of the list.

**Columns:** device hostname, source pill, paused since (UTC), paused for (coarse age), hourly rows count, oldest hourly bucket. A paused source is never pruned, so its hourly rows keep their place until it is re-enabled or purged.

**Partial result banner (#4644).** The scan's response read is capped at 10,000 rows and 50 MiB of response payload. When either cap cuts it, the page shows a "Partial result" banner above the table, the header counts ("responded", "have all sources collecting normally") are marked as describing only the responses that were read, and, if no paused rows are in the part that was read, the empty state says the page cannot tell and that Refresh will not change it (the cut repeats), instead of "still in progress" or "running normally". Dropped responses read as agents that never answered, so the banner is NOT confirmation that every collector is running normally: narrow the scan to a smaller management group and scan again. A cut scan does not update the `yuzu_echo_retention_paused_devices` gauge (its partial row set would under-count), so the gauge keeps the last value from an uncut scan and can be stale. The same condition is `result_truncated_by_cap: true` in `GET /api/v1/echo/retention-paused` and the `list_echo_retention_paused` tool, which also set `store_degraded: true` for a cut scan so an older client sees an incomplete result.

**Row states.** Beyond a normal paused row (with a timestamp), the table surfaces two conditions and floats both to the top of the list so they aren't missed:

- **"schema older than server" badge** — the agent reported the source disabled but sent no `paused_at` timestamp, i.e. it is a pre-v0.12.0 agent that lacks the field. The row sorts as the oldest entry. **Action:** upgrade the agent so it records the transition time.
- **"value error" badge** — the agent reported a `<source>_enabled` value other than `true`/`false` (e.g. `errored`, or garbage from a corrupt or tampered `echo.db`); the reported value is shown. Previously such a source was silently omitted, hiding a paused/broken collector. **Action:** re-configure the source (`echo.configure <source>_enabled=true`) or inspect the agent's `echo.db`; if tampering is suspected, treat the device as potentially compromised.

**Workflow:**

1. Click **Scan fleet** to dispatch an `echo.status` command to the agents in your management-group scope. The scan-provenance header above the table reports how many agents were dispatched to, how many have responded so far, and how many have all sources collecting normally.
2. Review the table. A row with a high **Hourly rows** count or a long pause duration may indicate forensic data accumulating without being queried.
3. Click **Re-enable** on a row to dispatch `echo.configure` with `<source>_enabled=true` to that single device. The row drops optimistically; click **Refresh** to reconcile against a fresh scan.
4. Click **Purge data** on a row to **permanently drop** all of that source's stored rows (`<source>_{live,hourly,daily,monthly}`) **without** re-enabling the collector — for "we've preserved what we need; reclaim the disk but keep collection paused." Because this is irreversible you must **type the device hostname** to confirm. The source stays paused and the row remains (with a "Purge dispatched" note); click **Scan fleet** to see the counts drop to zero. If the source was re-enabled since your last scan the agent refuses the purge (`source_not_paused`) and nothing is deleted. If the agent cannot read the source's enable flag it also refuses (`config_unreadable`: it could not confirm the source is paused) and nothing is deleted.

**What the agent reports.** The command's response record (poll it by `command_id`, or open it from the executions drawer) holds one JSON line, `{"source":"<name>","rows_deleted":<n>,"status":"purged","dictionary_pending":<true|false>,"wal_checkpoint_pending":<true|false>}`. The rows are deleted when `status` is `purged`. The interned strings only those rows referenced (process names, users, key paths) are swept afterwards under a 60 s deadline; when that sweep ran out of time, failed or was ended by an agent stop, `dictionary_pending` is `true` and the record carries a `constrained` result status (the status alone reaches the server; the completeness and the detail `echo:purge_dictionary_pending` are in the agent's log): **a pending result is not a complete erasure** — the strings stay on the device until the weekly dictionary sweep, or until you run the purge again (a rerun deletes nothing twice and finishes the sweep). `wal_checkpoint_pending` is `true` when the checkpoint that follows the purge found the file busy (a reader holds the write-ahead log) or was skipped because the agent was stopping: the deleted pages stay in the log until a later checkpoint truncates it (running the purge again does, and reports it; the routine maintenance pass does only when it evicts rows or the log outgrows its allowance), and the record carries the same `constrained` status with the detail `echo:purge_wal_pending` (`echo:purge_dictionary_pending` when both are pending). A reply with both `dictionary_pending` and `wal_checkpoint_pending` `false` is the complete erasure the purge promises. Stopping the agent during a purge ends the dictionary sweep at its next check rather than after its 60 s limit (the row delete, a commit and the wait for the database lock cannot be interrupted, and a lost server connection is not a stop); a sweep a stop ended is reported pending but not counted as starved, and the purge is run again after the restart to finish it.

**Purge is destructive and irreversible.** It drops rows for the named source on the named device only — other sources and other devices are untouched. The typed-hostname confirmation is your last checkpoint; there is no undo.

**Permissions:**

- Viewing the page and the retention-paused list requires `Infrastructure:Read`.
- **Scan fleet** requires `Execution:Execute` (it dispatches a fleet-wide command).
- **Re-enable** requires `Execution:Execute` (it dispatches a configure command to a single device).
- **Purge data** requires `Infrastructure:Delete` — a **higher** tier than Re-enable, because it is destructive. It is management-group scope-checked like Re-enable (out-of-scope `device_id` collapses to the same 404). The "only purge a paused source" rule is enforced **on the agent** (it refuses with `source_not_paused` if the source is enabled, or `config_unreadable` if the enable flag cannot be read so it cannot confirm the source is paused), so a source re-enabled between your scan and the purge is never dropped. Requires an agent that supports the `echo.purge_source` action (v0.14.0+). Running agents older than the server is not supported (see "Deployment contract (hard cutover)" in `upgrading.md`), so there is no mixed-version behaviour to plan for. For the `registry` source the purge also erases its per-key baselines in `echo_state` and its cursor.
- The per-device **Re-enable** and **Purge data** endpoints are management-group scope-checked — it rejects out-of-scope `device_id` values with the same 404 response as a not-connected agent (no enumeration oracle). The **Scan dispatch and the rendered list**, however, currently gate only on the *global* `Execution:Execute` / `Infrastructure:Read` permission: management-group confinement of these **list/fan-out** views is **not yet effective** (tracked as the ADR-0017 admit-then-filter gate) — under RBAC a confined operator is denied at the global gate rather than shown a narrowed list. When RBAC is **disabled** (the default), reads return the full enrolled fleet; when RBAC is **enabled**, list views require the global permission and per-device routes additionally enforce your management-group role assignments.

**State persistence:** Scan results are held in the server's memory keyed by your username. Restarting the server clears the last-scan reference; click **Scan fleet** again after a restart. Persistence across restarts and multi-server coordination are planned for Phase 15.G operational hardening.

**Audit trail:** Every Scan emits an `echo.status.scan` audit event. Every Re-enable emits `echo.source.reenable` (with `result=success` and `detail` carrying `device_id` and `source` on success, or `result=failure` with `detail` carrying the real reason — `scope_violation`, `agent_not_connected`, `permission_revoked` (the grant lapsed, or the session ended, after the `attempted` row: `Execution:Execute` for a re-enable, `Infrastructure:Delete` for a purge), `store_unavailable store=<mgmt_group_store|rbac_store>` (an authorization read failed after the `attempted` row, answered `503`) or `dispatch_denied reason=<token>` (the dispatch chokepoint refused the command for the operator, answered `403`, or `500` for a server catalogue fault; #7114) — on rejected attempts). A refusal before the `attempted` row is `result=denied` when authorization could not be evaluated, the session ended or the request repeats a recent one: `store_unavailable store=<mgmt_group_store|rbac_store>` (an authorization read failed, answered `503` instead of the `404`), `scoped_gate_unavailable` (`503`; after the `attempted` row the same token is `result=failure`), `session_revoked` (`404`) and `rate_limited cooldown=<N>s` (the same device and source was dispatched less than 30 seconds ago, answered `429`; always `denied`). Every row from the `attempted` row on ends in the same `cid=<id>`, so an outcome pairs with its attempt. Every **Purge data** emits `echo.source.purge` (same detail shape; a caller without `Infrastructure:Delete` on the device is `result=failure` with `scope_violation`, answered `404`). Because purge dispatch is fire-and-forget, the number of rows deleted is recorded in the command's **response record**, not the dispatch audit row. See `docs/user-manual/audit-log.md` for the full schema.

### Process tree viewer

The third frame on the `/echo` page shows a **per-host process tree for one hour**, built entirely from that host's own hourly roll-up (`$Process_Hourly` + `$TCP_Hourly`) -- no extra data is collected, and no other host is involved.

**Workflow:**

1. **Pick a live host** from the dropdown (only connected agents in your scope are listed). Selecting one loads the default **Last 24 hours** window.
2. **Choose a timescale** -- the preset chips **Last hour · Last 24 hours · Last 7 days** (each ends at the last complete hour, so the hour in progress is not included; a custom range can reach it), or pick or type a **custom From/To (UTC)** range and click **Apply**. A window is made of whole hours (a custom range is floored to the hour) and is at most 168 hours. A custom From or To that is filled in must be a valid UTC date and time (`YYYY-MM-DDTHH:MM` or `YYYY-MM-DDTHH:MM:SS`) or, in a hand-built request, epoch seconds (up to 18 digits). Anything else, including a date that does not exist such as 31 February, is refused with a note ("The custom window is not a valid time") and nothing is dispatched to the device.
3. **Pick the hour.** The **Hour** selector lists the hours the device reports for the window, newest first, and shows the window's last complete hour by default; if that hour has no rows the tree says so and you pick another. The tree shows that one hour, and only that hour's rows are read from the device.
4. **Read the tree.** Each row is a process **name** (with its user) and shows how many instances started and stopped in the hour, and -- when the name has connections -- an inline network summary of remote `IP:port` endpoints (public/internet egress is highlighted). Children are linked to their parent by name.
5. **Click any name** to open the **detail panel on the right**: parent name, user, started and stopped counts, abnormal exits, any anomaly evidence, and the full list of connections recorded under that name in the hour. Beside the tree, the **device network** panels list the hour's DNS and ARP activity for the host.
6. **Filter** with the toolbar: an **Anomalies only** toggle and a text box that matches name, user, or remote IP. Filters combine and apply instantly (no reload).

**What "anomalies" means here:** a name is flagged when it has **abnormal exits** in the hour, or when it is a **suspicious parent→child spawn** -- a common-document or browser application (Word, Excel, Outlook, Chrome, Edge, …) launching a shell or LOLBin (`powershell.exe`, `cmd.exe`, `mshta.exe`, `rundll32.exe`, …). The spawn check is computed on the server from the Echo data; it is heuristic, name-based, and deliberately conservative. A name with more stops than starts is noted in the detail panel (some instances started before the hour) but is not flagged.

**Honest limitations:**

- **Names only.** The hourly roll-up keeps counts per name, not individual processes: **process ids, command lines and file paths are not kept**, on any platform, and processes that share a name share one position in the tree. Loaded modules (DLLs) are not part of the tree: on Windows the separate `module` source captures them into `$Module_Hourly` (shown on the capture-source cards), and on Linux and macOS that source returns no rows until an OS collector ships.
- **One hour at a time, whole hours.** A process that started before the chosen hour appears only through its stops; a window covers hourly buckets that exist. If the host has no rows for the hour the tree says so. A newly enrolled host, or one whose agent has only just been upgraded, has no earlier hours to show.
- **Never shown as complete when it may not be.** The device answers at most 10,000 rows per query, so an hour with more process names (or more connections) than that is shown with a "Results were cut at 10,000 rows for this hour" note, and a row the server could not read is counted ("N rows unreadable"). Pick a quieter hour or ask the device with `echo.sql` for the rest.
- **A failed read is said, not hidden.** A device that answers a read with an error, a missing roll-up table included, shows "The device reported an error: ..." with the device's own text in the tree and in the DNS and ARP panels; the panels are never left reading "nothing recorded" for a read that failed. See "Behaviour change: the Echo page reads the roll-up tables" in the upgrade guide.
- **Spawn flags survive placement.** The suspicious-spawn check looks at every parent a name was started under in the hour, including a parent that was already running and has no row of its own, so it does not depend on which parent the name is shown under (the one that started it most).
- **No boot or agent-install anchors.** They need process ids and raw capture rows, which the roll-up does not keep.
- **Not measured yet.** The DNS panel has no "no such name" count and the ARP panel has no router role or MAC-rebind column: the agent does not write those values yet, so the page does not show them (they return when it does).

**Permissions:** viewing the frame requires `Infrastructure:Read`. Reconstructing a tree dispatches a read-only `echo.sql` to the device, so it additionally requires `Execution:Execute` and the device must be inside your management scope. The access is audited as `echo.process_tree.read` — once when the query is dispatched (recorded even if the device is offline) and again on a successful reconstruction (recording the time window, node/anomaly counts, the OS data-class, and whether connection data was shown). The device is the audit event's target.

**Who sees the result.** The result polls and cards on this page (the process tree, the DNS and ARP panels, and the capture-sources status and compatibility table) show a result only to the operator who ran the tool. The server records the dispatching operator's account name with each command and reads a result for a poll only when the command was recorded for the operator asking. Another operator who opens the same result URL, and a command the server has no record for, stay on the waiting note and then the "No response from the device (timed out)" note, the same as for a command with no reply yet; no audit row is written for a refused or unbound poll, and it is never counted. A service-scoped API token cannot run these tools: it gets the note "Service-scoped API tokens cannot run this tool, because its results can only be read by the operator who ran it and a service-scoped token has no such identity. Use an operator session." and nothing is dispatched to the device; the refusal is recorded as one `failure` audit row per verb the frame would have written, `detail` `service_scoped_refused` (see the Audit log reference). The process-tree detail panel is likewise refused to a service-scoped token. A failed read of the server's own dispatch record is counted in `yuzu_server_poll_record_lookup_degraded_total` with `surface` `echo_tree` (see the metrics reference); a missing record or another operator's id is not counted. One poll tick looks up up to 3 command ids but stops after the first lookup degrade, so a degrade is counted at most once per tick; a miss or a refusal never stops the tick.

**What this is not.** The binding applies whether RBAC enforcement is on or off, because it keys on the signed-in account name and not on a role. It is not an authorization control and not row confidentiality. It decides what these polls and cards render; it does not restrict the stored rows. The same rows stay readable by command id through the generic response readers (`GET /api/v1/responses/{id}` and its `/aggregate` and `/export` forms, the legacy `/api/responses/*` routes, `/fragments/results`, and the MCP `query_responses` tool). Those are gated by `Response:Read`, agent visibility and audit, not by the dispatching operator, and with RBAC off (the default) every operator is effectively an administrator.

**Known limitations of the result binding.**

- The generic response readers above are not bound to the dispatching operator.
- The DEX perf and process-perf polls and the device "Get live info" cards bind the operator in the same way (see [dex.md](dex.md) and [device-management.md](device-management.md)); the Hardware Actions `__sync__-` poll reads a fixed system command and is unbound.
- The capture-sources configure push (`/capture-sources/push`) only dispatches and reads no result, so the binding does not apply to it. A service-scoped token is refused there with a note and a toast, after the permission checks and before any count or dispatch, and the refusal writes one `echo.sources.configure` `failure` audit row (`detail` `service_scoped_refused`) ("Service-scoped API tokens cannot change capture sources. Use an operator session.").
- Two people who share one login are the same operator to the binding, which then does nothing between them.
- An operator whose account name cannot be stored as an owner (not valid UTF-8, contains a NUL byte, or longer than 255 bytes) has their dispatches recorded with an EMPTY owner. The commands run and are recorded, but their result cards never render (the waiting note, then the timeout note), because an empty owner owns nothing. No local, OIDC, SCIM or API-token account name produces this today; a SAML NameID is the one source that could.
- The same operator can still poll their own other command ids.
- The reap target for a dispatch record is 24 hours, but a lookup has no age predicate and the reap is capped per pass. Read 24 hours as the intended minimum retention of the row, not as a bound on who may read a result or for how long.

### Troubleshooting a result that never appears

A poll now depends on the dispatch record having been written. If a card stays on the waiting note and ends in the timeout note (on the Hardware Actions card: "No result is shown for this command. The action may have run: check Executions before running it again."), the usual causes are:

- The command id belongs to another operator, or you opened the poll directly with a service-scoped token (which has no owner; on the Hardware Actions page such a token is refused when it clicks Run, so no card starts).
- The record write degraded when the command was dispatched, so no record exists for it.
- The command was dispatched by an older build, so its record has no owner.
- Your account name cannot be stored as an owner (see the last limitation above), so every record you dispatch has an empty owner.
- The read of the record is degrading now.

Diagnose in this order: `yuzu_exec_correlation_write_degrade_total` (the record write; the alert `YuzuDispatchRecordWriteFailing` does not fire below about one dispatch every 5 minutes, so read the counter itself), then `yuzu_server_poll_record_lookup_degraded_total{surface,reason}` (the read), then PostgreSQL pool health. The remedy is to run the tool again as yourself. For a mutating Hardware Action, check Executions before running it again, because the first run may have taken effect. If results stop appearing after an upgrade, confirm that every server replica runs the same build.


## Forcing an immediate snapshot

The `snapshot` action triggers an immediate full collection of all **enabled** capture sources (including `arp`/`dns`), useful before a maintenance window or at the start of an investigation:

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "snapshot"
}
```

**Partial captures never fabricate events.** If a subprocess-backed leg (`systemctl`/`launchctl`/`smbstatus`/`journalctl`/`wevtutil`) or a procfs/`getfsstat` read fails or is truncated mid-capture, that tick's diff is skipped and the prior baseline is retained — no appeared/removed events are fabricated from a partial read. A rate-limited warning is logged and the source's `<source>_last_status` reads `capture_incomplete` with `<source>_consecutive_failures` counting the streak in `echo.status`. On Windows the `user` session list and the inbound `mapdrive` read have a 5 second limit per read; the inbound `mapdrive` read is made once per `NetSessionEnum` level it tries (a second level after an access denial), so it can take up to 10 seconds. An unanswered or capped read (over 4,096 sessions for `user`), or a failed `user` session listing, skips the tick the same way. An agent whose session listing is refused (for example under a virtual service account) records no `user` events and reads `capture_incomplete`.

## Performance impact

Echo is designed for minimal performance overhead:

- **Fast collection** (processes + network): typically completes in under 100ms
- **Slow collection** (services + users): typically completes in under 200ms
- **Performance sampling**: a handful of kernel-counter reads every 30s; each sample folds into the `$Perf_Hourly` bucket for its hour.
- **Database size**: varies by system activity; a typical endpoint generates 1-5 MB per day (plus the ~1-2 MB perf window). It is capped by `db_budget_bytes` (default 250 MiB).
- **CPU**: negligible between collection cycles; brief spike during snapshot + diff
- **Automatic purge**: old events are removed on the rollup tick (every 900 s) and, when the database is over `db_budget_bytes`, the oldest eligible rows inside their window as well (see [The database byte budget](#the-database-byte-budget)).
  Each tier's window comes from the schema registry's per-granularity default;
  there is no retention setting in `configure`.
  The per-tier defaults are published by `GET /api/v1/settings/data-retention`
  (`echo.tiers`) and shown on Settings > Data and retention (the hourly tier under
  the Hourly column) with a "Look again after" floor per source.

### The retention clock guard

Time-based retention deletes rows older than `now - <tier retention>`, where
`now` is read from the **endpoint's own clock** -- the clock in a fleet most
likely to be wrong. A dead CMOS battery, a long suspend, a cloned VM, or a boot
before NTP converges all produce a reading that marks every row in a warehouse
table expired at once, and an unguarded delete then takes the whole forensic
window with it.

A retention pass first refuses to act at all if the clock reading **handed to
it** is implausible (too far ahead to be trusted into arithmetic) -- the whole
pass declines before anything is persisted or any table is examined, and
retention resumes once a sane reading arrives.

Per table, the pass then either declines (deletes nothing from that table,
counts the decline) or proceeds, based on the same **fact set** each time --
the combination of which of these four conditions hold for this table on
this pass:

  1. it would delete **every** datable row of that table;
  2. more than **a fixed 30 days** elapsed since the previous pass;
  3. the stored reading is **ahead** of the current clock, negative or
     unparseable;
  4. there is **no stored reading at all** -- the first pass after an agent
     upgrade or a restore.

  A table declines whenever this pass's fact set **differs from what was last
  reported** for it. An **identical repeat** is a suppressed, capped drain, so
  a warehouse that is legitimately all-expired still ages out -- at the cost
  of one rollup tick (900 s) per distinct anomaly, not one per pass. A
  **different** anomaly arriving while one is still being worked off (e.g. the
  table starts wiping while a corrupt-reading decline is still active) reports
  again rather than deleting silently. Trigger 4 is the one exception: it is
  never recorded, so a table that keeps failing to persist its own comparison
  point declines **every** pass rather than being suppressed after the first --
  a missing comparison point is not an anomaly whose fact set can safely repeat
  unreported.

  **What to do:** for 4, nothing. The reading is a single `echo_config` key
  shared by every source and table, so it is expected once per agent -- but note
  EVERY enabled time-based table declines in that one pass, so the total jumps
  by the table count, not by 1. It recurs only if the agent cannot WRITE that
  key at all (read-only or full disk), which is the safe direction and is what
  `retention_guard_failures_total` is for. For 2 and 3, check the endpoint's
  clock and its uptime; see
  [the runbook](../ops-runbooks/audit-store-clock-guard.md) for the audit twin
  of this triage.

  The 30 days is **absolute, not derived from the tier's retention window**: how
  far the clock moved has nothing to do with how long that tier keeps rows, and
  scaling it to the window put the threshold at a year on the monthly tier,
  where it could never fire. Elapsed time cannot tell a jump from a dark laptop,
  so the threshold sits past the point where an outage is itself remarkable -- a
  laptop off over a long weekend reports nothing; one off for a month declines
  one tick. The reading is persisted in `echo_config`, so trigger 2 still fires
  on the first pass after an agent restart, including one that *booted* with a
  wrong RTC.
- **Every accepted pass deletes at most 5,000 rows per table**, oldest first
  (~480k/day/table at the 900 s cadence, far above any endpoint's growth rate).
  A wipe the guard chose to allow ages out at a paced rate rather than in one
  statement.
- Rows timestamped implausibly far in the future -- more than a day ahead, i.e.
  written while the clock was already skewed forward -- are excluded from the
  "would this delete everything?" question. Without that, one such row would
  disarm the guard permanently.

**Row-count retention is deliberately unguarded, but it is capped.** The tiers
that trim to a fixed row ceiling do so with no clock involved, so no clock
reading can make them delete more than they always would -- hence no guard and
no decline. They ARE capped at the same 5,000 rows per table per pass, for a
different reason: the whole retention batch runs under one held database lock,
and an uncapped prune over a large excess would stall every collector on the
endpoint. A big backlog now drains over a few rollup ticks instead.

**A paused source (or an errored one that was paused) is skipped before the guard is consulted**, so it
neither deletes nor records a decline -- an operator who paused a source for
forensics never sees a clock-anomaly signal from it.

**What this does and does not promise.** The cap is the half that always
applies: it bounds every delete unconditionally. The detectors are best-effort,
and the outcome test in particular is defeated by any row written after the
clock moved -- which `do_rollup` reliably produces, since the fold
mints rows into the very tables retention then reads. That is why the
elapsed-time check is persisted. Taken together the guard converts an
instantaneous wipe of the device's forensic window into a paced one plus a
counter; it does not guarantee every clock anomaly is detected, and a
persistently wrong clock will still drain the window over several ticks.

The operator surface is `retention_guard_declines_total` and
`retention_guard_failures_total` (plus the per-table `retention_guard|<table>|<n>`
and `retention_guard_failed|<table>|<n>` lines) in the `status` action, described
above. A non-zero declines total has four possible causes, listed in
[The retention clock guard](#the-retention-clock-guard). One of them is benign
and expected after an agent upgrade; the rest mean the endpoint's clock moved,
it was dark longer than the threshold, or the stored reading was ahead of the
clock. Elapsed time cannot separate those, so check the host's time
synchronisation *and* its uptime history. A non-zero failures total means retention has stopped for that table
for a reason that is not the clock: either its probes could not be read, or its
delete failed. What happens to the REST of the pass depends on the error. One
that aborts the transaction itself (a disk-full, an I/O error) rolls the whole
pass back, and every table queued in it is reported -- including row-count
tables, which are otherwise outside the guard. An error that leaves the
transaction intact -- one table with a corrupt index, say -- fails only that
table, and the healthy tables in the same pass still have their deletions
committed. That distinction exists because stopping on every error meant one
permanently-broken table halted retention for the whole endpoint, for ever.

If that rollback ITSELF fails and the database is left inside the transaction,
the agent **closes the Echo database**. Every later write on a connection stuck in
an uncommittable transaction would be reported durable and then lost at restart,
so it fails all of them closed instead. `echo status` then returns non-zero and
emits an `error|` line followed by `storage_state|offline|rollback_wedged`, and nothing else --
every `config|` line is withheld. Collection and retention are both stopped on
that endpoint until the agent restarts. **Historical data normally stays
readable**: the close affects only the read-write connection, so `echo sql` can
still query what was already collected. The error line says which of those two
cases you are in -- the read-only connection is itself optional at open time, and
on the rare endpoint where it never opened, `echo sql` cannot read the history
either, so the line says that instead of promising a read path that is not there.
While the database is closed, `collect_fast`, `collect_slow`, `rollup`, `configure` and
`fleet_snapshot` fail with that same `error|` line, because each would otherwise answer as
if nothing were wrong (an empty success, a snapshot that shows the process and tcp sources
paused by an operator, or a `configure` that reports `status|ok` with nothing written).
`query` and `export` fail with `error|database not open`; `echo sql` is the one action that
keeps answering. This needs a disk-level fault to reach, but read `storage_state` before
trusting any other line in that output.

In the dashboard, the capture-sources frame surfaces that error line verbatim
rather than a generic failure, so the reason and the recovery advice reach the
operator on the frame they opened to ask why the device's data is missing.

**Known dead band.** Because the threshold is a fixed 30 days, a forward clock
error smaller than that trips neither detector on a table whose own window is
shorter:
the step check is below its floor, and the outcome test is separately defeated
by the rollup minting fresh rows before retention runs. In that band the table
drains at the capped rate with no decline and no counter. The cap still bounds
the damage; the detection does not fire. This is the deliberate cost of not
reporting every switched-off laptop as a clock anomaly. Retention resumes automatically, paced, once the
condition clears.

> **Upgrade note (every capture source is on by default; one-time reset of stored
> opt-outs).** At that release all 16 capture sources then registered shipped enabled on every OS (every source added since ships enabled too). Eight sources
> were previously off by default: `procperf`, `netqual`, `module`, `software`, `arp`,
> `dns`, `netconn` and `mapdrive`.
>
> **Before you upgrade, if you paused any of the eight on purpose** (for example to
> preserve evidence): run `echo.status` on that agent and record its
> `config|<source>_enabled|false` lines (and the matching `config|<source>_paused_at|<epoch>`
> lines), and export what you need with `echo.sql`, which reaches every table and every
> tier (`echo.query` and `echo.export` return the hourly tier only). The reset re-enables the source, and retention skips only disabled
> sources, so the exemption ends with it: from the first rollup pass after the
> upgrade (rollups run every 15 minutes) rows older than their tier cutoff start
> being pruned, and that cannot be undone. After the upgrade, re-apply
> `<source>_enabled=false` with `echo.configure` for each source you recorded to pause
> it again: that stops collection and exempts the rows that remain from pruning, but
> rows already pruned do not come back.
>
> **What the upgrade does.** On the **first start after upgrade** each agent
> migrates its `echo.db` to schema version 8 once: any of those eight sources whose
> stored `<source>_enabled` value is `false` — **including a value an operator set
> explicitly** — is reset to `true` and its `<source>_paused_at` marker is cleared,
> in a single transaction. A value of `errored` (any stored value other than exactly
> `true` or `false`), and the stored values of the eight sources that were already on
> (`process`, `tcp`, `service`, `user`, `perf`, `power`, `removable`, `usage`), are
> left untouched. The reset runs only once: an opt-out you write **after** the
> migration has succeeded (`<source>_enabled=false` via `configure`) sticks across
> restarts. A failed migration loads Echo offline (`storage_state|offline|migration_failed`)
> and is retried in the background (1, 5 and 15 minutes after the failure, then
> hourly). While it keeps failing, Echo does not open its database at all, so no
> disable can be written in that window.
>
> **If the migration fails.** The success line in the agent log is
> `EchoDatabase: migrated to schema version 8`; a failure logs
> `EchoDatabase: v8 migration failed at` followed by the failing step and rolls the whole
> migration back. Echo loads offline (`storage_state|offline|migration_failed`) and
> retries it in the background until an attempt succeeds (the roll-up migration waits
> for it), so the old stored values stay in force and nothing can be written in that
> window: look for the success line before relying on a disable.
>
> **What to expect.** `echo.status` reads `<source>_enabled|true` for all eight. New
> collection starts without operator action, on each OS where the source has a collector
> (see the OS compatibility matrix), for `procperf` (which feeds the daily
> app-performance sync), `netqual`, `module` (Windows ETW), `software`, `arp`, `dns`,
> `netconn` and `mapdrive` (`netconn` and `mapdrive` also run retrospective backfills
> bounded by `netconn_lookback_seconds` and the registry/event-log history). A source
> whose `<source>_enabled` row cannot be read at all is treated as disabled for that
> tick (fail-closed) and its stored rows are preserved.

> **Upgrade note (device perf sampling; per-app sampling is opt-in).**
> *(Superseded: every capture source now ships on by default — see the v8
> note above.)* On upgrade to this release, every Windows agent continues **device** performance
> sampling (`perf_enabled` defaults to `true`, 30-second cadence — unchanged
> from the prior release). **Linux agents BEGIN device performance sampling on
> upgrade to this release**: the Linux `perf` collector (procfs) is new, and
> because `perf_enabled` is default-ON, `$Perf_Hourly` rows start accruing on
> Linux hosts at the same 30-second cadence with no operator action — a real,
> operator-visible data-collection change on Linux fleets (set
> `perf_enabled=false` per host to opt out; the data is device-level with no
> user identity, the same class as the Windows rows). **Per-application**
> sampling (`procperf_enabled`, now implemented on Windows and Linux) is
> a new, distinct telemetry category — per-app CPU/working-set by image name —
> and ships **off by default**: it is not collected until an operator opts in,
> because it is usage-class data subject to works-council/DPA review (see
> `docs/enterprise-readiness-soc2-first-customer.md`). To enable it, set
> `procperf_enabled=true` via the `configure` action (fleet-wide or per-device).
> The same applies to `netqual_enabled` (per-connection TCP quality, Linux +
> Windows) and `module_enabled` (image-load capture) — both ship **off by
> default**. On
> upgrade to this release `echo.status` now correctly reports these opt-in
> sources as `<source>_enabled|false` on an agent that has never set them (a
> previous release misreported them as `true` even though nothing was being
> collected); if you parse `echo.status` to inventory active sources, expect
> `module_enabled`, `procperf_enabled`, and `netqual_enabled` to read `false`
> unless you have explicitly opted in. No data collection changes on upgrade
> from these opt-in sources (the one collection change this release does make
> is Linux device perf starting automatically — see the start of this note).
> Warehouse tables added by a new release are now created on every database open
> (previously a pre-existing `echo.db` missed tables introduced after it was
> first created), so no manual table-creation step is needed on upgrade.
>
> **`arp_enabled` / `dns_enabled` are new this release (ADR-3016) and also ship
> off by default.** Expect both to read `false` in `echo.status` on upgrade; the
> new `$ARP_*` / `$DNS_*` warehouse tables are created automatically and stay
> empty until you opt in. **ARP now collects on Windows, Linux, and macOS as of
> this release** (previously Windows-only) — if you already set
> `arp_enabled=true` fleet-wide (e.g. while only Windows agents could collect),
> upgrading Linux/macOS agents starts them collecting neighbour IP/MAC records
> (plus interface on Linux; macOS has no interface field) at the next
> `fast_interval` tick, with no separate notice. Set
> `arp_enabled=false` before upgrading any endpoint where that new collection
> is not yet approved, then re-enable once it is. DNS remains Windows-only, so
> there is no DNS collection change on upgrade. **GUI note:** after enabling a source
> (Capture-sources frame or `configure`), the first rows appear at the next
> `fast_interval` tick (default 60 s) — an empty panel immediately after enabling
> is expected, not a fault.

> **Upgrade note (new `software` source — OFF by default).**
> *(Superseded: every capture source now ships on by default — see the v8
> note above.)* This
> release adds the `software` install/uninstall source, which ships **off by
> default** (opt-in) — a cautious posture for a new capture source. On Windows it
> captures **machine-wide** inventory (HKLM Uninstall —
> asset-management / vulnerability-relevance data, **machine scope only, with no
> user identity / no PII**, like Services and User sessions). On upgrade,
> `echo.status` gains a `config|software_*`
> block per agent (Windows: live values; Linux/macOS: zero rows, collector planned)
> **plus** the global `software_interval_seconds` and `software_last_run_ts`
> lines. **Automation
> that parses `echo.status` by field count or terminal-field detection must be
> updated** to tolerate these additional lines. The source is **off by default**,
> so opt in per host with `software_enabled=true`. See
> `docs/enterprise-readiness-soc2-first-customer.md` for the data-handling
> classification.

> **Upgrade note (Windows process capture → ETW). BREAKING for `cmdline`
> consumers.** On upgrade, the Windows process source switches from the
> 60-second snapshot-diff poll to an event-driven ETW Kernel-Process feeder.
> Three operator-visible changes:
> - **`cmdline` is now empty for Windows process rows** (the feeder is
>   names-only). Any dashboard, SIEM export, or Guardian rule that relied on the
>   Windows process command line will see an empty field after upgrade. **Linux is
>   unchanged** (the poll still captures command lines there). **macOS is now
>   names-only on both paths** — the Endpoint Security stream and the sysctl poll —
>   so `cmdline` is empty there too (the poll blanks the `proc_pidpath` image it
>   would otherwise store). This is intentional (works-council / data-minimization
>   posture) and not reversible by configuration — see the redaction section.
> - **Live capture is active from the next agent start** — gap-free during the
>   live session, so short-lived processes the poll missed now appear, and
>   more process starts and stops reach `$Process_Hourly`. (One narrow seam: at
>   the boot→live handoff, events in the window between the agent sampling its
>   boot/live boundary and the live provider becoming active can fall in neither
>   the backfill nor the live stream — tracked as a follow-up.) If the ETW session
>   cannot start, the agent
>   logs the reason and falls back to the `toolhelp32` poll automatically; if the
>   session later dies it self-heals to the poll. On Windows the death signal is
>   immediate (the ETW `ProcessTrace` returns). On **macOS** the Endpoint Security
>   client exposes no liveness API, so the agent treats a prolonged TOTAL silence
>   (no exec/exit for ~1h) as presumed-dead and re-arms the poll then — the
>   threshold is deliberately long because a NOTIFY-only client cannot distinguish a
>   dead stream from a legitimately quiet host, and a false trip drops a healthy
>   stream to the inferior poll. The active path is reported by the `status` action
>   as `process_capture_method` (`etw` or `polling` on Windows; `endpoint_security`
>   or `polling` on macOS). Once it has fallen back to the poll, stream capture is
>   **not** re-established until the agent restarts (so `process_capture_method=polling`
>   on a host that should be streaming indicates a prior session failure — restart
>   the agent to retry). Two drop counters: `process_stream_dropped` is the
>   **userspace ring-overflow** count (the drain tick fell behind; renamed from
>   `process_etw_dropped` this release, now cross-platform), and
>   `process_stream_kernel_dropped` is the **kernel/provider-side** drop count
>   (Endpoint Security `seq_num` gaps on macOS; 0 on Windows ETW, which exposes no
>   per-message sequence here).
> - **macOS parity gap (fork-without-exec).** The Endpoint Security stream
>   subscribes `NOTIFY_EXEC`/`NOTIFY_EXIT` only, so a child that forks but never
>   execs is invisible until it exits (Windows ETW fires on every process create).
>   Capturing it via `NOTIFY_FORK` is deferred (#1455) — adding it naively would
>   double-count the overwhelmingly common fork→exec case.
> - **Boot-window backfill requires the boot AutoLogger**, configured by the
>   production InnoSetup installer (scoped to the `advanced` component that ships
>   `echo.dll`) and by the developer install path (`install-agent-user.ps1`). A
>   **reboot is required** for the AutoLogger to take effect: on a fresh install,
>   or when upgrading from a release that did not configure it, boot-window
>   backfill (the narrow window of processes that start *and* exit before the
>   agent's session opens) is absent until after the next reboot. A minimal
>   install that omits the `advanced` component does not configure the
>   AutoLogger. Boot-window events are names-only with **no user**.
>
> To disable Windows process capture entirely (ETW and poll), set
> `process_enabled=false` via `configure`; there is no separate "disable ETW but
> keep polling" switch today. While disabled, the live ETW session keeps running
> but its buffered events are drained-and-discarded each cycle, so no process
> activity from the paused window is persisted when you re-enable. As with every
> snapshot-diff source, re-enabling `process_enabled` clears the stored baseline,
> so the first cycle after re-enable does not emit ghost `stopped` events for
> processes that exited during the pause (it re-bases on the live process set).
- **WAL mode**: SQLite Write-Ahead Logging ensures reads never block writes

## Warehouse Query System

Echo includes a typed data warehouse of roll-up tiers. Roll-up is the only storage model: every event is folded into its source's hourly, daily and monthly tiers as it arrives, and no raw capture rows are kept. No setting, flag or mode selects another model.

### Roll-up is the only mode

Echo keeps roll-up tiers only. This is settled, not a mode: there is no configuration key, flag or environment variable that brings raw capture rows back.

- **No raw tier.** Each batch a capture source records is folded into that source's tiers as it arrives. Hourly is the finest tier; daily and monthly sit above it for the sources that have them.
- **Hourly depends on the byte budget.** A database over `db_budget_bytes` (default 250 MiB) removes hourly rows older than 48 hours (5 days for `procperf`), oldest first, until it is back under. Daily and monthly rows are never removed for size. The retention API marks the tier with `budget_dependent` (see [`GET /api/v1/settings/data-retention`](rest-api.md)).
- **Default retention.** Hourly rows are kept 90 days, daily rows 180 days and monthly rows 365 days, each measured from the start of its bucket. These are the agent's roll-up-only defaults; the Settings data page and `GET /api/v1/settings/data-retention` list the figures of the retention table embedded in the server.
- **Query the roll-ups.** Read `$<Source>_Hourly`, `$<Source>_Daily` and `$<Source>_Monthly` through `echo.sql`. The canned queries in `content/definitions/echo_warehouse.yaml` all read the hourly tier. A roll-up row holds names, keys and counts per bucket, not individual events, so it carries no pid and no per-event timestamp.
- **No names for the raw tables.** A query over a `$<Source>_Live` name (or a `<source>_live` table) fails with `unknown table`; read the hourly tier instead. The status key that reports a source's row count is `<src>_rows`.
- **Stored result sets over a raw table are refused.** Re-evaluating a result set whose query reads a raw capture table, and creating one from such a query, is refused with `RESULT_SET_REEVAL_STALE_SOURCE` and dispatches nothing (see [Result sets](rest-api.md#result-sets)). Without the refusal the set would be rebuilt as an empty membership with no error.

A result set built from an Echo query reports `agents_failed`, `agents_unanswered` and `partial`. An agent whose Echo query failed or reported a constrained answer without a matching row is counted in `agents_failed` and is not a member; an agent that never answered before the fill, or whose answer was not fully stored, is counted in `agents_unanswered` for legacy matchers. For quantified matchers the fill fails if the tracker reports dropped frames, the drop count remains unreadable after retries, or fewer distinct devices have stored frames than the tracker reports as having answered. Give each projected column a unique, nonempty name. An ambiguous schema cannot establish a quantified match. `partial` is true when either is above zero, so a partial set is not read as "those devices do not match", and such a set is refused under `NOT`, `LEN` or `STARTSWITH` (`result_set_unusable`). The fill reads up to 100,000 stored answers for an execution; past that bound the set is marked `failed` rather than filled, reads `agents_failed` 0 and `partial` false, and the reason is in the server log only.

The dashboard reports partial coverage when Echo omits rows or detects a repaired or lost frame. The live-table warning follows the shared stream and clears when the live table resets. A separate warning follows the command submitted in this tab. If early replies exceed the tab’s buffer before dispatch acknowledgement, coverage reads as unverified. DONE describes command completion. Stored result views report partial evidence found in visible response rows.

Echo SQL returns pipe-separated columns and newline-separated rows. A projected name or value containing a pipe, carriage return, line feed or NUL cannot be represented. A first cell beginning `__schema__` or `__total__`, and a multi-column row beginning with an `error` cell are also ambiguous. An unrepresentable schema returns an error. For unrepresentable data, the agent returns the other rows, reports `CONSTRAINED/PARTIAL` with `echo:sql_row_unrepresentable`, and includes the omitted rows in `__total__`. Select an encoding such as `hex(value)` to retrieve those values.

### Warehouse tables

Table names use `$`-prefixed identifiers (e.g., `$Process_Hourly`) which the agent translates to real SQLite names at execution time. Each tier is a view (`process_hourly`) over a physical table (`process_hourly_r`) and an interned string dictionary (`echo_dict`); `echo.sql` reaches the views only. Retention is by bucket start: 90 days hourly, 180 days daily, a year monthly.

| Source | Hourly (90d) | Daily (180d) | Monthly (12mo) |
|--------|:------------:|:------------:|:--------------:|
| **Process**, **TCP**, **Module**, **Software** | yes | yes | yes |
| **Service**, **User**, **Perf**, **ProcPerf**, **NetQual**, **NetConn**, **MapDrive**, **Power**, **Removable**, **Registry** | yes | yes | -- |
| **ARP**, **DNS** | yes | -- | -- |
| **NetQual boot** | `$NetQual_Boot` (400 rows, one per boot) | | |

The usage fold keeps its own tables (`usage_live`, 200000 rows, `usage_daily` 31 days, `usage_daily_user`), which `echo.sql` cannot read.

**No raw tables.** The sixteen `$<Source>_Live` names (`$Process_Live`, `$TCP_Live`, ...) do not exist, and no view stands in for them: a query that names one fails with `unknown table`. Read the tiers. `echo.query` and `echo.export` return hourly buckets in the old row shape, with `action` set to `bucket` and `snapshot_id` 0.

The `$Module_*` tables are registered and queryable. On Windows the `module` source (M2, ETW) fills them with image loads; on Linux and macOS they return zero rows until the OS-specific collector ships (M4/M5 macOS Endpoint Security, M6 Linux auditd). See [`echo-module-loads.md`](../echo-module-loads.md) for the ladder.

The `$Software_*` tables are populated on **Windows** when the source is enabled (the default; disable with `software_enabled=false`); on **Linux/macOS** they are registered and queryable but empty until those collectors ship.

- **Hourly** tables hold counts and summaries per hour, retained for 90 days.
- **Daily** tables hold the same per day, retained for 180 days.
- **Monthly** tables hold them per month, retained for 12 months.
- A count is a sum, a `*_max` a maximum, a `*_min` a minimum, and an average (`cpu_avg`, `ws_avg_bytes`, ...) is computed on read from a stored sum and the sample count, so averages stay exact across a merge. A "last" value (`last_status`, `last_data`) is the newest by its timestamp column.
- Hourly rows of one source and key merge: a process that starts and stops in the same hour adds to one row.

### Key columns by table type

The per-source paragraphs below name the columns of the retired `$<Source>_Live` tables (`ts`, `pid`, `cmdline`, `snapshot_id`, `action`, ...). Those columns are not stored and the `_Live` names do not exist. Read the tier columns instead (`SELECT * FROM $Process_Hourly LIMIT 1` shows them; the keys come first, then the measures). The process tier is keyed by `name`, `user` and `parent_name` and counts `start_count`, `stop_count`, `abnormal_exit_count` (a stop with a non-zero exit status), `elevated_count` and `spoofed_parent_count`; the TCP tier is keyed by `remote_addr`, `remote_port`, `proto` and `process_name` and counts `connect_count`, `disconnect_count`, `failed_count`, `listen_open_count` and `listen_close_count`, and sums `duration_s_sum`. Not every new measure is fed on every OS: `abnormal_exit_count` needs an exit status, which only the streaming process feeds report (Windows ETW, macOS Endpoint Security; the poll paths on every OS write 0); `failed_count`, `listen_open_count` and `listen_close_count` come from the TCP poll's state transitions on every OS, but not from the macOS `nstat` event stream, which reports flows without those states; `disconnect_count` on the user tier is Windows only (a WTS session detaching; Linux and macOS never emit it); `partition_count` on the removable tier is Windows only (the attach record carries it; Linux and macOS write 0). `elevated_count` and `spoofed_parent_count` are declared and always 0 for now. Columns declared but not fed read 0 on that OS, never NULL.

**Process tables:** `ts`, `name`, `pid`, `ppid`, `cmdline`, `user`, `action` (started/stopped). Aggregated tiers add `start_count`, `stop_count`. **`cmdline` is empty on Windows (ETW) and on macOS** (names-only feeders — see the OS compatibility matrix and the command-line redaction section); it is populated on **Linux only**. macOS is names-only on **both** paths (the Endpoint Security stream and the sysctl-poll fallback).

**TCP tables:** `ts`, `process_name`, `pid`, `remote_addr`, `remote_port`, `local_port`, `proto`, `state`. Aggregated tiers add `connect_count`. For outbound connections first seen already closing (`TIME_WAIT`, `CLOSE_WAIT` and the like), `connect_count` counts distinct remotes per process per hour, not sockets; an inbound socket first seen already closing is one row per client socket per hour, because its remote port is the client's ephemeral port.

**Service tables:** `ts`, `name`, `status`, `prev_status`, `action` (started/stopped/state_changed). Hourly tier adds `change_count`.

**User tables:** `ts`, `user`, `domain`, `logon_type`, `action` (login/logout). Daily tier adds `login_count`.

**Perf tables:** `ts`, `cpu_pct`, `mem_used_pct`, `commit_pct`, `disk_read_bps`, `disk_write_bps`, `disk_read_lat_us`, `disk_write_lat_us`, `net_rx_bps`, `net_tx_bps` (all numeric; rates are bytes/sec, latencies are µs per I/O). `$Perf_Hourly` carries per-hour `samples`, `cpu_avg`/`cpu_max`, `mem_avg`/`mem_max`, `commit_avg`, and avg/max throughput and latency columns. Collection is trigger-driven (`echo.collect_perf`, every `perf_interval_seconds`), so the audit trail for perf is the `configure` action that enables/paces it, not a per-sample dispatch record.

**`collect_perf` status tokens.** `sample_recorded`, `baseline` (first tick after start), `source_disabled`, `unsupported_platform` (no perf collector for this OS: macOS today), `counters_unavailable` (the OS has a perf collector but the counter read failed; the same token is used for `procperf`) and `state_unreadable` (the `<source>_enabled` flag could not be read; the tick is skipped and counted as a failure).

**ProcPerf tables:** `ts`, `name` (image name only — **never a command line**), `instances`, `cpu_pct`, `ws_bytes`. Each tick records the **top 10 applications by CPU plus the top 10 by working set** (union, ≤ 20 rows), aggregated across same-name processes (`instances` = how many). `cpu_pct` is the app's share of *total machine capacity* — one saturated core on an 8-core box reads 12.5, matching `$Perf_Hourly` and Task Manager. `$ProcPerf_Hourly` aggregates per `(hour, name)`: `samples`, `instances_max`, `cpu_avg`/`cpu_max`, `ws_avg_bytes`/`ws_max_bytes`. Apps matching a redaction pattern are never recorded. Example — yesterday's CPU-hungriest apps on a device:

```sql
SELECT name, MAX(cpu_max) AS peak, AVG(cpu_avg) AS typical
FROM $ProcPerf_Hourly GROUP BY name ORDER BY peak DESC LIMIT 10
```

**Software tables:** `$Software_Hourly` carries `hour_ts`, `name`, `version`, `publisher`, `arch`, `install_count`, `remove_count`, `upgrade_count`, `downgrade_count` — **machine scope only, no user identity**. The daily/monthly tiers carry the same keys and counts under `day_ts` (or `month_ts`). Example — everything installed or removed on a device in the last 30 days:

```sql
SELECT day_ts, name, version, publisher, install_count, remove_count, upgrade_count
FROM $Software_Daily
WHERE day_ts > strftime('%s','now','-30 days') AND install_count + remove_count + upgrade_count > 0
ORDER BY day_ts DESC
```

**NetQual tables** *(ADR-3017)*: `$NetQual_Hourly` carries `hour_ts`, `proto` (tcp/tcp6), `remote_bucket` (the **only** destination field — a coarse class: `loopback`/`private`/`public`/`unknown`; the raw address is never stored), `process_name` (image name only), `samples`, `rtt_us_sum`/`rtt_us_max`/`rtt_us_min`, `rtt_var_us_sum` (jitter), `lost_sum`/`lost_max` (current-conditions loss), `degraded_samples`, `bytes_in_sum`, `bytes_out_sum`; `$NetQual_Daily` carries the same per day. `$NetQual_Boot` is the per-boot retrospective baseline: `ts` (agent start), `snapshot_id`, `boot_ts`, `window_s` (the pre-Echo window length this boot), `retrans_segs`, `segs_out`, `estab_resets` (since-boot TCP totals), and `if_in_errors`/`if_in_discards`/`if_out_errors`/`if_out_discards`/`if_in_octets`/`if_out_octets` (non-loopback interface totals). Since-boot totals are coarse **context**, never a current-loss verdict.

**NetConn tables** *(ADR-3017)*: `$NetConn_Hourly` carries `hour_ts`, `action` (`connected`/`disconnected`/`wifi_connected`/`wifi_connect_failed`/`wifi_disconnected`/`capability_changed`), `channel` (`networkprofile`/`ncsi`/`wlan`), `category` (`public`/`private`/`domain`, or empty), `capability` (`none`/`local`/`internet`, or empty), `iface_kind` (`wifi` or empty), `reason_code` (WLAN disconnect/fail reason or NCSI change reason), `phy_type`, `auth_alg`, `cipher_alg`, `event_count` and `last_ts` (the newest event in the bucket; backfilled events predate Echo). Every text column is a closed enum token — **no SSID, BSSID, profile name, GUID, or MAC is ever stored**. Example — connectivity/Wi-Fi drops on a device by hour, including before Echo was enabled: <!-- cutover-ok: events dated before Echo was enabled, not a build -->

```sql
SELECT hour_ts, action, channel, capability, reason_code, event_count
FROM $NetConn_Hourly
WHERE action IN ('disconnected','wifi_disconnected','wifi_connect_failed','capability_changed')
ORDER BY hour_ts DESC
```

**MapDrive tables** *(capability-map §3.8):* `$MapDrive_Hourly` carries `hour_ts`, `direction` (`outbound`/`inbound`), `local_mount`, `remote_path`, `remote_host`, `appear_count`, `remove_count`, `historical_count` (mappings seeded once from the registry / fstab / event logs), `first_ts`, `last_ts`, `last_dialect` and `guest_count`; `$MapDrive_Daily` carries the same per day. A currently-mapped persistent drive legitimately counts as **both** historical and appeared. Example — every previously and currently mapped drive, both directions:

```sql
SELECT hour_ts, direction, local_mount, remote_path, remote_host, appear_count, remove_count, historical_count
FROM $MapDrive_Hourly
ORDER BY hour_ts DESC
```

**Registry tables** *(Windows)*: `$Registry_Hourly` and `$Registry_Daily` store `hive`, `key_path`, `value_name`, `action`, `change_count`, `last_data` (the newest value, first 512 bytes; `[REDACTED by Echo]` under a `DefaultPassword` or `AltDefaultPassword` value name), `last_data_type`, `last_actor_image` and `last_ts`. Everything else below describes the event a tick decides before it is folded, in the columns of the retired `$Registry_Live` row; the writer's pid, the attribution marker (`attr:...`), the source, `observed_at`, the old value and the record key are decided and counted (`registry_attr_*` in `status`) but not stored. A change found in a logged-off user's unloaded hive is folded into the same tiers as one from a loaded hive; the offline marker (`source` = `offline`, `detail` = `attr:offline`) is not retained. `$Registry_Live` carries `ts` (unix seconds), `snapshot_id`, `hive` (`HKLM` or `HKU`), `key_path` (below the hive; HKU paths lead with the user SID), `value_name` (empty for `key_removed` and gaps), `action` (`added`, `changed`, `removed`, `key_removed`, `capture_gap`), the NEW value as `data_type`/`data`/`data_size`/`data_truncated`, the type and size of the OLD value as `prev_data_type`/`prev_data_size` (`prev_data` is empty for a change diffed against a baseline this build wrote; a change diffed against a baseline an older build wrote carries the old value's rendered prefix (at most 512 bytes) until that root's baseline is rewritten, and rows an older build wrote keep their old values until retention trims them or `echo.purge_source` runs on the paused source; `prev_data_truncated` = 1 on a row whose `prev_data` is empty means "there was a value, not stored"), `actor_pid`, `actor_image`, `source`, `observed_at` (unix ms of the read that saw the change), `detail` and `record_key`. `actor_pid` and `actor_image` name the process correlated to the change (see *The actor is correlated, not verified* below) and are `0` and empty when none is named. `detail` holds the attribution marker (`attr:...`) on a change row and the explanation on a `capture_gap` row. A column that does not apply is empty or `0`; an empty `data_type` is what tells an absent value (a removal) from a value that is present and empty. `data` follows `registry`-plugin rendering: strings as UTF-8, `REG_MULTI_SZ` joined with newlines, `REG_DWORD`/`REG_QWORD` in decimal, anything else as lowercase hex, capped at 512 bytes of UTF-8 text (`data_truncated` = 1 when cut). `ts` is the key's last-write time when the read saw a plausible one (not after the read that noticed the change), else the end of that read, for a logged-off user's hive as for a loaded one; `observed_at` is always the read. The `Services\bam\State` subtree (the Background Activity Moderator rewrites a per-user value for every program launch) is neither read nor recorded. `source` is `notify` when the key watch fired, `reconcile` when the full re-read (every 12 slow ticks, hourly at the default 300 s) found the change, and `offline` when a read of a logged-off user's unloaded hive found it (see *Logged-off users*). A deletion is recorded as one `removed` row per value followed by one `key_removed` row for the key.

- **Values are stored as read, except two credential names.** The new value of every value added or changed under a watched key is readable through `echo.sql` as `last_data` in `$Registry_Hourly` and `$Registry_Daily` (the newest value only, at most 512 bytes of text), with its type (`last_data_type`) and the writing process's image when attributed (`last_actor_image`), never the old value, its type or its size. A value that has not changed is not readable: the per-key baselines Echo keeps in `echo_state` (`registry:<root>`) hold each value's type, size and an unsalted hash, not its text (for a `DefaultPassword` or `AltDefaultPassword` value, the type only). A baseline written by an older build still holds a rendered prefix of each value (at most 512 bytes) until a complete read of that root rewrites it, once, with no rows (a read that is unreadable or capped keeps the old baseline, and a key under a skipped subtree keeps its entry). **Masked credential names.** A value named `DefaultPassword` or `AltDefaultPassword` (any case, under any watched key, loaded or offline hive) is never stored in any form: `last_data` is `[REDACTED by Echo]`, `data_size` is 0, the baseline entry and the cursor row's held change carry neither a size nor a hash of it, and the writer is still named where correlation finds one (without matching on length). The list is closed at these two names, and no other secret-bearing value is detected: a credential held in any other watched value (a `Run` command line, a third-party policy value) is still stored. Consequences: a content-only change to the value is not a change and writes no row; rows written before the upgrade keep the value in `last_data` until the tier's retention trims them or `echo.purge_source` erases the paused `registry` source; a cursor row an earlier build wrote with such a value held is rewritten masked when the agent starts, at the same position (nothing is replayed); a baseline for a root that stays unreadable keeps its earlier size and hash (and, from older builds, a rendered prefix) until that root is next read; and database files already quarantined, write-ahead log frames and backups are not rewritten. A change that is still waiting for its writer to settle is held in the source's cursor row (`echo_cursor`) with its rendered new value (and its old value only when the baseline came from an older build), which is readable through `echo.sql` until the next slow tick at most. A change held when the source is disabled stays in that row until the source is re-enabled (it is then written `attr:lost-restart` with its original `observed_at`) or until `echo.purge_source` runs on the paused `registry` source. All of it is erased together by `echo.purge_source` on the paused `registry` source.
- **The actor is correlated, not verified.** The key watch finds *what* changed. A write-only Kernel-Registry ETW session (value writes, value deletions and key deletions; never key opens or creates) reports *which process* wrote a value, but its events carry the value name, type and size and not the key. Echo therefore matches each change to the writes of the same value name, type and size inside the time window in which the change must have happened. When exactly one process made such a write, `actor_pid` and `actor_image` name it and `detail` is `attr:corr` (`attr:corr;events:<n>` when that process wrote the value `n` times in the window). That is a lead to verify against `$Process_Hourly`, not proof: a change made without a value-write event (a hive load, a restore, a transacted commit outside the window) can be correlated to an unrelated process that wrote the same name, type and size in that window. So can the `removed` row of a value in a deleted key: deleting a key produces one key-deletion event and none for its values, so each such row can be correlated to an unrelated process that deleted a value of the same name in the window (the `key_removed` row itself never names a process: it is `attr:none` when the session is up and no loss applies, and `attr:off`, `attr:degraded` and `attr:lost-restart` take precedence). So can a change whose own write event reached Echo more than about 5 seconds after the window closed without any counted loss (a starved consumer, a suspend and resume). Any local process can force `attr:ambiguous` on a change by writing a value of the same name, type and size anywhere in the window, because events carry no key name; the contract then names nobody. A standard user can likewise push their own change to `attr:degraded` by writing values fast enough inside one tick to overflow the event buffer past the events of that change's window (a `gap:loss` row records it; the change row is still written). `actor_image` is the name of the process that held the pid when the event was delivered, up to about a second after the write: it is empty when that process had already exited or a newer process held the pid, and under pid reuse it can name a different process for up to five minutes. Every other outcome is marked rather than guessed, and `actor_pid` is `0` with an empty `actor_image` whenever no process is named; `0` means "not named", never "the system made the change". `detail` says why: `attr:ambiguous:<n>` (`n` processes wrote a matching value in the window; none is named), `attr:none` (the session is up, no loss applies and no matching write was seen; a `key_removed` row is `attr:none` on those terms whatever was written, because a key deletion carries no value name to match), `attr:degraded` (write events were lost during the window, see `gap:loss`), `attr:off` (the ETW session is not running: it needs an elevated agent, and without one Echo keeps the key watch alone), `attr:lost-restart` (the change was seen before an agent restart, or before the source was disabled and re-enabled, which discards the events that would have named its writer), `attr:offline` (a logged-off user's hive, which has no key watch and no event stream: nothing is correlated; see *Logged-off users*). When several apply, `attr:lost-restart` wins over `attr:off`, which wins over `attr:degraded`, which wins over the correlation outcome (`attr:corr`, `attr:ambiguous`, `attr:none`).
- **What is not recorded.** A value written and set back between two reads leaves no net change and no row. A change under a key outside the curated list is invisible. Logged-off users' hives are read, not watched: see *Logged-off users* below. A loaded root whose first read hits the read budget (`registry_roots_capped`) is baselined from the part that was read, so the next complete read reports the remainder as `added` once; a logged-off hive whose first read is capped is not baselined at all: it is read again on the next tick as a fresh root, and the first complete read baselines it silently, with no `added` rows. A value larger than 4 MiB is recorded by type and size only (`data` empty, `data_truncated` = 1, `data_size` the full size); a change that keeps its size is not detected. A root read for the first time is baselined silently: a profile Echo had not seen before (a first logon, or a logged-off profile found for the first time) has its `Run`, `RunOnce`, `Policies` and `Winlogon` roots baselined at their first read, so anything written to them between the hive loading and that read (up to one `slow_interval`) is part of the baseline and is not a row. A watched key that is itself a symbolic link is recorded as the link (its link target value), and what the link points at is not followed, so a user who replaces their own `Run` key with a link to another key of their hive hides later writes under the target. A child key this agent is denied read access to (for example a key a user created under their own `Run` or `Policies` key with a restrictive ACL) hides only itself: the rest of its root is read as usual, the values stored for it earlier are kept, and deletions beneath it are not derived until it can be read again. The gap row counts the denied children and names the first three (`+<n> more` counts the rest of the tracked ones); the reader tracks up to 32 such children by name in one root, and any beyond that are counted but not tracked (the row's `detail` ends with `and <n> more not named`). Every later sibling is still read so adds and changes beneath them land, and the read is partial, so no deletion is derived in that root until a read sees fewer. A row is written when a tracked child is new or the number of untracked ones grows, and nothing is written while the count holds steady or shrinks. A child key whose name contains U+0000 is never opened (the registry API would stop at the NUL and open a different key); it is reported like a denied child, with the NUL shown as `<NUL>` in the gap row (the row text is lossy; the exact name stays in the cursor). A value or key name that is not valid UTF-16 (a lone surrogate) is stored under its own identity: the replacement character followed by the surrogate's four hex digits, and a name that really contains U+FFFD is stored with it doubled, so two names never share a stored identity. Names are case-exact: renaming a value or key to differ only in case is a removed and an added row (accepted behaviour, no case folding). A child that becomes denied after the root was last read is found at the root's next read, which is the full re-read (every 12 slow ticks, hourly at the default 300 s) at the latest, because the watch reports added, removed and written keys and values but not permission changes. `capture_gap` rows (`gap:restart`, `gap:disabled`, `gap:cursorlost`, `gap:baselinelost:<root>`, `gap:unreadable:<root>`, `gap:loss:<n>`, `gap:commit_stalled:commit:<since>:<now>`) mark the stretches where capture was interrupted, a baseline was lost, part of a root could not be read, or write events were lost: a `gap:unreadable:<root>` row is written when a root cannot be read (the root itself, or any key beneath it other than an access-denied child), and when a child key under a root is newly denied (the set of denied child keys gains a member, or the number of denied children past the 32 tracked ones grows; its `detail` names the first few); only an access-denied child is isolated, and every other read failure beneath a root makes the whole root unreadable. Nothing is written while the situation holds steady, shrinks or clears. A `gap:commit_stalled:commit:<since>:<now>` row is written by the first tick that commits after one or more ticks whose commit failed: `since` and `now` are the reader-clock FILETIME stamps (100 ns units) of the first failed tick and of this one, so the row names the stretch in which changes were read late and their writers may not have been observed. A restart during the failures loses `since`, and no such row is written (the restart gap row remains). A `gap:loss:<n>` row is written when `n` write events were lost since the previous tick (the event buffer overflowed, the kernel session dropped events, an event could not be decoded, or the session could not be queried); every change whose time window overlaps the loss is then written `attr:degraded` instead of naming a process.
- **Logged-off users (offline hives).** *Windows only.*
  - *What is read, and when.* The five per-user roots (`Run`, `RunOnce` and `Winlogon`, and `Policies` under both `Software\Policies` and `Software\Microsoft\Windows\CurrentVersion\Policies`) of each profile whose hive is not loaded and whose path the profile-list walk can resolve (see *Which profiles*) are baselined and diffed through the same guarded offline-hive mount the other per-user plugins use, once per hive on the hourly tick: every 12 `slow_interval`s, which is hourly at the default 300 s and ranges from 6 minutes to 24 hours across the allowed intervals. They keep the same root names as when the user is logged on, so one baseline carries across logoff and logon. A restart does not mount settled hives again. A hive is read sooner only when it has never been read (a profile found for the first time, a re-enable), when its last read hit the read budget (it is mounted again on the next tick, every tick while it stays capped; a first read that is capped is not trusted as a baseline until a read completes, and a capped read of a hive that already has a baseline derives no deletions; a hive can stay capped for good, for example when more than 32 of its child keys deny read access or a root exceeds the 20000-key or 50000-value read caps, and then costs one mount every tick, and one baseline write every tick as well when its first read was the capped one), or when an earlier mount of it was not attempted or was cut off by the budget (retried on the next tick). A hive refused at its first sight, or by the guard later, waits for the hour like any other: switching the source off and on does not retry it, it is re-baselined silently at its next read.
  - *What a change means.* Each change is decided with `source` = `offline` and `detail` = `attr:offline`, is folded in the tick that reads the hive (usually the hourly tick; also the tick of a retry after a capped or interrupted read, or the first tick a path is known) and never names a process: an unloaded hive is changed by file-level tools or by another process's mount, not by a registry write this session can attribute. `ts` is the key's last-write time when the read saw a plausible one, else the time of the read (`observed_at` is always the read): the change may predate the read by up to the whole interval, and may predate the logoff (a value the user changed in the last interval before logging off, which no read saw, appears here). The key's write time is the key's, not the value's: another value written in the same key moves it. Yuzu's own audited `registry.set_user_value` and `registry.delete_user_value` on a logged-off hive also appear as unattributed changes; the audit log holds the writer. Once folded, the change is counted exactly like one from a loaded hive: the offline marker and the read time are not retained, so a stored bucket cannot be told apart from a loaded hive's.
  - *Which profiles.* Each profile the profile-list walk can resolve a path for. The walk reads at most 512 entries: on a host with more, the profiles it reaches are read and `registry_offline_discovery_incomplete` stays `1`, and because an incomplete walk never removes scope, a profile deleted from such a host is never dropped. A profile already known whose entry has no path yet (one that has just logged off, or one whose own list record cannot be read) has no path for now: it is not read, `registry_offline_roots_deferred` counts it, and it is walked again every tick until a walk supplies the path. A path first learned or changed for a known profile is taken only when a second walk in the same tick lists the same path; otherwise its previous entry stands (a pathless one stays pathless and deferred) and the next tick walks again. A profile found for the FIRST time whose `ProfileImagePath` is absent or unreadable is different: it has no roots in scope, so it is not read, and no health key, row or log line reports it until a later walk supplies the path. Virtual service accounts (`S-1-5-80-`, `-82-`, `-83-`, `-90-`, `-96-`) and the well-known system accounts (`S-1-5-18`, `-19`, `-20`) are never read, and one whose hive unloads leaves scope silently, since it was never a logged-off user. A `<sid>.bak` leftover is never mounted, and the path that a profile's list record gives when it sits beside one (the signature of a temporary profile) is never mounted either, so a logged-off user's baseline is never diffed against a temporary profile's hive. While the pair persists, a profile with a known path keeps being read from that path (mounted when due); one with no path yet is not read: a known entry still without a path is counted by `registry_offline_roots_deferred` and walked again every tick, and a profile first seen beside a stale leftover is reported by nothing for as long as the leftover exists. A profile on a network share or another non-fixed drive is refused by the file guard, so a roaming or redirected profile is a permanent refusal. A profile list that cannot be read completely never removes a logged-off profile from scope: the known profiles stay and are re-read from their recorded path, and a profile is dropped only when two complete walks in the same tick both omit it, a user who has just logged off included; a profile either walk lists is kept, and a second walk that is incomplete removes nothing. A user who logs off while the list cannot be read completely keeps their baseline too, and is read at once on the first tick two walks in that tick list their path.
  - *Scheduling.* Within a tick the loaded roots (HKLM and the loaded hives) are read first, so a queue of logged-off profiles can never starve them; the hives share what is left of the 10-second read budget, one mount each, hives that were deferred earlier first and then the one whose last read ended longest ago. Assuming a mount of about a second (the real cost depends on the host and has not been measured), some ten hives fit one tick: with many logged-off profiles the tail is read over the following ticks. There is no guarantee that every hive is read within its interval: how soon a hive is read depends on the budget the loaded roots leave and on the cost of each mount, and `registry_offline_roots_deferred` shows the backlog.
  - *Logon and logoff.* When a user logs off, their baseline and scope stay; nothing from their loaded life holds back the event buffer. When a user logs on, the first read of their loaded roots happens in that tick and is diffed against the offline baseline, so a value the logon itself removed (a `RunOnce` entry consumed at logon) is a `removed` row, `attr:lost-restart` when no change notification was pending for the root (when one was, the row is an ordinary `notify` row, attributed like any loaded change), and a user who logs off and back on is no longer silently re-baselined. A user who logs off after the tick took its snapshot of the loaded hives is read for that tick as `hive_unloaded` (see *Offline read outcomes*) rather than as deleted: the baseline is kept, each root writes one `gap:unreadable` row naming it, and from the next HKU refresh the profile is a logged-off hive, read at the next hourly tick. A profile first found as a logged-off profile, at the first start after an upgrade or when the source is enabled, is baselined silently: the upgrade date is the start of offline coverage for that user.
  - *Side effects on the host.* Each mount enables `SeBackupPrivilege` and `SeRestorePrivilege` for its duration and holds the profile's `NTUSER.DAT` exclusively, expected to be short but not measured. A user who logs on, or a scheduled task or service that loads the same profile, in that window can fail to load it and be given a temporary profile; a measurement of the hold on a real host is still to be made. A mount that never returns is waited on for at most 30 seconds, but its worker keeps the offline-hive lock (shared with the other per-user plugins) and the hive file locked until it does, and no further mount is tried, from this source or the mapped-drive history, while it runs. A hive that cannot be unloaded leaves the profile's `NTUSER.DAT` locked until it is released: the agent log carries `hive unload failed for <sid> (mount HKU\<name>)` at info on every occurrence and a warning on the first; run `reg query HKU` for a `YUZU_HIVE_*` key and `reg unload HKU\<name>` to release it. When the agent starts the registry source (whether or not `registry_enabled` is on) it unloads every `YUZU_HIVE_*` mount an earlier run left behind (an agent killed mid-mount, or an unload that failed), so a restart is the usual recovery: each mount released is logged at info (`unloaded leftover hive mount HKU\<name>`). A mount whose unload is refused or fails (a holder has it open, or it was already gone) is never forced; it is logged as a warning naming it and left for `reg unload`. If the agent account lacks `SeRestorePrivilege`, nothing is attempted and one `privilege_missing` warning names the leftover mounts. The sweep is one attempt per start: a refused unload, a missing privilege or an exception completes it, and whatever it missed waits for the next agent start or `reg unload`. A listing of HKEY_USERS that fails or does not settle (two consecutive reads of it never return the same names) is the one case retried: the sweep unloads nothing and the agent log carries one `hku_list_incomplete` warning naming the cause, the sweep runs once more before the next offline mount, and if that listing fails too a second warning is logged and the sweep completes. A host that never mounts a logged-off hive does not retry: what the sweep missed waits for the next agent start or `reg unload`. It takes the same offline-hive lock as a mount and the same 30-second bound, and runs when the registry source starts; when it cannot run then (the mount gate is closed because the plugin module could not be pinned or a mount worker is still running, or the call was rejected or timed out) it runs before the first offline mount instead, and a `YUZU_HIVE_*` mount a sibling plugin left in the same agent is swept with it. Mounts are not audited one by one: the latest read time and status per root are in the `echo_cursor` row.
  - *Who can read what this stores.* The values under these roots belong to other users and are stored as read (apart from the two masked credential names), as for loaded hives: the newest new value of every added or changed value is in `last_data` in `$Registry_Hourly` and `$Registry_Daily` (at most 512 bytes), readable through `echo.sql` (`Infrastructure:Read`), never the old value, its type or its size; the `echo_state` baselines (one per root, not bounded by tier retention) hold each value's type, size and an unsalted hash, not its text (a baseline an older build wrote also holds a rendered prefix until a complete read rewrites it). The cursor row also lists `[sid, ProfileImagePath]` for each logged-off profile in scope (not capped in number, and kept until `echo.purge_source` or the profile leaves scope), and a profile path names the user. A logged-off user's changes are folded into the same hourly and daily tiers as a loaded hive's, so they age out with those tiers' retention, and the byte budget can remove their hourly buckets older than 48 hours like any other registry bucket (see *The database byte budget*). `echo.purge_source` on the paused `registry` source erases all of it.
  - *Upgrading.* The first start of an agent that reads logged-off hives, after one that did not, mounts each logged-off hive in scope once (the read budget spreads that over a few ticks on a host with many) and baselines it silently (no `added` rows; an agent without the backup and restore privileges instead writes one `gap:unreadable` event for each of up to five roots of each hive at first sight, see *Offline read outcomes*); mounts then recur on the hourly tick for each logged-off profile in scope, on by default, with no offline-only switch (`registry_enabled=false` stops the whole registry source). The schema migration that folds the earlier raw capture rows into the roll-up tiers carries the registry baselines (`echo_state`) and the cursor row (`echo_cursor`, with its list of logged-off profiles) forward unchanged, so it re-baselines no loaded or logged-off root. To remove what is stored for logged-off hives, set `registry_enabled` to `false`, then run `echo.purge_source` with `source` set to `registry` (the agent refuses to purge an enabled source); the purge erases the whole registry source, loaded hives included, because the tiers do not record which kind of hive a change came from.
- **Timing.** A change is read at the slow tick that sees it. Its row is written in that same tick once its writer is settled, which means the write events for its time window have all arrived (they can trail the write by a few seconds). A change whose window closed less than about 5 seconds before the tick is held and written at the next tick instead, and so is every change found without a key-watch notify (a root with no live watch, or the hourly full re-read), because its window runs to the end of the read. Two kinds of change are written in the tick that sees them: one whose marker cannot depend on a later event (`attr:off`, `attr:lost-restart`), so after an agent restart the whole re-read is written at once, and a logged-off user's change (`attr:offline`). A loaded-hive row therefore lands within two `slow_interval`s of the change (600 seconds by default), usually within one. A logged-off user's row lands when its hive is next read, which is every 12 `slow_interval`s (hourly at the default 300 s, up to 24 hours at the longest allowed interval) and later still while the read budget defers it; it is not bounded by the two-interval claim. `observed_at` is when the read saw it, not when it was written to the registry.
- **Health.** `echo.status` reports `registry_capture_method` (`notify+etw` while the ETW session runs, `notify` when it does not, `none` before the first tick), `registry_watch_roots` and `registry_watch_roots_unarmed` (live roots only: a logged-off user's root has nothing to watch), `registry_roots_unreadable` (every root, offline roots included; subtract `registry_offline_roots_unreadable` to get the loaded roots) and `registry_roots_capped` (every root, offline roots included; there is no offline-only capped count to subtract, so tell a capped logged-off hive from a capped loaded root by the per-root status in the `echo_cursor` row), `registry_offline_roots` (logged-off roots in scope), `registry_offline_roots_unreadable` (of those, the ones whose last read failed), `registry_offline_roots_deferred` (of those, the ones waiting for their next mount: the tick's read budget ran out, the mount was not attempted, or the profile has no readable path yet; 0 on a small host, non-zero for part of every hour on a large one, and never 0 above roughly 120 logged-off hives at an assumed second per mount; on a small host a value that stays non-zero while `registry_offline_discovery_incomplete` is `0` means a closed mount gate or a profile with no readable path, so look for the `pin_failed` or `prior_mount_still_running` warning in the agent log (see the outcomes table below) and restart the agent), `registry_offline_discovery_incomplete` (`1` while the last profile-list walk was incomplete and the known profiles are being kept; the walk is repeated every tick until one completes, and a host with more than 512 profile-list entries stays at `1`), `registry_etw_events` (write events the session delivered since the agent started), `registry_etw_dropped` (events evicted from the 65536-event buffer), `registry_etw_lost` (events the kernel session or the decoder lost, plus failed session queries), and `registry_attr_attributed`, `registry_attr_ambiguous` and `registry_attr_none` (rows written with a named process, with several candidates, and without a named process for any reason other than ambiguity: `attr:none`, `attr:off`, `attr:degraded`, `attr:lost-restart` and `attr:offline`, since the agent started). A root that is unreadable or capped keeps its last good baseline and is retried; it is never reported as removed, and a root that cannot be read at all is also reported once as a `gap:unreadable:<root>` row. A root is capped when its read hit the read budget or when a key under it was written to while it was being read (a partial read derives no deletions; the root is read again at the next tick). A root that was read completely once while loaded keeps the event buffer from releasing events newer than that read (an offline root never does: its read does not advance the floor, and when a user logs off their root's earlier floor is dropped), so an idle root holds it back by up to an hour (every loaded root is re-read hourly) and one that then stays unreadable or capped holds it back for as long as it does. The buffer holds 65536 events: a root last read an hour ago fills it at about 18 registry writes per second across the host, and one last read ten minutes ago at about 110 per second. Past that the oldest events are evicted, `registry_etw_dropped` rises on every tick, `gap:loss` rows recur, and the changes the hourly re-read finds are written `attr:degraded`. If `registry_etw_dropped` keeps rising, check `registry_roots_unreadable` (less `registry_offline_roots_unreadable`) and `registry_roots_capped` first (an offline root never holds the buffer back, but a capped one is counted in `registry_roots_capped` and cannot be subtracted: see the per-root status in the `echo_cursor` row): a loaded root stuck in either state is the one holding it back furthest. `registry_watch_roots_unarmed` counts roots with no live watch: a root whose key does not exist (for example most of the per-user keys of the `S-1-5-18`, `S-1-5-19` and `S-1-5-20` service accounts) and any root past the 62-watch limit, which are read on every full re-read instead. It is normally non-zero on some hosts; the signal that the watcher itself has stopped is `registry_watch_roots_unarmed` equal to `registry_watch_roots`. The fifteen keys are written only when a value changes, so on a quiet host they look frozen. To tell a quiet source from a stalled one, read `registry_last_collect_ts` (epoch seconds of the last committed tick; `SELECT value FROM echo_config WHERE key = 'registry_last_collect_ts'` through `echo.sql`), which should be no older than a few `slow_interval`s, and the collect output, which carries `echo|collect_registry|0|capture_incomplete` on a tick that could not complete (also reported as `registry_last_status` in `echo.status`). The ETW session is named `YuzuEchoRegistryEtw-<agent pid>` and outlives an agent that crashed or was killed, holding one of the host's limited trace-session slots until it is stopped or the host restarts; only an agent that gets the same pid again stops it by itself. `logman query -ets` lists the `YuzuEcho*` sessions and `logman stop <name> -ets` removes a leaked one. An agent that ran the key-watch-only build without elevation stays that way after the upgrade: `registry_capture_method` stays `notify` and every row says `attr:off` until the agent runs elevated.

**Offline read outcomes.** A hive that cannot be read produces one `gap:unreadable:<root>` event for each of its five roots when it first fails, none while it keeps failing, and keeps its baseline. The event's `detail` names the reason as `offline:<token>`, or `hive_unloaded` for the one live case below. The roll-up counts the event (a `capture_gap` bucket with an empty hive, key path and value name; `SELECT hour_ts, change_count FROM $Registry_Hourly WHERE action = 'capture_gap'` through `echo.sql` shows when they happened) and does not keep the reason; a non-zero `registry_offline_roots_unreadable` in `echo.status` says a hive is failing now, and the agent log carries the warnings named in the table. What each token means:

| Token | Meaning | Gap event | Retried |
|---|---|---|---|
| `hive_path_unc`, `hive_path_not_fixed`, `hive_path_too_deep`, `hive_path_reparse_ancestor`, `hive_path_redirected`, `hive_reparse_point`, `hive_hardlinked`, `hive_not_regular`, `hive_not_resident`, `hive_owner_unexpected`, `hive_oversized`, `hive_sidecar_reparse`, `hive_sidecar_hardlinked`, `hive_sidecar_count`, `hive_identity_changed`, `hive_stat_failed:win32_<n>` | The hive-file guard refused the file (for example a roaming or redirected profile, a link, an oversized file, or, for `hive_owner_unexpected`, a file owned by an account other than the profile's user, SYSTEM or Administrators). | one per root | next hourly tick |
| `not_found`, `privilege_missing`, `mount_failed` | The profile folder has no `NTUSER.DAT`; the agent could not enable the backup and restore privileges (the account the agent runs as lacks `SeBackupPrivilege` or `SeRestorePrivilege`; the `echo.*` row of `docs/agent-privilege-model.md` says which account needs them, and on a non-elevated agent each logged-off hive's first sight writes this gap row for each of its five roots); the load itself failed (`mount_failed` carries no Windows error code). The start-up sweep of leftover mounts needs `SeRestorePrivilege` alone and reports a missing one as a `privilege_missing` warning in the agent log (no gap row). | one per root | next hourly tick |
| `timeout`, `exception` | The mount did not finish within 30 seconds (its worker keeps running; later mounts are not tried until it returns); an unexpected failure inside the mount. | one per root | next hourly tick |
| `mount_rejected`, `skipped_after_timeout`, `skipped_after_rejection`, `pin_failed`, `prior_mount_still_running` | The mount was not tried: the shared worker ceiling was full, an earlier mount (or the start-up sweep) that tick timed out, the plugin module could not be pinned, or an earlier worker is still running. | none; `registry_offline_roots_deferred` counts them. After `pin_failed` restart the agent: no hive is mounted by either source until then. `prior_mount_still_running` clears when the stuck mount returns; if it never does, restart the agent. The agent log warns on each `mount_rejected` and, once per closing of the gate, on `pin_failed` and `prior_mount_still_running`; the `skipped_after_*` tokens log nothing, except that a start-up sweep that halts the tick warns once (`sweep of leftover hive mounts did not complete`) | next tick |
| `hive_unloaded` (no `offline:` prefix) | A loaded profile's hive was unloaded (the user logged off) after the tick took its snapshot of the loaded hives and before this root was read: the root is unreadable for this read and its baseline is kept, instead of the root being read as deleted. | one per root | next tick, as a loaded root while the snapshot still lists the hive; once the profile is a logged-off hive, at the next hourly tick (its baseline is kept, and it counts in `registry_offline_roots_unreadable` until then) |

### Querying with SQL

Use the `echo.sql` action to execute SELECT queries against warehouse tables:

```
POST /api/v1/instructions/execute
{
  "plugin": "echo",
  "action": "sql",
  "parameters": {
    "sql": "SELECT hour_ts, name, user, start_count, stop_count FROM $Process_Hourly ORDER BY hour_ts DESC LIMIT 50"
  }
}
```

Queries read the roll-up tiers (see [Roll-up is the only mode](#roll-up-is-the-only-mode)): `$<Source>_Hourly` is the finest, and a query over a `$<Source>_Live` name fails with `unknown table`.

Pre-built queries are available in `content/definitions/echo_warehouse.yaml`, covering common use cases like recent processes, TCP connections by process, listening ports, hourly summaries, service state changes, user sessions, and process trees.

### Maintenance cycle

There is no aggregation pass: the fold writes every tier as the event arrives. The warehouse runs a maintenance cycle every 15 minutes. Each cycle:

1. Enforces retention on each tier (clock-guarded, at most 5000 rows per table per pass)
2. Enforces the database byte budget, runs the one-off VACUUM check and trims the write-ahead log (see [The database byte budget](#the-database-byte-budget))
3. Once a week, sweeps the string dictionary of entries no tier refers to any more (2 seconds at first; a sweep whose scan does not finish is counted in `dict_gc_starved_total` (with `dict_gc_starved_streak` and the attempt time `dict_gc_last_attempt_ts`) and retried a day later with a longer limit, 4 s and then 8 s)

To force an immediate cycle, use the `echo.rollup` action. It still replies `echo|rollup|0|rows_aggregated`; the count stays so a stored client keeps parsing it.

### Safety controls

SQL queries are validated at multiple levels:

- **Server-side:** Only SELECT statements are permitted. A keyword blocklist rejects INSERT, UPDATE, DELETE, DROP, ALTER, CREATE, ATTACH, DETACH, PRAGMA, VACUUM, and REINDEX.
- **Agent-side, before the query is prepared:** `echo.sql` refuses `WITH` (common table expressions), `NATURAL` and `USING` as whole words outside string literals, comments and quoted identifiers, with `query contains forbidden keyword: <word>` (a query that starts with `WITH` gets `only SELECT queries are allowed`), and refuses bound-parameter markers (`?`, `$x`, `:x`, `@x`, `#x`). A join is written with `ON`; a subquery or window function expresses what a CTE would. These are refused because the authorizer below cannot see what they read.
- **Agent-side:** Queries run on a dedicated **read-only** SQLite connection guarded by a `sqlite3` authorizer. Only `SELECT` against registry-known warehouse tables is permitted (reference them by the `$`-prefixed names: `$Process_Hourly`, `$TCP_Hourly`, etc.); `PRAGMA`, `ATTACH`, schema-table reads (`sqlite_master`) and writes are denied at prepare time; common table expressions (`WITH`) are refused before the query is prepared. `$`-prefixed names are translated to physical names in code and inside quoted identifiers, never inside a string literal or a comment. Only a single statement is allowed, and queries exceeding 4KB are rejected. A blocked query returns `query rejected: operation or table not permitted` — for schema discovery use the `$`-prefixed warehouse table names rather than `PRAGMA`/`sqlite_master`.
- **Agent-side, statement deadline:** a statement is interrupted after **10 seconds** of execution (checked every 1000 SQLite VM steps) and the query fails with `query exceeded the 10 s statement deadline`; the rows read so far are discarded, never returned as a complete result. The bound covers execution only, not the wait for another query running on the same connection or a busy wait on the database (`busy_timeout`, below). A statement error part-way through is likewise an error, not a shortened result. The deadline is fixed and not configurable. A query that hits it should be narrowed (a tighter time range, or a `LIMIT` on an inner query).

## Data storage

Echo events are stored in `{data_dir}/echo.db` (SQLite), where `data_dir` is the agent's configured data directory. The database uses:

- WAL journal mode for concurrent performance
- `busy_timeout=5000` for thread safety
- `secure_delete=ON` to zero deleted data
- `auto_vacuum=INCREMENTAL` on a database created by this version, so freed pages can be handed back to the operating system without a rebuild (a database created earlier is converted once, see [The database byte budget](#the-database-byte-budget))
- `journal_size_limit` of 16 MiB, so the write-ahead log file is cut back to that size whenever a checkpoint resets it
- On Linux and macOS, `echo.db` and its `-wal`/`-shm`/`-journal` files are set to owner-only (0600) each time the database is opened. On Windows the agent creates or re-secures the same four files with a protected DACL before SQLite opens them (SYSTEM, Administrators and the agent service account only, no inheritance from `C:\ProgramData\Yuzu`), so local standard users cannot read them; an upgraded database is re-secured on its first open. A quarantined set keeps the protected ACL: a sidecar that had to be copied rather than renamed is re-secured after the copy, best effort, and a failure is logged. A name in the quarantine set owned by another account or carrying more than one hard link is left as it is and logged. A file in that set owned by any other account, or carrying more than one hard link, is treated as planted: a sidecar is removed and re-created (only its own name in the state directory is removed), and a foreign-owned or hard-linked `echo.db` stops the open, with the file, its owner and the remedy in the agent log. When `echo.db` itself is the agent's own: a sidecar the agent cannot examine is replaced, like any other sidecar that is not the agent's own. An entry that cannot be removed fails the open with a refusal that names it. When a removed sidecar that the agent could look at held data, a second `EchoDatabase:` warning gives its size and says that it was removed unread. Beside an existing `kv_store.db` or `echo.db` that the agent could open, that showed no foreign owner and no second name, and whose owner still did not read back as an accepted one (for example after a failed owner read, or on a volume that does not report persistent ACLs), no sidecar is removed or replaced: one that fails the owner or link check fails the open with a refusal that names it, and stays in place. A `kv_store.db` or `echo.db` that cannot be opened to check it, for a cause other than access denied, fails the open with a refusal that names it, and nothing beside it is changed. The owner test needs a volume with ACLs: where the owner cannot be read (FAT, exFAT) it is no evidence and refuses nothing. For a foreign-owned `echo.db`, do not adopt it: move `echo.db` and its `-wal`, `-shm` and `-journal` files aside or remove them, then restart the agent (the history in them is lost). Beside an un-adopted `tar.db` on Windows the agent already does this itself and no operator visit is needed (see "Both `tar.db` and `echo.db` exist" in `docs/user-manual/upgrading.md`); this manual step is for a foreign-owned `echo.db` with no `tar.db` beside it. The same applies when the agent now runs as a different account from the one that created the files and that former account is neither SYSTEM nor an administrator: the files stay owned by it, and `icacls <file> /reset` does not change an owner. Adopt them only after comparing the owner SID the log names with the former agent account's SID (a local standard user's `S-1-5-21-…-1xxx` is the planted case) and finding that same owner on all four files; otherwise move the set aside. To adopt them, an administrator first runs the [file check](upgrading.md#check-the-files-before-you-change-them), goes on only as its stop rule allows, and then runs both commands under **Before any change of the agent's account** in the upgrading guide on each of the four `echo.db` files that the check printed: the first sets the owner to the Administrators group (not to the administrator's own account, which the agent refuses too) and the second grants the new account full control. When LocalSystem or an administrator account created the files, no owner is named, because those owners pass the owner test: the log shows `could not open <file> to secure it (error 5)` followed by `failed to open echo.db`, and the remedy is to move the four files aside or, to keep the database, have an administrator run the [file check](upgrading.md#check-the-files-before-you-change-them), go on only as its stop rule allows, and run both commands under **Before any change of the agent's account** in the upgrading guide (not the grant alone) on each of the four `echo.db` files that the check printed. For a hard-linked file, remove the other link, which `fsutil hardlink list <file>` names; the database and its history are kept that way, unlike moving the file aside (unless the other name is an `echo.db.corrupt-<epoch>` left by an interrupted quarantine: that file is corrupt, so remove that name and never `echo.db`, as described under the corrupt-database refusal above). A file whose permissions deny the agent the right to change them gets the same two checks and keeps its permissions if it passes. A handle opened before the upgrade keeps its access until it is closed. Apart from `kv_store.db` and its sidecars, which carry the same protection on Windows, every other file in the state directory keeps the directory's inherited ACL (see `docs/agent-privilege-model.md`)
- One unique index per roll-up table on its bucket and keys, which is also what retention and the budget walk

**An `echo.db` that cannot be shown to be owner-only is not opened.** This holds on every OS. On Linux and macOS the mode of `echo.db` or one of its sidecars cannot be set to 0600. On Windows the owner-only access list could not be built, or a pass left a file whose access list was not shown to be owner-only or whose owner could not be read. The Echo plugin does not load: the agent log carries `ECHO: failed to open db:` followed by a refusal that names the file and the cause, and Echo captures nothing until a later start opens the store. It falls at one of two points:

- **Before SQLite is asked for the file.** `echo.db` is not opened, read or moved, and the directory is as it was. The one change the securing pass can have made on Windows is the replacement of a sidecar that failed the owner or link test beside an `echo.db` that is the agent's own; the refusal names that sidecar.
- **At the end of the open.** The schema steps have run, the connection is closed, and nothing is moved or quarantined. After a quarantine, a refusal before the reopen leaves the corrupt file aside and no new `echo.db` opened.

A refused store is never quarantined: quarantine is for a corrupt database only. An absent sidecar is not a refusal at either point, and an absent `echo.db` is not one at the first. Once the cause is removed (for example, the agent account is granted the right to change the file's permissions), the next start reads the stored rows.

### The database byte budget

`db_budget_bytes` (default 262144000, minimum 33554432; set with `configure`) caps what `echo.db` holds. The figure compared with it is `db_size_bytes` in `status`: the used database pages plus the write-ahead log file. Free pages inside the file are reusable and are not counted, so `db_size_bytes` is not the file's size on disk. Lowering `db_budget_bytes` deletes history on the next maintenance pass (within 15 minutes) and cannot be undone: it permanently deletes the oldest eligible history before its tier's retention limit, and raising it again does not restore it. The setting itself is reversible and gated like every other `configure` key; the deletion is the maintenance pass's, which is classified destructive.

The cap is **hard for eligible data pages and soft for the write-ahead log**. The pass stops only when used data pages are at or under the budget less a 16 MiB allowance for the log (the target), and it removes only eligible rows, so rows that are never removed (listed below) can hold used pages above the target. The log file is cut back to its limit only when a checkpoint resets it, and an `echo.sql` query that is still reading holds the log open, so data plus log can sit above the budget until that read ends. The overage is reported, never hidden: `budget_over_bytes` in `status` is how far used pages plus the log sit above the budget when `status` runs (0 within budget; `unknown` when the size or the setting cannot be read). It is measured then, not cached from the last pass.

**What is removed** (on the 15-minute maintenance pass, after retention, and, when the database is far over budget, in the catch-up slices described below): **hourly rows older than 48 hours** (5 days for `procperf`), from the hourly table holding the most rows, oldest bucket first. The fold stores roll-ups only, so there is no raw tier to take first, and the daily and monthly rows that carry the same events at a coarser grain are never touched.

**Never removed:** daily and monthly rows, the `usage` tables, `netqual_boot`, any source that is paused, or errored while paused (an unreadable `<source>_enabled` value counts as preserved); an errored source that was never paused is evictable, and everything while `db_budget_bytes` holds a value that is not a usable budget (the pass is skipped, see below). If those alone exceed the budget, `budget_over_bytes` shows it.

Each pass runs in batches of 1,000 rows, each batch in one transaction together with its counter, and stops at the target or after 2 seconds. A table whose size probe or delete fails is skipped for the rest of that pass while the others continue; the pass then counts as failed and is retried at the next maintenance pass, with no catch-up. While an `echo.sql` read holds the log above 16 MiB the pass pauses, and the next maintenance pass retries. When a pass runs out of time with the database still over the target and rows left to remove, each fast collection tick runs one more slice of at most 2 seconds until it is under (the slices use the clock reading of the maintenance pass that started them, so a clock that jumps forward in between cannot widen what they remove; the next maintenance pass checks the clock again), so a database far over budget converges over successive passes and fast-tick slices rather than in one pass. `budget_evicted_hourly_rows_total` counts the rows removed over the life of the database and survives restarts. A slice that finds the wall clock stepped back below the reading it was started with stops instead of removing rows; the next maintenance pass decides. If the retention clock guard refused the pass's clock reading, the budget pass is skipped for that pass and counted as `retention_guard|__budget__|<n>`.

**Returning space to the operating system.** After a pass, Echo returns free pages to the operating system in 256-page steps (about 1 MiB each) while the pass's 2-second deadline allows (at least one step), and checkpoints the log (a full truncating checkpoint when rows were removed or the log passed 16 MiB, a passive one otherwise; a checkpoint that finds a reader holding the log gives up at once and is retried on the next pass). A database created by an earlier version has no incremental auto-vacuum, so eviction frees pages inside the file but the file does not shrink. Once used pages are at or under the target (the budget less the 16 MiB log allowance), or once eviction has nothing left to take, and the free pages are at least 32 MiB and a quarter of the file, the maintenance pass runs one `VACUUM` to convert it. The `VACUUM` rewrites the used pages, so its duration follows the used data at that moment (at or under the target, or the exempt data that remains once eviction has nothing more to take), not the file size; collectors, `status` and `configure` wait for it, and the agent log records its duration (`auto_vacuum conversion finished in N ms`). It needs **twice that used size free** on the volume; without that, or when the `VACUUM` itself fails, `db_auto_vacuum|deferred` is reported and the check is retried at most once a day. The deferral marker is written before the `VACUUM` and cleared when it succeeds, so `db_auto_vacuum` reads `deferred` after a failed or interrupted conversion. `db_auto_vacuum` reads `incremental` (converted or created by this version), `none` (an older file that has not needed the conversion yet) or `deferred` (a conversion was wanted and could not run; it stays `deferred` until a conversion succeeds, even if the free pages have since been reused and nothing is due).

#### If `budget_over_bytes` stays above 0

`budget_over_bytes` is above 0 for one of these reasons:

- A long `echo.sql` read pins the log. It clears at the next checkpoint after the read ends.
- An eviction pass failed. The next maintenance pass retries it.
- A pass was skipped because the retention clock guard refused this pass's clock, shown as `retention_guard|__budget__|<n>`.
- `db_budget_bytes|unknown`: the setting could not be read, or holds a value that is not a whole number of at least 33554432 (damaged or edited outside Echo), so the pass is skipped and retried; the agent log says which. Re-set it with `echo.configure db_budget_bytes=<bytes>`.
- A catch-up is still draining a database far over budget.
- Only rows that are never removed are left: hourly rows under 48 hours (5 days for `procperf`), daily and monthly rows, the `usage` tables, `netqual_boot` and paused sources (including errored ones that were paused).

To bring it down, raise the budget (`echo.configure db_budget_bytes=524288000`), or pause a heavy source and run `echo.purge_source` on it; a paused source is exempt from the budget, so pausing alone frees nothing, and the purge erases every row of that source permanently. `<source>_oldest_ts` in `status` shows how far back each source still reaches; a query result carries no marker for removed rows, so an empty or short result inside a tier's retention window can mean the rows were evicted. To find affected hosts across a fleet, dispatch `echo.status` to the group and filter for `budget_evicted_hourly_rows_total` above 0 or `budget_over_bytes` above 0; nothing server-side aggregates them.

### What a tier counts

The events folded into the tiers are bounded at the point of writing as well as by the budget:

- **`tcp`**: a socket first seen already closing (`TIME_WAIT`, `CLOSE_WAIT`, `FIN_WAIT1`/`2`, `LAST_ACK`, `CLOSING`, `CLOSED`, plus Linux `CLOSE` and Windows `DELETE_TCB`) is one `connected` row, state as seen, per process, remote address and remote port per hour; repeats are dropped and no `disconnected` row follows. A tracked socket moving into a closing state writes one `disconnected` row. A closing socket that vanishes adds nothing. A closing socket that returns to a non-closing state (the 4-tuple was reused) writes `connected`. For outbound connections the hourly `connect_count` for these sockets is therefore **distinct remotes per process per hour**, not sockets; an inbound socket first seen already closing is one row per client socket per hour, because the remote port is the client's ephemeral port. `process_name` is filled from the process source's pid map when the collector could not name the socket (a paused process source leaves it empty; `TIME_WAIT` sockets have pid 0 and stay unnamed). On macOS the `nstat` event stream writes one open and one close per flow; an `nstat` open event carries the descriptor's TCP state, and an open first reported already closing is stored once per hour per process, remote address and remote port, sharing the poll path's per-hour set (the dump of existing flows at each subscription repeats on every agent restart). Only open events go through that rule: an `nstat` close event is never filtered, so a stored closing-state open can still be followed by its `disconnected` row, unlike the poll path. A connection attempt that vanishes (or turns to a closing state) while its last observed state is `SYN_SENT` counts as `failed_count`; a poll cannot tell a refused or timed-out attempt from one the remote accepted and closed between two polls, so `failed_count` can over-count a very short-lived connection. A listening socket counts as `listen_open_count` / `listen_close_count` under `remote_addr` `*` with `remote_port` set to its local port, and never as a connection. Both rules run on the poll path's state transitions, so they apply on every OS that polls; the macOS `nstat` stream reports flows, not `SYN_SENT` or `LISTEN` states, and feeds neither count.
- **`module`** *(Windows)*: unload events are not stored. A load is always stored when it is risky (blocked, unsigned, invalid, revoked, or a kernel driver). Every other load, including one with an `unknown` signature, is stored once per hour per loader process name, module name and module folder. The hourly `load_count` for ordinary modules is therefore **distinct loader/module/folder combinations per hour**, not raw loads. The remembered set holds at most 20,000 keys and is cleared at each hour boundary and when it overflows (`module_dedup_overflow_total`, and `tcp_closing_dedup_overflow_total` for `tcp`, count the overflows; an overflow can repeat a row, never lose a first one). The set is in memory, so a restart records each ordinary load once more in the current hour.
- **`registry`** *(Windows)*: the new value is capped at 512 bytes, the old value is not stored (neither its text nor its type or size; the new value's type and the attributed writer's image are), the `bam\State` subtree is not read, and a row's `ts` is the key's last-write time. A one-off rewrite of each root's baseline follows the upgrade, with no rows.
- **`user`**: `logon_type` is `remote` when `ut_host` is set and is not an X display, on both Linux and macOS; the fixed-width `utmp` fields are read without running past their width.

`echo_state` baselines are written only when they changed, so an idle source no longer writes a page every tick.

### Upgrading an existing database

**The roll-up migration (schema v10).** An `echo.db` written by an earlier build holds the sixteen raw `<source>_live` tables and the old hourly, daily and monthly summaries. On the first open by this build, Echo converts all of it in ONE transaction and the old data is either wholly converted or left exactly as it was:

1. It checks that the volume holds twice the database file plus its write-ahead log free. If not, the open is refused, nothing is touched, and Echo is offline until space is freed: `status` leads with `error|` and reports `storage_state|offline|free_space`, and the agent log says how much is needed. The Echo plugin loads without its database and runs no trigger, so nothing is collected meanwhile; the agent retries the open on its own (below), so no restart is needed once the space is there.
2. It renames the old summary tiers aside and converts each row into the interned tiers (an average becomes its sum, so averages stay exact), finishes the roll-ups the old aggregation pass had not yet performed, and folds every raw capture row the old summaries had not yet covered. The 4096 newest record keys of each cursor source (`power`, `removable`, `registry`) are remembered, so a replay after the upgrade does not count an event twice.
3. It drops the raw tables, the rollup marks and the usage read marker, and sets the schema version to 10. Nothing takes the raw tables' names: a query over one fails with `unknown table`.

A failure at any step, a crash, or a power loss before the commit leaves the old tables intact, and the next open runs the migration again (see "When the migration fails" below). After the commit, Echo checkpoints and truncates the write-ahead log and, when the volume holds twice the new file free, runs one `VACUUM` to return the freed pages; otherwise it records `auto_vacuum_deferred_at` and the daily maintenance pass retries (`db_auto_vacuum|deferred`). The agent log carries one line with the duration, rows converted, rows folded, rows rejected, replay keys seeded, tables dropped, the file size before and after and the write-ahead log size at commit.

**When the migration fails: Echo is offline and the agent retries.** A failure of the roll-up step (a damaged mark, a bucket outside years 0001-9999, a locked file, a full volume, an attempt that ran out of time) does not stop the plugin and does not move the file aside. Echo loads offline: `status` leads with `error|` and reports `storage_state|offline|migration_failed` (or `free_space`, as above, or `open_failed` for any other failure met on a later retry), every other action refuses with the same error, and nothing is collected. The agent retries the whole open 1, 5 and 15 minutes after the first failure and then hourly, with no limit on attempts, so the cause (space freed, a lock released) is picked up without a restart; a damaged mark or row still needs the repair in "Upgrading" (`upgrading.md`), made on the stopped agent. Each attempt is bounded by a deadline of 60 seconds plus 2 seconds per MiB of the file, doubled for every attempt that ran out of time and capped at one hour; an attempt that hits it is rolled back and the file is exactly as it was. The first attempt is made while the plugin initialises, so the agent still registers only after it (bounded by that deadline, not unbounded). A repeating failure is not free: every attempt reads the whole file for its integrity check and, when it reaches the migration, writes a write-ahead log that can outgrow the file (measured at 1.35 times the file in one run; no general bound is proven) before the transaction is undone. If an attempt opens the database but collection then fails to start, no further attempt is made: `status` reports `storage_state|offline|open_failed` and its `error|` line asks for an agent restart.

Fleet visibility: an agent in this state reports the heartbeat tag `yuzu.plugin.echo.storage_offline` (the reason), the server publishes `yuzu_fleet_echo_storage_offline{reason}` (agents per reason, 0 included) and the alert `YuzuEchoStorageOffline` fires after 30 minutes. Such an agent is not counted in `yuzu_fleet_plugin_init_failed`: the plugin loaded. The runbook is `docs/ops-runbooks/echo-storage-offline.md`.

**The agent registers after the migration.** Plugin initialisation blocks for the whole migration (55 seconds on a 242 MB file in the one measurement taken, made before the migration also read the raw rows below the old roll-up mark; that read is bounded by the raw tables, which the older build capped, and has not been timed). The agent runs every plugin's initialisation before it calls Register and before the heartbeat thread starts, so the server sees the agent only once the migration has finished. The Windows service manager and systemd (`Type=simple`) set no readiness deadline that this wait can trip. The agent-level time from start to registered has not been measured.

**The write-ahead log can outgrow the file.** During the transaction the write-ahead log reached 325.7 MB on a 241.8 MB file (1.35 times the file). The check for twice the file's size free, plus the log already on disk, covers that case: the log plus the new file came to about 404 MB against 483 MB demanded. A general bound for other data shapes is not proven.

What does not survive: a raw row's own timestamp, pid, command line and any column a tier does not keep. Counts, sums, extremes, last values and everything else the tiers declare do. A raw row the tier rules reject is counted in the log line and dropped. A raw row older than the old roll-up mark is folded only when the source's first old summary tier (the hourly tier; the daily tier for `user` and `software`, which had no hourly summary) did not already hold it: its hour (or day) must be newer than the oldest one that converted tier holds, and the tier must hold no row for that hour (or day) and the row's keys. This folds, once, the rows the old clock-gap skip left out and the rows a process-event backfill wrote with historical timestamps, where they pass both tests, and it never adds a row to an hour (or day) and keys the converted tier already holds. The window is short: an older build kept an hourly row for 24 hours (31 days for `perf` and `procperf`) and a daily row for 31 days, while raw rows were kept by row count and can be older, so on most sources only about the last day before the upgrade can be recovered. A large skipped figure in the log line is normal: most raw rows below the mark had been summarised before their hour aged out. The tier-to-tier finish follows the same rule when a mark is not trusted: a finer row goes up only into a day or month and key the upper tier does not hold. A roll-up mark the old pass wrote ahead of the clock (a forward clock excursion that later healed, or a migration clock behind the stored marks) is not trusted: the migration logs the decision with the figures, takes the end of the newest bucket at or before the clock that the old summaries hold (never from a bucket the excursion itself wrote) only to refuse when there is none, and applies the rule above to every raw row below the stored mark, whether it lies below or above that edge; when the old summaries hold no such bucket the migration is refused with the source, tier, mark and clock named rather than guess (fix the clock or repair the mark), unless the source holds no raw row and no old summary at all (a never-used source's mark bounds nothing: it is ignored and the migration proceeds). Three residuals remain, each leaving a total low and none adding a row twice: a raw row at or before the oldest hour (or day) the converted tier holds is left out, because the older build's retention (or its byte budget, where it had one) had already removed the buckets there and their absence proves nothing; a raw row whose hour and keys the converted tier already holds is left out even when the row itself was never summarised (a backfilled row beside summarised ones, or an event kind the old tier did not count), because the old summary kept no row identity; and a month the monthly tier already holds is not completed (the days after a mid-month start left by the old clock-gap clamp, and a day the daily tier only gains in this migration). The old tiers carried no unique index, so a re-rolled range wrote a second row that the conversion merged: the rule never counts that range twice and never completes it. A mark that is damaged (not a number, missing for a populated summary, or ahead of the finer tier's mark) refuses the migration with the key named rather than guess. The log line's fields are: the duration, old summary rows converted, raw rows folded, raw rows read below the old roll-up mark, how many of their events were folded and how many skipped, roll-up rows left out because the upper tier already held them, rows rejected, replay keys seeded, marks ahead of the clock, raw process rows the usage fold had not read (`usage_hwm_id`, the stored `usage_lag_events` and how many were folded into usage in the same transaction), tables dropped, the file size before and after, the write-ahead log size at commit and the `VACUUM` outcome. A migrated tier row carries the columns an older build did not record (process `parent_name` and `abnormal_exit_count`, tcp `failed_count` and the listen counts, user `disconnect_count`, removable `partition_count`) as blank or 0, so a bucket spanning the upgrade holds two process rows per (name, user): the migrated one with a blank `parent_name` and the live one with the real parent. `echo.query` and `echo.export` now return hourly buckets, so a stored schedule that reads rows by `ts` sees bucket starts; they read the hourly tier only, and an older build kept no hourly tier for `user` (daily) or `software` (daily and monthly), so on an upgraded host those two sources' pre-upgrade history is in `$User_Daily`, `$Software_Daily` and `$Software_Monthly` through `echo.sql` and not in `echo.query`, `echo.export`, or the `user_rows` and `software_rows` figures of `status`, which count the hourly tier.

**The byte budget on an existing database.** The byte budget applies to an `echo.db` that already exists. An existing database whose used pages exceed 245,366,784 bytes (the 250 MiB default less the 16 MiB log allowance) is trimmed on the first maintenance pass after the upgrade, about 15 minutes after the agent starts, or on any `echo.rollup`. The trim is permanent and needs no approval. It removes, oldest first, hourly rows older than 48 hours (5 days for `procperf`). The migration usually leaves a database well under the budget, because raw rows compact into tiers.

Before upgrading an agent whose `echo.db` is near or above 250 MiB:

1. Make sure the volume holds twice the file's size, plus the size of its write-ahead log, free, or the migration is refused.
2. Read `db_size_bytes` from `echo.status` on the agent before the upgrade. It counted free pages as well as used pages, so a host that reads under 245,366,784 there cannot be trimmed.
3. Export what you need with `echo.sql`, by `ts` range, before the upgrade: the raw columns do not survive it.
4. Or, within 15 minutes of the restart, send `echo.configure db_budget_bytes=<bytes>` with a larger figure.

The budget cannot be set ahead of the upgrade: the agent before the upgrade answers `error|no valid configuration parameters provided` when `db_budget_bytes` is the only key, and ignores it beside other keys.

After the trim, `db_size_bytes` falls at once, but the file shrinks only after the one-off `VACUUM` (it needs twice the used size free; otherwise `db_auto_vacuum|deferred` is reported and the conversion is retried within a day). Watch `budget_evicted_hourly_rows_total`, `budget_over_bytes` and `db_auto_vacuum` in `status`.

**Dashboard labels.** Until the dashboard reads the tiers directly, the Echo pages and the canned queries in `echo_warehouse.yaml` still label hourly buckets as the raw rows they used to show: a row there is a bucket, its `ts` the bucket start.

### Upgrading from the pre-rename database

Echo was named TAR before 2026-10, and its database was `{data_dir}/tar.db`. On its first start after the upgrade the agent adopts that file before any plugin loads: it moves `tar.db-journal`, `tar.db-wal` and `tar.db-shm` to the `echo.db` names first and `tar.db` last, so an interrupted adoption simply resumes on the next start. The Echo plugin then renames the file's `tar_state`, `tar_config` and `tar_cursor` tables to `echo_*` (schema version 9) in one transaction. Nothing is copied and the file keeps its owner-only permissions, so no history or operator setting is lost, including a source an operator paused.

- If `echo.db` and `tar.db` both exist (an agent downgraded after the rename and then upgraded again), they are two independent databases. The agent uses `echo.db`, leaves `tar.db` and its sidecar files untouched and logs one warning that names them; rows the older agent wrote to `tar.db` in the meantime are not merged. On Windows, a foreign-owned `echo.db`, or a foreign-owned `echo.db` sidecar that collides with `tar.db`'s own, is the exception: the agent moves it aside to `*.planted-<epoch>` (kept, never read) and adopts `tar.db` instead; see "Behaviour change: the activity-record feature is renamed Echo" in `docs/user-manual/upgrading.md`.
- If `tar.db` exists and cannot be adopted (a read-only data directory, for example), the agent logs the error and the Echo plugin refuses to start rather than creating a fresh, empty `echo.db` beside it; a fresh file would re-enable every source an operator had paused.
- Old `tar.db.corrupt-*` quarantine files are not touched and can be deleted once they are no longer needed.
- The Echo plugin's stored health history (its key-value namespace) is re-keyed from `tar` to `echo` at the same time.
