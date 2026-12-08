# Signals: the catalogue, drill-downs and device history

DEX (Digital Employee Experience) signals are the raw material of everything
else in this guide. A signal is a small, uniform record of something that went
wrong, or changed, on a managed device: an application crashed, a service
failed, a boot was slow, a disk reported errors, a sign-in failed.

[Back to the hub](README.md) | [Surface map](surfaces.md)

## What it is

Each agent watches operating-system event sources and turns what it sees into
**observations** with a common shape: a signal type (`obs_type`, such as
`process.crashed`), a subject (the failing entity, such as an application
name), a reason, an optional component and metric, a platform and a time. The
server stores them in a read model and offers these views:

- the **Catalogue**: every signal type, grouped into families, with coverage
  and a score per family;
- the **signal rollup and scope**: counts per type, and which signals each
  operating system collects;
- **drill-downs** into one signal type, one device and one observation;
- **Get live info**: a read-only live reading from one device, such as its uptime, running processes, disk, hardware or power state.

The signals are ruleless: no Guardian rule produced them, and no rule acts on
them. This is observation, not enforcement. The wire and read-model shape is in
[the signal catalogue](../dex-signal-catalog.md).

## Why it is useful

- **Coverage you can trust.** The Catalogue shows which signal types a platform
  collects, so "no events" is not mistaken for "not monitored". A type
  watched with nothing to report reads as "watched, nothing happened". A type no
  connected platform collects is shown dimmed as "not collected", never as
  healthy.
- **From fleet to device in three clicks.** Start at a family, open a signal
  type, see the most affected devices, open one device and read its timeline.
- **Answers for helpdesk and security.** One device's history puts every signal
  type on a single timeline with friendly labels, which shortens "what happened
  on this laptop last week".
- **Stable machine keys for automation.** `obs_type` values are stable keys an
  agentic worker can group and alert on.

## What feeds it and how to enable it

The agent's DEX observer feeds every signal. It is on by default, runs on
Windows, Linux and macOS, and is switched off per agent with `--dex-disable`
(environment `YUZU_AGENT_DEX_DISABLE`). The sources behind each platform, and
what the switch does and does not stop, are in
[collectors and plugins](collectors-and-plugins.md#the-dex-observer).

On the REST route and the MCP tool, "Get live info" does not read stored signals. It dispatches
a read-only action of the `os_info`, `processes`, `services`, `users`, `network_config`, `network_diag`, `echo`, `wifi`, `disk_space`, `hardware`, `power_health` or
`disk_actions` plugin to the device, by the `kind` you ask for (22 kinds); see
[collectors and plugins](collectors-and-plugins.md#plugins-a-dex-drill-dispatches).

## Using it in the dashboard

**Catalogue.** Open **DEX**, then the **Catalogue** tab.

1. Read the family cards. Each shows how many of its signal types are
   monitored and a score from 0 to 100. Under **All connected** the score is
   the family's share of the fleet composite. Under one operating-system chip
   the family is rescored against that platform's own devices and signals.
2. Pick an operating-system chip to narrow coverage. The choice stays as you
   open families and types.
3. Open a family to list every type with its coverage and, for types that
   fired, event and device counts.
4. Open a type for its top subjects, live operating-system split, most
   affected devices and an activity trend.

A signal that a newer agent emits but the catalogue does not yet list appears
under **Other**, so nothing the fleet reports is hidden.

**Device history.** Click a device anywhere in DEX. The drill-down shows its
signal history across every type, newest first. Click a row to open the event
detail panel: every captured field of that one event, including subject,
reason, symbolic name, component, metric, platform, exact time and event id.

The same history is available from the device page's DEX tab.

**Get live info.** On a device page, **Get live info** asks the device for live
readings. Viewing a device page never dispatches anything on its own; the read
happens only when you click. The REST route and the MCP tool support all 22 kinds of the device
page's grid (uptime, processes, the process tree, services, users, the network kinds, capture
sources, disk, the eight hardware and disk kinds and Wi-Fi), each with its own
`device.live.<kind>` audit verb; see
[device management](../user-manual/device-management.md#get-live-info).

## REST

- `GET /api/v1/dex/catalogue` returns the family cards, fleet coverage and the
  list of uncatalogued types. Takes `window` and `os`.
- `GET /api/v1/dex/catalogue/group` returns one family's member signals. Takes
  `name`, `os` and `window`. An unknown family is a `404`.
- `GET /api/v1/dex/signals` returns the rollup for the window. Takes `window`
  and optional `os`.
- `GET /api/v1/dex/scope` returns per-operating-system signal coverage. Takes
  `window`.
- `GET /api/v1/dex/signals/{obs_type}` returns one signal in depth: subjects,
  operating-system split, most affected devices and a per-day trend. Takes
  `window`, `os` and `limit`. `obs_type` may contain letters, digits, dots,
  underscores and hyphens, up to 64 characters.
- `GET /api/v1/dex/devices/{id}` returns one device's score and signal summary.
  Takes `window`.
- `GET /api/v1/dex/devices/{id}/history` returns that device's raw signal
  history. Takes `window`.
- `GET /api/v1/dex/devices/{id}/observations/{event_id}` returns one
  observation. An unknown event id, or one that belongs to another device, is
  a `404`.
- `POST /api/v1/dex/devices/{id}/live` takes `kind` (one of the 22 kinds: `uptime`, `processes`,
  `process_tree`, `services`, `users`, `netconfig`, `arp`, `dns_cache`, `listening`, `connections`,
  `capture_sources`, `disk`, `hw_disks`, `hw_memory`, `hw_processors`, `hw_drivers`, `battery`,
  `thermal`, `smart`, `volumes`, `adapters` or `wifi`; each needs its own global grant, see the
  device-management manual), dispatches a read-only instruction to the device and waits for the answer, up
  to about 20 seconds when the store answers quickly and never longer than the
  25 second poll deadline plus one 0.5 second interval and one store read. It answers `429` when the caller already has 2 live
  queries running, or the server already has 4 (the MCP tool and the
  quarantine release wait draw on the same limit). It answers `502` when the
  instruction failed on the device, the device reported an error or its output
  was over 4 MiB. It answers `409` when the device is quarantined, `422` when
  the device does not report the plugin, and `403` when the action is switched
  off for the device's operating system; none of the three is worth retrying.
  It answers `503` when the device is offline or its state could not be read
  (the answer carries a `reason` and is worth retrying), or when the audit row
  cannot be stored, and in the last case nothing is sent. It answers `504` when
  the device did not answer in time; that does not cancel the instruction.
- `POST /api/v1/dex/devices/{id}/perf-live` and `POST /api/v1/dex/devices/{id}/procperf-live`
  read the device's hourly performance and per-application tiers from its own Echo store, the
  way the device drill-down's **Load performance** and **Load applications** panels do. They
  take no `kind`, no window and no body, share the live read's lease limit (2 per caller, 4 in
  all), need the global `Infrastructure:Read` grant as well as the two per-device grants (the
  query runs as the caller; admin-only while RBAC is off), and answer in the same way as `/live` when the device cannot (`429`, `502`, `409`,
  `422`, `403`, `503`, `504`). The answers are described in
  [performance](performance.md) and [app performance](app-performance.md).

## MCP

| Tool | Does |
|---|---|
| `get_dex_catalogue` | Family cards, coverage and uncatalogued list. |
| `get_dex_catalogue_group` | One family's member signals. |
| `list_dex_signals` | The signal rollup for a window. |
| `get_dex_signal_scope` | Per-operating-system coverage. |
| `get_dex_signal_detail` | One signal type in depth. |
| `get_dex_device_score` | One device's score and signal summary. |
| `get_dex_device_history` | One device's signal history. |
| `get_dex_observation` | One observation in detail. |
| `get_device_live` | One device's live state (`kind` one of the 22 kinds: `uptime`, `processes`, `process_tree`, `services`, `users`, `netconfig`, `arp`, `dns_cache`, `listening`, `connections`, `capture_sources`, `disk`, `hw_disks`, `hw_memory`, `hw_processors`, `hw_drivers`, `battery`, `thermal`, `smart`, `volumes`, `adapters` or `wifi`), up to about 20 seconds when the store answers quickly (never longer than the 25 second poll deadline plus one 0.5 second interval and one store read), with a per-kind row cap (2000 rows for `process_tree`, at most 1000 for every other kind). |
| `get_dex_device_perf_live` | One device's last 48 hourly CPU, memory and disk-latency rollups, read from the device now; takes `agent_id` only. A live probe like `get_device_live` that also needs the global `Infrastructure:Read` (see [performance](performance.md)). |
| `get_dex_device_procperf_live` | One device's top 25 applications by CPU over the fixed last 24 hours, read from the device now; takes `agent_id` only. A live probe like `get_device_live` that also needs the global `Infrastructure:Read` (see [app performance](app-performance.md)). |

`get_device_live` is the MCP tool for live info; it takes `agent_id` and `kind`, and refuses a `readonly` or `supervised` token, `--mcp-read-only` and a draining server, because it sends a probe to the device. It is labelled as an action, not a passive read: it is served not read-only and not idempotent, each call writes audit rows and stores the result in the response store for the retention period, and a client must not retry it blindly or loop over it. It answers only after the device has finished (partial output without a final row is never returned, except an answer already over the size cap, which MCP cuts and flags `truncated` at once and REST refuses; a chunk the server failed to store cannot be detected). On every OS a process row can carry an empty SHA-256 and path (protected or kernel processes, network, device or non-fixed images) or a `hash_unavailable:<cause>` marker in the SHA-256 field; an unprivileged Linux agent additionally cannot read other users' images, and Linux kernel threads have no executable link even for a privileged agent. Every answer, on REST and MCP, carries `result_status` (the typed status the plugin reported for its own answer) and a bounded `notes` array of the device lines that are not data rows; an answer with no rows and a `constrained`, `unavailable` or `permission_denied` status is a read that failed, not an empty device (see [REST API](../user-manual/rest-api.md)). Arguments match the REST parameters above,
except that the per-device tools take the device as `agent_id` where the REST
routes carry it in the path as `{id}`.

## Permissions and audit

All reads need `GuaranteedState:Read`. The live-info route additionally needs
`Execution:Execute`, on REST and MCP alike; both are checked against the device you target. The
actions it dispatches (all 22 kinds, for example `os_info` `uptime` and `processes` `list_hashed`) are
`Inventory:Read`, `Infrastructure:Read` or `UserManagement:Read` actions (each kind's own
grant is listed in the REST reference), and that permission is checked when the command is
dispatched, after the request's audit row is written. A custom role needs all
three.

| Read | Audit verb |
|---|---|
| Signal drill-down by type | `dex.signal.view` |
| Device score, device history | `dex.device.view` |
| One observation | `dex.observation.view` |
| Live read of one device | the kind's own `device.live.<kind>` verb (for example `device.live.uptime` or `device.live.battery`), written before the dispatch, on REST and on the MCP tool |
| Catalogue, rollup and scope | Not audited |

On REST, an audited read refuses to answer if its audit row cannot be stored
(`503` with `Sec-Audit-Failed: true`; the MCP live-info tool returns a retryable error instead). A service-scoped token is refused on the
catalogue, rollup, scope and signal drill-down reads. The per-device reads and
live info accept such a token only for a device tagged with its own service;
the `perf-live` and `procperf-live` reads and their MCP tools refuse it (with RBAC off the generic gate refuses it first, with no reason).
See [surfaces](surfaces.md#the-rest-api).

## Limits and privacy

- **Device history is behavioural data.** A device's signal history shows which
  applications a person runs. That is why every device-level read on REST and
  MCP is permission gated and audit logged, and why REST refuses to answer when
  the audit row cannot be stored. The dashboard writes the same rows but still
  renders a view when a row cannot be stored.
- **Data minimisation at the edge.** Extractors drop user content on the
  device before anything is sent: queried DNS names, print document names and
  owners, profile user names and image paths. What is never sent cannot leak.
  See [the privacy and works-council contract](../dex-signal-catalog.md#privacy--works-council-contract).
- **Rate caps.** Event-log signal types have an hourly cap per device. State
  polls and sustained-performance signals are bounded differently: they report
  when a device enters a bad state and stay quiet while it lasts. Either way a
  failing disk or a flapping network cannot flood the store. See
  [rate caps](../dex-signal-catalog.md#rate-caps).
- **Names are shown as sent.** Application, device and group names that contain
  invisible direction or zero-width characters are printed with a visible
  marker, so two names that differ only by an invisible character never look
  the same.
- Signals need the Guardian event store to be healthy. The signal table is built
  from that store and only moves forward: if it is reset, history from before
  the reset is not rebuilt. An observation that cannot be added to it is counted
  on `yuzu_server_guardian_proj_failures_total`, and a rising count means DEX is
  under-counting.

## Platform coverage

Windows has the fullest collector. macOS and Linux collect a deliberately
narrower set; workstation-only headings such as battery, Wi-Fi and display are
not applicable on headless Linux servers. The per-signal, per-platform table is
[docs/capability-registries/dex_obs_platforms.tsv](../capability-registries/dex_obs_platforms.tsv),
and the platform sections of [the signal catalogue](../dex-signal-catalog.md)
describe each collector. Because each operating system carries its own signal
scope, compare rates within a platform, not across platforms.

## Related pages

- [Fleet health](fleet-health.md): the Overview, Health score and Trends.
- [Apps](apps.md): application crashes and hangs.
- [Alerts](alerts.md): route chosen signal types to notifications.
- [Collectors and plugins](collectors-and-plugins.md): how the data is gathered.
- [Guaranteed State](../user-manual/guaranteed-state.md#dex-signal-observations): the store the signals sit in.
