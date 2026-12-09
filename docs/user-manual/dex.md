# DEX — Digital Employee Experience

For a guided tour of every DEX capability, with the collectors and plugins behind
each one and how the dashboard, REST API and MCP surfaces work, start at the
[DEX guide](../dex/README.md).

The **DEX dashboard** (`/dex`) is a read-only fleet-reliability lens over the
Guardian event store. It reinterprets ruleless [signal observations](guaranteed-state.md#dex-signal-observations)
— app crashes and hangs, service failures, device stability, boot/resume
performance, network, sign-in, security, update, and printing problems — as a
picture of what the workforce actually experiences on their machines. It does
**not** author or enforce anything (that is [Guardian](guaranteed-state.md)); it
only reads and aggregates.

It is reached from the **DEX** entry in the sidebar, or directly at
`/dex`. Access requires the **`GuaranteedState:Read`** permission.

## The eight views

DEX is organised as a **hub** (the Overview at `/dex`) that *summarises and
links* into seven deep pages. A shared sub-nav switches between **Overview ·
Apps · Catalogue · Health score · Trends · Performance · App Performance ·
Network** (the eight views) and two configuration tabs, **Scoring · Alerts**.
The Scoring tab is where the score policy is read and edited (see
[Scoring](#scoring)); the Alerts tab is the configuration page for DEX alert
routing and is for administrators only (anyone else sees a role note). The
window selector (below) applies to the signal views (Performance
and Network are now-views — see below). The Network view also has its own URL,
`/network`, but it is a DEX sub-view, not a standalone top-level nav item.

### Overview (the hub)

An at-a-glance executive summary that routes into the deep pages — it summarises
and links, it does not duplicate their detail.

- **Headline reliability (measured, not a score).** Four tiles of
  industry-standard *measured rates*, never a synthetic 0–100 number:
  - **Crash-free devices %** — the share of reporting Windows devices with no app
    crash in the window.
  - **Crashes / 1,000 device-days** — crash frequency normalised by fleet size
    and window length.
  - **Devices impacted** — distinct devices with a crash in the window.
  - **Agents reporting** — the count of currently-reporting agents. This is the
    honest stand-in for "telemetry coverage": a device we can't hear from is
    *unknown*, not healthy, so DEX shows the reporting count rather than
    fabricate a coverage percentage from a fleet size it doesn't know.

  The rates are computed over **currently-reporting Windows agents only** (the
  OS with the most complete collector). Offline agents are *excluded* from the
  denominator, not counted as healthy — so the number can't be inflated by
  broken telemetry. When no agents are reporting, the tile honestly shows **—**
  rather than a fabricated rate.
- **Explore cards** open the three deep pages, each with a live teaser figure.
- **Crashes per day**, then **top crashing apps** (with blast radius)
  side-by-side with **most-affected devices**, and a **by-operating-system**
  summary whose *signal scope* ("N of the monitored types") is derived live so a
  narrower-coverage OS is never mistaken for a healthier one.

### Apps

The **Apps** tab is the application-stability page: one row per application, ranked by crashes
plus hangs and keyed on the process image name, with a versions expander under each application
(application, then version; the page stops at the version and never starts from a host, and the
devices behind an application are behind its name, which opens the per-application drill-down).
It shows the same model as `GET /api/v1/dex/apps` and the `list_dex_apps` tool, so the page and
the API agree figure for figure. The page needs `GuaranteedState:Read`. It is an aggregate with
no `agent_id` and, like the REST and MCP reads of the same model, it is not audited per read.

- **Columns.** Application (an `override` tag marks one that a per-application policy override
  scores), Score, Crashes, Hangs, Devices affected, Share affected, Rate per 1,000 and Last seen.
  The application name links to the per-application blast-radius drill-down, which counts every
  platform; with a platform selected the page says so under the table.
- **Keyboard.** The sub-navigation tabs, the filter chips and the text links (an application name,
  the drill-down and back links, the link to Scoring) are native buttons: each takes focus in the
  normal tab order, opens with Enter or Space, and shows a focus ring. They look the same as before.
  The per-version "devices" link on the App Performance trend is a native button too. These
  controls on the DEX pages are still pointer-only: the cards (the Overview's explore cards, its
  hardware cards and the Catalogue's family cards), the clickable rows (a signal row in a
  Catalogue family, and a signal-history row on a device), and the text links on the Network tab
  (its drill-down links and its back link).
- **Platform and window.** Native buttons (keyboard-reachable) choose All platforms, Windows,
  macOS or Linux (default All platforms) and 24h, 7d, 30d or All. Every figure is restricted to the
  selected platform; share, rate and score use the devices online now, while crashes, hangs,
  devices affected and last seen cover the selected window. An unknown platform value is an error
  panel, not a default. An unrecognised window falls back to 7d, with the 7d chip lit (the REST
  API answers `400` for it and the MCP tool an invalid-params error). The Windows, macOS and Linux views do not add up to
  All: a device with no recognised operating system appears only under All.
- **Population and sources.** Under the title the page states the population (the devices of the
  scope online now, or that it is unknown or zero), which crash and hang sources are complete or
  partial for the scope, and the score policy in force (shipped defaults or custom, its revision,
  the four tier names with their lower edges, the interval confidence level and a link to the
  [Scoring](#scoring) tab). With nothing stored the policy line reads `default, revision default`,
  which are the shipped policy's own source and revision. The lowest tier has no stored edge, so
  it prints as `below` the Fair edge. A stored policy that was refused is named in a warning, with
  the shipped defaults in force. The interval confidence level is the payload's
  `policy.interval_confidence`, and the page prints the model's value.
- **What complete and partial mean.** The caption states what the agent is built to collect on
  each platform (`complete` on Windows, `partial` on Linux and macOS) by design, not a live check of
  each device. The live half is a count beside it, `Observers now`, per platform in scope: how many
  of the devices online now report the crash and hang observer **armed**, **not armed** (it failed
  to arm, or a channel went deaf) or **not reporting**. A device counts as not reporting when it
  sends no observer state: the agent runs with `--dex-disable` (`YUZU_AGENT_DEX_DISABLE`), it is on a
  build with no observer, or the server has no recent heartbeat for it (older than 90 seconds); these
  cases cannot be told apart. Armed means the device's observer is running with at least one source;
  it does not confirm that every crash source on the device is readable. When any device is not
  armed or not reporting, the caption adds that such a device may not be sending all of its crash
  and hang signals (collection can be incomplete or unavailable), so a quiet list does not cover
  it. The counts come
  from the same snapshot the population is counted from, so the rows add up to the population
  (under All: Windows, Linux, macOS and Other platforms, the last for any operating system the server
  does not recognise). When no observer source is wired the caption has no `Observers now` sentence
  and the payload's `observer_state` is `null`: unknown, never zero. The fleet total of not-armed
  devices is also `yuzu_fleet_agents_dex_observer_disarmed`.
- **Share and rate.** Share affected is the affected online devices out of the population, with
  its interval and the count it was divided by. Rate per 1,000 is the online events per 1,000
  online devices, with its interval and the population. A share on fewer than 20 affected online
  devices carries an `under 20 affected online devices` tag and a rate on fewer than 20 online
  events an `under 20 online events` tag; each tag names its own numerator, and the figure is
  still shown. The rate's numerator is the crash and hang events on the devices online now, so it
  can be below the window-wide Crashes and Hangs columns. A share or rate that cannot be
  calculated says why in place of a figure (`not calculated: population unknown`,
  `not calculated: no device online` or `not calculated: the counts disagree`); a missing
  estimate reads `no estimate` and an unbounded interval end `no upper bound`.
- **Window-wide and online-only figures.** Crashes, hangs, devices affected and last seen cover
  every device in the window, online or not; share, rate and score use only the devices online
  now, so a note under the table says they can differ. Devices affected also shows how many of
  them are online (`online count unknown` when no population source is connected). A non-zero
  figure below 0.1 prints `<0.1`, never `0.0`. A missing last-seen time reads `unknown`, and an
  application with no name reads `<unknown>` and has no drill-down link.
- **Score.** The chip shows the tier name from the policy in force, coloured by the tier position,
  and opens in place to the named deductions (breadth, crashes, hangs, regression) and the score.
  An override row shows the override's own tier name; the payload's `score.tier` carries the
  name each score reads as, resolved once under the policy that scored the row (null when the score is
  withheld). Regression always reads `not assessed` here, because the Apps
  read has no per-version exposure to compare, and it is never printed as 0 points. A withheld
  score reads `Withheld` and says why in words: some affected devices are offline, no population
  to score against, counts that disagree, a faulty score policy, or below the reporting floor
  (count only, with its last-seen time withheld too; the live read cannot reach this state today
  because the floor is one device).
- **Versions.** Each application expands to its versions (the unknown-version bucket reads
  `unknown version`; an application with none says `version not collected`). Up to 20 versions per
  application and 100 applications are listed, those with the most devices affected, and a note
  gives the numbers when either list is cut. The page reads the model once; the expanders open
  without another request. An opened expander also exposes one sentence, visually hidden, to assistive
  technology (the version rows follow in the table), so the opened region is never empty. A closed
  one exposes only its summary.
- **Failures.** A read that could not be completed is an error panel that shows no population,
  coverage, policy or interval line and no table; it is never an empty list. The panel's wording
  follows the cause, and the cause is printed as a code token for every cause except `invalid_scope`,
  whose panel names the platform filter instead. The REST `503` and the MCP error carry the same
  token. The page answers `200` for every cause so the panel is shown.

  | Reason | What the page says | What to do |
  |---|---|---|
  | `concurrency_budget` | Application stability is busy: the server is running as many of these reads as it allows. | Try again in a moment (at most four run at once). |
  | `pool_acquire_timeout` | The same busy panel. | Try again in a moment; if it persists the database pool is saturated. |
  | `statement_timeout` | The read took too long for this window; choose a shorter window (30d and All are the slowest). At 24h: this is already the shortest window; check PostgreSQL health. | Choose a shorter window; at 24h check PostgreSQL. The database cancelled the statement (an administrator cancel reads the same). |
  | `score_policy_unavailable`, `score_policy_invalid` | The stored score policy could not be used; check it in Scoring. | Open [Scoring](#scoring). The stored policy was unreadable for longer than the 60-second last-good window, or failed validation. |
  | `store_not_open`, `query_error` | The database read failed; check PostgreSQL health. | Check PostgreSQL health. |
  | `not_wired` | The generic panel with the token: no DexApi is wired for the page. | A server configuration fault; the server logs it. |
  | `internal_error` | The generic panel with the token: the handler failed unexpectedly. | The server logs the cause (one line per minute). |
  | `invalid_scope` | Unknown platform: choose a platform above. | Pick All platforms, Windows, macOS or Linux. |
  | none | The generic panel; it suggests a shorter window except at 24h, and points to PostgreSQL health. | As above. |

  A stored policy that is present but
  refused is not a failure: the page scores under the shipped defaults and a warning names why. A
  healthy read with nothing recorded says `Nothing recorded`, and on a platform whose crash
  sources are partial that an empty list is not proof of stability.
- **Marked characters.** An application, process, version, module, cohort, management group or
  device name that contains a bidirectional control or a zero-width character prints that character
  as visible text, `<U+202E>` for example, instead of acting on it, so two names that differ only
  by an invisible character never look identical, and a right-to-left override cannot reverse the
  text around it.
  The set is exactly U+061C, U+200B to U+200F, U+202A to U+202E, U+2060 to U+2064, U+2066 to U+2069 and
  U+FEFF. Ordinary spaces (U+00A0, U+2000 to U+200A, U+2028, U+2029, U+3000) are not marked. A name is
  marked, never stripped. Only text the page prints is marked: tooltips, the application search box
  and the values of the filter, scope and cohort drop-downs keep the exact bytes, because the browser sends
  them back and a marker there would stop the filter matching its own entry. A legitimate zero-width
  joiner (an emoji sequence, Persian text) also prints as a marker. A management group's name is
  marked in the App Performance Scope selector and in the page subtitle. This covers the DEX pages
  only (Overview, Apps, Catalogue and its drill-downs, Performance, App Performance, the app and
  device drill-downs); the Network tab (the cohort and device names it prints), the device,
  inventory, software and Echo pages do not mark these characters yet.

The page reads from the shared Apps model, not from the Overview's top-apps aggregation, and
adds no agent collection. The app detail page cross-links to per-version CPU & memory
performance (the **App Performance** tab's application trend), joined on the same
process-image key an application's crash and perf identity already share on Windows/Linux, an
exact match, not a name-normalized guess. Attribution of repository/install/service signals to the
originating app is a follow-on slice; the Apps tab scopes to crash and hang signals only.
The Apps API (`GET /api/v1/dex/apps`) now also carries per-version
figures, the devices in the chosen platform scope online now as the population, exact intervals and the stability score with its
decomposition (the share and rate count only affected devices that are online now, so one population on both sides, while the crash and device counts cover the whole window; the score is withheld as `offline_affected` when any affected device is offline, which on a fleet with laptops or off-hours devices will be the common case for applications with several affected devices; the figures vary with the time of day, so read the share and rate against `distinct_devices_online` / `distinct_devices`, see #5894 for an offline-aware score). The API names the score policy in force on every response (`policy`: source, revision, the confidence level of every interval as `interval_confidence`, the four tier edges and names, and a `fault` when a stored policy document was refused), carries the tier name each score reads as (`score.tier`, null when withheld) and the live observer counts (`observer_state`, per platform: `armed`, `disarmed`, `none_reported`; null when no observer source is wired), and marks each application whose tiers, weights or model parameters a per-application override changed (`profile`). The policy also carries the scoring model parameters: the per-device event cap (default 5) and the regression full-weight and start ratios (defaults 3.0 and 1.0), each also settable per application, and the interval confidence level (default 0.95, global only), which sets the level of the Apps share and rate intervals. A policy document is written as version 2 only when one of them differs from its default or a per-application override sets one; every other policy keeps its version 1 text. An invalid stored policy scores under the shipped defaults and says so, never half-applied. When the stored policy cannot be read, the last good one is used for up to 60 seconds; once it is older than that (at once when there is none) the read fails instead of scoring under a guess. Write the policy with [`PUT /api/v1/dex/score-policy`](rest-api.md#get--put--delete-apiv1dexscore-policy) (and remove it with `DELETE`); the [Scoring](#scoring) tab edits the same document, and an agentic worker uses the MCP tools `get_dex_score_policy`, `set_dex_score_policy` and `reset_dex_score_policy` (#6087; `set` and `reset` need a supervised-tier token and `reset` needs an approval ticket, see the [MCP guide](mcp.md)). Until one is written every response reports the shipped defaults, unless the `dex_score_policy` row was written directly in the database. The API takes a `platform` scope (`all`, `windows`, `macos`, `linux`; default `all`, so a caller that wants the former Windows-only figures passes `platform=windows`) and carries a `crash_source_coverage` object saying whether the crash sources for each platform in scope are `complete` (Windows) or `partial` (Linux and macOS, so an empty list there is not proof of stability). `all` covers every connected device, including any whose reported operating system is not recognised, and a subject seen on several operating systems is one row, so the `all` figures can exceed the sum of the per-platform results. `crash_source_coverage` states the shipped design of the crash sources, not live collector health; `observer_state` is the live count. On a small Linux or macOS estate a single-platform scope can show one device's application figures at the one-device floor; the figures carry no agent identity and the floor is a standing decision. The API keeps the 100 applications affecting the most devices (`apps_total` and `apps_truncated` report the cut), lists per-version rows, and scores over the devices online now, the same figures the tab shows. The App Performance tab's per-version crash and hang series
(`GET /api/v1/dex/perf/app`) is separate from the per-version figures this tab shows: see
"Fleet-wide application performance" under Drill-downs.

**Usage view.** A **View** row above the platform chips switches between **Stability** and **Usage**. **Usage**
shows each application's devices, run time and launches over the last 30 days and its crashes and hangs per hour
of use, marked *estimated from 30-day usage*, and can be split by platform, tag or management group. The crashes
and hangs counted beside a rate are only those on devices that reported usage for the application in the last 48
hours, so they can be
fewer than the Crashes and Hangs on the Stability view. It needs
`Forensics:Read` as well as `GuaranteedState:Read` (administrators only while RBAC is off); without
`Forensics:Read` the **Usage** chip shows the Stability page and one line saying so. Each Usage view is audited as
`dex.apps.usage.view` before it is read, and a view whose audit row cannot be stored reads nothing. Slice controls,
withheld states and page conventions: [app usage](../dex/app-usage.md#using-it-in-the-dashboard-the-apps-tab-usage-view).

### Scoring

The **Scoring** tab (`/fragments/dex/scoring`) shows the score policy in force and lets an
operator who holds `Infrastructure:Write` edit every parameter of it in one place. Viewing needs
the **`GuaranteedState:Read`** permission. Editing needs the **`Infrastructure:Write`** permission
(Administrator holds it by default) and the same read permission, because every answer carries
application names. `Infrastructure:Write` is the grant `PUT` and `DELETE /api/v1/dex/score-policy`
require, so the tab can do no more than the API can for the same account; it additionally needs
`GuaranteedState:Read`. The legacy Administrator role is not what decides it. Anyone who can view
without `Infrastructure:Write` sees the same page with every control disabled and a note naming the
grant.
If the runtime-config store is not open, the tab shows *Config store unavailable* instead of the
form.

The tab has these sections:

- **Policy in force** - whether the shipped defaults or a custom policy apply, its revision, and,
  when a stored document was refused, the reason (the shipped defaults then apply until a valid
  policy is saved).
- **Tiers** - the lowest displayed score of the Excellent, Good and Fair tiers (above 0 and below
  100 at one decimal, strictly descending, at least 1.0 point apart; Poor is everything below
  Fair) and the four tier names (1 to 24 bytes of printable ASCII, none of `< > & "`).
- **Weights** - the four deduction weights (breadth, crashes, hangs, regression), each 0 or more,
  summing to at most 100.
- **Model** - the per-device event cap (1 to 1000, default 5), the regression start and full ratios
  (1 to 1000, start below full, defaults 1.0 and 3.0) and the interval confidence level (0.5 to
  0.999, default 0.95; global only). Do not change a model parameter during a rolling upgrade or
  rollback (see *Rolling upgrades* at the end of this section).
- **Application overrides** - up to 200 per-application overrides keyed by the exact image name
  (case is ignored). An override replaces only the fields it sets; a blank field inherits the global
  value. Tick *Remove this override* and save to delete a row; a blank row at the end adds one.
  Typing an image name offers the top applications of the last 7 days as suggestions when the
  signals store is available.

Tier names and image names are saved exactly as typed (a space is a valid character in both);
numbers have surrounding spaces trimmed.

**Save** validates the whole document with the same validator as `PUT /api/v1/dex/score-policy`
and writes it through the same function, so the revision check and the audit rows are identical
(`dex.score_policy.update`, `dex.score_policy.reset`; see [Audit log](audit-log.md)). A refusal is
shown against the field that caused it. Range faults (an edge, a weight, a model value) mark the
whole group of fields, because the validator reports the group; a value that is not a number marks
that exact field. A field of an override row is marked on the row you submitted, even after earlier
rows were removed. An override row that has values but no application image is refused on its image
field rather than dropped; tick *Remove this override* to delete a row.

**Preview tier changes** is a dry run: it validates the form, stores no policy, and writes one
`dex.score_policy.validate` audit row. It lists how many of the top applications of the last 7 days
(all platforms) would change tier, with the first twenty, and says how many applications it covered
and how many more were not scored when the list was cut to the applications affecting most devices.
It is unavailable, and says so, when the signals store is not present, the applications cannot be
scored right now, or the stored policy changed between the two readings it makes.

**Reset to defaults** (after a confirmation) removes the stored policy, and with it every override.
The store keeps no history of earlier policies: to go back to one, save that document again. Each
`dex.score_policy.update` audit row (the `attempted` row and the `success` row) records the whole
document, so an earlier one can be copied from there; see [Audit log](audit-log.md).

If someone else saves while you are editing, your save is refused with *changed by someone else*,
nothing is overwritten, and a Reload button fetches the current policy; reloading discards the
edits on screen. A change reaches every server typically within 5 seconds. Tier names and image
names are HTML-escaped wherever they are shown.

**Rolling upgrades.** Do not save or reset the policy during a rolling upgrade or rollback of the
server; see [Upgrading](upgrading.md#behaviour-change-the-dex-scoring-tab-edits-the-score-policy-from-the-dashboard).

### Catalogue

Every monitored signal type, organised into 13 families (App reliability,
Boot/start-up & shutdown, Service health, System stability, Hardware & storage,
Performance, File system, Network, Identity & logon, Security & protection,
Updates & installs, Policy & management, Printing). The Catalogue is
**coverage-first**: a family card shows how many of its types are **monitored**
(collected by a connected platform — lit even when nothing has fired) and a
0–100 **health score**. Under **All connected** the score is the family's slice
of the fleet health composite; under a **single-OS chip** (Windows / Linux /
macOS) the family is **rescored against that platform's own online agents and
its own signals**, so a Linux or macOS score is never a Windows-derived number
read under another OS's heading. A
monitored type with no events reads as **watched, nothing happened** — real
information, not a gap; a type that **no connected platform collects** shows
dimmed as **not collected**, never as healthy. (A type is *not collected* when no
currently-connected platform in your fleet emits it — e.g. a Linux-only signal on
an all-Windows fleet; it lights automatically when the first eligible device
connects, so this is a coverage fact, not a broken collector.) An **OS filter** (All connected /
Windows / Linux / macOS) narrows coverage to one platform, **rescores each
family for that platform**, and **persists** when you open a family or drill
into a type — the drill-down's rollup, per-signal rows, and score all follow
the selected lens. **Note:** the All connected composite keeps the established
Windows-online denominator (the coverage-honest fleet composite); on a macOS-
or Linux-only fleet the default lens can therefore show **—** — click your
platform's chip for a real per-family score. Opening a family lists **every** type
with its coverage (which platforms collect it) and, for the ones that fired,
event and device counts. Each type drills into a per-type view: top subjects,
the live OS split, the most-affected devices, and an activity trend. Any signal
a newer agent emits that isn't catalogued yet appears under **Other**, so
nothing the fleet reports is hidden.

### Health score

A **transparent, secondary** composite (0–100) derived from the measured rates —
explicitly *not* the headline (the measured crash-free % stays primary). The
score is `100 − Σ weighted deductions`, and the page shows the full
decomposition: the per-family deductions and the weighting preset in force
(default / stability / productivity / security). With no reporting agents the
score is **suppressed**, never a fabricated 100.

### Trends

Cross-OS comparison cards — each carrying its **live signal scope**, so an OS
with a narrower collector reads as *less observed*, not healthier — plus
per-family small-multiple sparklines and a family×day activity heatmap.

### Performance

Continuous device telemetry rolled up across the fleet — the *levels*, where
Trends shows the *events*. A **now-view**: every number is computed at render
time from the latest heartbeat sample of each reporting device (the same data
behind the `yuzu_fleet_perf_*` Prometheus gauges), with **no window selector**
— nothing on this page has retained history yet (trend charts arrive with the
server-side series store).

- **Fleet now cards** — CPU utilization, memory commit and disk I/O latency,
  each showing avg / p50 / p90 / max plus the **Reporting** population card
  (the honest denominator: an average over 12 devices is never silently
  presented as fleet-wide truth). Perf telemetry is collected by **Windows and
  Linux agents** today; macOS agents show as online but are absent from these
  numbers, not zero. The Reporting card reads "of N perf-capable online
  (Windows W · Linux L; macOS M online, no collector yet)": N is the OS-aware
  `perf_capable_online` denominator (online devices whose OS has a perf
  collector: Windows + Linux), and the *not-reporting* drill spans the same
  OSes. `GET /api/v1/dex/perf/fleet` and the MCP `get_dex_perf_fleet` tool
  carry `perf_capable_online` plus the per-OS `linux_online`/`macos_online`/
  `reporting_windows`/`reporting_linux`/`reporting_macos` fields alongside the
  original `windows_online`/`reporting`. Crash-rate and health figures elsewhere
  on the page keep dividing by Windows DEX observers, which is a different fact
  from perf-collector capability.
- **Cohort benchmarking** — fleet-relative percentiles per **cohort**: the
  distinct values of an operator-chosen **tag key** (default `model`; pick any
  key from the selector — e.g. an `image` key compares a vanilla VDI image
  against a layered one on identical hardware). Cohorts come from tags, not
  from a central inventory column: tag the fleet via the tag API (see the
  asset-tagging guide) and the comparison appears. Honesty rules: the one-device floor
  means a cohort is published whenever at least one device reported (only an empty
  cohort shows "n too small"; a cohort keyed by a per-device tag value with one device is that device's exact figures), and devices without the chosen key always appear as an explicit
  **(untagged)** residual row.
- **Everything drills.** Each metric card opens the worst devices by that
  metric; the Reporting card opens the devices *not* reporting; each cohort
  row opens that cohort's device list — and every device row opens the
  per-device drill-down.

### App Performance

A dedicated top-level tab for the **retained per-(app, version) performance
trend** (see "Fleet-wide application performance" under Drill-downs) — a
sibling of Performance, not a replacement: Performance is the live fleet-now
widget above; App Performance is the picker into retained history. Previously
this picker was reachable only via a buried inline link on the Performance
page; it now has its own tab.

The picker lists every application with retained history and adds three
controls, all server-rendered (HTMX round-trips, no client-side framework):

- **Search** — a text box that re-filters the list by name (case-insensitive
  substring), debounced client-side before each re-fetch.
- **Platform** — `All` / `Windows` / `Linux` chips. Today this is a **name-suffix
  heuristic** (an app name ending `.exe` is treated as Windows, anything else as
  Linux) — the app-perf roll-up carries no real per-app platform field yet, so a
  mismatch is possible; the page says so.
- **Sort** — most-recently-seen first (default), name (A–Z), or most retained
  versions first.

A result-count line ("N of M applications", or "N of M applications match
&lsquo;query&rsquo;") and an honest empty state (never a blank table) reflect
the current filters.

### Network

The fleet's TCP **network quality**, measured on each endpoint from kernel
counters (no packet capture, no flow export). A **now-view** like Performance:
fleet-now cards for round-trip time, the interval retransmit rate, and device
throughput — each with its own reporting population — plus a worst-devices
drill. It is **device / local-link health**, not localization: a bad local link
(Wi-Fi, congested uplink) shows up cleanly across every connection, but *which*
destination or app is affected is a later per-destination slice. Linux agents
report all three metrics; Windows reports throughput and retransmit rate (RTT
deferred — needs ESTATS); macOS reports throughput only. Full detail,
platform coverage, and the privacy model are on the
[Network quality dashboard](network.md) page.

**Window selector.** `24h / 7d / 30d / All` rescopes every signal view.
Drill-downs opened from a panel inherit the window you were viewing, so the
numbers match.
The Scoring and Alerts tabs open on the window you chose. The Network tab has no window of
its own, so leaving it, and the Scoring **Reload** button, still return to 7d.

## Drill-downs

- **Per-application** — click an app to see its crash/hang blast radius across
  the fleet: faulting modules, exception codes, and which devices are affected.
  Cross-links to that app's **fleet-wide performance trend** (below), and the
  trend links back — same process-image key both directions, exact match.
- **Fleet-wide application performance** — reached from its own **App
  Performance** top-level tab (search/platform/sort over the application list —
  see below), or the cross-link above: each version of an application
  gets its own row with avg/p95 CPU, a CPU sparkline, avg working set, and the
  reporting device count, over the retained fleet window (≤180 days) or, when a
  management group **or a device model** is selected, that cohort's on-the-fly
  aggregate (≤31 days; the cohort floor is one device, so only an empty point
  is suppressed to a count — the same floor either way, since a named tag-value
  cohort is a set of specific devices exactly like a management group). The two cohort selectors
  (**Scope**, by management group, and **Model**, by device-tag value) are
  **mutually exclusive**: picking one clears the other, and a management
  group takes precedence if a URL somehow names both. Choosing a model calls
  the same trend read the `GET /api/v1/dex/perf/tag` / `get_dex_tag_app_perf`
  endpoints expose. The **Model** picker's own value list is the current fleet
  snapshot's device-model cohorts — the SAME population `GET
  /api/v1/dex/perf/cohorts?key=model` reports, so the two can never disagree —
  which means it lists device models **seen reporting performance in the
  current heartbeat cycle**, not every model ever tagged; a model with only
  retained historical data (no device of that model currently reporting) is
  omitted from the dropdown but can still be viewed directly by URL
  (`?model=<value>`). When the current fleet snapshot carries no device-model
  values at all — whether because no device is reporting this cycle, or
  devices are reporting but none carry a `model` tag — the picker shows an
  honest "Model: no device-model values in the current fleet snapshot." note
  instead of an empty or misleading selector (a genuine empty cohort list is
  never conflated with a degraded read — `fleet_snapshot` has no degrade
  channel). A **version filter**
  narrows the trend to one version at a time (the same `version` parameter the
  `GET /api/v1/dex/perf/app` / `/perf/group` / `/perf/tag` endpoints already
  accept); "all
  versions" is the default.
  On the **whole-fleet** scope a second table, **Crashes and hangs by
  version**, sits under the performance table; it renders the same
  `versions[]` join that `GET /api/v1/dex/perf/app` and the `get_dex_app_perf`
  MCP tool return. Its columns are **Crashes**, **Hangs** and **Affected
  devices** (fleet-wide counts at any device count; `0` means no events were
  reported), **Exposed devices**, **Failure rate** and **Rate vs previous
  version**. Read it with these rules:
  - **Every rate sits beside its population.** The failure rate is exposed
    events per exposed device over the window, shown per 1,000 exposed devices
    with its 95 percent interval and the exposed-device count it came from. A
    `reliable` marker means 20 or more events; "under 20 events" flags a small
    count and the interval stays on screen either way. It is not a rate per day
    of use, so read it beside the "seen on N days" line under each version.
  - **Exposed devices are sampled devices, not a census.** Only a device's top
    resource-consuming applications each day are sampled, so a device running
    the version can be missing from the count. An **unknown** exposure (no
    sample rows for the version) is shown as "unknown", never as 0, and shows no
    rate; a known `0` shows "no exposed devices". A row with affected devices
    and an unknown exposure is failures recorded under a version that has no
    samples.
  - **The ratio against the previous version** needs a known, positive
    exposure on both versions. When the previous version had no exposed events
    the page says "no upper bound" and prints only the interval's lower end. A
    missing ratio states why (no older version listed, exposure missing on one
    side, or no exposed events on either).
  - **The window and the cap are stated:** "last N days" (the failure window,
    29 at the default 30-day observation retention) and, when more than 20
    versions exist, "Showing the 20 newest versions". A version with no
    performance rows is not listed, so a missing row is not the absence of
    failures.
  - **A non-zero `stat_failures`** is shown as a fault banner (an unexpected
    condition), and a **degraded read** shows a failed-read note with a retry
    link while the performance table above stays; it is never a table of zeros.
  - Nothing is labelled good or bad: there are no status colours on the
    figures. A management-group or device-model scope does not show this table,
    because crashes and hangs are recorded fleet-wide.
  On the **fleet-wide** view (no management-group or device-model scope), each version row
  has a **&#9656; devices** affordance that expands in place to list the
  devices behind that number — `agent_id`, last-seen day, and that day's CPU /
  working set. This is a **top-N sample, not a census**: it lists devices
  where the exact app-version was among that device's own top resource
  consumers that day, not every device that has it installed (per-application
  sampling only retains the top-N heaviest processes per
  device) — use the [software inventory](inventory.md) for a full install
  census instead. It also reads a **shorter retention window** than the trend
  above: per-device data (B1) keeps 31 days, the fleet trend (B2) keeps 180,
  so clicking a version last seen more than a month ago can legitimately show
  no devices even though the trend row above it still shows aggregate
  history — the panel says so plainly rather than showing a bare "no data."
  Every row names an `agent_id`, so this drill is **audit-logged**
  (`dex.app_perf.devices.view`) and confined to the caller's own
  management-group / service-scope visibility, unlike the unaudited aggregate
  trend above it. The daily rollup that feeds this trend **excludes kernel
  threads** (Linux `PF_KTHREAD`, e.g. `kworker/*`) — unlike the live,
  per-device [procperf tier](echo.md) these devices still capture, where
  kernel threads remain visible (their zero working set keeps them out of the
  live working-set top-N, though a genuinely hot one can still surface in the
  CPU top-N as real signal; see the procperf row of the source-coverage
  table). A device
  upgraded across this change shows the old, unfiltered counts up to its last
  pre-upgrade day and the filtered counts from the day after — not a data
  glitch, just the two rollup versions meeting at the upgrade boundary. A
  userspace process whose name happens to collide with a kernel-thread name
  in one sampling tick loses that tick's contribution to the trend (diluted
  into the hourly bucket the collision landed in, not a whole-day or
  whole-app loss) — rare, since kernel-thread names are short and
  Linux-kernel-specific, but not impossible for an oddly-named binary. The
  `PF_KTHREAD` flag itself is read per-process from the real kernel flags
  bit, never derived from a name — but the per-tick rollup first groups
  every sampled process by NAME before deciding kernel-thread status, and
  OR's the flag across everything in that name group. A name collision
  therefore merges a real kernel thread and a same-named userspace process
  into one bucket, and the kernel thread's true flag marks the whole bucket
  excluded. This is accepted-by-design for accidental collisions and is
  **also the mechanism a local process could deliberately abuse**: an
  unprivileged process can rename itself to a live kernel-thread's name
  (e.g. `kthreadd`) via `prctl(PR_SET_NAME)` so its own CPU/memory activity
  lands in the same name-keyed bucket and rides the kernel thread's flag
  out of this rollup for that tick.
  A device already compromised enough to run an arbitrary renaming process
  has far cheaper ways to hide from an app-perf trend, so this does not
  raise the compromise's severity — but it means an *absence* of a process
  from this trend is not, on its own, evidence that nothing was running.
- **Per-device** — click a device to see its unified signal history (every
  signal type on one timeline, with friendly labels) plus a **device
  performance** panel: CPU, memory, and disk-latency sparklines built from the
  device's own hourly perf rollups. The panel is **click-to-load** and runs a
  **live, read-only Echo query on the device** when you load it — the raw
  samples stay in the on-device edge warehouse (federated model) until an
  operator asks, and merely viewing a device page never dispatches anything. It
  therefore needs the device online, the Echo perf sampler enabled, and (beyond
  `GuaranteedState:Read`) the **`Execution:Execute`** permission — without it
  the panel shows a note instead. Each query is audit-logged
  (`dex.device.perf.query`). The result is shown only to the operator who
  clicked **Load performance**: the server records that operator with the
  command and the panel's result poll reads rows only for a command recorded
  for the operator asking, so another operator who opens the same result URL
  sees the waiting note and then the timeout note ("No result is shown for this
  command. It may belong to another operator, or the device may not have
  answered. Reload to retry."), with no audit row. An administrator is not
  exempt from the owner bind. The poll answers `400` for a command id that holds
  any character other than a letter, a digit, `_` or `-`. If a result never
  renders for the operator who ran the panel, read
  `yuzu_exec_correlation_write_degrade_total` first (the dispatch record was not
  written), then `yuzu_server_poll_record_lookup_degraded_total{surface="dex_perf"}`
  (the record could not be read). A
  service-scoped API token cannot run the panel: it gets the note "Service-scoped
  API tokens cannot run this tool, because its results can only be read by the
  operator who ran it and a service-scoped token has no such identity. Use an
  operator session." and nothing is dispatched (one `failure` audit row, `detail`
  `service_scoped_refused`; see the Audit log reference). This binds the poll
  only, and is not an authorization control: the stored rows stay readable by
  command id through the generic response readers.

  The same read is available to scripts and agentic workers as
  `POST /api/v1/dex/devices/{id}/perf-live` and the MCP tool
  `get_dex_device_perf_live` (see the machine-readable endpoints below): they
  dispatch the same canned query as the caller, so with RBAC on they
  additionally need the global `Infrastructure:Read` grant (seeded to
  `Administrator` and `ITServiceOwner`; a role that can load the panel can be
  refused there), and with RBAC off they are admin-only. They refuse a
  service-scoped token outright.

  Below the panel, **vs fleet & cohort strips** place the device's *current*
  heartbeat values against the current fleet p50–p90 band (the marker turns
  red above the fleet p90) and show its percentile position in the fleet and
  in its cohort — rendered live from registry state, no query dispatched, and
  the cohort comparison is withheld only when the cohort has no reporting
  devices (the floor is one device), with an honest caption.

  A separate **Top applications** panel queries the device's per-app
  tier (`$ProcPerf_Hourly`, process **names only** — never command lines)
  behind its **own** "Load applications" click. Per-app data is usage-class
  telemetry — it observes what people run, not just how the machine behaves —
  so it carries its **own audit action (`dex.device.procperf.query`)**,
  keeping usage reads separately countable from machine-health reads. An
  empty result states plainly that per-app sampling (`procperf_enabled`) is
  **on by default**, so either it has been disabled on the device or no hourly
  rollup has completed yet — the device's
  read-only query surface deliberately hides plugin config, so the server
  does not guess which. App rows cross-link to the per-application
  reliability drill. The Top applications result is bound to the operator who
  clicked **Load applications** in the same way as the performance panel above
  (the same note and `service_scoped_refused` audit row, under
  `dex.device.procperf.query`).
  The machine-readable twins are `POST /api/v1/dex/devices/{id}/procperf-live`
  and the MCP tool `get_dex_device_procperf_live`, which read the same top 25
  applications over the fixed last 24 hours (there is no window parameter) under
  the same verb.

  A third **Application performance over time** panel (behind its own "Load
  history" click) is the *retained* companion to the live Top-applications query:
  it reads the **central** Postgres B1 store (the daily per-app-version summaries
  the device ships on the daily sync, ≤31 days), so it runs **no live query** and
  needs **no Execute permission** — a read-only operator can open it. Each
  application is grouped with its **versions** as sub-rows, each carrying its own
  CPU-over-time sparkline and the window's sample-weighted avg / peak CPU and
  working set, so a per-version regression on this device reads straight off
  adjacent rows. It is the same behavioral-PII access class as the REST drill and
  carries the **same audit action (`dex.device.app_perf.view`)**; per-version
  crashes/hangs are a planned enrichment (a separate central crash-store join).
  When this panel's data cannot be read (the app-perf backing store is either
  not configured or degraded — the two are no longer distinguished), it shows
  "App performance data unavailable (not configured or degraded) — retry
  shortly." The **fleet-wide application performance** trend/app-list panel
  above shows the SAME unified wording on its own unwired-or-degraded path.
  The fleet-now Performance tab (the live heartbeat panel, unrelated to this
  retained B1/B2 surface) and the per-version "which devices" drill each keep
  their OWN unchanged, more specific wording ("no perf snapshot provider
  wired" / "no app-perf device provider wired" respectively) — only the two
  app-perf-over-time surfaces above collapsed to one message.
- **Per-signal-type** — from the Catalogue, open any type for its top subjects,
  live OS split, most-affected devices, and trend.
- **Per-observation** — click any row in a device's signal history to load the
  **event detail panel**: every captured projection field for that one event
  (subject, reason, symbolic name, component, metric, platform, exact timestamp,
  event ID). A point lookup bound to the event's own device — a guessed event ID
  scoped to the wrong device returns an opaque 200 placeholder (byte-identical to
  "no such event" — 200 so the htmx swap renders it). Each open is audit-logged
  (`dex.observation.view`, with the obs_type recorded for works-council
  countability).

> **Per-device history is behavioral data.** A device's signal history reveals
> which applications a person runs. Access is gated on `GuaranteedState:Read`
> and **every open is audit-logged** (`dex.device.view` for the signal-history
> view; the *Application performance over time* panel emits the distinct verb
> `dex.device.app_perf.view`, and the live per-app query emits
> `dex.device.procperf.query` — kept separate so usage-class reads stay
> separately countable). The same audit applies to the agent-scoped REST query
> `GET /api/v1/guaranteed-state/events?agent_id=…`. See the works-council /
> co-determination posture in `docs/enterprise-readiness-soc2-first-customer.md`.

## Agentic access (REST)

Every aggregation on this page has a machine-readable equivalent under
`/api/v1/dex/*` so an agentic worker sees the same DEX read-model the dashboard
does (agentic-first parity):

- **`GET /api/v1/dex/signals`** — the Catalogue rollup (every signal in the
  window: count, blast radius, last seen). Optional `os=windows|linux|macos`
  narrows to one OS's own signals (matching the dashboard's OS filter).
- **`GET /api/v1/dex/scope`** — the per-OS signal coverage that drives the
  cross-OS captions.
- **`GET /api/v1/dex/signals/{obs_type}`** — one signal's drill-down (subjects,
  OS split, most-affected devices, per-day trend). Optional
  `os=windows|linux|macos` scopes the subjects / devices / per-day lists to that
  OS (the `os` applied is echoed back); the OS-split view stays cross-OS by
  design, since that is the breakdown itself.
- **`GET /api/v1/dex/perf/fleet`** — the Performance tab's fleet-now stats
  (avg/p50/p90/max + n per metric, `null` when nobody reported it, plus the
  reporting/online denominators).
- **`GET /api/v1/dex/perf/cohorts?key=`** — the cohort benchmarking table
  (suppression and the untagged residual included in the response shape, plus
  `available_keys` for picker UIs).
- **`GET /api/v1/dex/perf/cohort-diff?key=&a=&b=`** — the direct A-vs-B cohort
  comparison (both cohort values required; `found_a`/`found_b`, the two cohort
  rows, and `delta_pct` with B as the baseline — null unless both clear the floor).
- **`GET /api/v1/dex/perf/devices?metric=&filter=&cohort_key=&cohort_value=`**
  — the one device list behind every Performance drill (worst-by-metric,
  not-reporting, cohort members).
- **`GET /api/v1/dex/perf/apps`** — the application-performance-over-time picker
  (apps with retained fleet data; `{app_name, versions, last_day}`).
- **`GET /api/v1/dex/perf/app?app=&version=`** — the fleet trend for one app, one
  point per `(version, day)` over the retained B2 window (≤180 days), plus a
  per-version `versions[]` join of crash and hang counts, exposure and the
  exposed-device failure rate and rate ratio (no device floor on the join; the
  point floor is one device — see the REST reference).
- **`GET /api/v1/dex/perf/app/devices?app=&version=`** — the version-row "which
  devices" drill: devices reporting one EXACT `(app, version)` among their
  retained top-N daily summaries (B1, ≤31 days), one row per device (`agent_id`,
  last-seen day, that day's CPU / working set). Unlike `/perf/app` above,
  `version` is **required** and matched exactly — there is no "all versions"
  form, and an empty string means the unknown-version bucket (the only bucket
  Linux agents report today), not "omit the filter." Confined to the caller's
  visible devices (ADR-0017), fail-closed audited
  (`dex.app_perf.devices.view`); a `truncated` flag means only the
  highest-CPU devices are returned.
- **`GET /api/v1/dex/perf/group?group_id=&app=&version=`** — the same trend for one
  management group's members (on-the-fly over B1, ≤31 days).
- **`GET /api/v1/dex/perf/tag?key=&value=&app=&version=`** — the same trend
  for one device-tag-value cohort (default `key=model`, e.g. one device
  model), on-the-fly over B1, ≤31 days. Same floor as `/perf/group` (a named
  tag-value cohort is a set of specific devices too); discover valid values
  for a key via `GET /api/v1/dex/perf/cohorts?key=` (its `cohorts[].cohort`
  field lists them) — this endpoint answers the trend for one already-known
  value.
- **`GET /api/v1/dex/devices/{id}/app-perf?app=`** — one device's retained per-app
  history (behavioral PII; scoped + audited fail-closed, `dex.device.app_perf.view`).
- **`GET /api/v1/dex/perf/compare?group=&app=&baseline=&candidate=&window=`**, the
  before/after comparison for an upgrade: the shift is computed per machine for
  the machines in one management group that ran both versions, then aggregated
  (`window` is days each side, default 7). Evidential only, with no verdict and no
  device floor; audited as `dex.app_perf.compare` and denied to a service-scoped
  API token.
- **`GET /api/v1/dex/app?name=&window=`**, one application's blast radius (crash
  and hang summary, faulting modules, exceptions, affected devices). Audited
  fail-closed (`dex.app.view`) and denied to a service-scoped API token, because it
  names devices fleet-wide.
- **`GET /api/v1/dex/apps?window=&platform=`**, the application stability list (a distinct
  device count per application, no `agent_id`; not audited).
- **`GET /api/v1/dex/apps/usage?window=&platform=&slice=&group=&tag_key=&floor=`**, fleet usage per
  application: for each application on the Apps list, the devices that ran it, its run time and
  launches over a 30-day basis and its crashes and hangs per hour of use, marked as estimated. It
  needs `Forensics:Read` as well as `GuaranteedState:Read` (administrators only while RBAC is off) and
  is audited fail-closed as `dex.apps.usage.view` once its parameters validate. The device floor applies per table only. No
  agent ids appear. The Apps tab shows it as the [Usage view](#apps), and the MCP tool `get_dex_apps_usage` serves the same read. See
  [app usage](../dex/app-usage.md#fleet-usage-per-application).
- **`GET /api/v1/dex/catalogue?os=&window=`**, the Catalogue family cards, fleet
  coverage and the uncatalogued list, and **`GET /api/v1/dex/catalogue/group?name=&os=&window=`**,
  one signal family's member signals (404 for an unknown family). Aggregates, not
  audited.
- **`GET /api/v1/dex/health?weighting=&window=`**, the derived composite health
  score, and **`GET /api/v1/dex/trends?window=`**, the cross-OS comparison and
  per-family trend source data. Aggregates, not audited.
- **`GET /api/v1/dex/overview?window=`**, the landing-page fleet summary including
  the top-devices list. Audited fail-closed (`dex.overview.view`) and denied to a
  service-scoped API token.
- **`GET /api/v1/dex/devices/{id}`**, one device's score and signal summary
  (`window`; scoped to the device, audited fail-closed as `dex.device.view`), and
  **`GET /api/v1/dex/devices/{id}/history?window=`**, that device's raw signal
  history (same scope and audit verb).
- **`GET /api/v1/dex/devices/{id}/observations/{event_id}`**, one observation's
  detail (scoped, audited fail-closed as `dex.observation.view`; an unknown or
  foreign event id is a 404).
- **`POST /api/v1/dex/devices/{id}/live?kind=<kind>`** (`kind` is one of the 22 kinds of the device page's grid: `uptime`, `processes`, `process_tree`, `services`, `users`, `netconfig`, `arp`, `dns_cache`, `listening`, `connections`, `capture_sources`, `disk`, `hw_disks`, `hw_memory`, `hw_processors`, `hw_drivers`, `battery`, `thermal`, `smart`, `volumes`, `adapters` or `wifi`), the "Get live
  info" read: it dispatches a read-only instruction to the device and waits up to
  about 20 seconds when the store answers quickly (never longer than the 25 second poll deadline plus one 0.5 second interval and one store read) for the result (hence POST, not GET). Needs scoped `Read` and
  `Execute`, plus a third, global grant, the kind's own: `Inventory:Read`, `Infrastructure:Read` or `UserManagement:Read` for the dispatched pair (a custom role
  without it gets a `403` `dispatch denied: reason=forbidden`; see the REST reference), audited before dispatch (the kind's own
  `device.live.<kind>` verb), and answers 409, 422, 403, 429, 502, 503 or 504
  when the device cannot answer (see the REST reference). It answers only after
  the device has finished: partial output without a final row is never
  returned, except an answer already over the size cap, which the MCP tool cuts
  and flags `truncated` at once (REST refuses it). A chunk the server failed to
  store cannot be detected, so a complete-looking list can have a hole. The reply is stored in the
  response store for `response_retention_days` (90 by default), and process paths
  can contain user names, so treat it as personal data. The MCP tool
  `get_device_live` is its twin and shares its limit of 2 reads per caller and
  4 in all; the tool is labelled as an action, not a passive read (not read-only,
  not idempotent), because every call dispatches a command to the device, writes
  audit rows and stores the result.
- **`POST /api/v1/dex/devices/{id}/perf-live`** and
  **`POST /api/v1/dex/devices/{id}/procperf-live`**, the device drill-down's
  **Load performance** and **Load applications** reads: each dispatches one
  canned read-only Echo query to the device and waits for the answer (POST, not
  GET, for the same reason as `/live`). `perf-live` answers the device's last 48
  hourly CPU, memory and disk-latency rollups as `points[]`; `procperf-live`
  answers the top 25 applications by CPU over the fixed last 24 hours as
  `apps[]` (image names only, never command lines), and is usage-class data
  audited under its own verb. Neither takes a window or a body. With RBAC on, both
  need scoped `GuaranteedState:Read` and `Execution:Execute` plus the global
  `Infrastructure:Read` of the `echo`/`sql` pair (the query runs as the caller,
  which the dashboard panels do not); with RBAC off they are admin-only. They
  refuse a service-scoped token, take a lease of the same budget as `/live` (2
  per caller, 4 in all, held until the read ends, up to about 25 seconds, even
  if the client disconnects) and write `dex.device.perf.query` or
  `dex.device.procperf.query` with `result=requested` before the dispatch,
  failing closed if the row cannot be stored (REST writes no row for a served
  answer). `data.status` is `ok`, `no_history` or `unavailable`; a `200` body
  never carries a `device_error`. Their MCP twins are `get_dex_device_perf_live`
  and `get_dex_device_procperf_live`, which cut an answer over 1 MiB where REST
  refuses over 4 MiB. See the REST reference for the full error table.

  **Reading an empty or failed answer.** `no_history` (a `200`) means the device
  answered with a valid schema and no usable row. The shipped Echo `sql` action
  reports no plugin status, so a device that has never collected, an empty
  rollup table and a quarantined Echo database all read `no_history`, and the
  server cannot tell them apart. A disabled collector is not one of them for the
  perf read: its query has no time bound and disabling a collector leaves its
  existing rows queryable, so a disabled perf source answers `ok` with its
  stale rollups (check the newest `hour_ts`). The apps read is bounded to the
  last 24 hours, so a disabled or quiet per-app collector reads `no_history`
  once its last rows are older than that. Check the device's Echo and per-app
  sampling settings. `unavailable` (a `200`) is returned only when the plugin
  itself reports `constrained`, `unavailable` or `permission_denied` with no
  row, so an empty list proves nothing; the shipped action does not report one,
  so it is rare. Two device errors are a `502` (an MCP tool error). When the
  device's `echo` query itself fails, the agent reports a failure whose reason
  is its own `error|` line, so the message carries that device text (reason
  `device_failed`; bad SQL, an offline store and an uninitialised database
  differ in that text). `device_error` is the agent answering an error line
  anywhere in a successful output, even after rows, or an output that was not
  the expected shape. The REST messages read `device query failed: <text>` and
  `device reported an error: <text>`; the MCP messages carry the label
  `device query failed (device text): <text>` and `device reported an error
  (device text): <text>`. The text is the device's own, cleaned (control and
  direction characters removed) and cut to 200 bytes. The perf answer has no `generated_at` and its
  query has no time bound, so a device that stopped collecting still answers its
  last rollups: check the newest `hour_ts`. The apps answer has no timestamp at
  all, and a device whose clock is skewed from the server's can read
  `no_history` for it. For a passive history that sends nothing to the device,
  use `GET /api/v1/dex/devices/{id}/app-perf` (MCP `get_dex_device_app_perf`), the
  retained per-application daily summaries.

The signal endpoints take a `window` of `24h`/`7d`/`30d`/`all` (and the
catalogue rollup + per-signal drill-down additionally take the optional `os`
filter above, `all` when omitted); the
fleet-now/cohort perf endpoints are now-views (no window), while the
**application-performance-over-time** endpoints (`/perf/apps`, `/perf/app`,
`/perf/group`, `/perf/tag`) read **retained Postgres** data (≤180 days fleet /
≤31 days group or tag cohort), not a now-view. All are gated on
`GuaranteedState:Read`. The per-signal
drill-down returns a most-affected **devices** list (behavioral) and is
**audit-logged** (`dex.signal.view`) on every call, exactly like the dashboard
view; the rollup, scope, and true aggregate perf endpoints (`/perf/fleet`,
`/perf/cohorts`, `/perf/cohort-diff`, `/perf/apps`, `/perf/app`, `/perf/group`,
`/perf/tag`)
are machine-health telemetry / fleet metadata and are not audited — and the
app-perf aggregates publish every `(version, day)` point with at least one
device (the cohort floor is one device — maintainer ruling, 2026-10-14; only an
empty point is reduced to a count), and the per-version crash and hang join on
`/perf/app` carries no device floor (see the REST reference). **`/perf/devices` and `/perf/app/devices` are the
exceptions**: each row names an `agent_id` fleet-wide (or, for `/perf/app/
devices`, the caller's visible subset), so unlike their aggregate siblings
they ARE audited — `/perf/devices` as `dex.perf.device.view` (fail-closed,
denies a service-scoped API token outright), `/perf/app/devices` as
`dex.app_perf.devices.view` (fail-closed, admit-then-filter confined instead
of an outright service-scoped deny — see routed-concerns.md's DEX row for
why the two device-fan-out routes take different confinement shapes). The
per-device app-perf drill IS also audited (`dex.device.app_perf.view`,
fail-closed). The aggregate reads are exposed as
MCP tools (`list_dex_signals`,
`get_dex_signal_scope`, `get_dex_signal_detail`, `get_dex_perf_fleet`,
`get_dex_perf_cohorts`, `get_dex_perf_cohort_diff`, `list_dex_perf_devices`,
`list_dex_perf_apps`, `get_dex_app_perf`, `get_dex_group_app_perf`,
`get_dex_tag_app_perf`); the
version-row devices drill has its own MCP twin `list_dex_app_perf_devices`
(same `dex.app_perf.devices.view` audit, set-and-proceed on MCP); the
per-device app-perf drill is exposed via REST, the dashboard device drill
(the "Application performance over time" panel) and the MCP tool
`get_dex_device_app_perf` (all three write the same `dex.device.app_perf.view`
audit). Fleet application usage (`GET /api/v1/dex/apps/usage`) is the MCP tool `get_dex_apps_usage`, which needs
`Forensics:Read` as well as `GuaranteedState:Read` and writes the same `dex.apps.usage.view` audit row
before it reads. Full request/response
shapes are in [`rest-api.md`](rest-api.md#dex-digital-employee-experience) and
`GET /api/v1/openapi.json`.

## Platform coverage

The **Windows** collector is the most complete — it covers the full Windows
signal catalogue. Alongside the event-log observer, Windows also runs a
**state poll** that emits `storage.low` (a fixed volume ≥90% full or under
5 GiB free) and battery health (`hw.error`, when full-charge capacity drops
below 80% of design) — the same two signals, and the same thresholds, the
macOS collector emits, so they render identically across both platforms. The
same poll also watches for **sustained performance breaches** (the
"Performance" family): `perf.cpu_sustained` (≥90% busy for 10 minutes),
`perf.memory_pressure` (commit charge ≥90% of limit for 10 minutes), and
`perf.disk_latency_high` (average ≥25 ms per IO for 10 minutes). Each fires
**once** per episode with the window average as its metric and re-arms only
after a sustained recovery, so a flapping metric cannot spam the feed;
thresholds are fixed in this release (operator-configurable thresholds are the
F1 follow-up, same as the blast-radius detector's). A
**macOS** collector ships too, but is deliberately *limited*: an unprivileged
collector that reuses the same OS-neutral signal types and covers roughly ten
of the eleven experience headings (crashes and hangs, resource pressure,
service failures, boot/resume reports, storage pressure, battery health, and
more). A **Linux** server collector ships too, reusing the same signal types across
several mechanisms: a `/proc` performance poll (sustained CPU, memory-commit pressure,
and `/proc/diskstats` disk-latency breaches — the same hysteresis as Windows), a
`statvfs` storage poll, a `/sys` CPU-thermal-throttle poll, and a **journald** reader
whose kernel-transport (`/dev/kmsg`) lines are classified into existing signal types
(kernel panic, machine-check errors, filesystem corruption, disk errors, dirty
shutdowns, hung tasks, the OOM-killer) alongside structured unit crash/hang and
clock-unsync records. So Linux servers light not only the Performance and Hardware/
storage views but also App reliability, Service health, System stability, and File
system; workstation-only headings (battery, Wi-Fi, display, GUI) are **N/A on headless
servers**, not gaps. `storage.low` uses a fixed
5 GiB-free floor (small cloud/VM root volumes can read as low until the F1
configurable thresholds land), and inside an unmodified container `/proc` reflects
the *host*, so the collector targets host/VM deployment. Because the by-OS and cross-OS views
label each OS with its live *signal scope*, a fleet running a narrower collector
reads as **less observed**, never as healthier; the rates are read *within* an
OS, never across. The exact macOS source mapping — and what additional fidelity
the Endpoint Security Framework or other entitlements would unlock — is in
[`docs/dex-signal-catalog.md`](../dex-signal-catalog.md).

## Fleet incident alerts (blast radius)

Beyond the per-signal drill-downs, the server watches for a single failure
*spreading across the fleet*. When **≥5 distinct devices** report the same DEX
signal — the same `obs_type` **and** the same subject (e.g. `process.crashed` /
`chrome.exe`) — within a **15-minute** sliding window, it raises a fleet
incident. Detection runs at the shared observation ingest point, so both
directly-connected and gateway-routed agents contribute, and the window uses
server receipt time (an agent with a skewed clock cannot smear it).

Each incident fires two things:

- an **operator notification** (dashboard bell, severity `warn`), and
- a **`dex.blast_radius`** webhook / offload event you can subscribe to so an
  ITSM auto-opens the incident.

`dex.blast_radius` payload:

| Field | Meaning |
|---|---|
| `obs_type` | the signal type (e.g. `process.crashed`) |
| `subject` | the failing entity (e.g. `chrome.exe`; empty for subject-less signals) |
| `device_count` | distinct devices that reported the pair within the window |
| `window_seconds` | the detection window (900 for the 15-minute default) |

A standing incident re-alerts at most once per cooldown period (per-pair), and
a global per-minute fan-out cap keeps a correlated multi-subject incident (e.g.
a bad update crashing many apps at once) from flooding your ITSM. The
thresholds (default **5 devices / 15 min window / 1 h cooldown**) are
**operator-tunable on the DEX → Alerts tab** and apply immediately — no
restart. The memory and fan-out bounds are not configurable (they are DoS
posture, not policy). Detector activity is observable via the
`yuzu_server_dex_blast_radius_*` Prometheus metrics. Subscribe to the event in
[Webhooks](rest-api.md#event-subscriptions-webhooks).

## Routing signals to alerts

Beyond fleet incidents, you can route **individual signal types** to alerts
on the **DEX → Alerts** tab: tick the types you care about (grouped by the
same families as the Catalogue) and each routed observation raises an operator
notification and fires the **`dex.signal`** webhook/offload event
(`obs_type`, `subject`, `agent_id`) — **once per device per hour** per type, so
a flapping device cannot spam, with a global per-minute fan-out cap underneath.
**Nothing is routed by default**; blast-radius incidents always alert
regardless. Good candidates are the low-volume, high-meaning types — the
`perf.*` sustained breaches (already latch-bounded at the agent),
`os.bugcheck`, `disk.smart_failure`, `security.rtp_disabled`. Routing a chatty
type (e.g. `process.crashed` on a large fleet) is safe for the server but
noisy for you. Changes apply live and are audit-logged
(`settings.dex_alerts.routing`); router activity is observable via the
`yuzu_server_dex_alert_fired_total`, `yuzu_server_dex_alert_delivery_failed_total`,
`yuzu_server_dex_alert_suppressed_total`, `yuzu_server_dex_alert_dropped_total`,
`yuzu_server_dex_alert_cooldowns_evicted_total`, and
`yuzu_server_dex_alert_routed_types` Prometheus metrics. The A3 perf-breach
*thresholds* themselves (90 % CPU / 10 min etc.) remain fixed agent-side in
this release — server-to-agent threshold distribution is a planned follow-up.

## Fleet performance rollup (Prometheus)

Each Windows agent ships its current utilization — CPU busy %, commit-charge %
of limit, and per-IO disk latency, derived over its heartbeat interval — as
heartbeat tags. The server aggregates the latest value from every reporting
agent into fleet gauges on `/metrics`:

| Gauge | Meaning |
|---|---|
| `yuzu_fleet_perf_reporting` | how many agents contributed this cycle (read the others against this population) |
| `yuzu_fleet_perf_cpu_pct{stat}` | fleet CPU busy %, `stat` = `avg` / `p50` / `p90` / `max` |
| `yuzu_fleet_perf_commit_pct{stat}` | fleet memory pressure (commit % of limit), same stats |
| `yuzu_fleet_perf_disk_lat_ms{stat}` | fleet per-IO disk service time in ms, same stats |

When no agent reports a metric the series goes **absent**, never a fabricated
zero. Values are validated server-side (non-finite and negative readings are
rejected; percentages clamp at 100) so a single misbehaving agent cannot poison
a fleet percentile. Agents with `--dex-disable` ship no perf tags at all.

**Per-cohort export (opt-in).** Setting a **cohort export tag key** in
The DEX → Alerts tab additionally publishes the same stats per cohort of that
key:

| Gauge | Meaning |
|---|---|
| `yuzu_fleet_perf_cohort_cpu_pct{cohort,stat}` | per-cohort CPU busy %, same `stat` labels |
| `yuzu_fleet_perf_cohort_commit_pct{cohort,stat}` | per-cohort memory pressure |
| `yuzu_fleet_perf_cohort_disk_lat_ms{cohort,stat}` | per-cohort disk latency |
| `yuzu_fleet_perf_cohort_reporting{cohort}` | reporting devices per exported cohort |
| `yuzu_fleet_perf_cohort_clipped` | exportable cohorts dropped by the cardinality cap (a measured 0 when nothing was cut; absent when the export is off) |

Cardinality is bounded by design: only cohorts with **at least one reporting device**
export (the one-device floor: an empty cohort is withheld), capped at the **top 50 by population**, and clipping is visible via
the `_clipped` gauge rather than silent. Devices without the key export as
`cohort="(untagged)"`. The export refreshes on the same sweep — and through
the same validation — as the fleet gauges, so Grafana, the REST API and the
Performance tab can never disagree about the same heartbeat sample. The key is
empty (export disabled) by default; per-device and per-app data are **never**
exported to Prometheus — reach those via the REST endpoints on demand.

## Turning it off

DEX collection is a **deploy-time agent setting**. Start the agent with
**`--dex-disable`** (or `YUZU_AGENT_DEX_DISABLE=1`) and that endpoint stops four
things: it arms no DEX observer (so no Windows, Linux or macOS signal collector
runs), and it sends no observer health tags, heartbeat performance tags or
heartbeat network-quality tags (the fleet rollup above). **Note:** Echo is a
separate subsystem and keeps running, and so does the daily sync of
per-application figures. The Echo performance sampler is disabled with
`perf_enabled=false` (see [Echo configuration](echo.md#configuration)); the
[DEX guide](../dex/collectors-and-plugins.md#what---dex-disable-stops) lists
what each switch stops. There is no server-side runtime
toggle and no per-category toggle.

## No mock data

Every view renders real aggregations or an explicit "no data" placeholder —
never sample or fabricated values. A zero is a measured zero, and a rate with no
denominator shows **—**, not a guess.

## Recovery — empty or stale DEX projection

`guardian_observations` (the table behind `/dex`) is a **derived, forward-only
read model** projected from the Guardian event store; it holds no source data of
its own. If the server logs a stale-schema warning (a dev/UAT database that ran
a pre-release build) or the projection is otherwise corrupt, the projection
degrades safely — the underlying events are preserved and
`yuzu_server_guardian_proj_failures_total` rises — and recovery is:

1. Stop the server.
2. `sqlite3 <data-dir>/guaranteed-state.db "DROP TABLE guardian_observations;"`
3. Restart — the table is recreated empty and projection resumes **forward only**.

There is no automatic back-fill today: projected history before the drop is not
reconstructed (a back-fill script from the retained source events is a tracked
follow-up). The Guardian event store and rules are unaffected by this operation.

## Related documentation

- [DEX guide](../dex/README.md) — one page per DEX area, the collectors and
  plugins behind them, and the dashboard / REST / MCP surface map.
- [Guaranteed State (Guardian)](guaranteed-state.md) — the underlying event
  store, the observer, and `--dex-disable`.
- [`docs/dex-signal-catalog.md`](../dex-signal-catalog.md) — the full
  signal catalogue (channels, event IDs, extracted fields, privacy
  minimisations, macOS source mapping).
- `docs/enterprise-readiness-soc2-first-customer.md` — behavioral-telemetry
  data inventory and works-council / DPA posture.
