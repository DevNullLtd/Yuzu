# ADR-0016: Agent→Server Daily Sync Framework (hash-skip conditional push)

**Date:** 2026-06-24
**Status:** Accepted (v1 sliced — installed software is source #1)
**Component:** Agent core (sync scheduler) · Server (inventory ingest + Postgres store) · Gateway (proxy)
**Authors:** Dave Rae

> **Amendment pending delivery: ADR-3006 (plugin management, 2026-10-06; accepted, status
> reconciled 2026-11-14).** ADR-3006 sets
> the direction that `--inventory-disable` stops being the collection toggle: it becomes a
> one-time starting-state input that the server adopts as a visible off-rule, and each daily-sync
> source becomes a unit that can be switched off on its own. Nothing has changed in the product
> yet: until the work that follows ADR-3006 lands, this ADR describes what ships.

## Context

We are beginning to write endpoint-reported data to the server's **PostgreSQL**
substrate (ADR-0006/0008). The first concrete need: every endpoint reports its
**installed-software inventory daily** into central Postgres, queryable
fleet-wide for software asset management (SAM), vulnerability relevance, and
(future) software-entitlement reclamation ("software not used in ≥ X days").

This is the first instance of a broader, recurring need: the agent should push
**different *flavours* of data on *different cadences*** to the server. We want
one mechanism for that, not a bespoke path per data type.

Two existing constraints shape the design:

- **Be kind to the network at fleet scale.** A full installed-software list is
  ~100–300 entries/host; shipping it from every endpoint every cycle is exactly
  the traffic we want to avoid.
- **Thin central (ADR-0004).** Most device data stays on the per-agent edge
  warehouse; central Postgres holds only what fleet-wide queries need.

### Why not "Echo first"

The initial instinct was to land this in the agent's local **Echo** edge
warehouse and pull it centrally. Rejected: Echo is **pull-only by design** and
**event-shaped** (it records *change events*, e.g. PR #1620's `$Software`
source records install/uninstall/upgrade deltas). Echo answers *"what changed,
when"* on the edge. Our goal is *"what is installed now, daily, in central
Postgres."* Routing a full daily snapshot through Echo would require building a
new push/export transport that contradicts Echo's no-push philosophy, and Echo's
delta shape does not match a full-snapshot need. The two are **complementary,
not substitutes**: this framework owns *current state, central*; Echo owns
*change history, edge*. PR #1620 is out of scope here and lives or dies on its
own merits.

## Decision

Build a **generic, agent-driven, per-source daily sync framework** that pushes
data to the server over the existing (dormant) `ReportInventory` RPC, with a
**hash-skip conditional protocol** to keep the network quiet. Installed software
is **source #1**; the seam is built right so further sources (and a future
`last_used` usage source for SAM/entitlement) are drop-ins.

### 1. Vehicle — direct push over `ReportInventory`
Reuse the dormant `AgentService.ReportInventory(InventoryReport) → InventoryAck`
RPC. `InventoryReport.plugin_data` is already a generic `map<string,bytes>`
envelope (key = data-type, value = opaque blob). No Echo involvement.

### 2. Generic per-source framework (agent)
A small, source-agnostic seam:
- `SyncSource { name, interval, collect_fn, hash_fn }`.
- `SyncScheduler` owns the per-source loop, the spread/startup policy, the
  hash-skip protocol, and the weekly full-floor.
- Sources register installed_software for v1. No speculative knobs.

### 3. Trigger — agent-internal, per-source cadence, no fleet lockstep
- The **agent owns the clock**; each source has its **own cadence** (software =
  24 h).
- Spread across the fleet by a **stable per-agent phase offset**:
  `offset = hash(agent_id + source) % interval`. Deterministic → a reboot does
  not re-cluster the fleet or trigger a spurious sync.
- Persist `last_sync_ts` + `last_hash` per source in the agent **`KvStore`**
  (`agents/core/src/kv_store.cpp`, `kv_store.db`), namespace `__sync__` — the
  same agent-core state store Guardian uses (namespace `__guardian__`).
  Explicitly **not** Echo: Echo is a *plugin-owned, append-only* capture
  warehouse; this is *mutable agent-core* KV state, and core must not depend on
  a plugin's DB being loaded/healthy.
- **Startup policy:** first-run or overdue (gone past one interval while
  offline) → one catch-up sync after a *short random startup delay* (so a
  mass-deploy or a site's Monday-morning power-on does not herd); otherwise wait
  for the next phase fire. *(Amended by the Update of 2026-11-04 below: "overdue"
  means a `next_fire` more than 15 minutes late, not a full interval, and the
  catch-up is spread over 30 minutes; the 10 minute startup delay stays for a first
  run.)*

> **Update (2026-10-04, #5327):** a source whose collect yields nothing records
> `skip_streak` / `last_skip` in the same `__sync__` KV. A source that opts in
> (`skip_backoff`; today installed_software only — device_ci dispatches many
> actions per attempt and software_licensing's single `license_scan.list` is a
> full scan of every detection surface, so neither retry is cheap) retries after
> the earlier of the next phase slot and 1 h · 2^(streak-1) while the streak is
> at most 5, then once per daily slot; the others keep one full interval. The operator-facing schedule is stated once, in
> `docs/user-manual/inventory.md`. The skip reason reaches the server only as a
> heartbeat tag, never a report. KV writes are ordered skip fields first
> (`save_state`), so an interrupted save never advances `next_fire` with the skip
> unrecorded.

### 4. Hash-skip conditional protocol
- The agent **always** sends a per-source `content_hash`; it **omits the full
  blob when the hash is unchanged** since the last successful sync.
- The server is **authoritative**: on stored-hash mismatch *or no record* it
  replies `need_full` for that source, and the agent re-pushes the full list
  (conditional-request / HTTP-304 pattern); the resend is jittered so a
  server-side cold cache doesn't trigger a synchronized full-resend herd.
  This covers all cold-cache cases: DB wiped, new/migrated server,
  reassigned agent.
- A **weekly full-floor** (send full regardless) is the defense-in-depth
  backstop.
- **Hash trust:** the server **recomputes the canonical hash server-side from
  the received rows** on a full payload and stores *that* — it never trusts the
  agent's claimed hash as the stored value. Skip decisions compare the agent's
  claimed hash against the server-recomputed stored hash. A buggy agent that
  wrongly believes "unchanged" is bounded by the weekly full-floor (accepted
  staleness bound).

Proto additions (wire-compatible, additive):
- `InventoryReport.content_hashes : map<string,string> = 4`
- `InventoryAck.need_full : repeated string = 2`

### 5. Two server entry points → one shared ingest seam
A gateway-connected agent does **not** reach `AgentServiceImpl::ReportInventory`;
it reaches `GatewayUpstreamServiceImpl::ProxyInventory` (the gateway re-encodes
and calls the server's `ProxyInventory`, exactly like Register/ProxyRegister).
Both entry points route the typed sources through **one** shared
`ingest_inventory_report(...)` seam (mirroring `HeartbeatIngestion`) so direct
and gateway paths persist `installed_software` **identically** into the typed
`SoftwareInventoryStore`. The gateway additionally keeps its pre-existing
generic `InventoryStore::upsert` for any **other** `plugin_data` key (the
sync-framework baseline), skipping `installed_software` there to avoid double
storage. Closing the direct/gateway gap is load-bearing, since the gateway
topology is the one we do **not** internet-expose direct.

The report is **untrusted external input**: size caps on `plugin_data`, row
caps, UTF-8 validation at the seam (security-guardian gate).

### 6. Gateway field survival
`ReportInventory` is already proxied, but the gateway **decodes then re-encodes**
via gpb (`gateway_pb:encode_msg`). New proto fields are silently dropped at the
gateway hop unless the gateway's `agent_pb.erl` + `gateway_pb.erl` are
regenerated (the documented "csr_pem trap"). Regen is in scope — without it,
through-gateway agents lose both the hash-skip and the `need_full` nack, so
their data never lands.

### 7. Server store — coexistence: generic baseline + typed Postgres projection
**Correction (recon error):** the existing `InventoryStore` is **not** a dead
stub — it is the generic per-source blob store (`agent_id, plugin, data_json`)
that **backs a documented, tested scope-walking source** (`kInventoryQuery` /
`from-inventory-query` in `scope-walking-design.md`) **and** the inventory eval
engine (`evaluate_inventory`, `/api/v1/inventory/evaluate`). It is unfed today
(no agent calls `ReportInventory`), but it is wired + tested + documented.
Crucially, its per-*source* shape is the **same shape** as the daily-sync
envelope, so it is the natural **baseline store for the whole sync framework**
(many data types will sync — not just software).

Therefore we **coexist, not replace**:
- Keep the generic `InventoryStore` (SQLite at the time; Postgres-native since ADR-0037) **untouched** — the
  sync-framework baseline + the scope/eval surface. (Porting it to Postgres
  under the sync framework is a follow-on, aligned with ADR-0006.)
- Add a **new born-on-Postgres `SoftwareInventoryStore`** (schema
  `software_inventory_store`) — the **typed, read-optimized projection** for
  sources that need fleet-wide queries. `installed_software` is the first;
  future high-query sources get their own typed table in this store. Built per
  the `OfflineEndpointStore` template + ADR-0012 + the postgres-store-playbook:
  - **Current-state only** (replace on change) for the inventory rows. One
    exception, recorded in the 2026-11-04 Update (schema v11): a per-device
    install history (`software_changes`, 400 days, clock-guarded prune) is kept
    in central PG; any wider change-history is an edge/Echo concern (ADR-0004
    boundary).
  - **Normalized relational rows**, **no JSONB/GIN** — honors the
    "migrate off Postgres easily" constraint. Generic parent
    `inventory_state(agent_id, source, content_hash, first_seen, last_seen)` +
    one **typed child per source** (`installed_software(agent_id, name, version,
    publisher, install_date)`). Replace an agent's child rows in one transaction.
- **Failure posture:** authoritative for reads (surface errors, never
  silent-empty); ingest tolerates a transient PG outage (next sync + weekly
  floor self-heal).
- App-identity key kept **stable + normalizable** so a future `last_used` usage
  source can join (`installed ⨝ last_used → unused ≥ X days`).

### 8. Scope, identity, and access
- **No end-user profiles** for v1. We invoke `installed_apps` `list` (Windows:
  `HKLM` + the *agent service account's own* `HKCU`; Linux: the system package
  DBs dpkg/rpm/pacman; macOS: a `system_profiler SPApplicationsDataType`
  application-**bundle scan** of machine-wide locations + the calling account's
  user-domain context — NOT a package DB) — **not** `list_per_user`, which
  enumerates every user profile + carries usernames. So no end-user PII and no
  works-council co-determination trigger. The Windows `HKCU` and the macOS
  user-domain context are benign **by run identity**: the agent runs as a service
  account or root, never the console user, so neither crawls a logged-in user's
  hive / `~/Applications`. (On Windows the account is **LocalSystem** today, not
  the intended virtual `NT SERVICE\YuzuAgent` — tracked as #1442. That deviation
  does not weaken this argument: LocalSystem's own profile is no more an end
  user's than the virtual account's. Linux/macOS are `_yuzu` / root as stated.) (If macOS ever moves
  to a console-scoped account, re-evaluate.) Per-user enumeration is a later,
  gated, pseudonymized addition if needed.
- Reuse the existing `installed_apps` plugin (already 3-OS) **in-process via
  `LocalDispatcher`** — no new collector.
- New **`Inventory` securable type**; reads gated on `Inventory:Read` (no
  inventory securable exists today; `Response` is semantically wrong for a
  dedicated store; `Inventory` future-proofs the framework).
- Read surfaces: **shipped in v1** — direct SQL (free) + an **MCP query tool**
  (`query_installed_software`, `Inventory:Read`, management-group scoped).
  **Planned follow-ons** (NOT in v1): a **REST** endpoint, an installed-software
  section on the existing `/device` drill-down, and a dedicated fleet-wide
  software dashboard.

> **Update (2026-06-26):** the REST read surface shipped as
> `GET /api/v1/inventory/software` (`Inventory:Read`, management-group scoped,
> degrade→503-never-empty per §7, set-and-proceed audit per §8) — the REST sibling
> of `query_installed_software`, mirrored 1:1. See `docs/user-manual/inventory.md`
> §REST and `docs/user-manual/rest-api.md`. Remaining follow-ons: the `/device`
> drill-down section and the fleet-wide software dashboard.

> **Update (2026-06-28):** the "management-group scoped" qualifier on the read
> surfaces above (`query_installed_software` and `GET /api/v1/inventory/software`)
> is **superseded — not yet effective.** Both gate on the *global* `Inventory:Read`
> permission, under which the per-agent drop filter does not narrow results (a
> management-group-confined operator is denied at the global gate; a global operator's
> filter is a no-op). Read these as "global `Inventory:Read`; per-device confinement
> only" until the admit-then-filter list gate lands. See **ADR-0017** (the decision +
> gate design), **#1716** (doc-honesty), and **#1713/#1676** (the inventory
> effective-vs-inert UAT).

> **Update (2026-08-20, #3290):** the effective-vs-inert gap above is closed for both
> read surfaces. `query_installed_software` and `GET /api/v1/inventory/software`
> migrated onto `AuthRoutes::require_fleet_read` (ADR-0017's admit-then-filter
> primitive, composed with service-scope confinement) as their sole authorization
> gate — a management-group-confined operator now gets a genuinely filtered result
> instead of a 403, and a service-scoped token gets a filtered result instead of a
> blanket deny. This closes ADR-0017's PR-D backlog item for these two surfaces; the
> `/inventory` dashboard Find tab is unmigrated and stays global-gate-only for now
> (that tab's routes were since removed; the equivalent read is the `/software` page's
> devices expansion, still global-gate-only).
> See `docs/security-reviews/service-scope-phase2-migrations-2026-08.md`.

## Consequences

**Positive**
- One mechanism for all future agent→server periodic data; new sources are
  drop-ins.
- Network cost tracks *change*, not cadence: steady-state is a per-source hash,
  not a list.
- Portable store (plain relational rows) — re-homing off Postgres is swapping
  the substrate layer, not rewriting the data model.
- Direct + gateway parity via a single ingest seam.

**Negative / costs**
- Proto + gateway gpb regen required (multi-module: `agent_pb`, `gateway_pb`).
- A new born-on-PG store + RBAC securable + MCP/REST/dashboard surfaces.
- Server-side hash recompute on full payloads (cheap; bounded by hash-skip
  rarity).

**Risks**
- A buggy agent under-reporting "unchanged" → bounded by the weekly full-floor.
- Forgetting the gateway regen → silent field drop for through-gateway agents
  (explicitly called out; covered by a gateway wire test).

## Alternatives considered

- **Echo-first + central pull** — rejected (pull-only, event-shaped; see Context).
- **JSONB blob + GIN index** — rejected (Postgres lock-in; clunky range
  filters; conflicts with the migrate-off-PG constraint).
- **Always send the full list** — rejected (abandons network-kindness).
- **Server-dispatched daily schedule** — rejected (daily fleet fan-out; the
  agent-push model matches the RPC's purpose and self-staggers).
- **Full version history in central PG** — rejected for v1 (fattest; contradicts
  thin-central; history is Echo's edge concern).

## Relationship to other ADRs
- **ADR-0004** (edge warehouses / thin central) — this framework's
  current-state-central / history-on-edge boundary is a direct application.
- **ADR-0006/0008** (Postgres substrate) — `InventoryStore` is born-on-PG.
- **ADR-0012** (server Postgres store contract) — `InventoryStore` follows it;
  recorded as a prioritized net-new store in `docs/postgres-migration-ladder.md`.
- **PR #1620 / `$Software` Echo source** — complementary edge change-history,
  not a substitute for this framework.

## Updates

### 2026-06-27 — freshness keys off server receipt time, not agent `collected_at` (#1685)

**Decision.** `inventory_state.last_seen` (and `first_seen`) is stamped with the
**server receipt time**, not the agent-supplied `collected_at`. The
`yuzu_inventory_stale_agents` freshness gauge therefore measures *contact
freshness* (when the server last heard from the agent for this source), not
*content-collection time*.

**Why.** The gauge (`count_stale_agents`, surfaced from the metrics sweep)
flags `last_seen < server_now − 2d`. With `last_seen` written from
`collected_at`, that comparison straddled **two clocks** — a server-side
threshold versus an agent-supplied timestamp. A future-skewed or hostile agent
could pin `last_seen` ahead of `now`, so it never counted as stale and a *dark
endpoint stayed hidden* (the worst case); a >2d past-skewed agent counted as
stale while actively syncing (false positive). Server-stamping puts both sides
of the comparison on one clock, immune to agent skew in either direction. This
supersedes the implicit "trust `collected_at` for freshness" of §4/§7.

**Implementation.** No schema change and no new column were needed — `last_seen`
has no display/REST consumer, only the gauge, so the existing column is reused
with corrected write semantics. `collected_at` remains on the wire
(proto-carried) and in the ingest signature for a possible future *content-age*
signal, but drives no persisted timestamp. The write fix is forward-only (a dark
agent cannot re-stamp itself), so **migration v3** clamps any pre-fix row whose
`last_seen` was written into the future down to `now`, re-entering it into the
staleness window. Options weighed and rejected: a `min(collected_at, now)`
*clamp* (kills only future-skew, not past-skew) and a *separate server-stamped
column* (correct but an unnecessary migration given the absent display consumer).

### 2026-06-30 — source #3 `device_ci` (device hardware/OS identity, CMDB CI record)

A third sync source, **`device_ci`**, collects the machine's stable
hardware/OS identity by invoking the existing `hardware`, `device_identity`,
`os_info`, and `network_config` plugins in-process (`LocalDispatcher`) and
rendering them into a canonical CI record: manufacturer, model, **serial
number**, **system UUID**, BIOS vendor/version/date, CPU model/cores/threads,
RAM bytes, a disks summary, **primary MAC** + a MAC summary + NIC count, OS
name/version/build, and architecture. A new `hardware` plugin `system` action
collects serial + UUID (Windows WMI, Linux `/sys/class/dmi/id` via
`cap_dac_read_search`, macOS `ioreg`). **Volatile telemetry — disk free space,
uptime, IP addresses — is deliberately excluded** so the content hash is stable
and hash-skip suppresses steady-state traffic (an IP that churns on DHCP renewal
would flap the hash and force a daily full resend). `last_boot` is carried (2026-12-29 entry), so a
restart changes the content hash and `changed_at`; uptime itself is not sent.

**No proto change and no gateway gpb regen.** A new source is a new KEY in the
existing `plugin_data`/`content_hashes` maps, not a new proto FIELD — §6's regen
requirement is about new fields (`content_hashes`/`need_full` themselves), which
already shipped. `app_perf` (source #2) established this precedent; `device_ci`
confirms it. The Erlang gateway decodes/re-encodes only the existing map fields
and never inspects opaque map values, so a new key survives the hop unchanged.

**Store.** Born-on-PG `DeviceInventoryStore` (schema `device_inventory_store`,
table `device_ci`) — **1:1 per agent** (one identity per machine, the
`OfflineEndpointStore` shape), not the 1:N parent+child of §7 (that is for the
N-row `installed_software`). Ingest via the shared `device_ci_ingestion.*` seam
on **both** `ReportInventory` and gateway `ProxyInventory` (§5 parity). Failure
posture per §7: ingest fail-soft, reads authoritative (`std::expected` /
`std::nullopt`, never silent-empty). `last_seen`/`first_seen` are the server
receipt time from day one (#1685).

**Data classification + co-determination (supersedes the borrowed §8 citation).**
§8's "no PII / no co-determination trigger" argument was constructed for
`installed_software` (HKLM app names) and does **not** transfer unchanged:
`serial`, `system_uuid`, and `primary_mac` are **stable device-persistent
identifiers**, which are personal data under GDPR when a device is
person-assigned, and the *capability* to track a device (and by association its
user) over time triggers EU works-council co-determination review regardless of
per-user data. The collection is still **machine-scope** (no username/SID/user
path). The existing **`--inventory-disable`** flag is the collection toggle and
covers `device_ci` at the same gate as the other sources (it gates the whole
daily-sync thread).

**DPIA status update (gov Gate 6 compliance-officer, PR2).** The line above
originally scoped the DPIA/Workstream-E entry as a "pre-correlation-PR assurance
item" — written when this data was store-only (central Postgres, no operator
surface). That framing is now stale: the `/inventory` Devices tab CI columns +
per-device CI panel (PR2 of this ladder; now the Hardware CI list/record — the
`/inventory` Devices-tab fragments were removed) make serial/system_uuid/primary_mac
**operator-visible** for the first time, which is a co-determination trigger
point distinct from mere central storage (works-council review is about
monitoring *capability becoming exercised*, not just data existing in a DB).
The interim posture — already-permissioned operators, management-group scoped,
audited via the behavioural-PII tier (`emit_behavioral_audit`) — is a
defensible control pending the DPIA, not a reason to withhold the read surface.
But the DPIA / Workstream-E data-inventory entry for centralizing
serial/UUID/MAC is now an **outstanding item that applies to a live,
operator-visible surface**, not a future-tense placeholder — track it as a
dated, owned issue (see the SOC2 Workstream E data-inventory doc) rather than
leaving it as prose here.

**Binding requirement for a future CMDB-correlation PR (unscheduled) — do NOT
correlate on `"unknown"`.** (Note: the ladder's actual "PR2" — the `/inventory`
Devices tab CI columns + per-device CI panel, now the Hardware CI list/record — is
dashboard-**read**-only; it joins purely on `agent_id` and does not implement CMDB correlation/merge, so this
requirement does not apply to it and remains open for whichever future PR adds
cross-device correlation.) When the platform identity subsystem is unavailable, or
a host genuinely has no SMBIOS serial (many VMs; Linux without the capability),
`serial`/`system_uuid` are the literal `"unknown"`. The PR1 collect skips a cycle
only when manufacturer AND model are both `"unknown"` (a wholesale WMI/DMI outage —
`core_identity_unavailable`), which prevents a transient blip from overwriting a
good row and flapping the hash; but a serial-less VM with real manufacturer/model
is persisted with `serial="unknown"` by design. **A future CMDB correlation/merge
feature MUST treat `serial=="unknown"` / `system_uuid=="unknown"` as ABSENT and
never merge distinct devices on it** (otherwise every WMI-down or serial-less host
collapses into one CI). The store keys on `agent_id`, so there is no PR1
collision — this is purely a future correlation-feature concern. Also note
**macOS `IOPlatformUUID` ≠ the SMBIOS UUID** reported on Windows/Linux, so
cross-OS correlation by UUID will miss.

**Known inherited property (forward).** The content hash covers the field *set*,
so a mixed-version rollout (an agent that adds/removes a field vs an older server)
round-trips to a different hash → continuous `need_full` until both sides match.
This is identical to `installed_software` and is a **framework-wide** trait;
hashing the raw received blob bytes instead of the re-serialized record would
neutralize it (and the multi-copy scrub/clamp drift surface) but must be done for
**all** sources together, not `device_ci` alone — tracked as a follow-up. The
agent↔server scrub/clamp byte-equality is locked by a clean **and dirty** cross-pin
test today. A 1-byte blob format-version prefix is the other future-proofing option.

The `yuzu_inventory_stale_agents` freshness gauge is **not** yet extended to
`device_ci` (it reads `SoftwareInventoryStore::count_stale_agents` only); the
#1685 server-stamped `last_seen` is in place but its gauge consumer is a deferred
follow-up (same as `app_perf`).

### 2026-07-02 — blob contract v2: package-manager fields on `installed_software`

The `installed_software` wire blob grows from 4 to **12 fields** per record, in
this exact order (append-only; 0x1F between fields, 0x1E terminating a record):

```
name, version, publisher, install_date,
kind, ecosystem, epoch, release, arch, signature_status, distro_id, distro_version
```

Motivation: the server-authoritative vulnerability-matching direction (ADR-0018)
needs full EVR (`epoch:version-release`) + `arch` + the host's distro release for
Lane-1 OVAL matching, and an honest `kind=app` discriminator for the Lane-3
OS-native tail. The population contract is **honest-empty**: a field the
ecosystem does not store is `''`, never synthesised, except `publisher`, which carries a
vendor or a `via:` label (the section "2026-11-04 — `installed_software`: a publisher on every
row, and the `via:` origin label" below states the rule). Per source: rpm = full NEVRA + VENDOR, else
PACKAGER, + stored-tag signature status; deb = NEVRA + Maintainer + arch, installed AND
held; apk = name/version/pkgrel; pacman = name/EVR; Windows/macOS = `kind=app`
with name/version/publisher only; `distro_id`/`distro_version` from
`/etc/os-release` stamped on every Linux row; `homebrew` is a reserved
ecosystem value, not collected. `version` is the upstream version with the
release/revision split into its own field, and rpm `publisher` is the `VENDOR` tag,
else the `PACKAGER` tag.

> **Update (2026-10-04, #5328):** `homebrew` was never emitted as an ecosystem
> value and is retired. Homebrew (ecosystem `brew`; kind `pkg` for formulae, `app`
> for casks) and Windows optional features (ecosystem `optional_feature`, kind
> `feat`) are collected since #5335.

> **Update (2026-10-14):** `pkg_inventory.store_packages` is collected as
> ecosystems `snap` (kind `app` or `pkg`; version from the mounted revision's
> `snap.yaml`; release = the revision) and `flatpak` (kind `app` or `pkg`;
> version empty, a branch being a ref; release = the commit), active rows only;
> snap/flatpak rows carry no distro fields.

> **Update (2026-10-17):** `msi_packages.list_inventory` is collected as
> ecosystem `msi`, kind `pkg`, with `package_id` set to the MSI product code
> exactly as registered (Windows machine install context only; per-user products
> are never listed by this source). Name, version and publisher come from
> `InstalledProductName`/`VersionString`/`Publisher`. The product code travels in
> the blob's extended-tail `package_id` field (the tail appended after the twelve
> v2 fields); the tail's first two slots, `install_location` and
> `uninstall_string`, stay reserved and empty (#5186). (**Superseded 2026-11-21:**
> slot 14 is the stored attribute field on the v3 path, see the 2026-11-21 Update; no
> uninstall string is collected.) A `constrained`
> enumeration, or a product-property read that fails for any reason other than
> the product not having the property, fails the action and skips the whole
> cycle, like `pkg_inventory.packages`. (**Superseded 2026-11-09:** a constrained or
> failed `msi_packages.list_inventory` read is now a status-only section for that
> source and no longer skips the cycle: the server keeps the stored `msi` rows, shown
> as unconfirmed, and every other source is still sent; see the Update of 2026-11-09
> below.) The same product also appears as an
> `installed_apps` `app`/`windows` row; the two are not de-duplicated.

> **Update (2026-10-29):** `middleware.ibm_mq` is collected as ecosystem `ibm_mq`,
> kind `app`. Name, publisher and kind come from the `middleware` plugin's product
> table, never from the row; `version` is VRM (version.release.modification), the
> fix-pack level not being visible in the installer metadata the agent reads.
> The collector row sets `ConstrainedPolicy::drop_source`, a per-row policy and the
> exception to the norm above that a source which cannot answer skips the cycle: a
> `constrained` answer contributes zero rows and the cycle continues with every
> other source. Because the cycle's aggregate replaces the agent's stored
> inventory, that source's stored rows are removed server-side by the replace until
> it answers again, and the server sees no signal (`skip_reason` stays empty; the
> agent logs one warn line). The policy exists for a steady-state constraint that
> is a permission fact, where skipping the cycle would freeze every other source
> for ever. (**Superseded 2026-11-09:** `ConstrainedPolicy` and `drop_source` are
> retired. A constrained `middleware.ibm_mq` answer is a status-only section: the
> server keeps the source's stored rows, shown as unconfirmed, instead of removing
> them, and no other source is affected; see the Update of 2026-11-09 below.)

> **Update (2026-11-04):** the `pkg_inventory` Windows legs are collected as three
> ecosystems, all machine scope: `appx` (kind `app`; the packages registered for
> all users in the `AppxAllUserStore` `Applications` and `InboxApplications`
> registry keys; name is the package name, version and arch come from the package
> full name, release empty; a package in the `Deprovisioned` key is read but never
> collected), `chocolatey` (kind `pkg`; one row per `lib\<id>` directory holding a
> loose nuspec, version from its `<version>`, empty if unreadable) and `winget`
> (kind `app`; a presence row from the `managers` action, present when the App
> Installer package is registered, version from that package). Chocolatey's own
> presence row has an empty version. No process is spawned and nothing is hashed;
> the `ConstrainedPolicy` of the three actions is unchanged, so a constrained
> `packages` or `store_packages` answer still skips the cycle, which is why a
> per-item shortfall (an unreadable nuspec, an unparsable package name) degrades its
> own row to an empty version instead of constraining the action. The three values
> are appended at the tail of the published ecosystem enumeration. The tail
> `install_location` slot stays reserved and empty. (**Superseded 2026-11-09:**
> `ConstrainedPolicy` is retired, so a constrained `packages` or `store_packages`
> answer no longer skips the cycle: it is a status-only section for that source, the
> server keeps the source's stored rows, shown as unconfirmed, and no other source is
> affected; the per-item shortfall rule above is unchanged. See the Update of
> 2026-11-09 below.)

> **Update (2026-11-20):** a `pkg_inventory.packages` Homebrew row is five or eleven
> tokens, for either manager, on purpose. A five-token Homebrew row maps as before, with
> empty `install_date` and `install_location`. Any other width is dropped under a
> `supported` status, and a supported answer with fewer rows is an authoritative section,
> so narrowing the accepted widths would delete a device's stored rows. Five is the width
> the adapter already accepted, kept as it was. An eleven-token `machine` row fills
> `install_date` (the install receipt's install time, formula rows only) and
> `install_location` (the machine prefix, kept by the slot 13 allowlist), so a formula or
> cask installed under both machine prefixes is two rows, one per `install_location`. A
> `user`-scope row is never collected, and the receipt's tap, its requested flag and the
> owner have no slot. The v3 contract, its slots and the hash functions are unchanged.
>
> *One-time ledger effect on a carried database.* `install_location` is part of a row's
> identity (a changed location is "a removal and an install", below), and a Homebrew
> row's location goes from empty to the machine prefix. A fresh database is not affected:
> the first full section for a facet is a baseline and writes no ledger rows (the
> Baseline rule, below), and a supported deployment starts from a fresh database. Only a
> development or UAT database that already holds a Mac's Homebrew rows from an earlier
> build is affected (an in-place upgrade is not a supported path). On that Mac's first
> sync from this build each Homebrew formula and cask row is recorded as one `remove` and
> one `install` at an unchanged version. They show in
> `GET /api/v1/inventory/software/changes`, the MCP `list_software_changes`, the
> summary's install and removal counts and `yuzu_software_changes_total{kind}`. A pair is
> recognisable: the same device, facet `pkg_inventory.packages`, name and version, one
> `observed_at`; a reinstall at an unchanged version writes nothing, so that shape only
> means the record's location, arch or vendor changed. There is no cause label. The pairs
> are pruned with the ledger after 400 days and need no action.
>
> *Deviation from the per-user rule in the Decision.* The Decision says per-user
> enumeration is "a later, gated, pseudonymized addition". `pkg_inventory.packages` now
> lists a per-user Homebrew on the command surface, ungated (`Inventory`, execute gate
> `None`) and with the home directory's name in clear as the row's owner. That is
> deliberate, under the owner's rulings of 2026-11-18 (the owner name, inside `packages`)
> and 2026-11-20 (no receipt field is read or carried on a user row: its install time, tap
> and requested flag are `-`). The sync still never collects a user row. ADR-3018 D11's
> pseudonymous `user_ref` is not reused: that ADR confines it to its own source and
> requires any other use to be its own decision.

Mechanics:

- The fields ride **inside** the `plugin_data["installed_software"]` blob — no
  proto change, no gateway pb regen (§6 applies only to outer-envelope fields).
- Collection is a new `installed_apps` action **`list_inventory`** (14-token
  `inv|` rows); the operator-facing `list`/`query`/`list_per_user` output is a
  stable contract whose fields this ADR left byte-unchanged (rpm `list` keeps
  VENDOR). On Windows, `get_installed_apps_windows()` feeds `list` and `query`, and
  the hashed `inv|` rows come from the registry walk
  (`reg_walk::collect_uninstall_apps`), so a change to either must be checked
  against the hashed rows. *Amended 2026-10-06:* the hashed rows moved off
  `get_installed_apps_windows()` onto the registry walk. *Amended 2026-09-21:* `list` gained two trailing columns
  (`install_location`, `bundle_id`) under ADR-0028's binding condition. Its
  `app` tag, `name`, `version`, `publisher` and `install_date` keep their
  position and value for every real value; every `list` field is now
  escape-aware (`\`→`/`, `|`→`\|`, CR/LF→space, 4 KiB cut) — `list` rows are
  never hashed. On macOS, the collector `list`/`query`/`list_per_user` share now
  sorts same-named apps by (name, `install_location`) instead of an arbitrary
  order; their row shape is otherwise unchanged. The `inv|` rows are unchanged
  for real Location values (a relative or control-byte Location, which only a
  hostile bundle produces, is now ignored rather than feeding the #2273
  enrichment): the Windows name+version dedupe (`dedupe_uninstall_records`)
  keeps the same survivor as before and sets that survivor's `install_location`
  to the lexicographically smallest populated location in its run. Data
  classification: `install_location` is
  operator-tier — an ordinary stored Response (90-day default retention, no
  per-subject erasure, not covered by `--inventory-disable`), never in this
  v2 blob — and can name an account's home directory
  (`/Users/<account>/...`, `C:/Users/<name>/...`). §8's finding — that the
  sync neither crawls a logged-in user's hive nor `~/Applications` — is about
  the sync and the Windows `HKCU` path specifically; it does not extend to
  `list`: on macOS the shared `system_profiler` scan `list`/`list_inventory`
  both run CAN list entries under `/Users/<account>/Applications` (4 of the
  323 rows in the committed macOS sample), so `list` may name a home
  directory. §8's classification was re-opened for the server store of blob v3
  (the 2026-11-04 Update, "Slot 13 is stored on v3 only"); the change that
  starts SENDING slot 13 (ADR-0028) must honour its outcome before an agent
  emits it. `list`/`list_inventory` keep their
  `Inventory:Read`/`ExecuteGate::None` tier; `list_per_user`'s AdminOrApproval
  gate exists for profile enumeration, which `list` does not do (CC6.3
  decision recorded here).
- Store: migration v5 adds the 8 columns as `TEXT NOT NULL DEFAULT ''`
  (metadata-only on PG11+). REST/MCP rows carry all 12 fields.
- Caps: unchanged (`kMaxEntries` 20k, `kMaxFieldLen` 1024, `kMaxBlobBytes`
  3 MiB — a 20k-row v2 blob is ~2.8 MB, still under the 4 MiB gRPC ceiling).
  The sync source passes a per-call **3.5 MiB** capture cap to
  `LocalDispatcher` (the shared 2 MiB default would silently truncate — and
  therefore cycle-skip — hosts above ~14k packages).
- **One-time rekey herd (expected):** the hash reformats even when every new
  field is empty, so each upgraded agent's first v2 report mismatches its stored
  v1 hash → one `need_full` full resend per agent, phase-spread over the ~24 h
  window, self-healing. Mixed-version windows settle into the bounded
  ~2-RPC/day loop described in the "Known inherited property" paragraph above —
  this change deliberately does NOT add a one-source compat hash; the raw-blob
  hash / 1-byte format-version prefix remain the framework-wide follow-up.
- The v1→v2 parse compatibility (a 4-field record reads with fields 5–12 empty)
  is pinned by tests on both sides, as is the identical 12-field cross-pin hash.
- **Deploy order: server before agents.** The server accepts both v1 and v2
  wire blobs from the moment it's deployed, so a new agent against an old
  server is possible but not the intended path — it degrades gracefully (the
  old server's 4-field parser drops fields 5-12, same bounded loop as any
  other mixed-version window). Deploying the server first means every agent
  upgrade lands against a server that already understands v2.
- **PII scope note.** §8's "no end-user PII, no works-council trigger" finding
  is about the *monitored device's* end user — it is unaffected by v2. It does
  NOT extend to third-party package-maintainer metadata: the deb `Maintainer`
  tag (unchanged from v1) and the rpm `PACKAGER`/`VENDOR` tags can, per upstream
  packaging convention, carry an individual maintainer's real name + email
  (common on community/COPR-built packages) — that is third-party data-subject
  data, not the monitored end-user's, and is out of scope for the
  co-determination analysis above. `distro_id`/`distro_version` add no new

### 2026-09-17 — source `app_usage` (machine-scope usage evidence) CATASTROPHIC clauses

A new sync source, **`app_usage`**, ships the agent-side `app_usage` plugin's
`last_used` projection to the server once a day. Its own plugin README and the
header banner in `agents/plugins/app_usage/src/app_usage_parsers.hpp` are the
per-file contracts; this entry is the routed-concerns.md pointer's full text
(kept here, not duplicated inline in that file, to stay under its per-file
character budget — see `docs/instruction-file-standard.md`'s placement
ladder). The plugin reads Echo's `usage` fold read-only (`PRAGMA query_only`,
`SQLITE_OPEN_READONLY`) — it never writes `echo.db`. Four clauses, all
CATASTROPHIC-IF-VIOLATED:

1. **No pid, command line or user name is ever emitted.** `usage_daily_user`
   contributes only a distinct-user COUNT, never a name. A negative test greps
   the plugin source for the raw process-event table name and `cmdline` and
   must find zero hits.
2. **`exe_key` pipe-escaping is a byte-for-byte contract.** Every emitted row
   pipe-escapes `exe_key` via `yuzu::util::safe_output_field`, and this
   source's `split_pipe` parser only splits on UNESCAPED pipes and unescapes
   the producer's backslash-pipe escape sequence — changing one side without
   the other silently corrupts or drops rows whose executable name contains a
   delimiter character.
3. **An `echo_config` read failure must map to `Errored`, never `Enabled`.**
   `source_state_from_config`'s tri-state (Enabled/Disabled/Errored) mirrors
   Echo's own `canonical_source_enabled` #560 fix; defaulting a read failure to
   `Enabled` is the opposite of fail-closed.
4. **Never send an empty blob for a constrained capture.** Skip the sync cycle
   instead — an empty blob reads server-side as "genuinely zero usage" on a
   host that is actually constrained or disabled, which is a false negative a
   downstream consumer cannot distinguish from real data.
  exposure (already derivable from the existing `os_info` source).

### 2026-10-29 — `device_ci` blob v2 (store and ingest)

The server now accepts and stores a versioned `device_ci` blob. This entry is the
binding wire contract for the agent-side writer change and records the store-side
rules. **Server-first rollout:** a v1 server cannot read a v2 blob (it would
store `\x02` + the manufacturer and nack every cycle), so every serving replica upgrades
before any agent emits v2; the agent-side change may additionally gate emission on an
ack-advertised capability. No proto change.

**Layout.** `blob := 0x02 scalar_record list_record*`; every record is 0x1F-separated
and 0x1E-terminated. A blob whose first byte is not `0x02` parses exactly as before (v1).

| Part | Contents |
|---|---|
| `scalar_record` | positions 0-21 = the frozen v1 fields (unchanged order); positions 22-32 appended: `chassis_type`, `chassis_serial`, `chassis_asset_tag`, `chassis_source`, `board_vendor`, `board_product`, `board_serial`, `board_source`, `machine_id_hash`, `machine_id_algorithm`, `machine_id_source`; positions 33-42 appended: the OS and posture values (2026-12-29 entry), 43 positions in all. Missing trailing positions stay blank; extras are ignored. |
| status record | `status` 1F `<section>` 1F `<level>` 1F `<reason>` — one per registered section, including the eleven status-only ones (`chassis`, `baseboard`, `machine_id`, `os_display_version`, `timezone`, `last_boot`, `install_date`, `site`, `encryption`, `mgmt`, `virt`, whose values are the appended scalars). Last wins. An unregistered section is ignored. |
| list row | `<kind>` 1F `<c1>` ... `<cn>` — columns per kind below. A short row is padded blank, extra fields are ignored, an unknown kind is ignored. Each blob's ignored tokens (unknown kinds and sections, the scalar record, status records or kinds that carried extra fields) are named in one debug log line, so version skew is diagnosable. |
| blob ceiling | 100 KiB (102,400 bytes) total, on the server and, equal by contract, on the agent (`kDeviceCiMaxBlobBytes` in `device_ci_kinds.hpp` and in `sync_source_device_ci.hpp`; the two binaries share no header, so each side's test pins its own constant to the literal 102400). Derived from the section registry below, not from a transport limit: a p99 large host is about 25 KiB, and every kind at its row cap with a p99.9-wide row sums to about 78 KiB (table below). A conforming sender never reaches the ceiling (see "A host over the caps"). Every field is clamped to 1,024 bytes. |

Section registry (one declaration, `server/core/src/device_ci_kinds.hpp`, shared by the
parser and the store; the agent-side v2 writer MUST apply the same caps). The row budget is the
declared p99.9 row width in wire bytes (kind token, separators and the record terminator
included): a budget, not a bound. The 1,024-byte field clamp bounds each field and the
ceiling bounds the blob.

| Section / row kind | Columns | Row cap | Row budget (B) | Cap x budget (B) |
|---|---|---|---|---|
| `chassis`, `baseboard`, `machine_id`, `os_display_version`, `timezone`, `last_boot`, `install_date`, `site`, `encryption`, `mgmt`, `virt` | status only | n/a | n/a | n/a |
| `cpu` | idx, model, cores, threads, clock_mhz, socket_designation, stepping | 32 | 96 | 3,072 |
| `dimm` | slot, size_mb, type, speed_mhz, manufacturer, part_number, serial | 64 | 96 | 6,144 |
| `disk` | idx, model, size_gb, media_type, interface | 128 | 64 | 8,192 |
| `swap` | device, total_mb, source | 16 | 56 | 896 |
| `volume` | volume, mount_points, device, fstype, total_bytes, detail | 128 | 144 | 18,432 |
| `partition` | disk, partition, size_bytes, type, mount_points, detail | 192 | 120 | 23,040 |
| `topology` | topo_kind, name, uuid, members, detail | 96 | 144 | 13,824 |
| `fc_hba` | port_wwn, node_wwn, model, driver, source | 8 | 96 | 768 |
| `iscsi` | initiator_name, target, portal, source | 6 | 200 | 1,200 |
| rows subtotal | | | | 75,568 |
| scalar record + status records | declared budget | | | 4,096 |
| registry-derived total | 77.8 KiB, 77.80% of the 102,400-byte ceiling | | | 79,664 |

A `static_assert` in `device_ci_kinds.hpp` holds that total to at most 80% of the ceiling, so
changing a cap or a budget fails the build until the ceiling is reconsidered on both the server
and the agent. A second `static_assert` keeps every row budget between the shortest possible row
and the clamp-bound row, and at or above the measured width recorded beside it (`row_floor`), so
a budget cannot be cut below a width actually observed to dodge the 80% line.

The `partition` and `topology` budgets are set against few captures: `partition` measured 76 to 85
wire bytes on Windows (2026-11-04) and about 59 on one macOS host, against the 95 floor; `topology`
(about 84) and `swap` (about 45) are measured on that one macOS host only, and no Linux captures
exist, so they are re-measured as the other legs land. The `swap` floor is its shortest possible
row. `topology`'s cap is 96, not the 192 starting target,
because 192 x 144 B would put the registry-derived total past the 80% line. The `fc_hba` and `iscsi`
caps, budgets and floors are assumed, with no capture on any OS.

**A host over the caps (sender contract).** The agent v2 writer implements this contract (see
the 2026-11-01 entry below). The sender keeps the first N rows of each kind (N = the kind's row
cap) in a fixed sorted order, so the blob and its hash are stable day to day, and marks the
section `constrained` with kept-of-total counts in its reason (a token distinct from the
server's own `server_cap:<cap>`). If the blob would still exceed the ceiling it trims whole
sections' tail rows, least valuable first: `topology`, `partition`, `volume`, `iscsi`, `fc_hba`,
`dimm`, `disk`, `cpu`, `swap` (swap last; see the 2026-11-01 entry), each trimmed section staying `constrained`
with its kept-of-total. The scalar record and
the per-section status records are never trimmed (budgeted together at 4 KiB), so
a record always fits and the base fields always land. Trimmed rows are not stored: the daily
record is a bounded summary, the live actions return the full data, and the daily record keeps
no history. Any later report or search over these tables must present a `constrained` host as
incomplete, not as one with fewer rows. The server drops and nacks `need_full` a blob over the
ceiling as a backstop for a non-conforming sender only (its base fields then never land); each
such drop writes one warn log line (`device_ci: oversized blob from agent=...`) and counts
`yuzu_inventory_ingest_total{source="device_ci",outcome="dropped"}`.

**Plugin-action to section mapping (agent-side writer obligation).** The section identifier on
the wire is always the row-kind token, never the plugin action name: `chassis`->`chassis`,
`baseboard`->`baseboard`, `machine_id`->`machine_id`, `swap`->`swap`, `volumes`->`volume`,
`partitions`->`partition`, `topology`->`topology`, `fc_hba`->`fc_hba`, `iscsi`->`iscsi`.
`partitions`->`partition` is the one rename. The `fc_hba` and `iscsi` actions are
`san_inventory`'s (2026-12-11 entry).

**`swap.used_mb` is excluded** from the daily row — it is volatile telemetry that changes
every cycle, the same hash-stability rule as the 2026-06-30 entry. The on-demand action
still reports it.

**Truncation is disclosed, not silent.** Rows past a kind's cap are dropped and the
section is persisted with level `constrained` and reason `server_cap:<cap>` (appended with
`;` after a non-empty incoming reason), so a hash-only acknowledgement of an unchanged blob
never presents a bounded projection as complete.

**The machine ID ships only as a hash.** `machine_id_hash` must be lower-case hex (any
length — the algorithm is open) or `-` when absent. Any other value, such as a raw
GUID or `IOPlatformUUID`, is blanked and the `machine_id` section is persisted `constrained`
with reason `server:machine_id_shape` (appended with `;` after a non-empty incoming reason),
through the same disclosure path as the row caps. The limit is stated plainly: this rejects
UUID/GUID shapes but cannot detect a raw hex id such as `/etc/machine-id`.

**Hash, per version.** v1 keeps the positional 22-field join byte-for-byte (the v1
cross-pin constants are untouched), so an old agent never loops on `need_full`. v2's
canonical hash is the sha256 of the received blob bytes, set by the parser: the agent's
canonical bytes are the blob, so the server carries no re-serialisation to drift (a
cap or clamp mismatch would otherwise store the server's bounded view and storm
`need_full`). The "raw-byte hashing must be done for all sources together" note above
concerns changing v1 semantics and does not apply to a new format. A digest failure yields
a v2 record with an empty hash; the store refuses it (`kError`, nack `need_full`) rather
than store under a placeholder. A v1 agent whose manufacturer begins with byte `0x02` is
read as v2. Its blob is its canonical bytes, so the server's sha256 of the received bytes
equals the hash the agent claims and there is no `need_full` loop. The record is stored as v2
with no sections and blank appended scalars, and the manufacturer loses that leading byte (it
was taken for the version byte). The next cycle's hash-only report matches and is touched, so
the record does not self-heal until the value changes or the agent emits v2. This is not a
real DMI/WMI value.

**Store.** Migration 2 is additive: `blob_version` plus the 11 scalars on `device_ci`, a
`device_ci_section` status table and one typed table per list kind, each referencing
`device_ci` with `ON DELETE CASCADE` (so decommission stays one `DELETE`). A full payload
of either version replaces the parent row and every child row in ONE transaction under a
per-agent advisory lock (key prefixed `device_ci:` so it never collides with the software
store's per-agent lock); any failure rolls back with the previous set intact and nacks
`need_full`. A v1 full replaces the child set with the empty set. The sections read runs in
one REPEATABLE READ transaction so a replacement committing mid-read cannot mix generations.

**Rollback.** Do not run an older server after migration 2. An older server keeps working
on the migrated database (the new columns default blank and the child tables cascade), but its
v1 full neither rewrites the v2 columns nor deletes the child rows. If you must, expect stale
chassis, board and machine-id values and stale child rows to be served as current until each
agent's next full report on the upgraded server.

**Personal data.** `chassis_serial`, `board_serial` and the DIMM `serial` column join the
serial/UUID/MAC behavioural-PII tier, and so do the `fc_hba` port and node WWN and the `iscsi`
initiator name, target name and target portal address (an initiator name can contain the host
name). No column holds a CHAP user, a secret or any other credential attribute, and no leg reads
or stores one. The `volume` and `partition` mount-point column can name an
account or a personal label as the OS reports it, so the agent redacts such entries before sending
(2026-11-01 entry, "Mount points (personal data)"). On macOS the `volume`, `partition` and `topology`
rows also carry the BSD names (`disk<N>`, `disk<N>s<M>`), the APFS container reference and the APFS
container UUID: stable device identifiers, in the same tier. As of the 2026-11-04 entry at the end of this
file (H.7), the sections are served on REST and MCP behind the audited `inventory.device.ci` read.

### 2026-11-01 — `device_ci` blob v2 (agent writer)

The agent now emits the v2 record defined in the 2026-10-29 entry. This entry records
what the writer does and the order in which a fresh deployment brings its components up.

**v2 is emitted unconditionally.** There is no capability negotiation and no agent-side
fallback flag; this supersedes the 2026-10-29 sentence that the agent change "may
additionally gate emission on an ack-advertised capability". The class "a host that cannot
produce v2" is empty by construction: a hardware plugin without the action (`unknown action`,
rc 1), a missing `disk_actions` or `san_inventory` plugin and every planned leg each become a
typed section status, so the 22 base fields always land. The v1 writer is byte-pinned; the v2 scalar
record is the same clamp-join over 43 fields, and its first 22 fields equal the v1 blob.

**Independent optional sections.** The 15 original actions keep abort-on-failure (a failed
required action skips the cycle). The seventeen optional section actions (`chassis`, `baseboard`,
`swap`, `machine_id`, `disk_actions` `volumes`, `partitions`, `topology`, `san_inventory`
`fc_hba`, `iscsi`, and the eight OS and posture reads of the 2026-12-29 entry) never abort it on a typed section status; a section action that does not answer on its worker, or whose answer's provenance list has a token ending in `:deadline_exceeded`, `:call_in_progress` or `:abandoned_call_pending`, skips the whole cycle (2026-12-08 and 2026-12-10 entries). All twenty
section-bearing actions, including `processors`, `memory` and
`disks`, map to a section status from the ABI4 typed result:

| Source | Level | Reason |
|---|---|---|
| typed OK or undeclared | `ok` | typed provenance, else the plugin's own status-row token (`-` is empty), else empty |
| typed CONSTRAINED | `constrained` | same |
| typed UNAVAILABLE | `unavailable` | same (a planned leg reads `<os>:planned`) |
| typed PERMISSION_DENIED | `permission_denied` | same |
| rc != 0 | `unavailable` | `agent:action_absent` when the output starts `unknown action`, else `agent:rc=<n>` |
| capture truncated | `unavailable` | `agent:truncated` |
| `disk_actions`, `san_inventory`, `bitlocker`, `mgmt_posture` or `virtualization` not loaded | `unavailable` | `agent:plugin_not_loaded` |
| `bitlocker`, `mgmt_posture` or `virtualization` switched off | `disabled` | `switched_off` |
| a provenance token ends in `:deadline_exceeded`, `:call_in_progress` or `:abandoned_call_pending` | none: the cycle is skipped | see below |
| a mount point was redacted | `constrained` | `agent:mount_points_redacted`, placed before any plugin reason |

**No rows from a failed section.** A section whose level is `unavailable` or
`permission_denied` carries its status record and no rows, and its appended scalar positions
stay blank. Nothing from a failed, truncated, absent or refused capture is projected, and the
cap token below can never promote such a section to `constrained`.

**Mount points (personal data).** The `volume` and `partition` mount-point column is forwarded as
the OS reports it, so a volume folder-mounted under a user profile (`C:\Users\<name>\...`,
`/Users/<name>/...`) or an APFS volume mounted at `/Volumes/<label>` would put an account name or
a personal label into a record stored centrally on every cycle. The statement "machine-scope (no
username/SID/user path)" in the data-classification paragraph above therefore holds for this column
only because the writer minimises it: before the blob is built, every entry that lies under
`/Users`, `/home`, `/Documents and Settings` or `/Volumes` is replaced with `[redacted]`. The match
ignores case, reads `\` as `/`, ignores a leading drive letter and looks through a
`/System/Volumes/Data` prefix, which macOS can use to spell the firmlinked user tree. The boot volume's label is user-chosen, so every
`/Volumes` entry goes. The Linux removable-media roots `/media` and `/run/media`
(`/media/<user>/<label>`) are matched the same way, on every OS, so every entry under them goes,
and so does a Windows folder mount such as `D:\Media\<name>`. A piece that is
not a path (the tail of a label that held a comma) is replaced with it. A section in which any entry was replaced is `constrained` with
`agent:mount_points_redacted`, placed before any plugin reason so the reason clamp cannot drop it.
Drive letters, `/`, the `/System/Volumes/*` volumes themselves and any other folder mount pass
through as the OS reported them, so the column can still name a folder an administrator chose; it is
minimised, not proven free of names. Not covered by this paragraph: those other folder mounts;
free text in the other columns once a leg fills them with user-chosen labels (the Linux `topology` leg does: its `name` column carries the logical-volume, volume-group, md array or multipath map name, with a multipath alias or WWID; its `uuid` column the uuid or WWID; and its `detail` column `vg=<volume group name>` or `level=<md level>`; its `members` column holds kernel block device names only, never logical-volume, volume-group or md names; all are sent as read); and the v1 `hostname`,
`domain` and `ou` fields, which name a machine and are frozen. Redaction removes one route to a personal
name. It does not change the stable-identifier capability (serial, UUID, MAC, chassis, board) that makes
works-council review applicable, and it is not a consent mechanism: `--inventory-disable` remains the only
control over the collection. The serial, board-serial and DIMM-serial columns of the 2026-10-29 "Personal data" paragraph
are unchanged.

**Windows `volumes` reads through agent-core.** The Windows `volumes` leg calls
`yuzu::agent::win::read_volumes` (ADR-3008 D6, `kVolumesDeadline`, 15 seconds for the whole walk),
which runs every blocking volume call on one bounded worker. A wedged drive ends the read at its
deadline, so the sync thread, the reconnect join and shutdown are unaffected, and the action is
dispatched like every other section on every OS. A read that does not complete answers with
provenance `windows:volumes:<cause>`, the cause being `deadline_exceeded`, `call_in_progress` or
`abandoned_call_pending`; the writer counts such an answer, like a collector timeout, as not
answered: the cycle is skipped, nothing is sent and the stored record stands. The Windows
`partitions` leg reads `Win32_DiskPartition` and `Win32_LogicalDiskToPartition`, and cross-checks the
drive letters against `Win32_LogicalDisk`, through the bounded WMI helper (`agents/shared/wmi_bounded.hpp`, per-call deadlines), and runs on a
worker like the other section actions; only Windows `topology` is status-only (`windows:planned`). No other section is affected.

**Pipes inside a field.** The plugins write a literal `|` as `\|` and fold a literal `\` to `/`
(`safe_output_field`); the `network_config` adapter rows are written through `yuzu::shared::row_field`,
which escapes the pipe and keeps an interior backslash. The writer splits the list rows and the three scalar groups on an unescaped
pipe and unescapes before the clamp, so a pipe in a label or a firmware string stays in its field and
moves no later column. The v1 cpu, dimm and adapter aggregations (`cpu_model`, `cpu_cores`, `cpu_threads`,
`ram_bytes`, the MAC roll-up) split on an unescaped pipe too (#7040, #8152), and the Linux and macOS legs escape at the
source as the Windows leg already did; a device whose fields hold no pipe, backslash or line break
produces identical bytes under either split. The disk and key|value positions of the 22 keep the raw
split: their bytes are frozen.

**Caps and the reserved reason slot.** Rows are projected to the wire columns, sorted
lexicographically on the wire row (so the blob and its hash do not depend on the plugin's
emission order), and the first N are kept (N = the kind's row cap, equal to the server's). A
section over its cap is `constrained` with ONE token, `agent_cap:<kept>/<total>`, appended to the
reason after `;` when a reason exists. The base reason is clamped to the field clamp minus the
token's maximum width, so the composed reason always fits the 1,024-byte field contract and the
server's clamp cannot cut the disclosure. A later ceiling trim replaces the token; a record never
carries two. The token is distinct from the server's own `server_cap:<n>`. `swap` drops
`used_mb` (volatile); the hardware disk sentinel row and the `disk_actions` volume
placeholder (volume name `-`) are not rows.

**Ceiling trim.** If the blob still exceeds the 100 KiB ceiling, tail rows are popped kind by
kind in the order `topology`, `partition`, `volume`, `iscsi`, `fc_hba`, `dimm`, `disk`, `cpu`,
`swap`, each trimmed
kind `constrained` with its final kept-of-total. This clarifies the order recorded
above: `swap` is appended last so the sender's termination proof holds for every registered
row-bearing kind (the scalar record and status records are never trimmed, and their clamp-bound
worst case is `static_assert`ed under the ceiling on both sides). In practice the earlier kinds
absorb any realistic overflow first, so `swap` is a defensive tail.

**Component order in a fresh deployment.** The server of this build is brought up before agents of
the same build enroll, and every replica is on that build. The deployment contract (a fresh
database, every writer on this build; `docs/user-manual/upgrading.md`, "Deployment contract (hard
cutover)") excludes an earlier server, so this entry states no behaviour of an agent against one.

### 2026-11-04 — `installed_software` blob v3 (sections) and schema v10: store and ingest

This entry records the server half: the v3 wire grammar the ingest seam accepts, the store
columns and tables it fills, and the rules the agent writer (a later change) must reproduce
byte for byte. The v2 path is unchanged and still owns every blob that does not start with the
v3 header. No shipped agent sends v3 yet.

**Wire (same `plugin_data` and `content_hashes` key, `installed_software`).** Record 0 is the
header `0x1F "v3" 0x1E`: an empty first field, which the v2 parser drops (it ignores a record
with an empty name), so no v2 record can collide with it. A blob that does not start with exactly
those four bytes is v2, including a v2 blob whose first product is named `v3`. After the header
every record is `0x1E`-terminated with `0x1F`-separated fields, and the first field is the record
kind:

| Record | Fields after the kind | Meaning |
|---|---|---|
| `S` | `facet`, `status`, `base`, `token`, `duration_ms`, `bytes_read`, `expect` | opens a section; `expect` is the section hash after the agent applies it (64 lowercase hex, mandatory on `delta`, see the SAM-14 entry below) |
| `+` | `name`, `version`, `publisher`, `install_date`, `kind`, `ecosystem`, `epoch`, `release`, `arch`, `signature_status`, `distro_id`, `distro_version`, `install_location`, `attributes` (slot 14: empty, or the canonical `key=value` field of the 2026-11-21 Update), `package_id`, `source` | an install row |
| `-` | `row_hash` | a deletion by row hash (64 lowercase hex); applied by the SAM-14 delta apply below |
| `comp` | `kind`, `name`, `version`, `version_source`, `path`, `size`, `mtime`, `anchor_app` | a component row; `version_source` is one of `filename`, `pom`, `manifest`, `metadata`, `package_json`, `pe`, `elf`, `macho`, `unreadable`; stored by the SAM-14 component store below |

`facet` is a `kSoftwareSources` value (the collector source) or `components`, 1 to 64
characters of `[a-z0-9_.]`. `status` is `full`, `delta`, `constrained`, `timeout`, `oversize`,
`not_collected` or `disabled`; only `full` and `delta` sections carry records. `duration_ms` and
`bytes_read` are agent-reported diagnostics: anything that is not plain digits reads as 0. Every
field passes the v2 field step: scrub to valid UTF-8 first (U+FFFD for each invalid byte), then
clamp to 1,024 bytes on a codepoint boundary. A `+` row's `source` must equal its section's
`facet`. Caps bound the retained records per call: 3 MiB of blob (unchanged), 32 sections, 20,000 `+` rows, 20,000 `-`
records, 20,000 `comp` records. A refused section gives its records back, so a call can parse more than
20,000 in total; the 3 MiB and 32-section caps still bound the work, and refused rows never reach Postgres.

**Every record is terminated, the last one too.** A blob whose final record lacks its `0x1E` was
cut off: a truncated row refuses the section it sits in (`unterminated`; the complete rows
before it in that section are not applied alone), and a truncated `S` record or one before any
section cannot be attributed to a facet, so it fails the whole blob. The agent writer terminates
every record.

**No NUL byte in any record.** A record that holds a `0x00` byte refuses the section it is in
(`nul_byte`). NUL is valid UTF-8, so the field scrub would keep it, and both hashes (the section
hash and `instance_key`) would be taken over it; but the text bound to Postgres cannot carry a
NUL, so the stored row would read without it while its keys were computed with it. Two rows
(`AB` and `A\0B`) would then be stored identically under different keys, and the stored section
hash could not be reproduced from the stored rows. The refusal is a v3 grammar rule, and the
writer contract: **the agent writer must never emit a NUL byte in any field of any record.** The
v2 parser is unchanged.

**Containment.** A grammar violation inside a section refuses that section only: a `+`, `-` or
`comp` record in a status-only section; a `-` record in a `full` section; a `+` source other
than the facet; `+` in `components` or `comp` anywhere else; an unknown status, facet or
record kind; a malformed row hash; an unknown `version_source`; a `+` whose slot 14 is not a
canonical attribute field (`bad_attributes`); a `+` whose `install_date` is neither empty nor
`YYYY-MM-DD` (`bad_install_date`); a repeated facet; a row over the
per-call cap; a record holding a NUL byte; a final record with no terminator. The rest of a refused section is skipped to the next `S`, and the other sections
still apply. A defect that cannot be attributed to a facet fails the whole blob (a record before
any section, a header with no section after it, an `S` record whose facet is empty or outside
the charset, more than 32 sections, over 3 MiB): the ingest seam answers the whole-source `installed_software` nack and counts
`dropped`, like an over-cap v2 blob.

**Nack form.** `InventoryAck.need_full` is a `repeated string`, so the per-section nack is
`installed_software:<facet>` with no proto change. The whole-source `installed_software` stays
the nack for a hash-only claim the server cannot match and for an unattributable v3 blob.

**Section hash.** `canonical_section_hash(rows)` is the SHA-256 hex of the section's rows,
sorted and de-duplicated, each written as all 16 wire slots (slot 14 the attribute field, empty
when a row has none, and no conditional
tail: unlike the v2 hash, `package_id` and `source` are always written), `0x1F`-joined and
`0x1E`-terminated. The sort walks the stored fields in wire order: `name`, `version`,
`publisher`, `install_date`, `kind`, `ecosystem`, `epoch`, `release`, `arch`,
`signature_status`, `distro_id`, `distro_version`, `install_location`, `package_id`, `source`,
byte-wise. An honest-empty `full` section hashes the empty string. The hash is over the
**stored form** of each row: the field step above (scrub to UTF-8, then clamp) has already run,
and the rows are sorted and de-duplicated, so an agent that mirrors it hashes the scrubbed and
clamped fields, never the raw bytes it collected. The pinned vectors are the test cases
`canonical_section_hash is order and duplicate independent, 16 slots always, pinned` and
`v3_report_hash sorts by facet in byte order, carries the v3: prefix, pinned` in
`tests/unit/server/test_software_inventory_store.cpp`; a writer is correct when it reproduces
them.

**Report hash.** The value stored in `inventory_state.content_hash` for a v3 agent, and the value
a v3 agent claims in a hash-only report, is `v3:` followed by the SHA-256 hex of
`facet 0x1F section_hash 0x1E` for every facet the server holds, sorted by facet in byte order.
A facet is held when its `software_facet_state` row has status `full` or `delta` and a
non-empty section hash. It is recomputed from that table after every v3 call, never from the
call's own sections, so a first contact split over several calls converges to the hash a single
call produces. A facet reporting a status-only status (`constrained`, `timeout`, `oversize`,
`not_collected`, `disabled`) is not in the hash until a `full` section confirms it again, though
its rows are kept. The `v3:` prefix means a v2 hash-only claim (plain hex) can never match a v3
state, and the other way round; each side asks for a full report.

**Apply rules** (`apply_installed_software_v3`, one transaction under the same per-agent
advisory lock as the v2 replace):

- *First v3 contact.* If the stored report hash does not start with `v3:` (or there is none),
  every `installed_software` row and every facet state row of the agent is deleted first, so no
  v2 leftover survives. A call that applies nothing (every section refused, or only `delta`
  sections) does not do this.
- *`full`.* Deletes the agent's rows of that facet, inserts the section's rows with their
  derived keys, and upserts the facet state (status, token, recomputed section hash,
  `last_confirmed_at`, duration, bytes). An honest-empty section deletes the facet's rows.
- *Status-only.* Upserts status, token, duration, bytes and `enabled` (false only for
  `disabled`). Rows, the stored section hash and `last_confirmed_at` are left alone.
- *`delta`.* Applied by the SAM-14 rules in the entry below (row-hash `-` / `+` against the held
  rows, verified against the agent's `expect`).
- *`components`.* Applied by the SAM-14 rules in the entry below: the rows live in
  `software_components`, the section hash is real and joins the report hash.
- *Refused sections.* A refused section is skipped before any write, so its previously held
  rows, facet state and section hash stay as they were, and the report hash still includes that
  held section hash. A facet the agent refuses permanently therefore keeps its old rows and is
  nacked `need_full` on every cycle until the agent is fixed (`YuzuInventorySectionIngestRefused`
  alerts on it); this is by design, not a stuck state to repair on the server.
- *Report state.* `inventory_state` (the report hash and `last_seen`) is written only by a call
  that applied at least one section: a `full`, a status-only, a `components` or a `delta`
  that verified. A call made up only of refused, need-full and mismatched sections is a nack, not
  a received report: it leaves the hash and `last_seen` alone, and the section the agent sends on
  the resend is what advances them.
- *Failure.* A SQL failure rolls the whole call back and every section in it that was not
  refused is answered `error` and nacked. A v2 full report additionally deletes the agent's
  `software_facet_state` rows, and `delete_agent` deletes them too.

**Slot 13 is stored on v3 only.** `install_location` (wire slot 13) is stored from the v3 `+`
record. The v2 path still parses and discards it, so a v2 row's location is always empty and the
v2 canonical hash is unchanged. Slot 14 (`uninstall_string`) stays reserved on both paths, so
#5186 is closed for slot 13 only. (**Superseded 2026-11-21:** slot 14 is the stored attribute field on the v3
path, see that Update; the v2 path still discards it, and no uninstall string is collected.)

*§8 outcome for slot 13 (this change re-opens §8 for the server store).* `install_location` is
operator-tier: machine-scope roots only (ADR-0028), but a root can still name an account's home
directory, so it is classified like the `list` column above. It is erased on decommission
(`delete_agent` deletes the rows), and nothing in this change reads it back (no route, tool, page
or log line carries it; the first read-back is the 2026-11-09 lookup surface below, which
re-opens §8 again). The server stores it as sent after the field step, without minimisation,
so **the agent writer must not send per-user paths**: that precondition is owned by the change
that starts sending slot 13, which must also test that no profile path is emitted.
The change ledger (the 2026-11-04 Update, schema v11) keeps a copy for its retention window:
`software_changes.identity_key` carries the lower-cased location as its last segment for 400
days, past the hard delete of the `installed_software` row (`delete_agent` removes the ledger
rows with the device). That is accepted on the writer's requirement not to send per-user paths
(the precondition above), which the server does not enforce, so the copy is expected to name
machine-scope roots only; the writer's no-profile-path test covers the ledger copy as well, and
nothing reads the ledger back.

**`install_type` and `install_scope`.** Both are derived by the server at insert time and are
never on the wire or in either hash. `install_type` is one of `msi`, `installer`, `store`,
`package_manager`, `optional_feature`, `runtime`, `middleware`, `component`, `driver`, or `''`
for a row not yet derived. The source decides it: `installed_apps.list_inventory` → `installer`,
except that a row of ecosystem `deb`, `rpm`, `apk` or `pacman` (the same collector lists the Linux
packages) is `package_manager`, so the same package reads the same with or without a source;
`pkg_inventory.managers` and `pkg_inventory.packages` → `package_manager`;
`pkg_inventory.store_packages` → `store`; `windows_optional_features.list` →
`optional_feature`; `msi_packages.list_inventory` → `msi`; `runtimes.python` → `runtime`;
`middleware.ibm_mq` → `middleware`. A row with an empty source (a pre-tail agent) falls back by
ecosystem: `msi` → `msi`, `optional_feature` → `optional_feature`, `python` → `runtime`,
`ibm_mq` → `middleware`, `snap` and
`flatpak` → `store`, `brew`, `rpm`, `deb`, `apk`, `pacman` → `package_manager`, `windows`, `macos`,
`macos_pkgutil` → `installer`, anything else `''`. `driver` is the install type of
`hardware.drivers_inventory` (the 2026-11-09 Update); `component` is reserved for the component
facet, and no source maps to it yet. The table has a compile-time
totality check over `kSoftwareSources`, so a new collector cannot ship without an install type.
The `pkg_inventory.managers` presence row is stored in `installed_software` today, so it is typed
`package_manager` like the packages it manages; it is not exempted by name. `install_scope` is
`machine` or `user`; collection is machine-scope only, so the server writes `machine`.

**`purl`.** A Package URL per row, composed by the server (`purl_compose.hpp`, `compose_purl`)
from fields already on the `+` record and stored in `installed_software.purl`. It is not on the
wire and in neither hash, so the agent and the v2 path are untouched. Only the v3 apply path
sets it: a row from a v2 report carries an empty `purl` until its device's first v3 report (the
`install_location` coexistence rule). It is built to the Package-URL specification (ECMA-427,
Clause 5 and the `alpm`, `apk`, `brew`, `deb`, `rpm` type definitions of the purl-spec
repository) and is `''` wherever the specification registers no type for the ecosystem: a type
is never invented. `purl_type_for` (the title normalisation pack's ecosystem table) is the one
source of the type. Rules common to all types: UTF-8 bytes percent-encoded except
`A-Z a-z 0-9 . - _ ~ :`; qualifier keys sorted, empty values dropped; `''` when the name or the
version is empty, when a required namespace has no source, and when the result would exceed 2048
bytes (never truncated).

| Ecosystem | Result | Notes |
|---|---|---|
| `deb` | `pkg:deb/<distro_id>/<name>@[<epoch>:]<version>[-<revision>]?arch=&distro=` | name lowercased |
| `rpm` | `pkg:rpm/<distro_id>/<name>@<version>[-<release>]?arch=&distro=&epoch=` | name keeps its case; epoch is a qualifier |
| `apk` | `pkg:apk/<distro_id>/<name>@<version>[-r<pkgrel>]?arch=&distro=` | the agent stores pkgrel without apk's `r` |
| `pacman` | `pkg:alpm/<distro_id>/<name>@[<epoch>:]<pkgver>[-<pkgrel>]?arch=` | rolling: no distro qualifier |
| `brew` formula | `pkg:brew/<name>@<version>` | default tap; `@` in a name is `%40` |
| `brew` cask | `pkg:brew/homebrew/cask/<name>@<version>` | the Homebrew presence row gets no purl |
| `windows`, `macos`, `macos_pkgutil`, `msi`, `snap`, `flatpak`, `optional_feature`, `python`, `ibm_mq` | `''` | no registered type; `python` rows are interpreter installs, not PyPI distributions |

The namespace is the lower-cased `/etc/os-release` ID (`distro_id`). `distro` is
`<distro_id>-<distro_version>` and only when both are known. `arch` is the stored architecture
when non-empty, except for `brew`, whose type defines no `arch` qualifier. An index (`installed_software_purl_idx`, a partial btree `WHERE purl <> ''`) and
`SoftwareInventoryStore::find_by_purl` serve exact lookups; no route, tool or page reads the
column yet.

**Keys, and why the uniqueness is not the identity.** Two keys are derived in one place (the
store's `derive_install_keys`) on both insert paths:

- `instance_key` is the SHA-256 hex of the row's single canonical record (the section-hash
  serialisation of that one row). Rows are sorted and de-duplicated before insert, so it is
  unique per agent by construction. It is the value a `-` record names. A partial unique index on
  `(agent_id, instance_key) WHERE instance_key <> ''` enforces it.
- `identity_key` is `norm_key(name, publisher)` (an origin label `via:<ecosystem>` in `publisher` reads
  as no vendor), `0x1F`, `version`, `0x1F`, `arch`, `0x1F`, the
  install location lower-cased with trailing path separators stripped (empty on v2 rows). It is
  stored and **not** unique and not indexed; it is the key a later consolidation step will use.

This deviates from the spec row, which asked for a `UNIQUE (agent_id, identity_key, removed_at)`.
The Update of 2026-10-17 above records that one MSI product is listed by both
`msi_packages.list_inventory` and `installed_apps.list_inventory` and that the two rows are not
de-duplicated. They share an identity, so an identity-keyed unique constraint would reject the
first v10 ingest of every Windows host that has an MSI product. `removed_at` belongs to the
deletion-tracking change and is not added here.

**Migration v10** (`docs/postgres-migration-ladder.md`, `SoftwareInventoryStore` row): six
columns on `installed_software` (`install_type`, `install_scope` default `machine`,
`install_location`, `identity_key`, `instance_key`, `purl`; constant defaults, no rewrite); two CHECK
constraints (`install_type` in the vocabulary above or `''`, `install_scope` in `machine`,
`user`) added `NOT VALID` (`''` is the "not derived" value of `install_type`); the partial unique index
above and the partial btree `installed_software_purl_idx` on `(purl) WHERE purl <> ''`; and the new `software_facet_state (agent_id, facet, status, token, section_hash, enabled,
last_confirmed_at, duration_ms, bytes_read, updated_at)` table, primary key `(agent_id, facet)`.
The index builds are not online: they hold `ACCESS EXCLUSIVE` for their duration, under the same
fresh-database hard-cutover ruling of 2026-10-24 (not v7's basis; see the ladder and the playbook's
recorded-exception register). In a fresh deployment the table is empty, so the
build returns at once; the ladder row keeps the measured build time over a populated table as a
hazard note only.

**Partitioning decision: `installed_software` stays a plain table.** No measurement exists (the
partitioning spike was skipped). Hash-partitioning by `agent_id` needs the non-transactional
migration kind that is not built (`app_perf_daily_store.hpp`, the ladder), would rewrite the
table under `ACCESS EXCLUSIVE` at a size past the v7 ceiling of 2-4M rows, and would turn the one
measured query, the `installed_software_name_idx` seek, into a scan of every partition. The
decision is reversible and is revisited when a measurement exists.

**Observability.** Each section bumps `yuzu_inventory_section_ingest_total{facet,outcome}`
(`outcome`: `stored`, `status_only`, `need_full`, `mismatch`, `rejected`, `error`; `facet`
is a collector source, `components`, or `unknown`, never the agent's raw string). The
apply is timed under `yuzu_inventory_ingest_duration_seconds{source="installed_software",phase="v3"}`,
and the source-level
`yuzu_inventory_ingest_total` outcome is `stored`, `need_full`, `error` or `dropped`. The
agent-reported per-section duration and bytes live in the facet state row, not in Prometheus
labels.

**Hand-off to the delta apply and the agent writer.** Two facts the next changes must carry.
`instance_key` hashes the row's whole 16-slot record, so adding a slot to that record re-keys
every stored row once, so the agent writer and the server move together on it. The
delta apply and the component store are described in the SAM-14 entry below; the agent writer's golden-vector parity
test must reproduce the section hash, the report hash and the hash membership rule above
byte for byte, including that a facet whose status moves from `full` to a status-only status
(for example `disabled`) leaves the report hash while its rows are kept.

Three further facts belong to the agent change that sends v3. (1) The shipped
`SyncScheduler::apply_ack` (`agents/core/src/sync_scheduler.cpp`) matches `need_full` by the
exact source name, so the per-section token `installed_software:<facet>` reads as a clean sync:
the scheduler must treat any `installed_software:*` token as a nack of the source, or a
refused or delta section is never resent. (2) Sequencing is same-build only: every server
replica of the build is up before the agents of that build enroll, and this ADR records no
behaviour of the record against an earlier server. (3) `ConstrainedPolicy::drop_source` (the 2026-10-29 Update) removes the source's
rows on a constrained read under v2, because the full replace omits them; under v3 the same
read is a status-only section and the rows are kept, so the writer must send `full` (honest
empty) to retire a facet's rows and not a status. The first v3 call of a device that applies a section also deletes
all its v2 rows first, so it should carry `full` for every facet it holds.

**Not in this change.** The agent writer; any read surface returning the new columns (the existing reads select the old columns
only; `find_by_purl` is a store method with no caller).

### 2026-11-04 — sync-now parameters, the installed-software window, and overdue catch-up

This amends the trigger text of section 3 and the `__sync__.now` reserved-command contract. No
proto field is added: both new inputs are entries in the command's existing string `parameters`
map, and the wire, the KV keys and the heartbeat tags are unchanged.

- **`__sync__.now` parameters.** `source` accepts `all`, one name, or a comma-separated list. The
  list is all-or-nothing: any unknown name fails the command (exit 2, naming the valid set) and
  arms nothing. `delay_max_s` is an integer from 0 to 86400; absent or 0 is the immediate path.
  When it is above 0 the agent still forces a full report, but fires it at a stable per-agent
  offset in `[0, delay_max_s)` from the request instead of at once; a source already armed to
  fire sooner keeps the sooner time, so a repeated request never delays it. A malformed or
  out-of-range value fails the command (exit 2); a present but empty value is malformed. The
  existing `stagger_seconds` field stays ignored for `__sync__`. The server sends neither
  `delay_max_s` nor a source list yet, so an operator's sync-now is immediate today.
- **The sender's audit row.** The change that adds the server-side sender records `delay_max_s`
  and the target source list in the dispatch's audit row. The sender and the agent are the same
  build, so it needs no version or capability gate.
- **Installed-software window.** `installed_software` is scheduled inside a nightly window of
  01:00 to 05:00 in the machine's local time, at a stable per-agent moment
  (`fnv1a(agent:window:source)` over the window length, to the second); a source without a window
  fires at a phase offset of its interval. The skip backoff of #5327 is capped at that moment rather than at
  the next phase slot. It governs the regular daily sync only: the first sync after enrolment,
  skip-ladder and `need_full` retries, catch-up and an operator's sync-now can fall outside it.
  The window is a compile-time default carried by the source; there is no channel to change it
  per fleet yet, and a settings push is deferred. "Local" is the machine's own clock and time
  zone: an agent with no zone configured (a container, a VDI image, a service with `TZ` unset)
  runs on UTC and gets 01:00 to 05:00 UTC, which can be working hours where its users are. A
  local time that does not exist (a spring-forward gap) resolves forward, an ambiguous one
  (fall-back) resolves to whichever instant the C library chooses. A machine that is off or
  asleep through its window syncs at its next wake (see catch-up) and then returns to the next
  window. A source's full resend floor (7 days) is checked at its fire time, so across a
  spring-forward change the seventh day's fire is an hour short of it and the full send lands on
  the eighth: the floor is 7 to 8 days. Sources without a window keep the interval and phase-slot cadence.
- **Capacity.** A window concentrates the day's reports. A fleet in one time zone reports
  within four hours rather than across twenty-four: about 70 `ReportInventory` calls a second per
  million agents at the peak, against about 12 for the uniform spread (six times), and zones
  overlap less than a uniform spread would. Hash-skip is unchanged, so most of those calls carry
  a hash only; the blob goes out for a changed source, at the 7 to 8 day floor (except
  `installed_software`, which has no floor: the server's per-section checks heal it) and for an
  operator-forced sync. A device's first contact sends its installed-software report in full (every
  section, up to 20,000 rows or 3 MiB per call, further calls 30 s apart), which the mass-enrollment
  figure below, a hash-only count, does not include. The handler takes a per-agent lock and no fleet-wide one, and nothing
  rate-limits it; these figures are arithmetic from the window length, not measurements, and
  pool sizing against them has not been measured.
- **Catch-up.** A persisted `next_fire` more than `kMaxTickSeconds` (15 minutes) in the past,
  which a live agent never has, or more than two days ahead (a clock stepped back, a restored
  VM, a corrupt value: no interval plus window reaches two days), is re-armed to now plus a
  stable offset in `[0, 30 min)`. It is checked on every batch pass, so it covers both a restart
  and a tick that runs long after the previous one (sleep and resume). It changes the schedule
  only: `last_hash` and `force_full` are untouched, so a catch-up sync is hash-only unless the
  source changed. An overdue source is spread rather than fired at once, which is the startup policy section 3
  describes. First-run jitter (10 minutes) is unchanged. After a mass reboot or
  a server outage every overdue agent reports within 30 minutes: about 550 calls a second per
  million agents (eight times the in-window peak). The 30 minute spread is a constant and does
  not scale with the fleet.
- **Forced syncs and outages.** An operator-forced sync is outside catch-up only while its pass
  is current. If the forced pass finds nothing to send or its send fails, `next_fire` stays at
  the request time and the batch pass retries every 30 seconds, but only for 15
  minutes; catch-up then re-arms it to a stable offset in `[0, 30 min)` and the 30 second retries
  resume from there, with `force_full` kept so the sync is still full. The same applies to any
  source whose send keeps failing: during a long outage an agent retries in 15 minute bursts
  separated by a pause of up to 30 minutes.
  A server that comes back is reached within about 30 seconds if the agent is mid-burst and
  otherwise within 30 minutes; a sync-now that failed on first send can arrive up to about
  45 minutes after it was requested (15 minutes to notice, up to 30 of spread).
- **Staleness.** A windowed source's consecutive daily syncs are 24 hours apart, 23 or 25 across
  a clock change, because the moment is fixed in local time; a machine that missed its window
  reports at its next wake. With the 45 minutes above, both stay inside the 48 hour "two missed
  daily cycles" staleness threshold of `docs/user-manual/inventory.md`, and the freshness gauge
  keys on server receipt time, so no freshness expectation is weakened.

### 2026-11-04 — `installed_software` blob v3: delta apply, change ledger, component store, retention (schema v11)

The server applies a verified delta section, records what every applied section changed, stores
the component section, and prunes the ledger, so an agent can be delta-only. Schema v11 adds three
empty tables; nothing existing is rewritten.

**The `expect` field (a contract revision).** The `S` record has a seventh field after
`bytes_read`: `expect`, the section hash the agent holds AFTER applying the section (64 lowercase
hex). A `delta` section without a valid `expect` is refused `bad_record`; a `full` or status-only
section ignores it (the server recomputes a full section's hash from its rows). The field is
mandatory for `delta`, and the agent writer of the same build emits it. Like every other record
field it follows the parse rules above: a record holding a NUL byte refuses its section (`nul_byte`,
which covers the `S` record and so `expect`), and an `S` record cut off before its terminator fails
the whole blob. It is the only per-section check the server has that its apply produced the
agent's row set.

**Delta apply.** Each full or delta section runs inside its own `SAVEPOINT`; a section that does
not verify is rolled back alone and the others of the call still apply.

- The facet must be held with status `full` or `delta` and a section hash equal to the delta's
  `base`; anything else is `need_full` and writes nothing (a facet last reported status-only is
  not a valid base).
- The `-` set is ONE statement: `DELETE ... WHERE agent_id AND source AND instance_key =
  ANY(...) RETURNING ...`. The rows returned must equal the UNIQUE `-` count (an agent may repeat a
  hash); fewer means the agent's base is not what the server holds.
- The `+` rows are inserted with the same batched statement as a full section. A collision on
  `installed_software_instance_idx` is a producer defect, not a fault.
- The facet's rows are re-read and their section hash must equal `expect`.
- Any of these failing is `mismatch`: the savepoint is rolled back, the facet keeps its held rows and hash, and it is
  nacked so the agent resends it in full. A genuine SQL fault still rolls the whole call back.
- A facet that would hold more than the per-call cap (20,000 rows or components) after the apply is
  `mismatch` too: the cap bounds the records one call carries, and this check bounds what deltas
  can accumulate.
- On success the facet state is `delta` with `expect` as its section hash and the report hash is
  recomputed.

**Change ledger (`software_changes`).** Every applied installed-software section (a component
section writes none) writes one row per install, remove
or upgrade, in the same transaction (one `unnest()` statement per section). `observed_at` is the
replica's own server clock in whole seconds (not the database clock) and, with `agent_id`, groups
the rows of one apply call: calls for an agent are serialised by its advisory lock, but two calls
inside the same second share an `observed_at`, so rows are ordered by `change_id` within a group.
A row's identity is its `instance_key`, stored on the ledger row. The rows come from a pure
diff: removed = held-not-new, added = new-not-held, keyed by `instance_key`. A row's version is
the (`epoch`, `version`, `release`) tuple, so a release-only or epoch-only change (a distribution
backport, a Flatpak commit) is an update. Within one identity stem (`identity_key` with its
version segment blanked) both sides are sorted by (tuple, `instance_key`): a removed and an added
row with an EQUAL tuple pair first and write no row (install_date, signature, a location
spelling that normalises equal, or a publisher that normalises equal, which includes one origin
label for another); the rest pair k-th to k-th in tuple order as one
`upgrade(from, to)` each; leftovers are `remove` and `install`. `from_version` and `to_version`
hold `[epoch:]version[-release]`, non-empty parts only (the `:` follows a non-empty epoch, the
`-` joins a release to a non-empty version, so a Flatpak row reads as its commit), in the
existing text columns. A version is compared as written, so a row whose version could not be read
(an empty version, which the collector reports when a Chocolatey package's nuspec cannot be read,
for example when the `lib` directory is a junction) moves to or from a real version as an
`upgrade` with an empty side, provided the row has no epoch or release either. The writer must
also keep the spelling of `arch`, the install location and the vendor stable from one sync to the
next: a row whose `arch`, or whose location beyond ASCII case and trailing separators, or whose
vendor beyond what the vendor normaliser reads as equal, changes is a removal and an install, not
an update. An origin label (`via:<ecosystem>`) reads as no vendor, so one label for another is no
event, while a source that starts or stops declaring a vendor changes the vendor.
**There are no tombstones on `installed_software`**: a removal is a hard
delete plus a `remove` row carrying name, publisher and that version text, so no read needs a
`removed_at` filter.

**Baseline rule.** A `full` section is a BASELINE (rows written, no ledger rows) unless the
server HOLDS the facet's rows. A facet is held when its state has a non-empty section hash, its
status is not `disabled`, and the stored rows hash to that section hash. A baseline is therefore a
device's first contact for the facet (including the first v3 call that applies a section, which
deletes the device's v2 rows), a facet that has received only status-only sections (that creates a
facet state with no hash), a facet switched off and then on (a status-only section over a
`disabled` facet clears its stored hash, so a timeout following the switch-off does not turn the next
full into a diff), and a facet whose stored rows do not hash to its section hash (an out-of-band
delete or a partial-table restore; no product path produces one), which is baselined with a
warning so a missing row is never recorded as a phantom `install`. The warning is the only signal
of that last case: no counter or alert counts it, because no product path produces it. Changes made
while a facet is disabled are never recorded, by design. A held facet's rows are in the table (a
status-only section leaves them in place), so its full section is diffed against them: a timeout
followed by a full carrying an upgrade writes one `upgrade`, and an honest-empty full followed by
a populated one writes the installs.

**Components (`software_components`).** The component table lives in this store's schema, owned
by `SoftwareInventoryStore`, because a component section is applied in the same transaction as
`software_facet_state` and the report hash and ADR-0012 §3 forbids a second store writing across
the schema. Primary key `(agent_id, kind, path_hash)`, `path_hash` = SHA-256 of
the exact path bytes. A component canonical record is `kind US name US version US version_source
US path US size US mtime US anchor_app RS`; a row hash is the SHA-256 of one record (the value a
`-` names); the section hash is the SHA-256 of the records sorted by those fields (size and mtime
numerically) and de-duplicated. A full section deletes the agent's components then inserts
(`first_seen` = the time the row was written); a delta deletes by
`row_hash`, inserts, and verifies `expect`, and does not touch the rows it does not name; every `-`
must name a held row, else the section is a mismatch and rolls back. Freshness
of a delta-maintained facet is `software_facet_state.last_confirmed_at`, not a per-row column.
An honest-empty full
deletes the rows. A repeated `(kind, path)` inside one section is a producer defect: `mismatch`.
That includes two components of one kind with an empty path, and it holds for a `full` section
too: the resend repeats the pair, so the facet is answered `mismatch` on every cycle and none of
it is stored until the writer sends each path once. It does not repair itself.

The component writer is held to the same precondition as slot 13: `path` and `anchor_app` are
stored as sent, the server does not enforce it, so the writer must not send per-user paths.

The facet now carries a real section hash and enters the report hash. A row a delta removes is
hard-deleted with no history row: component change history is out of scope. Components are
current-state, bounded to the per-call cap per device by the post-apply check above, and die with
the device, so they have no prune.

**Retention.** `run_retention_prune_changes` prunes `software_changes` through the shared
clock-guarded helper (all seven parts, `docs/clock-guarded-retention.md` register): 400-day window
in epoch seconds, a missing anchor declines, 50,000 rows per pass, ticked hourly beside the
deployment prune. The rows are stamped by the replica's clock while the cutoff reads Postgres
`now()`: the two clock domains are split, which the 400-day window absorbs (the register records
why). `decommission` (`delete_agent`) removes an agent's ledger and component rows.

**Observability.** `yuzu_software_changes_total{kind}` counts ledger rows by kind (a baseline
counts none); its closed `kind` set (`install`, `remove`, `upgrade`) is created at 0 at boot beside
the section counter's series. `YuzuInventorySectionDeltaMismatch` (warning, `for: 1h`) watches
`outcome="mismatch"`. A device reports about once a day, so a `rate()` over a short window
never holds for an hour; the rule reads `increase(...[1d])` and needs both at least 5 `mismatch`
sections for a facet and more than 5% of that facet's sections. An isolated mismatch (an agent
restored from a snapshot, a report racing a decommission) is expected and does not fire it; the
agent resends the facet in full, which repairs a delta that went out of step; a component section
that repeats a `(kind, path)` does not repair itself (above).

**Not in this change.** The agent writer (it must emit `expect` and mirror the component hashes);
any read surface for the ledger or the components.

### 2026-11-04 — `device_ci` read surface on REST and MCP (H.7)

`GET /api/v1/hardware/{id}` and the MCP tool
`get_hardware_ci` serve the expanded record behind the fail-closed `inventory.device.ci` audit.
The chassis, board and DIMM serials and the machine-id hash (with its algorithm and source) are
served. Section rows are served only for the `ok` and `constrained` levels, except a section withheld
for an integrity mismatch (below); a section at any other level shows its reason and no rows. The record and its sections are read in one REPEATABLE READ
snapshot (`get_device_ci_with_sections`), so the scalars and the rows are the same replace
generation. A failed read of the sections is a `503` on REST and a retryable error on MCP
(`retry_after_ms` 5000), with the record withheld and the audit detail `state=sections
unreadable`; it is never a `200` with an empty sections list.

Each table-backed section's status row also records `row_count` (migration v3, additive and
nullable): the number of child rows the full replace actually inserted for it, taken from the insert in
the same transaction and never from the agent. The read side compares it with the rows it reads in the
same snapshot; if they differ (child rows lost outside the product, for example a partial single-table
restore or a manual `DELETE`) an `ok` section is served `constrained` and `complete: false` with reason
`server:row_count_mismatch` (appended after any existing reason, so `server_cap:<n>` is kept), and its
rows are withheld (`rows: []`; #7165, owner ruling 2026-11-09).

The status row also records `content_digest` (the same migration v3, additive and nullable): the
SHA-256 of a canonical, length-prefixed serialization of the section's rows (section kind, column
count, row count, then each row's position and cells, with any NUL byte in a cell skipped because the
store cannot keep one), computed by the server from the rows it inserts in the same transaction,
never taken from the agent. It is stored as `v1:<64 hex>`: the prefix names the preimage layout, and a
stored digest that is a well-formed digest of a different layout version (`v<n>:` with a non-empty
remainder, n one to six digits, not 1, no leading zero) is treated as unverified, never as a mismatch; every other
non-NULL value that is not the current form (empty, whitespace, `V1:`, bare hex, a malformed version,
`v2:` with nothing after it) IS a mismatch, because treating a damaged column as unverified would let a
same-count edit read as complete. A later layout change or a registry column change (see the warning in
`device_ci_kinds.hpp`) can therefore be rolled out under a new prefix without raising a false integrity
alarm on every stored row. (A column change also needs its own ALTER migration; the registry is not the schema, see
`docs/postgres-store-playbook.md` "Registry-backed tables".) One pure function
(`device_ci_section_digest.hpp`) serves the writer and the read mapping, so the two cannot drift. The
read side recomputes it from the rows it reads in the same snapshot; a difference with an unchanged
row count (rows edited, or swapped for another sync's, out of band) serves the section `constrained`
and `complete: false` with reason `server:content_digest_mismatch`, appended after any existing
reason. Its rows are withheld (`rows: []`; #7165), because they are not the values the agent reported. A
lost row is reported by the count token alone, since it changes the digest too. This is an integrity
check against accident and non-malicious drift, not tamper resistance: anyone able to write the child
tables can also rewrite the digest column, and the digest covers the rows only, not the section's
level or reason. It closes the same-count content drift that the count alone could not see (finding
`up2r-up-3`). A status-only section (chassis, baseboard, machine_id) and a section written before v3
store NULL for both, are not verified, and read exactly as before.
Only a full replace records the count and repairs a mismatched section: a device whose hash is
unchanged sends only a hash, which leaves the rows alone, so this happens on a hardware change, an
operator Sync now of the device record (`POST /api/v1/hardware/{id}/sync`; the fleet-wide route and the
MCP `sync_hardware_software` tool re-send installed software only and do not repair a section), or the
weekly full floor (at most 7 days); the pre-v3 fleet is therefore unverified
for up to a week after upgrade. The wire format and the agent are unchanged. Migration 3 is a single
additive `ALTER TABLE device_ci_section ADD COLUMN IF NOT EXISTS row_count INTEGER NULL, ADD COLUMN IF
NOT EXISTS content_digest TEXT NULL` (the digest column is folded into v3 because v3 had not shipped;
the runner is gated on the recorded version only, so a development database that already recorded the
earlier row-count-only v3 must be reset with `UPDATE public.schema_meta SET version = 2 WHERE store =
'device_inventory_store';` and a server restart, or recreated). The rollback note above
holds after migrations 2 and 3: an older server that runs against the migrated database writes NULL
there, so the sections it writes are unverified until a v3 server next does a full replace for that
device.

> **Update (2026-11-03):** `runtimes.dotnet` and `runtimes.jvm` are collected as ecosystems `dotnet` and `jvm` (kind `app`; name `.NET Runtime`/`.NET SDK`/`.NET Framework` or `Java JDK`/`Java JRE`; version from the plugin row; publisher Microsoft or the JVM vendor), on Windows, macOS and Linux, under the `keep_rows_if_present_seen` constrained policy (a constrained answer that lists at least one install keeps its rows; one that lists none skips the device's whole installed-software report for the cycle, retried daily on backoff, and the stored rows stay), not the `drop_source` policy of `runtimes.python`. (**Superseded 2026-11-09:** the constrained policies are retired and a constrained answer is a status-only section that keeps the stored rows, and `hardware.drivers_inventory` **is** now a daily-sync section, kind `driver`; both are set out in the Update of 2026-11-09 below. This sentence once read: "`hardware.drivers_inventory` is an on-demand action and is not a daily-sync source.")

### 2026-11-04 — `installed_software`: a publisher on every row, and the `via:` origin label

Every row of every `installed_software` source carries a non-empty `publisher`, so slot 3 of the
row (hashed on both the v2 and the v3 path) is always populated. The wire layout has no extra
slot and the parser gains no rule for it: the server parses and hashes slot 3 on both paths, so the
mechanism is a value rule on the agent, one recognition rule in the server normaliser, and golden
vectors on both sides.

**The value rule.** A row's publisher is the vendor its source declares; when the source
declares none it is the origin label `via:<ecosystem>`, where the ecosystem is the row's own
`ecosystem` value (`via:unknown` when that is empty, never the bare `via:`). The fallback is applied in exactly one place, the collector loop in
`make_installed_software_source` (`vendor_or_origin`, after each adapter has run and the row's
`source` is stamped), not inside `installed_software_canonical_blob`. The blob builder hashes the
publisher as given (a fixture entry with an empty publisher hashes an empty slot), so the fixture
cross-pins (`kCrossPinHash` and the extended, tail-order and mixed-blob pins) are independent of
the fallback.

| Source (`source`) | Publisher | Fallback |
|---|---|---|
| `installed_apps.list_inventory`, rpm | package `VENDOR` tag, else `PACKAGER` (a person or a build-system address; kept only when no vendor is set) | `via:rpm` |
| same, deb | `Maintainer` | `via:deb` |
| same, pacman, apk | none: `pacman -Q` and `apk info -v` list no vendor and a second subprocess per package is not worth it | `via:pacman`, `via:apk` |
| same, Windows | the Uninstall key's `Publisher` | `via:windows` |
| same, macOS apps | the signing certificate's leaf common name | `via:macos` |
| same, macOS installer receipts | none: a reverse-domain id is an identifier, not a vendor, and no heuristic turns one into the other | `via:macos_pkgutil` |
| `pkg_inventory.packages` (Homebrew, Chocolatey), `pkg_inventory.store_packages` (snap, flatpak, Appx) | none: `pkg_inventory` starts no process by design | `via:brew`, `via:chocolatey`, `via:snap`, `via:flatpak`, `via:appx` |
| `pkg_inventory.managers` (Homebrew presence row) | the constant `Homebrew` | n/a |
| `pkg_inventory.managers` (Chocolatey and winget presence rows) | none: no constant vendor is declared for them | `via:chocolatey`, `via:winget` |
| `windows_optional_features.list` | the constant `Microsoft` (DISM features are Windows components; the middleware table's `IBM` is the precedent) | n/a |
| `msi_packages.list_inventory` | the product's `Publisher` | `via:msi` |
| `runtimes.python`, Windows | the row's vendor column (the `PythonCore` registry tag), unescaped | `via:python` when the column is `-` |
| `runtimes.python`, Linux | none: the Linux producer always emits `-` in the vendor column | `via:python` |
| `runtimes.python`, macOS | none: the column is a `CFBundleIdentifier` reverse-domain id (`org.python.python`), an identifier and not a vendor, and no heuristic turns one into the other; the adapter ignores the column on macOS | `via:python` |
| `middleware.ibm_mq` | `IBM`, from the product table | n/a |
| `runtimes.dotnet` | the constant `Microsoft` (.NET is a Microsoft product; the adapter drops the row's vendor column, which is `-` on Linux and on the native macOS root) | n/a |
| `runtimes.jvm` | the row's vendor column: the `release` file's self-reported `IMPLEMENTOR`, or on macOS, for a bundle with an openable `Contents` and no `release` file under `Contents/Home`, its `Info.plist` `JVMVendor` | `via:jvm` when the column is `-` (the home reports no vendor, or it is a Windows home known only by its registry tag) |

Until SAM-45 (see its Update below) the rpm `list_inventory` acquisition was a subprocess with a ten-column
query format (`kRpmInvQueryFormat`, the two free-text tags last: `%{VENDOR}` then `%{PACKAGER}`), pinned as an argv
literal in `docs/agent-spawn-sink-manifest.md`, and `parse_rpm_inv_line` took at least nine tokens and read each free-text
field as the text before any tab it contained. All three of those are retired: the format and the parser are
test-only now (`tests/unit/installed_apps_old_path_oracle.hpp`), the manifest rows are removed, and the rows come
from the database through `inv_record_from_rpm`, where a tab, pipe or newline no longer truncates a value. The
publisher rule is unchanged: `VENDOR` when set, else `PACKAGER`. The `list` action has its own columns.

**The server rule.** `normalize_vendor` returns the empty vendor when the RAW value starts with
`kOriginLabelPrefix` (`via:`), as its first statement, before lower-casing or tokenising. The test
is case-sensitive and exact: the agent writes the prefix in lower case, so a Windows publisher of
`VIA:Acme` is a vendor and normalises as one, and a vendor that merely contains `via:` is not a
label. A labelled title therefore keys like a vendorless one.
The catalogue treats a label as no vendor in two more places: `total_publishers` excludes
`publisher LIKE 'via:%'`, and the representative publisher of a title (the rollup statement and
the single-device catalogue read) prefers a non-label value and falls back to the plain maximum
only when every row of the group is labelled.

**Keys of `title_dimension` and `curation_queue`.** Both are keyed on the raw
`(raw_name, raw_publisher, ecosystem)` triple, so a title with no declared vendor is keyed under
its `via:` label, not under an empty publisher, and a `via:<ecosystem>` triple has its own
`title_dimension` row. A label normalises to no vendor, so a pack or curated alias with an empty
raw publisher covers it (the shipped aliases all have one, and such a title resolves `pack` and is
not queued); a title no alias covers is `unnormalized` and queued as an open item.

**Hash.** The publisher is part of each row's hash. The agent's collector characterisation
digests over the real capture samples include it, and the agent and the server pin the same
labelled row to the same digests.

### 2026-11-05 — per-management-group collection settings (server side)

The server stores a collection settings document per management group
(`SoftwareCollectionSettingsStore`, schema `software_collection_settings_store`, tables `settings` and
`settings_history`) and resolves the document that applies to a device. The agent behaviour is a hard
requirement on the settings push, below. Wire reference: `docs/user-manual/rest-api.md`, "Software
collection settings". Settings are managed by fleet administrators: a write needs the global
`ManagementGroup:Write` grant (the administrator role while RBAC enforcement is off), and reads take
the standard `ManagementGroup:Read` gate; group-scoped delegation is not part of this build. This
build sends no settings to agents.

- **Document.** `interval_s` 3600 to 604800, an optional window in minutes past local midnight, a zone
  (empty = the machine's own, else an IANA name checked against `pg_timezone_names` in the write
  transaction; names under `posix/`, `right/` or `SystemV/` and the placeholder `Factory` are refused,
  as an agent cannot resolve them), a boolean per collector (`installed_apps`, `middleware`, `msi_packages`,
  `pkg_inventory`, `runtimes`, `windows_optional_features`) and a priority 0 to 1000. A window needs a
  whole-day interval: the agent fires a window once per local day, so a 25 hour interval with a window
  has no meaning. `installed_apps` cannot be turned off by a document. The roadmap's `evidence`
  collector has no plugin in the tree, so it has no key.
- **Resolution** (pure, `collection_settings_resolve.hpp`). The root group's document is the fleet
  default layer and never a competing candidate: every device is a member of the root group and groups
  created without a parent sit beside it at depth 0, so a competing root document would win every
  creation-time tie against a top-level group. A branch is a group the device belongs to, not a
  document: a membership group that is an ancestor of another membership group is dropped, so a
  device in a group and in its descendant resolves through the descendant whatever the priorities.
  Each remaining branch's winner is the nearest group (itself, then its ancestors, excluding root)
  with a document; an ancestor's document therefore competes for a sibling branch that has none of
  its own (a device in G1 and G2, both children of X, with a document on X and on G2, compares X
  against G2). The branch winners are chosen between by priority (higher wins), depth (deeper
  wins), group creation time (older wins), group id (smaller wins). The kill-switch snapshot is applied last and
  always wins; the host route reads the all-OS layer only, and a degraded kill-switch read is a `503`,
  never a document with collectors off. The per-OS withheld set belongs to the settings push, which
  knows the target OS.
- **Versions.** `document_version` is the SHA-256 of a fixed-order canonical text including priority
  (so `expected_version` catches a concurrent priority-only edit); `effective_version` hashes the
  resolved fields only (interval, window, zone, sorted switches with the overlay applied), with no priority,
  source group or timestamps. Golden vectors are pinned in `test_collection_settings_resolve.cpp`.
- **Read rule.** A stored row whose `plugins_json` does not parse, holds a non-boolean or an unknown key,
  whose `version` is not 64 lowercase hex, or whose scalar fields fail the validator is `Corrupt` (a
  `503` with no retry hint), never a default document. A
  missing known collector key reads as that collector's fleet default (on), and the stored `version`
  is returned as written.
- **Writes.** Create is `INSERT ... ON CONFLICT DO NOTHING RETURNING`; replace is `SELECT ... FOR
  UPDATE`, a version compare, then `UPDATE ... WHERE version = $n RETURNING`. A stale version is a
  conflict (`409`), never last-writer-wins. A create is refused once 20,000 documents exist, the cap
  the list read enforces. History keeps the newest 200 rows per group, trimmed by count in the write
  transaction.
- **Hard requirement on the settings push.** The agent must honour an interval of 1 hour to 7 days, run
  a window only at a whole-day interval of 24 hours or more in whole days, apply the IANA zone, honour
  the per-collector switch, and reject any setting it cannot honour, then report the effective version
  it applied. Until the push lands the settings have no effect on any agent.

### 2026-11-09 — the lookup read surface: v3 columns, components, and totals (SAM-17, schema v12)

**Decision.** The first read surface that returns the v3 columns. `GET /api/v1/inventory/software`
rows gain `hostname`, `last_seen`, `status`, `last_confirmed_at`, `install_type`, `install_scope`,
`install_location` and `instance_key`, and a new `GET /api/v1/inventory/software/components`
reads the component store (`software_components`, schema v11) the same way. One call answers
the lookup question for an application or a component: how many installs, on which devices,
polled when, in what state.

- **Row status.** `status` is derived from the row's own collection facet (`software_facet_state`
  for the row's `source`; `components` for a component) by ONE rule: `disabled` when the
  facet is switched off, `current` when it last reported a `full` or `delta` section, `unconfirmed`
  otherwise, including a device with no facet record. The rule is one SQL fragment
  (`kRowStatusCaseSql`) used by the reads, the status filter, the rollup and the live totals, and
  its C++ twin is pinned equal to it by a test over every (status, enabled) pair. An unconfirmed
  row may be stale or missing and is never proof of absence; it is returned by default. (Amended
  2026-12-30: the age rule.)
- **Totals.** `totals` is `{installs, devices, as_of}` (components: `{instances, devices,
  devices_unconfirmed, as_of}`). `installs` and `instances` count install ROWS everywhere (a
  device with two architectures counts twice), `devices` distinct devices, so a rollup-served and a
  live figure agree on one definition. Application totals come from the hourly catalogue rollup
  (the name-only grain, which gains a `row_count` column) unless a version filter is present, in
  which case they are ONE live aggregate over the version set (never a sum of per-version distinct
  counts). Component totals come from a new hourly `component_rollup` (one row per kind and name,
  refreshed by the existing rollup thread with its own advisory lock and keep-last-good), or are
  live for a version filter or no kind. Totals are served only to an unfiltered caller for an
  exact name; ADR-0017 records why a confined caller gets rows and `totals_omitted: "scope"`.
- **Version range.** `version_min` / `version_max` resolve against the title's distinct versions
  within the caller's scope (the gate's `VisibleSet` pushed into the read; an unfiltered caller
  reads the fleet) under the catalogue comparator into a version set, for every caller; a title
  at the 2000-version read cap in that scope is refused. The set is a predicate only. The distinct
  versions are read LIVE (`installed_software` for a title, `software_components` for a component,
  5 s bounded, the name indexes), never from the hourly rollups: a rollup lacks a version first
  reported since its last refresh, which would drop that version from the set and serve a live,
  exact-looking zero for software that is installed. The scope is pushed into this read for the
  same reason the totals are withheld (ADR-0017): a fleet-wide cut would make the refusal a fact
  about devices the caller cannot see, so a confined caller is answered for a title with 2000
  versions outside its scope exactly as for an unknown title.
- **Schema v12.** `catalog_rollup.row_count` (constant default, metadata-only; the migration also
  sets the catalogue stamp back to `building` so no reader sees a zero row count beside a non-zero
  device count), the two component rollup tables, and `software_components_name_idx`. The index is a plain `CREATE INDEX` in the ladder transaction:
  `software_components` is empty in every deployment until an agent emits component rows (the
  server apply path is live, the producer ships later), so the build holds its lock for no
  measurable time.
- **Component rollup ceiling (recorded, not fixed here).** `refresh_component_rollup` is one
  `GROUP BY kind, name` with a `count(DISTINCT agent_id)` over `software_components`: measured at
  44-47 s for 8.8M component rows (en_US collation, 4 MB and 64 MB `work_mem` alike), so it meets
  the flat 60 s statement limit near 11M rows (about 1M devices with 10 components each); past
  that the first refresh never completes and the kind-and-name totals stay `building`
  (keep-last-good; rows and live totals are unaffected). Latent today: the table is empty until
  the component producer ships (SAM-40). A per-(kind, name, agent) pre-aggregate ran the same
  refresh in 8.2 s and is the recorded upgrade path.
- **Recorded limits of the lookup surface (recorded, not fixed here).** (1) The live
  version-set totals and the version-range reads (`installed_software_version_set_totals`,
  `installed_software_distinct_versions`, `component_versions`) run under the 5 s statement
  bound with no in-flight bound of their own (`/crypto` has one): about 3 requests per second
  of 5-second reads can pin a 16-connection pool, which audit and revocation share; the figure
  is 5 s divided by 16 leases, not measured. On a title above about 5M rows the live read times
  out every time, so that `503` is deterministic and retrying does not clear it (the rows are
  still served by paging or export). (2) The range read pushes the caller's whole scope as one
  array with no `kScopePushdownMaxIds` cut (a cut distinct set cannot be post-filtered without
  re-leaking the fleet property), so a confined caller with 100k or more devices sends a
  multi-MB parameter per range request and the same 5 s bound caps it; cost at 100k and 500k
  ids is unmeasured. (3) Rollup alerting shares the catalogue rollup's pattern: a peer holding
  the advisory lock makes a replica's refresh a skip that counts as success and stamps the
  liveness gauge, so replicas whose tick offsets alternate the lock winner, each timing out,
  keep both `YuzuInventoryComponentRollup*` rules quiet while the totals age; a worker that
  never started exports no series at all, and a throw in the catalogue leg (none expected, the
  store returns bool) skips the components leg with no `error` increment. (4) The wide-scope
  cursor's `skip` reaches `OFFSET` on the unbounded installs page read and a forged value can
  hold a pool lease to the 30 s statement timeout; this is the pre-existing `read_devices_page`
  behaviour moved verbatim into `read_scoped_page` (base `software_catalogue_model.cpp:865` and
  `software_inventory_store.cpp:2268`), not introduced here. (5) A maximum-width CSV export
  (1024-byte fields in 22 columns, 10,000 rows) can reach about 200 MB per request by cap
  arithmetic; the measured exports used typical rows. Each is a candidate issue; none changes a
  served figure.
- **§8 re-opened for the first read-back of slot 13 and the component path.** `install_location`
  (and a component's `path` and `anchor_app`) is served by both routes and their CSV exports to
  every caller the gate admits with `Inventory:Read`; a confined caller sees only the paths of its
  own rows, and a service-scoped token only those of its service's devices. Classification is
  unchanged (operator-tier, a machine-scope path that can still name an account's directory, the
  `list` column's class); retention is unchanged (erased with the device by `delete_agent`, kept
  lower-cased in `software_changes.identity_key` for 400 days). The server cannot minimise the
  value at read or store time without breaking the v3 hash agreement, so the control for
  `install_location` is the agent writer's allowlist: the agent-side blob-v3 writer
  (`installed_software_v3.cpp`) keeps a location only under a machine root (`kMachineRoots`) and blanks every
  other path, fail closed, and tests that no profile path is emitted. A component's `path` and
  `anchor_app` carry NO allowlist yet: the component writer only clamps them
  (`component_normal_form`), and the SAM-40 producer must apply the same machine-root allowlist
  with a no-profile-path test before it populates them. This read surface therefore depends on
  the SAM-15 writer shipping alongside it; until it does, no agent sends slot 13 or component
  rows and both fields are empty. An agent that does not apply the allowlist (older, forked or
  hostile) can place a per-user path here; the row is still served as sent, which the manual
  states beside the field.
- **Not changed.** The MCP `query_installed_software` rows keep their 14 fields; the twin is a
  later change (recorded in `docs/api-parity-ledger.md` and as the 2026-11-09 entry of the
  ADR-1005 exception ledger, revisit by 2026-12-31).

### 2026-11-09 — the agent's blob-v3 writer, and drivers as a daily-sync section (SAM-15)

The agent now writes the sectioned report the server has accepted since the 2026-11-04 Updates, and the
v2 writer (`installed_software_canonical_blob`, `ConstrainedPolicy`, `accept_partial` and the
`withheld` adapter status) is deleted. It is a hard cutover: this build's agent and server move
together, the agent has no v2 path to fall back to, and the server's v2 parser stays only for blobs
from older agents (it is untouched). The writer is
`agents/core/src/installed_software_v3.{hpp,cpp}` (pure: records, hashes, planning, serialising) and the
collector in `sync_source_installed_software.cpp`.

**One section per source.** The facet of a section is the source's `plugin.action`, which is also
the `source` of every row in it. A source that answered in full is `full` the first time and after
any `need_full`, then a `delta` against the last acknowledged set, and no section at all while its set
is unchanged; any other answer is a status-only section (`constrained`, `timeout`, `oversize`,
`not_collected`) that costs only that source. A status-only section is sent when its status and token
differ from the ones the server last acknowledged for that source, and not again while they stay the same
(memory only: a restart, or a reconnect, which rebuilds the collector, costs one resend, which the server's upsert makes harmless), so a host with
sources its OS cannot collect still sends the report hash alone on a quiet day. The sources run one at a
time, in the collector's table order, and the daily sync never starts a second detached worker inside a
plugin (an operator dispatch of the same plugin is not held by this flag): the single-flight slot is per
plugin, so the three `pkg_inventory` sources (and the three `runtimes` ones) share one (see Bounded
workers).

**Rows.** A `+` record is the 16 wire slots of the stored form: every field through `clamp_field` (scrub to
UTF-8, clamp to 1,024 bytes on a codepoint boundary, then strip 0x1F, 0x1E and NUL, the one preparation
step), a canonical epoch (`0` and rpm's `(none)` are written empty) and release (`(none)` is empty), a
`install_location` kept only under a machine root, the facet as `source`, and a publisher that is never empty (the
declared vendor, else `via:<ecosystem>`, applied by the planner to every row it plans and clamped like
every other field). The planner normalises ONCE and the writer transmits exactly the bytes the planner
hashed; the stored form is a fixed point of its own normalisation (`machine_install_location` iterates
its passes to stability), so a row normalised again on either side is the same bytes. Rows are
sorted and de-duplicated in the server's comparator order (the 15 stored fields in wire order, location
before `package_id` and `source`). The section hash, the row hash (the server's `instance_key`), the
`v3:` report hash and the component record, row hash and section hash reproduce the server's recipes
byte for byte; the golden vectors of `tests/unit/server/test_software_inventory_store.cpp` are pinned in
`tests/unit/test_installed_software_v3.cpp`. No plugin produces component rows yet (the evidence
collector is a later change), so the component functions are shipped and pinned, not called.

**The delta rule.** A `delta` is `+` for current rows whose hash is not in the acknowledged set and `-` for
acknowledged hashes that are no longer current, with `base` the acknowledged section hash and `expect`
the hash of the current set (emitted on every `delta` `S` record; the server refuses a delta without
it). A delta that would carry more than 20,000 `+` or `-` records, or more bytes than a section may
occupy, is sent as a `full` section instead. An acknowledged pair that is not self-consistent (the same
row hashes under a different section hash) is not trusted: the facet is resent in full.

**State and commit-on-ack.** The acknowledged set of a facet is one KV value,
`sync.installed_software.<facet>.acked` = `<section hash>\n<concatenated sorted 64-hex row hashes>`,
written by one `kv_set` (one SQLite statement, so the hash and the set commit together), plus
`sync.installed_software.<facet>.need_full` (a torn write there costs one extra full section; the
server's base and `expect` checks are the backstop). A value that is not exactly that shape reads as no
acknowledged set, so the facet is sent in full. Nothing is written when a collection is made: the
scheduler's `on_ack` hook commits what the last blob carried, after the server answered, and discards it
when the RPC failed. A `full` or `delta` section that was acknowledged replaces the facet's set. A status-only
section that was acknowledged **erases** the facet's set, because the server refuses a delta over any
facet whose stored status is not `full` or `delta` (it clears a section hash only over `disabled`), so the
first row-bearing section after any status-only section is always `full`. The held set the agent claims
in its report hash is the facets it holds a set for, less those it sent status-only in this call, plus
those it sent `full` or `delta`.

**Acknowledgement and forced sends.** The scheduler matches a nack token that equals the source name or
starts with `<name>:`. The whole-source token marks every facet `need_full` and makes the next send
full (`SyncSource::on_force_full`, called before `collect()` in both tick passes whenever the
scheduler is about to send full: `request_now`, a whole-source nack or the weekly floor (not for this
source), so a forced blob always carries a full section per facet, and every status-only section again,
and never a header-only blob, which the server's parser refuses). A never-acknowledged report hash sends
the blob but does not call it: a facet with no acknowledged set is full by the collector's own rule, so first
contact is full without it. A per-section token (`installed_software:<facet>`) marks only that
facet `need_full`; the scheduler does not force the other facets, and it consumes a force that was owed
(the forced blob was delivered and attributed per section) while leaving the report hash unacknowledged, so
the retry is the collector's persisted `need_full` for the nacked facets alone: facets already acknowledged
are not re-sent, and a section deferred by the call caps is sent on the next tick. `SyncSource::wants_blob` is OR-ed into
the full decision after the hash comparison and is true whenever a collection wrote any section, so a
status or token change reaches the server although the held-facet hash did not move; on a quiet pass it
is false and the report is the hash alone.

**No weekly full resend (`SyncSource::no_full_floor`).** The source is exempt from the scheduler's 7-day
full floor (roadmap R3: no weekly forced full for v3); a force and a whole-source nack still send the
blob, full for EVERY facet, and a never-acknowledged hash sends it full for every facet the agent holds
no acknowledged set for. Divergence heals without a floor: the server recomputes each
section's hash after every apply and refuses a delta over a base that no longer matches, answering
`installed_software:<facet>`, which the agent resends in full, and a facet with no acknowledged hash is
always sent in full. The report hash covers only the facets the agent holds, so a facet the server lost is
named by the next mismatch. A per-source pause knob to restore the weekly full temporarily is not built:
nothing measures the `need_full` rate yet, and the exemption is one flag on the source.

**First contact larger than a call.** A call carries at most 20,000 `+`, 20,000 `-`, 20,000 `comp` and 3 MiB.
Status-only sections are written first, then row-bearing sections in table order; one that would cross
a cap (it fits alone) is **deferred**: not written, not claimed held. `SyncSource::has_more` is then
true and a clean acknowledgement re-fires the source after `kMinTickSeconds` (30 s) instead of at its next
slot; the collected rows are reused for `kPassCooldown` (10 minutes), so the follow-up calls do not dispatch
the plugins again. A source whose rows exceed 20,000, or whose full section exceeds the section budget
(3 MiB less the header and a status record for each possible section), is `oversize` with token
`rows=<n>` or `bytes=<n>`: it is intrinsically unshippable and is neither deferred nor split.

**Bounded workers.** Each source runs on a detached worker bounded by its time limit (`installed_apps`,
`windows_optional_features` and `hardware.drivers_inventory` 120 s, the rest 60 s). The single-flight flag
and the outstanding-worker count live in one object owned by the agent, not by the source (the source is
rebuilt on every reconnect while a worker abandoned at its limit may still be inside a plugin). The flag is
per **plugin**, not per action: a plugin is one object with shared state, so a worker of any of its actions
that is still inside it means a second thread must not enter it through a sibling action either, and the
outstanding count is the number of plugins with a worker in flight. Dispatch is strictly sequential, so only
abandoned workers accumulate, one per plugin: until the two-at-once pairing of the binary-evidence plugin lands
(see "Not in this change"), the number of workers inside plugins at once is bounded by the distinct plugins in
the action table (and by the process-wide ceiling of `bounded_wait.hpp`), not by two. The flag is released by a
guard inside the worker when it physically returns. Every source of a plugin whose worker is still running
is `timeout` with token `busy` (each facet still reports for itself). That is a status-only section, and a status-only
acknowledgement erases a facet's acknowledged set, so a healthy sibling of a hung action is sent in full once the
plugin answers again (an accepted cost). A bounded call that could not start (the outstanding-call ceiling or thread creation)
is `timeout` with token `rejected`; the ticket inside the never-invoked closure ends the flag (below). **Teardown:** after the worker threads
are joined and before any plugin `shutdown()` or unload, on both teardown paths of the agent, the agent
waits `kOrphanDrainGrace` (3 s) for the count to reach zero and otherwise logs and exits with code 3
(`hard_exit.hpp`), the F3 precedent for a detached worker: a plugin is never shut down under a
worker still executing it. A plugin that never returns therefore makes the restart a hard exit. The
sync thread is joined on every reconnect and on shutdown, so it can wait out a source's time limit; the
shutdown watchdog (20 s) is shorter than 120 s, so a stop that lands inside such a wait ends in that
watchdog (exit code 4), exactly as an unbounded in-process collection did before this change. A
reconnect joins the sync thread, and the pass runs its sources in sequence with no stop check between
them, so a reconnect waits for the SUM of the limits of the plugins that newly stall in that pass (up to
about 600 s when every one does: three at 120 s and four at 60 s; a plugin already `busy` costs nothing),
with the agent disconnected meanwhile (no Subscribe stream, no commands). That wait is a recorded limit,
not fixed here: it needs a plugin hang AND a disconnect inside the same pass, it is bounded by the sum
above, and a stop check between facets would be a new `SyncSource` hook, so the seam is left as it is.
On Windows the hard exit precedes the service's stopped report, so
the Service Control Manager's recovery action restarts the agent after 60 s even on an operator stop
(three restarts a day at most; systemd and launchd honour an operator stop). The single-flight flag is
RAII: `CollectorWorkers::admit` returns a ticket that rides in the worker closure and is moved into a
local at the worker's entry, so the flag ends when the worker returns or throws, and a closure never
invoked (a Rejected bounded call, or an allocation failing before it) ends it when the closure is
destroyed; no path clears it by hand.

**Retired policies.** `ConstrainedPolicy`, `accept_partial` and the `withheld` status are removed.
Every degraded answer is a status-only section: a non-zero return, a truncated capture, a
`constrained` status row, a typed PARTIAL completeness (the provenance is the token), an answer that
declared no completeness at all (UNKNOWN is never read as FULL: token `unknown`, counted in the
heartbeat tag `yuzu.sync.installed_software.completeness_unknown_total`, a per-device heartbeat tag which no server page, API or fleet gauge returns yet; every plugin of the table
declares `OK`/`FULL` on a clean pass, so this fires only for a plugin that stopped declaring) and an
`installed_apps` listing with no rows (`no_rows`; never a deleting `full`). The server keeps the facet's rows
and reads them as unconfirmed (R23) until a `full` section confirms them again. This changes what a
constrained `runtimes.python` or `middleware.ibm_mq` read does (the rows were removed under v2) and what a
constrained `runtimes.dotnet`, `runtimes.jvm` or `pkg_inventory.managers` read does (the rows it had seen were
kept and the rest removed): none of them replace or remove rows now. To retire a facet's rows the writer
sends `full` with no rows, which only a clean `supported` answer with zero rows produces.

**Row 1.4 (completeness).** `installed_apps.list_inventory` and `windows_optional_features.list` declare
`OK`/`FULL` on a clean pass (on every OS leg of the first, through the one `emit_inventory` chokepoint) as
they already declared `CONSTRAINED`/`PARTIAL` on a degraded one. The `inv|` row gains a 14th token,
`install_location` (the Windows `InstallLocation`, the macOS `.app` path, empty on Linux; a `|` in it is
written as U+FFFD), which the collector reads as wire slot 13. On Windows a failed read of the agent
identity's own `HKCU` Uninstall key never degrades the machine-scope collection, and the `WOW6432Node` view is absent
only on a 32-bit OS.

**No per-user paths (ADR-0016 section 8): slot 13 is an allowlist.** The writer
(`machine_install_location`, `installed_software_v3.cpp`) canonicalises the collector's value first (quotes and
padding trimmed; the Win32 `\\?\` and `\\.\` prefixes dropped; `\` and `/` both separators under a drive
letter, `/` alone on a POSIX path (where `\` is a filename byte, so `x\..` never climbs, and a path that
leads with `\` and has no drive letter has no recognised shape and is blanked), runs collapsed;
`.` dropped and `..` resolved, an escape past the root refused; trailing dots and spaces stripped per
Windows segment; the macOS `/System/Volumes/Data` firmlink folded; compared without regard to case; the
pass is repeated to a fixed point, at most `kV3MaxCanonicalPasses` (8) times, and a value still moving at
the cap is blanked) and
then KEEPS it, in one spelling (the segments' own case is kept), only when it sits under a root of the one table `kMachineRoots`: Windows
`Program Files`, `Program Files (x86)`, `ProgramData` and `Windows` under any drive letter; macOS
`/Applications`, `/Library`, `/System/Applications`, `/Developer`; `/opt` and `/usr` (macOS and Linux);
Linux `/snap`, `/var/lib/flatpak`, `/nix`, `/app`. Everything else is blanked, fail closed: a home under
any root or volume (`C:\Users`, `/home`, `E:\Profiles\alice`, `/Volumes/<label>/Users`, `/var/home`), a
UNC path (a home share cannot be told from an application share), a drive-relative `C:Users`, an
unexpanded `%ProgramFiles%`, an 8.3 name (`PROGRA~1`), an NT object spelling (`\??\`, `\\?\Volume{...}`,
`GLOBALROOT`), a bare name, a control byte. A location outside the roots (`D:\Apps\Foo`, `/Volumes/Data/Apps`)
is therefore not reported; the row's name, version, publisher and hash are, and two same-version installs
of one product in non-allowlisted folders collapse to one row. The decision (2026-11-09) replaced a blacklist
of home roots, which a probe showed leaking through quoting, padding, doubled separators, dot segments, 8.3
names, NT prefixes, relocated profile roots and `/Volumes`; a blacklist on installer-authored text is
fail-open, an allowlist is not. The blanking is part of the stored form, so it also keeps one app installed
under two accounts one row, and a kept location is written in one spelling, so quoting or separator variants
of one folder are one row too. The rule is lexical: a kept path is not checked below its root, nor for links or
junctions, and a path under a machine root is accepted as machine-scope whatever it names (`/opt/users/alice/app`
is kept; so is a POSIX-shaped value that carries a literal `\` after a machine root, such as `/opt/x\..\..\Users\a`: it is the installer's own text, `\` is a filename byte on that shape and does not climb, and only a Windows host would read it as a rooted path). The mount-point redaction above (`mount_entry_is_personal`) stays a personal-roots
rule (it redacts, it does not select); a shared canonical form for both is a follow-up. Customer-configurable
extra roots are a follow-up. `tests/unit/test_installed_software_v3.cpp` pins every probed spelling and the
kept machine paths through both `v3_record` and `plan_section`.

**Drivers are a daily-sync section.** This reverses the 2026-11-03 statement that
`hardware.drivers_inventory` is not a daily-sync source. It is the eleventh and last row of the collector's
table: kind `driver`; ecosystem `windows` on the WMI leg (publisher the driver provider, else the signer;
version, date and signature state from the row; class, INF and hardware id are not carried) and
`kernel_module` on the Linux leg. The Linux provider is the fixed literal `kernel`, a label for the
source rather than a vendor, so it is not carried and a module is `via:kernel_module`; macOS answers
`unsupported` and is `not_collected`. The server adds `driver` to the kind vocabulary (the catalogue
table, the REST and MCP filters), `kernel_module` to the ecosystem table (family `linux`), and the source to the
source and install-type tables (`driver`). Drivers get no CPE treatment: `is_os_native` routes the kind and the ecosystem to
the lane that identifies but does not assess.

**State size.** An acknowledged value is at most 64 + 20,000 x 64 hex characters (about 1.3 MB) per facet and
about 14 MB for eleven facets in the worst case; typical hosts hold 100 to 300 KB. A more compact form is a
later change if a measurement asks for it.

**Not in this change.** The component facet (no plugin produces it; its writer clamps `path` and `anchor_app` but
applies no machine-root allowlist to them, so SAM-40 must canonicalise each component once, apply the allowlist
there and pin planner-vs-wire equality for component sections as the installed-software tests do), the settings
push of the 2026-11-05 Update, the binary-evidence plugin and its two-at-once pairing, the
`software_evidence.list_inventory` source (no such plugin exists; it is deferred with the component
facet), the `disabled` status (nothing in the agent turns a facet off yet), and a per-source off switch: drivers
can be stopped only by the `hardware` plugin's kill switch, and the collection-settings document
(`collection_settings_resolve.hpp`, six plugin keys, a missing key is a 400) does not carry a `hardware` key,
because adding one changes the PUT contract for every existing client and belongs with the settings push.
Two recorded limits of the writer: component records are still normalised inside `serialise_section`
(idempotent, and unreachable until a producer exists; the component change plans them pre-normalised and
drops that call), and the agent tests' server oracle is a test-local copy of the server recipe (the agent
tests cannot link the store), so the server's golden vectors stay the cross-pin and both change together.

### 2026-11-14 — the lookup read surface: purl, and `vers:` ranges (SAM-43)

**Decision.** The REST lookup reads return and filter by the row's Package URL, and both lookup
routes accept a `vers:` range. No schema change: the `purl` column and its partial index
`installed_software_purl_idx` landed in schema v10 with the v3 apply path.

- **purl on the installs route.** Rows carry `purl` (`null` when the stored value is empty: the
  device has not yet sent a v3 report, or its ecosystem has no registered purl type) and the CSV
  export gains a 23rd column, `purl`. `purl=` is a byte-equality filter on the stored canonical value (no prefix, no
  case folding; it must start `pkg:`), emitted as `purl = $n AND purl <> ''` so the partial index
  qualifies for every plan; the `agent_ids` scope push-down still applies, so a confined caller
  gets complete pages. A purl filter makes `totals_omitted` read `filters`. The components table
  has no purl column, so the components route takes `vers` only.
- **One range evaluator.** `vers_range.hpp` (pure) parses `vers:<scheme>/<constraints>`, sorts the
  constraints under the comparator, refuses a duplicate version or two lower or two upper bounds
  in a row, and applies the VERS containment algorithm. `version_min` / `version_max` are read as
  `vers:generic/>=min|<=max` when min is not above max (a min above max matches nothing), so
  every range reaches the live distinct-version read through the same `resolve_version_range`,
  with the kCatalogRowCap refusal and the empty-version rule unchanged (a row with an empty
  version is outside every range, `*` and a `!=`-only range included). `vers` needs `name` with `match=exact` and cannot be combined with `version`,
  `version_min` or `version_max`.
- **Schemes.** `generic`, `semver`, `maven`, `npm`, `pypi` and `nuget` are evaluated, all under
  the one catalogue comparator (`catalog_version_compare`), which is a recorded approximation:
  a scheme's own ordering at the edges (Maven qualifiers, PyPI post and dev releases, written
  epochs) can differ. `deb` and `rpm` are refused by name as not supported yet, any other scheme
  is unknown; both are a `400`, never an unbounded match. The text is bounded (1024 bytes, 32
  constraints), carries no control byte or space, and an error never echoes the input.
- **The CVE matcher shares only the interval core.** `nvd_version_in_range`'s bounded branch calls
  `vers::in_interval` once for the inclusive pair and once for the exclusive pair under
  `nvd_version_compare`; results are identical (pinned by `test_nvd.cpp`). The matcher's
  comparator, its epoch stripping and its CPE `exact` rule are untouched.
- **Parity.** REST ships before the MCP tool; the gap is recorded in `docs/api-parity-ledger.md`
  and tracked by #7749, which rides with #7396.
- **Export width.** The maximum-width installs export is now 23 columns with a `purl` of up to
  2048 bytes, about 245 MB per request by the same cap arithmetic as above (22 x 1024 + 2048
  bytes, 10,000 rows).

### 2026-11-14 — the host, change-feed, summary and plugin-health read surface

Five REST v1 reads over the typed installed-software store, all `Inventory:Read` through the fleet-read gate as the sole authority, all audited per page, all `503` with a retry hint on a degraded read and never an empty `200` (§7):

- `GET /api/v1/inventory/software/hosts` and `/hosts/{agent_id}`: reporting devices ordered by `agent_id`, each with its facet state rows. The host detail answers an unknown device, a device that has never reported and a device outside the caller's scope with the same `404`, decided before any store read for the out-of-scope case, so the response does not say whether a device outside the scope exists.
- `GET /api/v1/inventory/software/changes`: the change ledger, scoped on every page.
- `GET /api/v1/inventory/software/summary` and `/plugin-health`: fleet aggregates.

**Settle window and feed order.** The feed publishes a row only once its `observed_at` is more than 60 seconds old (`stable_before` = now minus 60 seconds, returned in the response) and is ordered `(observed_at, change_id)`; the keyset anchor is that pair taken from the last row served. `change_id` is assigned at insert and `observed_at` is the writing replica's clock, so a `change_id`-only anchor could step over a lower id that becomes visible later. The cursor is bound to `since`, `agent_id` and `kind` but not to `stable_before` (which moves on every request), so it stays valid on the next request.

**Lateness contract (decided, not a defect).** There is no watermark. A row that commits more than 60 seconds after its own `observed_at` lands behind a cursor that has already passed it and is not delivered to a consumer walking forward. Recovery is a re-read with `since`, de-duplicating on `change_id`. Ruled at the plan gate in preference to a watermark. Nothing yet counts rows that breach the window; that measurement is tracked by #7766, and the window or a watermark is revisited from it.

**Known limits (tracked, not defects).** The hosts `q` search matches the device roster (seen in the last 30 days, the newest 100,000), so a roster cut at the cap is served with `roster_truncated` and `roster_cap` and a device quiet for over 30 days is listed with a null hostname and not matched; matching agent ids in the store is #7790. For a caller confined to more than 10,000 devices the change feed continues on the shared wide-scope cursor (last row served plus a count of passed-over rows, refused above 100,000 as a `400`), so a row deleted inside the passed-over span between two pages can make the next page skip a row; recovery is a re-read from an earlier `since`, de-duplicating on `change_id`, and the replacement is #7789.

**Snapshot and confinement rule.** The summary and plugin-health figures for an unconfined caller come from one in-memory fleet snapshot, recomputed by the catalogue rollup thread on its hourly tick; a failed recompute publishes nothing and the last good snapshot stays, and the same tick sets the `yuzu_software_facet_*` gauges. The snapshot is fleet-wide and is therefore served ONLY to a caller whose scope is unconfined. A confined caller is never given a figure derived from the snapshot: with up to 10,000 visible devices the figure is computed live over exactly those devices, with the scope pushed into the query; with more, the blocks are `null` with `omitted` of `scope`. A block whose input is absent renders `null` with `omitted` of `scope` or `building`, never zeros. The catalogue block is the fleet rollup's own figure and is given to unconfined callers only.

**Dropped from the earlier read-model plan, with reasons.**

- Tombstones for removed packages: dropped. A removal is already a hard delete plus a `remove` ledger row carrying the name, publisher and version, so no read needs a `removed_at` filter and the change feed is the record of removals.
- Reading the reserved slot 14 (`uninstall_string`): dropped. The slot stays reserved and empty in the v3 record (#5186), stays in the hash as an empty slot, and no read exposes it; nothing in the host or feed views needs it. (**Superseded 2026-11-21:** slot 14 is now the stored attribute field on the v3 path, see the 2026-11-21 Update; no uninstall string is collected, and the field is still on no read route.)
- A separate freshness field per row: dropped. The row `status` (`current`, `unconfirmed`, `disabled`) and `last_confirmed_at`, derived from the facet state, already say how fresh a row is, and the hosts read exposes both per facet. (Amended 2026-12-30: `status` also reads the age of the device's report.)
- Device record fields on the host rows (OS, serial, system UUID, MAC addresses, agent version): dropped. A host row carries `agent_id`, the roster `hostname`, `last_seen` and the facet states, the same hostname join the lookup rows use. The full device record is served by the hardware list under the behavioural-PII access audit (`emit_behavioral_audit`), while these five routes audit set-and-proceed, so joining those fields here would change this route's audit contract and data tier, which this change neither planned nor reviewed. The runbook sends the operator to `GET /api/v1/devices/{id}` for the OS and the agent version. Which fields belong on a host row is tracked by #7784.
- A `scope` parameter on the hosts list: dropped as unbacked, the same ruling that leaves `scope=expr` off the installs route; nothing in this read model resolves a scope expression. The hosts list reads `q`, `last_synced_before`, `limit` and `cursor` only, and the caller's gate scope is applied on every page, so a request cannot widen or narrow it.

The MCP twins of the five routes are not part of this change (#7765).

### 2026-11-16 — delivery of the collection settings to agents (`__sync__.settings`)

This closes the hard requirement of the 2026-11-05 Update: the stored settings now reach the agent and change
what it does. No proto field is added; the document and its version are entries in the command's existing string
`parameters` map. The server is built and deployed first, then the agents; the contract below is the only one, and
neither end carries handling for a peer that predates it.

- **Delivery.** The heartbeat is the only trigger; there is no push when a document is saved and no background
  job. The agent reports `yuzu.inv_settings_version` (the applied version, or the literal `none`) in its status
  tags. The server accepts only that shape (`none` or 64 lower-case hex), resolves the effective settings for the
  agent and, when the versions differ, sends one command. A `none` agent whose effective settings are the built-in
  fleet default is left alone. The server's copy of the stored settings (documents, group tree, kill switches) is
  re-read when older than 60 seconds (`kSnapshotTtlSecs`); an agent's group membership when older than 600 seconds
  (`kMembershipTtlSecs`); the same version is not sent to one agent again inside 300 seconds
  (`kMinRepushGapSecs`), while a changed version is sent at once. All server state is in memory and rebuilt from
  heartbeats, so a restart loses nothing.
- **The command.** Plugin `__sync__`, action `settings`, parameters `version` and `document`. The command id is
  `__sync__-settings-<epoch seconds>-<16 hex characters>`. It is a system-reserved push (the Guardian-push shape:
  `build_classified_command` with the system caller, `send_system_reserved`, then `forward_gateway_pending`), not
  a `dispatch_confined` dispatch, because `__sync__` is a protocol name and no agent advertises it as a plugin.
  No RBAC principal is consulted and the containment gate is bypassed like the other system-reserved pushes; it
  is counted as `yuzu_server_system_reserved_push_total{capability="__sync__.settings"}`, the fifth member of that
  closed set.
- **The document.** Text, every line ended by `\n`, in exactly this order: `v1`; `interval=<seconds>`;
  `window=<start_min>-<end_min>` or `window=none`; `tz=<IANA name or empty>`; then one
  `plugin.<name>=0|1` line per collector in ascending name order. The version is the SHA-256 of that text
  (lower-case hex). It is the effective version of the 2026-11-05 Update, so the server resolves, renders and
  hashes in one place and the agent recomputes the hash over what it received. Two golden vectors are asserted in
  both the server and the agent suites: every collector on with a one-day interval, no window and no zone
  (`666dcf4bcd68fb46f953c27319ea5711cb71023ead925bcd1531a1510f329431`), and the same document with
  `plugin.installed_apps=0` (`99e0dc3e698549c6cb149543982d0753c6401cbbd5408c29c060d767b3724561`), so a drift on
  either side fails a test on that side.
- **Registered apps and the kill switch.** The resolved document keeps `installed_apps` on unless that collector
  is kill-switched, and the server alone does that: the agent applies every `plugin.<name>` value as sent and
  adds no override, so a kill switch stops collection on the machine while the agent reports the version it
  really applied.
- **Agent refusals.** The agent applies nothing and answers FAILURE exit 2 with a reason when: a parameter is
  missing; the document is over 4096 bytes, empty or not newline-terminated; the version is not 64 lower-case hex
  characters; the first four lines are not `v1`, `interval=`, `window=` and `tz=` in place; the interval is not a
  plain integer from 3600 to 604800; a window is not `<start>-<end>` with `0 <= start < end <= 1440`, or is set
  with an interval that is not a whole number of days; the zone is over 64 bytes or has a character outside
  letters, digits, `_`, `/`, `+` and `-`; a plugin line is malformed, has an invalid name, a value other than 0 or
  1, is repeated or is out of order; one of the six collectors the server can switch has no line; or the version
  is not the SHA-256 of the document. Names the agent does not know are accepted and stored. It answers FAILURE
  exit 1, also changing nothing, when a KV write fails. Otherwise SUCCESS `applied|<version>`. Whether daily sync
  is running is not a refusal: with no scheduler (`--inventory-disable`, or the scheduler of a new connection is
  not yet published) a valid document is still persisted, held and reported in the version tag, and a scheduler
  started later runs on it, so the server does not send it again.
- **Persistence and restart.** The agent writes the document to the `__sync__` KV key `settings.document` and
  then the version to `settings.version`, and only then makes the settings live. A crash between the two writes
  leaves a pair whose hash does not match. At start-up the pair is read back and validated exactly like a live
  command: a valid pair is applied before the scheduler exists, so the first tick already runs on it; an absent
  pair is the default; an invalid pair is discarded, the tag reads `none` and the server sends the document
  again. A KV failure leaves the previous settings live. A reconnect keeps the applied settings.
- **Application.** The scheduler takes the interval and window for the `installed_software` source through
  `apply_settings`, drained on its own thread. It never forces a sync; when the interval or window changes and a
  fire is still ahead, that fire is re-placed to the agent's own next slot, and a fire already due is left to go.
  A windowed source with an interval over a day is placed at the window slot of the day one interval after a
  clean sync. A collector switched off is not dispatched and not served from the cooldown cache and writes the
  `disabled` section with the token `switched_off`; a collector that is on but not loaded stays `not_collected`.
  The `hardware` driver facet has no switch.
- **Time zone.** A named zone is stored and sent, but the window runs in the machine's own local time; the agent
  does no zone conversion and reports `yuzu.inv_settings_tz=machine_local` when a zone was sent. Zone conversion
  is deferred.
- **Failure handling, server.** A degraded read of the stored documents, the group tree, the kill switches, the
  agent's groups or the resolve sends nothing for that heartbeat and is counted in
  `yuzu_server_inventory_settings_push_degrade_total{reason}` (`snapshot`, `membership`, `resolve`); the previous
  snapshot keeps serving, and a failed refresh is retried after the TTL, not on every heartbeat. A kill-switch read
  that fails is a degrade, never every collector off. A send the registry did not accept is
  `yuzu_server_inventory_settings_push_total{result="undelivered"}` and its claim stamp is kept, so it is retried
  after the re-push gap; `sent` for a gateway agent is a queue, not a delivery. The reconcile hook runs under a
  shared lock in the heartbeat handler, and an exception from it is caught there, logged and counted in
  `yuzu_server_inventory_settings_reconcile_exceptions_total`; heartbeat ingestion carries on. A suppressed
  repeat is `result="suppressed"`. The hook runs synchronously on the heartbeat thread, as the quarantine hook
  does: one heartbeat per 60 seconds refreshes the snapshot (single flight, each read bounded by the store's
  acquire timeout), and a failed membership read is not retried for any agent for 60 seconds
  (`kMembershipRetrySecs`), so a degraded pool costs one acquire timeout per gap, not one per heartbeat.
- **Not in this change.** Push on save, a settings command for any source but `installed_software`, per-OS
  withheld collectors, carrying a per-OS or per-action kill switch (only the plugin-wide switch is carried,
  which is the one the effective-settings route shows), and zone conversion on the agent.

### 2026-11-21 — install-row attributes in wire slot 14 (SAM-46)

**Decision.** Slot 14 of the blob-v3 `+` record, reserved as `uninstall_string` since #5186 and always
sent empty, is now the **attribute field**: a validated `key=value` text that rides the synced install
row, stored on the server and covered by the section hash. The first key is `upgrade_code` (the MSI
UpgradeCode, the identifier shared by every version of one Windows product). The `uninstall_string`
reservation is withdrawn: nothing sends, stores or hashes an uninstall string, and slot 14 will not
carry one. SAM-45b (#8361) adds its keys to this field and lands after this change, with no new wire
change, migration or parser change.

- **Canonical form.** `key=value` pairs joined by `;`, keys in strictly ascending byte order, each key at
  most once, no leading or trailing `;`, no empty key or value, the whole field at most 1,024 bytes (the
  v3 field cap). The empty string means no attributes and is what the slot carried before this change. A
  value holds no `;`, no `=` and no control byte (`0x00-0x1F` and `0x7F`, which covers NUL and both
  wire separators, `0x1E` and `0x1F`). The validator checks and never repairs: a canonical value is
  returned unchanged and anything else is refused whole, so nothing is re-ordered, re-cased or trimmed
  into shape. The only step before it is the field step every slot gets, and the two sides differ: the
  agent's `clamp_field` scrubs invalid UTF-8, clamps the length and then strips `0x1F`, `0x1E` and NUL,
  so a canonical value with a stray wire separator or NUL appended is sent as the canonical value; the
  server's scrub-and-clamp only repairs invalid UTF-8 and clamps the length and strips nothing (a NUL
  is refused as `nul_byte`, and a stray `0x1F` or `0x1E` is a framing fault of the record, never a slot
  value).
- **One key registry.** `kAttributeKeys` in `common/include/yuzu/install_row_attributes.hpp` is a closed,
  name-sorted table of `{name, validator}` (a `static_assert` pins the order), and the same header holds
  `canonical_attributes`, `attribute_value` and `make_attributes`. The agent writer, the agent adapters
  and the server parser all include it, so there is one definition of what a row may carry. Version 1 of
  the table is `upgrade_code`, whose value is exactly `{8-4-4-4-12}` upper-case hex with the braces.
- **How a key is added.** One row in `kAttributeKeys`, in name order, with its validator, and a golden
  vector for the key pinned in both the agent and the server tests. That is the whole change: no
  migration (the column is free text), no parser change (the parser asks the table) and no wire change.
  #8361 lands after this change and adds its keys that way.
- **Indexing.** Wire slot 14 is field 14 of the parsed `+` record (the `+` kind marker is field 0) and
  index 13 of the sixteen-slot record both sides hash, between `install_location` (index 12) and
  `package_id` (index 14). The agent's `SwEntry.attributes` and the server's `SoftwareEntry.attributes`
  sit in that position, so member order stays wire order, and both comparators order rows by
  `install_location`, then `attributes`, then `package_id`, then `source`.
- **Agent.** `v3_normal_form` keeps a row's attributes, after the field step, only when they are
  already canonical and drops them otherwise: the writer never sends what the server would refuse,
  and the row then hashes exactly as if the slot were empty. The `msi_packages.list_inventory`
  adapter accepts a row of five or six
  tokens; a sixth token that is a braced GUID in either case becomes `upgrade_code={UPPER}`, and any other
  sixth token is ignored and the row is kept. This change added no producer: until the
  `msi_packages` producer change lands, nothing on the wire changes. That change is the
  installer-records one: the Windows `msi_packages.list_inventory` collector then sends the sixth
  token for a product named under exactly one upgrade code.
- **Server.** The parser keeps field 14 and refuses a section whose `+` record carries a value that is
  not canonical, with the new refusal `bad_attributes` (the `bad_version_source` precedent: that section
  only, its rows cleared, the other sections of the call apply). A refused section is resent in full,
  as every refusal is. Schema v13 adds `installed_software.attributes TEXT NOT NULL DEFAULT ''`: a
  constant default, so metadata-only on every supported Postgres version, no rewrite and no index. The
  comparator, the sixteen-slot record, the batched insert and the row load that recomputes a section
  hash all carry the column. `instance_key`, the SHA-256 of the record, therefore changes when a row's
  attributes change, and a `-` record names a row by it.
- **Hash agreement.** An empty slot 14 hashes to the bytes it hashed to before, so no stored row, no
  section hash and no held agent state moves, and no agent resends. A row carrying `upgrade_code` is
  pinned by one golden vector whose literal record bytes and SHA-256 are identical in
  `tests/unit/test_installed_software_v3.cpp` and `tests/unit/server/test_software_inventory_store.cpp`;
  both fail if either side moves.
- **Not in this change.** Any REST, MCP or UI field for `attributes` (stored, not yet on a read route;
  #8441 exposes `upgrade_code` on the installed-software read routes, then the MCP twin); any use of
  an attribute in `identity_key` or the change ledger (the ledger pairs rows by identity and
  version, so an attribute-only change at the same version writes no ledger event); the v2 path, where
  slot 14 is still parsed and discarded.
### 2026-11-20 — Linux dpkg and rpm rows are read from the package databases in-process (SAM-45)

**What changed.** The `installed_apps` plugin no longer runs `dpkg-query` or `rpm -qa` on Linux for
`list_inventory`, `list`, `query` or `list_per_user`. It reads the databases itself, read-only: the dpkg
status text (and the `status.d` directory minimal images use), and the rpm database in whichever format the
host keeps, sqlite (Fedora, RHEL 9 and later), ndb (SUSE) or Berkeley DB hash (RHEL 7 and 8). All three rpm
formats store the same rpm header blob, so one header parser serves them. `pacman` and `apk` keep their
subprocess legs. The readers live in `agents/shared` (`dpkg_status_parsers.hpp`, `dpkg_list_parsers.hpp`,
`rpmdb_parsers.hpp`, `pkgdb_budget.hpp`) and the POSIX shell is `agents/core/include/yuzu/agent/pkgdb_read.hpp` (the plugin's
`installed_apps_pkgdb_read.hpp` keeps only the bounded wrapper).

**What did not change.** The rows, the wire and the section hash. Every `inv|` and `app|` row the readers
produce equals, as a set, the row the subprocess path produced for the same database on every capture taken
for this change (eleven captures: Debian 12, Ubuntu 24.04, Fedora 41, AlmaLinux 8 on arm64 and on s390x,
AlmaLinux 9, openSUSE Leap 15.6 and Tumbleweed, plus a dense variant of Debian, Fedora and Leap). Eight of them are
committed, trimmed, as test fixtures (the dense variants are not); the eleven full captures were measured once through
`YUZU_TEST_PKGDB_FIXTURE_ROOT` and are not in the tree. There is no server
change, no resend and no change-ledger event on upgrade. The earlier text of this ADR that names the line
parsers (`parse_dpkg_inv_line`, `parse_rpm_inv_line`, `kRpmInvQueryFormat`, `parse_dpkg_list`,
`parse_rpm_list`) describes the OLD path: those functions are now test-only, kept verbatim in
`tests/unit/installed_apps_old_path_oracle.hpp` as the independent interpreter of the old path's captured
output. The rpm publisher rule (VENDOR, else PACKAGER, else the `via:rpm` label) and the dpkg rule (any
`installed` state, held packages included) are the ones the subprocess path applied.

**Deliberate differences.** None changes a row on any capture; each is a behaviour the old path had and this one
does not, or the reverse.

- The package manager is detected by its DATABASE file rather than its tool binary. A dpkg status is the answer only
  when at least one stanza is `installed` (the state both row mappers require): an empty one, or one holding only
  config-files, half-installed and other non-installed states, falls through to rpm. An rpm database that was read and
  holds no package does not end detection either: the next candidate directory is tried, and when none yields a package
  the host is read by the `pacman` leg (and, for `list_inventory` only, the `apk` leg) as before. The old path chose by binary and did not fall through;
  what is new is a database present without its binary.
- A tab, pipe or newline inside a Maintainer, VENDOR or PACKAGER value no longer truncates the value or splits
  the row (the separators are removed from an `inv` row, or escaped in a `list` row, at format time). A host that carries
  one has those rows hashed over the full value, so they are sent once more on the first cycle after upgrade; every
  other row and hash is unchanged.
- `list` renders an rpm header with no INSTALLTIME as `-` and one with no RELEASE as `VERSION-`, where the old path
  printed `(none)` for each (the `inv` row writes both empty, as before: the old path mapped `(none)` to empty there).
  Only a hostile or damaged header lacks either tag.
- A dpkg `Status` is accepted only as dpkg writes it: three lowercase words of dpkg's vocabulary (want `unknown`,
  `install`, `hold`, `deinstall` or `purge`; flag `ok` or `reinstreq`; state `not-installed`, `config-files`,
  `half-installed`, `unpacked`, `half-configured`, `triggers-awaited`, `triggers-pending` or `installed`) separated
  by single spaces. A word outside its table is `dpkg_status:corrupt` for the whole read, as it was for `dpkg-query`,
  which exited nonzero on it: a package is never silently left out of a roster published as complete. `dpkg-query` also
  read mixed case and repeated blanks, which dpkg never writes, so a hand-edited file of that kind is
  `dpkg_status:corrupt` until dpkg next rewrites it.
- A host whose packages live only in `/var/lib/dpkg/status.d/` (the layout minimal images with no shell use,
  which `dpkg-query` never read) now reports them: new install rows and install events for that host. Each
  package there is a control file with no `Status` field, plus a `.md5sums` sibling that is skipped; a present
  file is read as installed, and a file that does carry a `Status` is held to the same three-word rule. The
  converse is also new: a host with a healthy status file and one `status.d` control file that does not hold exactly one stanza, and that one in the installed state (a `not-installed` stanza beside it is ignored; unparseable, zero-byte and comment-only files are refused, and so is a second stanza of any other kind, or a single one in another state such as config-files or half-installed) is
  degraded (`dpkg_status_d:corrupt`, no rows) where `dpkg-query` ignored the directory, and the status file's own
  packages are withheld with it, because a roster without the `status.d`-only packages would be published as the
  host's complete one. Two control files that name the same package and architecture are refused the same way (the first would hide the other). The remedy is to restore the file (from the image, or by reinstalling the package that owns it; for a duplicate pair, the one that holds the other package's record), not to delete it or hide it with a leading dot: either drops that package from a roster then read as complete. Remove or hide a file only once it is verified extraneous.
- A symlinked leaf is refused where the tools followed it: a symlinked status file, `status.d` directory or rpm
  database file is `symlink_refused` (the directories above the leaf are reached by path and are followed, as before).
  An rpm candidate DIRECTORY that is a symlink is never followed and is skipped; when a database file exists behind
  such a link, the read is `rpmdb:symlink_refused` (a stat only; nothing is opened through the link; a link whose target the
  agent cannot search is `rpmdb:unreadable`, never taken for no database) instead of an empty list, unless the link resolves, by device and inode, to a directory whose database this reader read itself (an
  empty one counts). That is decided when a database is about to be accepted and, if none was, once every candidate has been tried, because on
  the older layout the sysimage link is seen before the `/var/lib/rpm` directory it points at; a populated directory read
  after a link that hides a different database is refused too. The current Fedora, RHEL and SUSE layout
  (`/var/lib/rpm` linking to the sysimage copy, which is read first) and the older one are unaffected; a link to a
  populated directory elsewhere is refused when it is seen before a populated database is accepted, or whatever
  candidate it is on when no candidate yields a package (an emptied database does not end the search). A link on a
  candidate later than the accepted directory is not examined (#8574). A regular file where an rpm
  candidate directory belongs is `rpmdb:not_regular`, not an absent database.
- An rpm sqlite database without its WAL sidecars is readable by an unprivileged account (measured on one
  AlmaLinux 9 image: `rpm -qa` fails there as `nobody`).
- **A running rpm transaction answers `locked` on ndb and Berkeley DB.** rpm rewrites those two files in place and
  every rpm writer holds its transaction lock (an fcntl write lock on `.rpm.lock`, beside the database) for the whole
  run, while a read-only `rpm -qa` was isolated from a writer by the library's own lock (ndb: a shared flock on `Packages.db`; Berkeley DB: the shared environment), which a raw reader of the file does not have. The
  reader takes the same precaution in the only way open to it: after the first change stamp and before the first
  read it asks `fcntl(F_GETLK)` whether a write lock on `.rpm.lock` would conflict, and a held lock is
  `<source>:locked` with no rows and the server keeping its stored ones. It never TAKES a lock, so it cannot delay
  rpm; a missing lock file means no transaction has run; a symlinked or non-regular one is its named cause, never
  "not locked". sqlite keeps its own isolation (a shared lock for a rollback journal, a snapshot for WAL) and does not
  consult it. The change stamp stays as the second line of defence. Residual: rpm's lock path is configurable
  (`%_rpmlock_path`), and a lock file moved out of the database directory is not seen.
- **A pending dpkg update journal answers `locked`.** `dpkg-query -W` replays `/var/lib/dpkg/updates/` in memory
  over the status file before it answers, so it printed the status MERGED with a run in progress, or left by an
  interrupted one until dpkg next runs. This reader reads the status file alone, which in that state is the
  pre-journal roster. It does not re-implement dpkg's record-replacement rules (multi-arch slots, a not-installed
  record deleting an entry): a name made only of ASCII digits in that directory (dpkg's own selection rule; `tmp.i` and
  every other name is ignored) is `dpkg_updates:locked`, with no rows, no fall-through to rpm and the status packages
  discarded as a `status.d` failure discards them. The directory is listed by name only (nothing in it is opened); an
  absent directory means no journal, and a link or non-directory in its place, or a listing that fails, is a named
  failure. The operator's remedy is `dpkg --configure -a` when no dpkg run is in progress. The check runs on any host
  with such a file, whether or not a status file or `status.d` exists, including an rpm host that carries a stale dpkg
  tree: no dpkg exists there to run, so the leftover record is removed by hand. A merged view can be added on top of
  this refusal later if wanted.
- A read that fails is a degraded acquisition with a NAMED reason, `installed_apps:<source>:<cause>`, in the
  result's provenance, the `list`/`query` error row and the agent log. The section token the daily sync sends
  is still the generic constrained one (`sync_source_installed_software.cpp` reads only the exit code) until a
  follow-up carries the reason end to end.

**Where it runs.** The whole read is one bounded call (`bounded_call_ex`, 20 s, the inner bound; the daily sync's
own outer bound is unchanged) on a worker, polled by the same deadline, by the plugin's stop flag and by the agent's
shutdown latch (`subprocess_cancel_requested()`, the latch the old subprocess leg polled), so an agent stop ends a slow
read at its next poll. `shutdown()` raises the flag and waits a fixed 5 s for callers still inside a read. What this
cannot close is `bounded_wait.hpp`'s accepted residual: a worker blocked in a kernel read that never returns can
outlive the unload (the ceiling on abandoned workers and the missing single-flight are #8364's). One trade is new: the
parsers now run INSIDE the agent process, where the old path isolated `dpkg-query` and `rpm` in a child, so a memory
error in a parser would take the agent with it. That is why every length is checked in 64-bit arithmetic before
anything is allocated, every loop is bounded, the sqlite connection is opened read-only with the untrusted-database
posture, and the parsers are tested against edited real databases.

**Failure semantics are unchanged in kind.** A degraded answer is rc 1 with no rows and CONSTRAINED/PARTIAL,
so the writer's status-only section keeps the server's stored rows (the `v3:` held-facet rule). Every limit
(20 s wall clock; 50,000 packages, which for dpkg is a cap on stanzas; 32 MiB of dpkg text in total across the status
file and `status.d`; 32 MiB per rpm header; 1 GiB of rpm headers read; and 8 MiB of text KEPT across the rpm headers
in total, charged apart from the bytes read because one stored string can be named by several fields of a hostile
header, so what a record keeps is a multiple of what it was charged for reading) and every damaged record
degrades the whole read instead of returning a shorter roster (except a Berkeley DB hash page that is zeroed or retyped to free or overflow, or whose item count and item-area start are both damaged, which has no checksum: #8545). Reading rpm signer data and non-installed dpkg
states onto the wire (slot 14 of the v3 record, which the server consumes without keeping) is NOT part of this
change; it needs a server change and is tracked as SAM-45b (#8361).

### 2026-11-29 — the component producer: one facet from one sweep dispatch

**Decision.** The component facet (`components`) now has a producer. The installed-software
source builds it as one more section of the v3 report, from the `sweep` action of the `components`
plugin, called once for each slice of the collection's pass (a hard stop of 60 seconds for a slice whose
own bound is 45 seconds, see the 2026-12-15 entry), never from the four on-demand actions: the time and
entry bounds hold per slice of a collection, not per kind. It is not a table row (its answer is a set of component rows, not software rows), so it
has its own state beside the table's (`components.acked`, `.need_full` and `.token`). The
`kinds` parameter of the dispatch lists the kinds whose switch is on.

- **The allowlist is applied once, and the planner is the one normalisation point.**
  `v3_component_wire_form` applies the machine-root allowlist of slot 13 to the component `path` (for a
  nested `<archive>!<member>` path, to the archive half alone) and empties an `anchor_app` that is not
  one folder name; a row whose path is outside a machine root is dropped and counted. The record the
  section hash and the row hashes are taken over is the record on the wire, because
  `plan_component_section` is the one normaliser of the facet and the writer copies its rows byte for
  byte. The first row of each (kind, path) is kept, as the server answers a repeated pair `mismatch` for
  ever, and a kind that lost a row this way is marked `<kind>=part`.
- **The partial rule.** A kind whose walk did not finish sends what it reached and is marked
  `<kind>=part` in the section token, whatever its row count. The rows of a partial kind that the walk
  no longer reaches are deleted (the agent holds acknowledged hashes only and cannot vouch for a row it
  did not read), all of the kind's rows when it reached none, and the server reads the device's
  components as `unconfirmed`, never `current`. `=off`, `=na` and `lim=1` are not partial markers. A
  status-only section (timeout, a non-zero exit, a truncated or malformed answer, an unreadable mount
  table, an answer that declares no completeness) deletes nothing, and the next row-bearing section is
  a full one. Clause (4) of the ADR-3008 routed invariant (a read that did not complete is never
  diffed or stored as a complete list) does not govern the sweep walk, which uses no agent-core bounded
  primitive: a partial kind is diffed here and is never read as complete. Moving the walk onto those
  primitives would need this carve-out ruled again against that clause.
- **The cut rule.** The section is cut at `kV3MaxComponents` rows and then until its full form fits
  the section byte budget, with `cut=rows` or `cut=bytes` appended to the token, which marks it
  partial. The component facet never answers `oversize`: a section that cannot ship whole is cut, not
  refused.
- **The kill-carried lines.** The collection-settings document keeps its six required collector
  lines. `plugin.components` (the plugin-wide switch, or the switch of the `sweep` action) and
  `plugin.components_<java|python|node|native>` (one kind each) are optional lines, carried
  only while the switch is set, so with no switch set the effective settings and their version are
  unchanged. Only all-OS switches are read; a per-OS or a per-group switch is not carried. A set switch
  makes the effective settings differ from the fleet default, so they are pushed even to a device that
  never applied a document.
- **The first-cycle hold.** A newly enrolled agent holds no settings document, so an absent switch
  reads as on and its first collection could walk a kind that is switched off fleet-wide. The facet
  therefore dispatches nothing until some installed-software section of the agent has been
  acknowledged: it sends `not_collected` with the token `awaiting_settings`, and the device's
  components arrive at its second collection. An agent that restarts is not held when its
  acknowledged sets are stored. The hold covers the window only when one heartbeat reaches a healthy
  server between the first acknowledgement and the second collection; delivering the switches at
  registration is a protocol change that is not built.

**The two writer limits of the 2026-11-09 entry.** Of the two limits recorded there, this change
closes the first: component records are no longer normalised inside `serialise_section`, which is now
a byte copy of what the planners produced. The second stays open: the agent tests' server oracle is a
test-local copy of the server recipe, because the agent tests cannot link the store, so the server's
golden vectors stay the cross-pin and both change together.

**Not built.** The count of devices with incomplete coverage on the component search, the MCP and UI
legs of the coverage filter, and a per-group switch. No measurement of a cycle on a real host is
claimed: how long a cycle takes, how many entries it examines and how often each bound is reached are
not measured. The reference is [The Daily Sync](../user-manual/daily-sync.md).

### 2026-12-08 — one bounded-collection primitive: `device_ci` sections on the shared workers

**Where it lives.** `CollectorWorkers`, `drain_collector_workers`, `CollectorRunner` and the one
call function `bounded_collector_call` are in `agents/core/src/bounded_collectors.{hpp,cpp}`. There
is one `CollectorWorkers` instance, `AgentImpl::collector_workers_`, handed to both the
`installed_software` and the `device_ci` source, and one call function behind both. It is the
per-plugin single-flight for plugin captures; it is not the ADR-3008 slot-per-OS-call driver
(`bounded_single_flight.hpp`).

**What runs on it.** The seventeen `device_ci` section actions (`chassis`, `baseboard`, `swap`,
`machine_id`, `volumes`, `partitions`, `topology`, `fc_hba`, `iscsi` and the eight OS and posture
reads of the 2026-12-29 entry) each run on a detached worker
under `kDeviceCiSectionLimit`, 60 seconds, one at a time. The Windows `partitions` leg runs on a
worker, under the bounded WMI helper, and the Windows `volumes` leg reads through agent-core's
bounded `read_volumes`. The 15 required actions stay on the sync thread and have no
limit. The per-plugin flag keeps out the other bounded collector calls; neither the required actions
nor an operator-triggered dispatch take it.

**What an unanswered section does.** A section action that times out, finds its plugin busy or
cannot start a worker skips the whole `device_ci` cycle: `collect` returns nothing at the first such
section, no later section is dispatched and nothing is sent. The server replaces a device's stored
scalars and child rows with whatever a report says, so, like the core-identity guard, the skip keeps
the record the server holds. A section whose action answers with a failure, a truncation or an
absent plugin keeps its typed section status in the blob.

**Delivery.** A skipped cycle leaves the scheduler's last acknowledged hash untouched, so the first
cycle after the worker returns is an ordinary one: it sends the hash alone when the record is
unchanged. A test drives a real `SyncScheduler` through the skipped and the recovered cycle.

**One key per plugin.** The single-flight key is the plugin name, so it is shared across sources: a
stuck `hardware` section worker makes `hardware.drivers_inventory` of `installed_software` report
`timeout` with the token `busy`, and a stuck `drivers_inventory` worker makes `device_ci` skip its
cycle at its first `hardware` section. The sections take eight keys, `hardware` (the key
`drivers_inventory` uses), `disk_actions`, `san_inventory`, `os_info`, `device_identity`,
`bitlocker`, `mgmt_posture` and `virtualization`; a held ticket on any skips the cycle. A completed
worker frees its slot at once, and a refused slot also skips the cycle.

**Reconnect and shutdown.** The sync thread is joined on reconnect. A `device_ci` section that does
not answer ends the collection after its own 60-second limit; when every section answers just
inside its limit the section reads hold the join for at most 1,020 seconds. These figures come on top of
the installed-software pass: the `hardware` flag is shared, so one stalled `hardware` worker is
waited out once per pass, by whichever source reaches it first. The 15 required actions have no
bound and are not in that figure. A stop that lands while a source waits out its limit ends in the 20-second shutdown watchdog
(exit code 4); an abandoned worker ends in the 3-second drain and `hard_exit(3)`, on both teardown
paths.

### 2026-12-10 — Windows `volumes` is dispatched like every section

**Where the bound lives.** A worker in `device_ci` bounds the wait, not the call: a wedged
`DeviceIoControl` would hold `disk_actions` busy for the life of the process and make every stop a
hard exit. The Windows `volumes` leg therefore does not make its OS calls under the collector worker.
It calls `yuzu::agent::win::read_volumes` (ADR-3008 D6, `kVolumesDeadline`, 15 seconds), where one
bounded worker owns the find handle, every volume handle and the thread error mode, and the
collector worker only waits on the leg's own answer.

**What changes in the writer.** The `volumes` action is dispatched on every OS, in the order
`volumes`, `partitions`, `topology`, `fc_hba`, `iscsi`, and the writer carries seventeen section limits on every OS. A
section answer with a typed provenance token ending in `:deadline_exceeded`, `:call_in_progress` or
`:abandoned_call_pending` (what `forward_bounded_failure` writes, tested by `carries_bounded_cause`)
counts as not answered, exactly like a collector timeout: `collect` returns nothing, no later
section is dispatched, the scheduler's last acknowledged hash stays and the server keeps the stored
volume rows. A typed section status with no token ending in one of those causes (for example a WMI
token such as `wmi_deadline_exceeded`) keeps its place in the blob. The rule is generic: a later
section whose action forwards a bounded cause skips the cycle the same way.

**What a skipped read costs.** While a read is wedged, every cycle is skipped (the slot answers
`abandoned_call_pending`) until the call returns or the agent restarts. The agent log names the
cause; the record on the server stays at its last acknowledged state.

**Reconnect and shutdown.** One reconnect wait covers seventeen sections on every OS (at most 1,020
seconds of section reads, as above). The 15-second read deadline sits inside the 60-second section limit, so a wedged
volume ends the section at the read's own deadline and the collector worker is free again at once.

### 2026-12-11 — `device_ci` section kinds `fc_hba` and `iscsi`

**What there is.** The `san_inventory` plugin has the actions `fc_hba` (Fibre Channel adapters)
and `iscsi` (iSCSI sessions). Every OS leg of both is planned: each answers one `unsupported`
status row, so both sections read `unavailable` with `<os>:planned` and no rows. The planned
sources are `/sys/class/fc_host` and `/sys/class/iscsi_session` with
`/sys/class/iscsi_connection` on Linux and the WMI Fibre Channel adapter and iSCSI initiator
session classes on Windows; no macOS source is ruled.

**Columns.** `fc_hba`: `port_wwn`, `node_wwn`, `model`, `driver`, `source`. `iscsi`:
`initiator_name`, `target`, `portal`, `source`. The on-demand action rows carry the stored
columns first, then the link `speed` and port `state` of an adapter and the session `state`. The
daily record keeps none of the three:
they change between cycles and would change the hash every time (the rule that excludes
`swap.used_mb`).

**Bounds.** Both kinds follow `topology` in the registry. Row caps: 8 `fc_hba` and 6 `iscsi`.
Row budgets: 96 and 200 bytes, floors 56 and 65. The caps, budgets and floors are ASSUMED: no
capture exists, so they are re-measured as the legs land. The ceiling trim drops `iscsi` and
then `fc_hba` after `volume` and before `dimm`.

**Store.** Migration 8 is additive: the child tables `device_ci_fc_hba` and `device_ci_iscsi`,
each referencing `device_ci` with `ON DELETE CASCADE`. Its statements are
`CREATE TABLE IF NOT EXISTS`, so a re-run over a database that has the tables changes nothing.

### 2026-12-15 — the component producer carries a pass over slices

**Decision.** One collection of the component facet is the slices of one pass of the `components` plugin's
`sweep`, not one call. A slice is at most 45 seconds of the plugin's own bound inside the sync thread's hard
stop of 60 seconds. The first slice carries no cursor; each later slice carries the `cursor` row the one
before it handed back, and the pass ends when a slice hands back none. The cursor is held in memory between
two calls only: it is never logged, cached or stored, and a sweep with the `kinds` of the first slice is the
only call it can resume.

- **The bounds of a collection.** At most 8 slices and 6 minutes. A pass still going at either bound ends
  unfinished.
- **An unfinished pass is partial.** A pass that ends at its bound, or whose next slice is answered
  `walk_in_progress`, `device_busy` or `bad_cursor`, or is ended by the device's load, sends the rows it gathered with every kind that has a leg marked
  `<kind>=part` and `lim=1` (the kinds switched off or not read on this OS keep `=off` and `=na`). The device
  reads `unconfirmed`, and the rows the pass did not reach are deleted as for any partial kind. A refusal of
  the FIRST slice searched nothing and is a status-only section: the rows the server holds are kept.
- **The coverage rows are part of the completeness statement.** The sync reads the slice's `gap`, `gaps_dropped`
  and `coverage` rows. When every kind's own row is complete and a `gap` row, or a `coverage|partial` row, says
  a place was not read, the answer does not say which kind lost it, so every requested kind that has a leg is
  marked `=part`. A pass the plugin gave up (a slice end with no cursor) is a budget: `lim=1`. No
  `coverage` row, more than one `coverage` or `cursor` row, a cursor beside a pass that is over or a
  `coverage|complete` row beside a cursor is a malformed answer, which is status-only.
- **No operator root.** The sync passes no `root`; the roots are the plugin's machine roots.

### 2026-12-20 -- the macOS swap row, and the required `memory` action

**Decision.** A Mac answers `swap` with exactly one row, whatever the total (device, total, used, source
`sysctl`). The daily record sends that row without its sizes: the `used_mb` column is not part of any daily
`swap` row, and a row whose source is `sysctl` writes its `total_mb` as `-`, because macOS grows swap on demand
and the total moves between collections. The server stores the literal `-` and serves `total_mb` as null.
Windows and Linux rows keep their total, which is stable between collections.

- **`memory` is a required action.** `device_ci` skips the cycle when the answer of `memory` carries a bounded
  cause (ADR-3008 D4), as it does for a section action, so the stored record stands. On a Mac the cause is the
  `system_profiler` run that passed its deadline or was cancelled (`macos:system_profiler_memory:deadline_exceeded`),
  and it is reported ahead of an unread `hw.memsize`. A `system_profiler` run that completes and fails is not a
  skip: the row is sent, `constrained`, with the cause and the type `unknown`.

### 2026-12-23 -- source `protection` (endpoint protection and disk encryption state)

A sixth sync source, **`protection`**, reports what the `antivirus` and `bitlocker` plugins say about a device's anti-virus products and disk encryption, once a day (24 h, hash-skip like the others). The server keeps it in `ProtectionStore` (Postgres schema `protection_store`: `agent_state`, `section_status`, `av_product`, `av_status`, `encryption_volume`). It is a `plugin_data` map key; no proto field is added, and the name is in `kTypedInventorySources`, so the gateway never stores it in the generic store.

**What is stored.** Three sections, in this order: `av_product` (name, state), `av_status` (realtime protection, definitions date) and `encryption` (volume, state, method). The row schema, version 1, is `agents/shared/protection_row_schema.hpp`: product state is one of active, snoozed, inactive, installed, unknown; realtime is one of enabled, disabled, unknown; encryption state is one of encrypted, suspended, encrypting, decrypting, not_encrypted, unknown; a volume is a drive (`C:`) or an identifier of 1 to 64 bytes that starts with a letter or digit and holds letters, digits, `.`, `_` and `-` (a path, a mount point, a label and a UNC name are refused); a method is `-` or 1 to 32 bytes of `[a-z0-9_]`, and the server stores `-` as an empty method; the definitions date is `YYYY-MM-DD` from 1970 on or `-`. Not stored, by decision: a definitions version, scan timestamps and a percentage encrypted.

**Wire form.** A `cfg|schema|1` record, then per section a status record `st|<section>|<level>|<reason or ->` and, at level `ok` only, that section's rows (0x1F between fields, 0x1E after each record). Levels: ok, constrained, unsupported, unavailable, permission_denied, disabled. A reason is `-` or 1 to 64 characters of `[A-Za-z0-9_.:=,-]`. Caps: 16 products, 1 av_status row, 64 volumes; a name 128 bytes, a volume 64, a method 32; the whole blob 16 KiB, and the largest report the caps allow is held within 80 % of that by a `static_assert` on each side. The server cannot include `agents/shared`, so it mirrors the caps and grammars in `protection_ingestion.cpp`, and one byte-literal report is pinned in both test suites.

**Who decides a section's level.** The plugin's typed result outranks its text. In order: the fleet switch off (`disabled|switched_off`); the plugin not loaded (`unavailable|agent:plugin_not_loaded`); a non-zero return code (`agent:action_absent` for an unknown action, else `agent:rc=<n>`); a capture cut at its limit (`agent:truncated`); a typed UNAVAILABLE, PERMISSION_DENIED or CONSTRAINED, with the plugin's own provenance as the reason; completeness PARTIAL (`constrained`); an undeclared status or unknown completeness (`unavailable|agent:result_undeclared`); and only then the answer's one `status|<action>|...` row. Rows are read only for typed OK with FULL completeness and a `supported` status row. An answer with no status row, two of them, a bad level or a status row that does not have exactly four fields is `unavailable` (`agent:no_status_row` for none, `agent:bad_status` for the others); rows of any other kind are not part of the schema and are skipped, so a `supported` answer that carries none of the section's rows is an `ok` section with no rows, which clears the stored rows; a row out of vocabulary or shape, a repeated key or a second av_status row drops the row and the section reads `unavailable|agent:rows_dropped=<n>`; more rows than the cap is `agent:row_cap`. Both plugins answer in the row schema, so all three sections hold rows: `antivirus` answers `products` and `status`, each beginning with its status row, and `bitlocker` answers a `status|state|...` row first, then one `encryption` row per volume it reports (each encryptable volume on Windows, each LUKS device on Linux, each APFS volume except Preboot, Recovery, VM, xART, Hardware and Update on macOS). A section with no rows reads the level the plugin's typed result gives (`unavailable` for an unreachable surface, `permission_denied` for a refused read, `constrained` for a partial one) and `unavailable|agent:result_undeclared` for an answer that declares none.

**Kill switches.** The existing `antivirus` and `bitlocker` plugin switches, on by default, carried to agents like the others (`kKillCarried`). A switched-off plugin is not called.

**Reading the plugins.** Through the shared bounded workers (the same `CollectorWorkers` every collector uses), each of the three calls under a 60 s limit, one after another. A plugin that is not loaded is not a skip: its section reads `unavailable|agent:plugin_not_loaded` and the report is sent status-only. A call that gets no answer (busy, rejected or timed out), whose own bounded read did not complete, or whose typed result says its run was cut short by a deadline, a cancellation or a signal, skips the whole cycle. A spawn failure or a line-limit stop does not skip: the section is sent with its own status. A skipped cycle is recorded as follows: `skip_reason` names `<plugin>.<action>:<cause>`, `skip_backoff` retries after the shared 3600 s base, and nothing is sent, so a stored record is never replaced by a half report. This holds for the scheduled cycle; an operator's on-demand sync that cannot read a plugin sends nothing, records no skip and retries on the next tick. "One section failing never stops the others" holds for a call that answered; a call that did not answer skips the cycle. The three calls run on the sync thread, so a reconnect, which joins that thread, waits for a collection in progress: at most 180 seconds when each call answers just inside its limit. A device that has not yet received a settings document reads every plugin switch as on, so its first collection reads both plugins even when they are switched off fleet-wide; the switches reach it by the heartbeat, and delivering them at registration is not built (#9054).

**Server rules.** (1) A report that breaks any rule (size, version, header, status order, level, reason, a row under a non-ok level, a bad or repeated row, a row cap) is refused whole: nothing of it is stored and the agent is told to resend. (2) A section is replaced only when its level is `ok`, and an `ok` section with no rows clears the stored rows. A section at any other level keeps its rows and its `confirmed_at`, the server time its rows were last confirmed; the level and reason move. A section never read in full has no `confirmed_at`. (3) A hash-only report is one statement, `touch_if_current`, which moves `last_seen` and the `confirmed_at` of the sections that are `ok` only if the stored hash is the claim; a claim that is not 64 lowercase hex digits, no stored record or another hash answers `need_full`. (4) Every timestamp is the database clock, never an agent's. (5) A full write and the decommission delete take the same per-agent advisory lock (`'protection:' || agent_id`); a hash-only touch takes none: it is one statement whose header update waits on a concurrent write's row lock and is re-checked against the stored hash, so a touch never confirms rows a write has just replaced. (6) The record is erased by the decommission cascade, which has twelve stores, with `management_group_memberships` still last. (7) A read is one REPEATABLE READ transaction and answers not-found or degraded, never an empty record.

**Data class.** What software protects a device and which volumes are encrypted is device configuration, not user behaviour: no user name, path or file content is in the report. Per column: a product name is the name of installed software, and a product state, the real-time state, the definitions date (a date, never a time), an encryption state and a method are configuration values from closed vocabularies or grammars; a volume is a drive or device identifier whose grammar refuses a path, a label or a mount point. It is read at the same tier as the other device configuration sources; no read route ships with this change, so the record is reachable only through the store.

**Status map.** Ingest counts `yuzu_inventory_ingest_total{source="protection",outcome}` (stored, touched, need_full, dropped, rejected, error) and times it in `yuzu_inventory_ingest_duration_seconds`; `yuzu_inventory_stale_agents{source="protection"}` counts records older than two days; `yuzu_fleet_inventory_sync_skipping{source="protection"}` counts agents whose skip streak is above zero; a degraded read counts on `yuzu_inventory_read_degrade_total{source="protection"}`. `/readyz` reports `protection_store`, and the server does not start when the store does not open.

### 2026-12-29 -- watched services, a fourth section of `protection`

The `protection` report has a fourth section, **`service`**: the running state of the services an admin lists, one `service|<name>|<state>` row per listed name, state `running`, `stopped` or `not_found`. The row schema is version 2 (`cfg|schema|2`); a report of any other version is refused. The server keeps the rows in `protection_store.watched_service`. The agent sends a row only for a listed name; the server stores the rows a valid report carries and does not compare them with the device's list. No read route ships with this change. The source has four sections and makes up to four calls of 60 seconds each (240 seconds in all), and the store has six tables.

**Watch list.** `watched_services` is a field of the per-group collection settings document, resolved with the rest of the document (lists are not merged). It holds 0 to 16 names, ascending, each once; a name is 1 to 96 bytes of `[A-Za-z0-9 ._@:$-]` with no space at either end. The agent is sent one `watch.service=<name>` line per name, after the plugin lines; with no name there is no such line. A settings write through the REST route or the MCP tool must carry the field, and an empty array lists no service; both sort the names before the check; a name outside the grammar, a repeat or a 17th name is refused, and the agent also refuses a document whose watch lines are not ascending.

**Collection.** With a name listed the agent calls `services.list` once, as the fourth bounded call under the same 60 s limit, and matches the names against its `svc|` rows: Windows by service name without regard to case, Linux by the unit's own name or an alias of it, with or without `.service`, macOS by exact label. The call carries the watched names as its `resolve` parameter, and on Windows the plugin opens each named service the enumeration leaves out (absent only when it does not exist or is a driver; one that cannot be read fails the read), on macOS it also lists a named label that adds only spaces (none at either end), `:` or `$` to the label character set, in at most 96 bytes, and on Linux it answers from one `systemctl show` read with a `svc|` row for each installed watched unit that `list-units` does not print, and one `alias|<name>|<unit>` row for each other name `show` gives a watched unit; a name `systemctl` cannot be asked about is compared with the listed unit names only. So an installed, disabled, stopped service is `stopped` on Linux under its own name (an alias systemd holds only for an enabled unit is `not_found` then), a socket-activated service is `stopped` until a connection starts it, and a `.socket` name is `not_found`. macOS reads `launchctl list`, which holds loaded jobs only: an installed job that is not loaded is `not_found`. A `services.list` call that gets no answer (busy, rejected or timed out), whose own bounded read did not complete, or whose typed result says its run was cut short by a deadline, a cancellation or a signal, does not skip the cycle: the other three sections are sent, and `service` is `unavailable|agent:no_answer` with no rows, so the server keeps its stored rows without confirming them. For each of the other three calls, no answer skips the whole cycle. The typed OK and FULL rule of the other sections applies: the `services` plugin declares that result on a clean, complete read, and rows are read only from such an answer. A failed read (cut `systemctl` or `launchctl` output, a damaged list row, an alias read that is not whole and a watched Windows service that cannot be read included) is `unavailable|agent:rc=1`; a list cut at the plugin's 512-row cap is `constrained|services:row_cap`; an answer over the agent's capture limit is `constrained|agent:truncated`. An answer with no `svc|` row is `unavailable|agent:empty_list` and a `svc|` or `alias|` row of the wrong shape is `unavailable|agent:rows_dropped=<n>`. While no settings document has been applied nothing is called and the section is `unavailable|agent:awaiting_settings`, so the stored rows stand; a device that holds no document and whose effective settings are the built-in fleet default is sent none. An applied document with no name listed calls nothing and gives `ok` with no rows, which clears the stored rows.

**Server rules.** The rules of the 2026-12-23 entry apply to the fourth section: rows only at level `ok`, a section at any other level keeps its rows, and a name outside the grammar, a repeated name, a state outside the three or a 17th row refuses the whole report.

**Kill switch.** The plugin-wide `services` switch is carried to agents with the others (`kKillCarried`); a switched-off plugin is not called and the section reads `disabled|switched_off` while a name is listed.

### 2026-12-29 — `device_ci`: OS and posture scalars

**Scalars.** The scalar record has 43 positions. Positions 33 to 42 are, in this order,
`os_display_version`, `timezone`, `last_boot`, `os_install_date`, `directory_site`,
`encryption_summary`, `mdm_enrolled`, `mdm_provider`, `vm_flag` and `hypervisor`. Store migration 9
adds them to `device_ci` as `TEXT NOT NULL DEFAULT ''` columns.

**Reads.** Each value comes from a section action on a bounded worker: `os_info`
`os_display_version`, `timezone`, `last_boot` and `install_date`, `device_identity` `site`,
`bitlocker` `state`, `mgmt_posture` `posture` and `virtualization` `host`. Each read has one
status-only section (`os_display_version`, `timezone`, `last_boot`, `install_date`, `site`,
`encryption`, `mgmt`, `virt`), so the registry has 20 sections. None of the eight is a required
action: a read that answers with a failure or a truncation, or whose posture plugin (`bitlocker`,
`mgmt_posture` or `virtualization`) is absent, sends the record with that value blank and a typed
section status. Without `os_info` or `device_identity`, which also carry required actions, nothing is
collected. The server stores what the report says, so the blank replaces the stored value. A read that did not complete (timed out, busy, rejected, a bounded cause,
or `subprocess_runner:deadline`) skips the cycle and the stored record stands.

**Value rules.** A value the answer does not hold is blank. `last_boot` and `os_install_date` are
decimal unix seconds as text, and `last_boot` is floored to a whole minute before hashing.
`mdm_enrolled` is `true`, `false` or blank. `vm_flag` is `yes`, `no` or blank. `hypervisor` is taken
from a `guest` or `host_with_hypervisor` row only, because on other rows that cell is the hardware
maker. `encryption_summary` is `full`, `partial` or `none`, from the `encryption` rows of the
`bitlocker` answer: `full` when every volume is `encrypted`, `none` when every volume is
`not_encrypted` or `suspended`, `partial` otherwise. An answer that does not say (an `encrypting`,
`decrypting` or `unknown` volume, a partial listing, no volume) leaves it blank and the `encryption`
section reads `constrained|agent:encryption_unknown`. A Linux listing names encrypted containers
only, an empty one included, so it leaves it blank and the section reads
`unavailable|agent:encryption_summary_not_derivable`. The server keeps one of these values only under
a section that reads `ok` or `constrained`, and blanks one outside its vocabulary (the summary, the two
yes/no and true/false words and the two unix times), with `server:value_shape` on the section.

**Fleet switches.** `mgmt_posture`, `virtualization` and `bitlocker`, on by default, gate their
reads: a switched-off plugin is not dispatched and its section reads `disabled|switched_off`. The
settings delivered to agents carry all three switches.

**Derived role.** `vm_role` is derived when the record is served, is not stored and is outside the
content hash: `physical` for `vm_flag` `no`, `cloud_pc` for `vm_flag` `yes` with a `model` that
contains `Cloud PC` or `Windows 365`, `vm` for any other `yes`, and `unknown` for a blank flag. The
two model names follow the vendor's device-filter guide and were not captured on such a host.

**Ceiling and budget.** The blob ceiling is 100 KiB (102,400 bytes), equal on the agent and the
server. The declared budget of the scalar record and status records is 4 KiB. Their clamp-bound
worst case is 85,380 bytes, held under the ceiling by a `static_assert` on each side.

**Bounds per cycle.** `device_ci` has 17 section actions at 60 seconds each, so the section reads
hold a reconnect for at most 1,020 seconds when every section answers just inside its limit. The 15
required actions have no limit and are not in that figure. The section actions take the
single-flight keys `hardware`, `disk_actions`, `san_inventory`, `os_info`, `device_identity`,
`bitlocker`, `mgmt_posture` and `virtualization`; `bitlocker` is also the key of the `protection`
source, so a stuck `bitlocker` worker of either source makes the other skip its cycle.

### 2026-12-29 -- `install_date` is `YYYY-MM-DD` or empty

Every `install_date` in the `installed_software` report is a real calendar date written `YYYY-MM-DD`, with a year from 1970 to 2999, or empty.

**Producers.** Windows converts the Uninstall key's eight-digit `InstallDate`. A Linux rpm row, a macOS installer receipt (`pkgutil`) and a Homebrew formula row give the UTC date of the recorded install time. A macOS application row is empty: `system_profiler`'s Last Modified is a modification time, not an install time. A driver row carries the driver date the `hardware` plugin reports when it is a real date from 1970 on, otherwise it is empty. Every other row is empty.

**Lockstep.** The agent's writer (`v3_normal_form`) leaves an `install_date` outside this form empty before it sorts, deduplicates and hashes, so it never sends one. The server (`parse_v3_blob`) refuses a section holding a non-empty `install_date` outside this form (`bad_install_date`) and rewrites no row, so the digest it computes is over the bytes it received. The agent's `is_iso_date` (`agents/shared/iso_date.hpp`) and the server's `is_lifecycle_date` accept the same strings; change them together.

### 2026-12-30 -- row status and hardware status follow a 72 hour window

Amends the 2026-11-09 row status rule.

- **Software rows.** A row reads `current` only when its facet last reported a `full` or `delta` section AND the server received that device's installed-software report (`inventory_state.last_seen`, hash-only reports included) within the last 72 hours, on the database clock. `disabled` wins over silence. A device with no report record reads `unconfirmed`.
- **Hardware list and record.** `status` follows the device's last heartbeat over the same 72 hours.

### 2026-12-31 -- an unfinished component pass deletes the rows it did not reach

**Decision.** A component pass that ends unfinished after at least one slice sends the rows it gathered, and the
stored rows it did not reach are deleted, when it ended in one of these ways: it was still going at the slice or
time bound, a later slice was refused (`walk_in_progress`, `device_busy`, `bad_cursor`), a slice was ended by the
device's load, or the plugin gave the pass up. The kinds that did not finish read `=part` beside `lim=1`, and
the device reads `unconfirmed`. The rows return when a later pass reaches them. A later slice that did not answer
(`timeout`, `busy`, `rejected`) or whose answer is not accepted (a non-zero return, a truncated capture, a
malformed or contradictory answer, no declared completeness, an unreadable mount table) is different: the
collection is status-only and the stored rows are kept.

- **Time.** No slice is started with less than 60 seconds, the hard stop of one slice, of the 6 minutes left.
- **Stop.** The agent's stop flag is read before each slice. A stop ends the collection before its next slice,
  the agent sends nothing once it is stopping, and the stored rows are kept.
- **Counts.** `components_refused_slices_total` (slices refused before anything was walked) and
  `components_busy_slices_total` (slices the device's load ended part-way) are persisted and published as the
  heartbeat tags `yuzu.sync.installed_software.components_refused_slices_total` and
  `yuzu.sync.installed_software.components_busy_slices_total`, which no server page, API or fleet gauge
  returns.

## Update (2026-12-29): the `os_support` source

A source, `os_support`, carries the support-end date the operating system itself declares (Linux
`SUPPORT_END` in `/etc/os-release`, else `/usr/lib/os-release`; Windows and macOS declare none). The
agent reads it through the `os_info` plugin's `support_end` action and sends one record once a day:
a version tag, the OS id, the OS version and the date. Nothing is sent when the OS states no date.

The server side is one seam, `os_support_ingestion`, called by both `ReportInventory` and
`ProxyInventory`, and `os_support` is a typed source in `kTypedInventorySources`. The date is stored
in `software_lifecycle_store.lifecycle_declared` under the authenticated `agent_id`, one row per
endpoint per event, with the server receipt time as `last_seen` (ADR-0012: the store stays the one
owner of its schema, and the write is fail-soft). A report that breaks the record grammar is
acknowledged and counted as `dropped`, never asked for again. A hash-only report is answered
`need_full`. There is no read surface; the authority rule for the date is in ADR-0070's update.

## Routed-concern invariants

Moved verbatim from the `Agent daily-sync framework` row of `.claude/routed-concerns.md` on 2026-11-12, when that always-loaded row was compressed to its catastrophic clauses plus a pointer here. This text is the authoritative long form of that row.

Agent daily-sync framework + installed-software inventory (ADR-0016) — agent pushes per-source state daily over `ReportInventory` (hash-skip); sources: #1 `installed_software` (blob v3, a section per source: `installed_apps.list_inventory` — `list` rows are never hashed; `pkg_inventory.*`, `windows_optional_features.list`, `msi_packages.list_inventory`, `runtimes.*`, `middleware.ibm_mq`, `hardware.drivers_inventory`), #2 `app_perf`, #3 `device_ci` (serial/UUID/MAC = GDPR personal data → behavioural-PII tier). CRITICAL: (1) `inventory_state.last_seen`/`first_seen` = SERVER receipt time, never agent `collected_at` (#1685); (2) a new sync source is a new `plugin_data` map KEY, NOT a proto field (no `agent_pb`/`gateway_pb` regen); (3) Windows registry STRING reads use `Reg*W` via `win_str.hpp`, never `Reg*A` (#1662/#1682); (4) the v3 section hash is hashed byte-for-byte on agent (`agents/core/src/installed_software_v3.cpp`, the only writer) + server (`software_inventory_store.cpp`): 16 slots, slot 14 the attribute field (the ONE key table and canonical form of `common/include/yuzu/install_row_attributes.hpp`, included by both ends; the `uninstall_string` reservation of #5186 is withdrawn), slot 13 (install_location) an agent-side allowlist (§8: kept under a machine root, else blanked), source = facet, publisher never empty — a one-sided change breaks hash agreement for good; the writer follows the `v3:` held-facet rule and commits on ack (a status-only ack ERASES the facet's acked set); a degraded answer is a status-only section, never rows, except in a sweep answer that passed every check: a `components` kind whose walk did not finish (a pass the sync ended at its slice or time bound or whose next slice was refused, an unreadable directory or a changed file) or that had a row dropped (by the parser, or one of two rows sharing a path) sends the rows it kept marked `<kind>=part`, and rows the walk did not reach are deleted; a section cut at its row or byte cap is marked `cut=`; either way the device's components read `unconfirmed`; a path the component path rule refuses (outside a machine root, or a member name that is not plain) is a policy refusal and marks nothing; every other degraded component answer (non-zero return, truncated capture, malformed or contradictory answer, unknown completeness, unreadable mount table, the first-collection hold) stays status-only; collector workers drain before plugin shutdown.

Generic-store reads (the blob store behind `inventory/tables`, `inventory/{agent_id}/{plugin}`, `inventory/query` and `inventory/evaluate`, the legacy `/api/inventory/*` routes and the MCP tools `query_inventory`, `list_inventory_tables` and `get_agent_inventory`): every read takes the caller's `InventoryAgentScope` as a required argument from the fleet-read gate (`nullopt` is unrestricted, a present empty list is deny-all), a service-scoped token is refused before the gate on every surface, and a new typed source registers in `kTypedInventorySources` so it never reaches this store. The wiring is pinned best-effort by `tests/test_inventory_scope_wiring_lexical.py` (a lexical check, not a control-flow proof).
