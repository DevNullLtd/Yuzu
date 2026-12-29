# Device Management

This guide covers the full device lifecycle in Yuzu: enrolling agents, monitoring connectivity, managing device identity, and performing over-the-air agent updates.

**Prerequisites:** A running Yuzu server. All `curl` examples assume an active admin session cookie in `$COOKIE` -- replace with your session token. The server listens on `http://localhost:8080` by default.

---

## Agent Enrollment

Yuzu uses a three-tier enrollment model. Every agent must register with the server before it can receive instructions. The tier determines how much manual intervention is required.

### Tier 1: Manual Approval

The default enrollment mode. When an agent connects without a token, it enters a **pending queue**. An administrator must explicitly approve or deny the agent before it can participate in the fleet.

**Agent side:**

```bash
yuzu-agent --server server.example.com:50051
```

The agent will attempt registration, receive a "pending" status, and retry with a randomised delay that tends to grow (a random wait between 1 s and three times the previous wait, at most 300 s, the first retry after 1 to 3 s) until approved.

**Server side (dashboard):** Navigate to **Estate > Groups and enrolment** (panel **Agents waiting for approval**) or **Settings > Pending Agent Approvals**; both show the same queue. The page is named "Groups and enrolment" (UK spelling); the Settings panels keep their existing US-spelling names. Each entry shows the agent's hostname, OS, architecture, version and the time it first asked to join (UTC). Click **Approve**, **Deny**, or **Forget** (`DELETE /api/settings/pending-agents/{id}`, audited as `enrollment.remove`; it removes a waiting request, and the agent is queued again the next time it asks to join). A denied agent stays listed as **Denied** ("denial recorded") with no button. The page offers no way to reverse a denial and the product has no reinstate action today (see below); the **Deny** and **Deny all** confirmations say "This page offers no way to reverse a denial." **Approve all** and **Deny all** act on every waiting agent, including any that arrive after the page loaded, and their confirmation gives the total and the first ten hostnames. At most 200 rows are listed (waiting agents first, then denied). When more than 200 agents are waiting, the panel says "Showing 200 of N" and the two bulk buttons are disabled, because they would also act on the agents not shown; when every waiting agent is listed but denied ones are cut off, it says how many denied agents are not listed.

The page opens for any signed-in user, but the three panels need the Administrator account role; other users see "Not available to your account" in each panel, and those page views write no denied-access audit rows.

**Server side (API):**

To list the queue as JSON, use `GET /api/v1/enrollment/pending-agents` (pending and denied requests; permission `Enrollment:Read`; `503` when the enrollment store is degraded; REST only, there is no MCP tool for it). See [REST API](rest-api.md#get-apiv1enrollmentpending-agents). Approve, deny and remove have no JSON endpoint; they are the dashboard routes below. The dashboard's own list is an HTMX fragment:

```bash
# List pending agents (returns HTML fragment)
curl -s http://localhost:8080/fragments/settings/pending -b "$COOKIE"
```

```bash
# Approve a pending agent
curl -s -X POST http://localhost:8080/api/settings/pending-agents/agent-001/approve \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

```bash
# Deny a pending agent
curl -s -X POST http://localhost:8080/api/settings/pending-agents/agent-001/deny \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

Approve and deny, like remove below, only act on a row that is still `pending`. On an agent that was already approved or denied they return `409` (with the refreshed list and an error toast) and change nothing, so a stale click or a repeated request can never reverse a denial or turn an enrolled agent into a denied one. An unknown agent id changes nothing and gets a warning toast; both cases are recorded as `denied` audit rows.

**A denial is permanent for that agent id.** There is no reinstate action, no supported way to delete a denied row, and nothing overrides it: an enrollment token or an auto-approve rule presented by a denied agent is refused (`enrollment_status` `denied`), and a token's use is rolled back rather than consumed. If a machine was denied by mistake, it can only come back as a new agent: reinstall it or wipe its agent data directory (it holds the agent id in `agent.db` and, by default, the client certificate in `certs/`), so that it generates a new id and certificate. A different `--agent-id` / `YUZU_AGENT_ID` alone is not enough on a server that requires client certificates, because the agent still presents the old certificate (CN = old id) and the server refuses the mismatch; use it only together with a wiped data directory. The new id is an ordinary first registration: a valid enrollment token enrolls it at once, an enabled auto-approve rule it matches approves it, and otherwise it waits in the pending queue. The denial is keyed on the old id only, so if you meant to keep that machine out, remove or tighten the token or rule that would admit it. The old id stays listed as **Denied**.

```bash
# Remove a pending agent from the queue entirely
curl -s -X DELETE http://localhost:8080/api/settings/pending-agents/agent-001 \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

`DELETE` only succeeds against a row that is still `pending` — it returns `409` if the agent has
already been approved or denied, refusing to silently reverse that admin decision (WS-6 6.2). A
Tier 1 agent removed while genuinely pending simply re-enters the pending queue on its next
reconnect attempt, same as if it had never been seen. Before this guard, removing an already-
*approved* row (typically a Tier 2, token-enrolled agent) deleted the row backing its enrollment
with no admin decision behind it and no audit trail — that specific gap is now closed, since an
approved row can no longer be removed via this endpoint at all. There is no remaining asymmetry for
the remove-then-reconnect case: a still-`pending` agent (Tier 1 or Tier 2, before it has presented a
valid token) behaves identically either way, and a Tier 2 agent's token-based enrollment
(`consume_and_enroll`) creates a fresh `approved` row on the next successful token presentation
regardless of whether a prior pending row existed.

### Tier 2: Pre-Shared Enrollment Tokens

For automated deployments, administrators generate **enrollment tokens** -- time-limited and use-limited secrets that agents present at registration for immediate enrollment without manual approval.

**Generate a token (HTMX -- returns HTML fragment):**

This endpoint is designed for the HTMX dashboard and accepts form-encoded parameters. It returns an HTML fragment containing the token list with the new token's raw value revealed once.

```bash
curl -s -X POST http://localhost:8080/api/settings/enrollment-tokens \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -d "label=datacenter-rollout-q1&max_uses=100&ttl_hours=72"
```

The response is an HTML fragment (the updated tokens table) sent with `Cache-Control: no-store, private`. The raw token value is displayed once in the fragment and cannot be retrieved again.

On the dashboard (**Estate > Groups and enrolment**, panel **Enrolment tokens**, or **Settings > Enrollment Tokens**) the token is shown once above the list, with **Copy to Clipboard** and **Done**. It lives inside the token panel: navigating away, **Done**, revoking a token, generating another or anything else that reloads the panel removes it for good, and the only recovery is to revoke that token and generate a new one. **Copy to Clipboard** needs HTTPS or `localhost`. Where it cannot copy, the Groups and enrolment button says "Copy failed. Select the text." and you copy the token by hand. The Settings panel keeps its older button, which has no failure message: without HTTPS or `localhost` it does nothing, and if the browser refuses the copy it still says "Copied!". Check the clipboard, or select the token by hand, before you leave the panel. The list shows each token's expiry in UTC and its status (**Active**, **Expired**, **Exhausted** or **Revoked**, active first) and lists at most 200 tokens; the form shows "Unlimited uses and no expiry" only while both limit fields hold a literal `0` -- a field left blank takes the bounded default (100 uses, 72 hours), not unlimited.

**Generate tokens in batch (JSON API for scripting):**

This endpoint accepts JSON and returns a JSON response, making it suitable for automation and scripting.

```bash
curl -s -X POST http://localhost:8080/api/settings/enrollment-tokens/batch \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -H "Content-Type: application/json" \
  -d '{
    "label": "site-deploy",
    "count": 10,
    "max_uses": 50,
    "ttl_hours": 24
  }'
```

Response:

```json
{
  "count": 10,
  "tokens": ["<64-hex-token>", "<64-hex-token>", "..."]
}
```

`count`, `max_uses` and `ttl_hours` may each be a JSON integer or a numeric string (`"count": "10"`); an empty string or an omitted key keeps the default (`count` 10, `max_uses` 1, `ttl_hours` 72 hours). An explicit `0` for `ttl_hours` still means no expiry. A float, boolean, `null`, a number outside the 32-bit range, a negative `ttl_hours` or `max_uses`, a `count` outside 1 to 10000, or a body that is not one JSON object is `400` and mints nothing.

**Agent side:**

```bash
yuzu-agent --server server.example.com:50051 \
           --enrollment-token "<64-hex-token>"
```

The agent includes the token in its `RegisterRequest`. If the token is valid and has remaining uses, enrollment succeeds immediately.

**List active tokens (returns HTML fragment):**

There is no dedicated JSON API endpoint to list enrollment tokens. Use the HTMX fragment:

```bash
curl -s http://localhost:8080/fragments/settings/tokens -b "$COOKIE"
```

**Revoke a token:**

```bash
curl -s -X DELETE http://localhost:8080/api/settings/enrollment-tokens/tok_a1b2c3d4 \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

Tokens are persisted in the PostgreSQL `auth.enrollment_tokens` table (WS-6 6.2) — shared by every server replica, not a per-replica file. They survive server restarts and image swaps. A leftover `enrollment-tokens.cfg` in the directory holding `yuzu-server.cfg` or in `--data-dir` is imported once, at any boot where the database holds no import record for it, as live tokens, without any check of where it came from, so a fresh deployment must not start with one (see `docs/adr/2002-high-availability-architecture.md` §8).

### Tier 3: Platform Trust (Planned)

Reserved for future implementation. Proto fields exist for `machine_certificate`, `attestation_signature`, and `attestation_provider` to support Windows certificate store attestation and cloud identity verification. Agents on domain-joined machines or cloud VMs will be able to prove their identity cryptographically without any shared secret.

---

## Auto-Approval Policies

Administrators can configure rules that automatically approve agents matching specific criteria, reducing manual toil for large deployments.

**View current auto-approval policies (dashboard):** Navigate to **Estate > Groups and enrolment** (panel **Auto-approve rules**) or **Settings > Auto-Approve Policies**. Each rule is described by what it matches: "Agent-reported hostname matches ..." and "Agent-reported provider ..." are marked "(not verified)" because the agent states the hostname and the attestation provider itself; "Address the server sees matches ..." is the connection's peer address (IPv4 only), so it never matches an agent that enrolls through a gateway, which carries no peer address; and "Agent CA fingerprint ..." is marked "(never matches at this release)" because Register does not yet populate the fingerprint. The match mode is two buttons (**Any rule matches (first match)** and **All enabled rules must match**) and each asks for confirmation. In "all" mode an enabled CA fingerprint rule means no agent is ever auto-approved, because that rule never matches at this release; disable or remove it, or use "any" mode. A rule that matches every agent is flagged **Matches every agent**.

**Add an auto-approval rule:**

The auto-approve endpoints use form-encoded parameters (designed for the HTMX dashboard) and return HTML fragments. The four writes below are dashboard writes: a request whose `Origin` (or `Referer`) names a different site is refused with `403`; a request with neither header (curl, automation) is accepted, as for the other Settings writes.

Every write is recorded before it is applied: an `attempt` audit row is written first and, if it cannot be stored, the write is refused with `503` (`Sec-Audit-Failed: true`) and nothing changes. A rule that cannot be saved to disk is refused with `500` and nothing changes. Error responses are the standard JSON error body; the dashboard shows a toast.

```bash
curl -s -X POST http://localhost:8080/api/settings/auto-approve \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -d "type=hostname_glob&value=web-*.example.com&label=Production+web+servers"
```

This rule automatically approves any agent whose hostname matches the glob pattern `web-*.example.com`.

Supported rule types: `hostname_glob`, `trusted_ca`, `ip_subnet`, `cloud_provider`. A value is at most 253 characters and a label at most 128. The server refuses two shapes outright: a hostname glob made only of `*` characters, and an `ip_subnet` with a `/0` prefix (for example `0.0.0.0/0`). It accepts other rules that are just as broad, for example a hostname glob of only `*` and `?` characters such as `?*`. The dashboard flags every existing rule that matches every agent (**Matches every agent**). On **Groups and enrolment** the **Add rule** confirmation also says "This matches every agent." when the value you typed has that shape (for a `*`-only glob or a `/0` range the server then refuses the rule); the Settings panel asks the same fixed confirmation for every value.

**These rules are not a strong admission control.** `hostname_glob` and `cloud_provider` match strings the registering agent states about itself (its hostname and attestation provider); any client that can reach the Register endpoint can claim a matching value, which makes such a rule no stronger than `*`. `ip_subnet` matches the connection's peer address: an agent that registers through a gateway (`ProxyRegister`) carries no peer address, so an `ip_subnet` rule never matches it. In `all` mode that means no gateway-connected agent is auto-approved while an enabled `ip_subnet` rule exists. `trusted_ca` can never match today because Register does not yet populate the CA fingerprint; in `all` mode an enabled `trusted_ca` rule therefore stops every auto-approval (all enabled rules must match). Verified proof for the first two is reserved for a later tier. Treat `any`-mode `hostname_glob`/`cloud_provider` rules as a convenience for a trusted network, not as a security boundary.

If the saved policy file (`auto-approve.cfg`) is damaged (a line with an unknown type, a short line, or a `mode:` other than exactly `any` or `all`), the server activates no auto-approve rules at start (every agent waits for manual approval), logs an error, and keeps the original as `auto-approve.cfg.rejected`; re-create the rules in Settings.

**Set the auto-approve match mode:**

```bash
curl -s -X POST http://localhost:8080/api/settings/auto-approve/mode \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -d "mode=any"
```

Supported modes:

| Mode | Behavior |
|---|---|
| `any` | First matching enabled rule auto-approves the agent (default) |
| `all` | All enabled rules must match for auto-approval |


Note: Auto-approval only applies when rules exist and are enabled. When no rules are configured, all agents enter the pending queue regardless of mode. To disable auto-approval entirely, remove or disable all rules.

**Toggle a rule on/off:**

```bash
curl -s -X POST http://localhost:8080/api/settings/auto-approve/0/toggle \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

**Delete a rule:**

```bash
curl -s -X DELETE http://localhost:8080/api/settings/auto-approve/0 \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

Rules are addressed by their position in the list, and the position shifts when another administrator adds or removes a rule. The dashboard therefore also sends the rule it is showing (`type` and `value`, and for a toggle the `enabled` state it saw, as form fields on the toggle and as query parameters on the delete). If the rule now at that position is a different one, or that position no longer exists, nothing changes: the answer is `409` with the refreshed list and a warning, and the audit row is `denied` (`stale_rule_view`, or `rule_not_found` when the position is gone). A script that states none of these keeps acting on the position, and an unknown position is a `200` no-op. To make a script safe against a concurrent edit, add them, for example `-d "type=hostname_glob&value=web-*.example.com&enabled=1"` on the toggle.

**View the auto-approve settings fragment (HTMX):**

```bash
curl -s http://localhost:8080/fragments/settings/auto-approve -b "$COOKIE"
```

---

## Device Identity

Every enrolled agent reports identity attributes during registration and heartbeat:

| Field | Description | Example |
|---|---|---|
| `agent_id` | Unique identifier (UUID) | `a3f1c9e2-7b4d-4e8a-9f12-3c5d6e7f8a9b` |
| `hostname` | Machine hostname | `web-prod-01` |
| `os` | Operating system | `windows`, `linux`, `darwin` |
| `arch` | CPU architecture | `x86_64`, `aarch64` |
| `os_version` | OS version string | `Windows 11 Pro 10.0.26200` |
| `agent_version` | Running agent binary version | `0.9.3` |
| `guardian_backend` | Guardian detection backend from the heartbeat: `legacy`, `spark`, `spark_failed`, `unwired`, or `null` when not reported (never assumed `legacy`). Served on the device REST and MCP surfaces (`GET /api/v1/devices[/{id}]`, `list_agents`, `get_agent_details`), not on the legacy `/api/agents` list | `legacy` |

These fields, except `guardian_backend`, are used by the [Scope Engine](scope-engine.md) for device targeting and by [Management Groups](management-groups.md) for access scoping; `guardian_backend` is read-only posture and is not usable in a scope expression.

---

## Viewing Connected Agents

### Dashboard

**`/devices` now 302-redirects to `/hardware`** (the Hardware CI list — round-3, see `docs/user-manual/inventory.md`) — the old standalone Devices page no longer renders directly; a bookmarked `/devices` link still works, since browsers follow the redirect transparently. Hardware's own list requires **`Inventory:Read`** rather than the old page's `Infrastructure:Read`; every seeded built-in role holding one also holds the other, so no default-role regression, but a custom role granted `Infrastructure:Read` alone loses list access via the old URL. Each row shows hostname, OS, architecture, online status, and per-device DEX score, plus (new) agent version, claimed IP, and tags. Filter by OS or search by name; click any row to open that device's Hardware CI record. **DEX scoring is per-render, never fleet-wide:** opening a record scores that one device, and the list scores only the rows actually rendered after filtering — no page load may trigger a whole-fleet scoring pass.

> The list is sourced from the live connection registry, so it shows connected devices only (there is no offline/status filter). Enrolled-but-offline devices and real last-seen times arrive with the persistent device-inventory slice.

#### Device page (`/device?id=`, redirects to `/hardware/ci?id=`)

The per-device page is the shared entity view reached from any dashboard, organised into lens tabs — the same lens-tab machinery renders both the legacy device page's tabs and the Hardware CI record's Overview/DEX/Guardian tabs:

Every per-device route is scoped to the device's management group (a global grant **or** a role assigned on the device's group / an ancestor): opening a device outside your scope returns *forbidden*, never its data.

A device id longer than 256 bytes or containing a byte below `0x20` answers `400` ("Invalid device id.") on the device-page, DEX and Echo fragments and on the other routes listed in [Upgrading](upgrading.md), before the scope check and before any audit row that names the id, so such an id never reaches an audit record there. Registered devices are not affected: registration refuses those ids, so only a hand-built URL is refused. Exceptions, so the rule is not read as covering every per-device route:

- The hardware JSON routes (`GET /api/v1/hardware/{id}` and `POST /api/v1/hardware/{id}/sync`) answer `400` with the lowercase text `invalid device id`. `GET /api/v1/hardware/{id}` checks the fleet-read permission first, a global check that cannot see the id; a denial there leaves a row with an empty target.
- The fleet-visualization host topology answers `400` with `agent_id is too long` or `agent_id contains control characters`.
- `GET /api/v1/devices/{id}` writes no raw id to an audit row and has no id check; the software-host reads have none either and neutralise the id before it reaches a row.

| Tab | Contents | Gate |
|---|---|---|
| **Device info** | Identity (agent ID, OS, arch, version), tags, group membership. | `Infrastructure:Read`, scoped to the device |
| **DEX** | Per-device DEX score + a summary of recent signal observations, with a link to the full DEX drill-down (which carries an *Application performance over time* panel — retained daily per-app-version CPU/memory from the central store, no live query, no `Execute`). | `GuaranteedState:Read`, scoped to the device. Signal-history view audited as `dex.device.view`; the app-perf panel audited as `dex.device.app_perf.view` (separate verb) |
| **Guardian** | Per-guard compliance state for the device (guard, state, last evaluated). The compliance tile is not shown as clean while any guard's ordering is uncertain or has an unreflected event: the tile counts them and the guard row carries an "ordering uncertain" marker. The tile and a notice also account for pending evidence that has no census row yet: when a guard has recorded events that are not yet reflected in the compliance census, the notice says how many (and lists the first identifiers, as the device reported them), and the tile never shows the all-compliant state. A lens whose guards are all compliant but with uncertain verdicts or pending evidence that has no census row yet labels the tile "Compliant, ordering uncertain" instead of "Compliant". | `GuaranteedState:Read`, scoped to the device (audited as `guardian.device.view`) |

A device with zero reported guards and no pending evidence renders "No guards evaluated" even if the fleet-wide rule catalogue read is itself degraded — the per-device read no longer depends on the catalogue's own health for a zero-row device (a small, disclosed rendering delta from the ADR-0031 WS-A4 seam rewire).

A device with no census rows but with pending evidence renders the notice and "No guards in the compliance census" instead. If the pending-evidence read itself times out (most likely a large retained pending backlog; a lock wait, a loaded database or an administrator cancel can also cause it), the tab shows "Guardian pending-evidence read timed out" and says reloading usually will not help until the cause clears; any other store failure shows "Guardian store degraded.". A failed read of the device's emit-order state is such a failure: the tab shows "Guardian store degraded." instead of the guard rows (the tab does not render ordering), and the failed read is counted on `yuzu_server_guardian_read_degrade_total{source="guardian_census_device"}`. Either way the open is audited as `guardian.device.view` with result `failure`.

#### Get live info

The **Get live info** button (shown when the device is online) dispatches read-only instructions to the agent **now** — not from cached heartbeat data — and renders an **Echo-styled live snapshot**: a KPI strip (uptime, process/service/connection/user counts) over a grid of **collapsible, uniformly-sized cards**. Cards are collapsed by default; an **Expand all / Collapse all** control toggles them together, and each card has a **pop-out (⤢)** for a larger view. Each card is one live query against the OS, dispatched through the same proven chokepoint as before.

Each card has its own audit verb so a usage-class read (what a person is running) stays separately countable from a machine-health read — the works-council posture (see [Audit log](audit-log.md)):

| Card | Source | Audit verb | OS |
|---|---|---|---|
| **Uptime** (KPI) | `os_info/uptime` | `device.live.uptime` | all |
| **Processes** — a parent→child **tree** (Echo `/echo` viewer style), each node showing the **SHA-256** of its on-disk image and its **live network connections** (joined by PID, public endpoints highlighted); suspicious `parent→child` spawns are flagged. Searchable by name / PID / hash / endpoint. | `processes/list_tree` + `network_diag/connections` | `device.live.process_tree` | tree all; hash all; connection join Windows and macOS (Linux reports a socket inode, so REST and MCP omit it) |
| **Services** — run state | `services/list` | `device.live.services` | all |
| **Adapters & IP** | `network_config/ip_addresses` | `device.live.netconfig` | all |
| **ARP / neighbours** | `network_config/arp` | `device.live.arp` | all (constrained on Linux/macOS) |
| **DNS cache** | `network_config/dns_cache` | `device.live.dns_cache` | Windows (the one Linux host observed, systemd 259, listed no names) |
| **Listening ports** | `network_diag/listening` | `device.live.listening` | all |
| **Active connections** | `network_diag/connections` | `device.live.connections` | all |
| **Logged-in users** | `users/logged_on` | `device.live.users` | all |
| **Capture sources** — read-only view of which Echo warehouse sources are capturing locally (toggle state, the `$<Source>_Hourly` table and its row count; a dash when the device reports no row count); configure on the Echo page. The card lists 11 of the 17 capture sources the agent reports (Software, NetConn, MapDrive, Power, Removable and Usage are not shown even when enabled); tracked in #1583 | `echo/status` | `device.live.capture_sources` | all |
| **Disk space** — free/used for the root volume with a colour-coded usage bar (>=90% used or <5 GiB free = red) | `disk_space/free` | `device.live.disk` | all |

Every card requires **`Execution:Execute`** in addition to `GuaranteedState:Read`, each scoped to the device's management group; without Execute the card shows an explanatory note rather than failing silently, and a device outside your scope cannot be live-queried at all. The process tree, connections, logged-in-user, and **DNS-cache** reads are **usage-class behavioral telemetry** (a person's running software, active connections, sessions, and resolved names) and are individually audit-logged; the remaining kinds split three ways: uptime, services, listening ports, capture sources and disk space are machine-health reads; adapters/IP are device-identity reads (the device's own MAC addresses and addresses, the class of the `device_ci` record); and ARP is an identifier-class read (the MAC and IP addresses of other devices on the local network: personal data, but not usage-class).

The **ARP** card now works on all three platforms, with per-OS limits: Windows reports IPv4 ARP and IPv6 neighbours including incomplete entries; Linux reports IPv4 ARP only (IPv6 neighbours live in a separate kernel table, and incomplete or non-Ethernet entries are skipped); macOS reports address and MAC only, with the interface name and static/dynamic type shown as `-` because the routing-socket dump does not carry them. The **DNS-cache** card lists names on Windows only. The Linux agent runs `resolvectl cache` and falls back to `systemd-resolve --statistics`; on the one host observed (systemd 259) the first is not a verb and the second no longer exists, so the card is empty there, and the card's parser also skips the one-cell rows that an older systemd with the verb would write (an older systemd was not observed). macOS exposes no resolver-cache contents, and the card renders an honest "not available on this OS" note there. On a host with many distinct large executables the process card can take up to ~30 seconds (it hashes each on-disk image; the SDK `sha256_file` helper is `YUZU_EXPORT`, capped at 512 MiB per file, and deduplicates repeated images); a "Waiting for the device to respond…" message followed by a timeout with a *Reload to retry* prompt is normal, not a failure.

**Result-poll scoping invariant (#1634).** The live-snapshot result poll is scoped **at the store seam**: the route's `ResponsesFn` threads the device's `agent_id` into `ResponseQuery{.agent_id}`, so the response store only ever returns that device's rows. The route-level post-filter is retained purely as defense-in-depth — a future refactor that dropped it must still be unable to leak cross-agent rows. Any new poll surface must scope at the query, never rely on post-filtering alone.

**Result-poll command binding.** For every session, the card result poll reads a stored row only for a command id whose server dispatch record names the plugin **and** the action of the polled card **and** names the polling operator as the one who dispatched it (#9163; for `process_tree` the same holds for the second, connections, command). An id the server did not dispatch for that kind (another command of the same plugin, a forged id), another operator's id, and a command recorded with no owner read no stored row, and the card shows the same waiting note and then the timeout note ("No result is shown for this command. It may belong to another operator, or the device may not have answered. Reload to retry.") as for a command with no reply yet, with no error naming the id. The record's reap target is 24 hours after it was last written, but the lookup has no age predicate and the reap is capped per pass, so 24 hours is a minimum-intended retention and not an access bound: an older result URL may still show a result or may show nothing. A command whose record is missing also times out, for example after a failed record write (counted in `yuzu_exec_correlation_write_degrade_total`), and so does a poll whose record read fails (counted by reason in `yuzu_server_live_result_record_lookup_degraded_total`; alert `YuzuLiveResultRecordLookupDegraded` fires when a full page's polls keep failing to read the record, see [metrics.md](metrics.md)). A service-scoped session whose ceiling reaches no verdict is refused with "Live device query unavailable on this server." and raises `YuzuLiveCeilingNoVerdict`. A command id may contain only letters, digits, `_` and `-`; any other byte is refused with `400` before the record is read. The record's owner is the operator whose session clicked the card: the dashboard still dispatches these reads as the system (the dispatch authorization identity is unchanged, and the `device.live.<kind>` evidence rows name the session account), and the server records the operator as the owner of the command. An administrator is not exempt: the bind compares the polling account with the recorded owner, so another administrator's poll of the same id shows the same notes. The same binding applies to the DEX device perf and top-applications polls (see [dex.md](dex.md)), the Echo tree polls and the Hardware Actions poll (see [echo.md](echo.md) and the Actions lens in [inventory.md](inventory.md)). A refused poll writes no audit row and is not counted; only a failed record read is counted, on the counter above. **A service-scoped API token cannot run a card.** It is refused at the run step, before anything is dispatched, with the note "Service-scoped API tokens cannot run this tool, because its results can only be read by the operator who ran it and a service-scoped token has no such identity. Use an operator session.", and one `failure` audit row is written under the kind's own `device.live.<kind>` verb with `detail` `service_scoped_refused` and the device as `target_id` (see the Audit log reference: a filter on `result=denied` does not find it). The service ceiling above still decides first, so a pair the ceiling denies keeps its own note and its own `auth.scoped_permission_required` row. A service-scoped session that opens the device page gets one refusal note and one `failure` row for each card the page loads on its own (about a dozen at most, an upper bound): this is expected, not an incident, and these rows are noise for a SIEM rule on `result=failure`. This is a display bind on the card polls only, not an authorization control: the stored rows stay readable by command id through the generic response readers, and the same operator can still poll their own other command ids.

The **Processes (tree)** and **ARP** cards depend on the `processes/list_tree` and `network_config/arp` agent actions, which ship with agents built from this release onward. An older agent that predates them returns an `unknown action` response, which currently renders as an **empty card** — upgrade the agent to populate those cards. (Tracked follow-up: have the agent emit an explicit "unsupported on this agent version" note instead of an empty card.)

The machine-readable equivalents (for agentic workers and automation) are `GET /api/v1/dex/devices/{id}` (the per-device DEX read model), `GET /api/v1/dex/devices/{id}/app-perf` (the REST twin of the *Application performance over time* panel — the retained per-`(app, version, day)` history, same `dex.device.app_perf.view` audit, fail-closed), and `POST /api/v1/dex/devices/{id}/live?kind=<kind>` (the live dispatch — POST because it has a side effect; it serves all 22 kinds of the grid: the process tree, services, users, the network cards, capture sources, adapters and Wi-Fi as well as `uptime`, `processes`, `disk` and the hardware cards `hw_disks`, `hw_memory`, `hw_processors`, `hw_drivers`, `battery`, `thermal`, `smart` and `volumes`). The same 22 kinds are served over MCP by `get_device_live`, which is labelled as an action (not read-only, not idempotent) because each call dispatches to the device and stores the result. They enforce the same scoped permissions and emit the same audit verbs as these panels, and each kind also needs the global grant of its own dispatched pair, decided at the dispatch chokepoint: `Inventory:Read` for uptime, processes, the process tree, disk space and the eight hardware cards; `Infrastructure:Read` for services, adapters, Wi-Fi, adapters & IP, ARP, DNS cache, listening ports, active connections and capture sources; `UserManagement:Read` for logged-in users (a custom role without the grant is refused with `403`, where every kind added after `uptime` and `processes` used to answer `400` as not served; the dashboard cards show regardless, because the dashboard dispatches as the system, so a card can be visible where the REST route or the MCP tool answers `403`. With RBAC on, the seeded `Operator` role is refused on the nine `Infrastructure` kinds and on `users`, and `ITServiceOwner` on `users`; the grants an automation account needs, what happens while RBAC is off and the service-scoped ceiling are under "Granting an automation account the live reads" below). Their answers also carry a bounded `notes` array and a `result_status` field. A status line the plugin writes (`thermal|unavailable`, a battery that is not present, the `smart` placeholder row (per OS: Linux with no device, macOS on an IOKit failure or with no devices, Windows with no drives; a real macOS device with no BSD name and an empty product name also writes `-` and `-` and so reads as a note) and the Linux `volumes` placeholder row) is a note and not a data row, and `result_status` is the typed status the plugin reported for its own answer (the worst over the rows read: `undeclared`, `ok`, `constrained`, `unavailable`, `permission_denied`, least to most severe). For `hw_drivers`, `battery`, `thermal`, `smart`, `volumes`, `users`, `netconfig`, `arp`, `dns_cache`, `listening`, `connections` and `wifi` a device that wrote at least one line and no data row answers `count` 0, and a device that wrote no line at all is a `device_error` for all of them but `users`, `netconfig`, `arp`, `listening` and `connections`: those five plugin legs write no line when there is nothing to report (nobody logged on, no address, an empty neighbour table, no socket), so no output at all is also `count` 0; for the other kinds no data row is a `device_error`, and a status line does not count as a data row. **A failed read can still read as an empty `200`, and for the five no-output kinds so can a silent failure** (a failed socket-table call, an unreadable `/proc/net/tcp`, a failed `who` run write nothing, the same as a healthy empty device; read `result_status` and `notes`): `hw_drivers` on Windows, when the WMI query fails, writes the same `driver|0|unknown` line as a device with no signed drivers and declares no status, and `battery` on Linux with an unreadable `/sys/class/power_supply` answers `count` 0 with `result_status` `constrained`, so an automation must check `result_status` and `notes` before it takes `count` 0 to mean nothing is there. The dashboard card does not split status lines out: it shows each as an ordinary row, and its "Not available on this platform, or the table is empty." text appears only when the device wrote no line at all. **They differ in audit mechanics and in failure mode, though.** The REST route and the MCP tool, together with the quarantine release confirmation (`DELETE /api/v1/quarantine/{agent_id}`, which takes one of the same slots while it waits and skips the wait when none is free), are the only paths covered by the shared limit of 2 live reads per caller and 4 in all (the dashboard **Get live info** path, `/fragments/device/live/run`, is not, and keeps its own poll semantics until it moves onto the shared read), and the REST route and the MCP tool answer only after the device has finished (partial output without a final row is never returned, but a chunk the server failed to store cannot be detected; see the REST and MCP references). On the failure side: the REST endpoints are **audit-fail-closed** — if the audit row cannot persist they return `503` + `Sec-Audit-Failed: true` and serve no data (or, for `/live`, dispatch nothing), (the MCP `get_device_live` tool does the same: its `requested` row is fail-closed and it dispatches nothing without it), whereas these dashboard panels set `Sec-Audit-Failed: true` on the response but continue to render (a transient audit hiccup must not blank the dashboard). Alert on `Sec-Audit-Failed: true` from **either** surface as a SOC 2 CC7.2 evidence-gap signal. See [REST API — DEX](rest-api.md).

##### Granting an automation account the live reads

An agentic worker or script that reads all 22 kinds over REST (`POST /api/v1/dex/devices/{id}/live`) or MCP (`get_device_live`) needs five grants:

| Grant | Scope | Covers |
|---|---|---|
| `GuaranteedState:Read` | the device's management group | every kind (the first gate) |
| `Execution:Execute` | the device's management group | every kind (the second gate) |
| `Inventory:Read` | global | `uptime`, `processes`, `process_tree`, `disk` and the eight hardware and disk kinds (12 kinds) |
| `Infrastructure:Read` | global | `adapters`, `wifi`, `services`, `netconfig`, `arp`, `dns_cache`, `listening`, `connections` and `capture_sources` (9 kinds), and the connections of `process_tree` |
| `UserManagement:Read` | global | `users` |

For MCP the token must be `operator` tier (a `readonly` or `supervised` token is refused). Of the seeded roles, `Operator` holds `Inventory:Read`, `Execution:Execute` and `GuaranteedState:Read`, so it reads 12 of the 22 kinds (a tree without connections); `ITServiceOwner` adds `Infrastructure:Read` but not `UserManagement:Read`, so it reads 21 and `users` is refused; `Viewer` holds `Inventory:Read` and `UserManagement:Read` but neither `Infrastructure:Read` nor `Execution:Execute`, so it reads none; only `Administrator` holds all five. A principal assigned both `Viewer` and `Operator` can read `users` although neither role alone can. Least privilege therefore needs a custom role.

Weigh these before granting:

- `UserManagement:Read` is a topology-floored grant that also opens `GET /api/v1/rbac/roles` and the rest of the role graph: the account that reads logged-in users also sees the authorization topology.
- The per-kind grants are decided by the dispatch chokepoint and are **inert while RBAC enforcement is off** (the default). The live read then needs an administrator session, because the legacy scoped `Execution:Execute` gate admits only an administrator, and a service-scoped token is refused outright.
- With RBAC on, a **service-scoped token** is held to the `ITServiceOwner` ceiling per pair, whatever its minter holds: it reads at most the 21 kinds `ITServiceOwner` covers, and `users` is refused (`403`, `error.reason` `dispatch_denied`, no `permission` field, nothing sent). On REST and MCP its effective read is the intersection of the ceiling and its minter's own grant on each pair: only the kinds whose pair the minter also holds, for devices inside its service. The two scoped gates also require the minting account to be active and to hold `GuaranteedState:Read` and `Execution:Execute` for that device (`403`, `error.reason` `minter_grant_missing` or `minter_account_inactive`). On the dashboard cards the minter's grant is not consulted, because the cards dispatch as the system with no caller, and a service-scoped token cannot run a card at all: after the ceiling and the two scoped route gates, the run step refuses it before anything is dispatched (see "Result-poll command binding" above), and a poll for any command id reads nothing for it because such a token owns no command record. The audit rows of a REST or MCP read carry the minting account's username. The ceiling is applied on REST, on MCP and on the dashboard cards, where it is decided on the run and again on the result poll, before any stored row is read.
- A refusal for a missing grant does not name the grant on REST (`dispatch denied: reason=forbidden`); the MCP message names it. Support finds it from the per-kind table in [rest-api.md](rest-api.md#post-apiv1dexdevicesidlive), or from the server log line `dispatch denied: <plugin>:<action> reason=forbidden securable=<securable> caller=<principal>`.
- The grants gate the REST route and the MCP tool only. The dashboard cards dispatch as the system, so a seeded `Operator` sees cards there that REST refuses; a service-scoped session is the exception: it is held to the `ITServiceOwner` ceiling on the cards too, and a pair the ceiling passes is still refused at the run step (a note, nothing dispatched). The stored replies are readable by any `Response:Read` holder. The ceiling also holds a service-scoped token on every step of `POST /api/v1/bundles` and the MCP tool `execute_bundle`.
- The reads are bounded to 2 per principal and 4 per server process, and a slow kind carries a 120000 ms retry hint.

The two per-device DEX reads of the `/dex` device drill-down, `POST /api/v1/dex/devices/{id}/perf-live` and `POST /api/v1/dex/devices/{id}/procperf-live` (MCP `get_dex_device_perf_live` and `get_dex_device_procperf_live`), are not kinds of this grid and take no `kind`, but an automation account reads them under the same two scoped grants (`GuaranteedState:Read` and `Execution:Execute` on the device's management group) and one global grant, `Infrastructure:Read`, for the `echo`/`sql` pair they dispatch (RBAC on; with RBAC off they are admin-only, the scoped Execute needing the `admin` role). That third grant is decided by the same dispatch chokepoint after the audit row, and its REST refusal (`dispatch denied: reason=forbidden`) does not name it; see [rbac.md](rbac.md). The seeded `Administrator` and `ITServiceOwner` roles hold it and no principal confined to a management group can pass. They share the lease limit above (2 per principal, 4 per server process, together with the live reads), need an `operator`-tier MCP token, and refuse a service-scoped token outright (`service_scoped_refused`) instead of applying the ceiling. Their data is in [dex.md](dex.md).

##### Physical

The Hardware CI record's own **Live** lens (`/hardware` → device → **Live** tab) hx-gets the same `/fragments/device/live/*` fragments as the device page above — same dispatch-and-poll machinery, same cards — and adds ten physical-hardware cards, each wiring an already-shipped agent plugin action into the shared card renderer:

| Card | Source | Audit verb | OS |
|---|---|---|---|
| **Disks** — per-disk model, capacity, media type, and interface | `hardware/disks` | `device.live.hw_disks` | all |
| **Memory** — installed memory modules: slot, capacity, type, speed | `hardware/memory` | `device.live.hw_memory` | all |
| **Processors** — installed CPU(s): model, cores, threads, clock speed | `hardware/processors` | `device.live.hw_processors` | all |
| **Drivers** — installed device drivers: name, version, date, provider, class | `hardware/drivers` | `device.live.hw_drivers` | Windows, Linux |
| **Battery** — presence, charge state, percent, time-to-empty, cycle count, health | `power_health/battery` | `device.live.battery` | all |
| **Thermal** — thermal zone status and temperature | `power_health/thermal` | `device.live.thermal` | all |
| **Disk health (SMART)** — per-disk model, bus and media type, plus SMART health, percent used and spare percent for NVMe drives on Windows only (health is `unknown` on macOS and for SATA, USB and virtual disks, whose percent used and spare percent are `-`) | `disk_actions/smart` | `device.live.smart` | Windows, macOS |
| **Volumes** — mounted volumes: mount points, backing device, filesystem, size | `disk_actions/volumes` | `device.live.volumes` | Windows, macOS |
| **Network adapters** — adapter name, MAC, link speed, status | `network_config/adapters` | `device.live.adapters` | all |
| **Wi-Fi** — current association: SSID, signal, security, BSSID/channel | `wifi/connected` | `device.live.wifi` | all |

The **Memory**, **Processors**, **Thermal**, **Disk health (SMART)** and **Volumes** cards read rows in which the plugin writes a pipe in a free-text field (a slot name, CPU model, thermal zone, drive model or detail, mount point) as `\|` (and a backslash as `/`); each shows it in its own cell. The other cards, including **Disks** and **Drivers**, still split on every pipe, so a pipe in a disk model or driver name shifts that card's columns (#7957; a known limit, because those two plugin actions write that text unescaped). A row with more cells than the card has columns is cut at the last column and the text after it is dropped.

All ten are machine-health reads (hardware attributes, not per-user behavioral data), with three exceptions. The **Network adapters** card shows the device's own MAC addresses (device-identity class, like the `device_ci` record), and the **Wi-Fi** card shows the SSID and the access point's BSSID (a location key: personal data, though not usage-class). In the **Volumes** card a row reports the mount path the operating system gave, so a volume folder-mounted under a user profile, or an APFS volume mounted at `/Volumes/<label>` on macOS, can name an account or carry a personal label. The `device_ci` daily sync replaces such entries with `[redacted]`; this card and the REST and MCP live reads return them unchanged, and the answer is stored in the response store like any command result. All ten require **`Execution:Execute`** plus `GuaranteedState:Read`, scoped to the device's management group — same gating as every other live card. **Drivers** is Windows- and Linux-only: the agent enumerates no equivalent driver registry on macOS. **Disk health (SMART)** and **Volumes** are Windows- and macOS-only: the `disk_actions` plugin's Linux leg does not back either action. The remaining seven (Disks, Memory, Processors, Battery, Thermal, Network adapters, Wi-Fi) report on all three platforms.

**Per-OS limits of the REST and MCP reads.** These are read from the plugin sources, and none was measured on the hardware named. On Linux, **Processors** reads only the `model name`, `cpu cores`, `siblings` and `stepping` lines of `/proc/cpuinfo`, plus the nominal clock (the `@ 2.60GHz` figure in the model name, else the cpufreq `base_frequency`, else `cpuinfo_max_freq`; the live `cpu MHz` line is never read, so the clock does not change from one read to the next); a host without them (Linux arm64 kernels likely) writes only the unknown-processor status row, which the REST route and the MCP tool answer as `502` `device_error` (not measured on arm64 hardware). On macOS, **Thermal** answers one row whose second cell is a thermal-state word (`nominal`, `fair`, `serious`, `critical` or `unknown`) and whose temperature cell is empty, because macOS reports no temperature; macOS **Disk health (SMART)** reports health `unknown` on every drive and is `constrained` on a run that finds a drive, with provenance `macos:iokit:health_unread` unless a stronger cause applies (no block devices answers `unavailable`; an IOKit failure is partial; a device with no BSD name is `constrained` with `macos:iokit:no_bsd_name`). The Windows **Drivers** list is cut at 512 rows and says so in a `driver|<n>|__truncated__` marker, which the REST and MCP answers carry as a note and not as a row. A device whose agent does not carry an action answers `unknown action` and the read ends `502` `device_failed`; the `422` `plugin_not_found` refusal applies only when the server holds the device's reported plugin list, so a device with no recorded list (or a degraded read) is not refused and the command is sent. An error answer carries no `notes` and no `result_status`.

**Per-OS limits of the network, service and user reads over REST and MCP.** Read from the plugin sources; none was measured on every platform named. **Services** answers `os` and columns that depend on it: Windows `name`, `display_name`, `status`, `startup`; Linux `name`, `status`, `description`; macOS `label`, `pid`, `last_exit_status`, `startup`. The device OS is read from the device record (the lookup also reads the tag store) after the permission checks and before anything is sent; the lookup answers three refusals and sends nothing in any of them: a device that is not connected is `503` `no_agents_reached` like every other kind (audit `reason=os_offline`); a failed lookup is a retryable `503` with reason `unavailable` (MCP `-32603`; audit `os_lookup_failed`), and because it reads the tag store a tag-store fault refuses every `services` read; a value other than `windows`, `linux` or `darwin` is a permanent `422` with its own reason `os_unsupported` (MCP `-32602`, no retry hint; audit `os_unsupported`) (a device that reports no operating system is in this case: it cannot serve `services`, and serves `process_tree` without connections, reason `os_unknown`). The agent writes the Windows display name and the Linux description unescaped, so a pipe there stays in its column (the surplus cells are joined back into that cell), while a pipe in the service name before it is ambiguous. On macOS `last_exit_status` is launchctl's last exit code and never a state (a running job has a `pid`; the API derives no running or stopped state, where the dashboard card counts the rows whose status contains "run"); the macOS agent lists at most 512 services and says so with a `svc|__truncated__|-|<total>|-` note, which is not a `truncated` flag (a service whose own name is `__truncated__` also reads as a note); a Linux list over 1000 units is cut on MCP (REST serves up to 20000); a Windows service-control open failure writes nothing and reads `device_error`. **Adapters & IP** (`netconfig`) is one row per address, loopback excluded; Linux and macOS repeat the default gateway on every row or give `-`. **Network adapters** (`adapters`): an adapter with no link reads `speed_mbps` 18446744073709 from the Windows agent (the API's all-ones speed divided by 10^6, written unchecked); the server maps exactly that value to `0`, as Linux and macOS write unknown, so `0` means no speed is known on every OS, and any other number is the device's own. **ARP** is IPv4 and IPv6 with incomplete entries on Windows, IPv4 resolved entries from `/proc/net/arp` on Linux, and `-` for the interface and the type on macOS. **DNS cache** lists the resolver cache on Windows (the agent writes a pipe in a cached name as `\|`, so the name stays in its cell, and a Windows failure writes a `not_available` line and declares `result_status` `unavailable`, which reads as `200`, `count` 0, `result_status` `unavailable`); macOS cannot expose it and answers `count` 0 with an `unsupported` note; on the one Linux host observed (systemd 259) the agent's `resolvectl cache` is not a verb and its `systemd-resolve --statistics` fallback does not exist, so the REST and MCP answer is `200`, `count` 0, `result_status` `unavailable` with the `not_available` line in `notes` (a host where only the statistics tool answers returns `dns_stats` lines with no status, `count` 0). **Listening ports** and **Active connections** are TCP only: Windows reads IPv4 only, Linux adds IPv6 but writes the address as raw hex, and macOS writes `*` for a wildcard listener; the last column is the owning pid on Windows and macOS and the socket inode on Linux, never a pid there. **Wi-Fi** reports one row per connected radio on Windows (Linux and macOS report the current association); `Not connected`, `No wireless interface` (a Windows host with no wireless adapter) and an undetermined state are notes; each connected row is served as its first five cells, so the `channel` and `noise_dbm` cells the plugin writes after the fifth are not in the answer; the fifth cell (`interface_or_channel`) is the interface description on Windows, the interface name (for example `wlan0`) on the Linux NetworkManager paths and a channel number on macOS; `signal` is the 0 to 100 signal quality on Windows, a percentage on the Linux NetworkManager paths and the RSSI in dBm on macOS (negative, 0 when not associated); `security` is free text that differs per OS (Windows the authentication algorithm name, Linux the NetworkManager security string with `Open` for none, macOS CoreWLAN's text or `Unknown`), so it is not comparable across OSes; and an SSID can read `<ssid-withheld>` on macOS. **Capture sources** over REST and MCP lists every source the agent reports with its `true`, `false` or `errored` state; the dashboard card lists 11 of them and shows `errored` as off; `enabled` is the configured state, not proof that rows are being captured (Linux and macOS answer a source enabled with `rows` 0). **Logged-in users**: `host_or_domain` is the remote host on Linux and macOS (`local` when none) and the domain (or `local`) on Windows; `logon_type` is `RDP` or `console` on Windows and `remote` (a `pts/` or `ttys` terminal) or `console` on Linux and macOS; `session` is the numeric session id on Windows and the terminal name on Linux and macOS. The agent writes the text unescaped, so the server absorbs surplus cells into `host_or_domain` and reads `logon_type` and `session` from the end of the row: a pipe in a Linux user or host string cannot move a cell into those two, though the `user` and `host_or_domain` cells can still be split wrongly.

**Process tree over REST and MCP.** The tree is returned as a flat depth-first list (a parent before its children; `ppid` and `depth` carry the tree) and hashes every on-disk executable like Processes, so it is a slow-class read. Its connections are a second command, `network_diag/connections`, joined by pid on Windows and macOS and sent under the same deadline and held slot as the tree, as the same caller (a caller without `Infrastructure:Read` gets the tree with `connections_omitted` true and reason `dispatch_denied`; an operator whose `Infrastructure:Read` is group-scoped always gets that, because the grant is global). On Linux the agent reports a socket inode where the join needs a pid, so the second command is not sent and the answer carries `connections_omitted` true with reason `no_pid_attribution`; the dashboard Processes card still dispatches the second command on every OS and joins on whatever field it receives, so on Linux it joins on an inode (a defect of the dashboard path, left unchanged). An omission is a success, never an error, and is recorded as a `partial` audit row of `device.live.process_tree`. **Retrying a whole tree to obtain the connections re-hashes every image**; read `connections_omitted_reason` instead. A service-scoped token whose `ITServiceOwner` ceiling lacks `Infrastructure:Read` gets the tree too, with reason `dispatch_denied` (or `gate_unreadable` when the ceiling cannot be read). The dashboard Processes card does not serve a service-scoped session at all: it is refused at the run step before anything is dispatched (see "Result-poll command binding"), so the omission is a REST and MCP behaviour only. `connections_omitted_reason` is one of: `no_pid_attribution` (Linux), `os_unknown` (the device OS could not be used; the cause is in the audit row), `dispatch_denied`, `gate_unreadable`, the zero-reach tokens (`plugin_not_found`, `kill_switched_os`, `quarantined`, `invalid_scope`, `containment_unreadable`, `route_unreadable`, `os_gate_unreadable`, `no_targets`, `target_resolution_failed`, `unavailable`), `internal` (the second dispatch threw), or, for a second command that was sent, `timeout`, `incomplete`, `device_failed`, `device_error`, `output_too_large`, `store_degraded` or `shutting_down`; `unavailable` is also what an answer reads when no connections read was supplied. A pid's connections are listed once, on the first node of that pid (a node sharing a pid with an earlier one carries `connections_total` only, and a note counts them); each node shows at most 16, and the whole answer at most as many attached connections as its node cap. Device text is cut to a byte bound (address 64, name 1024, hash 128, path 4096 bytes, counted in a note), and the rendered `processes[]` is bounded at 8 MiB: past it the list is cut at a node boundary, `truncated` is true (REST refuses the answer, MCP flags it) and a note says so; the notes that say something was not shown come first, so the 16-note cap cannot drop them. **Accepted residuals of the join:** the tree and the connections are two reads taken a moment apart and matched on pid, so `connections_omitted` false means the connections command answered, not that every connection was seen (a Windows or macOS connections read that failed silently joins as no connections, and the Windows leg lists IPv4 established connections only), and a pid reused between the two reads can attach one process's connections to its successor; treat `connections` as a point-in-time hint, never as proof that a process has none. A tree read counts under `device.live.process_tree` only, never under `device.live.connections`: the works-council count is per verb, and the `requested` row names both pairs (see the counting recipes in [Audit log](audit-log.md)).

**Data classes of the REST and MCP live reads.** Personal data, returned unredacted and stored in the response store like any command result: `users` (account names, remote hosts or the Windows domain), `connections` (remote endpoints), `arp` (neighbour IP and MAC addresses), `dns_cache` (resolved names), `wifi` (the SSID and the access point's BSSID, a hardware address that is a location key in public wardriving databases: treat the whole row as personal data) and `process_tree` (process names and paths and, where joined, remote endpoints). `adapters` (the device's own MAC addresses) and `netconfig` (its own addresses and gateway) are device-identity reads, the class of the `device_ci` record, and `capture_sources`, `services` and `listening` are machine-health reads. `arp` and `wifi` are identifier and location class: personal data and erasure sources, but not usage-class, so they stay out of the works-council behavioural count; `users`, `connections`, `dns_cache` and `process_tree` are usage-class. The per-kind grants gate the REST route and the MCP tool only: the dashboard cards dispatch as the system behind the two scoped gates, and any `Response:Read` holder (the seeded `Operator`, `Viewer` and `ITServiceOwner` roles) can read the stored rows of these kinds made by someone else, within device visibility; the Forensics tier does not cover them. Known limits: a `count` 0 from `users`, `netconfig`, `arp`, `listening` or `connections` is never evidence of absence, so no evidence procedure may cite it as proof; the `process_tree` join limits above; a silently failed read of a no-output kind reads as an empty `200` (see above); the Linux `dns_cache` read returned no names on the one host observed (systemd 259); and `retry_after_ms` for the 13 slow kinds is a conservative figure, not a measured budget.

**Deferred: disk-encryption status.** BitLocker/FileVault/LUKS state (`bitlocker/state`) was investigated for this round and dropped, not shipped. Its three platform legs return incompatible wire shapes — Windows a 5-field volume/conversion/percent/method/protection record, Linux a 3-field volume/crypto-type/active-or-inactive record with entirely different field semantics at the same positions, and macOS a bare 1-field enabled/disabled flag — so one generic column table would mislabel the Linux and macOS data. It needs a bespoke per-OS renderer rather than the shared card table; filed as a follow-up.

### REST API

**List all agents (legacy endpoint):**

This endpoint does not require authentication. It returns only currently connected agents (those with an active gRPC session).

```bash
curl -s http://localhost:8080/api/agents
```

Response:

```json
[
  {
    "agent_id": "a3f1c9e2-7b4d-4e8a-9f12-3c5d6e7f8a9b",
    "hostname": "web-prod-01",
    "os": "windows",
    "arch": "x86_64",
    "agent_version": "0.9.3"
  }
]
```

Note: This legacy endpoint does not include `status` or `last_heartbeat` fields. It only lists agents with active gRPC streams (implicitly online).

---

## Agent Heartbeat and Session Keepalive

After registration, agents maintain a persistent gRPC bidirectional stream with the server. The heartbeat serves three purposes:

1. **Liveness** -- the server marks agents as offline if no heartbeat is received within the configured timeout.
2. **Metadata refresh** -- agents report updated OS version, IP address, and plugin inventory on each heartbeat.
3. **Command delivery** -- the server uses the open stream to push `CommandRequest` messages to the agent without polling.

Heartbeat interval is configured agent-side (default: 30 seconds). The server's offline threshold is typically 3x the heartbeat interval.

### Endpoint clock offset

Each heartbeat reply carries the responder's clock time (`server_time`). The responder is the gateway for an agent connected through one, otherwise the server. The agent times each heartbeat's round trip and computes how far its own clock is from the responder's:

- **Offset** = agent time at send + half the round trip − responder time. A positive value means the endpoint clock is ahead.
- **Uncertainty** = half the round trip (rounded up) + any sleep during the call that the round-trip timer missed (at most 100 ms) + 2 ms, the 2 ms covering the three times being read in whole milliseconds. At the time of the exchange, the true offset lies within this distance of the reported value, provided the network delay is the same in both directions.

The agent keeps the last eight usable exchanges and reports the one with the shortest round trip, which is the least affected by uneven network delay. An exchange is not used when the call failed, when the reply carries no time (an older responder), when the round trip exceeds 2 seconds, or when the system slept during the call. An exchange older than 10 minutes, or two heartbeat intervals when the interval is longer, is dropped. A reconnect starts the window again, since the new responder may be a different machine.

The agent also compares how far its wall clock moved with a clock that keeps counting while the system sleeps, at three points in each heartbeat on the same connection (when it builds the heartbeat, just before sending it and just after the reply). The sleep-inclusive clock is `CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS and `GetTickCount64` on Windows. A difference above 100 ms (on Windows, plus 100 ppm of the time between the two readings: 3 ms at the default 30-second interval) means the clock was stepped and discards the window; an exchange during which the clock was stepped is not used. A difference above 1 second is also counted and reported as a clock jump. Waking from sleep moves both clocks together and is not a jump. On Linux and macOS a time service's gradual correction adjusts both clocks and is not a jump either. On Windows `GetTickCount64` is not adjusted, so a gradual correction of more than the 100 ms plus that allowance within one heartbeat interval discards the window, and one of more than 1 second counts as a jump; a large correction by the Windows Time service can do either, which reflects a real correction rather than a wrong offset. With a long interval that allowance also raises the step threshold, so a smaller step goes unseen (the threshold is 460 ms at a one-hour interval), and on hardware whose clock drifts faster than 100 ppm the offset stays absent for as long as the drift lasts. More than one jump can be counted in one heartbeat; the last-jump tag keeps only the latest. A clock step while the agent is disconnected is not counted.

The results are sent as heartbeat status tags:

| Tag | Value | Sent when |
|---|---|---|
| `yuzu.clock_offset_ms` | Signed offset in milliseconds | At least one usable exchange is in the window |
| `yuzu.clock_uncert_ms` | Uncertainty in milliseconds | Together with the offset |
| `yuzu.clock_jumps` | Clock jumps detected since the agent started | At least one jump has been detected |
| `yuzu.clock_last_jump_ms` | Signed size of the most recent jump in milliseconds (positive: the clock moved forward) | Together with the jump count |

A missing offset tag means the offset is unknown; it is never sent as `0`. It is missing on the first heartbeat after the agent connects (each heartbeat reports exchanges made before it), after a step of the clock, when every recent exchange was rejected, on a platform without a sleep-inclusive clock, and when the measurement is disabled.

Limits:

- The offset is measured against the responder's clock, not against true time. A gateway or server with a wrong clock makes every agent it answers look wrong by the same amount, so keep gateways and servers synchronised with NTP.
- The value is reported by the agent itself. It is a health signal and is not used for authorization, certificate checks or audit timestamps. It describes the machine's clock, not what anyone does on the machine; the jump count records changes to the clock, not user activity.
- While a time service gradually corrects the clock on Linux or macOS, the reported offset can trail the correction until a newer exchange becomes the best one or the old one ages out. A step of the clock is not affected: it discards the window.
- The agent never changes the endpoint's clock.

The server stores the latest tags with the rest of the heartbeat but does not yet display, export or alert on them, and there is no supported way to read them yet; a server view, REST and MCP reads, and alerting are planned (ADR-0076). To turn the measurement off, start the agent with `--clock-offset-disable` or set `YUZU_AGENT_CLOCK_OFFSET_DISABLE=1` (for example in `/etc/yuzu-agent/yuzu-agent.env` under the shipped systemd unit on Linux, in the launchd `EnvironmentVariables` on macOS, or on the service command line on Windows; the installers have no dedicated switch, as for the other `--*-disable` flags). All four tags then stop, and the agent logs the opt-out at startup.

---

## Agent CLI Flags

The full set of agent command-line flags:

| Flag | Description | Default |
|---|---|---|
| `--server` | Server address (`host:port`) | `localhost:50051` |
| `--enrollment-token` | Pre-shared token for Tier 2 enrollment | (none) |
| `--enrollment-token-file` | File holding the enrollment token (first line); read once at start (under a 5 s deadline) and removed after the first accepted registration or when the server refuses the token. A token read from it takes precedence over `--enrollment-token` / `YUZU_ENROLLMENT_TOKEN`; if the file is absent or unusable, the option or environment value stands. **Accepted only if** the first line is a 64-hex-character token (anything else, including a `yuzu_enroll_...`-shaped string, is ignored with a warning rather than sent, unlike `--enrollment-token`, which sends whatever it is given and lets the server reject it) **and** the opened file is owned by SYSTEM or root, by Administrators (Windows) or by the account the agent runs as, and on Linux and macOS is not group- or other-writable and is readable by the agent (for example mode `0640` root:agent or `0600` agent-owned); a file that fails the owner or mode rule is ignored with a warning. The check reads mode bits only; macOS ACLs are not consulted (the owner rule still applies). On Windows only a path on a local fixed drive is read; a network-share, removable-drive or extended-length (`\\?\`) path is ignored with a warning. The agent removes the file after the first accepted registration: under the shipped systemd unit (`ProtectSystem=strict`, only `/var/lib/yuzu-agent` writable) a file elsewhere is read but cannot be removed, so place it under `/var/lib/yuzu-agent`. When the server refuses the token (unknown, expired, revoked or used up) the agent removes the file, and its next start registers without the file's token (with an `--enrollment-token` / `YUZU_ENROLLMENT_TOKEN` value if one is set, otherwise without a token, into the approval queue); a file that could not be removed is read and presented again on the next start, so keep it where the agent can delete it (see the placement rule above); a refusal that is not about the token, such as an administrator denying the agent, leaves the file in place, and to enrol with a token again you supply a current one; do not bake a token file into a golden image or VDI template (each machine started from it uses one of the token's uses, and a non-persistent image that still carries a token the server has expired, revoked or used up adds a new entry to Pending Agent Approvals on every boot, because each boot is a new agent id; the queue is not capped). The Windows installer writes it to `%ProgramData%\Yuzu\enrollment-token` (Administrators and SYSTEM only) for the service, so a service it registers does not carry the token on its command line. An agent older than this option exits with code 109 when started with it. Env: `YUZU_ENROLLMENT_TOKEN_FILE` | (none) |
| `--ca-cert` | Path to CA certificate PEM file (verifies the server) | (auto-discover) |
| `--client-cert` | Path to client certificate PEM file (mTLS) | (auto-discover) |
| `--client-key` | Path to client private key PEM file (mTLS) | (auto-discover) |
| `--cert-store` | Windows certificate store name (e.g. `MY`) | (none) |
| `--cert-subject` | Subject CN match for cert store lookup | (none) |
| `--cert-thumbprint` | SHA-1 thumbprint for cert store lookup (hex) | (none) |
| `--no-cert-discovery` | Disable client-certificate auto-discovery. By default, when no `--client-cert` and no `--cert-store` is given, the agent looks for a client certificate and key pair in `YUZU_CLIENT_CERT`/`YUZU_CLIENT_KEY`, then (Linux and macOS only) at `/etc/yuzu/agent.pem` + `/etc/yuzu/agent-key.pem`, `/etc/pki/tls/certs/yuzu-agent.pem` + `/etc/pki/tls/private/yuzu-agent.pem`, and `/etc/ssl/certs/yuzu-agent.pem` + `/etc/ssl/private/yuzu-agent.pem`, using the first pair whose files both exist. Windows checks only the environment variables. This flag turns that search off; it does not affect discovery of the install CA used to verify the server. It does **not** stop `YUZU_CLIENT_CERT`/`YUZU_CLIENT_KEY` from being used: those are also the environment bindings of `--client-cert`/`--client-key`, so when set they still configure the client certificate | (enabled) |
| `--cert-dir` | Directory for the auto-provisioned per-agent mTLS credential (env `YUZU_CERT_DIR`) | `<data-dir>/certs` |
| `--no-auto-provision-cert` | Disable PKI auto-provisioning (do not request a per-agent client certificate at enrollment) | (enabled) |
| `--tls-system-roots` | Allow the agent to verify the server against the operating system's trust store when no CA is pinned (no `--ca-cert`, and no install CA found at the standard path, for example `/etc/yuzu/certs/default-ca.pem` or `C:/ProgramData/Yuzu/certs/default-ca.pem`). Without it the agent refuses to connect in that situation, because the system store does not trust a Yuzu self-signed install CA and accepting any publicly trusted certificate would allow an impostor server. Use it only when the server certificate chains to a public or corporate CA already in the system store; the agent logs a warning when it is in effect. Env: `YUZU_TLS_SYSTEM_ROOTS`, read by value: `1`/`true`/`yes`/`on` enable it, `0`/`false`/`no`/`off` or unset leave it off. The flag can only turn it on | off |
| `--allow-loopback-destinations` | Let the caller-named network sinks (`netprobe` icmp/tcp, `network_actions.ping`, `wol.check`, `content_dist.stage`, `discovery.scan_subnet`) connect to a loopback address. Without it a loopback target is refused (`destination_refused`; `netprobe` reads `refused-destination`). It never opens link-local, cloud-metadata, unspecified, multicast or reserved addresses, and it is a setting of the agent, not a parameter of a command. Env: `YUZU_AGENT_ALLOW_LOOPBACK_DESTINATIONS`. The agent logs the setting once at start-up. | off |
| `--plugin-dir` | Directory containing plugin shared libraries (env `YUZU_PLUGIN_DIR`). The default is `<exe_dir>/../plugins`, where `<exe_dir>` is the directory part of the path the agent was started by (`argv[0]`), not resolved through `PATH` or symlinks. Started by absolute path, as the published agent image (`yuzu-agent-chisel`, `ENTRYPOINT ["/usr/local/bin/yuzu-agent"]`) does, it is `/usr/local/plugins`. Nothing is installed there: the image's default `CMD` passes `--plugin-dir /usr/lib/yuzu/plugins`. Started by bare name through `PATH`, `argv[0]` has no directory part, so the default resolves against the working directory (`<cwd>/../plugins`). A compose `command:` (or `docker run` argument) override replaces the image's `CMD`, so it must restate `--plugin-dir` | `<exe_dir>/../plugins` |
| `--log-level` | Logging verbosity (`trace`, `debug`, `info`, `warn`, `error`; lowercase and case sensitive, and an unrecognised value, including `WARN`, is treated as `off`; `--verbose` forces `trace` whatever this says). The `agent_actions` plugin's `set_log_level` action (needs `Infrastructure:Write` and, through the REST command dispatch, `Execution:Execute`) changes it at runtime but does not persist it, so it reverts when the agent restarts (env `YUZU_LOG_LEVEL`) | `info` |
| `--log-file` | Path for an on-disk log file, written in addition to the console. A Windows service agent has no console, so it defaults to `yuzu-agent.log` under its data directory (env `YUZU_LOG_FILE`) | (none) |
| `--log-max-size` | Size in bytes at which the agent's log file rotates. Applies whenever the agent writes a log file (`--log-file`, or the Windows-service default above), otherwise ignored (env `YUZU_LOG_MAX_SIZE`) | `52428800` (50 MB) |
| `--log-max-files` | Number of rotated log files kept. Applies whenever the agent writes a log file, otherwise ignored (env `YUZU_LOG_MAX_FILES`) | `5` |
| `--debug` | Sets the agent's `debug_mode` configuration value to `true`. In this release it enables no extra behaviour: the only effect is that the `status` plugin's `connection` output reports `debug_mode` as `true`. It does not change the log level; use `--log-level debug` or `--verbose` for more logging. No environment variable | off |
| `--clock-offset-disable` | Stop measuring the endpoint's clock offset against the heartbeat responder (see [Endpoint clock offset](#endpoint-clock-offset)): nothing is computed and no `yuzu.clock_*` heartbeat tag is sent. Deploy-time setting, not a server-side runtime toggle. Env: `YUZU_AGENT_CLOCK_OFFSET_DISABLE` | off |
| `--update-check-interval` | Seconds between OTA update checks. Values are clamped to between 1 second and 8,760 hours (one year); the startup log line `OTA update checker started (interval=…s)` shows the effective value. Ignored with `--no-auto-update` (env `YUZU_UPDATE_CHECK_INTERVAL`) | `21600` (6 hours) |
| `--container-runtime-endpoint` | Linux only. Absolute path of ONE read-only unix socket the operator provides in front of the container runtime, used by the `virtualization` plugin's `runtime_posture` action to read container state. Unset, the plugin never opens a socket. The endpoint must admit only the four read-only requests the plugin sends (see [Container runtime posture endpoint](#container-runtime-posture-endpoint-linux-opt-in)). The runtime's own default sockets are refused even when named here. The packaged service unit never sets it; contract and recipes: `docs/virtualization-runtime-posture-design.md` (env `YUZU_AGENT_CONTAINER_RUNTIME_ENDPOINT`) | (none) |

Agent logging is asynchronous (#4666 PR-2): a producer thread enqueues a formatted line onto a fixed-size 8192-slot queue and returns; one dedicated worker thread does the actual sink I/O, so a stalled log destination no longer blocks the agent. Under sustained overload the queue silently drops the oldest still-queued lines (`overrun_oldest`) rather than growing or blocking. There is no `--log-sync` flag to opt back into synchronous logging. A shutdown that cannot tear this logger down within an internal 2-second grace, or that fails outright while doing so, self-exits with a new code, 5 (distinct from the existing 1/3/4); see "Stopping a wedged agent" in [Server Administration](server-admin.md) for the full exit-code reference and the async-logging behavior details, and "If log volume matters" in the same page for the level-gating consequence for the SIGINT/SIGTERM shutdown log line (it goes silent at `--log-level warn` or above).

### Container runtime posture endpoint (Linux, opt-in)

The `virtualization` plugin's `runtime_posture` action (instruction `Container Runtime Posture`) reports which container runtimes a Linux host has and how they are set up. It lists the containers, and their risky settings (privileged, network mode, a runtime socket mounted into the container), only when you give the agent an endpoint. Without one it reads file and socket metadata only and never opens a socket. The agent is never added to the `docker` group and never connects to a runtime's own socket: `/run/docker.sock`, `/var/run/docker.sock`, `/run/podman/podman.sock` and `/run/containerd/containerd.sock` are refused as an endpoint.

To set it up:

1. Run a request-filtering proxy in front of the runtime, as root, under its own systemd unit that owns the socket directory (`RuntimeDirectory=yuzu-agent`). It listens on `/run/yuzu-agent/runtime.sock` and forwards to the runtime's socket.
2. Make that socket owned by root, group the agent's group (`yuzu-agent` on the packaged unit), mode `0660`, and keep every parent directory root-owned and not writable by group or other. A socket under `/tmp` or a home directory, or a symbolic link, is refused.
3. Configure the proxy to admit only these four requests, matched byte for byte on every request of a connection (not only the first), and to refuse everything else: `GET /version`, `GET /info`, `GET /containers/json?all=1` and `GET /containers/{id}/json`, where `{id}` is 12 to 64 lowercase hexadecimal digits. The proxy filters requests, not responses: whatever it admits comes back unchanged, and a permissive proxy lets a compromised agent reach whatever the proxy permits.
4. Set `YUZU_AGENT_CONTAINER_RUNTIME_ENDPOINT=/run/yuzu-agent/runtime.sock` in `/etc/yuzu-agent/yuzu-agent.env` and restart the agent. The startup log then says `container runtime endpoint: configured` (the path itself is never logged).
5. Run the `Container Runtime Posture` instruction on the host and check that the `endpoint` row reads `ok`. Any other state names the reason on that row (`endpoint_refused` carries the refusal reason, `permission_denied` means the agent could not connect, `unreachable` means nothing answered) and the result is `CONSTRAINED`.

The contract, the bounds and the security review are in the [design note](../virtualization-runtime-posture-design.md); the rows and tokens are in the plugin README (`agents/plugins/virtualization/README.md`).

### Per-agent mTLS auto-provisioning (PKI)

When the server runs with its built-in CA and the agent has no operator-supplied
client certificate (`--client-cert`/`--cert-store`) but does have the server CA
(`--ca-cert`), the agent automatically obtains its own client certificate at
enrollment: it generates an EC P-256 keypair + CSR, the server signs a per-agent
leaf (`CN=<agent-id>`) and returns it, and the agent persists the leaf + key
(mode `0600`) + issuing chain under `--cert-dir`, then reconnects with mutual TLS.
The leaf auto-renews once two-thirds of its lifetime has elapsed (checked at agent
start). Pass `--no-auto-provision-cert` to opt out (e.g. when you supply your own
client certificate). See `docs/auth-architecture.md` "Per-agent mTLS".

This applies equally to agents enrolling **through the Erlang gateway** — the
gateway relays the `RegisterResponse` verbatim **and signs the forwarded CSR**
(`ProxyRegister`, PKI PR5d), so the per-agent leaf reaches the agent on both the
direct and gateway paths.

**Files written under `--cert-dir`** (default `<data-dir>/certs`):

| File | Contents | Mode |
|---|---|---|
| `agent-client.key` | The agent's EC P-256 private key — never leaves the host, never sent to the server | `0600` |
| `agent-client.pem` | The per-agent client leaf the server issued (`CN=<agent-id>`) | `0644` |
| `agent-ca.pem` | The issuing CA chain the agent pins the server against | `0644` |

**Key loss → automatic re-provisioning.** If `agent-client.key` is deleted or
corrupted, the agent transparently re-provisions on its next enrollment: it
generates a fresh keypair + CSR and the server issues a **new** leaf with a
**new serial**. The previous serial remains in the server's issued-cert inventory
(`GET /api/v1/ca/issued`, which a management-group-confined account, or one with no `Inventory:Read` grant, is refused) as an orphaned row that no live agent holds — this is
harmless, but if you reconcile the inventory you should expect one orphan per
key-loss event and may revoke it for tidiness. No manual re-enrollment is needed.
The same happens when the key is unreadable or unparseable at startup, or when
`agent-client.pem` no longer matches `agent-client.key` (an interrupted renewal
replaced the key but not the leaf): the agent logs `agent_csr: ... treating the
credential as missing`, enrols without a client certificate (accepted under
gradual enforcement) and receives a new leaf. A transient read failure of the key
file triggers this too. After upgrading to this version, any agent already
holding a mismatched pair re-enrols once on its first restart; the signer applies
a per-agent 30 s floor and no global limit, so expect one issued row per such
agent.

> **Revocation is not bypassable by key deletion.** Auto-re-provisioning applies
> only when the agent's prior cert was *not* revoked. If you **revoke** an
> agent's certificate (`POST /api/v1/ca/revoke`) and that agent then deletes its
> key and reconnects, the server **refuses** to issue a fresh leaf (audit
> `ca.cert.reissue_blocked`, metric `yuzu_server_ca_reissue_blocked_total`) — the
> agent cannot silently resurrect a revoked identity. To bring a revoked agent
> back, an operator must deliberately re-approve it (clearing the revocation),
> not merely let it re-enroll.

> **Gateway-proxied agents:** per-agent mTLS revocation is enforced on
> **direct-connect** agents only. An agent that reaches the server *through a
> gateway* presents its leaf to the gateway, not the server, so revoking that
> agent's certificate (`POST /api/v1/ca/revoke`) does **not** by itself cut it
> off the data plane — the server never sees the agent's leaf on the
> gateway→server hop. To decommission a gateway-proxied agent promptly, also
> disconnect it at the gateway/management layer. Through-gateway cryptographic
> revocation is tracked in #5578 (no committed release). See
> `docs/auth-architecture.md` "Gateway-proxied agents: revocation scope".

### Windows Certificate Store Integration

On Windows, agents can read their mTLS client certificate and private key directly from the Windows certificate store instead of PEM files on disk. This uses CryptoAPI/CNG (`CertOpenStore`, `CertFindCertificateInStore`, `NCryptExportKey`) and searches the Local Machine store first, falling back to Current User.

**By subject name:**

```bash
yuzu-agent --server server.example.com:50051 \
           --cert-store MY \
           --cert-subject "yuzu-agent"
```

**By thumbprint:**

```bash
yuzu-agent --server server.example.com:50051 \
           --cert-store MY \
           --cert-thumbprint "AB12CD34EF56..."
```

The agent exports the full certificate chain (leaf + intermediates) as PEM in memory. Either `--cert-subject` or `--cert-thumbprint` is required when `--cert-store` is specified.

---

## Over-the-Air Agent Updates

Administrators can upload new agent binaries to the server and promote them to production. Connected agents will download and apply the update automatically.

**Windows agents.** Agent self-update replaces `yuzu-agent.exe` only. It does not install or refresh the Visual C++ runtime the agent carries in its `bin` directory, or any plugin (#8219, #8218), so a Windows agent updated this way mixes builds and is not a supported configuration (see [Windows agent: Visual C++ runtime](README.md#windows-agent-visual-c-runtime) and "Deployment contract (hard cutover)" in [Upgrading](upgrading.md)). Agents check for updates automatically by default, so do not publish a Windows package for self-update; not publishing one is the only control that a run of the installer does not undo. `--no-auto-update` turns the check off for one agent, but the installer has no option that sets it, so it can only be added to the `YuzuAgent` service's command line by hand, and every run of the installer writes that command line without it: the agent then checks for updates. Deploy each Windows agent from the installer or archive of a single release.

### Upload a New Binary

**Dashboard:** Navigate to **Settings > Plugins and updates** (or the **Agent Updates** panel on the Settings page) and use the upload form. The upload names the version (the file name without its extension). On **Settings > Plugins and updates** the upload and each rollout change ask you to confirm; the older Settings page does not. Uploading a package with the same platform, architecture and version replaces it and resets its rollout and mandatory flag. The rollout percentage is the share of devices that may be offered the package, not how many have updated.

**API:**

The upload endpoint accepts multipart form data. The version is derived automatically from the uploaded filename (with common extensions like `.tar.gz`, `.zip`, `.exe`, `.msi`, `.bin` stripped).

```bash
curl -s -X POST http://localhost:8080/api/settings/updates/upload \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -F "file=@yuzu-agent-0.9.4-linux-x64.tar.gz" \
  -F "platform=linux" \
  -F "arch=x86_64" \
  -F "rollout_pct=100" \
  -F "mandatory=true"
```

| Field | Required | Description |
|---|---|---|
| `file` | Yes | The agent binary to upload |
| `platform` | Yes | Target platform (`linux`, `windows`, `darwin`) |
| `arch` | Yes | Target architecture (`x86_64`, `aarch64`) |
| `rollout_pct` | No | Rollout percentage, 0--100 (default: `100`). An empty value is the default; a malformed value (`0x5`, `5abc`, `1e1`) is `400` and nothing is stored, it never becomes `100`; an out-of-range integer is clamped to 0--100 |
| `mandatory` | No | Whether agents must apply this update (`true`/`false`, default: `false`) |

The `platform`, `arch` and file name must not contain a NUL or other control byte, and must be valid UTF-8; otherwise the upload is refused with `400` (audited `ota.package.uploaded`, `result=denied`, `detail=invalid_package_field`) before anything is written. If the registry write fails after the files were published, the answer is `503`, the new files are removed and, when the upload replaced a package of the same file name, the earlier binary and signature sidecar are put back. To make that possible the previous files are kept as copies named `<file>.yuzu_prev_<suffix>` in the update directory until the write succeeds (a hard link where the filesystem allows, otherwise a copy; the live file name is never absent). A write that reports failure but whose row is found stored with this upload's SHA-256 counts as a success.

A process crash between keeping a copy and finishing the upload can leave a `*.yuzu_prev_*` copy behind, and nothing removes it. Do not delete or restore these by age: compare the live file and the copy with the registry row's SHA-256 first, as "Leftover `*.yuzu_prev_*` files" in the server administration guide describes, and exclude them from file-level backups of the update directory.

When the registry write fails and the row cannot be read back to tell whether it was written, the upload answers `503` "The registry did not confirm whether the package was recorded" (audit `result=failure`, `detail=outcome_unknown`): the new files and the kept copies are left in place, and repeating the same upload is safe. The upload can also answer `500`, and in each case the page shows the message:

| Message | Meaning |
|---|---|
| `Could not prepare the package directory. Nothing was changed; retry the upload.` | A non-regular file (for example a directory) sits at the binary or signature path, or no copy of the previous file could be made. Nothing was written. |
| `The upload failed and the previous package could not be fully restored. The previous file is kept as <file>; see the server log.` | A step of the upload failed and putting the previous files back also failed. Any `<file>.yuzu_prev_<suffix>` copy it names is the previous file; the text says only "see the server log" when no copy is involved. Apply the checksum rule in the server administration guide before renaming a copy back. |
| `The old signature could not be removed, so the upload was rolled back. Retry the upload.` | An unsigned re-upload could not remove the earlier signature file; the previous package is back as it was. |


### View Available Updates

```bash
curl -s http://localhost:8080/fragments/settings/updates -b "$COOKIE"
```

### Set Rollout Percentage

The rollout endpoint controls what percentage of eligible agents receive a given update. Set to `100` for full deployment, or use a lower value for staged rollouts.

```bash
curl -s -X POST http://localhost:8080/api/settings/updates/linux/x86_64/0.9.4/rollout \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -d "rollout_pct=100"
```

To do a staged rollout, set a lower percentage first and increase it over time:

```bash
# Start with 10% of agents
curl -s -X POST http://localhost:8080/api/settings/updates/linux/x86_64/0.9.4/rollout \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE" \
  -d "rollout_pct=10"
```

### Remove an Uploaded Binary

```bash
curl -s -X DELETE http://localhost:8080/api/settings/updates/linux/x86_64/0.9.4 \
  -H "Origin: http://localhost:8080" \
  -b "$COOKIE"
```

A platform, architecture or version containing a control byte or invalid UTF-8 is refused with `400` (`result=denied`, `detail=invalid_package_field`). If the registry cannot be read or the row cannot be deleted, the answer is `503` (`result=failure`, `detail=store_error`) and the binary and signature sidecar are left in place.

---

## Settings Page Route Reference

Most enrollment and device management operations are performed through the HTMX dashboard. The endpoints below are designed for the dashboard (accepting form-encoded parameters and returning HTML fragments), with the exception of the batch token endpoint which accepts and returns JSON.

### HTMX Fragments (Server-Rendered HTML)

| Route | Description |
|---|---|
| `GET /fragments/settings/pending` | Pending agents queue (also hosted by `/groups`) |
| `GET /fragments/settings/tokens` | Enrollment tokens list (also hosted by `/groups`) |
| `GET /fragments/settings/auto-approve` | Auto-approval policies (also hosted by `/groups`) |
| `GET /fragments/settings/updates` | OTA agent updates |

### Action Endpoints

Unless noted, these endpoints accept form-encoded parameters and return HTML fragments (designed for HTMX consumption).

| Method | Route | Description | Format |
|---|---|---|---|
| `GET` | `/api/agents` | List all connected agents (no auth required) | JSON |
| `POST` | `/api/settings/pending-agents/{agent_id}/approve` | Approve a pending agent | HTMX |
| `POST` | `/api/settings/pending-agents/{agent_id}/deny` | Deny a pending agent | HTMX |
| `DELETE` | `/api/settings/pending-agents/{agent_id}` | Remove from pending queue | HTMX |
| `POST` | `/api/settings/enrollment-tokens` | Generate an enrollment token (form-encoded) | HTMX |
| `POST` | `/api/settings/enrollment-tokens/batch` | Generate tokens in batch (JSON in, JSON out) | JSON |
| `DELETE` | `/api/settings/enrollment-tokens/{token_id}` | Revoke a token | HTMX |
| `POST` | `/api/settings/auto-approve` | Add a rule (form: `type`, `value`, `label`); `400` and nothing saved for an unknown type, empty value, `:` or control character in value or label, malformed `ip_subnet` (IPv4 with optional `/0-32`) or `trusted_ca` that is not 64 hex characters | HTMX |
| `POST` | `/api/settings/auto-approve/mode` | Set match mode (form: `mode=any\|all`); other values return `400` | HTMX |
| `POST` | `/api/settings/auto-approve/{index}/toggle` | Enable/disable a rule | HTMX |
| `DELETE` | `/api/settings/auto-approve/{index}` | Delete a rule | HTMX |
| `POST` | `/api/settings/updates/upload` | Upload an agent binary (multipart) | HTMX |
| `POST` | `/api/settings/updates/{platform}/{arch}/{version}/rollout` | Set rollout percentage (form: `rollout_pct`; a malformed value is `400` with an error toast and nothing changes) | HTMX |
| `DELETE` | `/api/settings/updates/{platform}/{arch}/{version}` | Remove an uploaded binary | HTMX |

---

## Custom Device Properties

Administrators can define typed key-value properties on devices beyond the built-in identity fields and structured tags. Properties support four types: `string`, `int`, `bool`, and `datetime`.

### Property Schemas

Before setting properties, define a schema to enforce type and validation rules.

**Create a schema:**

```bash
curl -s -X POST http://localhost:8080/api/v1/custom-properties/schemas \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "key": "asset_owner",
    "type": "string",
    "description": "Department or individual responsible for this device",
    "validation_regex": "^[a-zA-Z0-9_ -]{1,128}$"
  }'
```

Supported types: `string`, `int`, `bool`, `datetime`. Key names must be 1-64 characters matching `[a-zA-Z0-9_.-:]`. Values are limited to 1024 bytes.

### Setting Properties

```bash
curl -s -X PUT http://localhost:8080/api/v1/devices/agent-001/properties/asset_owner \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"value": "IT Operations"}'
```

### Using Properties in Scope Expressions

Custom properties are available in scope expressions using the `props.<key>` syntax:

```
props.asset_owner == "IT Operations" AND ostype == "windows"
```

---

## Device Discovery

Discover unmanaged devices on your network using the `discovery` agent plugin and server-side discovery store.

### Running a Subnet Scan

Execute the `scan_subnet` action from the `discovery` plugin against an agent on the target subnet:

```bash
curl -s -X POST http://localhost:8080/api/v1/executions \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "definition_id": "discovery.scan_subnet",
    "parameters": {"subnet": "192.168.1.0/24"},
    "scope": "agent_id == \"agent-on-target-subnet\""
  }'
```

The plugin performs an ARP scan and ping sweep, returning discovered hosts with IP address, MAC address, resolved hostname, and whether the host is already managed by Yuzu.

### Viewing Discovered Devices

```bash
curl -s http://localhost:8080/api/v1/discovery \
  -H "Authorization: Bearer $TOKEN"
```

### Marking a Device as Managed

When a discovered device is enrolled, link it to the enrolled agent:

```bash
curl -s -X POST http://localhost:8080/api/v1/discovery/{device_id}/mark-managed \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "a3f1c9e2-7b4d-..."}'
```

---

## Deployment Jobs

> **Not functional; scheduled for removal (#6326).** Deployment jobs are **record-only**. The server stores a row and lets you list, read and cancel it, but nothing executes a job and nothing advances it past `pending`: no agent is installed on any host. The `ssh` and `group_policy` methods are accepted by validation but not implemented, and for `manual` the server only returns a placeholder install command (it points at the literal host `yuzu-server`, not your server). The route is the unversioned `/api/deployment-jobs`; there is no `/api/v1/deployment-jobs`. To get the agent onto a host, install it on that host directly; to install software on devices that are already enrolled, use the [`/auto` Deploy workflow](preflight.md).

The record-only API below still answers today. It needs `Infrastructure:Read` (list, get) or `Infrastructure:Write` (create, cancel).

### Creating a Deployment Job Record

Each job records exactly one host (`target_host`). `os` is `windows`, `linux` (default) or `darwin`; `method` is `ssh`, `group_policy` or `manual` (default). `target_host` must be a hostname or IP of at most 253 characters using only `[a-zA-Z0-9._-]`, and must not start or end with `-`.

```bash
curl -s -X POST http://localhost:8080/api/deployment-jobs \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "target_host": "192.168.1.10",
    "os": "linux",
    "method": "manual"
  }'
```

The response is `201` with `{"id": "...", "status": "pending"}`, plus a placeholder `install_command` when `method` is `manual`.

### Job States

The store defines the states below, but only `pending` and `cancelled` are ever reached through the product. No caller moves a job to `running`, `completed` or `failed`.

| State | Reachable today | Description |
|---|---|---|
| `pending` | Yes | Job record created; nothing will start it |
| `running` | No | Defined, never set |
| `completed` | No | Defined, never set |
| `failed` | No | Defined, never set |
| `cancelled` | Yes | Job was cancelled through the API |

### Reading Job Records

```bash
curl -s http://localhost:8080/api/deployment-jobs \
  -H "Authorization: Bearer $TOKEN"

curl -s http://localhost:8080/api/deployment-jobs/{job_id} \
  -H "Authorization: Bearer $TOKEN"
```

### Cancelling a Job

```bash
curl -s -X DELETE http://localhost:8080/api/deployment-jobs/{job_id} \
  -H "Authorization: Bearer $TOKEN"
```

## Routed-concern invariants

Moved verbatim from the `Device pages` row of `.claude/routed-concerns.md` on 2026-11-12, when that always-loaded row was compressed to its catastrophic clauses plus a pointer here. This text is the authoritative long form of that row.

Device pages (`/devices` + `/device?id=`) — SHARED device surface: Device info / DEX / Guardian lens tabs + "Get live info" dispatch-and-poll snapshot; every kind has its own `device.live.<kind>` audit verb — usage-class reads stay separately countable (works-council). CRITICAL: (1) ALL behavioural-PII access-audit funnels through `server/core/src/rest_audit.hpp` (`emit_behavioral_audit`, #1647) — REST fail-closed 503 + `Sec-Audit-Failed`, dashboard HTML + MCP set-and-proceed, except the MCP `requested` rows of `get_device_live`, `get_dex_device_perf_live` and `get_dex_device_procperf_live`, which are fail-closed (a retryable `kInternalError`, no dispatch) by deliberate choice, and except the surfaces that `docs/api-twin-recipe.md` section 4 lists as fail-closed (the two viz topology fragments and the MCP tools `get_fleet_topology` and `get_host_topology` among them); NEVER reintroduce an inline bool-capture on a new PII route. (2) Result polls scoped at the store seam — `ResponsesFn` threads `agent_id` into `ResponseQuery{.agent_id}` (#1634); post-filter is defense-in-depth only. The two-command read (`process_tree`, 2026-11-30) repeats both: its second poll is scoped in SQL by the same `agent_id`, and its `requested` row names both pairs. (3) A service-scoped session is held to the ITServiceOwner ceiling over every pair `live::kind_grant_pairs` names, decided once by `decide_live_service_ceiling` (`live_service_ceiling.hpp`) before the `requested` row and again at the re-decision: extend that shared check, never add a per-route copy. (4) The dashboard result poll reads a stored row only after the server's own dispatch record of the command id (`ExecutionTracker::lookup_command_record`, injected as `DeviceRoutes::set_command_record_fn`) binds BOTH the kind's plugin and action, and it fails closed on an unwired seam, a miss, a degraded read, an empty action or a mismatch; the check sits after the ceiling and before any `responses_fn_` read. The record bind also carries the owner (#9163): the dashboard result poll admits only the operator whose session dispatched the command, and the Echo tree polls, the Hardware Actions poll and the DEX perf and process-perf polls bind the record and its owner the same way, so a new poll surface must not be assumed covered by this clause. None of these binds is an authorization control: the stored rows stay readable by command id through the generic response readers.
