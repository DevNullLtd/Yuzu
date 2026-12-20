# Yuzu User Manual

Yuzu is an enterprise endpoint management platform -- a single control plane for querying, commanding, patching, and enforcing compliance on Windows, Linux, and macOS fleets in real time. This manual covers day-to-day operations for administrators and operators.

All `curl` examples assume a running Yuzu server at `https://localhost:8080` (HTTPS is enabled by default) and an active admin session cookie in `$COOKIE`. Replace with your session token or API token as appropriate. For development without TLS, start the server with `--no-https`.

---

## Table of Contents

| Section | Description |
|---|---|
| [Device Management](device-management.md) | Agent enrollment (3-tier), heartbeat, identity, OTA updates, custom properties, device discovery, and deployment jobs (record-only, not functional) |
| [Authentication](authentication.md) | Login, session management, mTLS, and Windows certificate store integration |
| [SCIM v2 Provisioning](scim-provisioning.md) | Auto-provision and auto-deprovision operators from an enterprise IdP (Okta/Entra/OneLogin) via SCIM 2.0 (SOC 2 CC6.2/CC6.8); Users-only, Groups→role mapping deferred |
| [RBAC](rbac.md) | Role-based access control -- principals, roles, securable types, per-operation permissions |
| [Engine Principals](engine-principals.md) | Durable identities for autonomous use-case-engine modules -- create/mint/rotate/confirm/transfer/revoke lifecycle, overlap-pair credential rotation, owner-delete interlock, and the independent no-admin auditor |
| [Asset Tagging](../asset-tagging-guide.md) | Structured tags (role, environment, location, service), categories, and tag compliance |
| [Management Groups](management-groups.md) | Hierarchical device grouping for access scoping and policy inheritance |
| [Instruction Engine](instructions.md) | Instruction definitions, sets, parameter/result schemas, scheduling, and approval workflows |
| [Scope Engine](scope-engine.md) | Expression-tree device targeting with AND/OR/NOT, tags, OS filters, and wildcards |
| [Outbound Connections](outbound-connections.md) | The HTTPS destinations the server may send to: permissions, REST routes, the MCP reads, the host check and audit. Nothing sends a request yet |
| [Outbound Requests](outbound-requests.md) | The queue of outbound requests: what is stored, the cap, and what is not there yet. No way to submit one, and nothing sends |
| [Audit Log](audit-log.md) | Structured audit events -- who did what, when, on which devices |
| [Response Store](response-store.md) | Persistent, filterable, aggregatable instruction response data |
| [Installed-Software Inventory](inventory.md) | Daily machine-scope installed-software sync to central Postgres (hash-skip, fleet-wide queries); first source of the agent daily-sync framework |
| [The Daily Sync](daily-sync.md) | What every agent sends once a day and how: the five sources, schedule and catch-up, hash-skip and full sends, bounded collection, collection settings and Sync now, what is never sent, the component facet and how to opt out, metrics and troubleshooting |
| [Software Licence Detection (SLE)](software-licensing.md) | Daily detection of installed software licences — type, channel, status, expiry — across Windows/Linux/macOS; the `/api/v1/sle/*` read surface + audited erasure; per-user `user_ref` privacy controls |
| [Agent Plugins](agent-plugins.md) | Plugin architecture, available plugins, and plugin development |
| [Shared walker](../shared-walker.md) | How a disk is searched: which action answers which question, root, filters, slices and cursors, coverage words, estate jobs, Windows paths, and the framework's layers and consumers |
| [Imprint](../imprint.md) | The retained file identity index: its owner-only store, the byte budget and free-disk floor, the per-device switch, the one `imprint.configure` action, the indexing states and the setting, indexing and store rows it answers (this build stores no file) |
| [Autoruns](autoruns.md) | Persistence-source enumeration ("what starts automatically") across Windows (Run keys, Scheduled Tasks, WMI subscriptions), Linux (cron/systemd timers, XDG autostart), and macOS (launchd, Login Items) — the versioned 34-source catalog, row/status semantics, and real-hardware verification |
| [Cookbook](cookbook.md) | Practical examples for every plugin -- YAML, Python, CEL, Dashboard UI, and instruction chaining |
| [Policy Engine](policy-engine.md) | Desired-state rules, triggers, compliance checks, and auto-remediation |
| [Deployments and pre-flight readiness (`/auto`)](preflight.md) | Operator go/no-go checks across a device cohort before a fleet change — app/OS/disk/reboot thresholds, grouped by device, owner-scoped persisted runs with re-dispatch-on-reconnect |
| [Guaranteed State (Guardian)](guaranteed-state.md) | Real-time policy enforcement with agent-side guards, events, and remediation (control plane + agent skeleton shipped in v0.12; Windows enforcement lands in Guardian PR 3) |
| [DEX (Digital Employee Experience) guide](../dex/README.md) | Wiki-style guide to every DEX capability: what feeds it, why it is useful, and how the dashboard, REST API and MCP surfaces work for each area, with a map from capability to route and tool |
| [DEX (Digital Employee Experience)](dex.md) | Read-only fleet-reliability dashboard over the Guardian event store — crash-free rates, 103-signal catalogue, per-app/per-device drill-downs (Windows, macOS, and Linux collectors; Linux covers Performance + storage on headless servers) |
| [Network Quality](network.md) | Continuous fleet TCP network quality — RTT, retransmit, and throughput (evidence-first; device/app co-occurrence is a later slice). Linux reports all three; Windows reports throughput + retransmit (RTT deferred). A DEX sub-view |
| [Crypto](crypto.md) | Fleet cryptographic-library inventory (OpenSSL, GnuTLS, NSS and others) from the installed-software sync — which devices carry which library and version. Package-level presence only: no verdicts, and statically linked or bundled copies are not visible |
| [Metrics](metrics.md) | Prometheus `/metrics` endpoint, label conventions, and Grafana integration |
| [Server Administration](server-admin.md) | Configuration, TLS, user management, first-run setup, and backup |
| [TLS policy](tls.md) | Pinned TLS 1.2 cipher allow-list and version floor across the gRPC and HTTPS listeners -- what's pinned, what isn't yet, and what CI proves |
| [REST API Reference](rest-api.md) | Complete REST API v1 endpoint reference with request/response examples |
| [Gateway](gateway.md) | Erlang/OTP gateway node for multi-site deployments and scale-out |
| [Echo](echo.md) | Continuous system state change tracking -- processes, network, services, users |
| [Upgrading](upgrading.md) | Version notes and the 0.15.0 fresh-deployment contract (no upgrade path from earlier builds) |
| [Release Verification](release-verification.md) | SHA256SUMS, cosign signatures, SLSA provenance, and CycloneDX / SPDX SBOMs |
| [MCP (AI Integration)](mcp.md) | Model Context Protocol server -- AI-driven fleet querying, tools, tokens, and approval workflows |
| [Four-eyes (preview)](four-eyes.md) | The two-person integrity preview flag: what it refuses, its durable state, the acknowledge-disable start option, metrics and alerts. Preview only: this build cannot approve a change |
| [Security Hardening](security-hardening.md) | mTLS setup, firewall rules, secret management, quarantine, IOC checking, certificate inventory, and production hardening |

### Feature Guides (Inline)

The following features are documented within the files listed above:

| Feature | Location | Description |
|---|---|---|
| Custom Device Properties | [Device Management](device-management.md#custom-device-properties) | Typed key-value properties on devices with schema validation and scope integration |
| Device Discovery | [Device Management](device-management.md#device-discovery) | Subnet scanning to find unmanaged devices |
| Deployment Jobs | [Device Management](device-management.md#deployment-jobs) | Not functional: record-only, nothing installs an agent; scheduled for removal (#6326) |
| Device Quarantine | [Security Hardening](security-hardening.md#device-quarantine) | Network isolation for compromised devices |
| IOC Checking | [Security Hardening](security-hardening.md#ioc-checking) | Indicator of Compromise scanning for threat hunting |
| Certificate Inventory | [Security Hardening](security-hardening.md#certificate-inventory) | System certificate enumeration, inspection, and deletion |
| WiFi & WoL | [Agent Plugins](agent-plugins.md) · `agents/plugins/wifi/README.md`, `agents/plugins/wol/README.md` | WiFi network scanning and Wake-on-LAN magic packets |
| Patch Management | [REST API](rest-api.md) | Patch records only: deployments are recorded but not dispatched and patch inventory is never populated, so `GET /api/patches` is always empty (#3669, #3676, #4138); `/api/patches*` removal tracked by #6326 |
| Webhooks | [REST API](rest-api.md) | Event-driven HTTP notifications to external systems |
| Product Packs | [REST API](rest-api.md) | Signed YAML bundles containing definitions, policies, and templates |

### Operations Guides

| Section | Description |
|---|---|
| [Troubleshooting](../operations/troubleshooting.md) | Common issues, log diagnosis, and resolution steps |
| [High-Availability PostgreSQL](ha-postgres.md) | Opt-in Patroni + etcd + HAProxy failover profile — durability tiers, RTO/RPO, and production hardening requirements |
| [Disaster Recovery](../operations/disaster-recovery.md) | Backup strategy, restore procedures, and failover architecture |
| [Certificate Renewal](../operations/certificate-renewal.md) | TLS certificate lifecycle, rotation, and automated renewal |
| [Capacity Planning](../operations/capacity-planning.md) | Server sizing, storage growth, network bandwidth, and scaling patterns |
| [Echo Power Source](echo-power.md) | Echo power capture source: AC-line and sleep/wake history — on by default |
| [Echo Removable Source](echo-removable.md) | Echo removable-media capture source: attach/detach and executed-from-removable evidence — on by default |

---

## Supported Platforms

| Platform | Architecture | Server | Agent | Gateway |
|----------|-------------|--------|-------|---------|
| Linux | x64 (amd64) | Yes | Yes | Yes |
| Linux | ARM64 (aarch64) | Cross-compiled | Cross-compiled | Yes |
| Windows | x64 | No (Linux only, ADR-0035) | Yes | -- |
| macOS | ARM64 (Apple Silicon) | No (Linux only, ADR-0035) | Yes | -- |
| macOS | x64 (Intel) | Not supported | Not supported | -- |

> **Note:** macOS Intel (x64) builds are not currently produced or tested. Only Apple Silicon (ARM64) Macs running macOS 14+ are supported. If you require macOS Intel support, please open an issue.

### Linux native packages: minimum distribution (0.14.x)

The Linux binaries in the `.deb`, `.rpm` and tarball releases are built with GCC 15 and link
the system C and C++ runtimes dynamically, so they need a recent distribution. Measured on
v0.14.0-rc6 (Pre-release QA, and the binaries' symbol versions):

| Component | Needs | Runs on | Does not run on |
|---|---|---|---|
| Server | glibc 2.38 and GCC 15's libstdc++ (`GLIBCXX_3.4.34`) | Ubuntu 26.04, Fedora 42 | Ubuntu 24.04 and 22.04, Debian 12 and 13, RHEL/Rocky 9 and 10 |
| Agent | glibc 2.38 and GCC 14's libstdc++ (`CXXABI_1.3.15`) | Ubuntu 24.04 and 26.04, Fedora 42; Debian 13 and RHEL 10 by symbol versions, not run-tested | Ubuntu 22.04, Debian 12, RHEL/Rocky 9 |
| Gateway | glibc 2.38 and OpenSSL 3 (`libssl3`/`libssl3t64`) | Ubuntu 24.04 and 26.04 (`.deb`) | RHEL/Rocky 9; the `.rpm` does not start on Fedora 42 (#5171), and no RPM-based distribution is currently validated |

What happens on an older distribution depends on the package. The server and agent `.rpm`
declare these requirements, so `dnf` refuses to install them. The `.deb` packages and the
gateway `.rpm` do not, so they install and then the program does not start: the loader
reports a `GLIBC_…`, `GLIBCXX_…` or `CXXABI_…` version "not found". The tarball has the
same requirements.

The container images (`yuzu-server`, `yuzu-gateway`, `yuzu-agent` and their chisel variants)
carry their own runtime libraries and are not affected; use them for the server and gateway
on any other distribution. The exception is `yuzu-agent-bundle-chisel`, which delivers
agent files: the Linux agent extracted from it has the tarball's requirements. Building the
native packages to an older baseline is not part of 0.15.0; it is planned under ADR-2003 (#5143).

### Windows agent: Visual C++ runtime

The Windows agent, its plugins and its bundled libraries are built with Microsoft Visual C++
and need the Visual C++ runtime, the DLLs `vcruntime140.dll`, `vcruntime140_1.dll`,
`msvcp140.dll` and, for `yuzu-agent.exe`, `msvcp140_atomic_wait.dll`. Microsoft's Visual C++
2015-2022 Redistributable (x64), "the Redistributable" below, is the package that installs
that runtime into `System32`. From 0.16.0 the release archive (`yuzu-agent-windows-x64.zip`)
and the installer (`YuzuAgentSetup-<version>.exe`) carry the runtime in the agent's own `bin`
directory, next to `yuzu-agent.exe`, so a Windows 10 or later x64 machine needs no
Redistributable installed first. The agent uses that copy even when the machine also has the
Redistributable installed, and Windows Update does not service it. Each release builds the
agent with one pinned Visual C++ toolset and ships the runtime of that toolset. The version a
device runs is the file version of the Microsoft-signed DLLs in the agent's `bin` directory;
the release job's step summary lists the staged DLLs and their file versions for that
workflow run only, and is kept only as long as the run is.

**Each release's installer and archive carry that release's runtime and plugins.** Deploy a
Windows agent from the installer or archive of a single release. Agent self-update (OTA)
replaces `yuzu-agent.exe` only; it does not install or refresh the runtime or any plugin
(#8219, #8218). A device whose agent was updated that way mixes builds and is not a supported
configuration (see "Deployment contract (hard cutover)" in [Upgrading](upgrading.md)).

**Code loaded into the agent uses the same copy.** A third-party component that runs inside
the agent process, for example the Configuration Manager client objects the `sccm` plugin
creates in-process, also binds to the agent's copy of the runtime, not to the one the
Redistributable installs in `System32`. That copy is the one the installer or archive of the
release brought. A vendor DLL built with a newer Visual C++ toolset than the release's can
fail to load in the agent or misbehave there, up to stopping the agent. The Configuration
Manager client that `sccm` loads is the known in-process vendor DLL; its imports have not been
inspected (#8311 tracks running it outside the agent process).

**If an agent stops reporting because `yuzu-agent.exe` cannot start.** The Windows service
manager restarts the service every 60 seconds and each start fails the same way. Signs of it
in Event Viewer: Service Control Manager events 7031 or 7034 for the agent service
(`YuzuAgent`) in the System log, and an error in the Application log naming
`VCRUNTIME140.dll` or `MSVCP140.dll`, or an access violation in `msvcp140.dll`. Deploy the
agent from the installer or archive of one release (see "Deployment contract (hard cutover)"
in [Upgrading](upgrading.md)).

Releases up to and including 0.15.0 did not carry the runtime. On a machine without the
Redistributable 14.44 or later (0.15.0 was built with the 14.44 toolset), the 0.15.0
`yuzu-agent.exe` either does not start and Windows reports a missing `VCRUNTIME140.dll` or
`MSVCP140.dll`, or, with an older Redistributable installed, stops with an access violation in
`msvcp140.dll`. The 0.16.0 installer and archive carry the runtime; deploy the agent from one
of them (see "Deployment contract (hard cutover)" in [Upgrading](upgrading.md)). The 0.15.0
installer also left out six plugins that the archive carried. The 0.16.0 installer installs
five of them, with these components: System (`browser_inventory`, `printing`,
`privacy_permissions`), Network (`netprobe`) and Windows (`rdp_control`). It deliberately does
not install `license_scan`: installing it starts the agent's daily software-licensing
collection on the device with no operator action, and under ADR-3006 (decision D10) no release
adds a unit that runs by default until the fleet-level setting for additions exists (#8309
tracks it). The release archive still carries `license_scan`.

#### What uninstalling removes

Uninstalling an agent installed with the installer (from the installed-apps list in Settings
or Control Panel, or with `unins000.exe` in the install directory) stops and removes the
`YuzuAgent` service, ends any running `yuzu-session-helper.exe` and removes the scheduled task
`YuzuSessionHelper` that starts it, removes the boot-time process trace setting with its file
`%ProgramData%\Yuzu\procboot.etl`, and deletes:

- every file the installer installed (that includes `bin\yuzu-session-helper.exe`);
- these, by name (the installer's `[UninstallDelete]` entries): `plugins\license_scan.dll`,
  `bin\yuzu-agent.old.exe`, `bin\.yuzu-update-verified`, the `logs` directory,
  `%ProgramData%\Yuzu\enrollment-token`, and the `%ProgramData%\Yuzu\enrollment-token.stage`
  directory if it is empty. The installer does not install the first three:
  `license_scan.dll` is in the release archive (see above), and the other two are the previous
  executable and its marker, which agent self-update leaves.

A file still in use when the uninstaller runs is not deleted. The uninstaller also leaves any
other file added to the install directory, and the randomly named temporaries an interrupted
self-update can leave in `bin` (`yuzu-update-*.tmp` and `.yuzu-update-verified.tmp.*`; the
agent does not load them). Before it copies its own files, the installer deletes, by name (its
`[InstallDelete]` entries), `plugins\sockwho.dll`, `plugins\tar.dll`, `plugins\quarantine.dll`,
`bin\yuzu-agent.old.exe` and `bin\.yuzu-update-verified`, skipping a file still in use.

**The agent data directory, `%ProgramData%\Yuzu`.** Apart from the files named above, the
uninstaller deletes it only when asked to. Once the program is removed, an interactive
uninstall asks "Remove agent data directory?"; the default answer is **No**, which leaves the
directory, and **Yes** deletes the directory and everything in it that is not in use. A silent uninstall
(`/SILENT` or `/VERYSILENT`) never asks and leaves the directory. The directory holds the
agent's identity and local state, including `agent.db` (the agent id); `certs`, which by
default holds the agent's client certificate and private key, and where the agent looks for
`default-ca.pem`, the server CA it trusts when it is given no `--ca-cert`; `agent-certs`, the
directory the installer creates for the trust bundle that verifies self-update packages
(`update-trust-bundle.pem`, placed by an operator; see "Signing update binaries" in
[Server Administration](server-admin.md)); and `kv_store.db`, plugin storage,
which on a quarantined device holds the firewall plugin's quarantine record, the firewall
policy the quarantine replaced and the list of firewall rules it turned off, and which holds the
records of answer-later surveys (the questions, the account names and Windows account ids of
the people asked, and their answers). Those records stay until the data directory is deleted:
the 30-day purge of them runs only inside the agent, so it does not run after an uninstall.
The purge also covers only the live store. The agent can move aside a store it does not accept
(`kv_store.db.planted-*`): its survey answers go with that copy,
which does not expire by age and is never removed by the agent: each move adds a copy that stays
until an administrator deletes it (section 9 of the bridge guide, linked below).
The server's `Forensics:Read` right does not govern this file; who can read it on the device, and
the limits of that protection, are in section 9 of the
[user-session bridge guide](../user-session-bridge.md#9-storage-capacity-and-retention).
Uninstalling does not undo a quarantine, so answering **Yes** on a quarantined device deletes that record while
the firewall changes stay in force: the host stays contained, and an agent installed on it has
a new agent id (unless `--agent-id` or `YUZU_AGENT_ID` sets one) and no record of the quarantine.

## Quick Start

1. **Start the server** -- run `yuzu-server` with a configuration file or accept interactive first-run setup.
2. **Enroll an agent** -- run `yuzu-agent --server <host>:<port>` on a target endpoint. The agent will appear in the pending queue (Tier 1) or auto-enroll with a token (Tier 2).
3. **Approve the agent** -- open the Settings page in the dashboard or use the REST API to approve pending agents.
4. **Run your first instruction** -- see the [Getting Started tutorial](../getting-started.md) for a step-by-step walkthrough.

## Related Documentation

- [Getting Started Tutorial](../getting-started.md) -- hands-on walkthrough of the Instruction Engine
- [Architecture Overview](../architecture.md) -- system design and component interactions
- [YAML DSL Specification](../yaml-dsl-spec.md) -- formal spec for instruction definitions
- [Roadmap](../roadmap.md) -- planned features and issue tracking
- [Capability Map](../capability-map.md) -- 184 capabilities across 24 domains
