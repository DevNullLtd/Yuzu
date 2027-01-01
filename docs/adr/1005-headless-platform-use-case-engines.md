---
status: accepted
date: 2026-07-06
owner: Dave Rae
deciders: Nathan Dornbrook (project owner), 2026-09-07; independent review of record: enterprise-architect adjudication 2026-09-07 + the approving review on the ADR-reconciliation PR (docs/agents/domain.md ADR Acceptance Convention); tracking issue #4099
scope: platform — consumer model, principal classes, UI/API boundary, use-case engine direction
---

# 1005 — Yuzu Server is a Headless Platform; Use-Cases Live in External Engines

Strengthens (does not supersede) `docs/agentic-first-principle.md`: A1's dashboard-parity invariant is hardened here to "UIs may only compose public APIs" for new capabilities. A1's existing scope clause ("existing fragments are not retroactively required to comply") remains in force via the grandfather rules below.

Related: ADR-0021 (Spark/Reflex architecture), ADR-0023 (in-server vulnerability correlation engine) + ADR-4001 (in-server vulnerability dashboard) (both absorbed into grandfathered surface #2, see below), ADR-0017 (management-group confinement of list reads), ADR-0006/0008/0012 (Postgres substrate and store contract), `docs/agentic-first-principle.md` (A1–A5), `docs/auth-architecture.md`, `docs/mcp-server.md`. See also: the [execution plan](../adr-1005-execution-plan.md) (program ladder + first-module scoping).

## Binding status

Nothing in this ADR binds reviews or blocks PRs until its status is **accepted**. (Exception-ledger entries may be recorded before acceptance — voluntary early compliance by implementing PRs; they become binding precedent only on acceptance.) On acceptance, Decisions 1–4 **and the Interim rules** bind — the Decisions prospectively (they govern new and changed capabilities from the acceptance date and do not retroactively condemn the grandfathered surfaces inventoried below), the Interim rules immediately and until their named follow-ups ship. Decisions 5–7 describe direction whose remaining binding force arrives with those follow-ups.

## Context

Yuzu's goal is use-case-agnostic scaffolding for an IT estate: highly performant primitives for query, command, detection, enforcement, and inventory across a fleet. The Spark/Reflex rebuild (ADR-0021) is already re-founding the detection/action kernel on use-case-agnostic terms.

Customers, however, expect a GUI and pre-packaged use-cases (vulnerability management, compliance reporting, software asset management, …). Building those into the server would pull domain semantics — vulnerability feeds, CVE matching, scoring, domain dashboards — into the C++ core, coupling its release cadence to interpretation logic that churns on a different clock, and privileging our own UI over the agentic workers the platform is designed for.

The agentic-first principle (A1: dashboard parity) already requires every dashboard capability to have an API twin. This ADR takes the next step: the server is *headless by design*, and every consumer — including our own UI — is an external client of the same versioned surface.

## Terminology

- **Engine principal** — a long-lived service principal representing an external consumer (a use-case engine or an agentic worker acting as a service). Always written "engine principal", never bare "engine": *engine* alone is already load-bearing in this codebase for internal components (Instruction Engine, Policy Engine, Scope Engine, SparkEngine, …).
- **Use-case engine host** — the first-party deployable that hosts use-case modules (Decision 6). The host authenticates to the server as one or more engine principals; whether modules share one principal or hold per-module principals (least-privilege and audit-attribution granularity) is decided in the delegation follow-up, not here.
- **First-party UI** — collectively, the use-case engine host's UI (Decision 6) and the in-server admin console (Decision 7).
- **Operator** — the initiating principal of an action, human or agentic. Where a rule applies only to humans, this ADR says "human operator".
- **Admin console** — the thin in-server surface of Decision 7. Distinct from the existing full dashboard, which is a grandfathered surface.

## Decision

### 1. Agentic first is a core principle

The server is designed to be driven by agentic AI as a first-class operator — MCP and REST are the primary control surfaces, not an integration afterthought. Every capability must be **discoverable, invocable, and observable** by an agentic worker without human mediation, with honest machine-readable error envelopes. This elevates the existing agentic-first invariants (A1–A4) from a per-surface checklist to a founding principle: humans with a GUI and agentic workers are peer classes of operator, and no capability may favour one over the other. New capabilities land on **both REST and MCP** or carry a recorded exception — a capability reachable on only one machine surface is a defect under this decision, not merely under A1.

### 2. The Yuzu server is a headless, use-case-agnostic platform

The server owns **mechanism, not interpretation**: device registry and transport, instruction/Spark/Reflex engines, scope, RBAC, audit, response and inventory stores, content plane, and the REST/MCP/event surfaces that expose them. It is *moving toward* containing no use-case domain logic — CVE analysis, compliance-framework semantics, and domain-specific scoring are being extracted over time, not asserted absent today (see Grandfathered surfaces and Consequences).

**Boundary test** for any proposed feature: *does it collect/enforce/transport facts about the estate (mechanism → core), or does it interpret those facts for a purpose (interpretation → use-case engine)?*

**Tiebreakers.** Interpretation whose semantics are **operator-authored content evaluated by a generic engine** (policy rules, preflight checks, scope expressions, Guards, Reflexes), and **pure aggregation of fleet-internal facts** (rollups, histograms, distinct-device counts), are *mechanism*. Interpretation whose semantics are **baked into code** (domain scoring, compliance-framework mappings) or that **joins fleet data with external domain data** (vulnerability feeds, threat intel) is *engine territory* — this classifies PolicyEvaluator, the `/auto` preflight/deploy engines, scope walking, and the DEX/software-catalogue rollups as core, matching ADR-0021. Infrastructure-supporting external fetches (NTP, CRL, OS-EOL metadata) are not "domain data". First-party-shipped content (build-time-embedded YAML) is judged by its **semantics**, not its packaging — a compliance-framework mapping does not become mechanism by shipping as bundled content. Boundary disputes are arbitrated by the maintainer; verdicts accrete into an examples appendix in this file.

### 3. All consumers are external principals on the versioned API

Use-case engines, agentic AI workers, automation scripts, and Yuzu's own first-party UI all consume the server through the same versioned REST/MCP surface, as authenticated principals subject to server-side authorization — **MCP tier policy and RBAC in the existing tier-before-RBAC order** (`docs/mcp-server.md`), kill switches included; engine principals get no exemption — plus audit and (future) rate limits. No consumer — first-party included — gets a **new** private seam: no shared database access, no co-deployment assumption, no linked-in shortcut. (The existing dashboard's in-process store access is a grandfathered surface, not a licence — see below.)

A customer may point their own use-case engine, or their own agentic AI, at the server. Our first-party UI must therefore prove the API surface is complete: **if our UI needs a capability, it becomes an API first.**

### 4. No UI-only capabilities

From acceptance, prospectively: no **new or changed** capability may be reachable only through a UI. Every capability's twin must be **machine-readable** — a versioned REST/MCP surface with A2 discoverability and the A4 error envelope. An HTML fragment endpoint is itself UI and does **not** satisfy this rule, even though it is public HTTP. This strengthens A1 from "dashboard capabilities must have API twins" to "UIs may only compose public APIs" for new work; grandfathered surfaces are governed by the inventory below, and modifying one in place is maintenance, not a violation — but the capability *added* in such a modification is new work.

### 5. Consumer trust tier: engine principals with on-behalf-of delegation

The principal model adds **engine principals** alongside human operators and agent daemons. This is an evolution of today's service-scoped API tokens (`docs/auth-architecture.md`), not a parallel invention: the genuinely new element is **on-behalf-of delegation**, not the existence of a service principal.

- Engine principals authenticate with their own credentials and carry their own RBAC grants, assigned least-privilege — an engine principal holding the union of its users' permissions is a design defect.
- **Delegation is server-verifiable.** When an engine principal acts on a specific operator's initiative, the delegated identity must be established by a server-issued artifact (token exchange or equivalent) — never by an engine-asserted header or field. Any action serving a specific operator's request MUST be performed as delegated; autonomous mode is for engine-scheduled work only. A confused-deputy engine principal must not be able to launder an operator-initiated action through its own broader grants.
- **Effective authority for delegated actions = intersection of permissions AND scope.** Management-group confinement (ADR-0017) applies: delegated list/fan-out reads pass through the same `authorize_list_read` chokepoint the operator would hit directly. A globally-granted engine acting for a group-confined operator reaches only that operator's groups.
- **Audit shape.** Every engine-principal action produces an audit row carrying: the engine principal id; an explicit `is_delegated` boolean (never a nullable operator field overloaded as "autonomous"); for delegated actions, the delegated operator identity, the delegation artifact id, and a per-row `delegation_verification_status` (`verified` / `unverified` / `failed`). Autonomous actions audit as the engine alone.
- The server's authorization (tier policy ∩ RBAC) remains the **single authority** over fleet actions. Engine-side checks may only *further restrict*, never substitute for, server authorization. Data an engine syncs and re-serves leaves the server's audit perimeter and requires the engine's own audit/compliance controls; **bulk sync of behavioral PII requires explicit security-guardian design review**, and any engine principal consuming DEX or other behavioral-PII endpoints inherits the full works-council control set (toggles, pseudonymization, retention, per-read audit — `docs/enterprise-readiness-soc2-first-customer.md` §3.5, once those controls are built) with no exception for machine consumers.
- **Credentials.** Engine credentials reuse the existing hashed API-token store unless a review concludes otherwise; each engine principal has a named responsible human owner for revocation; credentials are rotatable and individually revocable; engine↔server transport is TLS-mandatory, mTLS recommended. Lifetime/rotation ceilings are set in the auth follow-up. The #397/#403 self-target destruction guard must be extended to the effective delegated identity.

The concrete token/delegation mechanism is deferred to an auth-architecture follow-up; this ADR fixes the requirements and the audit shape.

### 6. First-party use-case engine: one host, many modules

Yuzu's own GUI/use-case product is a single **use-case engine host** (auth delegation, server-sync plumbing, UI shell) hosting use-cases as modules.

> **AMENDED by ADR-0031 (accepted 2026-07-14): the engine host has NO UI shell.** It is a headless capability provider — no UI, no machine surface of its own. Presentation is a separate binary owned by the platform; engine Use Cases register into core's capability catalogue and are consumed through the one public surface (REST + MCP + dashboard). The rest of this decision — one host, many modules — stands. Decision 7's break-glass console survives and re-homes: ADR-0031 Decision 6a gives core its own minimal break-glass ingress, so a presentation failure cannot lock operators out during an incident.
 Separate apps per use-case would reinvent that plumbing each time. "One host" is a product-packaging default only — it does not pre-decide principal granularity (see Terminology) or preclude later decomposition. The host's technology stack, internals, and delivery are out of scope and decided when the first module is scoped.

The expected first module is vulnerability management (external vulnerability-feed ingest joined against Yuzu software inventory) — the concrete choice lives in `docs/roadmap.md`, not here. Note this module *re-homes* already-shipped **server-side** capability (the NVD sync + CVE matching — see Grandfathered surfaces); the agent-side `vuln_scan` collection plugin is mechanism and stays core. Scoping the first module MUST include the egress-primitive decision (how engines read fleet data at scale); its server-facing half (bulk reads, engine auth) is gated on the auth follow-up and that egress decision — only its domain-logic half can start immediately.

### 7. Thin built-in admin console remains on the server

Headless does not mean zero UI. The server keeps a **minimal admin console** for platform operations — the bootstrap/break-glass set: enrollment and device liveness, health/readiness, RBAC and principal management, settings, audit view. **This list is closed**: adding a console surface requires amending this ADR. The console (target state) composes the same public APIs — a posture note: HTML surfaces moving onto REST flip their behavioural-PII audit posture from set-and-proceed to fail-closed (`server/core/src/rest_audit.hpp`); this flip is intended. The admin console, `/readyz`, and `/metrics` must function with **zero dependency on any engine being reachable**.

The existing full dashboard remains in place, maintained, and **fully supported for customers through any transition — no forced migration**. This ADR schedules no migration, but the direction is decided: the product UI's long-term home is the use-case engine, and the in-server dashboard shrinks toward the thin admin console (strangler, not big-bang). **Removal of an in-server dashboard surface is a breaking change requiring a full deprecation cycle once any customer depends on it** — no page disappears without notice, regardless of engine-migration progress. Content-plane authoring UI (Guards, Baselines, Reflexes, routes) is platform administration: its API is core (ADR-0021 D7); whether its UI's long-term home is the admin console or the engine host is decided with the migration plan.

## Grandfathered surfaces

The binding rules above are prospective. Pre-existing surfaces that do not comply are grandfathered — inventoried here so governance reviews have a citable list rather than a judgment call:

1. **The in-server dashboard's in-process store access** (`*_ui.cpp`, `/fragments/*`). Grandfathered until the strangler migration reaches each surface. No NEW private seam may be added; new capability on a grandfathered surface must be API-first (Decision 4).
2. **Server-side NVD sync + CVE matching** (capability-map 9.4, shipped). In-server interpretation by Decision 2's test; grandfathered until re-homed into the first use-case module. The agent-side `vuln_scan` collection plugin is mechanism (Decision 2) and is NOT grandfathered — it stays core. Roadmap phases 18.1 (CVE lifecycle store), 18.2 (auditor-ready compliance bundles), and 18.5 (SBOM CVE linkage) are **boundary-affected**: on acceptance they must be re-evaluated against Decision 2 before implementation. **Extended 2026-07-07:** the ADR-0023 in-server correlation stack (the shipped `NvdDatabase::assess()` and `VulnFindingStore`, and the `VulnCorrelationEngine` + triggers + `Vulnerability:Scan` securable + findings routes that ADR planned — 18.1-flavoured work authored in parallel with this ADR) is **absorbed into this same grandfathered surface**: interim capability, re-homed and deleted by the same strangler sequence. The absorption is **bounded**: it covers ADR-0023's designed scope only (vuln-roadmap M1a/M1b) and it is **placement-only** — Decision 4 (API-first), full governance, ADR-0017 confinement, and ADR-0023's own securable/audit obligations apply to every further in-server vuln PR undiminished. Anything not in this enumeration is **outside the grandfather by default**, classified in governance review, not by the proposing document; for the absorbed M1a/M1b scope the 18.1 re-evaluation above is discharged by this reconciliation, while 18.1-and-beyond work outside that scope still re-evaluates against Decision 2. **Further extended 2026-07-08 — a prospective carve-out, not grandfathering of existing code:** the ADR-4001 vulnerability dashboard (the `/vuln` lens with its `/fragments/vuln/*` surface, the versioned `/api/v1/vuln/*` REST + `query_vulnerabilities` MCP read twins, the `Vulnerability` securable, and the in-server `attack_path_engine`) is absorbed on the same terms — placement-only, bounded to ADR-4001's designed scope, outside-by-default beyond it. Unlike the 0023 extension's shipped components, **every ADR-4001 item is planned/design-only** (ADR-4001 carries `status: accepted` as of 2026-07-09 per the ADR Acceptance Convention, but none of its surfaces exist in code): this section's "pre-existing surfaces" framing does not apply to them — the carve-out pre-authorizes their *future* in-server implementation, activates as each surface ships, and is void for anything ADR-4001's ratification does not carry. Two riders: (a) unlike the legacy un-versioned `/api/nvd/*` routes, 4001's read surfaces are on the **published versioned API contract from birth**, so their Phase-7 re-home requires the full Phase 0.3 deprecation cycle with module-provided equivalents; (b) ADR-4002's scoring substrate is **not** absorbed here — it faces its own Decision 2 boundary review at its own merge. Reconciliation record: execution plan § "Relationship to ADR-0023 and ADR-4001".
3. Exceptions recorded here accrete into the "exception ledger" the standing review question refers to:
   - **2026-07-07 (Phase 1 implementation, pre-acceptance — see Binding status above for the pre-acceptance meaning):** the four HTTP liveness/readiness probe paths (`/livez`, `/readyz`, `/health`, `/api/health`) are **exempt from the Interim-rules on-behalf-of rejection**. Rationale (governance Gate 5, CH-3/UP-5): a mesh/SSO proxy that stamps a reserved header on every request must not be able to 403 the probes and crash-loop the pod — a probe performs no identity-bearing action, nothing consumes the header on that path, and a bricked orchestrator would hide the very misconfiguration the guard exists to surface. Every other path rejects. The set is **closed and exact-match** (`req.path ==` equality — `/health/detailed` or a trailing-slash variant does NOT inherit the exemption); any additional exempt path requires its own ledger entry with its own no-identity-bearing-action justification. Implementation **ships with the Phase-1 implementation PR (#1972)** — the pre-routing chokepoint in `server/core/src/server.cpp` plus the "On-behalf-of assertions rejected" section of `docs/auth-architecture.md`; this entry is recorded ahead of that merge as the exception's review trail, and the cross-references resolve once #1972 lands. **Amended 2026-10-15 (#5906):** the same closed set is additionally served, to GET and HEAD requests only, on the plaintext HTTP→HTTPS redirect listener (previously every request there answered a `301`), so a container healthcheck can probe without a TLS client. The justification is unchanged — a probe performs no identity-bearing action — and that listener binds session resolution to none, so `/health` and `/api/health` always return the unauthenticated shape there; every other request on it still `301`s to the guarded main listener. `yuzu-server --healthcheck` is a client of these already-exempt paths, not an ingress, and a plain-port `200` means the process is alive and the HTTPS listener is bound.

   - **2026-07-14 — class-level entry: Prometheus fleet-gauge families are
     observability, not capability (spark rung 1; retroactively covering
     `yuzu_fleet_net_*`, `yuzu_fleet_perf_*`, `yuzu_fleet_dex_*`).** New
     `yuzu_fleet_*` gauge families surfaced ONLY via `/metrics` carry no
     REST/MCP twin obligation: `/metrics` is a recognized platform machine
     surface (see "Platform surfaces" above), the families are machine-readable
     and enumerable by scrape, and no dashboard fragment ships alongside them —
     so there is no UI-only asymmetry to correct. The twin obligation ATTACHES
     when an operator-facing feature (a dashboard lens, a query surface, an
     automation hook) is built OVER the same data — at that point Decision 1/4
     applies in full to that feature. Recorded class-level so each future
     gauge-family PR cites this entry instead of relitigating (governance
     Gate-3 architect, spark rung-1 re-land).

   - **2026-09-07 — class-level entry: a compiled-in specification surfaced as
     REST route + MCP resource, with no MCP tool, satisfies the twin.** The
     plugin documentation manifests (`GET /api/v1/discover/plugin-docs` and
     `yuzu://plugin-docs`, byte-identical, `docs/plugin-readme-standard.md`
     rule 10) follow the 2g PR4 specs-as-resources shape: the resource is
     enumerable through `resources/list`, gated tier-then-permission like
     its REST twin, and the tool-level entry point is the `docs` summary
     `discover_plugins` already carries. Decision 4 asks for REST and MCP;
     a resource IS the MCP surface for static content. Recorded class-level
     so the next compiled-in catalog cites this entry (governance Gate-3
     architect + Gate-4 consistency-auditor, PR D.1 of the plugin docs
     programme). **Addendum, 2026-09-14 (#4108):** this entry extends
     verbatim to a compiled-in specification surfaced as a REST route + an
     MCP **resource template** (`resources/templates/list`), not only a
     static resource — `GET /api/v1/discover/plugin-docs/{name}` and
     `yuzu://plugin-docs/{name}` satisfy the twin the same way, enumerable
     via `resources/templates/list` in place of `resources/list`. Recorded
     as an addendum rather than a new entry because the underlying
     rationale (compiled-in content, tier-then-permission gated, the same
     `discover_plugins` tool-level entry point) is identical; only the
     listing method differs (governance Gate-4 consistency-auditor).

   - **2026-07-08 — SCIM v2 provisioning (`/scim/v2/*`, PR #2018).** REST-only,
     no MCP twin, and absent from route discovery (A2/A3) — a "no" on
     Decision 1/4's twin-surface requirement. Recorded rather than fixed
     pre-merge because:
     - **No MCP twin — tracked follow-up, not a permanent exception.**
       Operator-side user lifecycle (list/deactivate/reactivate a
       SCIM-provisioned account) is a plausible MCP tool, but SCIM's own
       wire protocol (RFC 7644) is IdP-driven push, not an operator-invoked
       action — the *twin* to build is an MCP-shaped view/administration
       surface over the same underlying accounts, not a literal SCIM-over-MCP
       mirror. Scoping and building that twin is out of scope for this slice;
       tracked as **#2021** (SCIM Groups→role mapping, slice 2 — the natural
       place to add an MCP-visible administration surface alongside it) and
       **#2022** (API-token revocation on deprovision, which also touches the
       same account-lifecycle surface). Until one of those lands with an MCP
       twin, this row stands as the open exception.
     - **RFC 7644 `scim+json` error schema instead of the A4 envelope —
       correct by mandate, not a gap.** SCIM is a standardized protocol
       consumed by third-party IdP connectors (Okta, Entra ID, OneLogin) that
       parse `urn:ietf:params:scim:api:messages:2.0:Error` bodies and
       specific `scim_type` values; returning an A4 envelope instead would
       break every conformant connector's error handling. This is a
       deliberate, permanent exception for this surface — SCIM is the one
       place in the API where an external RFC, not Yuzu's own convention,
       owns the wire shape.
     - **Path shape `/scim/v2/*`, not `/api/v1/...` — RFC-mandated, permanent
       exception.** RFC 7644 §3.2 fixes the SCIM base-path convention that
       IdP connector wizards auto-discover against; nesting it under
       `/api/v1/` would not be a conformant SCIM endpoint. Versioning for
       this surface instead rides SCIM's own schema/discovery mechanism
       (`ServiceProviderConfig`/`ResourceTypes`/`Schemas`).
     - Full design/threat-model record:
       `docs/security-reviews/scim-provisioning-2026-07-08.md`;
       operator-facing behavior: `docs/user-manual/scim-provisioning.md`;
       wire reference: `docs/user-manual/rest-api.md#scim-v2-provisioning`.

   - **2026-07-13 — SLE agent-decommission erasure
     (`DELETE /api/v1/sle/agents/{id}`, PR #1950).** REST-only, no MCP twin —
     a "no" on Decision 1's both-surfaces requirement. Recorded rather than
     fixed pre-merge because:
     - **The agentic surface is withheld deliberately, not overlooked.** The
       route is an irreversible per-device purge: it fans `delete_agent`
       across the five registered per-agent stores, erasing the device's
       inventory, installed-software, device-CI, app-perf and
       detected-licence rows, including the
       ADR-3018 Decision-11 pseudonymous `user_ref` personal data (this is
       the wired GDPR Art. 17 whole-device erasure path). Publishing a
       fleet-data destructor as an MCP tool hands an autonomous worker a
       one-call, unrecoverable data-loss primitive. The twin is withheld
       until an MCP destructive-operation gate exists (human confirmation /
       tier ceiling) that makes a guarded twin safe. Recorded in **#2102** (closed
       2026-07-14); no open issue tracks the work. **Revisit by 2027-01-13**
       (the date is pinned in the gate, which warns as it nears; whether the
       revisit happens is not machine-checked). The fragment that probes the
       `Decommission:Delete` gate, `get.fragments-hardware-ci-stored-data`, is
       ledgered as `exception:#2102 revisit:2027-01-13`.
     - **Scoped to the destructive verb only — the capability's read half
       has its twin from day one.** `GET /api/v1/sle/agents/{id}` ships
       alongside the MCP twin `query_software_licenses` (ADR-3018
       Decision 9), so SLE *discovery* is fully reachable on both surfaces.
       Only the erasure verb is REST-only; this is not a capability-wide
       twin gap.
     - **The exception relaxes no control.** The REST route keeps the
       per-device-scoped `SoftwareLicensing:Delete` **and** `Inventory:Delete`
       **and** `GuaranteedState:Delete` conjunction (the cascade erases through
       all three securables, so it authorizes for all three),
       audit-before-erase that **fails closed** (an
       attempt row that cannot persist means no erasure — an unaudited
       erasure would destroy its own evidence), and truthful per-store
       committed-delete status (a rolled-back store reports `Failed` → 500,
       never a false `decommissioned:true`).
     - Design record: `docs/adr/3018-software-licensing-entitlements.md`
       (Decisions 9 and 11); operator-facing behavior:
       `docs/user-manual/software-licensing.md`; wire reference: the
       OpenAPI document (`/sle/agents/{agent_id}`).

   - **2026-08-15 — upload-grant agent session routes (`POST
     /api/v1/uploads`, `PUT .../{upload_id}/chunk`, `GET .../{upload_id}`,
     `POST .../{upload_id}/commit`, `DELETE .../{upload_id}`, PR #3135, CC-06
     authenticated chunked-receive protocol / ADR-3004).** REST-only, no MCP
     twin — a "no" on Decision 1's both-surfaces requirement. Recorded as a
     **permanent** exception, not a tracked follow-up, because:
     - **The gap is structural, not an oversight.** These five routes
       authenticate on a grant/session BEARER CREDENTIAL
       (`X-Yuzu-Upload-Grant` / `X-Yuzu-Upload-Session`) minted by
       `mint_upload_grant`, never an operator session — but every MCP tool
       call authenticates as an OPERATOR (`auth_fn`/`perm_fn`,
       `tier_allows`/`requires_approval`). There is no operator identity to
       authenticate an MCP call AS on this surface; exposing these routes as
       MCP tools would mean either minting a second, parallel non-operator
       credential path into the MCP transport (the exact securable-asymmetry
       ADR-0031 exists to forbid, just inverted), or silently laundering the
       agent's session credential through an operator-authenticated call —
       both wrong for different reasons.
     - **The capability's operator half has its twin from day one.** The
       actual operator-facing action — mint a grant so an agent can push a
       file — ships with `mint_upload_grant`/`list_upload_grants`/
       `revoke_upload_grant` (this same PR). The exempted routes are the
       agent's OWN redemption of that grant, a mechanism step with no
       operator identity in the loop, not a second capability an operator
       is denied a twin for.
     - **The exception relaxes no control.** Each of the five routes still
       authenticates via `UploadGrantStore::authenticate_session`
       (constant-time secret compare against a stored SHA-256 hash) before
       any mutation, and the pre-auth body-cap table's `upload_session` row
       still bounds the chunk route before httplib buffers the body — MCP
       twin-or-not changes nothing about how these routes are gated.
     - Design record: `docs/adr/3004-artifact-blob-storage.md`; wire
       reference: `docs/user-manual/rest-api.md`'s upload-grant section.

   - **2026-08-15 — `GET /api/v1/guaranteed-state/status` fleet rollup
     (#2298 item 6d / #3038).** REST-only, no MCP twin — a "no" on
     Decision 1's both-surfaces requirement, already recorded in-code as
     "GRANDFATHERED" (`rest_api_v1.cpp`) since the route's `errored_rules`
     field was first made real, but not previously entered here. Recorded
     now rather than fixed, because:
     - **Pre-existing placeholder, not new capability.** The route existed
       pre-ADR-1005 returning a hardcoded `errored_rules: 0`; this ladder's
       #2298/item-6d work only made that one field real and, separately
       (#3038), fixed its authorization gate from a bare global permission
       check to the ADR-0017 admit-then-filter `AuthRoutes::require_list_read`
       chokepoint. Neither change adds a NEW capability — both are
       maintenance on an existing grandfathered surface (this ADR's own
       "modifying one in place is maintenance, not a violation" rule,
       "Prospective, not retroactive" section above).
     - **No MCP tool reads `errored_rules`/`total_rules`/`compliant_rules`/
       `drifted_rules` today** — the twin obligation has not yet attached in
       the sense the fleet-gauge-family entry above describes ("attaches
       when an operator-facing feature is built OVER the same data").
     - **The authorization fix (#3038) does not itself trigger re-evaluation
       against Decision 1/4** — it hardens the EXISTING REST surface's
       access control, it does not add a capability or a new consumer.
     - Design record: `docs/adr/0017-management-group-confinement-list-reads.md`;
       operator-facing behavior: `docs/user-manual/guaranteed-state.md`
       ("Fleet rollup" section), `docs/user-manual/server-admin.md` ("What a
       client sees"); wire reference: `docs/user-manual/rest-api.md` (`GET
       /api/v1/guaranteed-state/status`).

   - **2026-09-01 — legacy `/api/executions*` seven-route family (#3789).**
     REST-only surface, pre-existing since before ADR-1005; not a new
     capability, so Decision 1's both-surfaces requirement does not attach —
     same "hardening an existing gate is maintenance, not a violation"
     reasoning as the #3038 entry above.
     - **The MCP twin (`list_executions`) already exists and predates this
       PR.** #3789 hardens the REST surface's authorization gate
       (`require_permission` → `require_fleet_read`, ADR-0017
       admit-then-filter) to close a management-group confinement gap; it
       does not touch `list_executions`, whose own confinement takes a
       narrower, pre-existing shortcut (`dispatched_by`-only visibility,
       not the SQL EXISTS-pushdown this PR introduces on the REST side).
       The two surfaces are consequently NOT confined identically today —
       tracked as follow-up #3833 to backport the pushdown onto
       `list_executions`, not a twin-existence gap (the twin exists; its
       confinement mechanism is merely weaker).
     - **This fix does not itself trigger re-evaluation against Decision
       1/4** — it hardens an EXISTING surface's access control, it does not
       add a capability or a new consumer.
     - Design record: `docs/auth-architecture.md`'s "Fourth migration
       (#3789)"; wire reference: `docs/user-manual/rest-api.md`'s
       "Executions" section.

   - **2026-09-07 — 8 Settings read-twins (`GET /api/v1/settings/{tls,https,
     gateway,server-config,mcp,data-retention,analytics}` +
     `GET /api/v2/agent/plugin-policy` — its predecessor `/api/v1/agent/
     plugin-policy` deprecated by #4144 per `docs/api-versioning-policy.md`,
     not covered by this exception, #4028).** REST-only, no MCP twin — a
     "no" on Decision 1's both-surfaces requirement. Recorded rather than
     fixed pre-merge because:
     - **The gap is a deliberate, pre-existing security boundary, not a
       build-order gap.** #520 (this issue's own scoping note, echoed in
       `docs/mcp-server.md`'s MCP-tier reference) holds that MCP tokens are
       for fleet management and must not be used to administer the server
       itself — settings, users, TLS, OIDC. `mcp_policy.hpp`'s `tier_allows()`
       hard-denies the four securables gating these eight routes
       (`TlsConfig`/`PluginSigning`/`ServerConfig`/`AnalyticsConfig`) at
       EVERY MCP tier, including `readonly` — an admin-owned MCP token
       cannot read this data either. This PR's job was hardening the eight
       sub-areas onto REST v1 + dedicated RBAC securables (previously an
       undifferentiated `admin_fn_`-only gate on the dashboard fragment
       route alone); it did not — and, per #520, should not casually — add
       an MCP surface alongside that hardening.
     - **This entry corrects a same-PR ledger error, not a fresh
       classification call.** An earlier round of this PR flipped these 8
       rows straight to `status: "twinned"` in
       `scripts/ci/api-parity/settings.json` despite `mcp_twin: null`,
       understating the untwinned ratchet by 8
       (`scripts/ci/check-api-parity.py`'s `BASELINE_UNTWINNED` moved
       265 → 257) and recording the #520 decision nowhere this ADR's own
       exception-ledger mechanism could see it — an adversarial two-model
       review (`/home/<user>/advrev-4028`) caught the mislabel independently of
       the credential-leak finding on the same branch. The rows were then
       `status: "exception:#520"`, `BASELINE_UNTWINNED` was restored to 265,
       and this entry is the exception-ledger record ADR-1005's own
       Decision 1 requires for it.
     - **Not a tracked follow-up: the dated revisit is a re-confirmation
       date only, and the decision changes only if #520's boundary is
       amended.**
       Unlike the SCIM entry above, there is no scoped MCP-surface work
       item to point at: adding an MCP twin here means amending #520's
       fleet-management/server-administration boundary, which
       the `docs/mcp-server.md` bullet "Server administration surfaces stay
       REST-only (#520)" already states explicitly requires "its own
       security-guardian-reviewed amendment... not a side effect of a
       routine REST-twin PR." This stands as a standing exception until
       that amendment happens. As of 2026-10-17 the eight rows are ledgered as
       `exception:#520 revisit:2027-04-30`: the date is a re-confirmation of
       the same standing decision, not a work-item deadline, so the dated
       form does not reverse this entry. (#4031 required a per-route decision
       and its implementing PR #4176 made the identical call for three
       REST-only reads: enrollment auto-approve-rules, enrollment
       pending-agents and settings/oidc, ledgered as
       `get.fragments-settings-auto-approve`,
       `get.fragments-settings-pending` and
       `get.fragments-settings-directory`. They were previously ledgered
       `twinned` and carry the same `exception:#520 revisit:2027-04-30` as of
       2026-10-17.) #520 is the closed security issue whose fix drew the
       MCP-tier boundary, not a decision record: the decision of record is
       `mcp_policy.hpp`'s `tier_allows` and the `docs/mcp-server.md` bullet
       "Server administration surfaces stay REST-only (#520)". No open item
       owns the 2027-04-30 re-confirmation of these eleven rows (nor of the
       audit-retention read, a twelfth #520 row recorded below): 2027-04-30
       was chosen when the dated-exceptions change was written (2026-10-16)
       and accepted by the maintainer in that change's session, and the
       twelfth row's status text carries the same date from a later ledger
       reconcile; it is not a recorded ruling, and the gate pins and warns on
       the date but does not check that the re-confirmation happens. #4031 is
       open but carries no re-confirmation date. The stored-data row
       (`get.fragments-hardware-ci-stored-data`) is dated 2027-01-13 from the
       2026-07-13 SLE-erasure entry, and the admin reset 2027-01-04 from the
       2026-10-04 passwords entry (earlier ADR text); neither date is a
       recorded ruling, and the gate pins and warns on both without checking
       that the revisit happens. #5955 covers only its own 13 rows (the 2026-10-15 set).
     - **The exception relaxes no control.** Every route requires its
       dedicated RBAC securable (`Read`) and is floored in
       `authz_topology_floor.hpp` so an RBAC-off deployment stays
       admin-gated rather than silently widening to any authenticated user.
       Four of the eight (TLS, HTTPS, plugin-signing, analytics — the
       higher-sensitivity sub-areas) are additionally audited fail-closed
       (`settings.*.read` / `plugin_signing.*`, `settings_routes.hpp`'s
       dedicated `AuditFn`); the other four (gateway, server-config,
       data-retention, MCP) are deliberately unaudited, matching their
       pre-existing dashboard-fragment posture and #4028's own Evidence
       classification of that data as non-sensitive (each REST handler's
       comment states this explicitly). The MCP deny-list changes nothing
       about REST-side access control either way.
     - Design record: `server/core/src/mcp_policy.hpp`'s `#4028/#520`
       comment; `docs/auth-architecture.md`'s "Settings read-twins" section;
       wire reference: `docs/user-manual/rest-api.md`'s Settings routes,
       `docs/mcp-server.md`'s MCP-tier reference.

   - **2026-09 — the legacy unversioned `/api/*` admin plane, class-level
     entry (107 routes).** Enumerated by grepping every `sink.Get/Post/Put/
     Delete(...)` registration in `server/core/src` for an `/api/*` path
     that is NOT `/api/v1/*` (the `/api/executions*` family above and the
     four health-probe paths in the first ledger entry are separate,
     already-recorded exceptions and are excluded from the count). These
     routes predate ADR-1005 by construction — grandfathered under this
     ADR's prospective-only binding (see "Binding status" above), same
     "maintenance, not a violation" posture as the other entries in this
     ledger — but had never been individually inventoried, so a reviewer
     had no citable list distinguishing "known legacy debt" from "a new
     UI-only capability slipped in disguised as a settings route." This
     entry is that inventory, not a re-classification: nothing below
     changes behavior or authorization posture.
     - Only **2 of the 107** already have a genuine `/api/v1` twin (`GET
       /api/audit` → `GET /api/v1/audit`; `GET /api/me` → `GET
       /api/v1/me`) — both pre-existing, unrelated to this ledgering pass.
       Everything else is `/api/settings/*` admin/config surface (user
       management, OIDC/SAML/TLS/cert-upload config, enrollment tokens,
       pending-agent approve/deny, MFA admin, plugin signing, agent-update
       upload/rollout, MCP settings, DEX-alert routing, management-group
       create, CA import-chain/revoke) or a handful of sibling
       non-`/settings` admin routes (`/api/command`, `/api/policies*`,
       `/api/policy-fragments*`, `/api/webhooks*`, `/api/workflows*`,
       `/api/product-packs*`, `/api/notifications*`, `/api/nvd/*`,
       `/api/patches*`, `/api/deployment-jobs*`, `/api/discovery/*`,
       `/api/directory/*`, `/api/dashboard/*`, `/api/scope/*`,
       `/api/help*`, `/api/analytics/*`, `/api/instructions/*/execute`,
       `/api/compliance*`) — marked **settings-plane exception** with a
       **2027-Q1** proposed re-home target (PO-adjustable; no committed
       date until an owning module is scoped). `/fragments/*` surfaces
       (e.g. `/fragments/auto/*`, `/fragments/echo/*`,
       `/fragments/device/live/*`, `/fragments/executions`) remain under
       item 1 above; they carry no migration date — tracked separately.

     | Method | Path | Owning file | Replacement `/api/v1` path | Target quarter |
     |---|---|---|---|---|
     | POST | `/api/settings/ca/import-chain` | `ca_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/ca/revoke` | `ca_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/command` | `command_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/compliance` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/compliance/([^/]+)` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/policies` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/policies/([^/]+)` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/policies/([^/]+)` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies/([^/]+)/disable` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies/([^/]+)/enable` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies/([^/]+)/evaluate` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies/([^/]+)/invalidate` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies/([^/]+)/remediate` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policies/invalidate-all` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/policy-fragments` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/policy-fragments` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/policy-fragments/([^/]+)` | `compliance_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/agents` | `dashboard_api_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/analytics/recent` | `dashboard_api_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/analytics/status` | `dashboard_api_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/audit` | `dashboard_api_routes.cpp` | `GET /api/v1/audit` | 2026-Q4 |
     | POST | `/api/export/json-to-csv` | `dashboard_api_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/me` | `dashboard_api_routes.cpp` | `GET /api/v1/me` | 2026-Q4 |
     | POST | `/api/scope/validate` | `dashboard_api_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/dashboard/execute` | `dashboard_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/dashboard/group-from-results` | `dashboard_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/dashboard/echo-execute` | `dashboard_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/deployment-jobs` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/deployment-jobs` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/deployment-jobs/([a-f0-9]+)` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/deployment-jobs/([a-f0-9]+)` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | PUT | `/api/directory/group-mappings` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/directory/status` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/directory/sync` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/directory/users` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/discovery/results` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/discovery/scan` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/patches` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/patches/deploy` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/patches/deployments` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/patches/deployments/([a-f0-9]+)` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/patches/deployments/([a-f0-9]+)/cancel` | `discovery_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/notifications` | `notification_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/notifications/(\d+)/dismiss` | `notification_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/notifications/(\d+)/read` | `notification_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/nvd/match` | `nvd_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/nvd/status` | `nvd_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/nvd/sync` | `nvd_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/help` | `page_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/help/autocomplete` | `page_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/help/html` | `page_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/help/palette` | `page_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/api-tokens` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/api-tokens/(.+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/auto-approve` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/auto-approve/(\d+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/auto-approve/(\d+)/toggle` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/auto-approve/mode` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/cert-paste` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/cert-upload` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/dex-alerts/blast` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/dex-alerts/cohort-export` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/dex-alerts/routing` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/enrollment-tokens` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/enrollment-tokens/(.+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/enrollment-tokens/batch` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/management-groups` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/management-groups/([a-f0-9]+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/mcp` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/mfa/disable` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/mfa/init` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/mfa/recovery-codes` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/mfa/verify` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/oidc` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/oidc/test` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/pending-agents/(.+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/pending-agents/(.+)/approve` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/pending-agents/(.+)/deny` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/pending-agents/bulk-approve` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/pending-agents/bulk-deny` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/plugin-signing/clear` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/plugin-signing/require` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/plugin-signing/upload` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/tls` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/updates/([^/]+)/([^/]+)/([^/]+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/updates/([^/]+)/([^/]+)/([^/]+)/rollout` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/updates/upload` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/users` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/settings/users/(.+)` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/settings/users/(.+)/role` | `settings_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/webhooks` | `webhook_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/webhooks` | `webhook_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/webhooks/(\d+)` | `webhook_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/webhooks/(\d+)/deliveries` | `webhook_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/instructions/([^/]+)/execute` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/product-packs` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/product-packs` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/product-packs/([^/]+)` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/product-packs/([^/]+)` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/scope/estimate` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/workflow-executions/([^/]+)` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/workflows` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/workflows` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | DELETE | `/api/workflows/([^/]+)` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | GET | `/api/workflows/([^/]+)` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |
     | POST | `/api/workflows/([^/]+)/execute` | `workflow_routes.cpp` | settings-plane exception | 2027-Q1 |

     `/fragments/*` surfaces remain under item 1; they carry no migration date — tracked separately.

   - **2026-09-16 — Hardware CI list/record (`GET /api/v1/hardware`,
     `GET /api/v1/hardware/{id}`, `POST /api/v1/hardware/{id}/sync`, PR
     `feat/hardware-ci-view`; extended 2026-10-15 with the fleet/group/scope
     fan-out `POST /api/v1/hardware/sync`, which has its MCP twin
     `sync_hardware_software` as of the same change; the rest of this row is
     unchanged).** The list/record/per-device routes are REST-only, no MCP twin, and absent from
     route discovery only in the sense that no `get_hardware_ci`/
     `list_hardware`/equivalent MCP tool exists yet — the REST routes
     themselves ARE in `openapi_spec()` and `GET /api/v1/discover/routes` (A2/A3
     hold for the REST half). A "no" on Decision 1/4's both-surfaces
     requirement for the MCP half.
     - **No MCP twin — tracked follow-up, not a permanent exception.** An
       earlier draft of `hardware_routes.hpp`/`server.cpp` carried a
       comment claiming a `get_hardware_ci` MCP tool already existed,
       sharing the CI-detail closure via a `mcp_server_->set_hardware_fns`
       call — false; no such symbol exists anywhere in the tree, including
       `mcp_server.cpp`, which this branch never touches (governance Gate 3
       finding, both external reviewers and two internal domain agents
       independently confirmed the grep). The false comment was removed in
       the same PR. The 10 new `device.live.<kind>` physical-kit reads are
       NOT part of this gap — they reuse the pre-existing generic
       live-info/bundle dispatch mechanism, which already has its own MCP
       reachability via `execute_instruction`, unaffected by this row.
     - The fleet/group/scope fan-out route `POST /api/v1/hardware/sync` has its MCP twin
       `sync_hardware_software` (owner ruling 2026-10-15: the twin is required, not an
       exception), sharing the route's run keys, cooldown and pacing budget. Scoping and building
       the list/detail/per-device-sync MCP twins is out of scope for this PR; tracked as
       **#4456**. Until it lands, this row stands as the open exception for those routes.
     - **Retired 2026-12-15 (issue #4456, closed as completed).** The list,
       record and per-device-sync MCP twins exist, so the "REST-only, no MCP
       twin" wording above is the record of the exception while it stood, not the
       current state. `list_hardware_ci` twins `GET /api/v1/hardware`,
       `get_hardware_ci` twins `GET /api/v1/hardware/{id}`, `list_device_actions`
       twins `GET /api/v1/hardware/{id}/actions`, and `sync_hardware_software`
       covers `POST /api/v1/hardware/{id}/sync` as well as the fan-out route (its
       `scope` accepts one agent id). The ledger rows `get.fragments-hardware-ci`,
       `get.fragments-hardware-ci-actions` and `get.fragments-hardware-list` are
       `twinned`. No exception row for the hardware list or detail routes remains
       in this entry.
     - Full design record: the round-3 hardware-ci-view plan
       (`docs/user-manual/inventory.md`'s Dashboard section describes the
       shipped REST/HTMX surface); wire reference:
       `docs/user-manual/rest-api.md`'s Hardware section.

   - **2026-10-04 — local password change and admin reset
     (`POST /api/v1/users/me/password`, `POST /api/v1/users/{name}/password`,
     #5342).** REST-only, no MCP twin — a "no" on Decision 1/4's
     both-surfaces requirement, recorded per route as `exception:` rows in
     `scripts/ci/api-parity/rbac.json` (`docs/api-parity-ledger.md`).
     Recorded rather than fixed pre-merge because:
     - **Self-service change — a permanent exception.** An MCP caller is a
       token, not the human. A token that could change its owner's password
       turns a token leak into an account takeover (the new password locks
       the owner out and admits the token holder interactively), so the
       route refuses every token and MCP session (`403 token_session`) and
       has no twin to build. Revisit only if MCP gains a human-presence
       proof that a bearer token cannot replay.
     - **Admin reset — a tracked follow-up, not a permanent exception.**
       `UserManagement:Write` is approval-gated at the supervised MCP tier,
       and an approval ticket persists the tool's `canonical_args` in
       plaintext (`approvals.scope_expression`) and renders them to
       approvers, so a password argument would be stored and displayed. The
       twin to build takes no password argument: a server-generated
       temporary password with a must-change-at-next-sign-in flag (auth
       schema v3). Tracked as **#5357**; **revisit by 2027-01-04**. Until it
       lands, this row stands as the open exception; it is ledgered as
       `exception:#5357 revisit:2027-01-04`.
     - **The exception relaxes no control.** Both routes accept interactive
       dashboard sessions only, require a same-site `Origin`/`Referer` and
       `Content-Type: application/json`, pass MFA step-up, and commit the
       credential, the deletion of every session of the account and the
       audit row in ONE transaction (`CredentialChangeOwner`) — an audit
       failure makes no change. The admin reset is gated on the A2/A1
       durable-Administrator predicate (`is_rbac_administrator(kRest)` + the
       current-regime re-check), not an ordinary permission. A4 envelope
       and OpenAPI entries hold for both (A2/A3 for the REST half).
     - Design record: `docs/auth-architecture.md` "Local password change and
       reset (#5342, #5274)"; wire reference: `docs/user-manual/rest-api.md`
       (`POST /api/v1/users/me/password`).

   - **2026-10-04 — `GET /api/v1/network-elements/collector-targets` (ADR-0068 D6/D10, PR
     #5367; design-only until slice 1).** REST-only, no MCP twin, absent from operator route
     discovery — a **permanent** exception, not a tracked follow-up: the route's only caller is
     the network collector (gnmic's HTTP target loader) authenticating as a collector principal,
     it returns element credentials in the clear, and an MCP twin would be a second
     secret-egress path with no consumer. The exception relaxes no control — the route is gated
     on a dedicated engine-principal predicate, fail-closed, all-or-503, audited per fetch — and
     every operator-facing behaviour of the capability (inventory, state, attachments,
     registration, credentials write-only) has REST + MCP twins.

   - **2026-10-07 — software title catalogue (`GET /api/v1/inventory/software/catalogue`,
     `GET /api/v1/inventory/software/catalogue/versions`) and its MCP twins
     (`query_software_catalogue`, `get_software_versions`).**
     The REST routes merged first and REST-only, a "no" on Decision 1/4's
     both-surfaces requirement that was recorded rather than fixed pre-merge;
     the MCP twins then landed over the same pure model, so both surfaces exist
     now. What stays an exception:
     - **A build-order gap that has closed, not a boundary.** The catalogue read
       surface (shared pure model, totals, cursors, CSV export) landed first so
       the MCP tools are a thin transport over the same model
       (`docs/api-twin-recipe.md` Rule 1) instead of a second shaper. The
       `titles` CSV export is REST-only by design (a download, not a structured
       tool result).
     - **#3988's remaining disposition is a decision, not this change's merge.**
       The open P1 issue #3988 ("Inventory catalogue-grain read ... has no
       REST/MCP twin") is answered on the twin half by the tools above; its
       confinement criterion is superseded by the refuse-to-confined ruling.
       **Revisit by 2026-11-07.**
     - **The raw route's export is REST-only (`#5699`).**
       `GET /api/v1/inventory/software?format=csv|json` has no MCP tool: an
       agent pages the same rows through the cursor on `query_installed_software`,
       and a bulk file is a human/automation convenience. **Revisit by
       2026-11-07** (lapsed; absorbed by the 2026-11-09 SAM-17 entry below, whose
       revisit date now governs).
     - **The raw route's `q`, `kind`, `ecosystem` and `source` filters are
       REST-only (`#5699`).** `query_installed_software` takes `name`,
       `agent_id`, `version`, `limit` and `cursor` only; the parity ledger row
       stays `twinned` on the paged shape and the gap is recorded in
       `docs/api-parity-ledger.md`. **Revisit by 2026-11-07** (lapsed; absorbed
       by the 2026-11-09 SAM-17 entry below, whose revisit date now governs).
       **Retired 2026-11-17 (SAM-21):** `query_installed_software` takes these
       four filters; only the export stays REST-only (above).
     - **The exception relaxes no control.** The fleet view is gated on a
       global `Inventory:Read` (the per-device view is admitted in scope),
       denies service-scoped tokens on the catalogue fleet view (the raw route
       admits them, confined), audits every
       served page or file, and answers a degraded read with `503`, never an
       empty `200`; wire reference: `docs/user-manual/rest-api.md`.

   - **2026-10-15 - temporary UI-only fragment exceptions (Dashboard,
     Integrations webhooks, General, Access).** The ADR owner (Dave Rae)
     accepted these server-rendered fragments, which have no REST v1 or MCP
     twin yet, as temporary exceptions to Decision 4 and Grandfathered
     surface 1 (#5859, #5872, #5873, #5880). The acceptance is recorded in
     review text edited into the owner's own reviews of those four pull
     requests; the label text is dated 2026-10-15 (review text labelled
     "Decision recorded (owner, 2026-10-15)" on #5859, #5872 and #5873, though
     the #5859 review itself was submitted 2026-10-14 UTC; "Owner decision (recorded: accepted)" in the
     approving review of #5880), and restated in the body of #5955 (opened
     2026-10-16). No ground is recorded beyond "accepted for
     now". These are review edits by the owner's account, not a signed
     decision. In the session in which this entry was prepared (2026-10-17)
     the ADR owner stated that the decision to record this entry as written is
     final and that no independent review of it is required; the exceptions
     themselves remain temporary.
     The exception waives only the requirement of a REST v1 and MCP twin for
     13 read fragments in this change. It does not waive, and this entry
     does not assess, the authentication, authorization, audit or
     confinement requirements on the fragments themselves, which were
     reviewed in the four pull requests. The exceptions are to be revisited
     by **2026-11-30**. This is not a general waiver: a new UI-only
     capability, or any extension, needs its own recorded ruling. The list
     of record is issue #5955 plus the rows carrying
     `exception:#5955 revisit:2026-11-30` in `scripts/ci/api-parity/*.json`.
     The gate requires the dated shape for any new exception and pins every
     dated exception row in `STRICT_EXCEPTION_PINS` by capability id to its
     issue and revisit date, so a new, relabelled, re-dated or removed
     exception, and a pin whose row was twinned or retired, each need a
     visible edit to that table. The pin is not a ruling: a new or changed
     exception still needs its own recorded ruling. As of 2026-10-18 a
     revisit date within 14 days of today, or already past, produces one
     aggregated warning, never a failure; whether the revisit was done is
     not machine-checked (#5955 is the reminder for its own rows). The pin
     binds the capability id, the issue and the date, not the reason text,
     so rewriting a reason stays review-only (a different route changes the
     id derived from its method and path, so its pin goes stale; only a
     different route whose derived id collides with the pinned one escapes).
     The #520 dating of the twelve #520 rows (three #4031, eight #4028, and
     `get.fragments-access-audit-retention`; see the #4028 entry) is not
     part of the 2026-10-15 acceptance. The audit-retention row was recorded
     in `scripts/ci/api-parity/other.json` by the Audit page parity ledger
     rows, before this entry's pin table, as a bare `exception:#520` and
     dated by the later 2026-10-17 ledger reconcile; its status text states
     the no-MCP decision for its REST twin
     `GET /api/v1/settings/data-retention` and the 2027-04-30
     re-confirmation, and this entry records that fact without ruling on it.
     As of 2026-10-18 five free-form rows remain in a size-pinned set. None
     carries a machine-checked dated revisit, and none
     has an open tracker that owns a date: the two NVD fragments
     (grandfathered surface #2, 2027-Q1 target, #4099 open); the
     self-service password change (a permanent exception, ADR 2026-10-04);
     the two Echo process-tree fragments (waiting on a /run twin; #4027
     closed, #3994 open design issue). The two dashboard api-tokens routes
     left this set when they were recorded as `twinned` (#6009). Plain growth
     of the set is machine-caught,
     while growth paired with a raise of its maximum, a swap or a rebind to a
     row with the same slug is review-only. These five rows are a disclosed
     residual not covered by #5955. Six `twinned-rest-only` rows
     are open gaps counted by the ratchet (counted from the parity ledger on
     2026-12-15; the set stood at nine when this entry was written, and the
     hardware list and detail rows left it when their MCP twins landed, see the
     "Retired 2026-12-15" bullet under the 2026-09-16 hardware row); the nine were all
     tracked by #5963, and one of them, `get.fragments-access-audit-sample`, was
     added to #5963 by a comment on 2026-10-18 (it was not in the issue's
     original table of eight).

   - **2026-10-18 - approving and rejecting is a human-session act: MCP
     `approve_request` / `reject_request` and the legacy REST
     `POST /api/approvals/{id}/approve|reject` (#6061).** A "no" on Decision
     1's both-surfaces requirement, in two parts (MCP and REST), followed by the exception's
     scope, the MFA caveat and the revisit rule:
     - **MCP: registered, discoverable, permanently refused.** Both tools stay
       in `tools/list`, and after the `Approval:Approve` permission check they
       always answer `-32003` with the message
       `approver_assurance_required:<reason>` (`non_interactive_session`,
       `engine_principal` or `non_human_principal`), record no decision and
       write a `denied` audit row. Listing pending approvals over MCP
       (`list_pending_approvals`, `get_pending_approval_count`) is unchanged.
       The reason: ADR-0033 section 4 requires an MFA step-up and a distinct
       human root for the approver, and section 6 (D8) makes v1 approvals
       humans-only. A bearer credential is a replayable secret that automation,
       or the agentic worker that raised the request, can hold. The MCP
       transport runs no step-up and has no interactive session, so there is no
       twin to build.
     - **REST: legacy, cookie-only, no `/api/v1` twin.** The two routes are the
       unversioned `/api/approvals/{id}/approve|reject` pair that the dashboard
       Approvals page also drives. They are ledgered in
       `scripts/ci/api-parity/other.json` as
       `exception:#6061 revisit:2027-01-18` (they were `planned:#2146`).
     - **The exception relaxes no control; it makes approval stricter.** It
       waives only the twin. Authentication, authorization, audit and the
       reviewer-is-not-the-submitter rule are unchanged or tighter.
     - **"Fresh MFA step-up" has a known pass-through, tracked in #6079.** The step-up gate
       (`require_mfa_step_up`) can only ask for a factor the account has, so a local account with no
       enrolled factor passes it in every `--mfa-enforcement` mode, an OIDC session whose identity
       provider asserted no `amr` proof passes it unless `--mfa-enforcement=required` (under
       `admin-only` a non-admin role passes and an admin is refused with a `401` re-sign-in loop), and any session passes it with
       `--mfa-step-up-window-secs=0`. SAML sessions are refused while step-up is on (#4935), so a
       SAML-only deployment has no working approver path (known limitation, tracked in #6098).
       Requiring an enrolled factor of the approver in every mode is #6079; until it ships, this
       exception rests on the interactive-session and human-principal rules, with the step-up as a
       strengthening where the account has a factor. Stated plainly: ADR-0033 section 4's step-up
       clause is met only for approvers whose account has an enrolled factor (or an `amr` proof)
       until #6079 ships. The base route had no step-up at all before this change, so this is
       strictly stricter than what it replaces, not a new gap.
     - **Superseded by #6079 (2026-10-19).** The pass-through described in the previous bullet is
       closed: approve and reject now require an enrolled MFA factor with a fresh proof in every
       `--mfa-enforcement` mode (local: an enrolled TOTP factor and a proof no older than the approver
       window and bound to the account's current factor generation, so disabling and re-enrolling
       replaces the factor and earlier proofs stop counting; OIDC: an MFA-method `amr` on a token issued within the
       window; SAML: refused). The approver window is `min(--mfa-step-up-window-secs, 300)`, and 300
       when that is `0` or negative, so `0` no longer disables it. The text above is kept as the record of what
       was accepted on 2026-10-18; see `docs/auth-architecture.md`, "Approver assurance".
     - **Acceptance.** Acceptor: Dave Rae (maintainer). Date: 2026-10-18. Ruling
       source: the maintainer ruling in the #6061 work session (epic #6060) to
       convert the two legacy approve/reject api-parity rows to
       `exception:#6061 revisit:2027-01-18` and to record this entry. This is
       a session statement, not a signed decision; the #6079 issue body also
       records the maintainer's ruling to ship #6061 with the MFA caveat
       documented.
     - **Versioning basis.** No `/api/v1` route changes behaviour. The changed REST surface is the unversioned
       legacy pair above, and the MCP tools keep their names and stay listed. `docs/api-versioning-policy.md`
       counts a tightened auth requirement as breaking, so the change ships under a Breaking changelog entry
       that cites #6061 and #4128.
     - **Revisit 2027-01-18** is a re-confirmation date for a standing
       decision, not a work-item deadline. The decision changes only if MCP
       gains a human-presence proof that a bearer token cannot replay, or a
       later ADR enables non-human approvers as ADR-0033 section 6 describes.
       The same shape of reasoning is recorded for the self-service password
       change in the 2026-10-04 entry above.
     - **Addendum 2026-10-19 (scope exception recorded by the maintainer, #6079).**
       The distinct-human requirement is enforced as reviewer username not equal
       to submitter username, and nothing stronger. One person who holds both a
       local and an SSO identity, or two SSO identities, is counted as two
       humans. This is not a four-eyes guarantee across identities. The check
       predates #6079 and is out of its scope; this entry does not claim that
       it compares human roots. Operator wording: `docs/user-manual/instructions.md`
       "Who can approve", Known limitation.
     - **Acceptance (addendum).** Acceptor: Dave Rae (maintainer). Date:
       2026-10-19. Ruling source: the maintainer ruling in the #6079 working
       session. As with the entry above, this is a working-session statement,
       not a signed decision. The acceptor is also the author of the commits
       that introduce this addendum, so independent review of this acceptance
       rests on the pull request review (expected, not enforced by tooling),
       not on a second approver.
       Compensating controls an operator can apply today, none enforced by
       Yuzu: narrowing the identity sources in use (for example
       `--auth-mode=sso-only`, which still leaves a local break-glass account);
       a check of each approver and submitter account against the
       organisation's own HR mapping of accounts to people when the CC6.2
       access-review export is reviewed (the export names an account, not a
       person: for a user `display_name` equals `principal_id`, so the
       mapping must come from the organisation); and periodic sampling of
       reviewer and submitter pairs, which needs a join, because an
       `approval.approve` audit row carries the reviewer and the approval id
       but not the submitter: look the ticket up (`GET /api/v1/approvals/{id}`)
       and compare its `submitted_by` with the row's principal. The ticket
       list endpoint returns at most 100 tickets, so use the per-ticket lookup
       for a sample.
     - **Revisit 2027-01-18** is a re-confirmation date, not a deadline. It
       is the same date as the 2026-10-18 entry above, so one re-confirmation
       covers the pair. The maintainer confirmed it on 2026-10-19 (a
       working-session statement, not a signed decision). The entry is revisited
       earlier when the planned follow-up that resolves identities to a human
       root lands. No issue exists for that follow-up yet (update this line when
       it is filed). Until a revisit, the entry stands as accepted.
     - Design record: `docs/auth-architecture.md` "Approver assurance
       (maker-checker, #6061)"; operator description:
       `docs/user-manual/instructions.md` "Who can approve".

   - **2026-10-22 - API-parity ledger reconcile: owner rulings on 87 `planned`
     rows.** The ADR owner (Dave Rae) ruled on the disposition of rows that were
     still `planned` in `scripts/ci/api-parity/*.json`. One row of the 87,
     `get.api-procfetch-status`, was added by the author during governance
     review (it has the same shape as `get.api-chargen-status`) and was
     confirmed by the owner on 2026-10-22. Where the rulings are recorded: the admin-plane rulings in
     #6325, the retire ruling in #6326, and the NVD and UI-only rulings in
     this entry only (#4099 and #5955 are not amended). Like the earlier
     entries they are session statements, not signed decisions. Where #6325's
     body words the MCP exclusion more strongly ("#520 alone", "most are
     barred", create-user keeping #5357), this entry's narrower wording
     governs. Ledger-only: no route, tool or
     authorization behavior changes. The gate (`STRICT_EXCEPTION_PINS` in
     `scripts/ci/check-api-parity.py`) pins each new dated exception by
     capability id, issue and date; the pin is not itself a ruling and does not
     bind the reason text. This entry is the ruling the pins cite, and the
     frozen list of record is the pin table in that script at the commit that
     lands this entry.
     - **Legacy admin-plane rows: 34 time-boxed exceptions,
       `exception:#6325 revisit:2027-03-31`.** The rows are the MFA, OIDC, TLS
       certificate, plugin-signing, MCP enablement, enrollment-token and
       pending-agent, OTA update-setting, DEX alert-setting and create-user
       routes. Thirty of them are `/api/settings/*` routes covered by the 2026-09
       class entry above. **Four are
       `/fragments/settings/*` rows** (`get.fragments-settings-mfa`,
       `get.fragments-settings-tokens`, `get.fragments-settings-updates` and
       `get.fragments-settings-dex-alerts`). That entry says fragments "carry
       no migration date"; this ruling extends the carve-out to those four rows
       and gives them the same date, 2027-03-31. The date is a re-confirmation
       point, not a delivery commitment: the class entry calls 2027-Q1
       PO-adjustable. What is deferred is the REST v1 twin. No MCP twin is
       built for these rows; that is the position today because the routes
       are admin-gated (`require_admin` / `admin_fn_`) and, where the
       securable is one of the six #520 denies in `mcp_policy.hpp`, hard-denied
       at every MCP tier. It is not asserted here as a permanent per-route
       decision: each twin PR decides its MCP posture and, for a route on a
       securable that is not hard-denied, extends the deny set with a test (a
       v1 route on such a securable would otherwise become reachable by a
       supervised-tier token). `POST /api/settings/users` (create-user) is in
       this set; its password argument is the same kind of reason as the
       admin password reset in the 2026-10-04 entry (#5357 covers the reset,
       not create-user): a password must not travel in an approval ticket's
       persisted arguments. The 2026-09 class table's "settings-plane
       exception, 2027-Q1" target stands for these rows. It is superseded for
       the deployment-jobs and patches rows by the retire ruling below, for
       `/api/export/json-to-csv`, `/api/help/autocomplete` and
       `/api/help/palette` by the UI-only exceptions below (2026-11-30), and
       for `/api/nvd/*` by the NVD exceptions below (2027-03-31).
     - **NVD routes: 3 time-boxed exceptions,
       `exception:#4099 revisit:2027-03-31`.** `GET /api/nvd/status`,
       `POST /api/nvd/sync` and `POST /api/nvd/match` are grandfathered
       surface 2. Their disposition is the re-home to a use-case engine
       tracked by #4099 (Phase 7, not started); no twin is built for the
       legacy routes, and no row is added to the grandfather set.
     - **UI-only fragments: 10 temporary exceptions,
       `exception:#5955 revisit:2026-11-30`**, in addition to the 13 accepted
       on 2026-10-15 (this entry is the separate recorded ruling that entry
       requires): `get.api-chargen-status`, `get.api-procfetch-status`,
       `post.api-export-json-to-csv`, `get.api-help-autocomplete`,
       `get.api-help-palette`, `post.fragments-instructions-yaml-preview`,
       `get.fragments-results-filter-bar`,
       `get.fragments-dex-device-perf-result`,
       `get.fragments-dex-device-procperf-result` and
       `get.fragments-device-live`. The 2026-10-15 entry covered 13 read
       fragments; two of these ten are POST rows (`post.api-export-json-to-csv`,
       a stateless transform of caller-supplied JSON that reads no server data,
       and `post.fragments-instructions-yaml-preview`, HTML highlighting and validation messages for
       caller-supplied YAML), and this ruling accepts them on the same terms.
       The waiver's non-waiver of authentication, authorization, audit and
       confinement applies unchanged. #5955's title and body still count 13;
       the rows are the list of record.
     - **Retired rows: 9 marked `retire`; the routes stay live.** The four
       `/api/deployment-jobs` rows and the five `/api/patches` rows have no
       working feature behind them and get no twin. "Retire" here means no
       twin will be built and a named issue (#6326) owns removal; it does not
       mean the route is gone, and the gate does not check that. The routes
       keep answering, and are exercised by `scripts/e2e-api-test.sh`, until
       #6326 removes them, together with those tests, the body-cap route
       inventory and the user-manual pages, with a deprecation period to be
       decided there. The user-manual, capability-map and roadmap entries that
       advertised these as shipped were corrected in the same change.
     - **Corrections, not exceptions.** Eleven rows already had a REST v1 twin
       and an MCP tool on the same gate and flip from `planned` to `twinned`.
       Twenty rows (fourteen UI fragments and six `/api/*` routes) become
       `composed-of:` another ledger row. That is a
       correction of how the fragment is classified, not a claim that the
       composed capability is already twinned: eleven of the twenty compose
       over a row that is itself still `planned` (two of them also over a
       twinned row; the pressure stays on those base rows) and one over an
       excepted row (`post.api-settings-cert-upload` over
       `post.api-settings-cert-paste`). Composed rows count as
       untwinned. Six further rows were examined and held back for a follow-up
       change because the REST and MCP twins differ in gate or content
       (`get.api-inventory-tables`, `post.api-inventory-query`,
       `get.api-inventory-param-param`, `get.api-agents`,
       `get.fragments-network-overview`, `get.api-tags`). `get.api-agents`
       has since moved to a dated exception (the 2026-10-23 entry below), and was
       twinned on 2026-11-02 (the entry of that date, below).

   - **2026-10-23 - MCP twin completeness gates, and `list_agents` as a dated
     exception.** Two parts. First, `scripts/ci/check-api-parity.py` gains a
     gate-parity check (for a ledger row with both a REST v1 twin and an MCP
     tool, the securable, operation and gate kind must agree) and a
     test-existence tripwire (each registry tool's test file must name the tool
     and assert a schema and an audit row), and a Catch2 case checks that every
     registry tool is both a ledger `mcp_twin` and a `kExpectedTwins` row. Each
     check carries a size-pinned allowlist seeded from the tree as it stood. The
     pin is an exact count that goes down when an entry is fixed; it goes up
     only by a recorded owner ruling (see the 2026-10-31 gate-parity entry
     below), so "shrink-only" describes the intended direction, not a
     mechanical cap. The gate-parity table (`GATE_PARITY_KNOWN_MISMATCHES`) holds
     the six rows (seven since the 2026-10-31 entry below) whose REST and MCP gates still differ, or whose agreement
     the check cannot prove, after it learned two shapes (a REST handler that
     refuses a service-scoped token before its gate, and an MCP handler whose
     own fleet read confines), with a
     one-line reason each in the script; a second table
     (`GATE_PARITY_NO_GATE_ALLOWED`) holds routes whose gate the script cannot
     read. Both are meant to shrink: a fix removes its entry and lowers the pin, and
     adding an entry or raising a pin is a reviewed deferral that needs a
     reason, a tracking issue and a ruling recorded in this ADR. These are
     tripwires, not proofs: the check compares gate labels, not effect (REST
     reads the management-group axis, MCP the service-scope axis), a row whose
     `rest_v1_twin` or `mcp_twin` is null compares nothing, and the checks read
     source text, so the first gate call in a handler is taken as its gate (a call to a
     helper on the closed `_FIXED_PAIR_GATES` list, pinned by `_FIXED_PAIR_GATES_MAX`, is read
     as the gate the helper's body makes and as a further gate the twin must match by calling
     the same helper; its entries are `admit_approval_read`, owner ruling 2026-12-13, and
     `refuse_owner_request`, which refuses an owner-mode request through the same
     `Approval:Read` gate and never admits (on its own it does not count as a route's gate),
     owner ruling 2026-12-14, both #4654;
     raising the pin needs a ruling recorded here) and
     each further gate call must agree or be matched, one to one, by a gate call the MCP
     handler makes, and, for a row with a REST object twin whose MCP handler body can be
     derived, that handler's gate call for a pair other than the tool's declared
     pair is a finding of its own (three pinned entries carry that extra handler
     gate in their description; MCP-only tools and shared-branch handlers are not
     held to it). `MIN_REGISTRY_FILES` rises from 1 to 3, the number of
     `mcp_tools_*.cpp` registry files, and must equal that count; the
     test-existence tripwire also requires the test file to be registered in
     `tests/meson.build`, reads the `schema_violation(` call with string literals
     blanked, and does not count a negative audit assertion. Second, `get.api-agents` becomes
     `exception:#4041 revisit:2027-01-31`: MCP `list_agents` is unconfined (a
     known gap, the World A gap tracked by #4041, not a design choice) while
     `GET /api/v1/devices` is confined through `require_fleet_read`, so it is
     not a twin until `list_agents` is confined. The legacy row
     `get.fragments-devices-list` recorded the same pair as `twinned`; it moves
     to the same exception so the ledger holds one answer for the pair
     (untwinned 214 to 215). The pins are `(4041, "2027-01-31")` for both rows in
     `STRICT_EXCEPTION_PINS`; like the 2026-10-22 API-parity ledger reconcile entry this is a session
     statement by the ADR owner, not a signed decision.

   - **2026-11-06 - DEX Scoring tab (`GET /fragments/dex/scoring`, `POST
     /api/settings/dex-scoring/{save,preview,reset}`, AP-3.12).** Four
     dashboard routes that edit the score policy, recorded because one
     behaviour of the tab has no headless twin.
     - **A UI over the REST pair.** `GET` reads, `save` writes (`PUT`),
       `preview` is `PUT ?dry_run=true` and `reset` is `DELETE`
       `/api/v1/dex/score-policy`. The tab calls the same write function
       (`apply_dex_score_policy`), gates writes on the REST grant
       `Infrastructure:Write` plus `GuaranteedState:Read` (Read is not
       view-only: every answer carries application names), gates viewing on
       `GuaranteedState:Read`, and writes the same audit rows, so it is a view
       over the API and not a second authority. Each route has a
       `planned:#6087` row in `scripts/ci/api-parity/dex.json` naming its REST
       twin; the rows flip to twinned when the twins land.
     - **The one capability with no headless twin: the tier-change diff.** The
       preview lists which of the top applications would change tier. A REST
       dry run answers only the validated document and revision, so the diff
       exists on the dashboard alone; it is computed by scoring the Apps model
       under the current and the proposed policy, not by a second scorer.
       This is a recorded exception to Decision 1, not a permanent one: the
       headless tier-change diff is to join the scope of the twins tracked as
       **#6087**; **revisit by 2027-01-31**.
     - **The exception relaxes no control.** The preview stores nothing and
       writes one `dex.score_policy.validate` row; every refusal, the
       fail-closed audit and the same-site gate are those of the REST routes.
     - Wire reference: `docs/user-manual/dex.md`, "Scoring"; audit rows:
       `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.
     - Note, 2026-11-09: the four ledger rows were flipped to `twinned` by the
       2026-11-09 entry. The tier-change diff did NOT join the twins and
       remains the open exception on #6087 (revisit by 2027-01-31).

   - **2026-11-02 - DEX score policy model parameters on the REST route (#6087).**
     REST-only, still no MCP twin: the `GET`, `PUT` and `DELETE
     /api/v1/dex/score-policy` contract widened (a version 2 document with a
     `model` block: per-device event cap, regression start and full-weight
     ratios, each also per application override, and the global interval
     confidence level; typed as `DexScorePolicyDocument` in `openapi_spec()`),
     while the #6087 twins have not landed, so the 2026-10-23 exception now
     covers a larger surface.
     - **Retired 2026-11-09.** The #6087 twins (`get_dex_score_policy`,
       `set_dex_score_policy`, `reset_dex_score_policy`) take the version 2
       document and the one write function, as this entry anticipated; the
       entry below records their posture. The text that follows is kept as the
       record of the interval.
     - **No MCP twin - tracked follow-up, not a permanent exception.** Tracked
       as **#6087**; **revisit by 2027-01-31**. When the twins land they take
       the same document shape and the one write function
       (`apply_dex_score_policy`), so there is no second validator; both this entry
       and the 2026-10-23 one retire when the #6087 twins merge, and both are
       then amended. No ledger row is added for the REST routes, as for the
       2026-10-23 entry: the parity ledger admits an `exception:` row for a
       `/api/v1` route but does not require one. The four dashboard routes
       over them carry ledger rows (`planned:#6087` under the 2026-11-06 entry,
       flipped to `twinned` by the 2026-11-09 entry).
     - **The exception relaxes no control.** Same gates, `If-Match`, audit-first
       and fail-closed audit, A4 envelope, and discovery in `openapi_spec()` and
       `/api/v1/discover/routes`; the new parameters are validated by the same
       validator the reader uses. The MCP-token posture of these routes is
       carried on #6087; this entry does not fence MCP tokens.
     - **What an MCP-only caller can and cannot reach today.** `list_dex_apps`
       returns the read-only Apps tiers projection, with no model parameters;
       the OpenAPI document is readable as the `yuzu://openapi` resource; and
       the generic runtime-config write refuses `dex_score_policy`.
     - Wire reference: `docs/user-manual/rest-api.md`, "GET / PUT / DELETE
       /api/v1/dex/score-policy"; the version 2 rolling-upgrade rule is in
       `docs/user-manual/upgrading.md`; audit rows:
       `docs/user-manual/audit-log.md` (unchanged by this entry).
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-10-23 - DEX customer score policy (`GET`, `PUT` and `DELETE
     /api/v1/dex/score-policy`, #6086).** REST-only, no MCP twin: a "no" on
     Decision 1's both-surfaces requirement, recorded rather than fixed in the
     same change because the REST routes and the one write function behind
     them ship first and the MCP twins follow over that function.
     - **Retired 2026-11-09.** The three twins landed under #6087 (see the
       2026-11-09 entry); this exception no longer stands. The text that
       follows is kept as the record of the interval.
     - **No MCP twin - tracked follow-up, not a permanent exception.** The
       three twins are tracked as **#6087**; **revisit by 2027-01-31**. Until
       they land, this row stands as the open exception for these routes, and
       it retires when the twins merge (this entry is then amended to say so).
       No ledger row is added: the parity ledger admits an `exception:` row
       for a `/api/v1` route (check 1b, as for the password routes) but does
       not require one; this one is recorded here and tracked by #6087.
     - **The exception relaxes no control.** The routes are in
       `openapi_spec()` and `GET /api/v1/discover/routes` (A2/A3 hold for the
       REST half), errors from the route use the A4 envelope, `PUT` and
       `DELETE` need `Infrastructure:Write` and an `If-Match` precondition,
       are audit-first and fail closed on audit (`dex.score_policy.update`,
       `.reset`, `.validate`), and a service-scoped token is refused at the
       gate. The MCP-token posture of these routes is carried on #6087; this
       entry does not fence MCP tokens. The contract was widened on
       2026-11-02; see the entry above.
     - Wire reference: `docs/user-manual/rest-api.md`, "GET / PUT / DELETE
       /api/v1/dex/score-policy"; audit rows: `docs/user-manual/audit-log.md`.

   - **2026-10-22 - the OpenAPI group guides (`?guides=true`) have no MCP path.**
     A "no" on Decision 1's both-surfaces requirement for one query-parameter
     form. `GET /api/v1/openapi.json?guides=true` returns the OpenAPI document
     with the per-group guide text (`x-yuzu-guide` on the top-level `tags`),
     and the dashboard `/swagger` page loads that form. The MCP resource
     `yuzu://openapi` and the discover tools serve only the default form,
     which leaves the guides out, and no MCP tool or resource takes a
     `guides` argument.
     - **Reason.** The guides are prose written for people reading the
       reference page, and the guide text would make the document larger for
       every reader of the MCP resource. The default document does not carry
       everything the guides carry. Counted by parsing the document when this
       entry was written (it then had 259 operations), 40 operations have no
       description, and 73 operations in all have descriptions that name no
       securable permission. The permission and
       audit prose in each guide's access block is present only in the
       `guides=true` form.
     - **Scope.** The exception covers the guide text only. The operations,
       parameters, schemas and `operationId` values are identical on both
       surfaces, and the `/swagger` page adds no capability beyond what the
       REST document describes. The page and the `guides` parameter take the
       same `Infrastructure:Read` gate as the MCP resource.
     - **Not visible to the parity check.** `scripts/ci/check-api-parity.py`
       reads routes and tool names, so it cannot see a query-parameter variant
       or the `/swagger` page. This entry is the record that the gap is
       deliberate.
     - **Acceptance.** Accepted by the ADR owner (Dave Rae) on 2026-10-23, as
       a session statement like the entries above and not a signed decision.
       Revisit by 2026-12-19, eight weeks from 2026-10-24, when the ADR owner
       set the date (a session statement; acceptance was a day earlier).
       Issue #6359 carries the conditions for revisiting it: an agentic
       worker shown to need guide text the default document lacks, or the
       first release that ships the `/swagger` page. The date is not
       machine-checked.
   - **2026-10-24 - `get_me` as the MCP twin of `GET /api/v1/me`, and one
     `GATE_PARITY_NO_GATE_ALLOWED` entry. Confirmed 2026-10-24 by the ADR owner,
     as written.** Three parts.
     First, `get.api-me` flips from `planned:#2146` to `twinned` (untwinned 215
     to 214, generic `planned:#2146` 86 to 85; these are the figures at the time
     of this ruling, and the runtime configuration twins that merged later moved
     them, so the live pins are the ones in
     `scripts/ci/check-api-parity.py`). Second, the gate-parity check
     reads `GET /api/v1/me` as a route with no gate call it can read: the
     handler calls `auth_fn` alone, because the route is session-only
     self-description with no per-resource authority, so there is nothing to
     gate on. The tool's `Infrastructure:Read` row drives MCP tier
     classification only. Reason: adding an artificial REST gate would invent
     an authority the route does not have. The legacy `GET /api/me` was already
     reviewed as a document-only disposition (it returns only the caller's own
     identity metadata; `service-scope-flip-route-inventory-2026-08.md`, the
     "Document-only dispositions" table); `GET /api/v1/me` shares the same
     builder (`me_response.hpp`) but the inventory does not list it. One entry,
     `("GET", "/api/v1/me", "get_me")`, is added to
     `GATE_PARITY_NO_GATE_ALLOWED` and `GATE_PARITY_NO_GATE_MAX` rises from 12
     to 13. Third, the one asymmetry this leaves: REST lets a service-scoped
     token describe itself, while `get_me` has service-scope class `denied` and
     refuses it. That is the conservative default for a new tool, and it is a
     documented difference rather than a defect; a self-only service-scope
     policy that would let both transports agree is the follow-up, recorded as
     `exception:#6432 revisit:2026-11-30` (revisit date confirmed by the owner;
     issue filed as #6432). Scope of the twin: `rbac_enabled` is the server's
     cached view of the RBAC switch and does not report the degraded state in
     which enforcement fails closed; that bit is owned by #6033, not by this twin.
     The owner gave the confirmation in the authoring session and this entry
     records it; like the entries above it is not a separately signed
     decision.

    - **2026-10-28 - mixed-version admission during a rolling upgrade (scope
      exception recorded by the maintainer, #6079; the change now ships as the
      hard cutover of the 2026-10-28 entry below, a DRAFT pending the maintainer's
      approval, which has no rolling window).** The approver gate
      (`require_enrolled_fresh_mfa`) runs on each server replica and no
      minimum-version check exists. While a rolling upgrade is in progress, or
      after a replica is rolled back, a replica that predates the gate can admit
      an approve or reject decision the upgraded gate would refuse. Those rows
      lack the `approver_assurance:enrolled_fresh_mfa` marker. The upgraded
      build does not relax its own gate; the exception covers only the window in
      which the control is not yet in force on every replica. Running more than
      one server replica is unsupported today (the safe-to-scale gate in
      `docs/ha-delivery-matrix.md`), so the entry covers the rolling-upgrade
      case and is not a statement that multi-replica operation is supported.
      Operator wording: `docs/user-manual/upgrading.md` "Mixed-version
      admission" (that section no longer exists: the hard cutover below has
      no rolling window, and the marker query it cites was removed with it).
     - **Conditions of this exception.** The upgrade is controlled: the
       operator records each replica's upgrade timestamp (UTC) in the change
       ticket (SOC 2 CC8.1) as the roll happens, because the audit row does not
       name the replica, and keeps the load balancer log for the window. The
       marker query in `upgrading.md` lists the decisions in the window that
       carry no marker (this Condition is superseded: the marker query was
       removed from `upgrading.md` with the cutover entry below, and no
       rolling window exists to query). Those controls are customer-operated:
       Yuzu neither enforces nor evidences them.
     - **Acceptance.** Acceptor: Dave Rae (maintainer). Date: 2026-10-28. Ruling
       source: the maintainer's answer during the #6079 PR 1 governance working
       session, given after the governance ledger raised this as finding UP-9.
       As with the entries above, this is a working-session statement, not a
       signed decision. The acceptor is also the author of the commits that
       introduce this entry, so independent review of this acceptance rests on
       the pull request review (expected, not enforced by tooling), not on a
       second approver. This entry replaces the earlier statements in
       `upgrading.md` and `docs/enterprise-readiness-soc2-first-customer.md`
       that cited an acceptance dated 2026-10-19: no repository record of an
       acceptance of this exposure existed on that date. The 2026-10-19 addendum
       above concerns distinct humans only.
     - **Revisit** when a minimum-version admission check exists, or when
       multi-replica operation leaves the unsupported state in the safe-to-scale
       gate, whichever comes first. No calendar date is set.
   - **2026-10-28 - the Echo rename retires every TAR-named surface with no
     deprecation window.** `docs/api-versioning-policy.md` treats an endpoint or
     tool rename as a Breaking change that keeps the old name for a window; this
     rename retires the old names outside that cycle, by the owner's ruling at the
     rename's planning (2026-10-28): a hard cut, no aliases. Scope: the REST
     routes `/api/v1/tar/...` and `/api/dashboard/tar-*`, the MCP tools
     `*_tar_*`, the metrics `yuzu_tar_*`, the audit actions `tar.*` (no longer
     written; old rows keep their spelling and the `echo.*` filters match both),
     the instruction ids `crossplatform.tar.*`, the result-set matcher kind
     `tar_rows_ge` and the agent plugin name `tar`. Replacement names substitute
     `echo` for `tar` (`/api/v1/echo/...`, `*_echo_*`, `yuzu_echo_*`, `echo.*`,
     `crossplatform.echo.*`, `echo_rows_ge`, plugin `echo`). The only
     compatibility retained at the time was an upgrade-window plugin-name shim
     (the server accepted an agent that still reported `tar` and wrote that name
     on the wire to it); it has since been removed. Rationale: the feature is renamed
     outright, so a retained alias would keep the old name alive in every
     surface; the migration guide (`docs/user-manual/upgrading.md`) lists the
     old and new names. The ledger records the retirement because the policy
     requires it.
   - **2026-11-10 - the Echo retention-paused row count is renamed from
     `live_rows` to `hourly_rows` with no deprecation window.**
     `docs/api-versioning-policy.md` treats a response-field rename as a Breaking
     change that keeps the old name for a window; this rename retires `live_rows`
     outside that cycle, by the owner's ruling of 2026-11-10: a hard cut, no
     alias, the same ruling as the 2026-10-28 Echo rename above. Scope: the
     `rows[].live_rows` field of `GET /api/v1/echo/retention-paused` and of the MCP
     tool `list_echo_retention_paused` (one shared builder), their OpenAPI and MCP
     output schemas. The replacement is `hourly_rows`, the count of rows in the
     source's hourly roll-up tier. Rationale: Echo keeps roll-up tiers only, so
     the old name now describes a table that does not exist, and a retained
     alias would keep it alive; this ships as a fresh deployment, so no existing
     client is carried across. The migration guide
     (`docs/user-manual/upgrading.md`) names the change. No calendar revisit.
   - **2026-10-31 - gate parity (check 6) pins one more known mismatch for
     `POST /api/v1/commands` and `execute_instruction`.** Owner ruling: the
     gate-parity table `GATE_PARITY_KNOWN_MISMATCHES` gains the entry
     `("POST", "/api/v1/commands", "execute_instruction")` and its pin
     `GATE_PARITY_KNOWN_MISMATCHES_MAX` is raised from 6 to 7 (the script pins the
     count: the table size must equal it, so the pin is an exact value, not a
     shrink-only cap; it goes down when an entry is fixed and up only by a ruling
     like this one). The REST route is read
     as `plain:Execution:Execute` and the tool's declared pair as
     `confined:Execution:Execute`, so the lexical comparison cannot agree. Both
     surfaces call the same `require_permission(Execution, Execute)`, whose
     service-scoped branch answers 403 because `kServiceScopeGlobalSafe` is
     empty, so a service-scoped caller is refused on both. The MCP `confined`
     label is the C8 `ServiceScopeClass`, and is not a claim that the tool is
     usable by a service-scoped caller. The entry is a deferral, not a proof of
     agreement: the check compares labels and cannot see this. It is removed,
     and the pin lowered, when the comparison can read the two gates as the same
     kind. Tracking: programme #2146. This is the ruling the 2026-10-23 entry
     above requires before a pin is raised. The ruling is recorded in the
     governance ledger fragment
     `governance.d/2146-batch-b-dispatch-core.DbkUcG.jsonl`, adjudicated by the
     repository owner.
   - **2026-10-31 - `cancel_execution` at the supervised MCP tier is exempt from
     the approval ticket.** Owner ruling. Originally given 2026-10-30 as a
     "risk-reducing STOP"; re-confirmed by the owner 2026-10-31 after that premise
     was corrected: `cancel_execution` marks the tracker row cancelled and sends
     nothing to any device (step-up class `kCancelsRecord`), so it does not stop
     anything running on a device. The exemption is the closed list
     `kApprovalExemptTools` in `server/core/src/mcp_policy.hpp`, read through
     `requires_approval_for_tool()` by the generic C8 gate. Asymmetry: MCP is
     looser than REST for this one tool. The REST mirror
     (`POST /api/v1/executions/{id}/cancel`) is still gated, and gate-parity
     check 6 compares labels and cannot see approval tiers, so it does not
     flag it. Residual: a supervised credential holding no ticket can irreversibly
     mark another record cancelled while that execution's devices may still be
     running it; the `attempted` row written before the effect and the `success`
     row after it are the mitigation. Adding a name to `kApprovalExemptTools` is
     a security decision, recorded where the tool is classified, never a
     convenience. The owner ruling is recorded in the governance ledger fragment
     `governance.d/2146-batch-b-dispatch-core.DbkUcG.jsonl`, adjudicated by the
     repository owner.
   - **2026-10-30 - `Workflow:Execute` is approval-gated at the supervised MCP
     tier.** Owner ruling 2026-10-30; the rule was cut out of this change with the
     workflow twin on 2026-10-31, then ruled back into it on 2026-11-03 so the gap
     closes without waiting for the twin. A workflow fans several steps out to the fleet in one
     call with no per-step human look, so a supervised token needs an approval
     ticket for it, like every other fleet execution at that tier. The rule is one
     line in `requires_approval()` (`server/core/src/mcp_policy.hpp`), mirrored by
     `AuthRoutes::require_permission` on every non-MCP transport, so
     `POST /api/workflows/{id}/execute` refuses a supervised token with `403`.
     Before it, a supervised token ran a workflow with no ticket. Residual: no MCP
     tool maps to the pair yet (the `execute_workflow` tool is a separate change),
     so until it ships a supervised token has no ticket path to run a workflow;
     that availability loss is accepted in exchange for closing the gap. The owner
     ruling is recorded in the governance ledger fragment
     `governance.d/2146-batch-b-dispatch-core.DbkUcG.jsonl`, adjudicated by the
     repository owner.
   - **2026-11-03 - `GET /api/v1/rbac/enforcement` and `get_rbac_enforcement`:
     the machine twins of the enforcement fragment, session-only, and one
     `GATE_PARITY_NO_GATE_ALLOWED` entry (#6033). Ruled by the ADR owner in the
     authoring session; like the entries above it is a session statement, not a
     signed decision.** Four parts.
     First, `get.fragments-access-enforcement` flips from `twinned-rest-only`
     to `twinned` (untwinned 206 to 205, counting the #4041 and twin batch B steps already in the baseline; the live pin is in
     `scripts/ci/check-api-parity.py`). Both twins return
     `{enabled, unconfirmed, administrator}` (the MCP tool adds
     `audit_persisted`): `enabled` and `unconfirmed` are this replica's cached
     enforcement view and whether it could be re-confirmed, and
     `administrator` (`may`, `may_not`, `unconfirmed`) is the advisory
     administration hint on the caller's own surface, decided from durable
     grant rows or the local account role (the cached view only selects which
     applies); it is neither forced nor hidden when the view is unconfirmed.
     While the cached value is a stale off (`enabled:false` with
     `unconfirmed:true`), an account with no Administrator grant row reads
     `administrator:"unconfirmed"`, because the predicate cannot tell a missing
     grant from a stale view. While it is a stale on (`enabled:true` with
     `unconfirmed:true`), the same account reads `administrator:"may_not"`,
     because enforcement is on and a missing grant row is a confirmed absence.
     Second, the REST route is
     session-only: it calls `auth_fn`, refuses a service-scoped token, and
     holds no `perm_fn` gate. The ground is parity with its HTML fragment and
     with `GET /api/v1/me`, both session-only; a
     `perm_fn(Infrastructure, Read)` gate would make the machine twin stricter
     than the fragment and invent an authority the route does not have. The
     RBAC store is the data the route reads, not its gate. The gate-parity check
     therefore reads it as a route with no gate call it can read, and one
     entry, `("GET", "/api/v1/rbac/enforcement", "get_rbac_enforcement")`, is
     added to `GATE_PARITY_NO_GATE_ALLOWED` (`GATE_PARITY_NO_GATE_MAX` rises
     from 13 to 14). The tool's `Infrastructure:Read` row drives MCP tier
     classification and the default-denied service-scope class only; it is
     never classified under `kServiceScopeGlobalSafe`. Third, the rejected
     alternative: gating the route on `perm_fn(Infrastructure, Read)`. It was
     rejected for the reason above. Fourth, the residuals, stated plainly:
     (a) REST and MCP differ for an MCP-tier token. On REST it gets a 200 with
     `administrator:"may_not"` (the predicate denies it structurally on the REST
     surface), meaning "this credential cannot administer RBAC through REST";
     on MCP the tier ladder governs it, and a readonly-tier administrator reads
     `may` and is still refused by `set_rbac_enforcement`.
     (b) The view is cached per replica: a replica that never observed an enable
     can read `enabled:false, unconfirmed:false` while another replica
     enforces, bounded by the stale-serve window (#2703).
     (c) The REST route is not RBAC-gated, the same class as `GET /api/v1/me`
     and `POST /api/v1/rbac/check`. #6432 tracks only the `get_me`
     service-scope asymmetry over MCP (`exception:#6432 revisit:2026-11-30`);
     it does not cover retiring the two session-only `NO_GATE` entries (this
     route and `GET /api/v1/me`). That retire-or-make-permanent decision is
     tracked by #6984 (revisit 2026-11-30), which relates to #6432.
     (d) "Audit every read" means every read on a deployment with a wired audit
     sink: REST fails closed on an audit-write failure (503 with
     `Sec-Audit-Failed`, body never sent), MCP reports `audit_persisted:false`,
     and an empty audit callback is audit-off. The null or closed RBAC store 503
     and a bare 401 write no audit row, matching the PUT and the fragment.

  - **2026-10-28 (ruling of 2026-10-24) - MFA factor binding ships as a hard
    cutover (#6079 PR 2).**
    **STATUS: DRAFT, not accepted until the maintainer approves it.**
    The factor-generation binding (`auth` schema v3, `session_store` schema v3)
    is introduced with no upgrade path and no supported carry-over of an earlier
    build's database: an enrolled account that reads factor generation `0` (a tampered row, or
    a database an earlier build wrote) is refused by every gate that compares a
    proof with the factor. This entry supersedes the operator wording and the
    marker-query Condition of the 2026-10-28 mixed-version entry above, which
    described a rolling-upgrade window; this build has no such window, and mixed-version operation is
    unsupported. Operator wording: `docs/user-manual/upgrading.md`, the MFA
    cutover section. The maintainer's recorded ruling of 2026-10-24 covers one
    thing only: shipping #6079 as a hard cutover with no upgrade path. It does
    NOT cover the residual exposures listed below (enrolled operators refused
    until a host-shell reset, the password-only dip, the sso-only break-glass
    trap, no minimum-version check). The deployment contract of the Forensics
    tier (fresh database only, no upgrade path, recovery by rolling forward or by
    restoring this build's own backups into a fresh deployment) applies to this
    change unchanged, and `upgrading.md` documents no carry-over procedure.
    - **Conditions of this exception (proposed).** There is no upgrade path and
      no rollback of the migrations; recovery is rolling forward on this build or
      restoring this build's own backups into a fresh deployment. An enrolled
      operator who reads generation `0` is refused `503`
      (`mfa_proof_unavailable`) until `yuzu-server --mfa-reset <user>` has been
      run for them from a host shell, which needs the Postgres DSN and the keys
      directory, so an affected operator cannot recover alone. The refusal
      applies to the step-up routes as follows: the 41 ordinary rows (approve
      and reject among them) refuse only while `--mfa-step-up-window-secs` is
      above 0, whereas approve and reject, the 2 factor-credential routes and
      the 3 JIT-elevation routes refuse regardless of the window. An operator
      can reconcile the `mfa.reset.breakglass` rows against the
      `mfa.enroll.verified` rows per operator. These controls are
      customer-operated: Yuzu neither enforces nor evidences them. No MCP tool may twin
      `/api/settings/mfa/recovery-codes` or `/api/settings/mfa/disable` until
      the MCP step-up table gains a local-session-only class; the build refuses
      such a twin (`step_up_mcp_policy.hpp`: a twin of those rows cannot be
      declared `kExempt`, cannot join the second list because that list
      requires a `kRequired` REST twin, and a new baseline `kPendingRuling` row
      exceeds `kMcpPendingBaselineMax`, which equals the frozen baseline and
      only goes down).
    - **Acceptance.** Acceptor: Dave Rae (maintainer). Ruling date:
      2026-10-24; entry authored 2026-10-28. Ruling source: the maintainer's
      ruling in the #6079 working session that the change ships as a hard
      cutover. The ruling is accepted for that scope only. Acceptance of the
      Conditions and the Residual exposure is NOT YET GIVEN: they are put
      forward by this draft. In a later working session (2026-11-10) the
      maintainer ruled that this change documents no carry-over or restore
      procedure for an earlier build's database. As with the entries above,
      the rulings are working-session statements, not signed decisions. The acceptor is also
      the committer of the change that introduces this entry, so independent
      review of this acceptance rests on the pull request review (expected, not
      enforced by tooling), not on a second approver.
    - **Residual exposure (proposed for acceptance).** The first three
      exposures below arise for an account that reads generation `0` (a
      tampered row, or a database outside the supported fresh-database
      population) or after a break-glass clear of a supported deployment; they
      are put forward because the executable does not prevent them. Until each
      such operator is reset, approvals and JIT elevation are unavailable to
      that operator (an availability cost, not a bypass). A reset account is
      password-only until it enrols again under `--mfa-enforcement=optional`,
      so MFA coverage drops for the window. Under `--auth-mode=sso-only` the
      break-glass account cannot be reset without a time-boxed restart under
      `--auth-mode=standard`. No minimum-version check exists, so nothing stops
      an earlier binary being pointed at a migrated database; such a binary
      does not run the new gate.
      The generation is a fresh random positive value assigned by the trigger
      on every change of `mfa_enrolled_at`, not a counter, so a restore of the
      `auth` schema over a newer session store cannot make a later
      re-enrolment land on a value a surviving stored proof carries: that
      restore-reuse exposure, which a counter would have had, is closed by the
      random token and is not among the residual exposures put forward here.
    - **Revisit** when an in-product re-enrolment path for a reset operator
      exists, or when a minimum-version admission check exists, whichever comes
      first, and in any case at the monthly review at the end of November 2026
      (by 2026-11-30).
   - **2026-11-02 - the `list_agents` exception (#4041) is resolved for every
     caller except a service-scoped token.** The 2026-10-23 entry above recorded
     `get.api-agents` and `get.fragments-devices-list` as `exception:#4041
     revisit:2027-01-31` because MCP `list_agents` did not go through
     `require_fleet_read`. Its handler now gates on `fleet_read_fn_` alone, with no
     separate `tier_allows` or `perm_fn` call of its own (the generic C8 tier check
     still runs first), and filters its rows to the caller's scope; an unwired gate
     or device seam fails closed. `get.fragments-devices-list` returns to `twinned`
     and `get.api-agents` moves to `twinned` for the first time (it was `planned`
     before the exception), both with `list_agents` as the MCP twin. The two
     `(4041, "2027-01-31")` pins leave `STRICT_EXCEPTION_PINS` and
     `BASELINE_UNTWINNED` falls from 212 to 210. The 2026-10-23 entry is left as
     written; this entry supersedes its second part.

     What changed for a caller, because the gap was over-denial and not a leak
     (ADR-0017): no caller that was already admitted loses a row. A global allow, an
     engine grant and, for non-engine callers, RBAC off (the default) still read
     every connected agent, unfiltered; this entry does not confine them. The change is an
     admission widening: with RBAC on, a caller whose `Infrastructure:Read` comes
     only through a management group, including one that also holds a global deny
     (the additive rule of ADR-0017's 2026-07-24 Update), was refused 403 and now
     gets that group's devices. An authorization-store failure moves from 403 to a
     retryable 503, and a denial now audits as `auth.fleet_read_required` rather
     than `auth.permission_required`. A scoped read carries `scope_basis:
     "authority_scoped"` in both channels, a status as on `list_hardware_ci`, so
     `content[0].text` is `{agents, scope_basis}` for such a caller and stays the
     bare array for everyone else; every caller that gets the object was refused
     before, so no existing text consumer changes shape. `devices_omitted` is not
     copied from REST, because a count of hidden devices is an existence oracle
     (ADR-0032 Decision 11, ADR-0033 section 10, ADR-0017 INV-3); REST still serves
     it, which #6257 tracks.

     `twinned` holds for every caller but one, the `get.api-me` shape (the
     2026-10-24 entry above): a service-scoped token is refused at C8 on MCP, where
     `list_agents` keeps its default `ServiceScopeClass::denied` row, while
     `GET /api/v1/devices` serves it the tagged subset. The divergence fails closed.
     Whether to reclassify the row as `confined` is open, because that is new
     authority for a separate change. The parity gate's check for this pair is
     lexical and does not prove the tool narrows; the unit tests do.

     Not part of this resolution, and still open: the per-guard drilldown
     `GET /fragments/guardian/guard/{id}/page`, which has no confinement and follows
     under #4041, the legacy `GET /api/compliance/{id}`, which has no confinement and
     no audit (#4333), and the other MCP reads on a bare global gate listed on #4041.
     So this entry does not establish that MCP list reads are scoped as a class; the
     tools marked Confined in `docs/user-manual/mcp.md` are. Removing the pins drops
     the 2027-01-31 revisit date from the ledger, and that date now lives on #4041.

   - **2026-11-04 - software normalisation curation (REST only; the MCP twin is
     a recorded exception).** The five
     `/api/v1/inventory/software/normalization/` routes (`GET status`, `GET queue`,
     `POST aliases`, `POST queue/{key}/reject`, `POST pack`) have no MCP tool.
     - **Retired 2026-11-17.** The five twins landed under SAM-29
       (`get_software_normalization_status`, `list_software_curation_queue`,
       `curate_software_alias`, `reject_software_curation`,
       `replace_software_normalization_pack`). Each calls the same function as its
       REST route (`software_curation_api.cpp`), under the same global
       `Inventory:Read` / `Inventory:Write` grant and the same audit-before-write
       rows. The step-up class of the three writes mirrors the REST rows, which are
       exempt pending an owner ruling. The paragraphs below are the record of the
       exception while it stood.
     - **No MCP twin - tracked follow-up, not a permanent exception.** Tracked
       as roadmap row **4.3-mcp** in the software estate roadmap (executed inside
       delivery row SAM-29, the MCP twins of rule import, catalogue identity and
       curation); **revisit by 2026-12-31**. The twin takes the same store methods
       and the same field validators (`valid_cpe_product`, `known_ecosystem`,
       `derive_curated_alias`), so there is no second validator. This entry
       retires when the twin merges. No issue exists for that follow-up yet
       (update this line when it is filed). No ledger row is added: the parity ledger
       admits an `exception:` row for a `/api/v1` route but does not require one.
     - **What an MCP-only caller can and cannot reach today.** The status, queue
       and curated aliases are not reachable over MCP; the OpenAPI document is
       readable as the `yuzu://openapi` resource.
     - **The exception relaxes no control.** Every route needs a global
       `Inventory:Read` (reads) or `Inventory:Write` (writes) grant, refuses a
       service-scoped token, audits each write BEFORE the store is touched and
       fails closed with `503` and `Sec-Audit-Failed`, and answers a degraded read
       with `503`, never an empty `200`. The A4 envelope and the OpenAPI entries
       hold for all five. Wire reference: `docs/user-manual/rest-api.md`,
       "Software normalisation curation".
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-11-05 - the `Workflow:Execute` residual of the 2026-10-30 entry is
     closed.** That entry accepted that no MCP tool mapped to the pair, so a
     supervised token had no ticket path to run a workflow. The MCP tool
     `execute_workflow` and its REST twin `POST /api/v1/workflows/{id}/execute` now
     exist, sharing one sequence in `server/core/src/workflow_execute.{hpp,cpp}`. A
     supervised token calls the tool, receives an approval ticket (`-32006`), and
     repeats the same call with the `approval_id` after an administrator approves;
     the ticket binds the workflow id, the agent ids and the ordered step effects.
     The tool requires an `idempotency_key` (the REST twin accepts an optional
     `Idempotency-Key` header), because the call is synchronous and a lost response
     must not become a second full send. The operator tier stays denied by
     `tier_allows()`, and the legacy `POST /api/workflows/{id}/execute` still refuses
     a supervised token with `403`. A run holds one HTTP worker, so it leases the
     shared held-open budget (`StreamBudget`, at most 2 per principal) and has a 60
     second deadline. The 2026-10-30 entry is left as written; this entry supersedes
     its residual sentence only.
     - **Known residuals of this change (recorded by the change author; ADR-owner
       acceptance pending, except the confined-reader visibility consequence of the
       stored agent id cap in residual 13, which the owner accepted on 2026-11-06).**
       Each was checked against the code at the commit that wrote this paragraph.
       The per-step credential check no longer carries the token-cache lag it once did (it
       reads the token and engine rows from Postgres, see residual 3); #4766 (token
       revocation and expiry without the durable-generation discipline sessions have) stays
       open for the other callers of the token cache and for expiry on the replica's clock,
       and `AuthRoutes::revalidate_stream` cites #2447, the separate stream grace-clock
       point. No issue is filed for the rest yet (file each and update its line with the
       number). The date is the latest the residual is re-read, not a promise it is fixed
       by then.
       1. *Write-ahead command id (revisit by 2026-12-15).* A step's command id is
          stored after the send, by a write that can be dropped, so a step recorded
          `pending` or `skipped` may still have been sent. The docs tell the reader
          to check the audit and response stores. Closing it means recording the
          intended command id before the send.
       2. *Orphan runs (revisit by 2026-12-15).* Nothing sweeps a run left
          `running` (a crashed process, a final write that failed twice, an
          unconfirmed claim COMMIT); its idempotency key stays bound. The runbook is
          `docs/user-manual/server-admin.md` "A workflow run left `running`". A sweep
          must close the row and decide the key's fate on purpose.
       3. *Caller authority is a snapshot (revisit by 2026-12-15).* The run
          re-checks that the credential is live before each step but does not
          re-derive the `DispatchCaller` (D2b): an administrator elevation that
          expires, or a device-group narrowing, during the run is bounded only by the
          60 s deadline. The liveness check for an API-token caller (and an engine
          token's backing principal) reads the durable row at every step boundary, so a
          revoke committed by any replica is seen at the next boundary; the step already
          sent is not recalled, a cookie session is decided by the durable session
          generation (polled at most once per second while the session store answers; a
          replica whose poll is failing keeps trusting its cached sessions for up to
          30 s, then fails closed), and token expiry is judged on the replica's clock.
       4. *No per-surface ceiling (revisit by 2026-12-15).* The workflow run leases
          from the one shared budget, 2 per principal, so 64 principals can hold all
          128 default slots for up to 60 s and every new stream or run is refused
          meanwhile. The caps and the `yuzu_server_workflow_runs_in_flight` gauge are
          per server process. ADR-0034 Decision 3 prefers utilisation to per-surface
          counters; the gauge is a diagnostic share of that utilisation, and
          `YuzuHeldOpenUtilisationHigh` alerts on the total.
       5. *Zero-reach is final for the key (revisit by 2027-01-15).* A run that
          reaches no device (for example every target is quarantined) answers with
          no retry hint, and with a key the key is bound to that failed run, so
          running again after the cause clears needs a new key (on MCP, a new
          approval).
       6. *`foreach` (revisit by 2027-01-15).* A step expands over the previous
          step's result, which is the dispatch acknowledgement (command id, agents
          reached) and not device output, so it sends one item today.
       7. *Unkeyed calls (revisit by 2027-01-15).* The key is required only on MCP.
          The REST route takes it as an optional header and the legacy route takes
          none, so a lost response retried blind sends every step again; the cap and
          the 60 s bound still apply.
       8. *The legacy route has fewer controls (revisit by 2027-01-15).* No approval
          ticket or step-effect binding, no per-step credential re-check, no refusal
          of a workflow whose retry sleeps exceed 60 s, no `requested` audit row, and
          a run stopped at the deadline is recorded `result=success` with the stop in
          the detail only. It answers `202` `status: running` after such a stop.
       9. *Audit coverage (revisit by 2027-01-15).* A cap or drain refusal writes no
          audit row (the counter is its record). Each terminal idempotent replay
          writes one `success` row and replays are not capped, because they take no
          slot. An unwired audit sink fails closed on REST (503 `audit_unavailable`)
          but not on MCP, where the call proceeds and writes no row; on MCP, an
          unknown argument and a missing or empty `workflow_id` also write no row.
       10. *Stored attempt number (revisit by 2027-01-15).* The engine writes a
           step's `attempt` after a failed attempt only, so a step retried to
           success shows its last failed attempt's number.
       11. *Shutdown (revisit by 2026-12-15).* The drain waits at most 30 s for
           runs; a run still going then is stopped between attempts and closed
           `failed` (the caller is told `interrupted`), and a send already in flight
           is not interrupted. A run whose final write cannot be made before the
           process exits stays `running` (residual 2).
       12. *Unconfirmed claim COMMIT (revisit by 2026-12-15).* When a claim COMMIT
           fails and Postgres cannot say whether it committed, the call fails but a
           `running` row for a run that was never dispatched may exist, with its key
           bound (and, on MCP, its ticket spent), until residual 2's runbook or a
           sweep clears it.
       13. *Run records are kept without limit (revisit by 2027-01-15).* No prune
           exists for `workflow_executions` (see `docs/clock-guarded-retention.md`),
           so the account name, the key and the agent list (the distinct ids, at most
           1,000 of them and at most 131,072 bytes of JSON text per run, each id at most
           256 bytes: a list that does not fit stores the ids that fit and a marker with
           the count of distinct ids and a digest, `stored_agent_ids_json`) stay for the
           life of the database, and a deleted-and-recreated username inherits the old
           account's keys. The table now has a size gauge
           (`yuzu_server_workflow_executions_rows`, `_bytes`) and a growth alert
           (`YuzuWorkflowExecutionsTableLarge`, above 100,000 rows for 30 minutes); the
           rows are still never pruned.

           *Owner-accepted: confined-reader visibility (owner decision 2026-11-06,
           "accept and record").* For a run naming more than 1,000 distinct agent ids
           (or whose ids exceed the 131,072-byte stored budget), a CONFINED reader's
           scoped visibility of the run depends on the stored ids. The ids in the
           creator's own dispatch scope (`Execution:Execute` visibility) are stored first,
           then the rest in the order named. The creator keeps seeing its run exactly
           while at least one stored id lies in the scope its reads are checked against
           (`Workflow:Read`). That is guaranteed when the run names at least one device
           inside its `Execution:Execute` scope and that scope lies WITHIN its
           `Workflow:Read` scope: the first stored id is then inside both. Overlap is not
           enough. When the `Execution:Execute` scope reaches devices the `Workflow:Read`
           scope does not, the creator can lose sight of its own run: a global
           `Execution:Execute` grant with a group-scoped `Workflow:Read` makes every
           named id "first", so the ids are stored in request order, and the creator
           loses the run when none of its group's devices is among those stored (the two
           scopes overlap here, and the run is still lost). Starting a run
           needs a global `Workflow:Execute`, which of the seeded roles only
           `Administrator` holds, so a confined creator is a custom role with that grant
           plus a scoped one (for example an `Operator` assignment on a group). Another confined reader whose devices fall past the cap
           does not see the run in its scoped list or detail reads. Unconfined readers
           and the audit log still see it, and the check fails closed (a malformed or
           empty column is invisible to a confined reader). The trigger is distinct ids
           beyond the cap: duplicates do not consume it, and an id that names no device
           does; an id over 256 bytes or holding a NUL byte is counted in the total and
           never stored, so it consumes nothing. The run is still dispatched to every id
           it named.
       14. *Dedupe memory on the legacy execute route (revisit by 2027-01-15).*
           `stored_agent_ids_json` holds a set of the distinct ids while it works. The
           legacy `POST /api/workflows/{id}/execute` checks no id count, so a request
           near its 16 MiB body cap (the reachable ceiling is about 2.5 million distinct
           ids of at most 4 bytes) costs about 154 MiB of transient memory in that set
           and the distinct list (the set is freed before the digest is built, the list
           when the helper returns). The digest's JSON copy of the list, which already
           existed, coexists with the list, so the helper's peak is about 250 MiB
           (measured on a release build with glibc: 247 MiB above the input list at
           2,510,443 distinct ids of 1 to 4 bytes; a list of duplicates peaks at 33 MiB
           or less). The handler's own parse of the body peaks higher before the helper
           runs (about 290 MiB for that list and about 450 MiB for 4.19 million one-byte
           duplicates, measured on a copy of the parse lines). The v1 route and MCP are capped at 10,000 ids and
           are not affected. The body cap bounds it; an id-count cap on the legacy route
           would remove it.
       15. *Pool brownout wait at a step boundary (revisit by 2026-12-15).* The credential
           check reads the token and engine rows from the primary, and (unlike the
           held-open stream's cached read) is not covered by the engine liveness cache's
           failure backoff. The wait depends on how the database fails (measured, a test
           harness calling the production store functions). When every pooled connection
           is in use, a read waits at most 0.5 s (the pool's saturated fast-fail), so one
           boundary is about 4 s (up to three reads per attempt, two attempts, 1 s
           between). When the database accepts connections but never answers and no
           connection is idle, the first read of each attempt waits the 10 s connect
           timeout and the rest of that attempt fails fast, so one boundary is about 21 s.
           A read on a connection already leased to a database that stopped answering
           while its host still acknowledges packets (a paused or frozen server) did not
           return within 150 s in the test: no pool timeout bounds it, and the 60 s run
           deadline is tested only between attempts, so such a run is not stopped at
           60 s. The run still fails closed whenever a read returns
           (`credential_indeterminate`), and is capped at 2 per principal. A packet-drop
           failure (no acknowledgement) was not measured; the 10 s TCP user timeout
           should end it (inferred).

   - **2026-11-05 - per-group software collection settings (REST only; the MCP
     twin is a recorded exception).** The four routes
     `GET /api/v1/inventory/software/collection-settings`,
     `GET`/`PUT /api/v1/inventory/software/collection-settings/{group_id}` and
     `GET /api/v1/inventory/software/hosts/{agent_id}/collection-settings` have
     no MCP tool.
     - **Retired 2026-11-16.** The four twins landed under SAM-35
       (`list_software_collection_settings`, `get_software_collection_settings`,
       `set_software_collection_settings`, `get_software_host_collection_settings`),
       together with the five twins of the installed-software v3 reads
       (`list_software_hosts`, `get_software_host`, `list_software_changes`,
       `get_software_summary`, `get_software_plugin_health`). Each calls the same
       function as its REST route. The paragraphs below are the record of the
       exception while it stood.
     - **No MCP twin - tracked follow-up, not a permanent exception.** Tracked
       as roadmap row **3.7a-mcp** in the software estate roadmap; **revisit by
       2026-12-31**. The MCP twin and the dashboard Collection tab (roadmap row
       **3.7c**) are separate rows, each its own change. The twin takes the same
       store and the same pure validator and resolver
       (`collection_settings_resolve.hpp`), so there is no second validator. This
       entry retires when the twin merges. No parity-ledger row is added: v1
       routes are held to the OpenAPI check (`docs/api-parity-ledger.md`).
     - **What an MCP-only caller can and cannot reach.** The documents and the
       per-device effective settings are not reachable over MCP; the OpenAPI
       document is readable as the `yuzu://openapi` resource.
     - **The exception relaxes no control.** Settings are managed by fleet
       administrators: writes need the global `ManagementGroup:Write` grant
       (the administrator role while RBAC enforcement is off, the default),
       checked again immediately ahead of the write; reads take the same
       `ManagementGroup:Read` gate as the other management-group routes,
       which admits any signed-in session while RBAC enforcement is off; the
       device route needs `Inventory:Read` scoped to the device. This build
       has no group-scoped delegation. Each write is audited with a
       `requested` row stored ahead of the write (an audit row that cannot be
       stored is a `503` and nothing is written) and an outcome row. A degraded
       store read answers `503`, never an empty `200`; an RBAC read that cannot
       be completed is a `503` on the per-group read and the write, and the
       shared deny-on-degrade `403` on the list and the device route. The A4 envelope and the OpenAPI
       entries hold for all four. Wire reference: `docs/user-manual/rest-api.md`,
       "Software collection settings".
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-16 - imported software lifecycle rules (REST only; the MCP twin
     and the page are separate follow-up changes).** The three routes
     `POST`, `GET` and `DELETE /api/v1/inventory/software/lifecycle/rules` have
     no MCP tool and no dashboard page.
     - **MCP twin retired 2026-11-17; the page remains open.** The three twins
       landed under SAM-29 (`list_software_lifecycle_rules`,
       `import_software_lifecycle_rules`, `delete_software_lifecycle_rules`). Each
       calls the same function as its REST route (`software_lifecycle_api.cpp`),
       under the same global `Inventory` grant, the same limits and the same
       `requested` and outcome audit rows; the step-up class of the two writes
       mirrors the REST rows (exempt pending an owner ruling). The catalogue
       identity and `package_id` half of the lifecycle surface is held with #8357
       and is not built; roadmap row SAM.9-mcp stays open for it. Over MCP the
       whole JSON-RPC request is capped at 4 MiB before routing, so an import file
       whose JSON-escaped form plus the envelope passes that cap is refused by the
       transport where REST accepts up to 4 MiB of raw body. The paragraphs below
       are the record of the exception while it stood.
     - **No MCP twin and no page - tracked follow-ups, not permanent
       exceptions.** Tracked as roadmap row **SAM.7** (rule import) in the
       software estate roadmap and as issue #8009; **revisit by 2026-12-31**. The MCP twin and the
       page are each their own change. The twin takes the same store and the
       same pure parsers (`software_lifecycle_import.hpp`), so there is no
       second validator. This entry retires when both merge. No parity-ledger
       row is added: v1 routes are held to the OpenAPI check
       (`docs/api-parity-ledger.md`).
     - **What an MCP-only caller can and cannot reach.** The imported, shipped
       and external rule lists and the import and removal are not reachable
       over MCP; the OpenAPI document is readable as the `yuzu://openapi`
       resource.
     - **The exception relaxes no control.** Rules are fleet-global, so every
       route takes the global `Inventory` permission (`Write` for the import and
       the removal, `Read` for the list): a management-group-confined caller is
       refused and a service-scoped token is denied. The permission is checked
       ahead of the body. Each write is audited with a `requested` row stored
       ahead of the write (an audit row that cannot be stored is a `503` and
       nothing is written) and an outcome row. A degraded or closed store
       answers `503` with a retry hint, never an empty `200`. The import is
       all or nothing and accepts the formats `csv` and `cle` only; it replaces
       the `imported` set and never touches the `shipped` or `external` rules.
       Wire reference: `docs/user-manual/rest-api.md`, "Software lifecycle
       rules".
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-09 - the `firewall` plugin's four containment actions
     (`firewall.quarantine`, `firewall.release`, `firewall.quarantine_status`,
     `firewall.quarantine_allow`, PRQ.1) are reachable only by raw dispatch, with no
     instruction definition.** `exception:PRQ.1 containment actions reachable by raw
     dispatch without a definition; revisit: PRQ.2 re-points definitions`. REST and
     MCP `execute_instruction` reach them through the shared gates (the capability
     catalogue classifies `firewall.quarantine` Destructive and Reversible, so it needs
     explicit targets and the approval gate), but no definition publishes their
     parameters (`ttl_seconds`, `probe_target`, `exceptions`, `op`, `if_ttl_expired`,
     `repair`), so discoverability (Decision 1) is not met for them yet. The server cut-over that
     re-points the quarantine definitions at these actions is the change that adds
     them; until then the plugin README documents the parameters.
     **Resolved 2026-11-12 (PRQ.2):** `content/definitions/firewall.yaml` now carries
     `security.firewall.quarantine`, `.release`, `.quarantine_status` and
     `.quarantine_allow`, which publish the parameters; the revisit trigger has
     happened and this entry is closed.
   - **2026-11-09 - the software lookup read surface (SAM-17; REST only, the MCP
     twin is a recorded exception).** `GET /api/v1/inventory/software` gains eight
     lookup fields (`hostname`, `last_seen`, `status`, `last_confirmed_at`,
     `install_type`, `install_scope`, `install_location`, `instance_key`), the
     `match`, `version_min`, `version_max` and `status` filters and a `totals`
     block, and the new route `GET /api/v1/inventory/software/components` serves
     the component inventory the same way. None of this is reachable over MCP:
     `query_installed_software` keeps its 14 fields and five arguments, and the
     components route has no tool.
     - **Retired 2026-11-17 (SAM-21, issue #7396).** `query_installed_software`
       takes the `q`, `kind`, `ecosystem`, `source`, `match`, `status`,
       `version_min` and `version_max` filters and returns the eight lookup
       fields, `purl`, `count` and the `totals` block; the new tool
       `query_software_components` is the twin of the components route. Both call
       the functions the REST routes call (`software_list::lookup_installs` and
       `lookup_components`), so the body is one. The paragraphs below are the
       record of the exception while it stood.
     - **No MCP twin - tracked follow-up, not a permanent exception.** Tracked as
       delivery row **SAM-21** of the software estate roadmap (the MCP twin of
       the lookup fields, filters, totals and the components route); the
       tracking issue is **#7396**. **Revisit by
       2026-12-31.** The twin takes the same pure model (`software_list_model.hpp`:
       one parser, one totals rule, one status derivation, one version-range
       resolver) and the same store reads, so no second copy of any rule is
       created. This entry retires when the twin merges. It also absorbs the
       2026-10-07 entry's `#5699` field/filter asymmetry on the raw pair, whose
       revisit date (2026-11-07) has passed: the widened gap is this entry's, with
       this entry's date. No parity-ledger row is added: v1 routes are held to the
       OpenAPI check, and `docs/api-parity-ledger.md` points here.
     - **What an MCP-only caller can and cannot reach.** The 14-field rows of
       `query_installed_software` (name, agent_id, version, limit, cursor), scoped
       by the same `require_fleet_read` gate; not the lookup fields, the status or
       range filters, any `totals` figure, or any component row. The OpenAPI
       document is readable as the `yuzu://openapi` resource.
     - **The exception relaxes no control.** Both routes gate SOLELY on
       `require_fleet_read` (`Inventory:Read`, admit-then-filter, ADR-0017) with the
       composed management-group and service scope pushed into every page read
       and into the version-range read; `totals` is served only to an unfiltered
       caller for an exact name (ADR-0017 Update 2026-11-09), never to a confined
       one; every served call is audited (`inventory.software.query|export`,
       `inventory.components.view|export`, continuation pages tagged); a
       degraded store, facts, totals or version read is an audited `503` with the
       A4 envelope and `retry_after_ms`, never an empty `200`; both operations are
       in `paths` with typed responses. Wire reference:
       `docs/user-manual/rest-api.md`, "GET /api/v1/inventory/software" and
       "GET /api/v1/inventory/software/components".
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-11-14 - the software lookup gains purl and `vers:` ranges (SAM-43;
     REST only, the MCP twin is a recorded exception).** Rows of
     `GET /api/v1/inventory/software` gain a `purl` field (the canonical Package
     URL, `null` when the row has none) and the CSV export a 23rd column; the
     route gains a `purl` filter (byte equality on the stored value); and both
     lookup routes (`GET /api/v1/inventory/software` and
     `GET /api/v1/inventory/software/components`) gain a `vers` filter (a
     `vers:<scheme>/...` range resolved by the same evaluator as `version_min`
     and `version_max`). Over MCP only the `purl` row field is reachable
     (`query_installed_software` rows carry it, 2026-11-17, SAM-21): the `purl`
     and `vers` filters are not accepted by `query_installed_software`, and
     `query_software_components` takes no `vers`.
     - **No MCP twin of the filters - tracked follow-up, not a permanent
       exception.** Tracked by issue **#7749** (delivery row SAM-44): the
       filters take the same pure model (`software_list_model.hpp`,
       `vers_range.hpp`), so no second copy of any rule is created. **Revisit by
       2026-12-31.** This entry retires when the filters are twinned. The parity ledger
       (`docs/api-parity-ledger.md`, "Known asymmetry on purl and vers") points
       here.
     - **The exception relaxes no control.** Both routes keep the SAM-17
       posture: `require_fleet_read` (`Inventory:Read`) as the sole gate, the
       composed management-group and service scope pushed into every page read
       and into the version-range read, the `purl` filter ANDed with that scope,
       every served call audited with the new filters in its target, and a
       malformed `vers` or `purl` a `400` in the A4 envelope. Wire reference:
       `docs/user-manual/rest-api.md`, "GET /api/v1/inventory/software" and
       "GET /api/v1/inventory/software/components".
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-11-16 - on-demand software sync: confirmation, pacing and run status
     (SAM-20; REST only, the MCP twin is a recorded exception).**
     `POST /api/v1/hardware/sync` gains the request fields `confirm` and
     `last_synced_before` and the 202 fields `execution_id`, `delay_max_s`,
     `estimated_completion_at`, `skipped_fresh` and `joined`, and the new route
     `GET /api/v1/hardware/sync/{execution_id}` reports how a run is going. The MCP
     tool `sync_hardware_software` calls the same engine (`software_sync::Runner`),
     so it already applies the confirmation, the fleet-administrator rule, the
     pacing, the join and the cooldown; what it lacks is the surface. Its input
     schema, description and output schema do not name `confirm` or
     `last_synced_before` or the new result fields, and there is no tool for the
     status route.
     - **Retired 2026-11-17 (SAM-21, issue #7984).** `sync_hardware_software`
       advertises `confirm` and `last_synced_before` and the five result fields,
       writes a whole-fleet run's pre-dispatch row under
       `software_estate.sync.fleet_wide` as REST does, and the new tool
       `get_software_sync_status` is the twin of the status route (both call
       `software_sync::sync_status`). The paragraphs below are the record of the
       exception while it stood.
     - **No MCP twin of the new surface - tracked follow-up, not a permanent
       exception.** Delivery row **SAM-21** of the software estate roadmap, tracked
       as issue #7984 (the tool's schema and wording, the two arguments, a status
       tool). **Revisit by
       2026-12-31.** The twin takes the same engine and the same execution-record
       read, so no second copy of any rule is created. This entry retires when the
       twin merges. No parity-ledger row is added: v1 routes are held to the
       OpenAPI check, and `docs/api-parity-ledger.md` points here.
     - **What an MCP-only caller can and cannot reach.** The send itself (a group
       or the fleet needs `"confirm": true` among the tool's arguments, which the
       schema does not yet declare; a refusal without it is invalid parameters
       naming the confirmation) and the new fields in the result. Not the status
       of a run after it was sent: the status route has no tool.
     - **The exception relaxes no control.** The status route gates on
       `Execution:Execute` as a global grant, serves a caller the runs it started
       (the execution owner key, empty for a service-scoped session) or, with an
       unfiltered `Execution:Execute`, any sync run, and answers an unknown id,
       another operator's run and an execution that is not a sync run with the
       same `404`; a record that cannot be read is a retryable `503`, never an
       empty `200`. The send keeps its audit-before-dispatch row, fail closed (the
       whole-fleet row under `software_estate.sync.fleet_wide`), the visible-set
       intersection at send time, and is paced and de-duplicated per run key. Wire
       reference: `docs/user-manual/rest-api.md`, "POST /api/v1/hardware/sync" and
       "GET /api/v1/hardware/sync/{execution_id}".
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-11-09 - MCP twins of the DEX score policy routes (#6087):
     `get_dex_score_policy`, `set_dex_score_policy`, `reset_dex_score_policy`.**
     This entry retires the 2026-10-23 and 2026-11-02 #6087 exceptions above.
     The three tools are registry records in `server/core/src/mcp_tools_dex.cpp`
     over the one write function `apply_dex_score_policy`, reached through a
     single forwarding closure on `ToolDeps`: no second validator, no second
     `If-Match` parser, no second audit-row shape. The pure argument, status and
     payload logic is `dex_score_policy_mcp.hpp`.
     - **Posture.** `get_dex_score_policy` is `GuaranteedState:Read`, readable
       at every MCP tier, and writes no domain audit row (as for the REST `GET`).
       `set_dex_score_policy` is `Infrastructure:Write` and
       `reset_dex_score_policy` is the distinct operation
       `Infrastructure:Delete`; both are supervised-tier only (`tier_allows`
       refuses `Write` and `Delete` below it), `destructiveHint` true,
       idempotent. Both handlers repeat the loud `tier_allows` plus `perm_fn`
       pair (never `probe_permission`) and then require `GuaranteedState:Read`
       as a second loud gate, because the answer carries application names; the
       REST `PUT` and `DELETE` require only `Infrastructure:Write`. That REST
       gap is recorded here, not changed.
     - **Reset needs an approval ticket; set does not.** Registering reset as
       `Infrastructure:Delete` puts it under the existing generic supervised
       rule (`operation == "Delete"`, `mcp_policy.hpp`), the mechanism
       `delete_plugin_config` and `delete_result_set` already use and the
       `ApiToken:Rotate` precedent for "a distinct operation, never a
       tool-local exception". `set` is `Infrastructure:Write` with no ticket,
       like `set_runtime_config` and the REST `PUT`. MCP is therefore stricter
       than the REST `DELETE`: a principal that holds `Infrastructure:Write`
       but not `Infrastructure:Delete` under RBAC can reset over REST but not
       over MCP. That is deliberate; it is the price of using the one core
       approval primitive. **The ticket gates this MCP tool, not the
       capability:** the same supervised token can `DELETE
       /api/v1/dex/score-policy` over REST with `Infrastructure:Write` alone
       and no ticket, and `set_dex_score_policy` can store any valid document
       (the shipped defaults included) without one. Fencing REST `DELETE` or
       `set` is a REST-surface decision for a separate change; this one is
       REST-equal on purpose. The reset tool's `if_match` is also bounded by
       its input schema (`default` or 16 lower-case hex digits), so a missing
       or malformed value is refused before any ticket is created or consumed,
       and only a refusal or failure after approval (a stale revision, a writer,
       store or audit failure, an unresolved caller, or the handler's own
       permission gate) spends one.
     - **A failure after approval spends the ticket.** The generic gate
       consumes the ticket before the handler runs, so a retryable writer,
       store or audit failure on reset burns it, and a repeat with the same
       `approval_id` answers "approval already used". The tool description,
       the retryable-error remediation and `docs/user-manual/mcp.md` say so:
       call `get_dex_score_policy`, compare its `revision` with the one the
       error names, then submit a new request without `approval_id`. The gate
       is not changed here.
     - **No `deny_mcp_token_session`.** The REST routes admit MCP-tier tokens
       (a plain `perm_fn`), and the twins exist to serve them; fencing them
       would make the twin unreachable by its audience. A service-scoped token
       is refused at the generic C8 gate (`ServiceScopeClass::denied`).
     - **Audit.** `apply_dex_score_policy` writes the `attempted` row itself
       before it touches the store and fails closed when that row is refused;
       the MCP handlers additionally refuse an unwired session resolver or
       session-bound audit writer and an unresolvable caller (stricter than
       REST, which treats an empty sink as audit-off). `apply` discards the
       result of every later row, so the per-request hook records whether any
       row was dropped and the answer reports `audit_persisted:false`
       (success) or the A4 audit flag (error); REST reaches the same signal
       through `Sec-Audit-Failed`. A result-level flag on the write result, so
       both surfaces share one signal, is a core follow-up on #6087, not part
       of this change.
     - **Attribution is session-bound, as on REST.** A write resolves the
       caller's session once (`ToolDeps::session_fn`) and stamps every
       `dex.score_policy.*` row and the stored `updated_by` from it through the
       session-bound writer (`ToolDeps::audit_as_session_fn`, the
       `AuthRoutes::audit_as_session_fn()` the REST routes use, #6065 PR-Q), so
       a credential that lapses mid-request cannot leave a row naming no one
       while the write proceeds. The sibling registry write tools keep the
       per-row pattern (`ToolDeps::audit_fn` resolves the caller for each row);
       session-bound domain audit for every MCP write tool is a separate core
       change (issue to be filed on the owner's word). Residual, declared and
       disclosed (acceptance pending): the generic `mcp.<tool>` row is written by the MCP
       dispatcher (`mcp_audit` in `mcp_server.cpp`), outside this tool, and
       still resolves the caller per row; binding it is a core MCP change.
     - **`mcp_tool_deps.hpp` admission criterion amended.** The write-capable
       closure criterion admitted only a pure forward of the REST twin's `*Api`
       method with the handler writing `attempted` before the call. The score
       policy closure forwards the REST twin's shared audit-first function,
       which writes `attempted` itself and fails closed on it, with the sink
       injected per request and the handler refusing without one. The banner
       now admits both shapes and states the pre-mutation-row guarantee for
       each; the dex closure is the second shape, not literally the first.
     - **Still open on #6087.** The headless tier-change diff (a preview twin)
       needs a REST and core precursor and then its own MCP change; the preview
       POST's ledger row is flipped to twinned onto the dry-run `set_dex_score_policy`
       (its validation half); the tier-change diff it adds has no headless twin and
       stays the exception recorded in the 2026-11-06 entry. `prior_document`
       on reset audit rows is a core audit-row change, deferred as a follow-up.
       Revisit by 2027-01-31; the follow-ups are #7377 (`prior_document`), #7378 (result-level audit flag), #7379 (headless tier-change preview), #7380 (session-bound audit for every MCP write tool), #7381 (`ConsumePrecondition`) and #7382 (config-read bypass).
       The audit-detail size cap (#6619, a core change) is tracked separately. The REST registration lambdas hold no
       readable gate call (the `perm_fn` sits in the shared
       `score_policy_write` lambda), so gate parity (check 6) cannot compare
       the two REST rows to their twins: they are named in
       `GATE_PARITY_NO_GATE_ALLOWED` and `GATE_PARITY_NO_GATE_MAX` rises by two
       (14 to 16) by this ruling. A REST refactor that inlines the gate is the
       alternative and is not taken here (this change is MCP only).
     - **Owner decisions pending ADR-owner acceptance (shown at the push
       gate).**
       1. The reset ticket gates the MCP tool, not the capability: REST
          `DELETE` needs `Infrastructure:Write` only and no ticket, and set can
          store any valid document.
       2. `GATE_PARITY_NO_GATE_MAX` is raised from 14 to 16 for the `PUT` and
          `DELETE` score-policy rows.
       3. The dashboard preview POST's ledger row is twinned onto the dry-run
          `set_dex_score_policy`, while its tier-change diff has no headless
          twin (the alternative is `planned:#6087` and 205 untwinned).
       4. The generic `mcp.<tool>` audit row is resolved per row by the
          dispatcher (a core MCP change); sibling registry write tools keep the
          per-row pattern.
       Follow-ups: `prior_document` on reset audit rows (#7377), a result-level
       audit flag (#7378), the headless tier-change diff (#7379),
       session-bound domain audit for every MCP write tool (#7380),
       audit-detail volume (#6619), `ConsumePrecondition` for an audit or store
       outage (#7381), and the config-read bypass of `GuaranteedState:Read`
       (#7382).
     - Wire reference: `docs/user-manual/mcp.md` (tools 213 to 215),
       `docs/user-manual/rest-api.md` "GET / PUT / DELETE
       /api/v1/dex/score-policy"; audit rows: `docs/user-manual/audit-log.md`
       (verbs unchanged).
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-11-16 - the streamed installed-software export (SAM-36; REST only, no
     MCP twin by design).** `GET /api/v1/inventory/software/export?format=jsonl|csv`
     streams every installed-software row that matches the filters of
     `GET /api/v1/inventory/software`, as a chunked file, bounded by a configurable size limit. A file
     download has no JSON-RPC result to ride in, and `query_installed_software`
     already returns the same rows page by page, so no tool is planned.
     - **A deliberate absence, not a backlog item.** Recorded by the
       v1-keyed `exception:#7955 revisit:2027-05-31` row
       `get.api-v1-inventory-software-export` in
       `scripts/ci/api-parity/inventory.json`, pinned in `STRICT_EXCEPTION_PINS`
       (tracking issue **#7955**). **Revisit by 2027-05-31**: if an agentic
       client needs bulk rows, the answer is a paged tool that reuses
       `software_list_model.hpp`, not a second copy of the stream. The parity
       ledger (`docs/api-parity-ledger.md`, "Streamed file export with no MCP
       twin by design") points here; the row counts untwinned, which is why
       `BASELINE_UNTWINNED` rose by one.
     - **The exception relaxes no control.** `require_fleet_read`
       (`Inventory:Read`) is the sole gate; the composed management-group and
       service scope is applied to every page read (pushed into the query up to
       10000 devices; a wider scope is read and filtered in the server, so
       out-of-scope rows are read from the store but no byte of one reaches the
       response); one `inventory.software.export` audit row (`stream=true`) is
       stored before the first byte, set-and-proceed with `Sec-Audit-Failed`;
       at most `--inventory-export-concurrency` streams run at once, and each
       holds one HTTP worker until it ends as one lease from the server's
       held-open stream budget (`SseSurface::kSoftwareExport`, ADR-0034); a failed read or a transfer past 900
       seconds aborts the response without its terminating chunk. Wire
       reference: `docs/user-manual/rest-api.md`, "GET
       /api/v1/inventory/software/export"; audit row:
       `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-12 - the quarantine release over `DELETE /api/v1/quarantine/{agent_id}`
     and its `?force=true` flag are REST only (PRQ.2); the MCP release tool is a
     recorded exception.** `exception:#6234 REST DELETE (device-confirmed release,
     200 or 202) and ?force=true have no MCP release tool; revisit: when the MCP
     release tool lands`. The route asks the device to lift its firewall rules and
     answers `200` with `state: released` when the device confirms within its short
     wait, otherwise `202` with `state: releasing`; `?force=true` ends the record
     without the device's confirmation (REST only, under the release's own gates).
     The open issue #6234 tracks the MCP release tool; its acceptance criteria still
     name the removed plugin's actions and must be updated to the firewall pairs, the
     `releasing` state, the `202` and the forced end.
     - **What an MCP-only caller can and cannot reach.** It can create a record
       (`quarantine_device`) and list records (`list_quarantined_devices`, which
       reports `releasing`). It cannot end one: a `firewall.release` sent through
       `execute_instruction` lifts the device, and the reconciler then re-applies the
       containment of the record, which is still active. The way to end a record is
       the REST `DELETE`.
     - **The exception relaxes no control.** The `DELETE` gates are unchanged by this
       entry: scoped `Security:Execute`, the same-principal check, the dispatch
       approval check for the `firewall.release` pair and an audited `attempt` row
       ahead of the change. The flag adds no authority of its own. Wire reference:
       `docs/user-manual/rest-api.md` (the quarantine section) and
       `docs/user-manual/security-hardening.md` "Device Quarantine".
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-17 - fleet application usage (`GET /api/v1/dex/apps/usage`) is
     REST only for now; its MCP twin is owed and recorded as an exception.**
     The route serves, for each application on the Apps list, the devices that
     ran it, its run time and launches over a 30-day basis and its crashes and
     hangs per hour of use, in the cells of a chosen slice. The routed
     invariant is "REST and MCP, or a recorded ledger exception", so the absent
     tool is recorded rather than left implicit.
     - **A dated exception, not a permanent absence.** Recorded by the
       v1-keyed `exception:#8096 revisit:2026-12-31` row
       `get.api-v1-dex-apps-usage` in `scripts/ci/api-parity/dex.json`, pinned
       in `STRICT_EXCEPTION_PINS` (tracking issue **#8096**), which is why
       `BASELINE_UNTWINNED` rose by one (196 to 197). The row is retired, and
       the baseline lowered, when the MCP tool lands; the tool reuses
       `dex_apps_usage_json` and the `DexApi` `apps_usage` seam, not a second
       copy of the model. The Apps tab Usage view (`GET
       /fragments/dex/apps/usage`) then added a second row,
       `get.fragments-dex-apps-usage` (`twinned-rest-only`), which took the
       baseline to 198; the MCP tool tracked by **#8096** retires both rows and
       lowers the baseline by two.
     - **The exception relaxes no control.** The route is gated by
       `GuaranteedState:Read` and `Forensics:Read`, both required, and audited
       fail-closed as `dex.apps.usage.view` before the read; the usage figures
       are computed over the caller's visible devices only (the application
       list is the fleet list `GuaranteedState:Read` already serves, and the
       filter is inert for every caller admitted today). The parity ledger
       carries the matching paragraph (`docs/api-parity-ledger.md`, "New REST
       route with its MCP twin pending (fleet application usage)"). Wire reference: `docs/user-manual/rest-api.md`, "GET
       /api/v1/dex/apps/usage"; audit row: `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-21 - fleet application usage has its MCP twin, `get_dex_apps_usage`;
     the exception recorded on 2026-11-17 is retired.** The tool reads the same
     `DexApi::apps_usage` seam as the route and serves the body
     `dex_apps_usage_json` builds, so the two surfaces return the same figures.
     - **Exception and baseline.** The v1-keyed `exception:#8096` row
       `get.api-v1-dex-apps-usage` is removed from
       `scripts/ci/api-parity/dex.json` and its `STRICT_EXCEPTION_PINS` entry
       is deleted. A v1-keyed row may only be an `exception:` row, so the route
       is not re-keyed as `twinned`; the pair is ledgered through the dashboard
       Usage view row `get.fragments-dex-apps-usage`, whose REST twin is the
       route and whose `mcp_twin` is now `get_dex_apps_usage` with status
       `twinned`. `BASELINE_UNTWINNED` falls from 198 (the exception row plus
       the Usage view row, `twinned-rest-only` until now) to 196. The shrink-only
       ledger backfill list in `tests/unit/server/test_twin_completeness.cpp`
       is unchanged (4 names), because a ledger row names the tool.
       The 2026-11-17 entry above is history and is not edited.
     - **Declared pair and second gate.** The record declares
       `GuaranteedState:Read`, the pair the route's first gate asks, because
       the generic tier, approval and service-scope checks act on the declared
       pair and the parity check holds it to the route's first gate; a
       service-scoped token is refused before the handler. The handler then
       requires `Forensics:Read` through the fleet-read gate, in the route's
       order (Administrator-only while role-based access control is off), and
       hands that gate's device scope to the read. Both permissions are
       required. The two gates name different pairs, so this is not same-pair
       stacking.
     - **Audit posture.** One fail-closed domain row, `dex.apps.usage.view`,
       is written before the read; if it cannot be stored the read does not run
       and the answer is a retryable error (`retry_after_ms` 5000) with no data.
       The row records the admitted request (window, platform, slice, the tag
       key or group id asked for, floor), never the outcome and never an agent
       id. The generic `mcp.get_dex_apps_usage` row is written after the
       outcome and is set-and-proceed: if it drops, the data is served with
       `audit_persisted:false`. No second domain row is written. Every admitted
       call, a retry included, writes its own domain row on both surfaces.
       This is a deliberate choice, not the dual fail-closed posture of
       `get_agent_app_usage`: the access evidence is durable before the read, so
       withholding an aggregate that names no device over a second bookkeeping
       row would add no evidence.
     - **Refusals.** One pure classifier, `dex_usage_refusal_class`
       (`dex_usage_json.hpp`), maps a refused read to an answer: an invalid
       slice or unknown group is a caller error; `fleet_too_large`,
       `no_population` and `invalid_request` are terminal; every other reason
       is retryable (2000 ms). The REST route calls the same classifier.
     - Ledger paragraph: `docs/api-parity-ledger.md`, "Fleet application usage
       twin (`get_dex_apps_usage`)", which replaces the paragraph the
       2026-11-17 entry cites. Wire reference: `docs/user-manual/mcp.md`; audit row:
       `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-23 - the per-device live read has an MCP twin, `get_device_live`
     (uptime and processes only); the REST route is rewritten onto the shared
     zero-reach classifier and one lease.** This is the second change of the
     per-device live read ladder. The row `get.fragments-device-live-run` stays
     `planned:#2146`: it covers 22 kinds and 2 are served, so it flips in the
     change that serves the rest, not here. `BASELINE_UNTWINNED` (196),
     `BASELINE_GENERIC_PLANNED` (69), the strict exception pins, and
     `GATE_PARITY_NO_GATE_MAX` (16) do not move.
     - **Legacy-branch tool, Read pair, literal gates.** The tool is a branch of
       `mcp_server.cpp`, not a registry tool. It declares `GuaranteedState:Read`,
       the route's first gate, with service-scope class `confined`. Its
       served annotations are overridden through a closed table
       (`kDispatchProbeTools`): `readOnlyHint:false`, `idempotentHint:false`,
       `destructiveHint:false`, `openWorldHint:false`, because the call
       dispatches a command to the device and stores the result (owner ruling,
       2026-11-24; the earlier "read-only and idempotent" labels are withdrawn).
       The handler adds what the declaration cannot:
       `tier_allows(Execution, Execute)`, the approval rule (a supervised token
       is refused, as REST refuses it), and the `--mcp-read-only` refusal. The
       REST route's local gate lambda is deleted: both surfaces now carry
       literal scoped gate calls (`GuaranteedState:Read` and `Execution:Execute`
       before the audit row, and again in the re-decision after it), which is
       the form `check-api-parity.py` check 6 can read. Check 6 was proved
       locally with a temporary ledger row naming both twins, which was then
       reverted; the committed row names neither, so the check does not run in
       CI for this pair yet.
     - **Audit posture.** The MCP `requested` row (`device.live.uptime` or
       `device.live.processes`) is fail-closed and written before the dispatch:
       a probe that hashes executables on a device is usage-class behavioural
       data, so the tool does not run without durable evidence. This is a
       deliberate choice, recorded here, and is not a default for the next
       behavioural MCP tool. The generic `mcp.get_device_live` row is
       set-and-proceed, and is written after a successful answer, for a
       tier, approval or read-only refusal, and as a `failure` row when the
       `requested` row could not be stored (`audit_failed`, the refusal's own
       record); the other refusals leave one domain `failure` row (after the
       `requested` row) or none. Every domain row of a
       call is written as the original session, even when the credential is
       revoked mid-call. With audit switched off the call proceeds. The REST
       `requested` row moves to the shared `emit_behavioral_audit` helper, so a
       sink that throws answers `503` with `Sec-Audit-Failed` instead of a
       `500`. The live answer is stored in the response store for
       `response_retention_days` (a live read changes what the server stores,
       which is why the tool is not labelled read-only).
     - **REST behaviour change.** A send that reaches no agent is classified by
       `classify_zero_reach`: `409` quarantined, `422` plugin not found, `403`
       per-OS kill switch, and a retryable `503` for the other causes, each
       with the cause as `error.reason`; a `failure` audit row follows the
       `requested` row. The route's own in-flight guard is deleted: a new
       `SseSurface::kLiveRead` (2 per principal, 4 in all) is taken from the
       shared stream budget by the REST route, the MCP tool and the
       containment-release confirmation wait, which skips the wait and answers
       `202` when no slot is free. The metric `yuzu_server_live_requests_total`
       is relabelled `{surface, kind, outcome}` with a closed outcome word set
       of 32 words (31 at first, plus `bad_device_id`, added on 2026-11-25 for the
       device-id floor that #7811 put in front of the route; 34 since #2673 added
       `no_targets` and `target_resolution_failed`), every series
       pre-seeded at boot; the HTTP status label is removed, and the gauge is renamed `yuzu_server_live_in_flight`. The
       upgrade note is in `docs/user-manual/upgrading.md`.
     - **Versioning basis.** The REST changes in this entry (the status and
       reason of several answers, the new refusals, the shared limit, the poll
       answering only a finished device) are
       breaking under `docs/api-versioning-policy.md` and ship in place, on
       `/api/v1`, without a `/api/v2` path or a deprecation window. Owner
       ruling 2026-11-26: this route has no external consumer yet, so the
       version increment is waived for this change. The announcement is the
       `Breaking` changelog fragment and the upgrade note in
       `docs/user-manual/upgrading.md`.
     - **Poll.** One shared reader scopes the stored rows to the device at the
       store, answers only after the device has finished (a stored row with a
       terminal status; partial output without one is discarded and answered
       `incomplete`, retryable after the poll's 25 second deadline (120 seconds for every kind but `uptime` and `disk`; `processes` can hash that long), except an
       answer already over the size cap, which MCP cuts and flags `truncated`
       at once and REST refuses), joins the output chunks with a newline in stored order,
       lets a failure row win, and is bounded by a 25 second wall-clock
       deadline and a bounded store read; the MCP answer is capped at 1000
       rows and 1 MiB with a `truncated` flag (an answer already over the cap is
       cut and flagged at once, and the surviving rows are the start of what
       was read and may not be a prefix of the full answer), the REST answer refuses over 4 MiB, 20000 rows or 64 stored
       rows (`output_too_large`). A response-store ingest property remains and
       is not fixed here: if one middle chunk of a multi-chunk device answer
       is not stored, the read cannot detect the hole and may return the
       surviving rows as complete.
     - **Shutdown.** All three `kLiveRead` holders refuse (the REST route and
       the MCP tool, `shutting_down`; the MCP code is `-32015`) or skip (the
       quarantine release confirmation) a new wait once the server is draining;
       the shutdown drain counts the `kLiveRead` leases, within its existing
       30 second cap; a poll already running abandons its read when the
       held-open budget closes.
     - **Check order and denial mapping.** The MCP handler runs the tier
       checks, argument validation and the two scoped gates before the
       supervised and read-only refusals, so an out-of-scope device answers
       the gate's `403` first. A chokepoint denial of `unclassified` or
       `ambiguous` is answered as a server fault (`-32603`, REST `500`) because
       the pair is server-named; the denial token rides as the error `reason`.
     - **REST principal binding (2026-11-24).** The REST route now compares the
       principal of its second resolution (the one the command is dispatched as)
       with the first (the one every audit row is attributed to). A mismatch is a
       `401` with a `caller_unresolved` `failure` row, written under the original
       session and naming the second principal as `now=<principal>`, and nothing is
       dispatched. The two scoped gates run again before that comparison, so a
       credential that resolves to a different principal without the grants gets
       the gate's own `403` (the failure row reads `permission_revoked`); the MCP
       tool compares the principal first and answers `caller_unresolved` in both
       cases.
     - Update (#7815): a request is now held to one credential, so the second
       account's credential is refused rather than resolved. The re-run gates
       answer `401`, not that account's `403`, and both surfaces write
       `caller_unresolved` naming it as `now=<principal>`.
     - Wire reference: `docs/user-manual/mcp.md` (row 246) and
       `docs/user-manual/rest-api.md`; audit rows: `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-11-29 - the hosts read gains a component coverage filter (REST
     only, the MCP twin is a recorded exception).** `GET
     /api/v1/inventory/software/hosts` gains `component_coverage=incomplete`,
     which lists the devices that report installed software but have no
     `components` facet row reading `current` (a device that never
     sent the section, one whose collector is disabled, one whose last section
     was status-only or carried a partial marker, and a newly enrolled device
     until its second collection), and `component_kind` (java, native, python
     or node), which also lists the devices whose current section marks that
     kind partial, off or not applicable. It is a filter on the existing read,
     not a route: the response shape and the audit verb `inventory.software.hosts`
     are unchanged. The MCP tool `list_software_hosts` accepts neither
     parameter.
     - **No MCP twin of the filter - tracked follow-up, not a permanent
       exception.** Why REST first: the owner ruled (2026-11-26) that the REST
       leg rides with the change that turns the component producer on, so a
       partial inventory is never invisible; the MCP twin and the UI follow.
       Tracked by issue **#8793**. **Revisit by 2027-01-31.** This entry retires
       when `list_software_hosts` accepts the two parameters; the unit test that
       pins the refusal is then replaced by the REST equality check. The parity
       ledger (`docs/api-parity-ledger.md`, "Known asymmetry on the component
       coverage filter") points here.
     - **The exception relaxes no control.** The route keeps `Inventory:Read`
       through the fleet-read check as its sole gate, the composed
       management-group and service scope is applied to every page, the cursor
       is bound to the filter, a degraded read is a `503`, and the audit row now
       names the filter (`component_coverage=incomplete`, `component_kind=<kind>`).
       Wire reference: the OpenAPI operation `getInventorySoftwareHosts`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-28 - the per-device live read serves eleven of the 22 kinds on REST
     and MCP (nine more), with a typed `result_status` and bounded `notes` on
     every answer.** This is the third change of the per-device live read ladder
     (#2146), after the 2026-11-23 entry above. The newly served kinds are
     `disk`, `hw_disks`, `hw_memory`, `hw_processors`, `hw_drivers`, `battery`,
     `thermal`, `smart` and `volumes`, next to `uptime` and `processes`. The row
     `get.fragments-device-live-run` stays `planned:#2146`: it covers 22 kinds
     and 11 are served, so it flips in the change that serves the other 11 (C2),
     not here. `BASELINE_UNTWINNED` (196), `BASELINE_GENERIC_PLANNED` (69), the
     strict exception pins and `GATE_PARITY_NO_GATE_MAX` (16) do not move.
     - **One table, one builder.** Which kinds are served is the `rest_v1` flag
       of the one kind table in `live_model.cpp`; the REST route and the MCP
       tool resolve through it and the MCP `kind` enum is pinned to it by a test
       in both directions. The `kind` label of
       `yuzu_server_live_requests_total` widens to the 22 names plus `unknown`
       (1564 pre-seeded series instead of the 192 of 0.16.0, which became 204 when #2673 added the outcome words `no_targets` and `target_resolution_failed`); a not-yet-served kind of the 22
       is counted `bad_kind` under its own name. Both surfaces render through
       the one `live_result_json` builder, so their bodies cannot drift.
     - **`result_status` on every answer.** The worst typed status the plugin
       reported over the stored rows read (`undeclared`, `ok`, `constrained`,
       `unavailable`, `permission_denied`, least to most severe), declared in
       the OpenAPI `DexLiveResult` and in the MCP output schema (required). It
       grades the plugin's answer and is not an outcome: a read that answered
       stays a `200`. It is additive on the existing `uptime` and `processes`
       answers, as are `notes`, `notes_omitted` and (for `processes`) `count`,
       so the versioning basis of the 2026-11-23 entry is unchanged for them.
     - **Bounded `notes`.** The device lines that are not data rows (an `error|`
       line, a status row such as `thermal|unavailable|...`, a battery that is
       not present, an OS placeholder) are returned as at most 16 notes of 256
       bytes, cut at a character boundary, with `notes_omitted` for the rest. A
       status row is a note and is not in `rows` or `count`.
     - **Per-kind empty rule.** `empty_is_normal` is decided per kind from the
       producing plugin. For `hw_drivers`, `battery`, `thermal`, `smart` and
       `volumes`, a device that wrote at least one output line and no data row
       answers `200` with `count` 0, and a device that wrote no line at all
       answers `device_error` (REST `502`, MCP `-32603`). Every other kind
       answers `device_error` whenever it has no data row, and a status line is
       not a data row. A failed read can still be a `200` for the five kinds
       above (a failed Windows WMI query on `hw_drivers` writes the same line as
       a device with no drivers and declares no status; an unreadable Linux
       `/sys/class/power_supply` answers `count` 0 with `constrained`), so a
       caller must read `result_status` and `notes`. An error answer carries
       neither field.
     - **Bounds.** REST refuses an answer with more than 20000 data rows
       (`output_too_large`); MCP cuts each kind at its own row cap held in the
       table (`mcp_max_rows`: 1000, 256, 128, 64 or 16, mirrored in the output
       schema's `maxItems` and pinned by a test) and sets `truncated`. The retry
       class of each kind is the table's `slow` flag. Ten kinds are slow: `processes` and
       `process_tree` (the processes plugin's 120 s action budget) and, by owner decision of 2026-11-28, the eight hardware and disk
       kinds `hw_disks`, `hw_memory`, `hw_processors`, `hw_drivers`, `battery`, `thermal`, `smart` and `volumes`. On Windows `hw_disks`, `hw_memory`, `hw_processors` and
       `hw_drivers` can take up to 60 s through WMI (above the 25 s poll),
       `smart` and `volumes` have no deadline at all, and `battery` and
       `thermal` are fast there; all eight are priced in the one class so that a
       single rule covers every hardware and disk read, conservatively. Their
       120 s hint is a conservative price, not a measured budget, and no hint is fully honest for
       Windows `smart` and `volumes`; only `uptime` and `disk` stay quick. Non-data
       lines past the parser's 20000-line bound are counted into `notes_omitted` and
       cut the answer like a further data row, for every kind (REST
       `output_too_large`; MCP `truncated`, except that a flood with no data row at
       all stays a `device_error` on a kind that needs one).
     - **Gates and audit.** The two scoped gates and the fail-closed `requested`
       row are unchanged and apply to every kind, each under its own
       `device.live.<kind>` verb (eleven). Each of the eleven pairs classifies
       `Inventory:Read` with no execute gate, so the dispatch chokepoint also
       requires that global per-pair grant: a custom role without it now gets
       the dispatch denial (REST `403`, MCP `-32003`) for the nine new kinds,
       where it used to get `400` or `-32602` for an unserved kind. No new
       securable, ledger exception or `DispatchCaller` construction site is
       added. A `volumes` row can carry a mount path that names an account or
       a personal label and the live read returns it unredacted; that is
       recorded in the user manual and the SOC 2 notes.
     - Wire reference: `docs/user-manual/mcp.md` (row 246) and
       `docs/user-manual/rest-api.md`; audit rows:
       `docs/user-manual/audit-log.md`; upgrade note:
       `docs/user-manual/upgrading.md`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-11-30 - the per-device live read serves all 22 kinds on REST and MCP
     (the other eleven), and the row `get.fragments-device-live-run` flips to
     twinned.** This is the fourth change of the per-device live read ladder
     (#2146), after the 2026-11-28 entry above. The newly served kinds are
     `adapters`, `wifi`, `services`, `users`, `netconfig`, `arp`, `dns_cache`,
     `listening`, `connections`, `capture_sources` and `process_tree`. The ledger
     row `get.fragments-device-live-run` moves from `planned:#2146` to `twinned`
     (REST twin `POST /api/v1/dex/devices/{param}/live`, MCP twin
     `get_device_live`); `BASELINE_UNTWINNED` goes 196 to 195 and
     `BASELINE_GENERIC_PLANNED` 69 to 68, and the row's gate-parity check (check
     6) now evaluates the pair for the first time. The strict exception pins and
     `GATE_PARITY_NO_GATE_MAX` (16) do not move. The shell row
     `get.fragments-device-live` keeps its `exception:#5955` status and its
     revisit date. Its basis was re-confirmed on 2026-11-30: the route runs the
     two scoped gates and returns static panel markup, with no dispatch and no
     device data, and the one route it launches (`device/live/run`) is now
     twinned. It is not a twin of anything, and moving its revisit date (the
     shared 2026-11-30 date of the #5955 waiver) is the owner's decision.
     - **One table, still.** The eleven rows complete in the one kind table of
       `live_model.cpp` (columns, prefix, status rows, empty rules, row cap,
       retry class) and render through the same `live_result_json` builder, so
       REST and MCP cannot drift. The dashboard keeps its typed cards for the
       kinds that have one. No new outcome word, no new `kind` label (the 22
       labels and the 1564 series are unchanged) and no new audit verb: a
       permission refusal is `dispatch_denied`, and a `process_tree` whose
       connections were omitted is `ok`.
     - **Owner ruling 1 (2026-11-29): Linux `process_tree` is the tree only.**
       The Linux `network_diag/connections` leg writes a socket inode where the
       join needs a pid, and an inode can equal an unrelated process's pid, so
       joining on it would attach connections to the wrong process. On Linux the
       second command is not sent; the answer carries `connections_omitted: true`
       with reason `no_pid_attribution`. Windows and macOS send it and join by
       pid. An unreadable device OS serves the tree without the second command
       (reason `os_unknown`). The dashboard path is unchanged.
     - **Owner ruling 2 (2026-11-29): a second per-kind flag,
       `no_output_is_normal`.** Meaningful only with `empty_is_normal`. A kind
       whose plugin leg writes no line at all on a healthy device with nothing
       to report (`users`, `netconfig`, `arp`, `listening`, `connections`)
       answers `200` with `count` 0 for no output, where every other kind
       answers `device_error`. The recorded residual is the same posture as the
       2026-11-28 entry's `hw_drivers` and `battery`: a read that failed silently
       writes nothing too and so also reads as `200` with `count` 0; a caller
       reads `result_status` and `notes`.
     - **Owner ruling 3 (2026-11-29): plain per-kind grants, no extra audit
       treatment.** `connections`, `dns_cache` and `users` stay per-kind grants
       (`Infrastructure:Read`, `Infrastructure:Read`, `UserManagement:Read`),
       each with its own `device.live.<kind>` verb and the same fail-closed
       `requested` row as every kind. The data class is stated in the manual:
       the `wifi` SSID and BSSID (a location key), `arp` neighbour MAC
       addresses, `users` remote hosts and `connections` remote endpoints are
       returned unredacted. The grant is the pair's own securable decided by the
       dispatch chokepoint: nine kinds need `Infrastructure:Read`, `users` needs
       `UserManagement:Read`, `process_tree` needs `Inventory:Read`. A role
       without the grant gets `403` (`-32003`) where it got `400` (`-32602`);
       with RBAC on, `Operator` is refused on ten kinds and `ITServiceOwner` on
       `users`.
     - **Owner ruling 4 (2026-11-29): the MCP description pin is not raised.**
       Per-kind facts (grant, data class, empty rule, retry class,
       `connections_omitted`) moved into `inputSchema.kind.description`, which
       has no size pin; the tool description stays under 4096 bytes with at
       least 150 bytes of headroom, and its pin tests were extended to the new
       text.
     - **`process_tree` as one request.** One loop, one deadline (the same 40
       polls and 25 s as any single command) and one held slot read both
       commands. The tree governs the request exactly as it would alone. The
       second command is dispatched only once the tree was sent, as the SAME
       `DispatchCaller` object (no new construction site, no literal gate call
       for the second pair), and is decided in the tree's iteration or read for
       a 3 s grace that never passes the deadline. Its refusal by the chokepoint
       (the caller lacks `Infrastructure:Read`, or a service-scoped token's
       ITServiceOwner ceiling does not hold it: ruling 5), a zero-reach cause,
       a thrown dispatch, a late, partial, failed or over-cap answer omits the
       connections with a closed reason token and never fails the request. The
       reason is one of `no_pid_attribution`, `os_unknown`, `dispatch_denied`,
       `gate_unreadable`, the zero-reach tokens (`plugin_not_found`,
       `kill_switched_os`, `quarantined`, `invalid_scope`,
       `containment_unreadable`, `route_unreadable`, `os_gate_unreadable`,
       `no_targets`, `target_resolution_failed`, `unavailable`), `internal`, or
       the outcome of a second command that was sent (`timeout`, `incomplete`,
       `device_failed`, `device_error`, `output_too_large`, `store_degraded`,
       `shutting_down`); `unavailable` is also what an answer reads when no
       connections read was supplied to the renderer. The `requested` audit row
       names both pairs; an omission adds a set-and-proceed `partial` row of
       `device.live.process_tree` (`connections_omitted reason=<token>`), and
       the MCP success row gains `connections_omitted=true`. The verb is one, so
       a read of the tree counts under `device.live.process_tree` only, never
       under `device.live.connections`. Each node shows at most 16 connections;
       `connections_total` carries the true count and a connection cut is not
       `truncated`. A pid's connections are listed once, on the first node of
       that pid (a node that shares a pid with an earlier one carries
       `connections_total` only, and a note counts them); the attached
       connections of one answer are at most its node cap; every free-text
       field is cut to a byte bound (address 64, name 1024, hash 128, path 4096)
       with a note counting the cut fields; and the rendered `processes[]` is
       bounded at 8 MiB (past it the list is cut at a node boundary, a note says
       so, and the answer is `truncated`). The notes that say something was not
       shown come first, so the 16-note cap cannot drop them. A cut tree is
       refused on REST (`output_too_large`) and flagged `truncated` on MCP
       (2000 nodes). Retrying a whole tree to obtain
       the connections re-hashes every image, so the hint for a slow kind
       applies.
     - **Defaults applied (owner may overrule).** `services` is slow-class; so
       are `wifi` and `dns_cache` (the Linux Wi-Fi ladder, two 15 s DNS tools and
       an undeadlined Windows cache read exceed the 25 s poll), which makes 13
       slow kinds (`processes`, `process_tree`, `services`, `dns_cache`, `wifi`
       and the eight hardware and disk kinds) and nine quick (`uptime`, `disk`,
       `adapters`, `users`, `netconfig`, `arp`, `listening`, `connections`,
       `capture_sources`); the 120 s price is conservative, not measured. The
       `services` row shape depends on the device OS, which is read from the
       device record after both scoped gates and the re-decision; the lookup
       answers four ways that are told apart. A device that is not connected is
       answered like every other kind answers an unreachable device (`503`,
       `no_agents_reached`, retryable; audit `reason=os_offline`); a failed
       lookup (it also reads the tag store) is a retryable `503` `unavailable`
       (audit `os_lookup_failed`, one WARN log line); a value outside `windows`,
       `linux` and `darwin` is a permanent `422` (`-32602` on MCP, reason
       `os_unsupported`, no `retry_after_ms`; audit `os_unsupported`). Nothing is sent in any of
       the three, and the metric outcome stays `unavailable` for all of them.
       For `process_tree` an unusable OS only omits the connections (reason
       `os_unknown`, with the cause in the `partial` row as `os_cause=`). The `services` answer echoes `os` and absorbs a
       pipe in the free-text cell. `process_tree` is slow-class with a 2000-node
       MCP cap.
     - **Accepted residuals (known limits, recorded in the manual, not
       defects fixed here).** Linux `dns_cache` returned no names on the one host
       observed, systemd 259 (`resolvectl cache` is not a verb and `systemd-resolve
       --statistics` is gone): `200`, `count` 0, `result_status` `unavailable`;
       a host where only the statistics tool works writes statistics lines with
       no status, so the answer is `200`, `count` 0 with the lines in `notes`;
       macOS cannot expose the cache and answers an `unsupported` sentinel.
       The last column of Linux `listening` and `connections` is a socket
       inode (and IPv6 addresses are raw hex), where Windows and macOS give a
       pid. A pipe in a service cell that precedes the free-text cell is not
       disambiguated. The MCP cap cuts a Linux service list over 1000 units
       (REST serves up to 20000); the macOS agent caps its list at 512 and
       says so in a note, not a `truncated` flag. A Windows service-control
       open failure writes nothing and reads as `device_error`. A silently
       failed read of a no-output kind reads as an empty `200`. The dashboard
       keeps its own readings: a macOS running count taken from the status
       text, `errored` capture sources shown as off, and, on Linux, a
       connections join that treats an inode as a pid (a separate defect on the
       dashboard path, left unchanged by owner ruling 1). The OS lookup reads
       the device's tag store as well, so a tag-store fault refuses every
       `services` read (retryably) and drops the connections of every Windows
       and macOS `process_tree` for as long as it lasts. Works-council counts are per verb, so
       the connections read made for a tree is not counted under
       `device.live.connections`. A group-scoped operator without a global
       `Infrastructure:Read` always gets the tree with `connections_omitted`
       reason `dispatch_denied`, because the second grant is global. The 3 s
       grace can report a lagging macOS socket walk as `timeout`.
     - **Owner ruling 5 (2026-11-30): the service-token ceiling holds for all
       22 kinds.** The dispatch chokepoint decides a kind's own pair on the
       minter's grant and never sees the token's scope, so a service-scoped
       token whose minter held `UserManagement:Read` could read `users` although
       the ITServiceOwner ceiling lacks it. One shared table (`kind_grant_pairs`,
       pinned to the capability catalogue) names the pairs each kind dispatches
       and one shared check (`decide_live_service_ceiling`, reading through
       `AuthRoutes::service_ceiling_pair`) runs the ceiling over them for a
       service-scoped session on REST, on MCP and on the dashboard Get live
       info cards, before the `requested` row (REST and MCP) and again at the
       re-decision. The cards were a bypass until this change: they dispatch as
       the system, so the minter's grants never decided them; a service-scoped
       session is now refused there before anything is dispatched (the card
       shows its own note with HTTP 200, because htmx discards a 4xx, and the
       ceiling writes its `auth.scoped_permission_required` `denied` row). On
       REST, and on MCP's first decision, a refusal is HTTP `403` with the
       gate's own A4 body (`error.reason` `dispatch_denied`, no `.permission`
       because no grant of the minter's would admit the token, nothing sent) and
       an unreadable ceiling is HTTP `503` with `retry_after_ms`. MCP's
       re-decision, after the `requested` row, answers JSON-RPC `-32003` (or a
       retryable `-32603` for `gate_unreadable`); the two decisions do not
       share one code. A ceiling function that was never wired (and, on REST, an
       absent authenticator) is a permanent misconfiguration and answers the
       non-retryable `500` (`not_configured`) an unwired scope gate answers,
       never a retryable `503`. A `services` read of a device whose OS is
       outside windows, linux and darwin answers `422` (MCP `-32602`) with its
       own reason `os_unsupported`, apart from the retryable `unavailable`; the
       metric outcome label stays `unavailable`. On REST and MCP a
       service-scoped token's effective read is the intersection of the
       ceiling and the minter's own grant on each pair: at most the 21 kinds
       ITServiceOwner covers, and only those whose pair the minter also holds,
       for devices inside its service (audit rows carry the minter's
       username). On the dashboard cards no minter grant decides the kind's
       pair (they dispatch as the system with no caller): the ceiling and the
       two scoped route gates apply, those gates also require the minting
       account to be active and to hold `GuaranteedState:Read` and
       `Execution:Execute` for the device (ADR-1006), the run route then
       refuses a service-scoped session, and the cards decide the ceiling once per
       request (no `requested` row, no re-decision within one): the run
       route before it dispatches, and the result route before it reads a
       stored row (#9164 review). With the seeded roles the
       ceiling refuses `users` for every service-scoped token on all three
       surfaces. A refusal
       of `process_tree`'s second pair serves the tree with `connections_omitted`
       (reason `dispatch_denied`, or `gate_unreadable`; the same applies to a
       chokepoint refusal, which also writes the chokepoint's denial token into
       the `partial` row as `denial=`). A service-scoped token is still refused
       outright while RBAC is off. The ceiling is enforced for the per-device
       live read (REST, MCP and the dashboard cards). It is also enforced on
       every step of `POST /api/v1/bundles` and the MCP tool `execute_bundle`
       (a `service_scoped` field on the dispatch caller, #9162; MCP also checks
       `Execution:Execute`). That closes the gap this ruling accepted on
       2026-11-30, in this change instead of a follow-up. The owner
       superseded the deferral on 2026-12-01 (PR #9164, issue comment
       7323863907).
     - **Owner ruling 6 (2026-11-30): the `process_tree` join limits are
       accepted residuals, extending ruling 2.** The tree and the connections
       are two reads taken a moment apart and matched on pid. (a)
       `connections_omitted` false means the connections command answered, not
       that every connection was seen: a Windows or macOS connections read that
       failed silently writes nothing and joins as no connections, and the
       Windows leg lists IPv4 established connections only. (b) A pid reused
       between the two reads can attach one process's connections to its
       successor. A caller treats `connections` as a point-in-time hint and
       never as proof that a process has none.
     - **Owner ruling 7 (2026-11-30): the Windows `adapters` link speed.** An
       adapter with no link reads `speed_mbps` 18446744073709 from the Windows
       agent (the API's all-ones speed divided by 10^6, written unchecked); the
       server maps exactly that value to `0`, as Linux and macOS write unknown,
       so `0` means "no speed known" on every OS. Any other number is the
       device's own and is kept.
     - **Owner ruling 8 (2026-11-30): pipes in device text.** A pipe in a Linux
       `ut_host` or `ut_user` cannot move a cell into `users` `logon_type` or
       `session`: the server absorbs surplus cells into `host_or_domain` and
       anchors the last two columns from the row end (the user and host cells
       can still be split wrongly). The Windows `dns_cache` name is written
       unescaped, so a pipe in a cached name shifts that row's cells; that is a
       documented residual, and escaping it on the agent is a follow-up.
     - **Where the per-kind grant does not apply (accepted residual).** The
       grants gate the REST route and the MCP tool. The dashboard Get live info
       cards dispatch as the system caller behind the two scoped gates only, so
       a seeded `Operator` reads `users`, connections, the DNS cache, Wi-Fi and
       ARP there, where REST and MCP answer `403`. A service-scoped session is
       held to the ceiling there (see owner ruling 5) but the minter's grant is
       not consulted, so the divergence also covers a service-scoped token: one
       whose minter lacks `Infrastructure:Read` but whose `ITServiceOwner`
       ceiling holds it reads connections, ARP, the DNS cache and Wi-Fi on the
       cards, where REST and MCP answer `403`. **Accepted residual R-5:** Dave
       Rae ruled on 2026-11-30 to close the ceiling gap on the cards and to
       accept the minter-grant divergence there. (Engineering note, 2026-12-14,
       not an owner ruling: the ruling above is as recorded and no owner
       approval of a change to it is recorded here. For a service-scoped token
       the code has no divergence of the kind the second sentence of this item
       describes: the card run route refuses a service-scoped session (#9163),
       and ADR-1006 bounds such a token by its creating account. R-5 awaits the
       owner's confirmation of that.) The other dashboard
       dispatchers (the DEX performance routes in `dex_routes.cpp`, the Echo
       tree routes and the hardware sync) also dispatch as the system behind
       scoped gates only: a service-scoped session's reach into those
       dashboard fragments is not covered by this ceiling and was not verified
       end to end (UNVERIFIED); a follow-up issue is to be filed at push time.
       The bundle routes named in owner ruling 5 are no longer such a case:
       `POST /api/v1/bundles` and MCP `execute_bundle` hold a service-scoped
       token to the ceiling on every step (#9162, fixed in the C2 change).
       The stored reply is in the
       response store, and every `Response:Read` holder (seeded `Operator`,
       `Viewer` and `ITServiceOwner`) can read the stored rows of these kinds
       within device visibility: the Forensics tier does not cover them. Moving
       these kinds to a stored-row tier, or putting the dashboard behind the
       per-kind grants, is a separate owner decision.
     - **Further accepted residuals.** Windows `dns_cache` writes
       `dns_cache|not_available|...` with no typed status when `dnsapi.dll` or
       its function is missing or the query fails, so that failure reads as
       `200`, `count` 0 and `result_status` `undeclared`. A service named
       `__truncated__` reads as a note, and the macOS 512-service cap is only a
       note (no `truncated` flag). The `capture_sources` `enabled` value is the
       configured state, not proof that rows are being captured (Linux and
       macOS answer a source enabled with zero rows).
     - **Accepted residual (slow-read retry load).** A caller that ignores the
       120000 ms `retry_after_ms` hint on a slow kind can queue a new command on
       the device while the earlier one is still running: an orphaned device
       command is never cancelled and there is no per-device throttle, and
       `process_tree` sends two commands per attempt. The per-caller cap (2 in
       flight) and the server-wide cap (4) bound the rate but not the device
       backlog. Dave Rae accepted this on 2026-11-30; a follow-up issue for a
       per-device throttle and cancel-on-orphan is to be filed at push time.
     - Wire reference: `docs/user-manual/mcp.md` (row 246) and
       `docs/user-manual/rest-api.md`; audit rows:
       `docs/user-manual/audit-log.md`; per-kind tables and limits:
       `docs/user-manual/device-management.md` (also the grants an automation
       account needs); upgrade note: `docs/user-manual/upgrading.md`.
     - Rulings 1 to 4 were given by Dave Rae in session on 2026-11-29 and
       rulings 5 to 8 on 2026-11-30; the change author recorded them here.
       Rulings 1 to 8 are also posted on #2146 (issue comment 7316506606,
       2026-12-01).
       Defaults marked "owner may overrule" above remain the author's.
   - **2026-12-05 - the per-Guard drilldown and the legacy per-policy compliance
     read apply the caller's scope (#4041, #4333).** The 2026-11-02 entry above
     left both open: `GET /fragments/guardian/guard/{id}/page` had no
     confinement, and the legacy `GET /api/compliance/{id}` had no confinement
     and no audit. The legacy route now gates on `fleet_read_fn_` alone, as
     `GET /api/v1/compliance/{id}` and MCP `get_policy_agent_statuses` do, builds
     its rows and summary from the confined set through the shared builders, and
     writes a fail-closed `compliance.agent_statuses.view` row
     (`surface=rest-legacy`). The guard page gates on the list-read closure that
     `GET /api/v1/guaranteed-state/rules/{rule_id}/status` and MCP
     `get_guardian_rule_status` use; a confined caller gets a reduced page whose
     device rows are those twins' rows, without the not-implemented rows (which
     only a deployed Guard has). Each row also shows the device's hostname and
     online or offline state from the server's device registry, which the twins
     do not return; both cover in-scope devices only, and the page carries no
     data about devices outside the caller's scope.
     The 2026-11-02 entry is left as written; this entry supersedes its "still
     open" sentence for these two surfaces.

     What changed for a caller: an admission widening, not the closure of a
     disclosure. A caller whose grant comes only through a management group was
     refused 403 and now gets its own devices. Global grants and RBAC off read the
     same body and page as before, except during an authorization-store outage,
     which moves them from 403 (or, under RBAC off, a served read) to a retryable
     503: on the compliance route when the RBAC or management-group store is
     unavailable, on the guard page only when the RBAC store cannot be read. A
     service-scoped token stays refused on both. Every other Guardian panel and
     the compliance summary routes keep the global-only gate (#3238), and the
     other MCP reads on a bare global gate listed on #4041 remain open, so this
     entry does not establish that Guardian reads are scoped as a class.

     The guard page stays a dashboard fragment with REST and MCP twins; the
     legacy compliance route stays unversioned beside its v1 twin. Neither row of
     `docs/presentation-core-split-delivery-matrix.md` changes status beyond
     the gap note it carried. Wire reference:
     `docs/user-manual/rest-api.md`; audit rows: `docs/user-manual/audit-log.md`;
     upgrade note: `docs/user-manual/upgrading.md`.

   - **2026-12-02 - policy fragment re-approve (`POST
     /api/policy-fragments/{id}/reapprove`) is a legacy route only; its v1 REST
     and MCP twins are owed and recorded as an exception.** The route replaces
     the record of the `plugin.action` each of a fragment's instructions is
     approved for, which policy evaluation compares at every dispatch (WP06 F4,
     #8695). It is the recovery from `instruction_pair_mismatch` and
     `snapshot_missing`, so a headless worker needs it; the routed invariant
     is "REST and MCP, or a recorded ledger exception", and this entry is the
     exception.
     - **A dated exception, tracked by #4334.** The twins follow the
       policy-family twin work in **#4334** (the v1 and MCP twins of the policy
       and fragment routes; fragment create has neither today), so the
       re-approve twin is built with its family rather than ahead of it. The
       row `post.api-policy-fragments-param-reapprove` in
       `scripts/ci/api-parity/compliance-policy.json` reads
       `exception:#4334 revisit:2027-03-31`, pinned in
       `STRICT_EXCEPTION_PINS`; it counts untwinned, which is why
       `BASELINE_UNTWINNED` rose by one (195 to 196). The row is retired, and
       the baseline lowered, when the twins land. What the twins carry over is
       recorded on #4334 (issue comment 7359699929).
     - **The exception relaxes no control.** The route requires
       `Policy:Write` and authority over every instruction the fragment names,
       is compare-and-set, writes an `attempted` audit row before the change
       and refuses (`503`, `audit_unavailable`) when that row cannot be stored.
       Wire reference: `docs/user-manual/rest-api.md` ("POST
       /api/policy-fragments/{id}/reapprove"); operator procedure:
       `docs/user-manual/policy-engine.md`; audit row:
       `docs/user-manual/audit-log.md`.
     - Raised by fjarvis in review of #9285 (review 6159980953). Recorded by
       the change author; ADR-owner acceptance pending.
   - **2026-12-08 - the per-device DEX performance and application-performance
     reads are served on REST and MCP, and the rows `get.fragments-dex-device-perf`
     and `get.fragments-dex-device-procperf` flip to twinned.** This is the next
     change of the per-device read ladder (#2146), after the 2026-11-30 entry
     above. The two rows move from `planned:#2146` to `twinned` (REST twins
     `POST /api/v1/dex/devices/{id}/perf-live` and
     `POST /api/v1/dex/devices/{id}/procperf-live`, MCP twins
     `get_dex_device_perf_live` and `get_dex_device_procperf_live`). Their two
     result-polling fragments, `get.fragments-dex-device-perf-result` and
     `get.fragments-dex-device-procperf-result`, leave `exception:#5955` and
     become `composed-of:` their run row, as `device/live/result` is: the twin
     answers synchronously and returns the parsed rows, so there is no separate
     poll to twin. The twin writes the fragment's own audit verbs
     (`dex.device.perf.query`, `dex.device.procperf.query`) but not on the same
     terms as the dashboard: it writes a fail-closed `requested` row before the
     dispatch and a `failure` row for a refusal or an exception, and no
     delivery row (`rendered`) for a served answer on REST; the MCP tools add
     the generic `mcp.<tool>` success row. An auditor tells the twin from the
     panel by `result`. The two strict exception pins for the result rows
     are removed. `BASELINE_UNTWINNED` goes 196 to 194 and
     `BASELINE_GENERIC_PLANNED` 68 to 66 (the two retired exceptions stay
     untwinned, so only the two flipped rows move the first count). The 2026-10-22
     entry's UI-only list of 23 exceptions becomes 21; the remaining 21 keep the
     shared revisit date of the #5955 waiver, which this entry does not move
     (that is the owner's decision). The rows' gate-parity check (check 6) now
     evaluates both pairs for the first time and agrees with no allowlist entry:
     the first REST gate is the scoped `GuaranteedState:Read` the MCP tool's
     `confined` label names, and the second REST gate, the scoped
     `Execution:Execute` check, is matched by the same call in the MCP handler.
     `GATE_PARITY_NO_GATE_MAX` (16) and `GATE_PARITY_KNOWN_MISMATCHES_MAX` (7) do
     not move.
     - **Owner ruling 1 (2026-12-07, Dave): dispatch as the caller.** Both
       reads dispatch the canned `echo`/`sql` query AS THE CALLER, so the
       dispatch chokepoint also requires the global `Infrastructure:Read` that
       pair is classified under (the dashboard cards dispatch as the server's
       own system caller and do not).
     - **Owner ruling 2 (2026-12-07, Dave): no service-scoped caller.** A
       service-scoped token is refused outright (403, reason
       `service_scoped_refused`, one failure audit row), as the cards refuse
       it; the live-read service ceiling is not consulted and its kind table
       gains no row. Both reads are audited before dispatch and fail closed.
     - **Owner ruling 3 (2026-12-07, Dave): one change for both reads.** The
       two routes and the two tools ship together on one registration shape, so
       they cannot drift.
     - **Owner ruling 4 (2026-12-07, Dave): no `window` parameter.** Perf is
       the device's last 48 hourly rollups and procperf the fixed last 24
       hours; neither takes a body or a query parameter.
     - **Who can use the twins.** With RBAC on: the scoped
       `GuaranteedState:Read` and `Execution:Execute` grants for the device and
       the global `Infrastructure:Read` of the `echo`/`sql` pair. The seeded
       `Administrator` and `ITServiceOwner` roles hold it; `Viewer` is
       excluded and `Operator` is refused. Group-scope assignment accepts
       `Operator` and `Viewer` only, so no group-confined principal passes the
       twin (the dashboard panel, which dispatches as the system, is still
       reachable by a group-scoped operator). With RBAC off the twins are
       admin-only (the legacy branch passes a Read for any authenticated user
       and requires the admin role for the Execute). "Twinned" in the ledger
       therefore records reachability by a caller holding the global grant, not
       parity of audience with the dashboard.
     - **Supersedes a count.** The earlier statement that "all three
       `kLiveRead` holders" refuse a new wait during shutdown is superseded:
       there are now five holders (the REST live route, the MCP
       `get_device_live` tool, the quarantine release wait, and the two DEX
       reads, `perf-live` and `procperf-live`, on REST and MCP as one shared
       flow each). All of them refuse or skip a new wait once draining.

   - **2026-12-08 - the file search job routes (`POST /api/v1/file-search/jobs`,
     `GET /api/v1/file-search/jobs/{id}` and `POST
     /api/v1/file-search/jobs/{id}/cancel`) are REST only for now; their MCP
     twins are owed and recorded as an exception.** The routes create, read and
     cancel a fleet file search job. A creator who is an administrator runs the
     job on that role; anyone else asks for an approval, a different person
     approves it, and the creator spends it in the request that creates the job.
     The routed invariant is "REST and MCP, or a recorded ledger exception", so
     the absent tools are recorded rather than left implicit. The exception and
     its revisit date were ruled for this change on 2026-12-08, and this entry
     records that ruling.
     - **A dated exception.** The three v1-keyed rows
       `post.api-v1-file-search-jobs`, `get.api-v1-file-search-jobs-param` and
       `post.api-v1-file-search-jobs-param-cancel` in
       `scripts/ci/api-parity/executions.json` read
       `exception:#8532 revisit:2027-01-31`, are pinned in
       `STRICT_EXCEPTION_PINS`, and count untwinned, which is why
       `BASELINE_UNTWINNED` rose by three (196 to 199). The gate's strict row
       shape needs an issue number and no issue tracks these tools yet:
       #8532 (the MCP `list_pending_approvals` continuation marker) is named only
       to satisfy that shape and does not track them. The tracker is filed once
       this change is on dev; the three rows, their three pins, the baseline
       comment in `check-api-parity.py`, this entry and the parity ledger
       paragraph then take its number in one docs-only change. The rows are
       retired, and the baseline lowered, when the tools land. A tool reuses the same
       `FileSearchJobRunner` entry points (`create`, `precheck`, `cancel` and
       `view`), so the gate, the approval flow and the audit rows are specified
       once, and it refuses an engine principal before it starts a job.
     - **The exception relaxes no control.** Each route requires the global
       `Execution:Execute` grant and refuses a service-scoped token and an engine
       principal. The runner owns the administrator-or-approval rule, and writes a `requested`
       audit row
       before it stores a job, refusing the request when that row cannot be
       stored. The parity ledger carries the matching paragraph
       (`docs/api-parity-ledger.md`, "File search job routes with their MCP twins
       owed"). Wire reference: `docs/user-manual/rest-api.md`; audit rows:
       `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-12-10 - the file search job results route (`GET
     /api/v1/file-search/jobs/{id}/results`) is REST only for now; its MCP twin
     is owed, tracked by #10065, and recorded as an exception.** The route
     serves a page of the stored match rows of a job and the verdict of each
     device. It is the one reader of those rows, and it is audited: a served page, and a
     refusal for a caller who is neither the creator nor an administrator, a check
     that could not be answered, a service-scoped token, an engine principal or a
     changed principal, writes a `file_search_job.results` row
     (`docs/user-manual/audit-log.md`). The exception and its revisit date were
     ruled for this change on 2026-12-10, and this entry records that ruling.
     - **A dated exception.** The v1-keyed row
       `get.api-v1-file-search-jobs-param-results` in
       `scripts/ci/api-parity/executions.json` reads
       `exception:#10065 revisit:2027-01-31`, is pinned in
       `STRICT_EXCEPTION_PINS`, and counts untwinned, which is why
       `BASELINE_UNTWINNED` rose by one (197 to 198). The tool is retired from
       this list, and the baseline lowered, when it lands. It calls
       `FileSearchJobRunner::results`, so the authority check and the audit rows are
       specified once, and it refuses an engine principal.
     - **The exception relaxes no control.** The route requires the global
       `Execution:Execute` grant and refuses a service-scoped token and an engine
       principal. The route requires `Response:Read` and returns the rows of the devices that
       grant covers (the rows are ordinary results, owner ruling 2026-12-15), and
       the runner answers a caller who is not an administrator the same 404 for
       another creator's job and for an unknown id. The parity ledger carries the
       matching paragraph (`docs/api-parity-ledger.md`, "File search job results
       route with its MCP twin owed"). Wire reference:
       `docs/user-manual/rest-api.md`; audit rows: `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-12-11 - the four file search job tools land, and the four file
     search job exception rows are retired.** `create_file_search_job`,
     `get_file_search_job`, `cancel_file_search_job` and
     `get_file_search_job_results` are the MCP twins of `POST
     /api/v1/file-search/jobs`, `GET /api/v1/file-search/jobs/{id}`, `POST
     /api/v1/file-search/jobs/{id}/cancel` and `GET
     /api/v1/file-search/jobs/{id}/results`. #10065 tracks all four. The
     v1-keyed rows `post.api-v1-file-search-jobs`,
     `get.api-v1-file-search-jobs-param`,
     `post.api-v1-file-search-jobs-param-cancel` and
     `get.api-v1-file-search-jobs-param-results` and their pins are removed, and
     `BASELINE_UNTWINNED` falls by four (196 to 192). The 2026-12-08 and
     2026-12-10 entries are not edited; this entry supersedes their statements
     that the tools are owed. The tools call the same ports as the routes, so
     there is one create sequence, one place an approval is minted or spent and
     one set of `file_search_job.*` audit rows.
     - **Three owner rulings.** At the supervised tier a create needs exactly
       one approval, the job's own; a supervised-tier administrator needs it
       too, and no MCP ticket is minted. The operator tier is unchanged. Cancel
       needs no approval at the supervised tier. Status and results need no
       approval at the supervised tier; they take the same permissions as the
       routes (results `Response:Read` too), and `readonly` is refused as on
       the routes.
     - **The gate model.** `kApprovalExemptTools` (`mcp_policy.hpp`) holds
       three names: `cancel_execution`, `create_file_search_job` and
       `cancel_file_search_job`. The two reads are declared
       `{Execution, Read}` in the tool security table with the
       `Execution:Execute` check in the handler, so `--mcp-read-only` serves
       them and refuses create and cancel. The routes refuse a supervised-tier
       token on all four, so for that tier the tools admit more than the routes:
       a recorded difference.
     - **MCP page budget.** An MCP results page is cut at 1 MiB of stored row
       bytes (the route: 4 MiB), always holds its first entry, and one answer is
       at most 4 MiB, not counting the caller's request id.
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-12-13 - Guardian fleet status `errored_rules` changes meaning in
     place (#7553).** `GET /api/v1/guaranteed-state/status` and MCP
     `get_guardian_status` count a rule in `errored_rules` only when an online
     agent reports it errored; `offline_errored_rules` is new. The per-agent
     route and tool keep their counts and add `agent_online`. All four answer a
     retryable `503` (MCP: an error) when agent presence cannot be read.
     - **Owner rulings 2026-12-13.** Online-only `errored_rules` with a separate
       offline figure on REST, MCP and the dashboard; per-agent counts kept;
       "online" means a session on any replica for REST and MCP, while the
       dashboard stays on its own server's sessions.
     - **Versioning basis.** A change to a field's semantics is breaking under
       `docs/api-versioning-policy.md`. It ships in place, on `/api/v1` and
       under the same tool name, without a deprecation window. Owner ruling
       2026-12-13: the product is pre-production with no external consumer yet,
       so the version increment is waived for this change. The announcement is
       the `Breaking` changelog fragment and the upgrade note in
       `docs/user-manual/upgrading.md`.
     - **Earlier statement superseded.** The 2026-08-15 entry says no MCP tool
       reads `errored_rules`; `get_guardian_status` does. That entry is not
       edited.
   - **2026-12-13 - the execution target list route (`GET
     /api/v1/executions/{id}/targets`) is REST only for now; its MCP twin is
     owed and recorded as an exception.** The route serves one page of a run's
     recorded target list, including the devices the dispatch never reached
     (offline, not_sent, withheld, quarantined): they have no per-device status
     row, so they never appear in the per-device expansion of `GET
     /api/v1/executions/{id}`. It is audited: a served page writes one
     `execution.targets.fetch` row, and a caller whose fleet-read scope is
     engaged and who asks about a run it cannot see writes a denied row of the
     same verb (`docs/user-manual/audit-log.md`). The routed invariant is "REST
     and MCP, or a recorded ledger exception", so the absent tool is recorded
     rather than left implicit. The owner ruled the exception for this change
     on 2026-12-13, and this entry records that ruling; the revisit date is the
     one the file search entries above use, and moves with the row.
     - **A dated exception.** The v1-keyed row
       `get.api-v1-executions-param-targets` in
       `scripts/ci/api-parity/executions.json` reads
       `exception:#5963 revisit:2027-01-31`, is pinned in
       `STRICT_EXCEPTION_PINS`, and counts untwinned, which is why
       `BASELINE_UNTWINNED` rose by one (189 to 190). #5963 is the standing
       tracker for REST routes that have no MCP tool; this route is added to its
       table once this change is on dev. The row is retired, and the baseline
       lowered, when the tool lands. The tool calls
       `ExecutionTracker::get_targets_checked` and `execution_targets_visible`,
       so the admission rule and the audit row are specified once.
     - **The exception relaxes no control.** The route requires the fleet-read
       check (`Execution:Read`), applies the caller's scope in the query before
       the page limit, answers a run that does not exist and a run the caller
       cannot see with the same 404, never admits a service-scoped token because
       its minting account dispatched the run, and answers 503 without rows when
       the audit row of a served page cannot be saved. The parity ledger carries
       the matching paragraph (`docs/api-parity-ledger.md`, "Execution target
       list route with its MCP twin owed"). Wire reference:
       `docs/user-manual/rest-api.md`; audit row:
       `docs/user-manual/audit-log.md`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-12-13 - the file search start-token retry (#8890) is answered only
     for a first step that MCP `execute_instruction` dispatched under an
     approval; it has no REST twin, and the REST route to an approved search is
     the file search job.** A first step of `files.search`, `files.search_dir`
     or `files.find_by_hash` that is `busy` or `failed` answers one start token, which the approved caller sends back
     with the same `approval_id` and arguments to run the search again under
     the spent approval. The routed invariant is "REST and MCP, or a recorded
     ledger exception", so the absent REST path is recorded here.
     - **What the code shows.** The device answers a start token only for a
       call that carries the reserved `approval_binding` parameter. The server
       sets it from `DispatchCaller::continuation_binding`, and the MCP
       `execute_instruction` handler is the one place that sets that field, only
       beside its `Ticket` stamp (`mcp_server.cpp`; the `binding-wiring` rule of
       `tests/test_file_search_source_tripwire.py` pins the single stamp, its one
       argument to the dispatch chokepoint and the plugin's one read). REST's
       execute routes redeem no ticket for a raw plugin action
       (`dispatch_caller.hpp`, site 2: "REST has no ticket flow"), so they have
       no spent approval to retry under.
     - **The REST route to an approved search is the file search job.** The job
       runs `files.search` only, so an approved `search_dir` or `find_by_hash`
       has the MCP path alone. Its tick sets no binding (`dispatch_caller.hpp`, site 4), so the device
       answers it no start token, and the runner retries a first slice itself
       (`file_search_job_rules.hpp`, `next_device_step`): a `busy` answer is not
       a stall and ends a device only after 120 in a row (`busy_limit`); a
       `failed` answer is one stall and the third ends the device `failed`.
     - **The exception relaxes no control.** The start token rides the same
       cover as any cursor: the same principal, the same arguments and the
       cover window, with no new call of `ApprovalManager::covers_continuation`.
       It opens only for the binding of the approval and the approved caller.
       Design: `docs/security-reviews/1398-dispatch-approval-gate-design.md`
       (the `continuation_binding` paragraph); wire reference:
       `docs/user-manual/mcp.md` ("Retrying a first step").
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-12-14 - `list_device_actions` refuses an engine credential that
     `GET /api/v1/hardware/{id}/actions` admits (#2146).** The two read the same
     list behind the same pair, `Inventory:Read` and `Execution:Execute` on the
     device. Apart from `/mcp/v1/` admission, which refuses a tierless
     credential for every tool (#4309), they differ for this one caller class.
     - **What the code shows.** An engine credential's MCP tier is always
       `readonly` (`api_token_store.cpp`). The REST route's scoped gate decides
       an engine principal by its RBAC grants before any tier check. The MCP
       handler checks the tier first, which refuses `Execution:Execute` to
       `readonly`, and its remediation names the REST route
       (`mcp_server.cpp`). Pinned in `test_mcp_hardware_actions.cpp`.
     - **The exception relaxes no control.** MCP is the narrower surface, REST
       still requires both grants for the device, and neither surface
       dispatches anything.
     - Recorded by the change author; ADR-owner acceptance pending.
   - **2026-12-15 - the execution target list route has its MCP twin,
     `get_execution_targets`; the 2026-12-13 exception for it is retired.** The
     tool gates on the same fleet-read check (`Execution:Read`), reads through
     `ExecutionTracker::get_targets_checked`, admits through
     `execution_targets_visible`, writes the same `execution.targets.fetch`
     verb and builds its body with the route's builder
     (`execution_targets_page_json`). The exception row, its
     `STRICT_EXCEPTION_PINS` entry and the ledger paragraph that recorded the
     tool as owed are removed, and `BASELINE_UNTWINNED` falls by one (189 to
     188). The surfaces differ as follows.
     - **Input is strict.** A `limit` outside 1 to 1000 and an argument the
       tool does not know are refused; the route clamps the limit.
     - **Filters are JSON arrays** (`disposition`, `outcome`), where the route
       takes comma-separated query parameters. The filter vocabulary is the
       same on both, `none` included. The tool takes 1 to 8 `disposition`
       items and 1 to 9 `outcome` items; the route sets no count on its
       tokens, repeats included.
     - **A served page writes two audit rows,** `execution.targets.fetch` and
       the generic `mcp.get_execution_targets`, and serves no rows when either
       cannot be saved. The route writes the first only.
     - **A lost denied row is reported as `error.data.audit_persisted:false`,**
       where the route sets `Sec-Audit-Failed: true`.
     - **The success row detail differs.** The tool writes
       `surface=mcp rows=<n>`, with no correlation id; the route writes
       `REST target list cid=<id> rows=<n>`.
     - Recorded by the change author; ADR-owner acceptance pending.

   - **2026-12-16 (outbound connection writes, REST only, #9381).** `POST /api/v1/outbound/connections`,
     `PUT` and `DELETE /api/v1/outbound/connections/{id}` and `POST .../{id}/pause` and `.../resume`
     have no MCP twin, by the owner's ruling of 2026-12-16: MCP never creates, changes, pauses or
     deletes an outbound connection and never handles its credential. MCP has the two reads,
     `list_outbound_connections` and `get_outbound_connection`. Ledgered as five v1-keyed
     `exception:#9381 revisit:2027-03-31` rows in `scripts/ci/api-parity/other.json`. The same
     connections surface has no definitions catalogue on REST or MCP yet: an operator names
     definitions by pack and id (tracked in #10490). Approved by the owner of the outbound REST
     engine work on 2026-12-18, recorded on #6700. The TLS trust settings (`tls`) are read on both
     surfaces, and the MCP read gives less: it returns only whether a custom CA is set, the number of pins, the
     version floor, whether a client certificate is set (`client_certificate`) and its end date
     (`client_certificate_not_after`), so the certificates, the pins, the client certificate text and its
     digest, and the key's name are read over REST only. The key itself has no route and no tool: the key file is
     placed on the server's disk by an operator and never crosses REST or MCP (ADR-0077 item 14).

   - **Outbound connection credential rotation, REST only (#9381, #11110).** `POST
     /api/v1/outbound/connections/{id}/credential/stage`, `.../credential/promote`,
     `.../credential/discard` and `.../credential/test` have no MCP twin: MCP never stages, promotes,
     discards or tests a credential and never handles one, as for the five connection writes above. The
     test asks the connection's token endpoint for one token with the staged OAuth credential and
     reports one of four fixed results. Ledgered as four v1-keyed
     `exception:#9381 revisit:2027-03-31` rows in `scripts/ci/api-parity/other.json`. Tracked as
     #9381 and #11110, to be revisited by 2027-03-31. Approved by the owner of the outbound REST engine work
     (the test on 2026-12-29).

   - **2026-12-31 (stored outbound packs: the content route, REST only, #10490).** `GET
     /api/v1/outbound/packs` and `GET /api/v1/outbound/packs/{id}` have the MCP twins `list_outbound_packs`
     and `get_outbound_pack`. `GET /api/v1/outbound/packs/{id}/content` (the exact stored bytes of a pack
     version, up to 1 MiB, as an attachment) has no MCP twin: the bytes are a file download that carries
     text the pack's author wrote, and MCP answers with structured results. This entry is dated after the connections
     entry above and does not change it: the definitions catalogue that entry names as missing is the stored packs read
     here. The two MCP reads leave out
     what a person outside this server may have written (each definition's request path, `source_ref`,
     `recorded_by`) and name the omitted fields in the answer. Ledgered as one v1-keyed
     `exception:#10490 revisit:2027-03-31` row in `scripts/ci/api-parity/other.json`. The MCP reads are
     `OutboundPack:Read`, the securable of the three routes. The exception is recorded in this ledger
     (#10490, revisit 2027-03-31); ADR-owner acceptance is pending.

## Interim rules (until the named follow-ups ship)

- **No engine principal class exists** until the auth-architecture follow-up lands. Until then, integrations authenticate as themselves via existing API tokens, and the server accepts **no** on-behalf-of assertion on any surface — any such header/field is rejected, not ignored.
- **No engine principal may be enabled in production until a minimum per-principal concurrency/quota cap exists.** The rate-limit mechanism is deferred; this interlock is not.
- **No engine credentials are issued to external parties before a published API versioning/deprecation policy exists.** Otherwise the first BYO-engine customer freezes whatever surface shape exists that day.
- If delegation ships incrementally, audit rows produced before verification is enforceable carry `delegation_verification_status=unverified` — the works-council/SOC 2 consequence below is conditional on verified delegation, and unverified rows must never be presented as attribution evidence.

## Out of scope (deliberately deferred)

- **Egress primitives** (durable/replayable event subscription, changed-since bulk sync for engines). Anticipated, not committed; the design lands with the first module's scoping (Decision 6) and must evaluate at least two consumer archetypes (batch join, streaming) even if only one ships. ADR-0021 work should avoid *precluding* external subscription in event-spine shapes, without building for it.
- Use-case engine host stack, packaging, and repo layout.
- Dashboard migration sequencing.
- Delegation token mechanics (auth-architecture follow-up; includes principal granularity, lifetime ceilings, the self-target-guard extension).
- Consumer rate limiting / quota design (mechanism only — the production interlock above is decided now).
- **Server-only topology** (no first-party engine) as a distinct supported deployment — test-surface and support-matrix implications.
- **Customer-facing integration assurance package** for BYO-engine consumers: conformance suite, sandbox/test environment, security-questionnaire language covering third-party principals.
- Published SLO numbers per surface (availability/latency). Decision 3 commits contract *stability* (versioning, back-compat, error envelopes), not SLO publication.

## Consequences

- **API surface becomes a product contract.** New REST/MCP surface added from now on (including during the ADR-0021 rebuild) is designed as externally consumable: versioned, discoverable, honest error envelopes (A2–A4). Compatibility posture: additive-preferred immediately; a formal compatibility freeze and deprecation policy must be published before the first external engine credential (see Interim rules); MCP tool versioning is part of that policy.
- **Governance gains a standing review question** for every **new or changed** server capability (grandfathered surfaces answer via the exception ledger, not ad hoc): *"Is every behavior of this capability reachable by an authenticated external principal over versioned REST **and** MCP (or a recorded exception), discoverable (A2/A3), with the A4 error envelope, no in-process-only behavior, and RBAC/audit enforced at the API?"* A "no" on any clause is a design defect.
- **ADR-0021 reconciliation.** 0021's sovereign consumers (Guardian, DEX, Reflex) are sovereign within core *mechanism* — agent detection, event spine, compiled policy wire all sit core-side of Decision 2's test. Their read-model dashboards are strangler targets; migrating in this direction is the declared intent — new work on these consumers should move toward the boundary, not deepen coupling to core.
- **Store ownership follows the layer.** Postgres migration under ADR-0006/0012 confers no core permanence: a store whose sole consumer is an interpretation layer moves out with that layer; until then, engines reach its data only via the versioned API (bulk egress deferred).
- **Capacity and isolation become first-class.** The headless shift moves all UI and engine reads onto the same finite HTTP + PG-pool path as the agent control plane (one shared bounded `PgPool`, ADR-0012). API-serving capacity becomes an explicit SLO input before any engine GAs, and whether API-serving and the agent control plane need separate resource budgets (pool/thread) is a tracked follow-up before engine GA — a hot-polling engine must not be able to starve heartbeat ingest or command dispatch. Request metrics for the surface carry a low-cardinality `principal_class` label (human / agent / engine, plus `none` for unauthenticated requests as shipped — see execution plan PR 1.2); per-principal identity stays in the audit envelope per `docs/observability-conventions.md`.
- **Ship shape (eventual):** headless `yuzu-server` (with thin admin console) as a supported standalone deploy; first-party engine as a separate artifact customers may take, replace, or omit. The first-party engine declares a min/max supported server API version and refuses to start outside it.
- **Data-processor status:** an engine holding a synced copy of fleet or behavioral data is a data processor in its own right; retention/deletion/DPA obligations for that copy fall to the engine operator and are not discharged by this ADR — SOC 2 Workstream E tracks this.
- **Works-council / SOC 2 posture is designed to improve** — one audit chokepoint recording every server-mediated actor (human, agent daemon, engine, engine-for-operator) — **contingent on** the delegation follow-up shipping server-verifiable delegation and the Decision 5 audit-row fields. It is not a completed control, and engine-internal redistribution of synced data remains outside this chokepoint (see Decision 5's perimeter caveat). Engine-principal credential lifecycle lands in SOC 2 Workstream B.

## Acceptance note (2026-09-07)

Accepted (tracking issue #4099). Shipped in-server: `on_behalf_guard.hpp`, `grpc_on_behalf_interceptor.hpp` (registered via `SetInterceptorCreators`, `server.cpp:7157-7166`), `principal_class.hpp`, `engine_principal_store.{hpp,cpp}`, `principal_quota_gate.hpp`, and the `StreamBudget` admission cap give Decisions 1–4 a live substrate to bind against. Accepted children ADR-0031 (`engine_principal_store`, builds-on), ADR-0031 (`presentation-core-engine-decomposition`, amends Decision 6), ADR-0032 and ADR-0033 (both depends-on) already rest on this ADR; acceptance closes that inversion.

Phase 7 (the vuln-management strangler re-home into a use-case engine under `engines/`, `docs/adr-1005-execution-plan.md`) has NOT started — no `engines/` directory exists. Grandfathered surface #2 is unchanged by this acceptance: it covers only the shipped NVD sync/matching and the absorbed ADR-0023 and ADR-4001 designed scopes, placement-only, outside-by-default beyond them (rider (b): ADR-4002 not absorbed). The remaining vuln ADRs (0001/0002/0005/0029/4002/4003/4004) are deferred into that future engine, not withdrawn, and are NOT grandfathered — each faces Decision 2 fresh at implementation. ADR-0028 (component inventory) is agent-side collection mechanism: deferred, but it stays core under Decision 2 and is not engine scope.

Interim rules at acceptance: rule 1's "no engine principal class" clause is discharged by ADR-0031 (`engine_principal_store`) while its on-behalf-of ban remains live (`on_behalf_guard.hpp`, unamended by ADR-0032); rule 2 is discharged by `principal_quota_gate.hpp`; rule 3 is discharged by the published `docs/api-versioning-policy.md`; rule 4 (unverified-delegation audit marking) remains live and conditional on the delegation follow-up. Decisions 1–4 bind prospectively from 2026-09-07.

## Appendix — Decision 2 boundary verdicts

Maintainer verdicts on mechanism-vs-interpretation disputes, as Decision 2 provides. Each entry binds for the **class** it names, not only the case that raised it.

| Date | Class | Verdict | Raised by |
|---|---|---|---|
| 2026-10-03 | **Connectors** — collection of **estate facts** from an external source that is not an agent daemon (a network element over gNMI, a management system's inventory, a file upload). An *estate fact* is a fact about the customer's own estate; external **domain data** (vulnerability feeds, threat intelligence, CVE/threat catalogues) is not one and stays engine territory under the tiebreaker above — this verdict does not move it. | **Core (mechanism).** Collecting, normalising and storing the facts is core; exposing them is through the versioned REST/MCP surface; **interpreting** them for a purpose (a service diagram, a scoring) remains engine territory by the existing tiebreakers. Settles the roadmap Phase 9 placement question (`docs/roadmap.md`, owner decision 2026-09-07). | ADR-0068 (network-element connector, gNMI via gnmic); PR #5367 |
