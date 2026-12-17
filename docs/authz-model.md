# The authz MODEL (ADR-0033 §2) and per-device dispatch visibility (#1788)

This document covers two related but separable pieces of PR1.4, plus a PR1.9a addition:

1. **The registry-independent authz MODEL** (`server/core/src/authz_model.hpp`) — the
   securable×operation×risk_tier×mcp_tier_class classification a future runtime
   capability-declaration registry (PR1.9) will consume when a Module registers a tool or REST
   route.
2. **The #1788 fix** — closing the `/api/command` per-device visibility gap across all four
   dispatch arms.
3. **PR1.9a: the command capability registry (pure headers) + three new securables** — the
   `plugin.action` classification core PR1.9's registration path will eventually consume, plus the
   live RBAC seed extensions (`PluginConfig`/`PluginSecret`/`UploadGrant`) it needs to not deny an
   Administrator on a fresh RBAC-enabled install (peer finding PLAN-001). See §3 below.

Both PR1.4 pieces live in `authz_model.hpp` because the second reuses the first's shared
`VisibleSet` primitive, but they are independent: the model does not enforce anything, and the
#1788 fix does not depend on the seed catalogue. §3 is a separate PR entirely and lives in its own
headers (`command_capability.hpp` etc.) plus an additive `authz_model.hpp` extension.

## Spine-version assumption

This PR is written against **ADR-0033 as accepted 2026-07-14** (`docs/adr/0033-access-control-spine.md`,
"design-only, binds prospectively"). Alex accepted the rework risk of building against that spine
before the runtime capability-declaration registry (ADR-0033 §2's own stated precondition) exists —
if the ADR is amended before PR1.9 lands, this schema may need a rework pass.

## 1. The authz MODEL

### Vocabulary

- **`securable`** — reuses an existing `RbacStore::list_securable_types()` entry (23 seeded types
  as of #2376's `EnginePrincipal` cut, `rbac_store.cpp:302-348`, read-only reference for this PR)
  wherever one accurately describes the protected resource. A Module minting a genuinely new
  securable is an ADR-0033 §2 escape hatch that
  is **not built yet** — its own stated precondition is the runtime capability-declaration registry,
  which is PR1.9's job, not this one's.
- **`operation`** — `yuzu::server::authz::Operation`. ADR-0033 §2 names "the existing six" as
  Read/Write/Execute/Delete/Approve/Push. `Attest` is a seventh, narrower operation
  (`rbac_store.cpp` seed comment: Periodic Access Reviews, SOC 2 CC6.2) and `Rotate` is an eighth
  (`rbac_store.cpp` seed comment: human API-token self-service rotation, P2 #11, SOC 2 CC6.3) —
  both deliberately excluded from every CRUD loop there, and included in this model's enum for the
  same reason: a capability can genuinely declare either. `Rotate` is additionally DISTINCT from
  `Write` on its own securable (`ApiToken`) — a round-3/4 security finding showed a shared op would
  let an MCP tier allowance for rotation also admit token creation; see `mcp_policy.hpp`'s
  `tier_allows()` operator-tier comment, the single narrative home for that finding.
- **`risk_tier`** — `yuzu::server::authz::RiskTier` (Low/Medium/High/Critical). The routing input
  ADR-0033 §5 (D5)'s future auto-approval policy layer will consume; the ADR does not fix concrete
  thresholds (D5 is explicitly future work), so this is a deliberately small, ordered scale captured
  from day one rather than a speculative rule language. `min_risk_tier_for(operation)` is the one
  rule this PR commits to: a **floor**, so a capability cannot under-declare the risk of an
  inherently sensitive operation class (Delete/Approve/Push floor at High; Write/Execute/Attest/
  Rotate at Medium; Read at Low). Declaring above the floor is always fine.
- **`mcp_tier_class`** — `yuzu::server::authz::McpTierClass` (read/write/execute). ADR-0033 §2: the
  routing input PR1.9 **will** feed into the shipped **tier-before-RBAC** ordering
  (`docs/mcp-server.md`, `mcp_policy.hpp::tier_allows`) so every built-in and declared tool routes
  through one chokepoint, extended, never a parallel one. **Not wired today** — `tier_allows` still
  takes a `std::string_view` and has no knowledge of this type. This is deliberately **not** derived purely from
  `operation` in general: ADR-0033 §1 is explicit that read-vs-effect ("the one typing that must not
  be self-certified") is core's *ratified* mutability class, decided when a Module's capability
  manifest is approved. `default_mcp_tier_class(operation)` is only a convenience for classifying
  this header's own seed catalogue below.

### The PR1.9-facing declaration schema

`CapabilityDeclaration` is the per-capability record PR1.9's registration path will populate. It
carries the securable×operation×risk_tier×mcp_tier_class quadruple this PR defines, plus the fields
ADR-1005/ADR-0032 require of **every** capability — the versioned REST twin, the MCP twin (or a
recorded ADR-1005 ledger exception), the `/api/v1/openapi.json` + MCP `tools/list` discovery entry,
the A4 error envelope, agentic-context annotations (track 2g), and `data_class` + `audit_verb`
(ADR-0032 Decision 11). This schema **references** those obligations as fields to populate at
registration — it does not redefine the platform mechanisms themselves, which stay governed by
ADR-1005/ADR-0032 and `rest_a4_envelope.hpp`.

`CapabilityDeclaration::is_valid()` **expresses** ADR-0033 §2's "undeclared means the capability
does not exist — never defaults to read": a missing `securable`/`discovery_entry`/`data_class`/
`audit_verb`, a `risk_tier` below its operation's floor, or **either** REST/MCP twin absent with no
recorded exception all fail validation. Once PR1.9 adds the registration path, a Module registration
that fails it must not register on **any** surface.

**It enforces nothing today.** `is_valid()` has zero production callers — the whole §2 half of
`authz_model.hpp` is reachable only from `test_authz_model.cpp`. That is the deliberate
shipped-incomplete state this section's own opening states ("the model does not enforce anything");
the future tense above is load-bearing, because a reader who takes this as a live control would
believe a capability registration is validated when nothing calls the validator.

There is deliberately **no `execute_roles` field** (or any role-shaped field) — which principals
hold `operation` on `securable` stays entirely in `RbacStore`'s `role_permissions` table. This model
classifies a capability; it never grants one.

### Seed catalogue

`kSeedCatalogue` is eight representative rows, not a full mirror of `RbacStore`'s 39 securables × 8
operations — it exists so PR1.9 has real rows to migrate and so this header's own tests exercise
`is_valid`, not to be the registry itself. It includes an ordinary CRUD read (`Response:Read`), a
`Tag:Write` (mirrors `mcp_policy.hpp`'s existing Tag special-case), `Execution:Execute` (the
combination the #1788 fix below narrows), the Guardian-only `Push` narrow op
(`GuaranteedState:Push`), — required by this PR's spec — `AccessReview:Attest`, deliberately
outside every CRUD loop, exactly as seeded in `rbac_store.cpp`, and three later additions:
`PluginConfig:Write`, `PluginSecret:Write` and `UploadGrant:Write`.

### Composition with the frozen #1715 lattice

This model **never re-decides** the frozen #1715 combining lattice or the single INV-7 resolver
`RbacStore` already ships (cross-boundary combining is additive/OR; a global allow overrides a group
deny; a global deny does not override a group allow; deny-overrides applies only within a single
group). It classifies securables/operations/risk-tiers and composes strictly on top, via
`RbacStore`'s existing public API (`check_permission`, `visible_agents_for_permission`,
`check_scoped_permission`, `authorize_list_read`) — never the private `resolve_perm_groups`/
`PermGroups`.

## 2. Closing #1788: per-device visibility on every operator dispatch arm

### The gap

`/api/command` (`command_routes.cpp` as of #2557, moved out of `server.cpp`; referenced at the handler's `#1788` comment) base-gates a single,
possibly-**global** `Execution:Execute` permission and then dispatches through one of four arms:

1. **Ids** — an explicit `agent_ids` list.
2. **Broadcast** — the published `__all__` ground scope.
3. **Group** — `group:<id>`, resolved via `ManagementGroupStore::get_members`.
4. **Scope** — a scope DSL expression, resolved via `AgentRegistry::evaluate_scope`.

None of the four narrowed the actual send set to the operator's own visibility. This has **one
live consequence and one forward-wired one**, which the fix below deliberately closes together:

- **Live (the exploit #1788 actually closes):** a **service-scoped token** reaches this route because
  `require_permission` admits it via the `ITServiceOwner` role's `Execution:Execute` grant —
  independent of the minting principal's own grants (`auth_routes.cpp`
  `RbacStore::role_permission_allowed_checked("ITServiceOwner", …)` via `authz::service_ceiling_check`). So before this fix the token dispatched to the
  whole fleet through any arm, most directly by naming a foreign-service device in `agent_ids`,
  ignoring the very confinement `require_scoped_permission` enforces per-target on the non-generic
  paths. (Separately, because the minter *may* also hold a global `Execution:Execute` grant, the
  visibility composition below checks the service scope **first** — CDX-001 — so that grant cannot
  make the token unfiltered.)
- **Forward-wired (correct-but-currently-unreachable):** a purely **management-group-confined**
  operator holds *no* global `Execution:Execute` grant, so the base `require_permission` gate above
  **already denies them** before any arm runs (ADR-0017 records this as the World-A "correct-but-
  unreachable" gap). The per-agent narrowing below therefore changes nothing for that principal
  *today*; it composes correctly for when the ADR-0017 list-admit gate (#1714/#1715) makes such a
  caller reachable. The changelog should not be read as evidence a live management-group exploit was
  closed — it was not; the service-token arm is the live fix.

### The fix

`server.cpp` derives **one** permission-specific visible set — `yuzu::server::authz::VisibleSet`,
`std::nullopt` meaning "unfiltered" — right after the existing destructive-action block and before
any dispatch arm runs:

- A **service-scoped token** (`Session::token_scope_service` non-empty) is resolved **first** and is
  **never unfiltered**: it attenuates to exactly its own service's agents
  (`TagStore::agents_with_tag("service", …)`), and that confinement takes precedence over any global
  `Execution:Execute` grant the minting username holds (an administrator minting a service-A token
  must still be confined to service A, not reach the whole fleet — CDX-001). The tag store being
  unavailable fails closed to the empty set.
- An **engine principal** (`ExecVisibleFacts::principal_is_engine`) is resolved next, RBAC-only:
  with RBAC off the set is present-EMPTY (deny-all, never `nullopt`); with a global grant it is
  unfiltered; otherwise its ADR-0017 scoped set. JIT elevation does not apply to it.
- Otherwise, for a non-engine caller, if the operator holds `Execution:Execute` **globally** (`RbacStore::check_permission`),
  or reaches the route via JIT admin elevation (`auth::is_elevated`) — both of which
  `require_permission` above already treats as full access without a matching `principal_roles` row —
  the set is unfiltered. This mirrors `RbacStore::check_scoped_permission`'s own internal order
  (global first) so a global ALLOW keeps overriding a group deny (#1715(b)), rather than this fix
  inventing a second, divergent order.
- Otherwise, the set is `RbacStore::visible_agents_for_permission(user, "Execution", "Execute",
  mgmt_store)` — the ADR-0017 per-agent visible set. Any store error narrows to "nothing visible",
  never "everything" (fail-closed).

Every dispatch arm then intersects its own already-resolved target list against this set via the
shared, pure `yuzu::server::authz::in_scope` / `filter_to_scope` primitives before calling
`send_to`:

- **Ids** — `agent_ids` is filtered directly.
- **Group** — each resolved member is checked before `send_to`.
- **Scope** — `evaluate_scope`'s matched ids are filtered directly.
- **Broadcast** (both the named `__all__` arm and the untargeted-omission fallthrough, #2500) — a
  shared `dispatch_broadcast` closure sends to `AgentRegistry::send_to_all` only when unfiltered;
  otherwise it walks the currently-known agent ids (`AgentRegistry::to_json_obj`) and sends only to
  those in scope.

A hidden id is **silently dropped**, the same posture the Scope/Group arms already had for an id
that resolves to nothing (a 503 "failed to send command to any agent" only if the visibility filter
empties the *entire* resolved set) — this fix narrows the send set, it does not add a new error
shape.

### Where the decision lives, and which surfaces route through it

Two functions, each with exactly one implementation:

| | Function | Decides |
|---|---|---|
| Which arm | `classify_dispatch_arm` (`dispatch_target_shape.hpp`) | Group / Scope / Ids / Broadcast / None |
| Who is reached | `dispatch_confined_arms` (`dispatch_confined_arms.hpp`) | the per-arm `VisibleSet` intersection |

Every OPERATOR dispatch surface reaches the second through one of two callers —
`ServerImpl::dispatch_confined` (the shared closure behind MCP `execute_instruction` /
`execute_bundle`, the dashboard execute and Echo `purge_source` routes, the per-device DEX live
query, the three async result-set producers (`POST /api/v1/result-sets/from-echo-query`,
`/from-instruction-result`, `/{id}/re-eval`), and `POST /api/instructions|workflows/{id}/execute`)
or `command_routes.cpp`'s `/api/command` handler (moved out of server.cpp by #2557). Those two
callers legitimately differ in how they RESOLVE targets (management-group store, scope engine,
principal from a live session versus an execution row) and in how they report failure
(`/api/command` answers 400/503; the shared closure has no response object — background runners call
it). They do not differ in who gets reached, and that is the part now held in one place.

The REST layer reaches the shared closure through `RestApiV1::CommandDispatchFn`, whose signature
**requires** the caller's `VisibleSet`. That is deliberate and load-bearing: the class was formerly
handed the 6-argument SYSTEM closure (`exec_visible` hardcoded `nullopt` — correct for background
engines, never for an operator surface), and the async result-set producers dispatched through it,
so a service-scoped token admitted by their bare global `Execution:Execute` gate reached the whole
fleet. Making the parameter mandatory means the unconfined closure is no longer type-compatible with
the REST registration: a future dispatch caller in that file cannot pick the wrong one. Callers must
not pre-intersect their own target list — for the Scope and Broadcast arms they could not anyway,
since the candidate set lives in the `AgentRegistry`, not the route.

Each surface supplies the caller's set via an `ExecVisibleFn`, derived per request by
`derive_exec_visible`. **An unwired `ExecVisibleFn` substitutes a PRESENT-EMPTY set, never
`nullopt`** — deny-all rather than unfiltered. That asymmetry is the whole fail-closed contract: the
two states are not interchangeable, and treating a missing derivation as "no filter" is precisely
the failure mode being guarded. A harness that wants genuinely unfiltered dispatch wires a callback
**returning** `nullopt`; leaving the callback empty is a missing gate, not a synonym for it.

One refinement on top of that floor, by route class. Where the derivation is defense-in-depth behind
a per-target `scoped_perm_fn` gate (REST bundles, Echo purge, the DEX live query), present-empty is
the whole answer — the primary gate already reports its own absence with a `500`. Where it is the
**only** per-device authorization — the three async result-set producers, which admit on a bare
global gate and then dispatch by scope or `__all__` — an unwired derivation answers an **audited
`500`** instead. Both fail closed; the difference is only whether a misconfigured server can be
distinguished from an empty fleet, and on a route with no other gate it must be.

`broadcast_on_none` is the one thing a caller parameterises: it says what an UNNAMED target means.
The shared closure passes `false` — no target named reaches NOBODY (#2500). Callers whose UI or tool
has already normalised a deliberate whole-fleet selection into empty+empty pass `true`. A new
dispatch caller passes `false` and names `__all__` explicitly.

One deliberate exclusion: the BACKGROUND engines (scheduler, Guardian push, policy evaluator)
dispatch as system with `nullopt`, deferred to the #1714/#1715 core chokepoint.

`quarantine_device` is NOT an unfiltered exclusion — both the MCP tool and the REST twin
(`POST`/`DELETE /api/v1/quarantine`) gate on the per-target `scoped_perm_fn("Security","Execute",
agent_id)` FIRST (CDX-P1-02 brought REST to parity with MCP, which already threads a `{agent_id}` confined
`VisibleSet`); since #6065 PR-Q `POST` then also runs the shared dispatch chokepoint
(`classify_and_authorize_dispatch`), so the scoped gate is no longer the sole gate on creation and a
global grant alone no longer admits a non-administrator (`DELETE` runs the same check for the `release` pair of the firewall plugin; `GET` remains scoped-gate only), and both fail CLOSED — a 500/`kInternalError` — when the scope gate is unwired, never
widening to a global grant. `GET /api/v1/quarantine` is scoped the same way (gov-fix, admit-then-filter
per record via the same `scoped_perm_fn`): a device outside the caller's visible set is dropped from
the list entirely, not merely blocked from write access — closing the asymmetry where a confined
operator could act on a device via POST/DELETE but not see it via GET, and a global `Security:Read`
holder could enumerate devices outside every caller's actionable scope.

### What this fix deliberately preserves

- Every `dispatch_target_shape.hpp` invariant: `__all__` is still the one published spelling of
  broadcast and is **never inferred** from an omitted target; a targeting argument that was
  **supplied** but resolves to nothing is still refused as a 400 before any arm runs (unchanged —
  this fix only touches what happens *after* a target set is already resolved).
- The frozen #1715/INV-7 precedence — this fix calls `RbacStore`'s public resolver-backed API and
  composes on top; it does not touch `rbac_store.{hpp,cpp}` and never reaches the private
  `resolve_perm_groups`.
- The existing destructive-action securable-elevation block (`kDestructiveActionSecurable`), which
  is untouched; its own `ManagementGroupStore`-based `agent_ids` filtering for the destructive-action
  list runs first, and this fix's visibility filter composes on top of whatever `agent_ids` block
  leaves behind (intersecting twice is idempotent).

## 3. PR1.9a: the command capability registry (pure headers) + three new securables

### The classification core

Three new header-only files under `server/core/src/`, zero `server.cpp` involvement:

- **`command_capability.hpp`** — `DispatchClass` (ReadOnly/Mutating/Destructive) and `Mutability`
  (None/Reversible/Irreversible), deliberately independent axes set explicitly per row rather than
  inferred from each other or from `authz::Operation` (same ADR-0033 §1 "not self-certified"
  reasoning as `McpTierClass` in §1 above). `CommandCapability` is a view/enum-only struct — no
  `std::string`, no heap on the lookup path. `CommandCapabilityRegistry` composes SEVERAL
  independently-authored fragments (injected as `std::span`s via its constructor's
  `initializer_list`, stored in a small fixed array — never a file-scope singleton) and exposes
  `classify(plugin, action)`, case-insensitive on both components (matching the lowercase
  normalisation `server.cpp:6360-6368` applies to the action before dispatch, extended here to the
  plugin half too). A miss is `ClassificationError::Unclassified`, **never** a permissive default;
  the same `plugin.action` declared by two fragments is `ClassificationError::Ambiguous`, never
  first-wins.
- **`command_capability_parsers.hpp`** — `normalize_action_key`, `compute_plan_hash` (a
  parameter-insertion-order-invariant plan identity, since it iterates a `std::map` in its natural
  key order), and `encode_dispatch_tag`/`decode_dispatch_tag` for the **frozen** wire grammar
  `v1|<class>|<mutability>|<plan_hash_hex>` (class ∈ {ro,mut,dest}, mutability ∈
  {none,rev,irrev}) — later PRs mirror this exact grammar into the proto comment and put it on the
  wire; this header is the one place that gets to change the spelling.
- **`capability_decls/core_dispatch_capabilities.hpp`** — this package's own fragment: the three
  dispatches the **server issues to itself** (`echo.fleet_snapshot`, `__guard__.push_rules`,
  `asset_tags.sync`), each `system_reserved = true`. Every other plugin's rows live in separate
  per-group fragment headers owned by other packages; none of them are aggregated here.

**Wired to the live dispatch path.** This paragraph previously recorded the registry as
shipped-incomplete and reachable only from `test_command_capability.cpp`; PR1.9c ended that.
`ServerImpl::build_classified_command` (`server.cpp`) constructs a `CommandCapabilityRegistry` over
all six spans — `core_dispatch_capabilities()` plus the five per-group fragment headers — and every
`CommandRequest` the server builds is classified and authorized through it. An unclassified or
ambiguous `plugin.action` is refused there, so the registry is now load-bearing rather than
declarative.

### Three new securables

The declaration model above is not the same thing as the live RBAC seed — `RbacStore::seed_defaults()`
(`rbac_store.cpp:283-375`) independently seeds its own `types[]`/`ops[]` arrays, and a securable
absent from `types[]` cannot receive a default grant (including Administrator's). This PR appends
three securables to both `authz_model.hpp`'s `kSeedCatalogue` (representative `CapabilitySeed` rows)
and `rbac_store.cpp`'s `types[]` (the live seed):

| Securable | Purpose | Example operation |
|---|---|---|
| `PluginConfig` | A plugin's configuration, including its kill-switch flip | `PluginConfig:Write` |
| `PluginSecret` | Plugin secret material (credentials, tokens a plugin holds) | `PluginSecret:Write` |
| `UploadGrant` | The mint/revoke lifecycle of an upload grant (not the file transfer itself — that stays under the existing `FileRetrieval` securable) | `UploadGrant:Write` (mint), `UploadGrant:Delete` (revoke) |

No new `Operation` enumerator — every one of the three maps onto the existing
Read/Write/Execute/Delete/Approve vocabulary, keeping the `rbac_store.cpp` change to three appended
`types[]` strings plus role grants, with `ops[]` untouched byte-for-byte.

Role grants (`rbac_store.cpp` `seed_defaults()`):

| Role | PluginConfig | PluginSecret | UploadGrant |
|---|---|---|---|
| Administrator | Read/Write/Execute/Delete/Approve (existing CRUD loop over `types[]`) | Read/Write/Execute/Delete/Approve | Read/Write/Execute/Delete/Approve |
| PlatformEngineer | Read/Write/Delete | Read/Write/Delete | Read/Write/Delete |
| Operator | Read | **none** | Read |

Operator deliberately never sees `PluginSecret` — secret material stays PlatformEngineer/
Administrator-only, unlike `PluginConfig`/`UploadGrant` where Operator gets read visibility for
day-to-day triage. No other role (Viewer, ITServiceOwner, ApiTokenManager, Reviewer) is touched by
this PR.

`PluginSecret:Read` has one meaning, set by ADR-3011: it authorises a DISPATCH that names a stored
secret. A catalogue row that takes a secret escalates its dispatch to `PluginSecret:Read` (instead
of the row's own securable, with the row's approval gate still applying), and the chokepoint opens
the secret for that one command. No route or MCP tool returns a secret, and `Read` does not list
or reveal whether one is set. Granting it to a role lets that role's holders dispatch any
secret-taking action they may run, to every identity-bound agent the dispatch reaches.

## 4. Wave 7 PR7.2: `Forensics` and `Decommission` (37th/38th securables)

Two more securables appended to `rbac_store.cpp`'s `types[]` (36→38) and its `mcp_server.cpp`
mirror (`kRbacSecurables`):

| Securable | Purpose | Consumed operations | Roles |
|---|---|---|---|
| `Forensics` | Read-only forensic artefact reads (ShimCache/AmCache/Prefetch, application usage (per device, and the fleet aggregate `GET /api/v1/dex/apps/usage` and the MCP tool `get_dex_apps_usage`, which also need `GuaranteedState:Read`), per-app privacy-permission grants, per-account SSH authorized-key fingerprints and sshd settings). Every catalogue row on it is `ExecuteGate::AdminOrApproval` AND single-target (below) — Administrator by default. The stored rows of a dispatched read are served only to a caller who also holds `Forensics:Read` (global only: there is no management-group scoped read tier; the resolver in "Reading the stored rows" below) on top of `Response:Read`: the response store's reads take a required `ResponseTierFilter`, derived from the capability catalogue's `Forensics` plugins (plus the `~unverified` provenance sentinel, below), and pushed into the SQL so caps, counts and aggregates cover only the permitted rows. This replaces the earlier rule that the stored rows follow `Response:Read`. Only the `plugin` is stored with a row, so the filter is per plugin; a plugin that mixed Forensics and ordinary actions would be excluded wholesale until `action` is stored too. The tier is a rule about these plugins' stored rows, not about a kind of data: other plugins (file, registry, WMI and event-log reads, for example) can return comparable information under their own securables, and their stored rows stay under `Response:Read`. | `Read`, plus the unused CRUD-loop ops (harmless, keeps the loop uniform) | Administrator (CRUD via the loop); the read-only `ForensicsAnalyst` role (`Forensics:Read` with `Response:Read`, `Execution:Read` and `Inventory:Read`, fleet-wide assignable only, no Execute and no write); deliberately ABSENT from the Viewer read-list — dispatching a forensic read is never a Viewer-tier operation, and neither is reading its stored results (Viewer holds `Response:Read` but not `Forensics:Read`, so those rows are absent for it) |
| `Decommission` | The whole-device erasure cascade (`DELETE /api/v1/sle/agents/{id}`). Replaces the three-way `SoftwareLicensing`∧`Inventory`∧`GuaranteedState:Delete` conjunction ADR-3018 Decision 9 originally rejected promoting a dedicated securable for. | `Delete` is the ONLY consumed operation — `Read`/`Write`/`Execute`/`Approve` are meaningless on this securable and are never widened onto it | Administrator (CRUD via the loop, PowerManagement/PluginConfig precedent); ITServiceOwner gets a TARGETED `Decommission:Delete` grant only (preserves the population that could decommission under the old conjunction — ITServiceOwner held CRUD on all three of its members). `Decommission:Delete` is also the authority to remove the device's membership rows in every management group, including groups the caller could not otherwise write (owner ruling, Dave Rae, 2026-11-17; ADR-3018 Decision 9 update note): a service-scoped token admitted for a device in its service cannot use the member-removal routes, yet its decommission removes the device from every group, and group-targeted compliance policy, Guardian and collection-settings coverage of the device ends. The groups the device left are recorded in the `sle.agent.decommission` outcome audit row. |

### Reading the stored rows (#4990)

On every operator surface, the decision "may this caller read Forensics-tier rows" is made by ONE resolver (`resolve_forensics_visible`, `forensics_visibility.hpp`) and its answer is tri-state (a stored principal with no request has the twin described after the list):

- **Granted.** A global `Forensics:Read` (decided by `AuthRoutes::probe_permission_unavailable_aware`, the quiet twin of `require_permission` that answers an unavailable authorization read as a `503` instead of the `403` of a refusal, so the topology floor, JIT elevation, engine principals, the MCP tier and service scope all apply as they do for any gate) admits every Forensics row. That is the only way in: the resolver consults no management-group grant, for any caller class.
- **Denied.** No global grant: present-empty, a definitive and silent answer. A `Forensics:Read` grant scoped to a management group (which no supported route can author, and which the resolver does not consult) reads nothing from the stored-response surfaces; the per-device application-usage read (`GET /api/v1/forensics/agents/{id}/app-usage` and MCP `get_agent_app_usage`) is a different data set with its own per-device scoped gate and still honors such a grant held through a custom role for devices in the group (a group row of a built-in role other than `Operator` or `Viewer` confers nothing). A service-scoped token, an MCP-tier token and an engine principal each need the global grant, and a service-scoped token is Denied while the seeded-empty service-scope allow-list stays empty (it is today), whatever the store's state. With RBAC off the floor keeps `Forensics:Read` administrator-only. The resolver is deliberately not modelled on the fleet-read gate, which admits every authenticated caller while enforcement is off.
- **Unknown.** The global permission check could not be completed: the authorization store is not open, its breaker is open, the pool timed out, a role or permission query failed, or a dependency was never wired (`reason` `rbac_unavailable` or `unwired`). It applies to cookie sessions, API tokens, MCP tokens and engine principals. An engine principal is included under a precise condition. Its gate decides through `engine_grant_checked`, the same decision the list-read and fleet-read engine gates use: on a view whose cached flag says RBAC is on (even a stale one) it reads the grant (an explicit grant admits, none gets `403`, a failed read surfaces as the retryable answer where the route opts in); on a view proven fresh and disabled it admits nothing; on a degraded view (the cached flag says RBAC is off and is older than the 5 second stale-serve bound) the enforcement state cannot be confirmed, so no grant is read and the engine is refused, as a retryable answer where the route opts in and otherwise a `403`. An engine has no legacy fallback, so it is never admitted on a grant alone while RBAC may be off. A stale-false view inside the 5 second bound still answers a definitive `403` (it fails closed and discloses nothing). One engine gate still reads the raw `is_rbac_enabled()` flag, `require_scoped_permission`: it is deny-only, fails closed and has the same stale-false window. The username-keyed visibility resolvers (`engine_aware_visibility.hpp`, `RbacStore::authorize_list_read`, `compose_exec_visible`) keep `rbac_enforcement_in_effect`, so a degraded view counts as enforced there and the grant is read; they only narrow visibility or decide dispatch permission. Neither is changed here. The arming check (`schedule_arming_check.hpp`) takes one `rbac_enforcement_label` snapshot: on a degraded view it reads the grant, a held grant permits, and a missing one is an unanswered question rather than a denial, so the schedule runner and the command outbox hold, and so does the file search job runner for a job that reaches the dispatch (its own checks run first: the read-time gate answers Denied to a creator without `Forensics:Read`, and a job whose creator is not an administrator and has no approval, or whose approval does not cover it, ends). A service-scoped token is the exception: under a degraded store it is default-denied (a definitive `403`, so Denied, and the withheld counter does not move). Unknown never admits a row; a machine surface answers a retryable error (A4 `503` with `retry_after_ms` 5000 and no `permission` field on REST, `kInternalError` with `retry_after_ms` on MCP) rather than a partial result, an HTML surface shows a notice, and `yuzu_server_forensics_tier_withheld_total{reason}` counts it. That body shape and counter belong to the Forensics resolver, which runs after the surface's own admission gate (`Response:Read`; `Inventory:Read` and `Execution:Execute` on the Hardware poll). When a whole-store outage fails that earlier gate first, the gate's own answer is returned in its own shape (it can name a `permission`) and the withheld counter does not move. A failed role query is counted as `yuzu_server_rbac_read_degrade_total{reason="query_error"}` and is a failure for the store's breaker (it is the same accounting `get_effective_permissions` uses).

**A stored principal, with no request.** `resolve_forensics_visible_stored` (`forensics_visibility_stored.hpp`) is the second resolver; it has its own header because the session resolver's files hold no store. Its users are the file search job tick, which asks it about the job creator, and a job create (`POST /api/v1/file-search/jobs` or MCP `create_file_search_job`), whose create and approval-subject checks ask it, through the job runner, about the account making the request. It makes one global proof of `Forensics:Read` for a bare stored username, with the same tri-state answer. An empty username is Denied. A missing RBAC store is Unknown (`unwired`) and a store that is not open is Unknown (`rbac_unavailable`). While RBAC enforcement is not in effect (`rbac_enforcement_in_effect`), the topology floor applies: an engine principal name is Denied; otherwise only the creator's current legacy admin role is Granted, read at the time of asking and never cached, a non-admin or no way to read the role is Denied, and a failed role read is Unknown (`rbac_unavailable`). With enforcement in effect it is `RbacStore::check_permission_checked`: a failed read is Unknown (`rbac_unavailable`), otherwise Granted or Denied, and the legacy role is not read. There is no session, so JIT elevation, the MCP tier and service scope do not apply, and no management-group grant is consulted. Every Unknown moves the same `yuzu_server_forensics_tier_withheld_total{reason}` counter. The tick dispatches each slice as that creator. For a job that holds no approval id, a background dispatch of the `AdminOrApproval` `file_search.search` row is admitted on the creator's standing legacy administrator role alone: `derive_dispatch_caller_for_username` stamps the role fresh from the auth store at each dispatch, no approval ticket is involved, and there is no second approver (the creator is the approver). The tick also reads that role itself before it dispatches (`creator_is_admin`), so two separate reads decide it and each fails closed: a creator who is deleted, whose role cannot be read, or who is an administrator only through JIT elevation or an RBAC grant gets no dispatch. A job that holds an approval id (made by a job create on either surface under an approval that a different person approved) skips that administrator read. At every turn the tick asks the approval store whether the ticket still covers the creator for the subject recomputed from the stored job row: an answer that cannot be determined holds the job, and a definite no ends it `failed` with reason `approval_cover_ended`. While the cover holds, each slice is dispatched as the creator, whose stored role is stamped fresh as above, with `ApprovalProvenance::Ticket` (stamped by `FileSearchJobRunner::admit`), which is what admits the `AdminOrApproval` row for a creator who is not an administrator. MFA state is not consulted: a background dispatch has no session and no step-up proof, so a job continues if its creator's MFA changes. A job's create and its precheck also ask whether the creator may send the slice's own pair, `FileRetrieval:Read`, through the arming check (`schedule_arming_check.hpp`, the one the schedule runner and the command outbox ask), after the Forensics check and before the confirmation: a creator the dispatch chokepoint would refuse is refused `file_retrieval_read_required` (403) before any approval is minted or spent. The chokepoint decides each send and which devices it reaches. The tick asks the arming check again only to confirm a slice refused for permission: a definite no ends the job `failed` with reason `file_retrieval_read_denied`, and an answer that could not be determined, or that permits, holds it. A slice refused as an anonymous operator or by the kill switch is confirmed by its own read, whose definite no ends the job `creator_account_not_found` or `kill_switched`.

**The job results reader.** `FileSearchJobRunner::results` is the one reader of `file_search_job_store.job_match`, the copy of a job's match rows (pinned by `tests/test_file_search_read_tier_tripwire.py`), and it is served by `GET /api/v1/file-search/jobs/{id}/results` and MCP `get_file_search_job_results`. Each asks the session resolver once per request and hands the three-state answer to the reader, which refuses whole: Denied is `403` (`forensics_read_required`), Unknown is a retryable `503` (`unavailable`), and only the global grant reaches the store, before the job is looked up, so a caller without it learns nothing about whether an id exists. A page is refused or served, never filtered; the one narrowing after the grant is the job's own rule, that its creator or an administrator reads it and anyone else is answered the same `404` as for an unknown id. A served page writes one `response.forensics.read` row (`surface=rest` or `surface=mcp`) that must persist before the page is returned.

**Gates of the four MCP job tools** (`create_file_search_job`, `get_file_search_job`, `cancel_file_search_job`, `get_file_search_job_results`; the REST routes require `Execution:Execute` too and refuse a supervised-tier MCP token). Every handler refuses an engine principal, then requires the MCP tier to allow `Execution:Execute` (so `readonly` is refused), then RBAC `Execution:Execute`, then a second resolution of the same principal. A service-scoped token is refused before the handler (`ServiceScopeClass` `denied`). The two reads are declared `{Execution, Read}`, so the supervised tier asks no ticket for them and `--mcp-read-only` serves them; create and cancel are on the approval-exempt list, and a create's only approval is the file search job's own (see [mcp-server.md](mcp-server.md)). Results also take the Forensics answer above.

The answer becomes a `ResponseTierFilter`, a required parameter on every `ResponseStore` read, applied in the SQL. Filtered rows are absent without a marker on the query, export, aggregate and MCP routes, so an empty result does not prove that no data exists (the Hardware Actions-lens result poll is the one surface that shows a notice, that the reply needs `Forensics:Read`). The plugin set is derived from this securable's catalogue rows and from the stored-row flag described under "The Forensics plugins", never kept by hand, and boot refuses an empty set. The server's own consumers use the same type: the result-set materializer excludes the Forensics plugins outright (the result-set producers refuse such a command as a source); the policy evaluator reads a Forensics-tier answer for the verdict alone: a gated check is refused at dispatch and shows `blocked`, a check on an ungated action of the tier (the `certificates` read actions and `interaction.survey_result`) is dispatched and scored, only the verdict and a fixed token are stored, and storing such a fragment, or a policy that uses it, needs the global `Forensics:Read`, bundle collation applies the caller's own decision (approval to dispatch does not imply the read) and audits a served Forensics step as `response.forensics.read` with `surface=bundle`, and a Forensics plugin's failure text is reduced to a bounded token (`^[a-z0-9_]{1,32}(:[a-z0-9_.-]{1,48}){1,3}$`, at most 96 bytes, else the fixed value `forensics_error`) before it reaches the execution record, the event outbox and bus, the failure notification, the analytics event or the webhook and offload payload (the plugin is the one the server recorded when it dispatched the command, matched case-insensitively in ASCII against the catalogue-derived set; an unwired set reduces every plugin's text). The stored response row keeps the raw message and is read through the tier. Four call sites read with `unrestricted_internal_consumer()`, each a poll of a command the server dispatched itself from a fixed non-Forensics plugin; they are frozen by `tests/test_response_store_read_tripwire.py`. Not covered: a separate follow-up (#6065) tracks the dispatch-side authorization of policy checks. See `docs/executions-history-ladder.md`.

Deployment boundary. This tier is specified for a deployment created under the hard-cutover contract in the upgrade guide: a fresh database, no data imported from earlier builds, every server writer and serving replica on this build, and earlier binaries excluded from the database. That contract binds every build before the first production release. From that release onward, its 2026-12-05 amendment in the upgrade guide lets a deployment that began on a production release move to a later release, or back, only as the later release's upgrade notes state. Server replicas of two releases may share one database, at the same time or after a return, only where both apply the same Forensics plugin set. Notes for a release that changes the set or the failure-text reduction must state how failure text an earlier release reduced at ingest is treated. The executable does not enforce that contract (it does not verify the provenance of the database it opens); data written by builds before the first production release is outside the supported population and nothing here claims anything about it. In particular, notification history is served as stored (no read-time scrub, no retention bound), so a carried-forward database would expose earlier failure text through the notification list to a holder of `Infrastructure:Read`, and nothing in the executable detects one. Within the contract, new writes are reduced at ingest (the failure text carried to the execution record, the notification, the analytics event and the webhook and offload payload is already the bounded token, and a policy check of a Forensics plugin never stores check output) and reads are filtered. The error-text reduction applied when an execution record is read is defense in depth: it covers a row only while the dispatch record (intended 24 hour reap target, not a hard bound) is still held, `ExecutionTracker::get_execution()` applies it like its siblings, and a failed record lookup reduces the text rather than showing it (one warning per 60 seconds).

Provenance (the server-authored plugin label). The plugin of a stored response decides its tier and the treatment of every derived sink, so it is not taken from the command id an agent echoes back. The label comes from the server's own dispatch record: `command_execution` carries a `plugin` column, an `action` column and an `owner_key` column (the label uses only the plugin; the dashboard Get-live-info result poll binds the plugin, the action and the owner; the Echo tree, Hardware Actions and DEX perf result polls bind the plugin and the owner, and the Echo and DEX ones the action as well, see below) and one row per dispatch (an untracked dispatch records an empty execution id), written by the shared dispatch builder (`ServerImpl::build_classified_command`) after classification and authorization and before any frame is sent. Both ingest paths call the one function `resolve_response_provenance` (`response_provenance.hpp`, pinned by `tests/test_forensics_tier_wiring_lexical.py`), which reads that record (retrying a degraded read once) and never parses the id. A response with no usable record (an id the server never issued, a failed record write, a record the reap has removed (24 hours is the intended reap target, not a hard bound: the lookup has no age predicate and the reap is capped per pass), or a lookup that failed twice) is labelled `~unverified`, a character no plugin name can contain. The sentinel is a member of the Forensics set, so such a response is withheld from every caller without `Forensics:Read`, publishes nothing to the live output stream and is reduced in every sink. `yuzu_server_response_provenance_total{outcome}` counts `verified`, `unrecorded` and `lookup_degraded`. Limits, stated plainly: the record proves that the server issued the command id for that plugin and action, not who sent the frame, so an endpoint that was legitimately sent a command can replay that id on a frame of its own and label it with that command's plugin; the content of a frame is not validated; a single execution that outlives the 24 hour window is stored `~unverified`; a failed record write hides that dispatch's responses from readers that exclude the Forensics set; and an unrecorded `registry` command id mints no `registry.write` audit row. Result-poll owner binding (#9163): `owner_key` is the `execution_owner_key` of the dispatching operator session (the username; empty for a service-scoped session, for an empty username, and for a username that cannot be stored as an owner: not valid UTF-8, a NUL byte, or longer than 255 bytes, so the record is still written and its polls fail closed; no local, OIDC, SCIM or API-token account name produces this today, a SAML NameID is the one source that could), stamped only through `stamp_record_owner`, called from `derive_dispatch_caller` and `derive_live_dispatch_caller`, and first-writer-wins. The Echo tree polls, the Hardware Actions poll, the DEX perf and process-perf polls and the device live card polls read a stored row only when `decide_poll_record_bind` finds the record, its plugin (and, for Echo, DEX and the device cards, its action) match, and the polling session's key equals a non-empty record owner; a record whose owner is empty (every system, scheduler and hand-built dispatch; migration 13 adds the column to a fresh database, and no upgrade population of older rows is a supported deployment for every build before the first production release, see the hard cutover in `docs/user-manual/upgrading.md` "Deployment contract") owns nothing and never renders to such a poll, and a miss or an owner mismatch renders as a command with no rows yet. A dispatch from the DEX perf panels and the device live cards stays system-authorized (its dispatch audit row says system) and records the operator as the owner through `derive_live_dispatch_caller`; the shared `command_dispatch_fn` (policy evaluator, preflight, REST) and the bundle steps still record an empty owner. A service-scoped session is refused at the run step of those panels and cards before anything is dispatched, with one `failure` audit row (`detail` `service_scoped_refused`). The same operator can still poll their own other command ids on the same device. This is a display bind on those polls and cards, not an authorization control: it holds whether RBAC is on or off (the key is the plain session username, stamped independent of RBAC) and it does not make the stored rows owner-private. The same rows remain readable by command id through the generic response readers (`GET /api/v1/responses/{id}[/aggregate|/export]`, the legacy `/api/responses/*` routes, `/fragments/results` and the MCP `query_responses` tool), which are gated by `Response:Read`, agent visibility and audit and never by the owner; with RBAC off every operator is effectively an administrator. The 24 hour reap target is a minimum-intended retention, not an access bound, because the record lookup has no age predicate and the reap is capped per pass. The Hardware Actions `__sync__-` poll is a fixed system command and is not bound.

A user holding only `ForensicsAnalyst` cannot dispatch: `POST /api/command` refuses `403` at the `Execution:Execute` gate, and on the MCP `execute_instruction` tool at the supervised tier the approval step runs before the tool's own permission check, so an approval ticket can be spent by a call that is then refused for the same reason (an ordering that already applied to any caller lacking `Execution:Execute`). `Operator` plus `ForensicsAnalyst` passes the RBAC step for a Forensics-plugin dispatch and is stopped only by the unchanged `AdminOrApproval` gate.

There is no scoped `Forensics:Read` read tier on the stored-response surfaces. Only a global grant admits Forensics rows there, and a hand-authored management-group scoped `Forensics:Read` grant reads nothing from them. The one other consumer of a scoped `Forensics:Read` grant is the per-device application-usage read, which is not a stored-response surface. Exactly `Administrator` and `ForensicsAnalyst` hold `Forensics:Read`, neither is assignable at management-group scope (the scoped routes accept `Operator` and `Viewer` only, the management-group store refuses every other built-in role, and a stored group row of one confers nothing), and `test_rbac_store.cpp` pins that exactly those two roles hold it and that `Operator`, `Viewer` and `ITServiceOwner` do not. Adding a scoped tier needs a production authoring path, a fresh review and end-to-end tests.

`Decommission` has **no MCP consumer by design** — the erasure verb is REST-only (ADR-1005
twin-existence exception #2102). It is still listed in `kRbacSecurables` purely so the
seeded-catalogues binding test (`test_rbac_store.cpp`, "seeded catalogues match the MCP C8
validator mirrors") keeps the two mirrors equal; no MCP tool or dispatch path ever checks it.

**Forensics is SINGLE-TARGET, not Destructive-classified.** `dispatch_destructive_gate.hpp`'s
`requires_explicit_targets` extends the existing Destructive-class targeting rule to any row on
the `Forensics` securable: exactly one explicit, in-scope `agent_id`, no `scope` key (including
`"__all__"`) — a fan-out (zero ids, more than one id, or any scope) is refused with a distinct
message (`kForensicUntargetedMessage`) from the Destructive refusal
(`kDestructiveUntargetedMessage`, unchanged byte-for-byte). A Forensics row that passes
(`Targeted`) is still run through `confine_destructive_targets`: **mgmt-group confinement APPLIES
to the read** — a forensic read never reaches an agent outside the operator's visible set, and the
existing 404 `no reachable in-scope agent` answers an out-of-group id, same as a Destructive row.

**The single exception to the rule just stated, and it is narrow and explicit:**
`ScheduleRunner`'s approval-gated fan-out (D3 in `dispatch_destructive_gate.hpp`) runs a
DIFFERENT dispatch path from the three route handlers `requires_explicit_targets` gates — a
scheduled fire never reaches `evaluate_destructive_targeting` at all, so this rule neither narrows
that path nor widens what any of those three route handlers themselves accept. An approved
scheduled forensics read remains permitted by the schedule-approval posture alone (four-eyes at
schedule-creation time), never by a broadcast exemption carved into this targeting gate. No other
surface may cite this exception; every other caller of a Forensics-classified row stays
single-target, no exceptions.

**The Forensics plugins.** The capability catalogue holds 11 `Forensics` rows over 6 plugins (`app_usage`, `browser_inventory`, `execution_artifacts`, `privacy_permissions`, `process_introspect`, `remote_access_audit`); `test_capability_catalogue.cpp` pins the plugin set and the row count. `execution_artifacts`, `browser_inventory`, `privacy_permissions`, `remote_access_audit` and `process_introspect` are default-off behind a plugin-config kill switch seeded at server start (`PluginConfigStore::seed_kill_switch_default_off`, `server.cpp`); `app_usage` also has a dedicated read surface (below).

**A plugin whose stored rows are Forensics-tier without a `Forensics` row: `file_search`, `interaction` and `certificates`.** The set is the plugins with a row on the `Forensics` securable plus every plugin whose catalogue row sets `stored_rows = StoredRowTier::ForensicsRead` (`command_capability.hpp`), derived together by `derive_forensics_plugin_set`. `file_search.search`, `file_search.package_files`, every `interaction` action and every `certificates` row are the flagged rows (a paragraph each for `interaction` and `certificates` follows). `file_search` is on by default (no kill switch is seeded for it; the plugin-config kill switch can turn it off). It dispatches under `FileRetrieval` with `AdminOrApproval`, and is not single-target (the single-target rule reads the row's securable), so a search can be sent to a group or the fleet; what it stores is read only by a caller holding a global `Forensics:Read` (Administrator and ForensicsAnalyst by default, Administrator only while RBAC is off), through the same resolver, SQL exclusion, live-output and failure-text rules and the same `response.forensics.read` audit row as the plugins above. There is no second tier, no second permission check and no new audit verb: a non-administrator who launches a search under an approval cannot read its stored rows unless they also hold `Forensics:Read`. `forensics_catalogue_defect` refuses boot for a flagged plugin whose name contains `-` or that also has an ordinary row, because the tier is per plugin. `tests/test_file_search_read_tier_tripwire.py` pins the flag, its derivation and the four properties of each of the two `file_search` rows and the flag on the `interaction` fragment.

`interaction` (the dialogs, surveys and do-not-disturb actions, plus `survey_result` and `survey_cancel`) stores the answers a signed-in user typed and the account names that gave them, so all seven of its rows carry the flag: the tier is per plugin, so a `survey_result` row alone could not be restricted, and a sender without a global `Forensics:Read` can dispatch a dialog (`Infrastructure`, `AdminOrApproval`) but reads nothing back, `notify` status included. `survey_cancel` (`Infrastructure` `Write`, no approval) closes forms and deletes nothing; it needs no read permission and is addressed by the command id of the dispatch that started the survey.

`certificates` (`list`, `details`, `delete`, `discover`, `protocols`, `scan` and `walk`) is flagged on all of its rows, so the whole plugin is in the set (ADR-3010). Its dispatch is unchanged: the `Security` securable and each row's own gate. What its actions store is read only by a caller holding a global `Forensics:Read` (the tier of a stored row is decided when the row is read, by the plugin that wrote it), under the same resolver, SQL exclusion, live-output and failure-text rules and the same `response.forensics.read` audit row. A static assertion in `plugin_action_catalogue_certificates.hpp` requires every certificates row to carry the flag, and the same tripwire pins it. A per-user certificates row carries the user (ADR-3010 D4); that is the reason the plugin is restricted as a whole. RBAC controls for the tier are out of scope here.

**Wave 7 PR7b: application usage is the first live `Forensics` consumer, not `execution_artifacts`.**
The `app_usage` plugin's dedicated read surface (single-target, `Forensics:Read`) is the first row
to actually classify anything `Forensics` — application usage history (Echo's `usage_live`/
`usage_daily`/`usage_daily_user` tables, retained on a 31-day rolling window) is designed to be
reachable only through that surface (see the residual read-path caveat below). It is deliberately
unreachable through the generic `echo.sql` endpoint (`Infrastructure:Read`,
`plugin_action_catalogue_a.hpp`): the three usage tables are excluded from `is_queryable_table()`'s
allowlist in `echo_schema_registry.cpp`, so the read-only connection's SQLite authorizer denies every
access path to them — direct name, `$Usage_*` placeholder, alias, JOIN, or subquery — with the same
no-existence-oracle posture `tar_events` already gets (#760 UP-8). #4260 tracked this gap; closed by
this exclusion. #2744 (the app_usage measurand ADR) is superseded by the machine-scope decision
above and closes without a code change.

**Residual read path, closed (ADR-0070 D12):** `app_usage` is also a typed daily-sync source
(`typed_inventory_sources.hpp`). The gateway's generic *write* path skips it, and a boot-time purge
removes any stray row an older server wrote during a mixed-version window. This was once an
accepted gap, because the generic *read* path had no typed-source filter, so such a row stayed
readable via the far lower-privileged `Infrastructure:Read`/`Inventory:Read` securable until the
next purge. Every generic read (`InventoryStore::list_tables`/`get`/`query`) now excludes
each member of `kTypedInventorySources` in SQL, which closes that window for `app_usage`,
`device_ci` and every other typed source on each server at or after that change. The closure is
per server, not per fleet: a server older than that change, or rolled back below it, still stores
and serves such rows, so in a multi-replica deployment reads routed to an older replica expose them
until every replica is upgraded. The gateway skip, the boot purge and the read filter iterate the
same one list.

### Fleet application usage (the aggregate read)

`GET /api/v1/dex/apps/usage` is the fleet-level companion of the per-device application-usage read. Its MCP twin is `get_dex_apps_usage`. Its posture differs from the per-device route in each of these points:

- **Two gates, in this order.** `GuaranteedState:Read` first (`perm_fn`, the same global gate as `GET /api/v1/dex/apps`: the body carries the Apps crash subjects, and a service-scoped token is refused because `GuaranteedState:Read` is not in the service-scope allow-list), then `Forensics:Read` through the fleet-read gate (`AuthRoutes::require_fleet_read`), which applies the authorization-topology floor: while RBAC is off, `Forensics:Read` is administrator-only. The two name different `(securable, operation)` pairs, so this is not the stacking of one pair that the fleet-read gate forbids. A holder of only `Forensics:Read` (ForensicsAnalyst) is refused at the first gate; a holder of only `GuaranteedState:Read` (Viewer) is refused at the second.
- **The usage figures follow the caller's visible devices; the filter is inert today.** The fleet-read gate returns a visible-device set with the admit. The aggregate seam filters the connected devices to that set before the usage model is built, and the set is part of the response cache key, so a confined caller can never be served an entry built for a wider set. The application list is not filtered: it is the fleet list that `GuaranteedState:Read` already serves, and the seam hands the Apps read the unfiltered snapshot, so only the usage population is confined. The filter is inert for every caller admitted today: the first gate refuses service-scoped tokens, `Forensics:Read` has no management-group-scoped tier, engine and elevated callers are unfiltered, and with RBAC off only an administrator passes the floor. Nothing here claims live per-group confinement.
- **The dashboard Usage view applies the same two gates and the same audit.** `GET /fragments/dex/apps/usage` checks `GuaranteedState:Read` and then `Forensics:Read` in that order, against a throwaway response for the second, so a refusal is drawn as the Stability page plus one line of words (status `200`; htmx drops an error body) and the gate still records its denial. It writes the same `dex.apps.usage.view` row before the read and fails closed: when the row cannot be stored it draws a panel and reads nothing.
- **Audit.** Every request that passes parameter validation writes `dex.apps.usage.view` before the read, fail-closed (`503` with `Sec-Audit-Failed: true`); a `400` for a malformed parameter is refused before the row and leaves none. It records the admitted request (window, platform, slice, the tag key or group id asked for, floor), not the outcome, so a later unknown-group `400` or a `503` still leaves the row. It carries no agent id and names no device. Every admitted request writes its own row, a retry included.
- **MCP posture, an explicit decision.** `get_dex_apps_usage` declares `GuaranteedState:Read` as its pair, so the generic tier, approval and service-scope checks act on it, and its handler requires `Forensics:Read` through the fleet-read gate in the route's order. It writes the same `dex.apps.usage.view` row before the read and fails closed (no row, no read: a retryable error with no data). The generic `mcp.get_dex_apps_usage` row follows the outcome and is set-and-proceed (`audit_persisted:false` on a dropped row), because the access evidence is already durable before the read. This is not the dual fail-closed posture of `get_agent_app_usage` and is not a template for it.
- **No agent id in the answer.** The response holds counts, run seconds and launches per application and cell, and the exposure rate. Cell labels are tag values or group ids supplied by operators or agents, and are escaped.
- **The disclosure floor protects one table only.** A cell or an application below the floor is merged or withheld, but two slices or windows can be differenced to isolate a small group, and at the default floor of 1 a cell can be one device's figures. Read access to the route is therefore the control for that residue, not the floor.

## Testing

`tests/unit/server/test_authz_model.cpp` covers:

- `CapabilityDeclaration::is_valid()` against the seed catalogue and deliberately-invalid rows.
- Composition semantics (`visible_agents_for_permission` / `check_scoped_permission` /
  `authorize_list_read`) for `Execution:Execute` specifically, mirroring
  `test_list_read_confinement.cpp`'s fixture pattern, including the global-allow-overrides-group-deny
  and global-deny-does-not-override-group-allow #1715 cases.
- `in_scope`/`filter_to_scope` directly, exercising each of the four dispatch arms' characteristic
  target-set shape (an explicit id list, resolved group members, scope-matched ids, and the full
  known-agent-id list for broadcast) against a scoped visible set, and against `std::nullopt`
  (unfiltered).

The arms themselves are covered separately, and both layers are needed. The tests above cover the
shared `in_scope`/`filter_to_scope` PRIMITIVE; `tests/unit/server/test_dispatch_confined_arms.cpp`
covers the per-arm SEAM (`server/core/src/dispatch_confined_arms.hpp`) by running it against a
recording sink and asserting the exact set of agents reached, for every arm against each of the
three `VisibleSet` states.

Proving the primitive correct says nothing about whether every arm actually calls it — that gap is
what previously let route mocks pass while the intersection was deleted from production. The seam
tests are mutation-checked against exactly that: removing any single `in_scope`/`filter_to_scope`
call fails them.

Route-level tests additionally prove the HANDOFF — that each handler derives the caller's visible
set and threads it in — for the MCP, REST-bundle, dashboard, instruction-execute and
workflow-execute surfaces. Handoff plus intersection together is the full path; either alone is not.

`tests/unit/server/test_command_capability.cpp` covers §3's classification core:
`CommandCapabilityRegistry::classify` (unknown → `Unclassified`, cross-fragment collision →
`Ambiguous`, case-insensitivity on both `plugin` and `action`), `core_dispatch_capabilities()`'s
three rows, and the `command_capability_parsers.hpp` helpers (`compute_plan_hash`'s
insertion-order invariance and per-component sensitivity, and `encode_dispatch_tag`/
`decode_dispatch_tag` round-tripping every `DispatchClass`×`Mutability` pair and rejecting a
malformed tag). `tests/unit/server/test_rbac_store.cpp` adds the PLAN-001 fresh-seed coverage:
securable-type presence, and the Administrator/PlatformEngineer/Operator grant tables above,
including the explicit "Operator holds nothing on `PluginSecret`" negative assertion.

## Per-device dispatch visibility invariants (full statement)

The canonical full statement of these catastrophic-if-violated invariants. The always-loaded routed-concern table carries only a compressed trigger for them.

Per-device dispatch visibility (#1788) + the registry-independent authz model (ADR-0033 §2). CATASTROPHIC: (1) **one intersection, not per-caller** - `dispatch_confined_arms` (`server/core/src/dispatch_confined_arms.hpp`) decides WHO IS REACHED for every operator dispatch surface; `ServerImpl::dispatch_confined` and `command_routes.cpp`'s handler both route through it; a second copy is the drift it removes. Callers own only target RESOLUTION and error shaping. Hardware sync (REST+MCP) sends via `dispatch_system_reserved_ids`. (2) **`nullopt` and present-EMPTY are not interchangeable** - `nullopt` = unfiltered, present-empty = deny-all (ADR-0033 §1); an unwired `ExecVisibleFn` MUST NEVER resolve to `nullopt`, or a missing derivation reads as "no filter". What it resolves to INSTEAD is by route class (`docs/authz-model.md`, "by route class"): behind a per-target `scoped_perm_fn` gate (REST bundles, Echo retention purge, DEX live query) it MUST substitute present-empty; where it is the route's ONLY per-device authorization (the three async result-set producers) it MUST refuse with an AUDITED 500 and substitute nothing, because a silent deny-all reads as an empty fleet and hides the broken gate. The wrong choice in either direction violates this clause. A caller wanting genuinely unfiltered dispatch wires a callback that RETURNS `nullopt`; leaving the callback empty is never a synonym for it. (3) A management group / scope expression / `__all__` is a TARGETING mechanism, never an authz exemption. (4) Service-scoped-token confinement takes precedence over the minter's own global grant. (5) Confinement tests MUST assert the exact send set - route mocks that only observe the `VisibleSet` being handed over stay green while the intersection is deleted (the false-green closure evidence that shipped once already); `tests/unit/server/test_dispatch_confined_arms.cpp` is the binding layer.

## Routed-concern invariants

Moved verbatim from the `app-usage server read surface` row of `.claude/routed-concerns.md` on 2026-11-12, when that always-loaded row was compressed to its catastrophic clauses plus a pointer here. This text is the authoritative long form of that row.

app-usage server read surface — `GET /api/v1/forensics/agents/{id}/app-usage` + MCP `get_agent_app_usage`: `Forensics:Read` SCOPED to the device and floored to Administrator under RBAC-off (`authz_topology_floor.hpp`), per-open `app_usage.agent.view` audit that FAILS CLOSED (503 + `Sec-Audit-Failed`), 503-on-degrade never empty-200, raw-byte hash-skip ingest with need_full nack on failure, decommission-cascade member; `app_usage` is a typed daily-sync source excluded from generic-store WRITES (gateway skip-list, `typed_inventory_sources.hpp`) with boot-time purge cleanup of cross-version stray rows — every generic READ (`InventoryStore` `list_tables`/`get`/`query`) excludes each `kTypedInventorySources` member in SQL, so a stray row is never readable via `Infrastructure:Read`/`Inventory:Read` (ADR-0070 D12; closed PER SERVER: an older or rolled-back replica still serves them); skip, purge and filter iterate that ONE array; Echo `usage_*` tables denied to generic `echo.sql` (#4260); the MCP twin's dual-audit posture is DELIBERATELY fail-closed (withholds data on either audit write failing) — stricter than the set-and-proceed convention `query_software_licenses`/the other DEX MCP twins use (`get_dex_apps_usage` is the exception: its domain row is fail-closed too, see "Fleet application usage" above), so do not copy THIS row's gate as the default template for the next behavioural-PII MCP tool without deciding fail-closed-vs-set-and-proceed explicitly.
