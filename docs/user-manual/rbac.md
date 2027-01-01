# Role-Based Access Control (RBAC)

Yuzu implements granular role-based access control with deny-overrides-allow semantics, scoped permissions via management groups, and support for both built-in and custom roles.

## Enabling RBAC

RBAC is controlled by a global toggle. When disabled, all authenticated human users have full access (with a legacy fallback: write/delete/execute/approve operations still require the `admin` session role) — **except** a small, fixed set of reads that the fallback still refuses to a non-admin; see "The authorization topology floor" below. When enabled, every API call and UI action gated on a real securable type is checked against the caller's assigned roles — but not every surface has one: result sets are ownership-scoped, not RBAC-gated, regardless of this toggle; see "Not RBAC-gated: per-operator result sets" below.

Engine principals have no authority without RBAC: with RBAC disabled an engine credential is refused (or sees no agents) rather than treated as legacy-open, and with RBAC enabled it needs an explicit grant.

Toggle RBAC via `PUT /api/v1/rbac/enforcement` (the **Enforce roles** switch on the Users and roles page makes this call; or the `set_rbac_enforcement` MCP tool) — **not** a Settings-page control and **not** a `[rbac] enabled = true` config-file key. Neither exists: nothing in `server/core/src/main.cpp` or any `Config` header reads a `[rbac]` section — see [#388](https://github.com/Tr3kkR/Yuzu/issues/388).

```bash
curl -s -b cookies.txt -X PUT \
  http://localhost:8080/api/v1/rbac/enforcement \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"enabled": true}'
```

A call authorised by a session cookie must carry an `Origin` or `Referer` header naming this site (or an entry from `--csrf-trusted-origin`); without one, or with one naming another site, it is refused `403` `cross-site request refused` and audited as `csrf.denied`. API-token callers need no header. The same rule applies to the two role-assignment routes under "Fleet-Wide Role Assignment" below.

To read the current setting, any signed-in session may call `GET /api/v1/rbac/enforcement` (or the `get_rbac_enforcement` MCP tool). It returns `enabled` (this replica's cached view of the switch), `unconfirmed` (that view could not be re-confirmed) and an advisory `administrator` verdict (`may`, `may_not` or `unconfirmed`) on whether your own credential could change it. **Client rule: when `unconfirmed` is `true`, treat enforcement as ON whatever `enabled` says** (`enabled: false, unconfirmed: true` is a stale "off" that is being treated as on). The two uses of the word are different things: the top-level `unconfirmed` is about the cached view, the value `administrator: "unconfirmed"` is about the verdict, and every combination of the three fields is a legitimate answer; the combination table and next-action guidance are in [rest-api.md](rest-api.md#get-apiv1rbacenforcement).

`administrator` means: `may`, the RBAC administration routes (role assignment and the toggle) would admit this credential's durable authority now; `may_not`, they would refuse it; `unconfirmed`, a required store could not answer, so retry. The verdict is decided from durable grant rows, or from the local account role when enforcement is off (the cached view only selects which applies); it is neither forced nor hidden when the view is unconfirmed. While the cached value is a stale off (`enabled: false` with `unconfirmed: true`), an account with no Administrator grant row reads `administrator: "unconfirmed"`, because the predicate cannot tell a missing grant from a stale view. While it is a stale on (`enabled: true` with `unconfirmed: true`), the same account reads `administrator: "may_not"`, because enforcement is on and a missing grant row is a confirmed absence. **`may` is advisory and is not a go signal for a mutation:** it excludes the REST MFA step-up, the MCP tier and approval ladder, and the `409` destination check below, so a readonly-tier MCP administrator reads `may` and `set_rbac_enforcement` still refuses it. With enforcement on, only durable user-type Administrator grants count; with enforcement off, the caller's local account role is what counts (an inactive account is a confirmed absence). So an account whose Administrator authority is not a durable grant on an active local account (for example a SAML sign-in, a SCIM-deactivated account, a temporarily elevated session, or an Administrator held only through a group) reads `may_not`; an OpenID Connect principal reads `may` with enforcement on once it holds a durable `Administrator` grant (the assignment routes accept its `oidc:` id) and has an active `auth.users` row, and `may_not` when its first sign-in's account provisioning failed and left no row; a SAML principal always reads `may_not`, whatever its row holds: the row a SAML sign-in writes is never counted as an administrator (see #5182). For an OpenID Connect administrator under enforcement on `may` still does not mean it can switch enforcement off: disabling is refused at the destination check unless the caller is an active local account whose `role` is `admin`, so a fleet whose administrators are all SSO principals recovers only through a local break-glass administrator or direct SQL (see "If the guard refuses an action you intend"). A just-revoked Administrator reads `may_not` on a fresh read; what can lag on another replica is the cached `enabled` value, which only selects which source applies. A service-scoped token never receives a verdict (it is refused `403` first). On REST an engine session and an MCP-tier token read `may_not` (for an MCP-tier token that means this credential cannot administer RBAC through REST, which says nothing about its owner's roles); on MCP an administrator reads `may` whatever its tier.

The value is a per-replica cached view, so a replica that never observed an enable can read `enabled: false, unconfirmed: false` while another replica enforces; for an auditor, the access-review export's `rbac_enforcement` label is the stronger read. The route is session-only (it is not RBAC-gated, like `GET /api/v1/me`), refuses a service-scoped token, returns nothing about other principals, and audits each successful read as `rbac.enforcement.read` on a deployment with a wired audit sink (REST fails closed with `503` and `Sec-Audit-Failed` when that row cannot be saved).

The toggle refuses unless the **calling operator** passes BOTH of the following: a `403` unless they hold authority under the regime that is durably true **right now** (the SOURCE regime — this closes a cross-replica cache-staleness gap in the outer admin gate itself, see below), and a `409` unless they would remain a durable administrator under the **destination** regime after the switch — it never gambles with a lockout.

- **Enabling** requires the caller's own fleet-wide `Administrator` grant (a `principal_roles` row, joined to an active `auth.users` account) as the destination check — the exact authority `is_rbac_administrator`'s RBAC-on branch will require of the caller on their very next request — **and**, as the source check (RBAC is currently off), the caller's own local account holding the `admin` role. Refused with a remediation naming the assignment call: `POST /api/v1/rbac/roles/Administrator/assignments` for yourself (or the `assign_rbac_role` MCP tool), then retry.
- **Disabling** requires the caller's own local account to hold the `admin` role (`auth.users.role='admin' AND is_active`) as the destination check — the only thing the RBAC-off predicate branch reads — **and**, as the source check (RBAC is currently on), the caller's own fleet-wide `Administrator` grant. Refused with a remediation pointing at `POST /api/settings/users/{username}/role`.

The source check exists because the outer admin gate that decides whether a caller may even attempt the toggle reads a replica-local cached view of the flag that can lag a real commit by up to a few seconds — and this route is the thing that flips the value that gate reads. Without it, a caller admitted under a momentarily-stale view could flip enforcement by satisfying only the destination check (concretely: disabling with nothing but a local `admin` role, while RBAC is durably on and that caller never held a real fleet-wide grant).

This is **caller-inclusive and deliberately stricter than a bare fleet-wide "at least one administrator survives" check**: it protects the specific operator making the change, not merely the fleet in the abstract. A fleet-wide survivor count is implied by it (and reported in the response and audit row as `post_transition_administrators`), never the other way round. One consequence worth knowing before you hit it: Alice (an RBAC `Administrator` grant, but a `user`-role local account) cannot disable enforcement while RBAC is on — the guard requires her own local account to hold the `admin` role, which hers does not, and while RBAC is on `is_rbac_administrator` itself already requires a fleet-wide `Administrator` grant before Alice's request ever reaches the disable-specific check, so a bare local `admin` role is never sufficient on its own either. The in-product handoff is for Alice to grant `Administrator` to a colleague who already holds the local `admin` role — that colleague then holds both authorities the guard requires and can perform the disable — or for an admin to promote Alice's own local role via `POST /api/settings/users/{username}/role` first. This is not "the fleet is at risk" — it is the guard protecting the specific caller's own standing, which is by design stricter than fleet survival.

Recommended order for a fresh install:

1. On a genuinely fresh install, the config-file admin already holds the fleet-wide
   `Administrator` grant from boot (`RbacStore::provision_first_admin`) — this step is a no-op for
   that account and only matters for an UPGRADED/pre-existing database whose current operators
   don't already hold it. `POST /api/v1/rbac/roles/Administrator/assignments` for yourself
   (`{"principal_type":"user","principal_id":"<your username>"}`) — see "Fleet-Wide Role
   Assignment" below.
2. Grant management-group roles to every operator who needs group-scoped access (see the callout immediately below) — RBAC-on applies role-scoped visibility immediately, and a user with no management-group role sees no agents unless they hold the fleet-wide `Infrastructure:Read`, which of the assignable roles only `Administrator` holds. `Operator` and `Viewer` on a group do not give the device list.
3. `PUT /api/v1/rbac/enforcement {"enabled": true}`.

> **Before enabling RBAC in production:** ensure every operator who needs
> group-scoped access has at least one management-group role assignment, and that
> everyone who needs the device list or the device pages holds `Administrator`
> (the only assignable role with the fleet-wide `Infrastructure:Read` those need).
> `Administrator` is the full admin role, and no narrower assignable role has
> `Infrastructure:Read` today. With RBAC
> **disabled**, all authenticated users see the full enrolled fleet. Turning RBAC
> **on** immediately applies role-scoped visibility — a user with neither a
> management-group role assignment nor the fleet-wide `Infrastructure:Read` will
> see **no agents**. The role-grant endpoints need the fleet-wide `ManagementGroup:Write`
> permission, so before you enable RBAC confirm that at least one account holds
> `Administrator` (on a fresh install the first administrator does from boot, via
> `RbacStore::provision_first_admin`). After you enable it, that administrator
> assigns `Operator` or `Viewer` on a group (the root group, "All Devices", holds
> every device) to everyone who needs group-scoped access, and to themselves. These
> two roles carry group-scoped reach only, so a non-administrator who holds only one
> of them gets `403` (`Infrastructure:Read`) on the device list and device pages. For
> an administrator the group role matters because some
> surfaces read group roles only (for example the Echo fleet scan, and a Destructive
> action that names devices through `/api/command`, `POST /api/v1/commands` or the
> dashboard execute console), so an administrator with no group role of their own
> reaches no devices there. The management-group roles
> that can be delegated are `Operator` and `Viewer`; no route assigns
> `ITServiceOwner` and none is needed. See [`management-groups.md`](management-groups.md)
> for the delegation API. No other built-in role can be held on a group: a stored
> group row of one of them grants nothing, but a deny on its role still applies.

> **SSO-only fleets:** only a LOCAL `auth.users` administrator can pass the
> enable guard above — an SSO session cannot pass the RBAC-off predicate
> branch at all, a property this toggle inherits from `is_rbac_administrator`
> rather than introduces. Under `--auth-mode=sso-only`, that means the
> break-glass local account, if it holds `role=admin`. The order is: while
> enforcement is off, a local or break-glass administrator grants the
> `Administrator` role to the SSO principal (until enforcement is on the grant
> affects only that principal's eligible API tokens), then enables enforcement. Once enforcement is on,
> turning it off again needs an active local account with `role=admin`; if none
> remains the toggle is refused and recovery is the break-glass account or
> direct SQL. The guard fails safe in this direction: it refuses
> rather than strands.
>
> **sso-only prerequisites, made explicit:**
>
> 1. Break-glass is **optional** — it must be explicitly configured and armed
>    before an in-band enable path exists at all. A `sso-only` deployment that
>    never armed one has NO local account that can ever pass the enable
>    guard, in-band, full stop.
> 2. Its `role` is **not** validated as `admin` at boot the way its MFA
>    enrollment is checked — a break-glass account can exist, be armed, and
>    still not hold `role='admin'`. Verify before relying on it: `GET
>    /api/v1/me` while authenticated as it, or a direct query (see below).
> 3. If it is not `role=admin` today, the recovery is the **direct-SQL path**
>    — NOT a pointer to "the storage section", a concrete statement. Note
>    this touches a DIFFERENT store than the "Storage (ADR-0041)" callout
>    below: `auth.users` lives in AuthDB's own `auth` schema, not `rbac_store`
>    (which holds roles/grants/principal→role assignments instead):
>    ```sql
>    -- Promote the break-glass account's LOCAL role (AuthDB's auth schema):
>    UPDATE auth.users SET role = 'admin' WHERE username = '<break-glass username>';
>    ```
>    This is the `auth.users.role` column the RBAC-off predicate branch reads
>    directly (see "Disabling requires..." above) — it is separate from any
>    `rbac_store.principal_roles` grant, which the RBAC-off branch does not
>    consult at all.

> **Storage (ADR-0041).** RBAC configuration — roles, grants, principal→role
> assignments, groups + membership, and the global `rbac_enabled` flag — lives in
> the server's **PostgreSQL** substrate, schema `rbac_store` (it moved off the
> legacy SQLite `rbac.db` file). It is a single shared database across all server
> replicas, so administer it with one `psql`, not per-node.
>
> **RBAC store integrity (fail-closed / deny-on-degrade).** The `rbac_store`
> substrate fails **closed at boot** — an unreachable PostgreSQL (or an
> unreadable durable `rbac_enabled` flag) makes the server refuse to start,
> rather than serving RBAC-off on a fleet that enabled it. At runtime, an
> authorization read that cannot resolve (pool-acquire timeout, query error)
> **denies** rather than allowing (deny-on-degrade, ADR-0041 — this closes the
> prior "corrupt `rbac.db` fails open" behavior); watch the
> `yuzu_server_rbac_read_degrade_total` metric. In that degraded state, device
> visibility falls back to the role-scoped path for every caller, so agents stop
> appearing in the dashboard list, `/api/agents`, and Echo fleet scans rather than
> the whole fleet being exposed. **The same fail-closed posture covers MOST
> response/execution readers (#1634):** `query_responses`, `aggregate_responses`,
> and the legacy `GET /api/responses/{id}`
> / `/aggregate` / `/export` surfaces return **zero rows** (the legacy aggregate
> returns `503`), and `GET /api/v1/executions/{id}/visualization` answers `503`,
> on a corrupt store rather than reopening the cross-operator
> fleet-wide read.
>
> **The dashboard's facet/scope surfaces are covered too, on a narrower anchor
> (#1712, ADR-0017 —** `docs/adr/0017-management-group-confinement-list-reads.md`
> **):** `GET /fragments/results/filter-bar` (facet dropdown values + line
> counts) and `GET /fragments/create-group-form` (matching-agent count) scope
> their aggregate queries in SQL against the caller's `Response:Read`-visible
> agent set (for the form's count with a Search term, in the server after the read,
> as the POST does). `POST /api/dashboard/group-from-results` fetches its matching id
> list unscoped, then intersects it in C++ against that same visible set
> before materialising group membership, audits any ids the intersection
> drops, and — if every id is dropped — returns the same "no agents match"
> response as a genuine no-match (the caller cannot tell a filtered result
> from an empty one). All three resolve the visible set via
> `RbacStore::visible_agents_for_permission` (deny-aware, management-group
> hierarchy expanded, permission-specific to `Response:Read`). A request that
> carries a Search term (the results page's free-text box, `q`) also needs
> `Response:Read`, the same admission the results table uses, because it matches
> stored output content; filters alone need only `ManagementGroup:Write`.
>
> A degraded **management-group** store fails **closed** here too: an
> empty visible set makes the two GETs return success-empty (for a
> filters-only request without the query reaching the response store; a Search
> term is matched first and the result then scoped to empty), and makes `group-from-results`
> report "no agents match." A degraded **RBAC** store behaves differently —
> it never reaches this scoping at all, because each route's own flat
> admission gate (below) denies with `403` first, the same as any other
> RBAC-store outage. A degraded **response** store keeps its own distinct
> existing rendering instead — a disabled "unavailable" dropdown on the
> filter bar, "agent count unavailable (store degraded)" on the
> create-group form, and `503` from `group-from-results` — since that
> failure is orthogonal to agent visibility. Separately, when the server cannot determine
> whether the caller may read Forensics-tier rows (#4990), `group-from-results` creates nothing and
> answers `200`; the operator sees a constant error toast ("The permission check for this action
> could not be completed. Nothing was created. Retry shortly."), delivered in an `HX-Trigger`
> `showToast` header because the create-group form swaps no response body into the page (the response
> body carries the same text for every caller, but htmx does not display it for this form). The store-degraded case above answers `503`
> with its own error toast ("Agent count unavailable. The response store could not be read. Nothing
> was created. Retry shortly.") on the same channel, and also creates nothing.
> When the `group.create_from_results` `attempted` audit row cannot be stored (#3619, ADR-0033
> §9: the row is written after every check above and before the group is created),
> `group-from-results` answers `503` with `Sec-Audit-Failed: true` and the toast "The audit record
> could not be stored. Nothing was created. Retry once the audit store recovers.", and creates
> nothing. Because that write can wait on the audit store, everything the member set was derived
> under is decided again after it, in this order: the session, `ManagementGroup:Write`, the Search
> term's `Response:Read` admission (only when a Search term was sent), the Forensics tier and the
> visible agent set. A session that is gone answers `401`, a withdrawn `ManagementGroup:Write` grant
> the permission gate's refusal (normally `403`), a withdrawn `Response:Read` admission the gate's
> own refusal, an undecidable Forensics tier the same `200` and error toast as before the row, and a
> visible set that no longer holds any matched agent the `422` above; a Forensics tier that narrowed
> reads the set again under the narrower tier (failing with `503` or `422` when that read cannot be
> done or was cut by the read cap) and keeps only the agents the caller may still read. Each refusal
> creates nothing and records `group.create_from_results` `failure` (`session_revoked`,
> `permission_revoked name=<group name>`, `response_read_revoked name=<group name>`,
> `forensics_tier_unknown`, `reread_unreadable`, `reread_truncated`, `scope_revoked`), each ending in
> the request's `cid=<id>`.
>
> **Admission on these three routes is unchanged (#1712 follow-up, tracked for
> ADR-0017 PR-B).** Each route still gates on its own flat
> `require_permission`, which never consults management groups: the filter
> bar requires flat `Response:Read`; the two group routes require flat
> `ManagementGroup:Write`. A caller whose only grant of a route's own gate
> permission is management-group-scoped is denied at that route (`403`)
> before the scoping above ever runs. But the two gates are different
> permissions — a caller admitted to the group routes by a global
> `ManagementGroup:Write` grant, who holds `Response:Read` only through a
> management group, is admitted today and does observe the scoping (as does
> any JIT-elevated session admitted without a global `Response:Read`
> grant). Group-scoped-only admission becomes universal across all three
> routes once they migrate onto the ADR-0017 list-read gate.
>
> **Not yet covered (#1634 follow-up — these still fail OPEN on a
> corrupt store):** the dashboard `/fragments/results/…` table and the workflow
> executions-drawer reader have no per-agent filter and will expose the whole
> fleet's responses when the RBAC store is degraded. So a degraded store looks like "no
> agents in scope" / "no responses" **on the covered surfaces, but is a visibility
> leak via those two uncovered ones** — check the server startup log for `RbacStore`
> errors, the `/health` store status, and `yuzu_server_rbac_read_degrade_total`,
> then restore PostgreSQL (`rbac_store`) availability
> immediately. (If Grafana panels or scripted aggregate consumers show zero
> rows after an upgrade or restart, check for `RbacStore` open/migrate errors first.)
>
> **Note (#1634):** the per-agent filter on the covered response readers is, under
> *normal* RBAC operation, currently **inert** — a holder of global `Response:Read`
> sees all agents' responses; per-management-group scoping of these reads is not yet
> effective (the gate change is tracked in #1634). Today the filter's only active
> effect is the corrupt-store fail-closed described above. The three facet surfaces
> above are a partial exception: their scope filter is active for any caller
> who clears that route's own flat gate, not only during a corrupt-store
> degrade. It does not by itself make anyone admissible — a caller whose
> only grant of a route's own gate permission is management-group-scoped is
> still denied at the gate, unaffected by this filter.
> fleet-wide read. **Now also covered (#1712, #3290 Phase 2 continuation):** the
> dashboard `/fragments/results` table and the workflow executions-drawer reader
> (both its responses section and its per-agent status grid/table) migrated onto
> `require_fleet_read` — same fail-closed posture as everything else on this
> page: a degraded `rbac_store`/`mgmt_group_store` returns `503`, and a healthy
> store applies a real per-agent filter rather than exposing the whole fleet.
> **Still not covered, but NOT a fail-open-on-degrade risk** — these remaining
> readers gate on `perm_fn_`/`require_permission`, which has been deny-on-degrade
> since ADR-0041 regardless of confinement, so a corrupt store 403s them rather
> than exposing anything. Their gap is a *different* shape: a caller who holds
> the flat permission (globally, not confined) still gets an unscoped read/write
> with no per-agent filter. Dashboard `/fragments/results/filter-bar`,
> `/fragments/create-group-form`, and `POST /api/dashboard/group-from-results`
> (tracked #3489; #3525 tracked the same finding and was closed as its
> duplicate); `summarize_working_set` `kind=fleet`/`result_set` (an unscoped
> whole-registry agent count, tracked #4753). (REST
> `GET /api/v1/execution-statistics/agents` and the MCP
> `get_execution_statistics_by_agent` twin, formerly listed here under #3526, now gate on the
> fleet-read chokepoint and are confined, effective only with RBAC enforcement on (a
> management-group-scoped-only operator, refused before, is now admitted as a confined view;
> with RBAC off the rollup is unfiltered for every authenticated non-service, non-engine
> caller); the `/definitions` and fleet-summary
> statistics carry no agent identity and keep the plain `Execution:Read` gate.) So
> a degraded store looks like "no agents in scope" / "no responses" / `503`
> across every reader on this page now — check the server startup log for
> `RbacStore` errors, the `/health` store status, and
> `yuzu_server_rbac_read_degrade_total`, then restore PostgreSQL (`rbac_store`)
> availability immediately. (If Grafana panels or scripted aggregate consumers
> show zero rows after an upgrade or restart, check for `RbacStore` open/migrate
> errors first.)
>
> **Also confined (#4041):** the legacy `GET /api/compliance/{policy_id}` gates on the
> fleet-read chokepoint, and the Guardian guard page (`GET /fragments/guardian/guard/{id}/page`)
> on the list-read gate. A management-group-scoped-only operator, refused before, is admitted to
> its own devices: the compliance route's `agents` and `summary` count only those devices, and the
> guard page is a reduced page with no Guard definition, Baselines or fleet-wide tiles. The
> compliance route answers `503` when `rbac_store` or `mgmt_group_store` is not open or
> `rbac_store` cannot be read, for a global or RBAC-off caller too; the guard page answers `503`
> to such a caller only when `rbac_store` cannot be read. Every other Guardian panel and the
> compliance summary routes keep the global-only gate (#3238). **Group membership differs
> between surfaces:** these two routes, like every ADR-0017 read, count an agent in a CHILD of a
> group that carries the grant as visible. The legacy dispatch sites (`get_visible_agents`) count
> only DIRECT members of that group, so an operator can see a child-group device's compliance and
> Guard status here but cannot reach the same device from those dispatch sites.
>
> **Also confined (tag reads):** `POST /api/tags/query`, `POST /api/v1/tags/query`, `GET /api/v1/tag-compliance` and the MCP tool `search_agents_by_tag` gate on the fleet-read chokepoint. A management-group-scoped-only `Tag:Read` holder, refused before, is admitted and sees only the agents inside the group subtree of its assignment; the single-agent reads (`GET /api/tags`, `GET /api/v1/tags`, `get_tags`) and the **Compliance by tag** dashboard panel still need a global `Tag:Read`.
>
> **Service-scoped tokens and `ITServiceOwner` (the fleet-read authority ceiling; found while working #3526).**
> Every fleet-read route applies the `ITServiceOwner` authority ceiling to a service-scoped token, the check
> `require_permission` already made: the token is refused unless that role itself holds the pair, whatever its
> minter holds. Non-service callers are unaffected. Effects today:
>
> 1. **Breaking:** `ITServiceOwner` does not hold `Enrollment:Read`, so a service-scoped token is refused with
>    `403` on `GET /api/v1/enrollment/pending-agents` (it used to receive a view narrowed to its tagged agents).
>    Use an Administrator-minted non-service token for that route. This replaces a confined credential with an
>    Administrator-grade one, and there is no narrower option today: `Enrollment:Read` is Administrator-only by
>    default and custom-role authoring is not reachable through REST, MCP or the dashboard yet (see "Custom Roles"
>    below).
> 2. **Breaking:** `GET /api/v1/upload-grants` refuses a service-scoped token with `403` (no `permission`
>    field); it used to return the minter's `UploadGrant:Read` view. Same remedy: list with a non-service token.
> 3. The ceiling applies wherever a seeded `ITServiceOwner` permission is absent. No REST, MCP or CLI surface
>    removes a seeded `ITServiceOwner` permission today (narrowing a seeded role's permission set is planned,
>    see "Custom Roles" below). A direct database `DELETE` of the row is re-seeded at the next boot unless the
>    pair is recorded in `revoked_seed_defaults`, so a refusal on one of those pairs arises only for a pair
>    removed through `RbacStore::remove_permission` (which records it) or recorded there by hand; the rule is
>    the safeguard for that case and for a future authoring surface.
>
> A definitive deny is `403`; a FAILED read of the `ITServiceOwner` role's permissions is a
> retryable `503` (`retry_after_ms` 5000) on the fleet-read gate and on `require_scoped_permission`
> (an outage is not a missing grant, and the request is still refused). On a route behind the plain
> permission gate (`require_permission`) a service-scoped token is refused by the default-deny
> allow-list whatever the ceiling read returns, so a failed read there answers the same `403` as a
> healthy one, with no retry hint. The ceiling read goes through the
> RBAC authz circuit breaker with a 250 ms acquire budget, so a degraded store answers quickly and, once
> the breaker is open, without touching the pool (an open breaker is counted under `pool_acquire_timeout`). It is the same breaker operator permission checks use, so
> repeated ceiling-read failures can open it and an open breaker denies operators' cache-miss checks too
> (fail closed). The breaker counts consecutive failures and any successful authz read, a ceiling read
> included, resets the count, so a partial fault that lets the `role_permissions` read succeed while other
> authz reads fail can delay the breaker opening for operators' cache-miss checks. A read that is already admitted and holds a connection can still wait up to the pool's
> `lock_timeout` (10 s default) or `statement_timeout` (30 s default). On a dark network path (no reply at all)
> the wait is bounded instead by the pool's `tcp_user_timeout` (10 s), which is confirmed on Linux, unconfirmed
> on Windows and a no-op on macOS; and until two failures have returned, up to the pool size (16 by default,
> `--postgres-pool-size`) of these reads can each hold a connection for that long. One
> deferred item remains: the `authorize_list_read` supersede-to-intersect migration for the remaining callers
> is tracked in `docs/security-reviews/service-scope-phase2-migrations-2026-08.md`, so "every fleet-read
> route" above does not mean every route that lists per-agent data.
>
> **Service-scoped tokens and the account that created them.** The ceiling is the upper bound, not the
> grant: a service-scoped token may do to a device only what its creating account can do to that device
> at the time of the request. Per-device routes need that account to be active and to hold the permission
> for the device (`403` `minter_grant_missing`, naming it); per-device and fleet-read routes refuse a
> deactivated or removed account (`403` `minter_account_inactive`); a failed read is `503`. See
> [authentication.md](authentication.md#service-scoped-tokens), including the single-sign-on limitation.
> Accepted residual: a single-sign-on creator whose principal id the account
> store cannot hold (a SAML NameID with a space, `=`, `;`, a backslash, a quote or a backtick, or an id over
> 255 bytes) has no account row, so its token is judged by its SCIM record alone and deactivating an account
> row cannot stop it; revoke the token, or deactivate or delete the linked SCIM record.
>
> **Executions panel and `summarize_working_set` (`kind=execution`).** The
> workflow executions LIST fragment `/fragments/executions` and MCP
> `summarize_working_set` `kind=execution` were on the "still not covered" list
> and are now on `require_fleet_read` too: on the dashboard fragment a
> group-scoped-only operator gets a confined view where it previously got `403`,
> while `summarize_working_set` keeps its plain `Infrastructure:Read` first gate
> (a group-scoped-only operator still gets `403` there; only a caller with a
> global `Infrastructure:Read` plus a group-scoped `Execution:Read` is newly
> admitted). An author-run reachability probe (not independently adjudicated)
> found no out-of-scope disclosure through the old gate, because the flat gate
> only ever admitted global-grant callers, who are unfiltered anyway. With RBAC
> off (the shipped default) both surfaces are unconfined for every authenticated
> non-service, non-engine caller whose tier allows it (an engine principal is refused with
> `403` with RBAC off), and a service-scoped token is refused (`403`; the dashboard fragment shows a "You do not have permission to view executions." note at HTTP `200`). A service-scoped
> token sees on the fragment only executions that touched an in-scope agent: the
> owner disjunct (a principal's own dispatches) is suppressed for it, because its
> session username is the account that minted it. Since #5557 the same holds on
> every other execution read surface: a service-scoped token sees an execution only
> once an agent in its service scope has a status row for it, whoever dispatched it;
> the rows it sees name the dispatching operator (`dispatched_by`), which can be an
> account other than the one that minted the token. The per-target list (`GET /api/v1/executions/{id}/targets` and MCP `get_execution_targets`) is the one read that also admits the token on a target row for a device in its service scope, including a device that never answered, and serves only the rows of in-scope devices.
> **Exception to
> the degraded-store sentence above:** a degrade on the Executions panel is NOT a
> `503` the operator sees. The fragment's own failure notes (tracker or status
> read failure) and the gate's refusals (store not open becomes a
> `data-degraded="gate"` note, a permission refusal a `data-denied="true"` note)
> all render at HTTP `200`, because the dashboard drops `4xx`/`5xx` bodies; the
> gate's audit row is still written. An HTTP-status monitor of the fragment
> therefore no longer sees them, while `GET /api/v1/executions` keeps its real
> `403`/`503`. See `upgrading.md`. The `ITServiceOwner` ceiling for service-scoped
> tokens is applied by PR #5546 (the "Service-scoped tokens and `ITServiceOwner`"
> paragraph above), not by the executions-panel change.
>
> **Note (#1634):** the per-agent filter on `query_responses`/`aggregate_responses`/the
> REST visualization+responses endpoints is, under *normal* RBAC operation, currently
> **inert** — a holder of global `Response:Read` sees all agents' responses;
> per-management-group scoping of these specific reads is not yet effective (the
> gate change is tracked in #1634; this is a *different*, older primitive
> [`response_scope_fn`] than `require_fleet_read` below). Today that filter's only
> active effect is the corrupt-store fail-closed described above.
>
> **This does NOT apply to `/fragments/results` or the workflow executions-drawer**
> (#1712) — both migrated onto `require_fleet_read`, a *different* primitive whose
> per-agent filter is real and effective under normal RBAC operation, not inert:
> a management-group-confined or correctly service-scoped caller genuinely sees only
> their in-scope agents' data on those two readers today.
>
> **Update (#1634, closed):** the "inert" `response_scope_fn` filter described in
> both notes above is retired. `query_responses`, `aggregate_responses`, REST
> `/executions/{id}/visualization`, and the legacy `/api/responses/{id}`
> (`GET`/`/aggregate`/`/export`) are all now on `require_fleet_read`, the same
> real, effective primitive as `/fragments/results` and the workflow
> executions-drawer — a management-group-confined caller genuinely sees only
> their in-scope agents' data on every response reader on this page, not just
> the two named above. `GET /api/v1/executions/{id}`, `GET /api/v1/events`, and
> the dashboard `GET /sse/executions/{id}` migrated in the same round. See
> `docs/auth-architecture.md`'s "Third migration (#1634)" section for the full
> account, including the residuals it left open (a weaker own-dispatches-only
> confinement for MCP `list_executions` for a management-group-confined caller,
> since execution rows carry no single `agent_id` to filter by; a service-scoped
> token has been the exception since #5557 and uses the agent-evidence rule).

## The authorization topology floor (#2376)

Altogether 16 reads are treated as **authorization topology or audit evidence**
rather than ordinary operational data. Wherever the legacy RBAC-off fallback is the branch in
effect, they require the `admin` session role — the generic “any Read is
allowed” rule does not reach them. (With RBAC **enabled** they are ordinary
permission checks, so a seeded `Reviewer` holding `AccessReview:Read` is
admitted; the floor never overrides a live RBAC grant.)

| Securable:Operation | Surface |
|---|---|
| `AccessReview:Read` | The fleet-wide access-review grant export (SOC 2 CC6.2 evidence), which lists role grants held fleet-wide and on a management group (one row per principal per scope; see [Management Groups](management-groups.md#group-role-assignments-in-the-access-review)), `GET /api/v1/access-reviews*`, and the lighter-weight live listing of fleet-wide grants `GET /api/v1/rbac/roles/assignments` (+ MCP `list_rbac_role_assignments`, which does not list roles granted on a management group) — same securable, same sensitivity class, not a management-group-confined view |
| `UserManagement:Read` | `GET /api/v1/rbac/roles` and the rest of the RBAC role graph; and, because it is the grant of the `users` kind, the per-device live read of logged-in users (`POST /api/v1/dex/devices/{id}/live?kind=users`, MCP `get_device_live`): granting it for that read also hands over the role graph |
| `EnginePrincipal:Read` | The engine-principal inventory and grant graph, `GET /api/v1/engine-principals*` and the `list_engine_principals`/`get_engine_principal`/`list_engine_roles` MCP tools, and the two dashboard views over the same list: the Settings **Engine Principals** panel (`GET /fragments/settings/engine-principals`) and the principal panels of the Access **Tokens and principals** page. The Settings panel decides on the same permission test as the REST route: with RBAC on, an account administrator without the grant is refused (the panel says so) and a non-administrator who holds it, such as a `Viewer`, is admitted, although the `/settings` page itself stays administrator-only. It differs from the route in the ways listed once in [upgrading](upgrading.md), none of which admits a caller the route refuses. The panel's `200` responses (the roster and its in-page notes) are sent with `Cache-Control: no-store, private` and `Vary: Cookie`, and the `403` it sends an engine session or an MCP-tier token with `Cache-Control: no-store`; the REST route sends neither header (not one of the listed differences, which cover permission, refusal, store-failure and audit). |
| `Enrollment:Read` (#4031) | Auto-approve enrollment rules and pending-agent visibility, `GET /api/v1/enrollment/auto-approve-rules` and `GET /api/v1/enrollment/pending-agents` (service-scoped tokens are refused with `403` on both: the `ITServiceOwner` ceiling does not hold this pair) |
| `OidcConfig:Read` (#4031) | OIDC SSO configuration status, `GET /api/v1/settings/oidc` |
| `TlsConfig:Read` (#4028) | TLS settings read-twins, `GET /api/v1/settings/tls` and `GET /api/v1/settings/https` |
| `PluginSigning:Read` (#4028) | Plugin trust-bundle distribution, `GET /api/v2/agent/plugin-policy` (#4144 — there is deliberately no `/api/v1/settings/plugin-signing` route; the v1 predecessor stayed on `require_admin`) |
| `ServerConfig:Read` (#4028) | Server runtime-configuration read-twins — `GET /api/v1/settings/server-config`, `/settings/gateway`, `/settings/mcp` and `/settings/data-retention` |
| `AnalyticsConfig:Read` (#4028) | Analytics/offload configuration status, `GET /api/v1/settings/analytics` |
| `Forensics:Read` | Windows forensic-artefact and per-device application-usage reads (Wave 7 PR7.2), per-app privacy-permission grants, per-account SSH access (`remote_access_audit`) and per-process security posture (`process_introspect`); also the stored responses of those Forensics-tier plugins, of `interaction` (an `Infrastructure` plugin) and of `certificates` (a `Security` plugin), whose stored rows are Forensics-tier, on every response read path (REST, MCP, dashboard), which are served only to a caller holding it |
| `AuditLog:Read` (#5771) | The audit trail itself (SOC 2 CC6.1/CC7.2 evidence): `GET /api/audit`, `GET /api/v1/audit`, `GET /api/v1/audit/auth-sample`, `GET /api/v1/engine-principals/audit/no-admin`, the `query_audit_log` and `audit_engine_no_admin` MCP tools, and the `yuzu://audit/recent` MCP resource; and the dashboard views that quote the audit trail's text, including the revoke Detail of the Settings **Engine Principals** panel, the revocation detail of the Access **Tokens and principals** page, the Access audit log and sample fragments (`/fragments/access/audit/log`, `/fragments/access/audit/sample`) and the Dashboard activity panel (`/fragments/dashboard/activity`, which first requires the Administrator account role and then the grant) |
| `RevocationSource:Read` (ADR-0070 R1) | The registered CRL sources, `GET /api/v1/crypto/revocation-sources*` and `list_revocation_sources`/`get_revocation_source`: the operator-registered **egress targets** (CRL URLs the server will fetch, with their confirmed address classes and fetch status) map internal network topology. The surface is additionally behind the durable-administrator check in **both** RBAC states, so this floor is the RBAC-off half of a two-part control. |
| `OutboundRequest:Read` | The outbound request queue, `GET /api/v1/outbound/requests*` and the MCP tools `list_outbound_requests` and `get_outbound_request`: states, references and what an administrator's external account is doing (never the variables). A holder reads the requests they submitted. The account name stored at submit decides ownership, and another submitter's id answers as an unknown id (`404`). Reading every submitter's requests also needs `OutboundRequestAll:Read`. The one permission that cancel, resolve and replay check is `OutboundRequest:Write`; a role that resolves or replays another submitter's request also needs this `Read` and `OutboundRequestAll:Read` to read the attempt number both calls take |
| `OutboundRequestAll:Read` | Every submitter's outbound requests, for a holder of `OutboundRequest:Read`: the list and get reads above, and the health read (`GET /api/v1/outbound/connections/health`, the MCP tool `list_outbound_connection_health` and the **Outbound connections** panel of the Integrations page), whose queue counts and held requests cover every submitter's requests. Those three need `OutboundConnection:Read` and this read. It also decides whether a holder of `OutboundRequest:Write` can preview another submitter's request. The check of this permission by a list, a get or a preview writes no audit row. |
| `OutboundConnection:Read` | The outbound connections, `GET /api/v1/outbound/connections*` and the MCP tools `list_outbound_connections` and `get_outbound_connection`: the list names the hosts the server may send to. The health read (`GET /api/v1/outbound/connections/health`, the MCP tool `list_outbound_connection_health`) and the **Outbound connections** panel of the Integrations page need this read and `OutboundRequestAll:Read` |
| `OutboundPack:Read` | The stored outbound request packs, `GET /api/v1/outbound/packs*` and the MCP tools `list_outbound_packs` and `get_outbound_pack`: every stored pack version with its digest, the build and time with which this database first recorded it, and the definitions it holds. A definition's request path, a version's source reference and the account that recorded it are text a person outside this server may have written, so MCP leaves them out. The bytes of a version are read over REST only (`GET /api/v1/outbound/packs/{id}/content`). See [Outbound connections](outbound-connections.md#finding-the-definitions-of-a-pack). |

**Why this exists.** With RBAC **disabled**, the legacy fallback described
above allows any authenticated non-engine session to perform every `Read` —
that includes these 16. On a default install (RBAC ships disabled) that
handed a plain `user` session read access to the authorization topology
itself: who holds what role, and the complete access-review grant
population that is supposed to *be* SOC 2 CC6.2 evidence of controlled
access — and, until #5771, the full audit trail (who did what, to which
target, with what outcome, plus the free-text detail and, on the legacy
`GET /api/audit` route, each actor's role and source IP). The floor closes
that gap by denying these 16 reads to a
non-admin whenever the legacy fallback is the branch in effect — never by
changing behavior under a live RBAC grant.

**This does not affect RBAC-enabled deployments beyond the one closed
gap.** The floor only ever engages inside the legacy (RBAC-off) fallback; a
live RBAC branch always answers first when RBAC is enabled and enforced. In
particular, a non-admin holding the seeded `Reviewer` role (`AccessReview:Read`
+ `AccessReview:Attest`) continues to reach the access-review export exactly
as before — the floor never overrides that grant.

**If you are relying on a non-admin reaching one of these 16 reads on an
RBAC-disabled install,** that access is now denied. The supported remedy is
to enable RBAC and grant the appropriate role rather than to expect a
non-admin session to reach authorization topology while RBAC is off:

- For the access-review export: enable RBAC and assign the built-in
  `Reviewer` role (`AccessReview:Read` + `AccessReview:Attest`).
- For `/rbac/roles`: enable RBAC and grant `UserManagement:Read` (the
  built-in `Viewer` role holds it already).
- For the engine-principal inventory/roles reads: enable RBAC and grant
  `EnginePrincipal:Read` (the built-in `Viewer` role holds it already; a
  **custom** role that was granted `Security:Read` specifically to reach
  these routes must be re-granted `EnginePrincipal:Read` — see "Upgrade
  Notes" in [`server-admin.md`](server-admin.md)).
- For the enrollment auto-approve-rules/pending-agents reads: enable RBAC
  and grant `Enrollment:Read` — no built-in non-admin role holds it
  (`Administrator` only; unlike `EnginePrincipal`/`Directory`, `Viewer`
  deliberately does not, since these surfaces gate the fleet's enrollment
  admission policy). A service-scoped token is refused (`403`) on these
  routes whoever minted it, because `ITServiceOwner` does not hold the pair
  (the authority ceiling); use an Administrator-minted non-service token.
- For the OIDC SSO config status read: enable RBAC and grant
  `OidcConfig:Read` — `Administrator`-only for the same reason.
- For the audit trail (#5771): enable RBAC and assign a role that holds
  `AuditLog:Read` — the built-in `Operator`, `PlatformEngineer`,
  `ITServiceOwner` and `Viewer` roles already hold it, or grant it to a
  custom role. The `Reviewer` role does not hold it. Under RBAC, `AuditLog:Read`
  is not confined to a management group: a holder reads every row.

The floor is deliberately **not configurable** — there is no setting that
widens it back open. It is keyed on `(securable, operation)`, not on route
path, because an MCP tool and a REST route can share the same wire path
(every MCP tool call goes through the single `/mcp/v1/` JSON-RPC endpoint)
while gating different securables; a route-keyed floor could not
distinguish them. A denial from the floor is audited with a distinct reason
(`"topology floor: ..."` on the `auth.permission_required` /
`auth.scoped_permission_required` audit actions, `result=denied`) and
counted in `yuzu_auth_topology_floor_denied_total{permission}`, separate

> **Caveat — this counter is currently noisy (#2829).** Routes that PROBE a second
> permission to decide whether to include part of a response (`GET /api/v1/discover/permissions`
> and its MCP twin) run that probe through the same
> auditing permission gate. `GET /api/v1/management-groups/{id}/roles` is not one of them:
> `UserManagement:Read` is a required gate there, so a `denied` row from it is a real refusal. An ordinary non-admin call therefore increments this counter and writes
> an `auth.permission_required` `denied` row for a permission the caller never asked for. Until
> #2829 lands, do **not** alert on this counter alone as evidence of someone probing the
> authorization topology — correlate with the route in the audit row first. The Access
> principals fragments (`/fragments/access/principals/*`) are a further source: they probe
> `EnginePrincipal:Read` on every page view, a floored refusal moves this counter, and for a
> browser session no audit row accompanies the increment.
from an ordinary legacy-fallback denial, so a spike in floored denials is
visible without grepping audit-log text.

See `docs/auth-architecture.md` → "The authorization topology floor
(#2376)" for the full design rationale, and
`docs/security-reviews/authz-topology-floor-2026-08-05.md` for the recorded
decision (including what was deliberately excluded from the floor and why).

**The access-review export's `rbac_enforcement` stamp inherits this same
degrade-vs-outage ambiguity — read this if you're relying on it as
evidence.** `enabled`/`disabled`/`degraded` (full description:
`rest-api.md` → the `GET /api/v1/access-reviews/export` section) is derived
from the identical fail-closed machinery described above under "RBAC store
integrity (fail-closed / deny-on-degrade)" — a replica whose generation
refresh has failed reports `degraded`, same as a replica whose RBAC store is
unreachable. **Correlate against
`yuzu_server_rbac_read_degrade_total{reason=~"generation_refresh_failed.*"}`**
(and the narrower `stale_beyond_accepted_bound` reason) if you need to
distinguish "the store genuinely couldn't confirm state at pull time" from
"an administrator turned RBAC on/off" — the stamp alone cannot make that
distinction for you.

**The frozen campaign row is a strictly worse case than the live export.**
`GET .../export` recomputes `rbac_enforcement` fresh on every pull — a
transient degrade self-corrects the next time someone re-runs the export.
`POST /api/v1/access-reviews` (opening a review campaign) computes the
stamp **once**, at open time, and — per this feature's deliberate no-prune
retention policy — that campaign row persists **indefinitely**. A
`degraded` (or, on the cached-enabled short-circuit documented in
`rest-api.md`, an `enabled`) stamp recorded during a transient partition is
therefore **permanent evidence with no later self-correction**: re-reading
the same closed campaign always returns the value frozen at open, never a
retry. If a campaign was opened during a known RBAC-store incident, treat
its `rbac_enforcement` value as suspect and open a fresh campaign once the
store is confirmed healthy, rather than trusting the frozen one.

**This is an evidence-confidence gap, never a security-control failure.**
A stale or degraded `rbac_enforcement` reading never weakens actual
authorization — `check_permission`/`check_scoped_permission` independently
deny on the exact same degraded view (deny-on-degrade, ADR-0041, as
described throughout this section); nothing about the access-review stamp
being wrong changes what a real request is allowed to do. The risk is
purely that an auditor reading the export or a closed campaign draws the
wrong conclusion about what state RBAC was in — not that access control
itself misbehaves.

## Managing accounts and roles from the dashboard

The **Users and roles** page (`/access/users`, in the **Access** section of the sidebar) lists
the accounts that can sign in to this server and shows one account's details beside the list.
An administrator can add, remove and change accounts from it; the page calls the same routes
Settings uses, so the two stay equivalent.

- **Who can see it.** Any signed-in user can open the page. The Users panels need the
  Administrator account role; for anyone else each panel says it is not available to their
  account. A refused browser session writes no audit row (the panels load automatically, so
  a row per page view would fill the log with denials); a refused API or MCP token that
  reaches the panel URL is recorded as an administrator-required denial.
  The Roles and Role permissions panels need the `UserManagement:Read` permission and record each
  refused load as a permission-required denial, so a person without it leaves one denial row per
  refused panel (the Role assignments panel is covered below).
- **Account role versus RBAC role.** The account role (`admin` or `user`) is the legacy role:
  it decides who can open Settings and what applies while RBAC enforcement is off. RBAC roles
  apply once enforcement is on.
- **Add user.** Asks for a username and a password. New accounts always start as `user`; set
  the account role afterwards. If the server refuses (name taken, password too short or too
  long, reserved prefix, or a username that still belongs to a removed account) the dialog
  stays open and shows the server's message. The username is kept; the password field is
  cleared on every refusal, so retype it.
- **Change role.** Switches a local account between `admin` and `user` and signs the person
  out of the dashboard.
- **Revoke sessions.** Ends the account's dashboard sessions at once. API tokens are not
  revoked. It works for single sign-on accounts too.
- **Remove user.** Revokes the account's sessions and API tokens, then removes the account.
  Local accounts only.
- **Confirmation and MFA.** Each of these asks to confirm in the page. Remove, Change role and
  Revoke sessions also need a recent second-factor check: when yours is stale the page asks for
  an authenticator or recovery code and then repeats the action once. A single sign-on session
  signed in through OpenID Connect is told to sign in again at its identity provider and to repeat
  the action afterwards; a SAML session sees the server's refusal.
- **What is never offered.** Your own row has no Remove or role change (the
  server refuses both) and no Revoke sessions (it would end the page you are using; use Sign out
  everywhere). A single sign-on or SCIM account has only Revoke sessions: the page hides the other
  controls as a hint (the server refuses single sign-on principal names outright, but a SCIM
  account has a plain name that the local account routes accept). The page never guesses whether an account is the last
  administrator: the server's refusal is shown as it came.
- **When the outcome is unknown.** After a server error or a dropped connection the page says the
  change may or may not have been applied and reloads both panels, so what is shown is what the
  store holds. Only Revoke sessions can report that the action succeeded but its audit record
  could not be written; Add, Change role and Remove cannot raise that banner.
- **Roles and what they allow.** The **Roles** panel lists every role in the catalogue with its
  description, and **View permissions** shows one role's permissions grouped by area (a deny row
  says so). Both need `UserManagement:Read` (the Administrator and Viewer roles; an administrator
  account while RBAC is off) and use the same read as `GET /api/v1/rbac/roles` and
  `GET /api/v1/rbac/roles/{role}/permissions`. A store that does not answer is a red message,
  never an empty list; a role the catalogue does not hold is "No such role", which is different
  from a role that holds no permissions.
- **Who holds which role.** The **Role assignments** panel lists every fleet-wide grant (type,
  principal, role). It needs `AccessReview:Read` (the Administrator and Reviewer roles; an
  administrator account while RBAC is off) and uses the same read as
  `GET /api/v1/rbac/roles/assignments`. Each view writes an `rbac.assignments.list` audit row
  with the number of grants on record (before the 2000-row display cap), exactly as the REST call
  does; if that row cannot be saved the panel is still drawn and the response carries
  `Sec-Audit-Failed`. A grant table that cannot be read is a red message, never an empty table.
- **Assign and remove a role.** For a caller the server would admit, the panel offers **Assign role** (a
  username or SSO id and one of the seven fleet-wide roles; ITServiceOwner cannot be assigned fleet-wide and is not
  offered; the account does not have to exist yet) and **Remove** on a grant. These call
  `POST` and `DELETE /api/v1/rbac/roles/{name}/assignments`, which need a durable Administrator
  and a fresh MFA check. Whether the controls are drawn is decided by the same check those routes
  apply (the durable-Administrator rule, then the enforcement-regime check), asked again every time
  the panel loads, not by your account role: with enforcement on, an account whose role is `user`
  but which holds the Administrator grant is offered the controls, and an account administrator
  without the grant is not. If that check cannot be answered (a store is unavailable) the **Assign role**
  button is drawn disabled with "Your administrator authority could not be confirmed. Reload to try
  again." rather than hidden, and the per-row **Remove** controls are left out. The drawn controls are a hint only: every click is checked again by the
  server, and its refusal (last administrator, your own Administrator grant, the enforcement-regime
  guard) is shown as it came. A local username or an exact `oidc:` / `saml:` principal id can be removed here (an SSO id
  is sent in the query form of the unassign route); a group or engine grant reads "Not removable here". After a server error the panel reloads, because the
  change may have taken effect. The change can take a moment to appear on other servers.
- **RBAC roles and Assigned counts.** The Users table's **RBAC roles** column and the Roles
  table's **Assigned** column are filled from the Role assignments panel. They read "Not shown"
  whenever that panel was not read in full (refused, unreadable, or over the 2000-row cap); a
  count of 0 appears only when the grant table was read and the role holds none.
- **Your account.** For the signed-in user: **Change password** (local accounts only, ends every
  session, same route as Settings) and **Sign out everywhere** (ends every session and revokes
  every API token you own). If the server reports that a token revoke or a session end did not
  persist, the page says so and waits for you to choose to continue instead of redirecting at once.
  "Sign out all other sessions" is shown as not available yet.
- **Turning enforcement on or off.** The **RBAC enforcement** panel shows the current setting to
  every signed-in user (the cached view that `GET /api/v1/me` reports as `rbac_enabled`, plus an unconfirmed state that `/me` cannot show; `GET /api/v1/rbac/enforcement` returns both) and gives a durable
  Administrator (the same check as above) an **Enforce roles** switch. For anyone else the switch is disabled with
  "Only a durable Administrator can change this."; when the authority check cannot be answered it is disabled
  with "Your administrator authority could not be confirmed. Reload to try again." The switch always shows what the server holds: clicking it
  asks for confirmation, then (when your second-factor check is stale) for an MFA code, and then the panel is redrawn from the server, so a
  cancelled confirmation or a refusal leaves it where it was. The server's refusals (you would
  not remain an administrator, or the source regime does not recognise you) are shown with their
  remediation text. When the server cannot confirm the setting the panel says **Unconfirmed**
  instead of On or Off; it treats enforcement as on until it can. See "Enabling RBAC" for the
  lockout guards. An administrator who signs in through SAML always sees the switch
  disabled: the row a SAML sign-in writes is never counted as an administrator, so the route's caller check refuses it. An OpenID
  Connect administrator who holds a durable `Administrator` grant sees the switch drawn enabled with
  enforcement on, but turning enforcement off is refused unless the caller is an active local account with
  `role=admin`; with enforcement off it is drawn disabled for them (see "SSO-only fleets" under Enabling
  RBAC). After **Assign role** or **Remove** only the Role
  assignments panel reloads, so the switch can lag (for example after you grant yourself
  `Administrator`): reload the page once.
- **Why is a control disabled or missing?** The Assign role button, the per-row Remove controls
  and the Enforce roles switch are drawn from the server's own check, so the cause is one of
  these:
  1. Enforcement is off. The `Administrator` grant does not change a session while it is off; the account must be
     an active local administrator account (the check reads the RBAC store for the regime and
     the authentication database for the account). The RBAC enforcement panel shows which
     regime applies; `rbac_enabled` in `GET /api/v1/me` is the server's cached view of the
     switch, can lag a change, and does not report the could-not-confirm state;
     `GET /api/v1/rbac/enforcement` reports that state and the same advisory `administrator` verdict the page draws the switch from (except while the view is unconfirmed: the page then skips the verdict and shows **Unconfirmed**, whereas the route still returns it).
  2. Enforcement is on and the account does not hold the fleet-wide `Administrator` grant, as
     with an account administrator created after RBAC was enabled. Another Administrator assigns
     it. The affected account often cannot read the Role assignments panel itself (it needs
     `AccessReview:Read`), so another Administrator has to check its grants there or in the
     access-review export.
  3. The session is not an account with an active row and a grant. SAML administrators
     (their sign-in row is never counted) and MCP-tier and service-scoped tokens and engine credentials are never
     offered the controls, and JIT elevation does not count. An OpenID Connect administrator
     with a grant and an active account row is offered the controls under enforcement on, but
     turning enforcement off is still refused for them (see "Enabling RBAC"). An account whose role is `user` that holds the grant sees the
     controls but still reads "not available to your account" on the Users and Account panels,
     which need the `Administrator` account role.
  4. The controls are disabled with "Your administrator authority could not be confirmed.
     Reload to try again.": a store behind the check did not answer. Both stores matter in
     both regimes: with enforcement on the check reads your grants from the RBAC store, with
     enforcement off it reads your account from the authentication database. For an admitted
     caller a second check then reads the enforcement flag from the RBAC store and, with
     enforcement on, the `Administrator` grants joined to the active accounts (local, and provisioned OpenID Connect
     principals; RBAC and authentication tables together), or, with enforcement off, the active local administrator
     accounts only, with no grant read. So an outage of either store produces it in either
     regime. Check the pool alerts first (`YuzuPgPoolSaturated`, `YuzuPgAcquireWaitHigh`;
     `/readyz` stays green under pure pool saturation), then the `YuzuRbacReadDegraded`
     alert and `yuzu_server_rbac_read_degrade_total`. The hint's own reads (the grants, the regime check
     and the account read) log no warning and may not move that counter, so a flat counter and
     a quiet log do not mean the stores are healthy; only other reads that coincide with the
     outage, such as `RbacStore` warnings from unrelated requests, warn.
  5. The switch is live but the server answers `409` with a remediation. The hint decides who
     may attempt the change, not whether it would leave you an administrator: with enforcement
     off, a local administrator with no `Administrator` grant turning enforcement on ("assign
     yourself Administrator first"), and with enforcement on, a `user`-role account holding the
     grant turning it off. Nothing changes; follow the remediation text.
- **Checking your own permission.** **Check your own permission** asks the server whether your
  role grants an area and operation (for example `UserManagement` and `Read`). It checks role
  grants only; while enforcement is off access follows your account role, so Denied does not by
  itself block you. A role store that does not answer also reads as Denied on the server, so the
  page tells you to check again.
- **Temporary elevation.** **Your elevation** raises your own session to administrator for a
  limited time (reason required, recorded in the audit log, up to 1024 bytes; the duration is capped
  by the server). It needs elevation eligibility and an enrolled second factor and asks
  for an MFA code (an OpenID Connect session is sent to its identity provider instead); **Step down** ends it and is always safe. The page cannot show whether your
  session is currently elevated. Elevation does not satisfy the standing-Administrator rule: assigning
  roles and changing enforcement still need your own standing Administrator role, and
  changing an account role (Change role) needs your own account role to be admin: the server refuses it
  for a session that is only admin through an elevation.
- **Large directories.** The Users panel draws at most 500 accounts and the Role assignments panel at most 2000 grants, with a note saying how many exist. An account or grant beyond the cap is not reachable from this page (there is no search yet): use the Settings user table or the REST routes for it, and the derived "RBAC roles" and "Assigned" cells read "Not shown" when the grant table was capped.
- **What the audit trail shows.** Add user, Remove user and Change role write an `attempted` audit row first; if that write fails the server refuses the change with `503` and the `Sec-Audit-Failed` header, and nothing is created, removed or changed. The outcome row is written afterwards; if only that row is lost, the `attempted` row stands and reads as "started, outcome unknown". These three also refuse a cookie session whose request does not name this site in `Origin` or `Referer` (`403`, with a `csrf.denied` audit row), and Change role accepts only `application/json` (`415` otherwise); API-token callers are not subject to the same-site check. Opening or refreshing the Role assignments panel writes one `rbac.assignments.list` row per view, including the refresh that follows an elevation, step-down or enforcement change, so one session can write several rows with the same count.
- **SAML sessions.** A session that signed in through SAML cannot complete the second-factor step-up for Remove user, Change role or Revoke sessions; the page shows the server's refusal and its remediation text. Use a local administrator account or an administrator API token for those actions.
- **Unreadable store.** If the account store does not answer, the Users panel shows a red
  message with a Retry button. It never shows an empty list in that case, so a degraded store
  cannot be mistaken for "nobody is here".

## Managing groups from the dashboard

The **Groups and enrolment** page (`/groups`, in the **Estate** section of the sidebar) reads the
management-group tree, one group's details and its members. These three panels are read-only.
Creating, changing and deleting groups stays in Settings and the REST API. The roles held on a
group are not on this page yet.

- **Groups list and details** need the `ManagementGroup:Read` permission, the same check as
  `GET /api/v1/management-groups`. Every holder sees every group's name, type and member count.
- **Members** go through the fleet-read check (ADR-0017). A caller whose visibility is narrowed
  to some management groups sees only the members inside that visibility. The panel says "Only
  members within your scope are shown." and counts only the rows it shows; it never reveals how
  many were left out.
- **A refused panel** says it is not available to the account. It does not break the others.

What each kind of caller sees (RBAC enforcement off is the default install):

| Caller | Groups list and details | Members |
|---|---|---|
| Administrator, or a session elevated to it | Yes | All |
| Legacy `user` account, RBAC enforcement off | Yes | All |
| Viewer, RBAC on | Yes | Those in their scope |
| A leftover row of a built-in role other than `Operator` or `Viewer` on the root group (no new one can be assigned; it grants nothing) | No (`403`) | Not reachable: the row grants nothing, so the answer is that of an account with no group role |
| A leftover row of such a role on one group only (grants nothing) | No (`403`) | Not reachable: as above |
| Operator scoped to a group | No (`403`): Operator holds no `ManagementGroup` permission | Not reachable |
| Service-scoped API token, RBAC on | No (`403`) | Those within the token's service scope |

A page of "not available" notes is therefore the honest result for an operator who is scoped to a
group and holds no global `ManagementGroup:Read`: the page cannot offer a "my groups" view.

## Concepts

| Concept | Description |
|---|---|
| **Principal** | A user or group identity. Matches the authenticated username or an OIDC group claim. |
| **Role** | A named collection of permissions. Can be system-defined or custom. |
| **Securable type** | A category of resource that permissions apply to (e.g., `Infrastructure`, `Tag`). |
| **Operation** | An action on a securable type (`Read`, `Write`, `Delete`, `Execute`, `Approve`, `Push`, `Attest`, `Rotate`). |
| **Permission** | A single `(securable_type, operation, effect)` entry. Effect is `Allow` or `Deny`. |
| **Role assignment** | Binds a principal to a role, optionally scoped to a management group. |

## System Roles

Eight roles are created automatically and cannot be deleted:

| Role | Permissions | Use case |
|---|---|---|
| **Administrator** | All 5 CRUD operations on all 43 securable types, plus Push on GuaranteedState, Attest on AccessReview, and Rotate on ApiToken (P2 #11, SOC 2 CC6.3 — self-service human token rotation) (218 permissions) | Server admins, security team leads |
| **PlatformEngineer** | Full CRUD on InstructionDefinition and InstructionSet; Read on Execution, Schedule, Approval, Tag, AuditLog, Response, Inventory; Read/Write/Delete/Push on GuaranteedState | Authors and managers of YAML instruction definitions, sets, and Guardian rules |
| **Operator** | Read/Write/Execute/Delete on InstructionDefinition, InstructionSet, Execution, Schedule, Tag; Read and Approve on Approval; Read on AuditLog, Response, and Inventory; Read and Push on GuaranteedState | Day-to-day instruction execution, schedule management, tagging, and Guardian rule distribution |
| **ApiTokenManager** | Read, Write, Delete, Rotate on ApiToken (4 permissions) | Create, revoke, rotate, and manage API tokens for programmatic access |
| **ITServiceOwner** | All 5 CRUD operations on 18 securable types, plus Push on GuaranteedState, plus Workflow:Read, plus Decommission:Delete (93 permissions). Excludes 25 of the 43 securable types, including UserManagement, Security, ApiToken, AccessReview and EnginePrincipal | The authority ceiling for service-scoped API tokens; not assignable to a person |
| **Viewer** | Read on 24 securable types (24 permissions) — an explicit allow-list in `rbac_store.cpp`'s seed, *not* “everything except” | Helpdesk staff, auditors, read-only dashboards |
| **Reviewer** | Read and Attest on AccessReview (2 permissions) | Periodic access reviews (SOC 2 CC6.2) — the non-admin role that can attest or flag a grant, other than a grant that names the reviewer (a user grant for the reviewer's own account, an engine principal the reviewer owns (now, or when the campaign opened: a former owner stays refused after a transfer; the way out is another reviewer, or a new campaign, which freezes the current owner as the grant's owner), or a group the reviewer belongs to). Plan at least two reviewer identities, because nobody can decide a grant that names them. With RBAC off only administrators can attest, so create a second administrator account; with RBAC on, assign the role to a person who is not the subject of the grant and not a member of a group under review. A grant that no available reviewer may decide stays `pending`, and closing the campaign leaves it pending and counted in `pending_count`: an incomplete review is recorded as such |
| **ForensicsAnalyst** | Read on Forensics, Response, Execution and Inventory (4 permissions). No Execute and no write of any kind | Read-only analysts of Forensics-tier response rows. Fleet-wide assignable only; cannot dispatch; not part of any other role |

### Who reads approval requests in full

Whether a reader sees the whole approval request (the frozen request, the scope, the excluded reviewers and the reviewer's comment) or a reduced row follows `Approval:Approve` on the credential in use, not `Approval:Read` (#4654). The seeded roles (`rbac_store.cpp`, `seed_defaults`):

| Reader | Other people's tickets |
|---|---|
| `Administrator`, `Operator` (each holds `Approval:Approve`) | Full |
| `Viewer`, `PlatformEngineer` (`Approval:Read` only) | Reduced |
| `Reviewer`, `ApiTokenManager`, `ForensicsAnalyst`, or no role (no `Approval:Read`) | No queue access: the list and count routes and the MCP tools answer with only their own tickets (owner admission), and the Approvals page and tab refuse them |
| Any reader, on a ticket they submitted | Full |
| RBAC off (the default): an administrator | Full |
| RBAC off: any other signed-in user | Reduced |

`ITServiceOwner` also holds `Approval:Approve`, but it cannot be assigned to a person, and a service-scoped token is refused on approval reads, so no ordinary credential reads in full through it.

A user-scoped API token follows its owner's role. An MCP token is also limited by its tier: a `readonly` or `operator` token is denied `Approval:Approve` by the tier, so it reads other people's tickets reduced even when its owner is an approver; a `supervised` token passes the tier and then follows the owner's role. To read approval requests in full from an agent, use a supervised-tier token owned by a user who holds `Approval:Approve`, or use the dashboard Approvals page. The full tier follows holding `Approval:Approve`, not being able to decide: a SAML session, or a local account with no enrolled MFA factor, with `Operator` reads full rows but cannot approve or reject.

### The ForensicsAnalyst role

`ForensicsAnalyst` is the delegable read tier for the stored rows of Forensics-tier plugins (`app_usage`, `browser_inventory`, `certificates`, `execution_artifacts`, `interaction`, `privacy_permissions`, `process_introspect`, `remote_access_audit`), which only a caller holding `Forensics:Read` is served (see the `Forensics` and `Response` rows under "Securable Types"). Without it, the only built-in holder of `Forensics:Read` is `Administrator`, so there would be no way to give an analyst these rows short of administrator rights or writing the grants by hand in PostgreSQL.

- **Read-only.** Exactly four permissions: `Forensics:Read`, `Response:Read`, `Execution:Read` and `Inventory:Read`. It holds no `Execute` and no write of any kind, so it cannot dispatch a command, and it is part of no other role.
- **Fleet-wide assignment only.** Assign it with `POST /api/v1/rbac/roles/ForensicsAnalyst/assignments`, the MCP `assign_rbac_role` tool or the **Assign role** control on the Users and roles page (see "Fleet-Wide Role Assignment" below). Assigning it at management-group scope is not offered: the scoped assignment routes accept only `Operator` and `Viewer`, and the management-group store refuses the role there.
- **Not for engine principals.** It is a built-in (system) role, and the engine-principal assignment gate refuses a built-in role, so an engine principal cannot be given the seeded role. The one exception is a hand-made non-system role of the same name (see "Created at server start" below), which the gate does not recognize as built-in.
- **Inert while RBAC enforcement is off.** The legacy permission fallback is unchanged and `Forensics:Read` stays administrator-only until enforcement is on; a stored assignment is neither erased nor honored in that state, and takes effect again when enforcement is switched back on. See "Enabling RBAC".
- **Breadth: assign it as a high-sensitivity read role.** `Response:Read` is fleet-wide and covers the stored responses of every plugin, including the usage-class `device.live.*` results (process tree, active connections, logged-in users, DNS resolver cache), and `Inventory:Read` reaches the device configuration-item inventory (serial number, system UUID, MAC addresses) fleet-wide, and, since the MCP inventory tools moved to it, the three MCP inventory tools too (`query_inventory`, `list_inventory_tables`, `get_agent_inventory`). These are the minimum the tier needs to interpret a forensic row, and the `Viewer` role already holds both (and `Execution:Read`), so over a `Viewer` the role adds only `Forensics:Read`; but an analyst can read all of it, so include the role in access reviews as such.
- **Collection stays approval-gated.** The role lets its holder read what was collected; it does not let them collect. A user holding `Operator` plus `ForensicsAnalyst` passes the permission step of a Forensics-plugin dispatch, but the dispatch is still `AdminOrApproval`: a caller who is not an effective administrator needs an approval ticket. A user holding only `ForensicsAnalyst` cannot dispatch at all: `POST /api/command` refuses with `403` at the `Execution:Execute` gate, and on the MCP `execute_instruction` tool at the supervised tier the approval step runs before the tool's own permission check, so an approval ticket can be spent by a call that is then refused for the same reason (an ordering that already applied to any caller lacking `Execution:Execute`).
- **API tokens.** A token carries its creator's authority. A plain API token and an MCP-tier token (a read is permitted at every tier) created by a global `Forensics:Read` holder carry that global read. A service-scoped token never carries it, even when its creator holds the role. There is no management-group scoped read tier: only a global `Forensics:Read` admits Forensics rows, whichever kind of caller asks, and a `Forensics:Read` grant scoped to a management group (which can only be written by hand in PostgreSQL, an unsupported route that does not pass through the server and so is not recorded in the in-product audit log or covered by the guards on the assignment routes) reads nothing from the stored-response surfaces. The one other consumer of such a grant is the per-device application-usage read (`GET /api/v1/forensics/agents/{id}/app-usage` and MCP `get_agent_app_usage`), a different data set with its own per-device scoped gate that still honors a group-scoped `Forensics:Read` held through a custom role for devices in the group (a group row of `Administrator` or `ForensicsAnalyst`, the two built-in roles that hold it, confers nothing). The scoped assignment routes accept only `Operator` and `Viewer`, and engine principals cannot hold a scoped assignment. None of `Operator`, `Viewer` and `ITServiceOwner` holds `Forensics:Read` (a unit test pins this); adding a scoped tier would need a production authoring path, a fresh review and end-to-end tests. A token or MCP caller without a global `Forensics:Read` also leaves one `auth.permission_required` denied audit row per read of stored responses; an interactive browser sign-in does not.
- **Per plugin, not per kind of data.** The role unlocks the stored rows of the six `Forensics` plugins, of `interaction` and of `certificates` only. Other plugins can return comparable information (file, registry, WMI or event-log reads, for example) under their own securables, and their stored rows stay under `Response:Read`.
- **Created at server start.** The role is created by the idempotent seed pass that runs at every server start, with no migration, and is assigned to nobody. If a role named `ForensicsAnalyst` that is not a built-in role already exists (it can only have been created by hand in PostgreSQL), it is kept as it is, the four grants are NOT added to it (so its existing holders gain no `Forensics:Read`), and the server logs one error naming the role at start-up; the built-in role is then unavailable until the hand-made role is removed and the server restarted. To find it, list the roles (`GET /api/v1/rbac/roles`) and look for `ForensicsAnalyst` with `is_system` false, and its holders with `GET /api/v1/rbac/roles/assignments`. While the collision exists, assigning `ForensicsAnalyst` through `POST /api/v1/rbac/roles/ForensicsAnalyst/assignments` or `assign_rbac_role` is refused as a name collision (409 on REST, an invalid-params error on MCP, audited). There is no product route to remove a role, so the remedy is direct SQL on the `rbac_store` schema, which is unsupported and not audited: create a replacement role under another name first if its holders need one, then `DELETE FROM rbac_store.roles WHERE name = 'ForensicsAnalyst' AND NOT is_system`, which also removes the role's grants and assignments (they reference the role by name with `ON DELETE CASCADE`, and a role with grants cannot be renamed); a hand `DELETE` does not bump the RBAC generation, so restart every serving replica afterwards. If the seed's role check cannot be completed at start-up, the four grants are withheld for that boot and added at the next one (an error is logged). Grants an earlier build already merged into such a role are not removed. Because that role is not a built-in role, the engine-principal bar above does not apply to it, so review its assignments and grants.

## Securable Types

| Securable type | Description |
|---|---|
| `Infrastructure` | Agent endpoints (query, command, patch); also the per-device live reads of services, adapters, Wi-Fi, IP addresses, ARP, the DNS cache, listening ports, active connections and capture sources, and the connections of a process tree (`POST /api/v1/dex/devices/{id}/live`, MCP `get_device_live`), which return personal data (see below); also the global grant of the `echo`/`sql` pair that the per-device DEX reads `POST /api/v1/dex/devices/{id}/perf-live` and `/procperf-live` (MCP `get_dex_device_perf_live` and `get_dex_device_procperf_live`) dispatch as the caller, on top of their two per-device scoped grants (seeded to `Administrator` and `ITServiceOwner`; `Viewer` and `Operator` do not hold it) |
| `Tag` | Asset tags applied to devices. `Tag:Read` held through a management group admits the tag queries (`POST /api/tags/query`, `POST /api/v1/tags/query`, MCP `search_agents_by_tag`) and `GET /api/v1/tag-compliance`, filtered to the group subtree; the single-agent tag reads still need a global grant |
| `InstructionDefinition` | YAML-defined instruction templates |
| `InstructionSet` | Grouped collections of instructions |
| `Execution` | Running or completed instruction instances |
| `Response` | Instruction response data (rows written by Forensics-tier plugins additionally need `Forensics:Read`) |
| `Schedule` | Cron-style recurring instruction schedules |
| `Approval` | Approval workflow entries. `Read` admits the queue; `Approve` also controls how much of each request a reader sees (see "Who reads approval requests in full") |
| `ManagementGroup` | Hierarchical device groups |
| `UserManagement` | User accounts and role assignments; also the per-device live read of logged-in users (account names and remote hosts), and the topology-floored role-graph reads |
| `Security` | Security settings (TLS, enrollment, quarantine, CA and KEK reads, and privilege-posture reads such as the local_security_policy `sudoers` content) |
| `ApiToken` | API token lifecycle |
| `AuditLog` | Audit event records. `AuditLog:Read` is in the topology floor (#5771): admin-only while RBAC is off. |
| `Policy` | Guaranteed State policy fragments and composed policies |
| `DeviceToken` | Agent device-token issuance and revocation |
| `SoftwareDeployment` | Software deployment campaigns |
| `License` | Enterprise license records |
| `FileRetrieval` | File upload and download operations |
| `GuaranteedState` | Guardian (Guaranteed State) policy rules, events, and status |
| `Inventory` | Installed-software inventory synced from endpoints (ADR-0016); the generic per-source inventory blob reads (`GET /api/v1/inventory/tables`, `GET /api/v1/inventory/{agent_id}/{plugin}`, `POST /api/v1/inventory/query` and `/evaluate`, the legacy `/api/inventory/*` routes and the MCP tools `query_inventory`, `list_inventory_tables` and `get_agent_inventory`; the MCP tools were gated on `Infrastructure:Read` before this build, so `PlatformEngineer`, `Operator`, `Viewer` and `ForensicsAnalyst` gain them and a custom role holding `Infrastructure:Read` without `Inventory:Read` loses them; a caller whose `Inventory:Read` comes through a management group is served its own devices); also the per-device live reads of uptime, processes, the process tree, disk space and the eight hardware and disk kinds |
| `EnginePrincipal` | Engine-principal inventory and fleet-wide grant-graph reads (list/get engine principals, list their assigned roles) — cut away from `Security` (#2376) so this narrower read is not gated by the same broad permission that also covers CA/quarantine/KEK operational reads. See "The authorization topology floor" below. |
| `Forensics` | Forensic-artefact reads (Windows execution artefacts — ShimCache/AmCache/Prefetch; per-device application-usage projection and the fleet application-usage aggregate (`GET /api/v1/dex/apps/usage`, the MCP tool `get_dex_apps_usage` and the Usage view of the dashboard Apps tab, `GET /fragments/dex/apps/usage`, all of which also need `GuaranteedState:Read`); per-app privacy-permission grants; per-account SSH authorized-key fingerprints and sshd settings). Held by default by Administrator and by the read-only `ForensicsAnalyst` role (absent from the Viewer read-list). The stored results of these plugins are served only to a caller who holds `Forensics:Read` in addition to `Response:Read`; to any other reader of the response APIs those rows are absent. With RBAC enforcement off, `Forensics:Read` is administrator-only, so a non-administrator session does not see them either. Only the `plugin` name is stored with a response row, so the filter is per plugin: a plugin that mixed Forensics and ordinary actions would have all of its rows treated as Forensics-tier until the action name is stored too (no such plugin exists today). Every catalogue row on it is single-target (exactly one agent id, no fleet/scope fan-out) and `AdminOrApproval`-gated. The one row that writes is `app_usage.foreground_switch` (`Forensics:Write`), which turns the per-user foreground collector on or off for one explicit device; Administrator holds `Forensics:Write` by default and `ForensicsAnalyst` does not, and with four-eyes enforcing it is refused like every other device change. Wave 7 PR7.2/PR7.3. |
| `Decommission` | Device-level agent-erasure gate for `DELETE /api/v1/sle/agents/{id}` (ADR-3018 Decision 9, amended Wave 7 PR7.2). `Decommission:Delete` authorizes for the whole decommission cascade's blast radius (eleven per-agent stores: five spanning `Inventory`, `GuaranteedState`, and `SoftwareLicensing`, a sixth `Forensics`-governed store, the `endpoint_state` presence row read on `/hardware` and `/viz/fleet`, the fleet certificate inventory, whose own read securable arrives with the certificate read surface, and the Guardian compliance-census store, read under `GuaranteedState:Read` and so the second `GuaranteedState`-governed member after the app-perf store, the device's protection record (anti-virus and disk-encryption state; no read route ships in this build), and the device's management-group memberships, read under `ManagementGroup:Read`) in one grant, replacing a hand-maintained per-store conjunction. `Decommission:Delete` is also the authority to remove the device's membership rows in every management group, including groups the caller could not otherwise write (owner ruling, Dave Rae, 2026-11-17; ADR-3018 Decision 9 update note): a service-scoped token admitted for a device in its service cannot use the member-removal routes, yet its decommission removes the device from every group, and group-targeted compliance policy, Guardian and collection-settings coverage of the device ends. The groups the device left are recorded in the `sle.agent.decommission` outcome audit row. |
| `RevocationSource` | Registered CRL sources (ADR-0070 R1): the CAs and the CRL URLs the server may fetch for them (`/api/v1/crypto/revocation-sources*`, six MCP tools). Operations: `Read` (list, get) and `Write` (register, replace, remove, reset the anti-rollback marks; removal is a `Write`, there is no `Delete`). Seeded to **Administrator only**, and **not grantable**: every route and tool ALSO requires a durable Administrator role (the `is_rbac_administrator` check), so a custom role granted `RevocationSource:Read` or `:Write` is still refused, in both RBAC states. The access-review export lists any such grant, which is how it is found. Denied to a service-scoped token. |
| `OutboundConnection` | Outbound connections: the HTTPS destinations the server may send to, each with its authentication scheme, sealed credential and allowed request definitions (`/api/v1/outbound/connections*`; MCP has the two reads and the health read only). Operations: `Read` (list, get), `Write` (create, replace, pause, resume, and stage, promote, discard or test a next credential) and `Delete`. Seeded to `Administrator` only; a custom role may be granted it, and there is no second administrator check. `Read` is in the topology floor. See [Outbound connections](outbound-connections.md). |
| `OutboundRequest` | Outbound requests: the queue of calls the server sends through a connection (`/api/v1/outbound/requests*`; MCP has `submit_outbound_request`, `submit_outbound_request_batch` and the two reads). Operations: `Read` (list, get: the requests the caller submitted, or every submitter's with `OutboundRequestAll:Read`), `Execute` (submit one request, or up to 100 over REST and 25 over MCP in one batch) and `Write` (cancel a queued request, or release a `dead` request that holds an ordering key, settle one whose send outcome is unknown, send a `dead` one again, and preview what the next send would be: `POST /api/v1/outbound/requests/{id}/cancel`, `.../resolve` and `.../replay`, `GET .../preview`, and the MCP tools `cancel_outbound_request`, `resolve_outbound_request`, `replay_outbound_request` and `preview_outbound_request`; the preview needs `Write` and not `Read` because it shows rendered values the read views never show, and another submitter's request only with `OutboundRequestAll:Read`; from the answers of cancel, resolve and replay a holder of `Write` can learn whether another submitter's request exists, the state it is in, its attempt number, its generation and why an action was refused, and no variable, URL, header or body; on the supervised list, so a supervised token needs an approval ticket, and operator and read-only tokens are refused). Seeded to `Administrator` only. Only a local administrator can submit: a federated principal is refused whatever it holds. `Read` is in the topology floor. Ownership is the account name stored at submit. The sender checks `OutboundRequest:Execute` on the submitter again at send time. Deciding the approval ticket of a `submit_outbound_request` or `submit_outbound_request_batch` call (approve or reject) also needs `OutboundRequest:Execute`; the Approvals page shows the decision controls only to a holder, and approval itself still needs MFA, so a second administrator with MFA is needed. See [Outbound requests](outbound-requests.md). |
| `OutboundRequestAll` | Reading every submitter's outbound requests. Only `Read` is used. A caller who holds `OutboundRequest:Read` and `OutboundRequestAll:Read` reads every submitter's requests in the list and get routes and tools; the health read (`GET /api/v1/outbound/connections/health`, `list_outbound_connection_health`) and the **Outbound connections** panel need it as well as `OutboundConnection:Read`. Seeded to `Administrator` only. A role meant to see every submitter's requests, connection health or the panel needs this `Read`, and so does a role that resolves or replays another submitter's request, to read the attempt number those calls take. As shipped, only `Administrator` holds it; adding it to a custom role is the direct database write described under "Custom Roles". With RBAC enforcement off, administrators read all. `Read` is in the topology floor. See [Outbound requests](outbound-requests.md). It also decides whether a holder of `OutboundRequest:Write` can preview another submitter's request. The check of this permission by a list, a get or a preview writes no audit row. |
| `OutboundPack` | The outbound request packs stored in this server's database: the list and one version with its definitions (`GET /api/v1/outbound/packs` and `GET /api/v1/outbound/packs/{id}`, the MCP tools `list_outbound_packs` and `get_outbound_pack`) and the exact bytes of a version (`GET /api/v1/outbound/packs/{id}/content`, REST only). `Read` and `Write` are used (`Write` for the import; `Delete` is held and used by nothing), and no route removes a pack. Seeded to `Administrator` only, so a role that is not `Administrator` needs a grant for `Read`, a direct database write as for any custom-role grant (see "Custom Roles"). `Write` is **not grantable in effect**: the import also requires the durable administrator decision that `RevocationSource` uses (`is_rbac_administrator` and the regime check), which admits an active local or OIDC account that holds `Administrator` directly (an OIDC account only while RBAC is on). A custom role granted `OutboundPack:Write` is refused, in both RBAC states. So is an administrator who holds the role only through a group or a temporary elevation, and so is a SAML session: its account is never counted as an administrator. A service-scoped, engine or MCP-tier token is refused too. An administrator's own API token is admitted without a fresh MFA proof, so a program that holds one can import. The access-review export lists any such grant, which is how it is found. A successful read writes no audit row on REST and the usual `mcp.<tool>` row on MCP; a caller refused `OutboundPack:Read` gets the usual `auth.permission_required` row. `Read` is in the topology floor: with RBAC enforcement off it needs an administrator session. See [Outbound connections](outbound-connections.md#finding-the-definitions-of-a-pack). |
| `SoftwareLicensing` | Discovered software-licence facts synced from endpoints (ADR-3018) |
| `AccessReview` | Periodic access-review campaigns and attestations (SOC 2 CC6.2). Seeded to Administrator and `Reviewer` only — deliberately NOT `AuditLog`, see "The authorization topology floor" above |
| `Workflow` | Multi-step workflow definitions and executions |
| `ProductPack` | Installed product packs |
| `PluginConfig` | Per-plugin configuration and kill switches |
| `PluginSecret` | Per-plugin secret material — never Operator-readable. `Write` sets or rotates a secret, `Delete` removes it, and `Read` authorises a dispatch that names a stored secret (ADR-3011): the secret is sent to the plugin with that one command, never returned by a route or tool |
| `UploadGrant` | Upload-grant mint/revoke lifecycle |
| `PowerManagement` | `power_health.set_power_plan`, the plugin surface's only destructive power action |
| `Directory` | AD/Entra-synced user and group data |
| `TlsConfig` | TLS settings. Server-administration: denied to every MCP tier, and admin-floored when RBAC is off |
| `PluginSigning` | Plugin-signature enforcement settings. Server-administration, same posture as `TlsConfig` |
| `ServerConfig` | Server runtime configuration. Server-administration, same posture as `TlsConfig` |
| `AnalyticsConfig` | Analytics/offload configuration. Server-administration, same posture as `TlsConfig` |
| `Enrollment` | Auto-approve enrollment rules and pending-agent visibility |
| `OidcConfig` | OIDC SSO configuration |

**The per-device live read and these three grants.** `POST /api/v1/dex/devices/{id}/live` and the MCP tool `get_device_live` decide the kind's own pair at the dispatch chokepoint (global `Inventory:Read` for 12 kinds, `Infrastructure:Read` for nine, `UserManagement:Read` for `users`) besides the two scoped gates. With RBAC on, `Operator` holds `Inventory:Read` only, `ITServiceOwner` holds `Infrastructure:Read` and `Inventory:Read` but not `UserManagement:Read`, and `Viewer` holds `UserManagement:Read` and `Inventory:Read` but neither `Infrastructure:Read` nor `Execution:Execute`; a principal assigned both `Viewer` and `Operator` can therefore read `users` although neither role alone can. The tiering follows each pair's own securable (owner ruling, no new securable), not the data class: `connections` and `dns_cache` are usage-class yet sit on `Infrastructure:Read`, which `ITServiceOwner` holds, while `users` needs `UserManagement:Read`. An access review that attests `Infrastructure:Read` or `UserManagement:Read` is attesting these reads. The grants do not apply to the dashboard cards (they dispatch as the system) or to the stored replies (any `Response:Read` holder reads them), and while RBAC is off they are not consulted at all. A service-scoped token is held to the `ITServiceOwner` ceiling per pair on REST, MCP and the dashboard cards, so it cannot read `users` on any of them. On REST and MCP its effective read is the intersection of that ceiling and its minter's own grant on each pair, and the two scoped gates require the minting account to be active and to hold `GuaranteedState:Read` and `Execution:Execute` for the device; on the dashboard cards the minter's grant is not consulted (they dispatch as the system with no caller), but a service-scoped token cannot run a card at all: after the ceiling it is refused at the run step before anything is dispatched, with an audited `service_scoped_refused` row (#9163), so the cards read nothing for it. `POST /api/v1/bundles` and the MCP tool `execute_bundle` hold a service-scoped token to the same ceiling on every step (the step's pair must be inside the `ITServiceOwner` ceiling as well as held by the minter, and an unreadable ceiling refuses the step); MCP `execute_bundle` also checks the ceiling for `Execution:Execute`, as the REST route's scoped gate does. See [device-management.md](device-management.md#granting-an-automation-account-the-live-reads).

**The per-device DEX reads and `Infrastructure:Read`.** `POST /api/v1/dex/devices/{id}/perf-live` and `/procperf-live` (MCP `get_dex_device_perf_live` and `get_dex_device_procperf_live`) dispatch the canned `echo`/`sql` query as the caller, so with RBAC on they need `GuaranteedState:Read` and `Execution:Execute` scoped to the device **and** the global `Infrastructure:Read` of that pair. The dashboard panels they mirror dispatch as the system and need only the first two, so with RBAC on a role that can load a panel can be refused the twin with `403`. Group-scope assignment accepts only `Operator` and `Viewer`, neither of which holds `Infrastructure:Read`, so no principal confined to a management group can pass. With RBAC off the twins are admin-only: the scoped Read passes for any authenticated user and the scoped Execute needs the `admin` role (a non-admin gets `403` `admin role required`). A service-scoped token is refused outright with RBAC on (`service_scoped_refused`); with RBAC off the generic scoped gate refuses it first (`service-scoped tokens require RBAC to be enabled`, no `reason`). The REST refusal for a missing `Infrastructure:Read` does not name the grant (`dispatch denied: reason=forbidden`); this table is where it is named.

### Not RBAC-gated: per-operator result sets

Result sets (scope-walking capability §30, `docs/scope-walking-design.md`) are **ownership-scoped, not RBAC-gated** — the RBAC toggle above has no effect on them, whether it is on or off, except the members read (see below), which is also gated on `Infrastructure:Read` when RBAC is enforced. This is a deliberate phase-1 design (design §4.1), not an oversight, and it is unaffected by [#5047](https://github.com/Tr3kkR/Yuzu/issues/5047)'s fix below.

The 8 routes/tools in this family authorize on `owner_principal == session.username`, with one exception: the members read (`GET /api/v1/result-sets/{id}/members`, `get_result_set_members`) also needs `Infrastructure:Read`, which under RBAC enforcement, of the built-in roles, only `Administrator` and `ITServiceOwner` hold (a custom role can be granted it):

| REST | MCP tool | Dashboard fragment |
|---|---|---|
| `GET /api/v1/result-sets` | `list_result_sets` | `GET /fragments/result-sets/sidebar` |
| `POST /api/v1/result-sets` | `create_result_set` | `POST /fragments/result-sets/create` |
| `GET /api/v1/result-sets/{id}` | `get_result_set` | `GET /fragments/result-sets/{id}/detail` |
| `GET /api/v1/result-sets/{id}/members` | `get_result_set_members` | `GET /fragments/result-sets/{id}/members` (same `Infrastructure:Read` scope, applied before the page limit) |
| `GET /api/v1/result-sets/{id}/lineage` | `get_result_set_lineage` | *(shown as the breadcrumb on the detail fragment)* |
| `POST /api/v1/result-sets/{id}/pin` | `pin_result_set` | `POST /fragments/result-sets/{id}/pin` |
| `POST /api/v1/result-sets/{id}/unpin` | `unpin_result_set` | `POST /fragments/result-sets/{id}/unpin` |
| `DELETE /api/v1/result-sets/{id}` | `delete_result_set` | `POST /fragments/result-sets/{id}/delete` |

`ResultSet` appearing as a `target_type` in audit rows, and the `Infrastructure:Write`/`Infrastructure:Delete` labels the 4 write tools (`create_result_set`/`pin_result_set`/`unpin_result_set`/`delete_result_set`) carry internally — the other 4 tools in the table above carry the label `Infrastructure:Read`; for list, get and lineage it is tier-bucketing only, and for `get_result_set_members` it is also a real check (see above) — are **not** a real RBAC securable or grant — they are borrowed labels used only to bucket the tools into the MCP tier/approval belt below (see "MCP tier/approval belt" below); naming them as a `.permission` an operator could self-remediate with would be a false claim, so the 403 body for a denial on this surface never does.

**No admin override.** `ResultSetStore::delete_set`/`pin`/`unpin` take only an id — there is no admin-bypass parameter, and every caller (REST's `load_owned`, MCP's `rs_load_owned`, the dashboard fragments' `rs_get_owned`) runs the ownership check before calling any of them. The one owner-blind path is `gc_sweep()`, the background TTL reaper — not an operator-triggered action, and it never deletes a pinned set.

**MCP tier/approval belt (added by #5047).** Ownership is the primary — and, for an untiered caller, with the single exception of the members read, only — gate on this surface. But the 4 write operations (create/pin/unpin/delete) also carry the same MCP tier/approval enforcement every RBAC-gated route gets (`AuthRoutes::require_tier_policy`, extracted from `require_permission`): a `readonly`-tier bearer cannot reach any of them, an `operator`-tier bearer cannot reach any of them (`Infrastructure:Write`/`:Delete` are not on `tier_allows()`'s operator allow-list), and a `supervised`-tier bearer's create, pin, unpin and delete each need an approval ticket (`Infrastructure:Write` and `Infrastructure:Delete` are non-read pairs, and `requires_approval()` asks for a ticket for every such pair that is not on its closed exempt table). Before #5047 this belt applied on the MCP transport only — a tiered bearer could reach the identical REST/dashboard-fragment route and skip it entirely, since these routes have no `perm_fn`/RBAC gate to carry the belt. #5047 wires the belt into all 8 write sites (4 REST + 4 fragments) so a token cannot bypass its tier by switching endpoints (#520), matching MCP's own C8 chokepoint exactly. This belt is **not** RBAC — an empty-tier caller (a plain cookie session, or an API token minted with no `mcp_tier`) is untouched by it on REST and the dashboard fragments. On MCP that caller class no longer exists: since [#4309](https://github.com/Tr3kkR/Yuzu/issues/4309) `/mcp/v1/` refuses any credential with no MCP tier, so the belt is complete on the MCP transport.

**The producers ARE RBAC-gated.** The routes/tools that reach into fleet data to *mint* a result set are a different surface, with real securables: `create_result_set_from_echo_query`, `create_result_set_from_instruction_result`, and `reevaluate_result_set` all gate on `Execution:Execute` with the caller's confined dispatch-visible set (ADR-0033 §2); `create_result_set_from_inventory_query` gates on `Inventory:Read` via the ADR-0017 admit-and-confine fleet-read chokepoint (its MCP `kToolSecurity` row is labelled `Inventory:Write`, but that is tier-bucketing only — the actual RBAC check is `Inventory:Read`, matching its REST twin). None of these four is affected by the ownership-only posture above.

[#1207](https://github.com/Tr3kkR/Yuzu/issues/1207) tracks giving `ResultSet` a real RBAC securable for cross-operator sharing. When it lands, ownership must remain sufficient on its own — an operator's own result sets stay theirs whether or not they hold the new securable — and the grant must be **additive** (owner **OR** grant admits, never owner **AND** grant), so it only ever *widens* who can reach a set, never narrows an owner's own access. Sharing must be its own distinct, separately-gated operation, not a side effect of a broader grant. It must also cover the scope-expression resolver — the `from_result_set:<id>` evaluation path a shared set's grantee needs to actually *target* it (dispatch/policy/Echo scope evaluation, a code surface distinct from the CRUD routes: `scope_engine.cpp`, `scope_yaml.cpp`, `dispatch_scope_ladder.hpp`) — in addition to all three CRUD surfaces above (REST, MCP, and the 6 dashboard fragments); the CRUD surfaces alone let a grantee *see* a shared set without letting them *use* it in a scope.

## Operations

| Operation | Typical meaning |
|---|---|
| `Read` | View or list resources |
| `Write` | Create or modify a resource |
| `Delete` | Remove a resource |
| `Execute` | Run an instruction against devices |
| `Approve` | Approve or reject a pending approval request. Holding `Approval:Approve` is necessary but not sufficient: the reviewer must also be on an interactive cookie session (local or OIDC), must have an **enrolled MFA factor with a fresh proof** (#6079, at most 300 seconds old and tighter if `--mfa-step-up-window-secs` is set between `1` and `299`), and must not be an API-token, MCP-token or engine session, a SAML session, or the submitter (see `instructions.md`, "Who can approve", and `authentication.md`, "Approver MFA requirement"). A local account with no enrolled factor is refused `mfa_not_enrolled`; an OIDC session whose sign-in carried no MFA `amr` is refused `403` `mfa_proof_missing` (with step-up on, typed only when `--mfa-enforcement` does not protect the role), whereas a proof older than the window gets the `401` step-up with `challenge_url=/auth/oidc/start`; a live session whose account is deleted, deactivated or has an invalid username is refused (typed `account_unavailable` only with `--mfa-step-up-window-secs=0` or when the account is removed in the middle of the request; with step-up on, the central check normally answers `401` `MFA step-up required` first). The seeded `Operator` role holds `Approval:Approve`, and a non-admin cannot enrol itself under `--mfa-enforcement=optional` or `admin-only`, so an administrator must enrol each non-admin approver first (see [Enrolling a non-admin approver](../ops-runbooks/auth-db-recovery.md#enrolling-a-non-admin-approver)). `--mfa-enforcement` and `--mfa-step-up-window-secs` do not weaken this (the window is `min(setting, 300)`, and 300 when the setting is `0`). **`Approve` also decides the approval read tier (#4654):** a caller whose credential holds `Approval:Approve` reads approval requests in full, and any other `Approval:Read` holder reads a reduced row without the request, scope, excluded reviewers or review comment (see "Who reads approval requests in full"). |
| `Push` | Distribute an existing rule set to scoped agents. Consumed **only** by `GuaranteedState` REST handlers and seeded **only** on `GuaranteedState` — separates deploy authority from authoring authority. Present in the operations catalogue so custom roles can adopt it, but the default seeds grant it on `GuaranteedState` alone. |
| `Attest` | Record a reviewer's attestation decision on a periodic access review (SOC 2 CC6.2). Consumed **only** by `AccessReview` REST handlers and seeded **only** on `AccessReview` — gated via the dedicated `AccessReview` securable, never `AuditLog` (see "The authorization topology floor" below). Holding it does not let a reviewer decide a grant that names them: the server refuses a decision when the reviewer is the subject of the grant (a `user` grant for the reviewer's own account, an engine principal the reviewer owns (now, or when the campaign opened: a former owner stays refused after a transfer; the way out is another reviewer, or a new campaign, which freezes the current owner as the grant's owner), a group the reviewer belongs to), for `Administrator` as well as `Reviewer`, with RBAC on or off. |
| `Rotate` (P2 #11, SOC 2 CC6.3) | Self-service overlap-pair rotation of a human-owned API token. Consumed **only** by `ApiToken` REST/MCP handlers and seeded **only** on `ApiToken`, to the same two roles that already hold `ApiToken:Write` (`Administrator`, `ApiTokenManager`) — deliberately a separate operation from `Write` so a narrower MCP-tier allowance can be granted for rotation without also widening token-mint access. |

## Permission Resolution

Yuzu evaluates permissions with **deny-overrides-allow**:

1. Collect all roles assigned to the principal (direct user assignments + group assignments).
2. Gather all permissions from those roles for the requested `(securable_type, operation)`.
3. If any permission has effect `Deny`, the request is **denied**.
4. If at least one permission has effect `Allow`, the request is **allowed**.
5. If no matching permission exists, the request is **denied** (implicit deny).

### Scoped Permissions

When a resource belongs to a management group (e.g., a device in "London Servers"), the permission check works in two passes:

1. **Global check** -- roles assigned without a group scope (via the `principal_roles` table) are evaluated first using standard deny-overrides-allow. If the user has a global allow, the request is permitted immediately.
2. **Scoped check** -- the system finds the agent's management group memberships, then collects all ancestor groups (child to root). For every group in this set, it looks up scoped role assignments (stored in the `ManagementGroupStore`) that match the user directly or via RBAC group membership. All matching permissions are evaluated with deny-overrides-allow: any deny returns false; otherwise, if at least one allow is found, the request is permitted.

This means a role scoped to a parent group automatically covers all child groups.

## API Reference

All REST API v1 responses are wrapped in a standard JSON envelope:

```json
{
  "data": ...,
  "meta": { "api_version": "v1" }
}
```

List endpoints add a `pagination` field:

```json
{
  "data": [...],
  "pagination": { "total": 6, "start": 0, "page_size": 50 },
  "meta": { "api_version": "v1" }
}
```

### Check Permission

Verify whether the current user has a specific permission. Useful for UI feature gating or pre-flight checks in scripts.

**Note:** This endpoint uses `POST`, not `GET`, because it accepts a JSON request body.

```bash
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/rbac/check \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{
    "securable_type": "Infrastructure",
    "operation": "Execute"
  }'
```

```json
{
  "data": {
    "allowed": true
  },
  "meta": { "api_version": "v1" }
}
```

This reads the caller's role grants only. A denied answer is also what the server returns when the role store could not be read, so on **Access → Users and roles → Check your own permission** a "Denied" result asks you to check again if you expected access.

A denied response (the `allowed` field is `false`; no reason string is returned):

```json
{
  "data": {
    "allowed": false
  },
  "meta": { "api_version": "v1" }
}
```

### List Roles

```bash
curl -s -b cookies.txt http://localhost:8080/api/v1/rbac/roles
```

```json
{
  "data": [
    {
      "name": "Administrator",
      "description": "Full access to all operations",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "PlatformEngineer",
      "description": "Author and manage YAML instruction definitions, sets, and schemas",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "Operator",
      "description": "Execute and manage instructions, schedules, and tags",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "ApiTokenManager",
      "description": "Create, revoke, and manage API tokens for programmatic access",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "ITServiceOwner",
      "description": "Admin control over devices tagged with the same IT Service",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "Viewer",
      "description": "Read-only access to operational data",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "Reviewer",
      "description": "Read audit evidence and attest/flag access-review grants (SOC 2 CC6.2)",
      "is_system": true,
      "created_at": 1710849600
    },
    {
      "name": "ForensicsAnalyst",
      "description": "Read forensic-tier response rows (Forensics:Read) plus the ordinary response, execution and inventory reads needed to interpret them; read-only, cannot dispatch (#4990)",
      "is_system": true,
      "created_at": 1710849600
    }
  ],
  "pagination": { "total": 8, "start": 0, "page_size": 50 },
  "meta": { "api_version": "v1" }
}
```

### Get Role Permissions

```bash
curl -s -b cookies.txt \
  http://localhost:8080/api/v1/rbac/roles/ITServiceOwner/permissions
```

```json
{
  "data": [
    { "securable_type": "Approval", "operation": "Approve", "effect": "allow" },
    { "securable_type": "Approval", "operation": "Delete", "effect": "allow" },
    { "securable_type": "Approval", "operation": "Execute", "effect": "allow" },
    { "securable_type": "Approval", "operation": "Read", "effect": "allow" },
    { "securable_type": "Approval", "operation": "Write", "effect": "allow" },
    { "securable_type": "AuditLog", "operation": "Read", "effect": "allow" },
    { "securable_type": "Infrastructure", "operation": "Read", "effect": "allow" },
    { "securable_type": "Tag", "operation": "Read", "effect": "allow" }
  ],
  "meta": { "api_version": "v1" }
}
```

(Truncated for brevity. The full ITServiceOwner role contains 93 permissions across 18 securable types — the 90 CRUD grants plus three targeted ones: `GuaranteedState:Push`, `Workflow:Read` (#4030) and `Decommission:Delete` (Wave 7 PR7.2).)

### Custom Roles (Planned)

Custom roles can be created programmatically via `RbacStore::create_role()` and permissions assigned via `RbacStore::set_permission()`. REST API endpoints for role **creation** are planned but **not yet implemented** — there is no HTMX Settings UI fragment for this either (`settings_routes.cpp` has no RBAC role-CRUD registration). Currently, a genuinely NEW custom role can only be created directly against the shared PostgreSQL `rbac_store` schema (see the "Storage (ADR-0041)" callout above — one `psql` session, not a per-node file). The same holds for adding a permission to a custom role: it is a direct database write, it is not written to the audit log, and it does not bump the RBAC generation, so restart every serving replica for it to take effect.

**Giving a custom role the wider outbound request read.** Run this once in a `psql` session against the shared database, after a server of this build has started once (that start adds the `OutboundRequestAll` securable the row refers to). The role must already exist (`GET /api/v1/rbac/roles` lists the role names). The statement replaces any row the role already has for this permission, a `deny` included, so first note that row:

```sql
SELECT effect FROM rbac_store.role_permissions
  WHERE role_name = '<role>' AND securable_type = 'OutboundRequestAll' AND operation = 'Read';
```

Then write the grant:

```sql
INSERT INTO rbac_store.role_permissions (role_name, securable_type, operation, effect)
  VALUES ('<role>', 'OutboundRequestAll', 'Read', 'allow')
  ON CONFLICT (role_name, securable_type, operation) DO UPDATE SET effect = 'allow';
```

Then restart every server. A `deny` that an account holds through another of its roles still wins over this `allow`. To check it, read as an account of that role: `GET /api/v1/outbound/connections/health` answers `200` (it also needs `OutboundConnection:Read`), or a list shows another submitter's request, or, for a role that also holds `OutboundRequest:Write`, a preview of one is not `404`. The write leaves no audit row, so record it in your change process. The next access review export shows a changed `effective_permission_count` for the role's holders, and not which permission was added, by whom or when. To undo it, run `DELETE FROM rbac_store.role_permissions WHERE role_name = '<role>' AND securable_type = 'OutboundRequestAll' AND operation = 'Read';` and, if the `SELECT` returned a row, run the `INSERT` again with that `effect` in place of `'allow'` (in both places), then restart every server. A list, a get or a preview follows the change at once; the connection health read, the panel and engine principals use the permission cache, so until a server restarts they can keep the wider read. For the `Administrator` role, a deleted row comes back at the next start unless the grant is recorded in `revoked_seed_defaults`, and the `INSERT` above with `Administrator` as the role restores a grant that is recorded as revoked, which the start-up seed does not re-add.

**Giving a custom role the stored-pack read.** Run this once in a `psql` session against the shared database, after a server of this build has started once (that start adds the `OutboundPack` securable the row refers to). The role must already exist. The statement replaces any row the role already has for this permission, a `deny` included, so first note that row:

```sql
SELECT effect FROM rbac_store.role_permissions
  WHERE role_name = '<role>' AND securable_type = 'OutboundPack' AND operation = 'Read';
```

Then write the grant and restart every server, as for the outbound request read above:

```sql
INSERT INTO rbac_store.role_permissions (role_name, securable_type, operation, effect)
  VALUES ('<role>', 'OutboundPack', 'Read', 'allow')
  ON CONFLICT (role_name, securable_type, operation) DO UPDATE SET effect = 'allow';
```

A `deny` that an account holds through another of its roles still wins over this `allow`. To check it, read as an account of that role: `GET /api/v1/outbound/packs` answers `200`. The write leaves no audit row, so record it in your change process. The next access review export shows a changed `effective_permission_count` for the role's holders, and not which permission was added, by whom or when. To undo it, run `DELETE FROM rbac_store.role_permissions WHERE role_name = '<role>' AND securable_type = 'OutboundPack' AND operation = 'Read';` and, if the `SELECT` returned a row, run the `INSERT` again with that `effect` in place of `'allow'` (in both places), then restart every server.

**Assigning one of the 7 fleet-wide-assignable built-in roles to a human user is implemented — see "Fleet-Wide Role Assignment" below** (At management-group scope only `Operator` and `Viewer` can be assigned: the role routes accept only those two, and the management-group store refuses every other built-in role. `ITServiceOwner`, the 8th built-in role, is not assignable to a person at all. The seeded role remains the authority ceiling for service-scoped API tokens; see "Service-scoped tokens and `ITServiceOwner`" above). Only AUTHORING a brand-new custom role (and narrowing/widening a seeded system role's own permission set) remains planned.

**Planned endpoints (not yet available):**

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/rbac/roles` | Create a custom role |
| `PUT` | `/api/v1/rbac/roles/{name}` | Update a role |
| `DELETE` | `/api/v1/rbac/roles/{name}` | Delete a custom role |

### Fleet-Wide Role Assignment (Built-in Roles)

An Administrator can grant or revoke one of the 7 non-`ITServiceOwner` built-in roles (`Administrator`, `PlatformEngineer`, `Operator`, `ApiTokenManager`, `Viewer`, `Reviewer`, `ForensicsAnalyst`) to a human (`principal_type="user"`) user, fleet-wide, through a dedicated pair of routes — **not** the general RBAC-securable `perm_fn`/`require_permission` gate every other route in this document uses. Granting (and especially revoking) standing Administrator authority is a stronger security decision than an ordinary permission check, so the caller must hold a **durable** Administrator role themselves, re-read fresh from the store rather than trusted from a cached session role or a JIT (`POST /api/v1/elevate`) elevation — an elevated session does **not** satisfy this gate.

Changing the sign-in provider settings (`POST /api/settings/oidc`, and `PUT /api/config/{key}` for the `oidc_*` keys) needs the caller's own administrator role (the session's role must be `admin`: a local administrator, an administrator SSO session or an eligible SSO administrator API token; an RBAC Administrator grant alone does not count): a session that is administrator only through a temporary elevation is refused, because the provider decides who becomes an administrator at the next SSO login.

Likewise, `Infrastructure:Write` alone no longer suffices to write the administrator-only runtime-config keys through `PUT /api/config/{key}` (`plugin_signing_required`, `dex_alert_routing`, `dex_blast_min_devices`, `dex_blast_window_seconds`, `dex_blast_cooldown_seconds`, `dex_cohort_export_key` and `audit_retention_days`): the caller needs the administrator role (a temporary elevation counts), as on the Settings pages, and an MCP-tier token is refused. The role is the account's legacy role or a live temporary elevation, never an RBAC grant; an RBAC Administrator grant alone does not count. The one exception is an eligible OpenID Connect administrator token, which resolves `admin` through its `Administrator` grant (see [Tokens minted by an SSO administrator](authentication.md#tokens-minted-by-an-sso-administrator)). `audit_retention_days` has no Settings page; it is in this class by design because it is the stored audit-retention setting, not because a `PUT` changes the retention applied today: the value is stored only, and the enforced window is `--audit-retention-days` (or `YUZU_AUDIT_RETENTION_DAYS`) plus a restart. See [REST API](rest-api.md#put-apiconfigkey).

The DEX score policy is the reverse case: `PUT` and `DELETE /api/v1/dex/score-policy` need `Infrastructure:Write` and no administrator role, and the DEX **Scoring** tab's save, preview and reset `POST`s (`/api/settings/dex-scoring/*`) need that same grant plus `GuaranteedState:Read`, each refusal being the audited `auth.permission_required` row. Over MCP, `set_dex_score_policy` needs `Infrastructure:Write` and `reset_dex_score_policy` needs `Infrastructure:Delete`; both also need `GuaranteedState:Read` (the answer names applications) and a supervised-tier token, and both also need a human-approved ticket (the first call returns `approval_required` and changes nothing). Opening the tab needs only `GuaranteedState:Read` and its form is editable when `Infrastructure:Write` is also held; that test is quiet and writes no denied row for a browser session.

```bash
# Grant the Operator role to a user, fleet-wide
curl -s -b cookies.txt -X POST \
  http://localhost:8080/api/v1/rbac/roles/Operator/assignments \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{
    "principal_type": "user",
    "principal_id": "jane.doe"
  }'

# Revoke it again
curl -s -b cookies.txt -X DELETE \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/rbac/roles/Operator/assignments/jane.doe

# Revoke a role from an OpenID Connect principal (query form; percent-encode the id)
curl -s -b cookies.txt -X DELETE \
  -H "Origin: http://localhost:8080" \
  'http://localhost:8080/api/v1/rbac/roles/Operator/assignments?principal_id=oidc%3Ahttps%3A%2F%2Fidp.example.com%23sub-4821'
```

These two examples send `Origin` because a session-cookie call without a same-site `Origin` or `Referer` is refused `403` `cross-site request refused` (audited as `csrf.denied`); an API-token call needs no header.

Key constraints:

- **`principal_type` must be `"user"`.** Group-scoped fleet-wide assignment is not supported yet — `rbac_store.group_members` is written solely by IdP group-sync, so a group-held grant would make the IdP the admin-authority source, a decision not made by this surface.
- **`ITServiceOwner` is explicitly rejected**, not silently mis-assigned. It is the authority ceiling for service-scoped API tokens, not a role a person holds. Device visibility is read by `ManagementGroupStore::get_visible_agents` from the group-scoped `management_group_roles` table only, never from `principal_roles` (this surface's only write target), so a fleet-wide `ITServiceOwner` grant would resolve unconfined/global on every type-level permission check while showing the holder zero visible devices on any per-device list read — wrong both ways. A group-scoped `ITServiceOwner` grant is refused as well (the management-group role routes accept only `Operator` and `Viewer`, and the management-group store refuses every other built-in role), and a leftover group-scoped row written straight to the database confers no authority (see [`management-groups.md`](management-groups.md#leftover-rows-of-other-built-in-roles)), so there is no assignment route for it and none is needed; the seeded role remains the authority ceiling for service-scoped API tokens (see "Service-scoped tokens and `ITServiceOwner`" above).
- **Only the 7 named roles above are accepted** — enforced against a closed allow-list (`rbac_assignable_roles.hpp`), not "any role that happens to exist in the store". A pre-existing custom role (`is_system=false`, creatable only via direct SQL today — `RbacStore::create_role` has no route caller) is rejected exactly like an unknown role name, except that a non-system role holding the name of a built-in role is refused with a distinct `409` (REST) or invalid params (MCP) naming the collision (see "Role name collision" in the upgrade guide). An unknown/custom role name and `ITServiceOwner` all return the identical client-facing rejection message — the specific reason is recorded in the audit log only, so a caller cannot enumerate the role catalog by diffing error text.
- **A caller may not revoke the fleet's last remaining `Administrator` grant through this surface.** The store-level guard runs inside the same transaction as the delete, so two concurrent revokes cannot both succeed and leave zero administrators. It counts only `principal_type='user'` rows that ALSO name a currently-active `auth.users` account — a grant naming a nonexistent, deactivated, or (soft-)deleted username is never treated as a survivor.
  - **A principal reactivated while an unassign is in flight is caught (Doomgoose external review, PR #4985).** The guard first locks the candidate Administrator grant rows (`FOR UPDATE OF pr`) and deliberately does not lock the candidate set of `auth.users` rows, because that would serialize unassigns against unrelated logins and role changes. A grant whose account was deactivated at that moment is therefore excluded from that snapshot and could be reactivated by an independent transaction (for example an account reactivation) before the delete runs. After the delete, in the same transaction, and only when the removed grant was not already among the counted rows, the guard re-reads the deleted principal's own `auth.users` row with `FOR UPDATE`: a reactivation that has already committed is seen, one still in flight makes the guard wait and re-read it, and one that starts later blocks until this transaction finishes. If the reactivated principal is the fleet's only real Administrator, the removal is refused. This is closed for an existing account only. One case remains outside the guard: a pre-provisioned grant whose `auth.users` row is created concurrently (there is no row to lock), tracked at #4966. Deactivating a surviving Administrator is guarded separately, takes the same grant-row locks in the same order, and is described under "Last-Administrator guard for account deactivation and demotion" below. A lock wait is bounded by the database pool's lock timeout (10 seconds by default; a DSN or `PGOPTIONS` that names its own `lock_timeout` replaces it, and the wait is then bounded only by that setting and the pool's statement timeout), except when the removed grant is a user's `Administrator` grant: that transaction installs its own 2000 ms lock timeout, see "Locks and timeouts" below; on timeout nothing is deleted, the REST route answers `503`, and the MCP twin answers an internal error with a retry hint.
  - **This guard covers only THIS route's own unassign path.** Deactivating or deleting an account, and demoting a local `admin` account, are guarded by a separate rule, described under "Last-Administrator guard for account deactivation and demotion" below. Neither rule proves that anyone can sign in.
  - **An OpenID Connect or SAML administrator can hold a grant, but is counted as a survivor only with an active `auth.users` row.** The `principal_id` of the assignment routes accepts a local username (`[A-Za-z0-9._-]`, 1-64 bytes) or an exact lower-case `oidc:` or `saml:` principal id (valid UTF-8, at most 255 bytes, no control byte, space, `;`, `=`, backslash, quote or backtick). `engine:` and `ad:` ids and upper- or mixed-case prefixes are refused. A principal id cannot sit in a URL path segment (it contains `:`, `/` or `#`), so an SSO id is addressed by the query form `DELETE /api/v1/rbac/roles/{name}/assignments?principal_id=<id>`; the path form stays for local usernames, and it applies no length check of its own, only the request-target limit (8192 bytes for the whole request target, so the id itself is a little under 8 KB, and a longer request answers `414`, up to the HTTP library's 32768-byte request line, beyond which it is refused before it reaches routing), so it also removes a stored plain id longer than 64 bytes, which the query form, the assign route and the MCP twin refuse. Every OpenID Connect sign-in writes an `auth.users` row keyed on the same id (`AuthDB::upsert_sso_identity`), so a grant on it is counted by this guard while that row is active. A SAML sign-in also writes an `auth.users` row (source `saml`, role `user`), but the authenticatable-administrator query excludes SAML rows, so a SAML grant is accepted but never counted, and a SAML administrator is refused by the regime re-check on the assignment routes. A SAML principal id the account store cannot hold gets no row and its sign-in still proceeds. `target_provisioned` in the audit detail says which case applied. The guard counts what the database holds, and an OpenID Connect row is never deactivated by any product path: SCIM deprovisioning revokes the API tokens and sessions of the linked identity and denies its login, but leaves the `auth.users` row active. So an SSO administrator who has left the identity provider, deprovisioned or not, stays counted as a survivor until the row is deactivated by other means (the Auth Store Recovery Runbook, `docs/ops-runbooks/auth-db-recovery.md`, has the entry), and the guard can then let the last real administrator's grant be removed while the departed account is the one it still counts. Offboard an SSO administrator by unassigning the grant first, then revoking the person's tokens; see the residuals below. An account's API token carries its `principal_id`'s legacy role, which is `user` for an SSO sign-in; an OpenID Connect administrator's eligible token is raised to `admin` only with the grant, a recent administrator sign-in and a live token row (a grant alone is not enough; see [Tokens minted by an SSO administrator](authentication.md#tokens-minted-by-an-sso-administrator)). Group-held roles on a token reflect the last sign-in and not the live group. The grant guard is the only last-Administrator rule that widens: deactivating an account and changing a local role stay local-username-only. Further residuals, accepted and documented rather than closed:
    - **A grant is not cleaned up.** SCIM deprovisioning, a soft-deleted account and a later sign-in never remove a `principal_roles` row; only an explicit unassign does. A grant made before the person first signs in becomes live at that first sign-in, and an identity provider that reuses a subject, or a SAML NameID that is reused, inherits the grant its earlier holder left.
    - **A token outlives the person.** An API token minted for an SSO administrator while the grant stands authenticates as that principal, and keeps working, on the assignment routes too (an API token meets no step-up), until it expires or is revoked, even after the person leaves the identity provider; SCIM-linked deprovisioning revokes it, nothing else does. To offboard: unassign the grant (the query form of the `DELETE`, or `unassign_rbac_role`), then revoke the person's tokens.
    - **Enforcement off records the grant.** While enforcement is off the grant is stored (`201`) and has no effect on sessions or permission checks, with one exception: an `Administrator` grant to an `oidc:` principal immediately lets that principal's eligible API tokens act as administrator when a fresh matching sign-in record exists. Only a local or break-glass administrator can make it, because the caller check reads the account's `role` column in that regime. Turning enforcement on later makes every grant staged this way live; a grant for an id with no `auth.users` row is not shown in the enable call's `post_transition_administrators`.
    - **SAML is never counted.** A SAML administrator grant is accepted; the row a SAML sign-in writes is never counted, so a SAML principal is never a survivor and cannot use the A2/A1 routes.
    - **Enforcement on with only SSO administrators.** Turning enforcement off is refused at the destination check unless an active local account with `role=admin` exists; the recovery is a break-glass local administrator or direct SQL. With enforcement on, that local administrator also needs its own `Administrator` grant on an active account to call the assignment routes (`403` otherwise); the direct `INSERT INTO rbac_store.principal_roles` under "If the guard refuses an action you intend" supplies it.
    - **The unassign answer says whether anything was removed.** The `DELETE` response and the `unassign_rbac_role` result carry `removed`; `false` means nothing changed (a truncated, mistyped or fragment-dropped id, or a grant not held), and the grant under the intended id is still live. A raw `#` in a hand-built query URL is dropped by the client as a fragment, so percent-encode it as `%23`. A grant that is not counted (a ghost with no matching `auth.users` row, or a deactivated account) does not block its own removal; the guard refuses only when removing a counted grant (or one whose account was reactivated while the unassign was in flight, see above) would take the count to zero. A SAML grant is never counted; durable SSO Administrator recognition is tracked in [#5182](https://github.com/Tr3kkR/Yuzu/issues/5182).
- **Assigning a role to a username with no existing account is allowed** (pre-provisioning) — RBAC's `principal_roles` and `AuthDB`'s `users` table are independent, unrelated by foreign key.
- **An MCP-tier bearer token of any tier — including `supervised` — is denied on this REST pair**, matching every other admin-only route ([#520](https://github.com/Tr3kkR/Yuzu/issues/520)): REST carries no maker-checker approval machinery, so an MCP-tiered credential reaching it directly would mint/revoke standing Administrator authority with neither REST's MFA step-up nor an approval ticket. MCP callers use the `assign_rbac_role`/`unassign_rbac_role` twins instead, which require the supervised tier plus an approval ticket.
- **Removing a user's `Administrator` grant ends that user's JIT elevation window, and only that.** When the removed grant is a user's `Administrator` grant, the same database transaction locks the target's durable session rows, in a fixed order, and zeroes their elevation fields (`elevated_until_ms`, `elevation_issued_ms`). It then bumps the RBAC generation and, only if at least one row changed, the session generation, last. A row counts as changed when its elevation window is nonzero, so a window that has already expired but has not been reaped yet is counted too: the count N is of session rows that held a nonzero window, not of windows still live. The grant removal and the clear commit together or not at all: if the clear cannot be done, the unassign rolls back, the grant stays, and the route answers `503` (the MCP twin answers an internal error with a retry hint). A `503` is not proof that nothing changed: if the database's COMMIT acknowledgement is lost, the removal and the clear may have committed anyway, so read the grant list (`GET /api/v1/rbac/roles/assignments`, or the MCP tool `list_rbac_role_assignments`) before assuming the grant is still in place. Repeating the unassign is harmless because it is idempotent, but a repeat that finds the grant already gone reports `removed=false`, clears nothing and writes no `role.elevation.revoked` row, so the elevation the lost-acknowledgement call did end has no such row. Removing any other role does not touch sessions. The `session_store.session_meta` row is the one lock every session create and revoke shares, so this transaction takes it last and only when a row changed. After the transaction commits, the replica that handled the call drops its cached sessions of the target, so the user's next request on that replica is judged against the cleared row. The drop covers every cached session of the target on that replica, elevated or not, and it also runs when the clear changed no row; each dropped session is re-read from the durable store on its next request, and while that read is degraded the request is refused with a `401`. That replica also runs the drop after a failure that left the outcome unknown, as a precaution. The other replicas converge on their next poll of the session generation, about 1 second later. While a replica's generation read is failing or slow, it can keep serving the cleared elevation for up to about 30 seconds (a replica stops trusting its session cache after 30 seconds without a successful read); this is an accepted, documented residual. Neither bound holds after a database restore or a failover to a lagging standby, which can bring the cleared elevation back and leave a restored generation equal to a replica's cached one unnoticed: restart every replica, as "Sessions are durable" in the Auth Store Recovery Runbook (`docs/ops-runbooks/auth-db-recovery.md`) says. If the local drop fails after the commit the call still succeeds and that replica converges on the poll like the others. The drop swallows and logs its own errors (an error-level `drop_local_sessions_of_user failed` line), so the surrounding catch in the store and its `local_session_drop_failures` count are a defensive backstop that the production callback cannot reach; that count is not an exported metric. Response bodies are unchanged.
  - **An unassign that removes no grant ends no elevation.** The clear runs only when the unassign actually removed a user's `Administrator` grant row. A user who elevates through eligibility alone (the usual just-in-time case: eligible, with an enrolled second factor and a fresh MFA step-up, and no standing grant) holds no such grant, so unassigning `Administrator` for that user is an idempotent no-op: the route answers success (`{"unassigned": true, "removed": false}`), the audit row records `removed=false`, no `elevations_cleared` suffix and no `role.elevation.revoked` row are written, and the user's elevation stays in place. The same holds for a group-held `Administrator` role, which this route never touches. The way to end access that rests on eligibility is to revoke the user's elevation eligibility (next bullet).
  - **Elevation eligibility is not changed, and re-elevation is not blocked.** Eligibility is a separate per-account flag (`elevation_eligible`) that `POST /api/v1/elevate` checks instead of any RBAC grant. The unassign neither reads nor writes it and changes nothing about who may elevate, so an eligible user who still passes the usual elevation checks (an enrolled second factor and a fresh MFA step-up) can open a new window afterwards. The unassign ends the live window; it does not stop the next one.
  - **To end a user's elevated access for good, revoke eligibility first and then, if the user holds the grant, unassign.** Send `POST /api/v1/users/{name}/elevation-eligibility` with `{"eligible": false}` (for an SSO principal, the query form `POST /api/v1/users/elevation-eligibility?username=<principal>`). That route refuses service-scoped and MCP-tier tokens, so an MCP-only operator cannot take this step (there is no MCP tool for elevation eligibility yet). It needs the caller's own account (or identity-provider-mapped) role to be administrator, or an active elevation, plus an MFA step-up; an `Administrator` RBAC grant on its own does not satisfy that check. The call ends the user's live elevations: at once on the replica that handled it, and on the other replicas on their next poll of the session generation (about 1 second, up to about 30 seconds while that read is failing or slow, with the same database-restore and lagging-standby caveat as for the unassign above). It is audited as `user.elevation_eligibility.set` (with ` elevations_cleared=N` when it cleared any; it writes no `role.elevation.revoked` row). A `POST /api/v1/elevate` that is in flight when the flag is flipped is covered too: that route re-reads eligibility after its elevation has committed and before it writes the `role.elevation.granted` row. The revoke flips the flag before it clears the elevations, so either that re-read sees the revoked flag and the route rolls the elevation back (`403`; `503` when eligibility cannot be re-read; `500` when the rollback itself fails, in which case the elevation may be live until it is ended: the user can end it from the session that holds it with `POST /api/v1/elevate/revoke` (it needs only that session and is exempt from the step-up), or an administrator can send the eligibility revoke, `POST /api/v1/users/{name}/elevation-eligibility` with `{"eligible": false}` (REST-only; it ends every live elevation of that user and stops new ones), and if the store is still failing either call can fail and should be retried), or the flip came after the re-read and the revoke's clear runs after the elevation committed and ends it. No `role.elevation.granted` row is written in the rolled-back cases. For a user with no `Administrator` grant this call is the only step needed. It writes the eligibility flag durably first and clears the elevations after, so if the clear fails the call answers `503` (`eligibility updated but active elevations could not be cleared; retry to complete the revocation`) and records an error row with `elevation_clear_failed=true`: that is partial containment, since no new elevation can be opened but a live window may stand until it lapses. Repeat the call to retry the clear. A local account whose own `role` column is `admin` keeps that role until it is changed under "Last-Administrator guard for account deactivation and demotion" below.
  - **Audit.** A successful unassign writes `rbac.role.unassigned` as before. When the clear changed N > 0 session rows that held an elevation window, that row's `detail` gains ` elevations_cleared=N` and one `role.elevation.revoked` row is written for the target (`result=ok`, `detail=reason=administrator_unassign cleared=N role=Administrator`). Neither addition is written when N is 0, which includes the no-op unassign above. The suffix is joined with a single space, not the `; ` between the role and `removed=<bool>`, so the detail reads `<role>; removed=true elevations_cleared=N`: match `removed=` as a token, never compare the whole text after it to a boolean. The `role.elevation.revoked` verb is shared with the self-service `POST /api/v1/elevate/revoke`, which writes `detail=was_elevated=<bool>`, or `was_elevated=unknown` when its pre-clear session lookup was degraded (the clear still succeeded); the `reason=` token tells the two apart. A window that had expired but was not yet reaped is zeroed by the clear, so the later `role.elevation.expired` row that reaping would have written for it is normally not written. Both rows are attempted even if the first cannot be stored. If either cannot be stored the call answers `503` for the audit gap (the MCP twin answers a `503` error saying the role was unassigned but the audit record could not be persisted), although the removal and the clear are already committed: do not repeat the call to restore the missing row (a repeat reports `removed=false` and writes neither addition), and reconcile with a read. A `503` that followed a lost COMMIT acknowledgement, or any failure for which the store has no error text of its own, is audited as a `denied` `rbac.role.unassigned` row whose `detail` is the fixed text `unassign_role failed`; a statement failure carries the store's error text instead, written on one line (each CR or LF becomes a space). See [Audit log](audit-log.md).
  - **Locks and timeouts.** For a user `Administrator` unassign, the transaction installs a 2000 ms `lock_timeout` (applied to each lock wait; a fixed value, not configurable in production) and a 15 s `idle_in_transaction_session_timeout` as its first statement, both transaction-local. Every other unassign keeps the pool defaults described above. The 2000 ms bounds each wait, not the whole request, and does not bound statement execution or the COMMIT. A wait that times out, or a deadlock against another multi-row writer of the same user's sessions (a bulk session revoke for that user, the session reaper, a credential change, an eligibility revoke), aborts the transaction: the grant stays and the call answers `503`, so retry it. This is an additional `503` cause compared with earlier builds, whose unassign waited up to the pool's 10 s default. The transaction holds the counted `Administrator` grant row locks until its COMMIT, across the session-row wait and the clear, so a slow session-row wait keeps other guarded writes that need those grant rows (another `Administrator` unassign, a deactivation) queued behind it for up to the 2000 ms bound per wait. When the clear changed at least one row, the transaction has by then also updated the `rbac_meta` write-generation row and holds it while it waits on `session_meta`, so any other RBAC write that bumps the RBAC generation (for example another grant or removal of a role) queues behind it during that wait too; the same 2000 ms bound ends it. The session-row lock takes every session row of the user, with no elevation predicate, so it can wait on, and be waited on by, the session reaper. No per-user cap exists on session rows, so the row lock and the clear touch every session row the user holds; that number is bounded only by the 8 h absolute session lifetime, the session reaper and the per-IP login rate limit, and was not measured.
  - **If the unassign keeps answering `503`.** The grant stays in place (apart from the lost-acknowledgement case above). The causes include a lock wait over 2000 ms on the target's session rows, the `session_meta` row, the grant rows or the account row, a pool lease that could not be acquired in time, a deadlock, and a session-store fault; nothing in this change lets the grant be removed without the clear, and the REST route and its MCP twin are the only routes that remove a user's fleet-wide `Administrator` grant. Look for the warning `rbac.role.unassigned store fault: user=... role=... error=...` in the server log and for `yuzu_server_rbac_lifecycle_store_failure_total{op="unassign"}` (counted for a failed unassign transaction, a lost commit acknowledgement included; a last-Administrator refusal or a refused non-clean value is not counted). Each value in that warning is capped at 256 bytes, and a space, `=` or `,` in it is written as `_`. When the store has no error text of its own (a pool lease that timed out, a failed `BEGIN` or `COMMIT`, a lost commit acknowledgement) the line reads `error=unassign_role_failed`, and a second warning, `RbacStore: unassign_role transaction did not complete: user=... role=... pool_error=...`, adds the connection pool's last recorded error. That `pool_error=` is best effort and may be empty or stale: the pool sets it on a few events only (for example a lease timeout or a failed connect) and never on a failed `BEGIN` or `COMMIT`, so for those it shows whatever the pool last recorded for an earlier event, or nothing. The pool logs a `PgPool: BEGIN failed` line of its own for a failed `BEGIN`, and no line of its own for a failed `COMMIT`. A failed unassign of an engine principal's role logs `engine_principal.role.unassigned store fault: principal=... role=... error=...` on the REST route and on the MCP twin, and is counted by the same metric; when the store has no error text of its own the `RbacStore:` warning above is also written for it (with `user=engine:<id>`), so such a failure produces both lines. A stuck lock holder is found and ended with the blocker query in the paragraph "If the guard refuses an action you intend" under "Last-Administrator guard for account deactivation and demotion" below; that query lists any blocking session, including one parked on the target's session rows, and the 15 s idle bound releases an orphaned holder of this transaction on its own. Until the cause is cleared, revoke the user's elevation eligibility to stop new elevations. It runs on the same session rows, so it can fail for the same reason; in that case the flag is already flipped (partial containment, above). At the supervised MCP tier the approval ticket the call used is consumed before the tool runs and is not restored when the call then fails, so after an internal error from the MCP twin a retry needs a new approval ticket (the burn is counted in `yuzu_mcp_approval_burned_total{tool="unassign_rbac_role",reason="handler_reject"}`). Direct SQL against the grant tables is break-glass and bypasses both the audit log and the elevation clear.
  - **What this does not cover.** A request that had already passed its authorization check when the clear landed is not recalled and completes. An open MCP stream's recheck follows the credential it was opened with; it is not re-checked for elevation (the three execution event streams are rechecked, and close when the lapse changes their fleet-read answer). A `POST /api/v1/elevate` that had already passed its eligibility check can wait on the unassign's session-row lock and complete just after the unassign commits, so the new window stands (the same family as re-elevation above; an accepted, documented residual; revoking eligibility is the step that closes this race, see above). Removing a group-held `Administrator` role, an identity-provider group change and the RBAC enforcement toggle do not end an elevation, because an elevation does not depend on any grant.
- MCP twins: `assign_rbac_role` / `unassign_rbac_role` — see `docs/user-manual/mcp.md`.

> **The enforcement toggle (`PUT /api/v1/rbac/enforcement`, above) now refuses
> to enable unless the caller already holds this grant** — the chicken-and-egg
> lockout this callout used to warn about is a guarded refusal, not a live
> hazard, as of A1. Mint your own `Administrator` grant via this route FIRST
> (while RBAC is still off, using the disabled-mode durable-admin fallback —
> `auth_db`'s `role='admin'` re-read, the predicate's OTHER branch), THEN flip
> the toggle on. Minting the first grant directly against `rbac_store.
> principal_roles` (see the "Storage (ADR-0041)" callout above for the shared
> Postgres substrate) is now a **recovery-only** path — for a fleet already
> stranded by a direct-SQL enable with zero grants, not the normal onboarding
> flow.

### Last-Administrator guard for account deactivation and demotion

Removing the last administrator from a fleet leaves nobody who can fix it from the dashboard. Account deactivation and demotion are guarded by one rule that is separate from the grant-removal guard above. It protects these operations:

- Deleting (deactivating) a local account: `DELETE /api/settings/users/{username}`, and a SCIM `active:false`, `PUT` or `DELETE` of a SCIM-provisioned account.
- Demoting a local `admin` account to `user`: `POST /api/settings/users/{username}/role`, and a SCIM group change that demotes a SCIM-provisioned admin.

The rule refuses an operation that would remove the last member of a protected population. There are two populations, and which applies depends on the RBAC regime:

| Population | What is counted | Applies when |
|---|---|---|
| Local admin accounts | active accounts whose `role` column is `admin` | RBAC enforcement on **and** off |
| Administrator grants | `Administrator` grants held by principals with an active `auth.users` row (local accounts and provisioned OpenID Connect principals; never SAML) | RBAC enforcement **on** only |

Each population is checked on its own, and a refusal from either one aborts the operation (the transaction rolls back, nothing changes). An operation is refused only if it removes a member of a population and leaves that population empty. A population that is already empty never blocks an unrelated deactivation, and an account that is not in a population is never refused on that population's account. Under enforcement off the grant population is not checked, because an admin account can grant itself the role and switch enforcement on in-band.

**What this is and is not.** It is a recovery rule that keeps at least one protected administrator account from disappearing. It is not a proof that anyone can sign in: account lockout, MFA, `sso-only` deployments and identity-provider state are all outside it. The Settings pages additionally require the caller to hold the admin role in their session, and the enforcement toggle requires the caller to be among the administrators.

- **Inactive accounts.** An inactive account is never counted as a survivor. Three rules apply to an inactive account at the store level, reached through `AuthManager::update_role_checked`: demoting an inactive admin is allowed (recovery), promoting an inactive account to `admin` is refused, and a request for the role the account already holds succeeds as a no-op. Nothing in the shipped routes reaches them for an inactive account today (they are dormant until [#5629](https://github.com/Tr3kkR/Yuzu/issues/5629)): the dashboard role route looks the account up first and answers `404` "User not found" (pinned by a route test), so its `409` "Cannot promote an inactive account" can fire only when the account is deactivated between that lookup and the write, and the SCIM group recompute treats an account with no active row as having nothing to retain (a quiet no-op). There is no dashboard view of inactive administrators yet ([#5629](https://github.com/Tr3kkR/Yuzu/issues/5629)).
- **Refusals.** The dashboard answers `409` with a toast, and a SCIM request answers `409` with `scimType` `mutability`; both are audited and counted (`yuzu_server_rbac_last_admin_guard_refused_total{transport}`). See the REST API reference and the audit log reference for the exact bodies and audit values.
- **Credentials are revoked first.** Deleting or deprovisioning an account revokes its linked credentials (API tokens and sessions, including those of linked SSO identities) before the account is deactivated, so that a completed deprovision never leaves live credentials behind (ADR-2001; an early refusal revokes nothing, so those credentials stay live). The server first runs a read-only, best-effort early check and, when it already shows that the account is the last member of a protected population, refuses before revoking anything. That check takes no lock and is not authoritative: two administrators can both pass it, a grant removal or a demotion can invalidate a pass, and the guard itself decides. When the guard refuses after the early check passed, the credentials **have** already been revoked and the account **remains active**; the `409` and its audit row say so. The account's holder has to sign in again and re-create any API tokens.
- **Availability and capacity.** Every guarded deactivation and role change takes the same row lock (the `rbac_enabled` row), so these operations are serialized with each other and with the enforcement toggle. Each waits at most 2000 ms for each of its locks (a transaction-local `lock_timeout` that the owner installs itself). A deactivation takes up to four locks in sequence (the `rbac_enabled` row, the counted Administrator grant set, the target's own grant row, the target's account row) and, when a session store is wired, a fifth wait on the `session_store.session_meta` write-generation row, which every session create and revoke in the fleet also takes. A stuck lock holder can therefore keep one pooled PostgreSQL connection busy for up to five sequential lock waits of up to 2000 ms each (about 10 seconds typical bound; `lock_timeout` applies per lock acquisition, so several grant rows held by different transactions can exceed it), plus up to 4 seconds to acquire a pool connection and the durable session wipe that follows a deactivation. The 2000 ms bounds EACH lock wait, not the whole request. The session create and revoke writers install no transaction timeout of their own, so a deactivation can also be held up by a session writer that holds the `session_meta` row past 2000 ms; the deactivation then answers `503` and the account stays active, and the wipe is a session-store transaction under the pool defaults (10 s lock timeout unless the DSN sets its own). The "about 10 seconds" figure bounds the lock waits only: the pool's 30 s `statement_timeout` still applies to each statement, and the 2000 ms lifecycle lock timeout is fixed and not configurable. A lifecycle guard transaction (a deactivation, a local role change, or the removal of a user's `Administrator` grant, the three that install the bound) that sits idle between statements is also cut after 15 s (`idle_in_transaction_session_timeout`, set transaction-locally), so such a lock holder whose client vanished is released by the server instead of blocking every guarded write until the operating system's TCP keepalive reaps it; a lock wait is not idle time, so a waiting request is unaffected. The bound does not cover the transactions of any other role unassignment (only the removal of a user's `Administrator` grant installs it, because that transaction also waits on the target's session rows, see "Locks and timeouts" under "Fleet-Wide Role Assignment" above), the enforcement toggle or the first-administrator provisioning, which keep only the pool defaults, and a transaction-local setting overrides a stricter operator-set `idle_in_transaction_session_timeout` upward to 15 s for the three transactions that install it. The default pool is 16 connections (`--postgres-pool-size`), and a request waiting for a lock holds its connection while it waits. Each guarded lifecycle request therefore pins one pool connection while it waits on the fleet-wide `rbac_enabled` row lock (up to 2 s per lock wait). With the shared 16-connection default pool, a stuck lock holder plus 16 or more concurrent guarded requests can exhaust the pool; permission checks that miss the cache then fail their pool acquire, which can open the authorization breaker (`yuzu_server_rbac_breaker_open`) and deny cache-miss permission checks until it recovers. This is reasoned from the code, not measured. Watch `yuzu_pg_pool_waiters` and `yuzu_pg_acquire_wait_seconds` (the acquire histogram shows the pool filling; the lock wait itself is not in it) and `yuzu_server_rbac_lifecycle_store_failure_total{op}` (a request that timed out or lost its store). A bulk SCIM deprovision that fires many deactivations at once queues on the row lock rather than running in parallel; the queue is bounded by time, not by size, so a burst larger than the guarded writes can finish inside one 2000 ms window sees the tail time out. A request that times out answers `503`: the dashboard `DELETE` with `Retry-After: 2` and `retry_after_ms`, SCIM with `Retry-After: 2` (no body member), and the dashboard role change with **no** retry hint (it cannot tell a timeout from a lost commit acknowledgement, and a repeat after a commit is a `200` "Role unchanged" that does not redo the session wipe, so its message tells the operator to check the user's role and revoke the user's sessions). After a lock timeout nothing was committed, and the SCIM retry then runs the deprovision again; that is the only case in which a retry finishes the job. It does **not** converge after a lost commit acknowledgement (the retry meets the `404` of the role guard on the now-deactivated account, [#5214](https://github.com/Tr3kkR/Yuzu/issues/5214)), nor after a failed session wipe, nor for a SCIM `POST` with `active:false` (the account stays active and mapped, and the retry answers the userName `409`). The 503 detail says the account state may be indeterminate. The account is unchanged by a timeout, although its linked credentials were already revoked (see above), and the target's sessions are cleared as a precaution (the in-memory sessions, and the durable wipe is attempted too) because a lost commit acknowledgement cannot be ruled out. On the dashboard `DELETE`, a repeat after a failed session wipe re-runs the guarded write and the session wipe, and the repeat that completes answers `404` (the account is already deactivated). No alert rule ships for these series yet; tracked in #5673.
- **Upgrades.** A replica running a build without this rule does not enforce it. During a rolling upgrade drain the old replicas before relying on the guard. A server with an authentication database but no RBAC store does not start, and at runtime the same condition fails closed (the operation is refused as a store failure rather than performed unguarded). Direct SQL against `auth.users` is break-glass and outside the guarantee.
- **Not closed.** A grant inserted for the target account after the guard has locked that account's grant rows is not seen by that transaction; it lands on an account that is inactive once the transaction commits, which the grant population does not count.

**SCIM specifics.** SCIM only manages accounts whose role is `user`, so a SCIM deprovision is refused by the guard only on the grant population under enforcement on (the account holds the fleet's sole `Administrator` grant); every other role case is already a `404` from the provenance and role guard. The column population is reached from SCIM through group-derived demotion: when a group change would demote the last active admin account, the group operation itself succeeds, the account keeps its role, and the refusal is audited as `scim.user.last_administrator_refused` (the recompute re-runs only via another group the user belongs to, or a revive; a re-send of the same Group change never names a member already removed). A `409` does not prove that an identity provider stops retrying the request, so a refusal can recur whenever the role is recomputed again; the audit row and counter are written for every attempt, and only the server log line is limited to one warning per account per minute. Each refused group-derived demotion also raises the critical analytics event `scim.user.last_administrator_refused` (an IdP-demoted person keeps admin, so an operator has to act).

**Group role recompute: what is recorded when it is incomplete.** A Group create, replace, patch or delete recomputes the role of every affected member after the membership write has committed. The members the request REMOVES are recomputed first (they are the demotion candidates; a rename that flips the admin-group match makes the kept members candidates too), then the rest. Every **demotion** is attempted, because skipping one would leave an identity-provider-removed administrator holding the role with a `2xx` and no evidence. After the first failed guarded write (a lock wait that expired, an unavailable store) the remaining **promotions** are skipped, because each would wait out the same lock timeout and promotion is the fail-safe direction. A member whose **read** fails (the SCIM resource, its provisioning source, its group memberships or its current role) is *undetermined*: its role is left untouched and it is recorded, because it is then unknown whether an administrator the identity provider removed keeps the role. An account that no longer exists, is not SCIM-owned, or has no active row is a legitimate no-op and is not recorded.

Nothing is dropped silently:

- A **refused** demotion (the last-Administrator guard) writes the `scim.user.last_administrator_refused` audit row and counter, and the critical analytics event.
- A **failed** demotion (a store failure, or a role that applied but whose durable session wipe failed) writes the `scim.user.role_changed` failure row, increments `yuzu_scim_role_change_failures_total`, raises the critical analytics event `scim.user.role_demotion_incomplete` and a critical log line naming the user as an IdP-removed admin that retains or may retain privilege: an operator has to demote the account and revoke its sessions. The event fields `role_applied` and `session_wipe_failed` are each `true`, `false` or the string `"unknown"` (the guarded write may have committed and its outcome is not known); the failure audit row then carries `role_applied=unknown`. A failed **promotion** also counts as failed (it has no critical event).
- When anything was refused, failed, undetermined or skipped, the request also writes ONE audit row `scim.group.recompute_incomplete` (`result=partial`, `target_type` `Group`) with the member count and, per class, `refused=<n>`, `failed=<n>`, `undetermined=<n>` or `skipped_promotions=<n>` each followed by its `..._users=` list (up to 20 names, then `,+N more`; an undetermined member whose username could not be read is named `scim_id:<id>`). `yuzu_scim_group_recompute_skipped_total{cause}` counts the skipped promotions (`promotion`) and the undetermined members (`undetermined`).
- The Group `created` / `updated` / `deleted` success audit row carries `recompute=complete` only when every member was recomputed as intended, otherwise `recompute=incomplete`. The HTTP status of the Group request does not change (its membership write already committed).

**Known limits of the Group role recompute.** These are real gaps, tracked in #5673. Until then they are documented here rather than engineered around.

1. **Serialization is per process.** Group mutations are serialized within one server process. When more than one server replica runs, send SCIM provisioning traffic to a single replica. `POST /Groups` does not take the per-process group lock (`PUT`, `PATCH` and `DELETE` do).
2. **There is no reconcile, and a re-send does not reach a member who has already left the group.** A failed or refused write IS reported: the group's success row says `recompute=incomplete` and a `scim.group.recompute_incomplete` summary row names the members. But re-sending the same `PUT` or `PATCH` recomputes only the old and the current members of the group at that moment, so it re-derives skipped promotions and undetermined members that are still in the group and can never re-derive a member who has left it. A retried `DELETE` never reaches the recompute (the group is gone: `404`, or an idempotent `204`), and an identity provider's next sync sends no change for a member who is already out. For a **refused**, **failed** or **undetermined** demotion of a member who has left the group, demote the member by hand with `POST /api/settings/users/{username}/role` and `{"role":"user"}` (the dashboard has no role button. Make the call while signed in as an administrator other than the member, because a self-target answers `403` `self_role_change_blocked`. It needs a cookie session (an account with MFA enrolled also needs a fresh step-up: a proof older than `--mfa-step-up-window-secs`, default 300 s, answers `401` with `meta.mfa_step_up_required`, and a fresh password plus TOTP login counts; an account with no MFA enrolled is not challenged under the default `--mfa-enforcement=optional`; a SAML session gets `403`) or an administrator API token (`Authorization: Bearer` or `X-Yuzu-Token`), which is never challenged for step-up. For a refused one, a second active local administrator account has to exist first; see "If the guard refuses an action you intend" below, which also gives the break-glass exit when no administrator session can pass step-up); a later change that names the user through another group they belong to also re-derives their role. A skipped **promotion** is the exception: a re-send of a `PUT` or `PATCH` retries it while the member is in the group, a `DELETE` never can. *Crash breadcrumb:* once a `PUT`, `PATCH` or `DELETE` has committed the membership change and either removed at least one member or renamed the group so that the admin-group match flips (the rename changes the role of every current member), the server writes ONE log line at WARN level before the first role change and flushes the log right after it: `SCIM: Group scim_id=<id> membership change committed; role recompute starting for <N> removed member(s): <ids>[,+M more]`; when the rename flips the match the line ends `; the group rename changes the admin-group match and <K> current member(s) will be recomputed`, and the removed-members part is absent if nobody was removed. WARN is written at the default log level and at `--log-level warn`, not at `error` or `off`. It names the first 20 removed members by SCIM ID (not by username: it performs no store read, so a degraded store cannot delay it) and `<N>` is the exact count; it is not written by `POST` or by a change that removed nobody and did not flip the match of a group that still has members (an add-only change writes none, and neither does a flipping rename of an empty group; a re-send recovers it), and it is also written on the idempotent already-gone path of a `DELETE`, which is reachable only through a cross-process race. Without `--log-file` the line goes to stdout (with `--log-file`, to stderr and the file); journald and container logs capture both, and only the null-logger fallback writes to stderr directly. The flush precedes the recompute, so the line survives a `SIGKILL` once written to the sink in use (a file sink may still hold a copy that was not yet written; the copy the console stream already took is not lost), but not power loss or a kernel panic (there is no fsync); a failure to write it never blocks the recompute. Crash signature, by where the process stopped: before the membership commit, nothing changed; after the commit and before the breadcrumb, no record of the removed members (these two cannot be told apart by signature: a commit whose acknowledgement was lost also leaves nothing); mid-recompute, the breadcrumb (only when members were removed or the rename flips the match; an add-only change writes none and a re-send recovers) and the per-member rows written so far, with no summary row, no `recompute=` marker and no Group success row; after the recompute and before the Group success row, the breadcrumb (when one applies), the per-member rows and any summary row, roles as the recompute left them (read the summary row), and no Group success row. A failed final read of the group after the recompute looks the same: a `PUT` then writes a failure row with an empty detail and answers `500`, and a `PATCH` writes no row. Per-member rows written before a crash persist. After any unclean restart, compare the identity provider's admin-group membership with the Yuzu roles and demote the difference. To replace the ONLY administrator, add the new administrator in one Group change and remove the old one in a second; one change that does both demotes the old administrator first, the guard refuses (no other administrator exists yet) and the old administrator has to be demoted by hand.
3. **A large or slow request holds locks.** A Group request recomputes every affected member and can be slow on a large group or a slow store; the HTTP request and the per-process group lock (taken by `PUT`, `PATCH` and `DELETE`, not by `POST`) are held meanwhile. There is no time bound on the loop.
4. **A failed Group `POST` can leave an empty group, but not for a store outage during member resolution.** A Group `POST` resolves its members before it creates the group row, so a store failure there answers `503` and creates nothing (the retry creates the group normally, `201`; there is no rollback). A `POST` that fails later, when the membership cannot be persisted (`500` `failed to persist group membership`), leaves the empty group in place and a retry answers `409` until it is removed.
5. **A deactivate request can answer `404`.** Deactivation of an account whose role is not `user` is refused with `404` until the role is corrected.
6. **`POST /Users` re-provision ignores the recompute result.** The revive path recomputes the one user but does not report an incomplete outcome; an undetermined result there leaves only a log line, with no audit row and no counter. The other revive paths (`PATCH` and `PUT` with `active:true`) do not recompute the group role at all, so an inactive member added to the admin group stays `user` until the next Group change (this predates the last-Administrator guard).
7. **A `PATCH`/`PUT` deactivation, or a `POST /Users` with `active:false`, whose SCIM mirror write failed is not retried to convergence** (a `DELETE` of an active user whose mirror write fails removes the mapping itself, or keeps it when the mirror reads inactive after a lost acknowledgement, and answers `204` when that and the second sweep persist). The auth account is already deactivated, the request answers `500`, the SCIM resource still reads `active=true`, and the identity provider's retry answers `404` (the role guard finds no active account), so the mirror stays stale until it is reconciled ([#5214](https://github.com/Tr3kkR/Yuzu/issues/5214), and the follow-up tracked in #5673). Every identity provider retry also hits the role guard: it answers `404`, writes a `scim.user.provenance_denied` audit row and increments `yuzu_scim_provenance_denied_total`, which drives the shipped `YuzuScimProvenanceDenied` alert (`increase(...[1h]) > 0`, severity warning): it fires, and stays firing while the retries continue. There is no hand remedy today (no route and no SQL statement is documented for it) until #5214 and #5673 land.

SCIM provisioning refuses, before creating or reactivating anything, a username whose deactivated record still carries a role other than `user` (`404`, nothing reactivated) and a username that already holds an `Administrator` grant (`404`, nothing created), because a SCIM account must never become a counted administrator. The same two checks apply to a `PATCH`/`PUT` with `active:true` on a deactivated resource (behavior change: such a request used to reactivate the account), answering `404` and `scim.user.provenance_denied`; if the tombstone's role cannot be read the answer is `500`, and if the grant read is unavailable it is `503`. SCIM can therefore deactivate the holder of an `Administrator` grant but cannot reactivate it until the grant is removed. Every such attempt increments `yuzu_scim_provenance_denied_total`, whose alert description calls it a compromised-IdP signal: this benign case also fires it. **Operator remedy.** An elevated tombstone cannot be re-enabled through SCIM or through the dashboard (an inactive account answers `404` at the role route, and the group recompute reads active rows only) until its role is cleared. For a tombstone with `role='admin'`, clear it with SQL (an inactive row is outside both protected populations, so this cannot strand anyone): `UPDATE auth.users SET role = 'user' WHERE username = '<name>' AND NOT is_active;`. Record the manual change in your change record: it bypasses the Yuzu audit log. For a username that holds an `Administrator` grant, the in-band exit is `unassign_rbac_role` (MCP `unassign_rbac_role`, or `DELETE /api/v1/rbac/roles/{name}/assignments/{principal_id}`), then let the identity provider retry. The `404` is not an existence-free answer: it tells the holder of the SCIM bearer, with no side effect, that the name holds an Administrator grant or an elevated deactivated record. These checks read the RBAC store, so SCIM provisioning needs it even with RBAC enforcement off; when the grant read is unavailable the request answers `503` with `Retry-After: 2` and nothing is created.

If a later step of a create fails, the undo of the just-created account goes through the same guard. When the undo does not complete, the request answers `500`, a `scim.user.compensation_failed` audit row, a critical analytics event and `yuzu_scim_compensation_failed_total{outcome}` are recorded, and an operator has to check the account; an identity provider retry does not converge by itself. What state the account is in depends on the outcome: after `guard_refused_last_administrator` it is left **active**; after `deactivated_but_session_wipe_failed` it is deactivated but a session may survive; after `store_failure` its state is indeterminate (it may be active or deactivated). A `POST` with `active:false` that is refused by the guard leaves the new account active and mapped.

**A refused deprovision leaves the person live.** When the guard refuses a SCIM deactivation or delete, the identity provider has terminated the person but this server has not: the account stays active. After an early refusal nothing was revoked, so the person's API tokens and sessions are also still live. After a late refusal the tokens and sessions were revoked, but the account remains active in Yuzu, so any credential the identity provider still accepts for it works. Either way the refusal is audited as `scim.user.last_administrator_refused` (always written; the critical analytics event of the same name is a no-op under `--no-analytics`, so key any notification on the audit action) and an operator has to act: have another account hold the `Administrator` grant (`assign_rbac_role`, or `POST /api/v1/rbac/roles/Administrator/assignments`; SCIM only deprovisions `role=user` accounts, so this refusal is always on the grant population and an account whose `role` column is `admin` does not unlock it) and let the identity provider retry (or repeat the delete), or revoke the person's API tokens and sessions by hand. The audit row records what the refusal left in place (`live_api_tokens_slug=<n>`, which counts the username's own tokens and not those of linked SSO identities, with `linked_principals_not_walked=true` beside it so a `0` is not read as "nothing live"; and `sessions_not_revoked=true` on an early refusal).

**If the guard refuses an action you intend.** There is one in-band route: make another local account an administrator first and repeat the operation. (The role change itself needs the calling account's own `admin` role: a session that is administrator only through a temporary elevation is refused with `403`.) The second administrator has to be an ACTIVE LOCAL account whose `role` is `admin`: the column population is what a demotion or a deactivation of a local admin account is refused on, so a grant alone, or an administrator who signs in only through SSO, does not unlock it. Create the account in Settings > User Management > Add User (the create call ignores `role`), then set the role with `POST /api/settings/users/{username}/role` and `{"role":"admin"}`. Granting a second account `Administrator` under RBAC enforcement helps only when the refusal was on the grant population (a refusal on the column population is unaffected by it); a refused SCIM deactivation or delete is always on the grant population, so for it a second ACTIVE LOCAL account must hold `Administrator` instead of a local `role=admin` account. Grant it BEFORE the identity provider removes the member, while some account already holds the grant (`assign_rbac_role`, or `POST /api/v1/rbac/roles/Administrator/assignments`). The route needs a caller who holds an Administrator grant and is a counted account, so when the member being removed is the only counted holder nobody else can make the grant, and after the refusal the exit is direct SQL, which bypasses the audit log like the other break-glass SQL here: `INSERT INTO rbac_store.principal_roles (principal_type, principal_id, role_name) VALUES ('user', '<active local username>', 'Administrator');`, then retry. An inactive or unknown principal does not unlock the retry (granting one through the API is accepted but is not counted). An `oidc:` principal can be granted through the API (the query form addresses its id) and is counted once its `auth.users` row exists and is active; a SAML principal is never counted. An SSO row stays active after the person leaves the identity provider, so a departed SSO administrator can be the holder the guard still counts (see "The last-Administrator guard counts a departed SSO administrator" in the Auth Store Recovery Runbook). To demote the member afterwards, call the same route with `{"role":"user"}` while signed in as the newly created second administrator, not as the member: a self-target answers `403` `self_role_change_blocked`. On the dashboard the **Change role** button on the Users and roles page makes this call; the call needs a cookie session (an account with MFA enrolled also needs a fresh step-up: a proof older than `--mfa-step-up-window-secs`, default 300 s, answers `401` with `meta.mfa_step_up_required`, and a fresh password plus TOTP login counts; an account with no MFA enrolled is not challenged under the default `--mfa-enforcement=optional`; a SAML session gets `403` at step-up, an OIDC session instead needs a fresh IdP MFA assertion by signing in through SSO again, and Add User itself has no step-up, so a sole administrator who signs in only through SAML cannot start this chain) or an administrator API token (`Authorization: Bearer` or `X-Yuzu-Token`), which is never challenged for step-up (see [`server-admin.md`](server-admin.md#changing-a-users-role)). If no administrator session can pass step-up, promote the break-glass account with the SQL in the "SSO-only fleets" note under "Enabling RBAC", arm it (run `yuzu-server --break-glass-user <name> --break-glass-arm` on the server host; the account is armed for `--break-glass-window-secs`, default 24 h, and the command exits without starting the server; see [`server-admin.md`](server-admin.md)), sign in as it and continue. Afterwards revert the break-glass account to its previous role and record the change in your change record. Under `--auth-mode=sso-only` only the armed break-glass account can sign in locally (a newly created administrator's `/login` answers `401`), so make the calls as the break-glass account itself, with its cookie session or an administrator API token it mints, instead of as a new account. When `--break-glass-user` is set, the server refuses to start under `sso-only` unless that account exists, is active and has MFA enrolled, even before it is armed (with no break-glass user configured it starts and no local account can sign in). The Two-factor sign-in panel (Settings > Security and sign-in) is admin-only, so enroll the break-glass account while it is an administrator, before switching to `sso-only`. Under `--mfa-enforcement admin-only` or `required` a sole administrator who has not enrolled cannot sign in until they enroll (enrolling counts as a fresh proof, so the chain can continue at once); sessions and API tokens that already exist are not affected, only new logins. Afterwards demote or remove the temporary local administrator, so that it does not remain as a standing credential. It cannot demote or delete itself (`403`, audited as `self_role_change_blocked` for a demotion and `self_delete_blocked` for a delete), so a permanent administrator account has to do it once one exists. If the member's role is already `user` and only the session wipe failed, the role call answers "Role unchanged" and does nothing else: revoke the sessions separately (Settings > User Management > Revoke sessions, or `DELETE /api/v1/sessions?username=<name>`, which also needs a fresh MFA step-up for a cookie session; under RBAC enforcement it additionally needs `UserManagement:Write`, held through an Administrator grant, so a `role=admin` account with no grant answers `403` `permission denied: UserManagement:Write` so the revoke must come from an account that holds an Administrator grant, while the role call needs the `admin` role). The grant-population guard counts an OpenID Connect administrator whose `auth.users` row is active, even one who has left the identity provider, and never counts a SAML administrator, so an `sso-only` fleet whose only administrators are SAML identities is protected by its local break-glass account alone, provided that account is active, holds `role=admin` and, with enforcement on, an `Administrator` grant. Direct SQL against `auth.users` is break-glass and outside the rule. A guarded operation that keeps answering `503` is usually waiting on a lock holder that never finished. Run this in the Yuzu database (it lists only sessions of the current database that block others and are not themselves blocked, i.e. the root of the queue). Confirm the holder is stuck first (for example `idle in transaction` for far longer than the 2000 ms bound, an old `xact_age`; the 15 s idle bound releases an orphaned deactivation, local role change or user `Administrator` unassignment on its own, but NOT an orphaned unassignment of another role or an orphaned enforcement toggle, which need this step) and that it is not a backup or migration session you want to keep, then end that one backend (a lock held by a prepared transaction has no backend: it is listed in `pg_prepared_xacts` and is ended with `ROLLBACK PREPARED '<gid>'` once you have confirmed it is not a two-phase commit you want):

```sql
SELECT a.pid, a.state, now() - a.xact_start AS xact_age, left(a.query, 120) AS query
FROM pg_stat_activity a
WHERE a.datname = current_database()
  AND cardinality(pg_blocking_pids(a.pid)) = 0
  AND EXISTS (SELECT 1 FROM pg_stat_activity w
              WHERE w.datname = current_database() AND a.pid = ANY (pg_blocking_pids(w.pid)));
-- then, for a confirmed stuck pid:  SELECT pg_terminate_backend(<pid>);
```

**Refusal volume.** Each refused request writes one audit row (`scim.user.last_administrator_refused` or the dashboard's `user.delete` / `user.role_change`), is counted, and, for a SCIM deprovision or a refused group-derived demotion, raises one critical analytics event (it is a no-op under `--no-analytics`; the audit row and the counter are written every time). Only the server log line is limited. An identity provider that keeps retrying a `409` therefore produces audit rows and events at its own retry rate; the rate is bounded only by the identity provider.

**Related, not covered.** Deactivating an account is not the same as revoking API tokens held for that username: a token-backed session can fall back to the `user` role when the account lookup finds nothing ([#5627](https://github.com/Tr3kkR/Yuzu/issues/5627)). The deprovision paths revoke tokens first for this reason.

### Scoped Role Assignments

Scoped role assignments bind a principal to a role within a specific management group. These are stored in the `ManagementGroupStore` (not in the RBAC principal_roles table) and are managed through the management group API:

```bash
# Assign a role scoped to a management group
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/mg_london_office/roles \
  -H "Content-Type: application/json" \
  -d '{
    "principal_type": "user",
    "principal_id": "jane.doe",
    "role_name": "Operator"
  }'
```

Of the built-in roles only `Operator` and `Viewer` can be held on a management group. The store refuses `Administrator`, `PlatformEngineer`, `ApiTokenManager`, `ITServiceOwner`, `Reviewer` and `ForensicsAnalyst` there, and a row of one of them that is already stored confers nothing (see [Management Groups](management-groups.md#leftover-rows-of-other-built-in-roles)).

## Tokens and principals page

The `/access/tokens` page shows and changes API tokens and engine principals. Its token list uses `ApiToken:Read` and is scoped to the caller's own tokens unless the caller is an administrator on a cookie session; an administrator's API, MCP or service-scoped token gets its own tokens only. The principal list and detail use `EnginePrincipal:Read`, the same permission as `GET /api/v1/engine-principals` (administrators only while RBAC is disabled; an ordinary grant once it is enabled): with RBAC on, an account administrator without that grant is refused and a non-administrator who holds it is admitted. Engine and MCP-tier credentials are refused whatever they hold. A refused browser session writes no audit row, because the panels load automatically. A revoked principal's free-text revocation detail comes from the audit trail and is shown only to callers who also hold `AuditLog:Read`; others see it marked withheld. The no-administrator check above the list also needs `AuditLog:Read` and is skipped, with a note, without it.

Which controls appear follows what the server will allow. With RBAC off, creating and revoking tokens and every principal change need an Administrator browser session (an API, MCP or service-scoped token never qualifies); rotating or confirming a rotation of your own token is open to any signed-in owner (the one self-service action). With RBAC on, the page asks the gate once per permission when it draws a panel: `ApiToken:Write`, `ApiToken:Delete`, `ApiToken:Rotate`, `Security:Write`, and `UserManagement:Read` before it lists custom roles for an engine principal's Assign control. These checks are quiet for a browser session (no denied-access audit row); the server still decides every action. Assigning a role to an engine principal offers custom roles only; built-in roles are refused for engine principals.

## Examples

### Deny a Specific Operation

Prevent a role from deleting infrastructure resources, even if other roles would allow it. This requires creating a custom role with a Deny permission (via direct database access, since the role creation API is not yet available — no HTMX Settings UI fragment exists for this either):

```sql
-- Example: create a deny role directly against the shared rbac_store schema
-- (psql against the server's PostgreSQL instance — see the "Storage (ADR-0041)"
-- callout above; this is a single shared store, not a per-node SQLite file).
INSERT INTO rbac_store.roles (name, description, is_system, created_at)
  VALUES ('NoDeletion', 'Explicit deny on infrastructure deletion', false, extract(epoch from now())::bigint);
INSERT INTO rbac_store.role_permissions (role_name, securable_type, operation, effect)
  VALUES ('NoDeletion', 'Infrastructure', 'Delete', 'deny');
```

Assign this role alongside any other roles. Because deny overrides allow, the user will be unable to delete infrastructure resources regardless of their other role assignments.

## API Endpoint Summary

| Method | Endpoint | Description | Status |
|---|---|---|---|
| `POST` | `/api/v1/rbac/check` | Check if current user has a permission | Implemented |
| `GET` | `/api/v1/rbac/roles` | List all roles | Implemented |
| `GET` | `/api/v1/rbac/roles/{name}/permissions` | Get permissions for a role | Implemented |
| `POST` | `/api/v1/rbac/roles` | Create a custom role | Planned |
| `PUT` | `/api/v1/rbac/roles/{name}` | Update a role | Planned |
| `DELETE` | `/api/v1/rbac/roles/{name}` | Delete a custom role | Planned |
| `POST` | `/api/v1/rbac/roles/{name}/assignments` | Assign one of the 7 non-`ITServiceOwner` built-in roles to a human user, fleet-wide (A2) | Implemented |
| `DELETE` | `/api/v1/rbac/roles/{name}/assignments/{principal_id}` | Unassign a fleet-wide role from a human user (A2) | Implemented |
| `GET` | `/api/v1/rbac/enforcement` | Read the enforcement state (cached view, unconfirmed bit) and the caller's advisory administrator verdict; any signed-in session (#6033) | Implemented |
| `PUT` | `/api/v1/rbac/enforcement` | Enable or disable RBAC enforcement fleet-wide (A1) | Implemented |
| `GET` | `/api/v1/rbac/roles/assignments` | Fleet-wide "who currently holds which role": fleet-wide grants only, not the management-group role grants the access-review export also lists; gated `AccessReview:Read` (see the securable table below) | Implemented |

## Planned Features

| Feature | Phase | Status |
|---|---|---|
| REST API for fleet-wide built-in role assignment | A2 | Implemented |
| REST API + MCP for enabling/disabling enforcement | A1 | Implemented |
| REST API for custom role creation | 3 (Priority B) | Planned |
| Group-scoped fleet-wide role assignment (`principal_type=group`) | 3 | Planned |
| OIDC group-to-role auto-mapping refinements | 3 | Stub |
| Role management via Settings UI matrix | 3 | Planned |
