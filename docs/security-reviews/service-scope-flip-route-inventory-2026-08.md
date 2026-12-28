# Route inventory — service-scope default-deny flip (guardian-confinement-2298 PR 3, §3e)

**Date:** 2026-08-18
**Change:** the routes below reach agent/fleet/execution/result data via
`require_auth`/`auth_fn` alone (or, for the sweep findings, via a bypass of
`require_permission` in the SAME handler) — none of them are protected by
the §3a flip (`AuthRoutes::require_permission`'s service-scoped branch),
because none of them ever call it. This file is the closed inventory PR 3's
plan called for: every row is either fixed in this PR or has a recorded,
reviewed disposition to leave it as-is.
**Verification depth column:** `handler-read` = the route's handler body was
read line-by-line and the disposition follows directly from that read.
`sweep-heuristic` = found by a grep-driven agent sweep (`rest_api_v1.cpp` +
`mcp_server.cpp`, 74 + 3 `auth_fn` call sites) that classified a site from
its surrounding code shape, not a full line-by-line read of the whole
handler; treat `sweep-heuristic` rows as lower-confidence than
`handler-read` rows, per governance's completeness-probe expectation.

## Fixed in this PR

| # | Route | File | Disposition | Depth |
|---|---|---|---|---|
| 1 | `GET /fragments/health/summary` | `server.cpp` | Denied via `AuthRoutes::deny_service_scoped_session` | handler-read |
| 2 | `GET /events` (legacy SSE) | `server.cpp` | Denied before admission-control lease + `event_bus_.subscribe` | handler-read |
| 3 | `GET /fragments/instructions` | `server.cpp` | Denied (role check only ever gated the New/Edit buttons) | handler-read |
| 4 | `GET /fragments/result-sets/sidebar` | `server.cpp` | Denied | handler-read |
| 5 | `GET /fragments/result-sets/{id}/detail` | `server.cpp` | Denied | handler-read |
| 6 | `POST /fragments/result-sets/{id}/pin` | `server.cpp` | Denied | handler-read |
| 7 | `POST /fragments/result-sets/{id}/unpin` | `server.cpp` | Denied | handler-read |
| 8 | `POST /fragments/result-sets/{id}/delete` | `server.cpp` | Denied | handler-read |
| 9 | `POST /fragments/result-sets/create` | `server.cpp` | Denied | handler-read |
| 10 | `GET /fragments/compliance/summary` | `compliance_routes.cpp` | Denied via new `ComplianceRoutes::deny_service_scoped_` | handler-read |
| 11 | `GET /fragments/compliance/{policy_id}` | `compliance_routes.cpp` | Denied (same helper) | handler-read |
| 12 | `POST /api/scope/estimate` | `workflow_routes.cpp` | Denied via new local `deny_service_scoped_scope_estimate` | handler-read |
| 13 | `GET /api/v1/management-groups/{id}/roles` | `rest_api_v1.cpp` | Fleet-wide arm already flip-protected (`perm_fn`); the ITServiceOwner-of-group fallback now skips a service-scoped session | handler-read (sweep-found) |
| 14 | `POST /api/v1/management-groups/{id}/roles` | `rest_api_v1.cpp` | Was a raw `rbac_store->check_permission` call bypassing `require_permission` entirely — routed through `perm_fn`; fallback guarded same as GET | handler-read (sweep-found) |
| 15 | `DELETE /api/v1/management-groups/{id}/roles` | `rest_api_v1.cpp` | Same fix as POST | handler-read (sweep-found) |
| 16 | `POST /api/v1/tokens` (`scope_service` ITServiceOwner-of-"Service: X" check) | `rest_api_v1.cpp` | Same raw-`check_permission` bypass, same fix shape — **defense-in-depth only**: verified NOT reachable by a service-scoped token today, since the route's own top-of-handler `perm_fn(req,res,"ApiToken","Write")` already denies every service-scoped session (the §3a flip's ceiling check is pinned to the ITServiceOwner ROLE's own RBAC grants, and that role's seed list carries no `ApiToken` entry) | handler-read (sweep-found) |
| 17 | `GET /api/v1/result-sets` | `rest_api_v1.cpp` | Owner-scoped via `session->username` (the MINTER's identity, not the token's own scope) — denied via extended `deny_fleet_wide_service_scoped` | handler-read (sweep-found) |
| 18 | `POST /api/v1/result-sets` (direct create) | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 19 | `GET /api/v1/result-sets/{id}` | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 20 | `GET /api/v1/result-sets/{id}/members` | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 21 | `GET /api/v1/result-sets/{id}/lineage` | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 22 | `POST /api/v1/result-sets/{id}/pin` | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 23 | `POST /api/v1/result-sets/{id}/unpin` | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 24 | `DELETE /api/v1/result-sets/{id}` | `rest_api_v1.cpp` | Same fix | handler-read (sweep-found) |
| 25 | `POST /api/v1/result-sets/from-inventory-query` | `rest_api_v1.cpp` | **Distinct, more severe, NOT service-scope-specific**: had NO authorization check of any kind (CWE-862) — any authenticated session, service-scoped or not, could query up to 5000 fleet-wide inventory records with zero scoping. Its dispatch siblings (`from-echo-query`, `from-instruction-result`, `{id}/re-eval`) were already gated by an earlier fix (e7b47ca3/#2500); this synchronous-read producer was never in scope for that fix and was missed. Gated on `Inventory:Read` (matches `GET /api/v1/inventory/software`'s securable for the same data class) — closes both the CWE-862 gap and the service-scope gap in one call, since `perm_fn` routes through the §3a-flipped `require_permission` | handler-read (sweep-found) |

Rows 13–25 were not in the plan's original enumeration — found by the
residual sweep of `rest_api_v1.cpp` (all 74 `auth_fn` call sites) and
`mcp_server.cpp` (3 call sites) the plan itself flagged as outstanding.

**Correction (#4980, 2026-09-25):** row 25's claim was accurate WHEN
WRITTEN, not wrong from the start — but it did not survive a later,
unrelated change. On 2026-08-18 this route genuinely gated `Inventory:Read`
via `perm_fn` (`require_permission`), and the §3a flip's hard 403 closed
the service-scope gap at that point. Commit `606b9ec72` (2026-09-12, an
unrelated Batch B2 fix closing a real management-group confinement gap on
this same route) replaced that `perm_fn` gate with `fleet_read_fn` (the
ADR-0017 admit-then-filter chokepoint) — whose service-scope branch
admits-and-confines a service-scoped caller UNDER RBAC-ON rather than
denying it outright (it still hard-403s under RBAC-off, same as `perm_fn`)
— and in doing so silently reopened the service-scope axis this row's fix
had closed. The actual exposure window was 2026-09-12 through #4980's
merge (~13 days), RBAC-enabled deployments only, not the ~5 weeks since
this row's own date. #4980 closed it again with a dedicated
`deny_fleet_wide_service_scoped` call that no longer depends on which
underlying gate this route uses.

**Correction (#4981, 2026-09-28):** `POST /api/v1/scope/preview` (REST only — see
below for MCP) is not a row in this sweep because it did not exist yet — it was
added 2026-09-12 (`b00d3cadc`), after this sweep's 2026-08-18 cutoff, and was never
retroactively audited into it. It shipped without the deny-first pattern this sweep
established: a service-scoped token was admitted and narrowed rather than denied.
#4981 closed it with the same `deny_fleet_wide_service_scoped` chokepoint rows
17-24 already use. Exposure window: 2026-09-12 through #4981's merge. The MCP twin,
`preview_scope_targets`, is a DIFFERENT case, not part of this correction: it has
existed since 2026-03-25 and was already structurally denied to a service-scoped
token from 2026-08-18 onward (the same day as this sweep) via C8's default-deny —
#4981 made no service-scope change on the MCP side. See the SOC 2 readiness doc's
matching addendum for the full writeup (this route's fix also closed an unrelated,
more severe from_result_set:/props. scope-atom evaluation defect shared by both
surfaces, out of scope for this service-scope-focused inventory).

## MCP (`mcp_server.cpp`) — sweep result: 0 findings

All 3 `auth_fn`-resolving call sites are self-scoped (the JSON-RPC
dispatcher routing to C8-protected `tools/call` / flip-protected
`resources/read`, the SSE tail replaying the caller's own session stream,
and the session-terminate handler acting on the caller's own session).
Every `tools/call` tool now goes through the C8 `ServiceScopeClass`
default-deny (§3c); `resources/read` bypasses C8 structurally but calls
`perm_fn` directly, so it is covered by the §3a flip. — sweep-heuristic

## Document-only dispositions (no code change)

| Route | Reasoning | Depth |
|---|---|---|
| `GET /api/me` | Returns only the minter's own identity metadata — no fleet data | handler-read |
| `GET /metrics` | Separate auth plane, config-gated, not session-based | handler-read |
| `POST /api/scope/validate` | Pure syntax check (`yuzu::scope::validate`) — never touches `scope_fn`, a store, or any data | handler-read (re-verified this session) |
| `POST /api/v1/rbac/check` | Echoes only the caller's own resolved permission boolean, no fleet/agent data — belongs to the authz-topology-floor concern (`docs/security-reviews/authz-topology-floor-2026-08-05.md`), not this one | sweep-heuristic |
| 16 auth-only dashboard page shells | Static chrome; data reaches the page only via already-gated fragments | sweep-heuristic (per original plan enumeration) |
| Health probes, CA root/CRL, SCIM, upload-grant planes | Exempt by design (pre-auth or separate trust boundary); **except** the operator-facing list `GET /api/v1/upload-grants`, which is session-authenticated and not exempt (see the correction note on that route below) | sweep-heuristic (per original plan enumeration) |

## Sweep accounting (rest_api_v1.cpp, 74 `auth_fn` call sites)

- Already gated by a `perm_fn`/`require_scoped_permission`/existing
  `deny_fleet_wide_service_scoped`/`deny_service_scoped_*` call in the same
  handler: the large majority — safe, no action.
- Non-data routes (identity/config/syntax-check): a handful — safe by
  nature.
- Gate-less, agent/fleet-data-serving: **4 distinct sites** (rows 13–16
  above cover 3 call sites on one route pair + 1 on token-mint), plus the
  **8-route** result-set family (rows 17–24) and the **1** CWE-862 finding
  (row 25) — all fixed.
- Informational, no fix needed: `POST /api/v1/rbac/check` (routed to the
  topology-floor concern instead).

No routes were left in an unresolved/undecided state **within this sweep's
scope** — `rest_api_v1.cpp`'s 74 `auth_fn` call sites and `mcp_server.cpp`'s
3 (per the sweep note in the ADR). The nine other `*_routes.cpp` files
(guardian, dex, deployment, preflight, schedule, device, network, inventory,
echo_tree) were not re-swept here; they already carry `deny_service_scoped_*`/
`token_scope_service` handling from prior PRs in this saga (found by
compliance-officer, Gate 6) and are not re-verified by this document.

## Update (#3526, #4753): `GET /fragments/executions` now admits a service-scoped token, confined

This inventory covers gate-less routes, and `GET /fragments/executions` was not one: it called
`perm_fn(Execution, Read)`, so the flip denied a service-scoped token (403) like every other
`require_permission` caller. It has since moved onto `fleet_read_fn` (`require_fleet_read`) as its
sole gate, the same shape as `/fragments/executions/{id}/detail`, so a service-scoped token is now
ADMITTED and served the confined view (rows for executions that touched an in-scope agent, counters
and `last_error_detail` projected to the in-scope agents, scope pushed into SQL before the 50-row limit). That holds only
with RBAC enforcement ON (`authz_gates.cpp` still refuses with 403 with enforcement off) and a
reachable `TagStore` (missing or degraded is 503, `retry_after_ms` 5000). The gate audits each
refusal, but the fragment replaces its response with an HTTP 200 note (`data-denied="true"` for the
403, `data-degraded="gate"` for the 503), because the dashboard drops 4xx/5xx bodies. It is a deliberate
admission change with a real mechanism behind it, not a widening of `kServiceScopeGlobalSafe`.
The owner disjunct (`dispatched_by == username`) is suppressed for service-scoped sessions on this
fragment, because a service-scoped token's session username is the account that minted it and the
disjunct would list the minter's executions outside the service scope. Update (#5557): the same
disjunct was live on `GET /api/v1/executions`, `/{id}`, `/children`, MCP `get_execution_status`,
MCP `list_executions`, legacy `/api/executions*`, the detail fragment, the SSE channel
`/sse/executions/{id}` and `GET /api/v1/events`; #5557 removed it on all of them by taking the
ownership key from `execution_owner_key(session)`, which is empty for a service-scoped session, so a
service-scoped token sees an execution only once an agent in its service scope has a status row for
it (no dispatch-time token attribution). Separately,
`require_fleet_read` applies the `ITServiceOwner` ceiling on its service axis (added by
PR #5546, not by the fragment migration; see `docs/auth-architecture.md`, "`require_fleet_read`
now applies the `ITServiceOwner` authority ceiling"), so the fragment inherits it; `kServiceScopeGlobalSafe`
is still not applied or widened there. It is also not a leak fix: an author-run reachability probe (not independently adjudicated) found that
before the migration the route disclosed nothing out of scope to any principal it admitted
(global-grant callers are unfiltered by design). Tests:
`test_workflow_executions_list_authz.cpp` (real `require_fleet_read`, exact served-id sets).

MCP `summarize_working_set` is unchanged on this axis: it keeps the default
`ServiceScopeClass::denied`, because its `kind=agent` and `kind=fleet` have no mechanism on the
service-scope axis and `confined` needs a real downstream mechanism for every kind. A test pins the
denial before `fleet_read_fn_` runs.

## Update (#3526): `require_fleet_read` now applies the `ITServiceOwner` ceiling on its service axis

This inventory covers gate-less routes. `require_fleet_read` is not one, but its service-scoped
branch used to admit a token on the minter's grant plus the tag meet alone, without asking whether
the `ITServiceOwner` role itself holds the pair the way `require_permission` does. It now applies
that ceiling for every route on the chokepoint (see `docs/auth-architecture.md`, "`require_fleet_read`
now applies the `ITServiceOwner` authority ceiling"); `kServiceScopeGlobalSafe` is still not applied or
widened there. With the seeded defaults the service-token behaviour of the routes on the gate is
unchanged (`ITServiceOwner` holds the pairs they pass); `Enrollment:Read` (not held by
`ITServiceOwner`) is the one seeded pair whose service-token behaviour changes (now `403`).

`GET /api/v1/enrollment/pending-agents` (`Enrollment:Read`, `require_fleet_read`): with the `ITServiceOwner` ceiling now applied on that gate, a service-scoped token is `403` under the seeded defaults (`ITServiceOwner` does not hold `Enrollment:Read`). That is what the route answers now. On `origin/dev` before #3526 the route's sole gate was `require_fleet_read` without the ceiling, which narrowed such a token's view to its tagged agents; the earlier `require_permission` gating of this route, which would have refused it, was an unshipped revision of the #4031 branch (`docs/auth-architecture.md`, "Fifth migration"), so no previously released `403` is being restored. Accepted as a documented Breaking change; the seed is deliberately not widened (`test_authz_gates.cpp`, "Enrollment:Read under seeded defaults").

`GET /api/v1/upload-grants` (operator-facing list, `UploadGrant:Read`): not on `require_fleet_read`, and the "upload-grant planes" line in the document-only table above is a sweep heuristic that does not describe this route (it is session-authenticated, not pre-auth). Its only gate was `list_read_fn(session->username)`, which evaluates the MINTER's username, so a service-scoped token inherited its minter's `UploadGrant:Read` view (every grant, for a minter holding a global grant), while the MCP twin `list_upload_grants` refused a service token through `perm_fn`. `file_retrieval_routes.cpp`'s `register_list` now refuses a service-scoped session with `403` (no `permission` field, audit `upload_grant.list.access_denied`) before the store or the resolver is touched; pinned by `test_upload_grants_service_scope.cpp`.

## Update (#4754, 2026-10-29): `GET /mcp/v1/` is a gate-less fleet-data route and now refuses a service-scoped token

This file is a point-in-time review dated 2026-08-18, and its history above is left as written. This addendum is dated 2026-10-29. The MCP sweep result above ("SSE tail replaying the caller's own session stream", 0 findings) classified the `GET /mcp/v1/` handler as self-scoped from its surrounding code shape (`sweep-heuristic`). That reading missed that the session's replay ring can hold execution progress frames for executions dispatched in other services' scope, and that the handler has no per-target parameter to confine them against. Disposition from #4754:

| # | Route | File | Disposition | Depth |
|---|---|---|---|---|
| 1 | `GET /mcp/v1/` | `mcp_server.cpp` (`build_get_handler`) | Denied for a service-scoped session via the file-scope `is_service_scoped_caller` / `write_service_scoped_denial` pair: `403`, JSON-RPC `-32003`, no `permission` field, audit `mcp.session.reject` `reason=service_scoped`, decided after the kill switches, `Origin`, protocol version and authentication and before the session header, `Accept` and any `StreamBudget` lease | handler-read |

Asymmetry with the REST sibling, recorded on purpose. `GET /api/v1/events` is not denied to a service-scoped token: it is gated by `require_fleet_read` (`Execution:Read`), which serves a service-scoped token through its management-group and service-scope confinement (with RBAC enforcement in effect and the `ITServiceOwner` ceiling holding the pair), and it requires an `execution_id`; the update already recorded above for that route (#5557: the minter's own executions are no longer shown outside the service scope) applies to it. MCP `GET` is stricter than its REST sibling because it is a session-wide channel with no per-execution parameter and no per-frame confinement. A service-scoped integration that needs an event stream uses `GET /api/v1/events`. `POST /mcp/v1/` is unchanged (confined per tool by C8) and `DELETE` is not service-scope denied (it is governed by the session's principal and credential-class binding).

Pre-fix window: before this change a service-scoped token could open `GET /mcp/v1/` with a session id it held and receive that session's replayed frames. The window ran until the release carrying #4754; it was not measured whether any fleet issued service-scoped tokens that used the channel, and no production fleet exists to measure it on.

## Update (2026-12-13): the minting account bounds a service-scoped token

The history above is left as written. `require_fleet_read` also refuses a service-scoped token
whose creating account is not active (`403`) or cannot be read (`503`). See the
`docs/adr/1006-service-scope-default-deny.md` Update of the same date.
