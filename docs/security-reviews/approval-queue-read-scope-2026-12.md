# Security review: approval queue read scope (#4654)

**Date:** 2026-12-12
**Change:** the approval read tier, owner admission, store-failure honesty on the approval reads, and
the analytics event strip, on branch `feat/4654-approval-read-tier` (the commits are the branch's own
history; this note does not list them, because the list goes stale).
**Control:** least disclosure on the approval queue (SOC 2 CC6.1, CC6.3). The queue holds what an
operator asked to run, against what scope, and why a reviewer decided as they did.
**Status:** record of owner rulings and of what the code does; governance in progress. This note is
part of the change that governance reviews.

Sections 1 to 6 name functions, not line numbers, because code moves. Section 7 cites `file:line`
for each claim at branch commit `d96388eb95`, so a reader can check it, and those numbers will
drift: search for the named function if a line no longer matches.

## 1. The exposure before this change

Measured on a live rig on 2026-12-12 at `origin/dev` `3c162cd5ee` (a private network namespace, one
server, one agent, its own PostgreSQL; approve and reject were never called). The raw logs are held
by the owner and are not in the repository.

| Caller | What the approval reads returned |
|---|---|
| RBAC on, a holder of a GLOBAL `Approval:Read` (seeded `Viewer`, `Operator`, `PlatformEngineer`, `Administrator`; `ITServiceOwner` holds the grant but is not assignable to a person (re-checked against #7858 on 2026-12-13), and a service-scoped token is refused) | Every ticket, every field, on all six representations (legacy list, v1 list, v1 detail, MCP list, the Approvals page, the Instructions tab fragment), including a ticket scoped to a group the caller is not assigned to |
| RBAC on, a management-group-only user | Refused: 403 `permission denied: Approval:Read` on the JSON surfaces, a 200 "no permission" note on the fragment |
| RBAC on, a user with no role | Refused the same way |
| RBAC off (the shipped default), any signed-in non-admin | Every ticket, every field, on every surface, MCP included |
| Service-scoped token | Refused (403) in both RBAC states |
| Engine principal with no grant | Refused (403) in both RBAC states |
| Store failure | The legacy list answered `200 {"approvals":[]}`, the legacy count `200 {"count":0}`, and the v1 detail `404 approval not found`: a monitor read a healthy empty queue |

**Before and after, for the two "Refused" rows (management-group-only user, user with no role).** Before
this change those callers were refused with 403 on the list and count routes. After it (owner
admission, section 4.3) a named caller without `Approval:Read` is served as the owner of their own
tickets: the list and count routes answer 200 with an empty list or a count of 0 when the caller
submitted nothing, with a top-level `"admission": "owner"` field that an `Approval:Read` holder's
answer never carries; the single-ticket route answers 403 for any ticket that is not theirs. The
status code of those routes no longer shows whether the caller holds `Approval:Read`. The single
read is audited as a successful `approval.read ... admission=owner` row, not as an
`auth.permission_required` denial.

Two more facts from the same measurement. A ticket minted by `POST /api/v1/instructions/{id}/execute`
with `agent_ids` stores `scope_expression: ""` and no target ids. A per-principal cap of 25 pending
tickets exists (`kSubmitterPendingCap`, `server/core/src/instruction_execute.hpp`); the 26th from
one principal answered `429 approval_cap_reached`.

The delivery plan's static read (not re-measured here) adds that an MCP-minted ticket can store
canonical tool arguments in `scope_expression`, so an "unbound" ticket is not always empty of
content.

## 2. Why management-group filtering (option c) was rejected

Option (c) was to filter the queue by the reader's management groups. Two facts defeat it:

- A global grant is `AdmitAll` on the list-read chokepoint (`server/core/src/rbac_store.hpp`:
  "global grant, or RBAC loaded-and-disabled, unfiltered read"). Every `Approval:Read` holder named
  in section 1 holds it globally, so a group filter would change nothing for them.
- Tickets minted from `agent_ids` store an empty scope (section 1), so a list-time filter has
  nothing to filter on without a new stored column.

A reviewer also needs to read a ticket's full scope to decide it, so confining the list by group
would break the maker-checker function itself.

## 3. Owner rulings (owner ruling, Dave, 2026-12-12)

| # | Question | Ruling, in plain words |
|---|---|---|
| R1 | Tier scope | The tier applies to all tickets now, bound and unbound, so it exists before any producer of bound requests (ADR-1009, read-tier requirement) and covers today's MCP tickets |
| R2 | Hidden fields | Content only. Hidden: the frozen `request`, `scope_expression`, `excluded_roots`, `review_comment`. Kept: id, definition, status, timestamps, submitter, reviewer, and for a bound ticket the digest and a target count |
| R3 | Credential | The tier follows the caller's current credential, not the person: a readonly or operator MCP token is reduced on other people's tickets even when its owner could approve |
| R4 | PR shape | ONE PR: outage honesty, this record, the tier, owner admission and the analytics fix together |
| R5 | RBAC off | No floor. Non-admins get reduced rows; admins and submitters get full rows |
| R6 | Tier audit | The tier check writes no denial row for any credential. The read row records `tier` and the counts. A deliberate, recorded exception to the PR #5859 stance that token and engine callers keep their probe denial rows |
| R7 | Read audit | `approval.read` is added to the legacy list only, not the legacy count (on success) and not the fragments; a refusal of the legacy count writes the failure row (section 4.4) |
| R8 | Owner admission | Added (against the recommendation): a submitter without `Approval:Read` may read their own tickets |
| R8a | Owner scope | Detail plus own lists: `GET /api/v1/approvals/{id}` for own tickets, and the three lists (legacy, v1, MCP) answer with only the caller's own tickets when the caller lacks `Approval:Read`. Service-scoped and engine tokens stay refused |
| R9 | Side leaks | Fixed in this PR (against the recommendation): the reject comment and the approval id are removed from the `approval.approved` and `approval.rejected` analytics events. Audit rows are unchanged |
| R10 | MCP refusal format | A separate issue, filed at push time: #10351 (the approval tools answer a refusal with the REST body, a repo-wide pattern at about 170 sites) |
| R11 | Issue #4654 | Retitle and comment at push; keep priority; #1803 stays open unless owner admission fully covers it |

R10 and R11 are push-time actions, not code. R6 and R7 are stated again where the code applies them.

## 4. What the change does now

### 4.1 Store failure is a 503

- Legacy list and count use the checked reads (`query_checked`, `pending_count_checked`) and answer
  503 on a failure or a null manager, never an empty 200 (`server/core/src/approval_routes.cpp`,
  `write_store_read_503` and the legacy list and count handlers).
- The v1 detail uses `get_checked`; a failure is 503 and only a healthy missing id is 404
  (`server/core/src/rest_api_v1.cpp`, the v1 detail handler).
- A permanent failure (store not open, or a permanent SQLSTATE) has `retry_after_ms: null`; a
  transient one has `5000`.

### 4.2 The tier

- The pure rule is `approval_read_tier` (`server/core/src/approval_read_tier.hpp`): FULL when the
  credential passes `Approval:Approve`, or the viewer equals `submitted_by` and is non-empty;
  otherwise REDUCED. The tier never hides a row; it changes what a visible row discloses.
- The `Approval:Approve` answer comes from `AuthRoutes::probe_permission_for_read_tier`
  (`server/core/src/auth_routes.cpp`), wired once in `server/core/src/server.cpp` as
  `approval_tier_fn` and shared by the legacy list, the v1 list and detail, MCP
  `list_pending_approvals`, and the fragment. It resolves once per request, not per
  row.
- An RBAC read that cannot be completed is `std::nullopt`, and so is an unwired probe
  (`resolve_tier_authority`, `approval_read_tier.hpp`). Every surface answers 503 (the fragment
  renders its degraded note) and builds no rows. An outage is never read as "denied", so it never
  silently reduces a row.
- The row builder is `approval_row_json(const Approval&, ApprovalReadTier)`
  (`server/core/src/approval_model.cpp`). The tier argument has no default, so a caller that does
  not decide it fails to compile. A reduced row drops `review_comment`, `scope_expression`,
  `request` and `excluded_roots`, and carries `redacted: true`. A bound reduced row keeps
  `request_digest`, adds `target_count` (the size of the frozen request's `targets` array, `null`
  when there is no readable one, never a live resolution and never a false 0), and keeps the
  `request_unreadable` and `excluded_roots_unreadable` flags because they name no content.
- The HTML surfaces apply the same tier per row. A reduced page row renders none of the four fields
  in a cell or in a `data-*` attribute (`server/core/src/approvals_page_render.cpp`), keeps
  `data-digest` and the Bound tag, carries `data-targets` and an `N targets` tag when the target
  count is known, forces `data-excluded="0"`, shows `(redacted - confined view)`
  where the scope would be, carries `data-redacted="1"`, and offers no decide controls; the
  controller `server/core/static/yuzu-operate.js` hides them too, and tells a reader of a reduced
  bound row that the request is stored but not shown to them (not that it is "not stored"). The
  Instructions tab fragment does the same (`server/core/src/approvals_fragment_routes.cpp`): a
  reduced bound row shows `Bound request. Definition <id>. N targets. Digest <digest>.` (or
  `Target count unknown`), and an undecidable tier renders a `data-degraded="tier"` note with no
  rows, distinct from the `data-degraded="store"` note.
- A caller who is the submitter always reads their own ticket in full; the "mine" test is an exact
  match on a non-empty username.
- The fragment's pre-existing "can decide" check is unchanged and is separate from the tier
  (`approvals_fragment_routes.cpp`).

### 4.3 Owner admission (the riskiest part)

`admit_approval_read` (`server/core/src/approval_read_admission.hpp`) is the ONE decision. It is
called instead of a bare `Approval:Read` gate by the legacy list and count, the v1 list, count and
detail, and the two MCP tools (`list_pending_approvals`, `get_pending_approval_count`). Its order:

1. No session, no probe wired, a service-scoped session (non-empty `token_scope_service`) or an
   engine session: the route's own gate runs unchanged and its verdict is the answer. The owner
   rule is never reached for these sessions, because ownership is never keyed on a service-scoped
   session's username (the minting account's); this follows service-scoped confinement clause 7
   (`docs/auth-architecture.md`, "Service-scoped token fleet-wide confinement"). An unwired owner
   probe leaves the feature off.
2. The non-auditing `Approval:Read` probe: allowed runs the route's gate; unavailable answers 503
   and is never an owner admission; denied goes to step 3. The probe's own session lookup (a second
   one, after the route authenticated the caller) that finds no session answers 401 inside the
   probe; that is "could not confirm", so it maps to unavailable (503), not to denied. A 403 is the
   definitive refusal.
3. A definitively refused caller with a non-empty username is the owner; an empty username falls
   back to the standard 403.

In owner mode the list is filtered to the caller's own tickets in the query (`submitted_by` forced
in SQL, so the cap and the truncation flag stay honest), the count is the caller's own pending count
(`own_pending_count`, a checked query, `approval_read_admission.hpp`), and a detail read serves
only a ticket the caller submitted. Anything else, including another caller's ticket id, a
nonexistent id and a `submitted_by` filter naming someone else, answers the route's standard 403 and
its standard `auth.permission_required` row (`refuse_owner_request`), so an owner-mode caller cannot
learn whether another ticket id exists. An owner-mode read is audited with ` admission=owner`
appended, and its answer carries the top-level `"admission": "owner"` field (v1 list, count and
detail beside `data` and `meta`; legacy list and count beside `approvals` and `count`; MCP
`list_pending_approvals` in `structuredContent` only, its text staying the bare array; MCP
`get_pending_approval_count` in both channels), so a caller can tell their own tickets from the
queue.

### 4.4 Audit

- Legacy list: `approval.read` with `surface=legacy_list count=N full=F reduced=R` (new in this
  change, R7). v1 list and MCP list: `surface=list count=N full=F reduced=R`. v1 detail:
  `status=<s> tier=full|reduced`. Owner mode appends ` admission=owner`. Owner-mode counts write
  `surface=count count=N admission=owner`.
- The tier check writes no `auth.permission_required` row for any credential class
  (`withhold_all` in `AuditProbeScope`, `auth_routes.cpp`; R6). The one-shot
  `role.elevation.expired` lifecycle row is written by a different function
  (`audit_log_for_principal`, called from the cookie resolution in `auth_routes.cpp`), which
  does not consult the probe scope, so it is deliberately not withheld; this was read in the code,
  not pinned by a test.
- A REST approval read refused because the tier or owner admission cannot be decided (503
  `approval read tier unavailable`) writes one `approval.read` row: result `failure`, target type
  `Approval`, the ticket id as target on the single fetch, and detail `read tier unavailable;
  surface=<legacy_list|legacy_count|list|count|detail>` (`approval_read_audit.hpp`, the one helper
  every REST site calls); MCP writes the same refusal as a `failure` row on its `mcp.*` action. The
  legacy count's refusal row is written per request, and the navigation badge polls that route every
  30 seconds in each open, visible tab, so a long permission-store outage writes one row per poll
  per tab.
- The fragments write no read row, and the legacy count writes none on a successful read, as before (a refusal writes the failure row above).

### 4.5 Analytics

`approval.approved` and `approval.rejected` carry the reviewer only
(`approval_routes.cpp`). The comment and the approval id are gone. Audit rows keep both.

Events stored before this change still hold `attributes.comment` (the old `approval.rejected`
emitter) and `payload.approval_id` (both old emitters), and the analytics buffer is kept
indefinitely. Those rows are not rewritten. `withhold_approval_review_fields`
(`server/core/src/analytics_event_redaction.hpp`) drops `review_comment`, `approval_id` and
`comment` from the attributes and payload of any `approval.*` event when it is read back, at the
one decode seam `parse_event` in `analytics_event_store.cpp`, so it covers `GET
/api/analytics/recent` and every analytics sink drain (JSONL, ClickHouse). Copies a sink received
before the upgrade keep the text; this change cannot remove them.

## 5. Residual exposure, stated plainly

- **A caller denied `Approval:Read` now receives an empty list or a zero count, not 403, on the list
  and count routes, and is audited as a success** (`approval.read ... admission=owner`). The status
  code no longer shows whether the caller holds the permission; the `admission` field is the signal.
  A health probe or SIEM rule keyed on the old 403 or on `auth.permission_required` for
  `Approval:Read` no longer sees these callers.
- **A global approver still sees every row in full.** No option on the table narrows a global
  approver: it would need a group-scoped approver, which does not exist and is out of scope.
- **Stored analytics events keep the comment and the id in storage** (section 4.5). They are
  withheld on read, not rewritten, and sink copies exported before the upgrade are outside this
  change's reach.
- **Row metadata stays visible to every admitted reader**: id, definition id, status, submitter,
  reviewer and timestamps, and for a bound ticket `request_digest` and `target_count` (R2). The tier hides content, not the existence of a ticket (R2).
- **Audit rows still carry approval ids** under `AuditLog:Read` (floored to administrator when RBAC
  is off).
- **The fragments do not do owner admission.** A submitter without `Approval:Read` gets the denied
  note on `/fragments/approvals` and the Approvals page; they read their own tickets through the
  JSON surfaces only. Confirmed with the owner.
- **The MCP approval tools answer a refusal with the REST body**, not a JSON-RPC error (R10, a
  separate issue). The tier-unavailable 503 on MCP is the exception: it is `kInternalError`
  "approval read tier unavailable" with `retry_after_ms` 5000.
- **Out of scope, recorded:** the internal unchecked reads in `schedule_runner.cpp` (the internal
  `query()` calls) and the MCP submit dedup path (`find_pending` in `mcp_server.cpp`) still read the
  approval store without the checked form.
- **The schedules list has the same bare-gate shape** (a flat permission gate with no per-row
  tier). Recorded only; not changed here.
- **A readonly or operator MCP token reads others' tickets reduced even when its owner could
  approve** (R3). That is the intended credential rule, and it follows from the MCP tier check, not
  from anything this change adds.
- **With RBAC off, an API token's creator role floors to user when the store read fails** (#4068).
  The token's session is built by re-reading its creator's role, and a `get_user_role` error floors
  to `Role::user` on purpose (`AuthRoutes` API-token session synthesis, the `get_user_role(...).value_or(auth::Role::user)` line, `auth_routes.cpp:531-532` at the time of writing). The tier probe for `Approval:Approve` then
  answers denied, so an administrator's token can be served REDUCED rows for other people's tickets
  during a store blip. This only narrows (never widens), and each reduced row carries
  `"redacted": true`, so the caller can see content was withheld.
- **The outage failure row can carry an empty principal and an empty session id.** The REST
  refusal row is written through `AuthRoutes::audit_log`, which re-resolves the caller's session
  (`make_audit_event`, `auth_routes.cpp:1903-1936`). When the session ended between the route's
  lookup and the probe, that lookup fails too, so the row has no principal and no session id; it
  still has the source IP, the user agent, the surface and the ticket id.
- **Not verified:** whether analytics sinks were configured or delivered approval events, and the
  runtime content of the `approval.approved` and `approval.rejected` events before this change (the
  rig never approved or rejected); the strip is read from the code.

## 6. Proof

One test per representation, each driving the real handler with a populated bound ticket and a
principal outside the tier. The ADR-1009 read-tier requirement names the pattern.

| Surface | Test (title) | File |
|---|---|---|
| Legacy list | `read tier: GET /api/approvals withholds a populated request from a principal outside the tier` | `tests/unit/server/test_approval_routes.cpp` |
| v1 list | `read tier: GET /api/v1/approvals withholds a populated request from a principal outside the tier` | `tests/unit/server/test_rest_api_events.cpp` |
| v1 detail | `read tier: GET /api/v1/approvals/{id} withholds a populated request from a principal outside the tier` | `tests/unit/server/test_rest_api_events.cpp` |
| MCP list | `read tier: MCP list_pending_approvals withholds a populated request from a principal outside the tier` | `tests/unit/server/test_mcp_server.cpp` |
| Approvals page | `read tier: /fragments/approvals?view=page withholds a populated request from a principal outside the tier` | `tests/unit/server/test_approvals_fragment_routes.cpp` |
| Instructions tab fragment | `read tier: /fragments/approvals withholds a populated request from a principal outside the tier` | `tests/unit/server/test_approvals_fragment_routes.cpp` |

The credential rule and the no-denial-row rule are pinned by `read tier: the tier follows the
CREDENTIAL, on the legacy list, v1 list and MCP list, and a tier answer writes no denial row`
(`tests/unit/server/test_authz_topology_floor.cpp`). Owner admission has `owner admission: ...`
cases in `test_approval_routes.cpp` and `test_rest_api_events.cpp`, and the pure rule is in
`test_approval_read_admission.cpp` and `test_approval_read_tier.cpp`.

No case varies whether the named targets are within the reader's management groups: the tier does
not consult device reach, so the tests vary the credential and the submitter match instead.

## 7. Later rulings (2026-12-12 and 2026-12-13)

These were ruled by the owner after the table in section 3 was written. Each states what the code does,
with `file:line` at branch commit `d96388eb95` (see the note at the top about drift).

- **Ordinary user API and MCP tokens keep the owner view** (owner ruling, Dave, 2026-12-12). A token
  session reaches the probe and the owner rule like a cookie session: the only sessions that skip
  them are one with a non-empty `token_scope_service` and an engine session
  (`approval_read_admission.hpp:106-107`), which keep the route's own gate. The served OpenAPI and
  MCP tool text say so (an ordinary user API or MCP token is admitted; a service-scoped or engine
  token is refused). Pinned by the test `owner admission: an ordinary API token and an ordinary MCP
  token whose owner lacks Approval:Read read only their owner's tickets, marked admission owner`
  (`tests/unit/server/test_authz_topology_floor.cpp`).
- **The owner pending count is the fleet predicate narrowed by submitter, with no row cap**
  (confirmed 2026-12-12). The fleet count is `SELECT COUNT(*) ... WHERE status = 'pending'`
  (`approval_manager.cpp:1099`); the owner count adds `AND submitted_by = $1`
  (`approval_manager.cpp:1130`) and is reached through `own_pending_count`
  (`approval_read_admission.hpp:148-154`), which refuses an empty username before the query. Both
  are `COUNT(*)`, so an expired-but-unswept pending row is counted in both.
- **The fragments are not owner-admitted (accepted residual).** `GET /fragments/approvals` keeps the
  plain `Approval:Read` gate (`approvals_fragment_routes.cpp:94`), so the Approvals page and the
  tab refuse an owner-mode caller. The navigation badge is part of the shell navigation with no permission filter
  (`app_shell.cpp:25`, `:214`) and polls the legacy count (`app_shell.cpp:544`), which owner-admits; it stops
  polling only on a 401 or 403 (`app_shell.cpp:546`). So a caller without `Approval:Read` who has
  submitted tickets can see a badge with their own count that the page then refuses. This is
  tracked as UP-3 and is not changed here.
- **Old analytics events are stripped on read, not rewritten** (owner ruling "strip on read",
  2026-12-13). `withhold_approval_review_fields` (`analytics_event_redaction.hpp:33`) is called from
  the one decode seam `parse_event` (`analytics_event_store.cpp:89`), so it covers
  `GET /api/analytics/recent` and every sink drain. Stored rows keep the text, and copies a sink
  received before the upgrade keep it (section 4.5).
- **Username reuse: no stable-id column.** Ownership and the submitter's full tier compare the
  ticket's `submitted_by` with `Session::username`, which is the stable authorization principal
  (`include/yuzu/server/auth.hpp:205-213`: the login name for local auth, `oidc:<iss>#<sub>` for an
  OIDC session). The reasons a name is not reassigned to a different person:
  - an OIDC session's `username` is `oidc:<iss>#<sub>` (`auth.cpp:3183`) and a SAML session's is
    `saml:<entity_id>#<name_id>` (`auth.cpp:3286`), so an SSO caller is keyed per person and issuer, not
    by a SCIM `userName`;
  - a SCIM account is created with a discarded random password (`scim_routes.cpp:2598-2617`), so a
    SCIM `userName` that is re-created cannot sign in under the bare name by password, and an SSO
    sign-in does not use it as the session username (the previous point);
  - removal of an account is a soft delete (`auth_db_sql_helpers.hpp:57-69`; no `DELETE FROM
    auth.users` statement appears in `server/core/src`) and an insert under an existing name is
    refused (`auth_db.cpp:1002-1008`), so a local name keeps referring to the one account row;
  - a SCIM POST for a SCIM tombstone REVIVES that row instead of inserting a new one
    (the REVIVE branch of the SCIM user POST handler, `scim_routes.cpp:2494-2501` at the time of writing, calls `AuthManager::reactivate_user`, `auth.cpp:2750`), so if an
    IdP reuses a `userName` for a different person the revived bare-name row is the same row with a
    different human behind it. This is harmless for approvals: the row keeps its discarded
    password (the revive does not touch credentials, `scim_routes.cpp:2496-2499`, and the reset
    routes refuse a SCIM-provisioned row), so nobody can sign in under the bare name, and the
    person's SSO sessions use `oidc:` or `saml:` principals (first point). A local account is never
    adopted or revived by SCIM (a non-SCIM source answers 409, `scim_routes.cpp:2420-2431`).
  The decision is therefore to add no stable-id column to `approval_manager.approvals`.
- **Three residuals, stated plainly.** Issue #10353 tracks all three,
  with the badge and RBAC-off role-floor residuals.
  1. A SAML identity provider that sends a non-persistent NameID could reassign it. The session
     principal is built from the NameID (`auth.cpp:3286`), and the verifier never rejects a login
     on the NameID format (`saml_provider.hpp:101-112`), so a reused NameID inherits the
     earlier holder's tickets and grants. `docs/user-manual/authentication.md` already says a reused
     SAML NameID inherits the grant.
  2. Deprovisioning does not invalidate approval tickets. A search of `deprovision_revoke.cpp` and
     `scim_routes.cpp` finds no reference to the approval store, so a ticket a deprovisioned person
     submitted stays in the queue under their principal until it expires or is decided.
  3. Schedule-minted tickets are attributed to the schedule's creator: the schedule runner submits
     with `s.created_by` as the submitter (`schedule_runner.cpp:485`), so the owner view and the
     submitter's full tier follow that account, not whoever last edited the schedule.
