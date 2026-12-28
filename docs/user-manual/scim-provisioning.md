# SCIM v2 Provisioning

SCIM 2.0 (System for Cross-domain Identity Management, RFC 7643/7644) lets
an enterprise identity provider — Okta, Microsoft Entra ID, OneLogin, and
others — automatically create and disable Yuzu operator accounts as people
join, move, and leave your organization, instead of an admin managing
accounts by hand in the dashboard. This is the standard mechanism auditors
look for when assessing SOC 2 **CC6.2** (provisioning) and **CC6.8**
(termination).

> **Groups→role mapping is supported.** Push SCIM `Group` resources and
> configure `--scim-admin-group` to grant `role=admin` to members of a
> configured admin group, the same pattern [SAML](authentication.md#saml-group-to-role-mapping)
> and OIDC already support. Without that flag set, every SCIM-provisioned
> account stays the fixed, read-only `user` role — see
> [What gets provisioned](#what-gets-provisioned) and
> [Groups → role mapping](#groups--role-mapping) below.

## What SCIM does

Once enabled, your IdP's SCIM connector talks to `https://<your-server>/scim/v2`
using a bearer token you configure. From then on:

- **New hire assigned the Yuzu app in the IdP** → the IdP calls
  `POST /scim/v2/Users` → a Yuzu account is created automatically, ready to
  sign in via SSO.
- **Employee terminated / unassigned from the app in the IdP** → the IdP
  calls `PATCH`, `PUT` (or `DELETE`) → the Yuzu account is disabled, and
  the user's sessions and API tokens are revoked once the call returns a
  success. No admin has to remember to go disable the account by hand.
- **Employee later re-assigned / re-hired** → the IdP re-activates the same
  SCIM resource → the Yuzu account is restored (any stale account lockout
  is cleared). The user re-enrolls MFA on their next login — a reactivation
  never resurrects an old second factor. A returning employee whose account
  was fully deprovisioned and later re-`POST`ed by the IdP is also handled —
  see [Reprovisioning a returning employee](#reprovisioning-a-returning-employee)
  below.

## Enabling SCIM

Two flags, both required together:

| Flag | Env var | Description |
|---|---|---|
| `--scim-enable` | `YUZU_SCIM_ENABLE` | Turns on the `/scim/v2/*` endpoint surface. Default `false` — the surface does not exist at all until you opt in. |
| `--scim-token` | `YUZU_SCIM_TOKEN` | The bearer credential your IdP's SCIM connector will authenticate with. Generate a long random secret and treat it like a password (a 32+ byte random hex/base64 string is a good choice). |

**Prefer the environment variable.** A `--scim-token` value passed on the
command line is visible to any local user via `ps`/`/proc/<pid>/cmdline`;
`YUZU_SCIM_TOKEN` is not. Use the env var as the primary method:

```bash
export YUZU_SCIM_TOKEN="$(openssl rand -hex 32)"
./yuzu-server \
  --https-cert    /etc/yuzu/server.crt \
  --https-key     /etc/yuzu/server.key \
  --scim-enable
```

(`--scim-token` remains available for local/manual testing, but is not
recommended for a production invocation for the `ps`-visibility reason
above.)

**The server refuses to start** in either of these cases:

- `--scim-enable` is set but `--scim-token` is not — there is no safe way
  to expose the provisioning surface without a credential gating it.
- `--scim-enable` is set together with `--no-https` — the bearer token is a
  credential capable of creating and disabling operator accounts; it must
  never be sent in plaintext. **SCIM requires HTTPS.**

The server logs its SCIM posture once at startup so you have a record of
when provisioning was turned on (compliance evidence for CC6.2).

## Configuring your IdP's SCIM connector

Point your IdP's SCIM connector at the base URL and supply the bearer token:

- **SCIM base URL:** `https://yuzu.example.com/scim/v2`
- **Authentication:** Bearer token — enter the same value you set with
  `YUZU_SCIM_TOKEN` (or `--scim-token`).

> **Required: map `userName` to a slug, not an email address.** Yuzu account
> usernames only allow letters, numbers, `.`, `_`, and `-` — no `@`. Most
> IdPs (Okta, Entra ID) default a new SCIM app's `userName` mapping to the
> user's email address, which will cause every provisioning call to fail
> `400`. Before assigning any users, open the connector's attribute-mapping
> screen (Okta: "Provisioning" → "To App" → attribute mappings; Entra ID:
> "Provisioning" → mapping editor) and change the `userName` source
> attribute to something slug-shaped — e.g. the part of the email before
> the `@`, an employee ID, or another existing non-email directory
> attribute. Native support for an email-shaped `userName` is on the
> roadmap; until then this remapping step is required.

Consult your IdP's SCIM setup documentation for the exact steps (Okta:
"SCIM Provisioning" app integration wizard; Entra ID: "Provisioning" tab on
the Enterprise Application). Yuzu implements the standard discovery
endpoints (`ServiceProviderConfig`, `ResourceTypes`, `Schemas`) that most
connector wizards use to auto-detect capabilities — after entering the base
URL and token, use your IdP's "Test Connection" button to confirm the
handshake works before assigning any users.

Once connected, assign users/groups to the Yuzu application in your IdP as
you would for any other SCIM-provisioned app; the IdP handles the
create/update/deactivate calls automatically from that point on.

## What gets provisioned

A user created via SCIM:

- Is assigned the **`user` role** (read-only, floor privilege) by default —
  unless they are already a member of your configured
  [`--scim-admin-group`](#groups--role-mapping) at the moment of
  provisioning, in which case they are created `role=admin` directly. No
  other group or role attribute the IdP might send has any effect on role.
- Gets a **random, discarded password** — SCIM users never log in with a
  local password. They authenticate through your SSO flow (OIDC or SAML)
  the same as any other SSO user.
- Is tracked with a **provisioning source of "scim"**. This matters for
  deprovisioning safety (see below): a locally-created admin account, or
  the emergency break-glass account, can never be touched by a SCIM
  deactivate/delete call — even if the IdP or connector is compromised or
  misconfigured. A SCIM push can only ever affect accounts it created.

If you need admin access for a SCIM-provisioned person, configure
[Groups → role mapping](#groups--role-mapping) below — or, if you'd rather
keep it independent of SCIM entirely, grant it through
[OIDC group→role mapping](authentication.md#group-to-role-mapping) or
[SAML group→role mapping](authentication.md#saml-group-to-role-mapping)
instead; all three mechanisms are independent and unaffected by one another.

## Groups → role mapping

Your IdP can push SCIM `Group` resources, and Yuzu can grant `role=admin` to
any SCIM-provisioned user who is currently a member of one configured admin
group — mirroring how [SAML group→role mapping](authentication.md#saml-group-to-role-mapping)
and OIDC group→role mapping already work.

### Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/scim/v2/Groups` | Create a group (`displayName`, optional `members[]`) |
| `GET` | `/scim/v2/Groups/{id}` | Read a single group |
| `GET` | `/scim/v2/Groups` | List groups (`startIndex`/`count` pagination, optional `filter=displayName eq "..."`) |
| `PUT` | `/scim/v2/Groups/{id}` | Replace a group |
| `PATCH` | `/scim/v2/Groups/{id}` | Add/remove members (RFC 7644 §3.5.2 PatchOp on the `members` path) |
| `DELETE` | `/scim/v2/Groups/{id}` | Delete a group |

`Group` is now advertised in `/scim/v2/ResourceTypes` and `/scim/v2/Schemas`
(schema urn `urn:ietf:params:scim:schemas:core:2.0:Group`) alongside `User`.

**Group size is bounded.** Each Group create/replace/patch enforces a
bounded maximum on `members[]` — a request that would push a group past
that bound is rejected rather than silently truncated or accepted
unbounded. If your admin group is very large, split membership pushes
across multiple `PATCH` calls.

### Configuration

| Flag | Env var | Description |
|---|---|---|
| `--scim-admin-group` | `YUZU_SCIM_ADMIN_GROUP` | The `displayName` of the SCIM group whose members are granted `role=admin`. Default empty — no SCIM group grants admin, and every SCIM-provisioned user stays `role=user`. The value is whitespace-trimmed at load. |

`--scim-admin-group` mirrors `--saml-admin-group`: set it to the exact
`displayName` of the group in your IdP that should map to Yuzu admin
(case-sensitive, exact byte match — no wildcard/prefix matching, and no
leading/trailing whitespace tolerance beyond the trim above).

**Requires a restart to take effect.** `--scim-admin-group` is read once at
startup; changing it (or renaming the mapped group's `displayName` in the
IdP) requires updating the flag and restarting the server — there is no
live-reload or Settings-UI path. A restart alone does not re-evaluate any
user's membership; see [Recovery and alerting](#recovery-and-alerting)
below for how to force re-evaluation after a config fix.

### How role is resolved

Because Yuzu's role model is binary (`admin` or `user`), the mapping is a
simple parity check: a SCIM-provisioned user is `role=admin` **if and only
if** they are currently a member of the group named by `--scim-admin-group`;
otherwise they are `role=user`. Role is recomputed whenever it could have
changed — on user creation, and on any Group create, replace, patch, or
delete that could add or remove the user from the admin group. Removing a
user from the admin group demotes them back to `user` on the next
recomputation; it does not require a separate role-change call.

### Provenance guard still applies

Role changes driven by Group membership only ever touch accounts with
`provisioning_source == "scim"` — the same guard that protects deactivate/
reactivate/delete (see [What gets provisioned](#what-gets-provisioned)
above). If a Group's `members[]` list includes the SCIM `id` of a
non-SCIM account (a locally-created admin, or the `--break-glass-user`
account), that member is **never** role-changed. A compromised or
misconfigured IdP cannot use Group push to elevate, demote, or otherwise
touch a local principal.

### Manual role changes to a SCIM account are not durable

For a SCIM-provisioned account, IdP group membership — not a manual
dashboard edit — is the authoritative, durable source of truth for role.
If you (or another admin) manually change a SCIM-provisioned user's role
from the dashboard, that change is **reverted back to the group-derived
role the next time something recomputes that user's membership** — a
Group `POST`/`PUT`/`PATCH`/`DELETE` that touches this user, or the user
being reprovisioned (a `POST` reviving a deactivated account). It is
**not** reverted by a plain deactivate/delete attempt (the deprovision
guard blocks those against a non-`user` account before any recompute runs
— see [Deprovisioning order matters for group-granted admins](#deprovisioning-order-matters-for-group-granted-admins)
below), and it is **not** reverted by a server restart or by changing
`--scim-admin-group` itself — both require a subsequent Group mutation to
actually re-evaluate membership.

**One residual case:** if you manually promote a SCIM-provisioned user to
`admin` and that user is not a member of *any* SCIM group, there is no
membership-recompute event that will ever touch them, so the manual
promotion is neither reverted nor is the account SCIM-deprovisionable
(the deprovision guard still blocks it) — an operator must demote it by
hand. This is a pre-existing residual carried over from the Users slice,
not new in Groups → role mapping.

### Deprovisioning order matters for group-granted admins

The SCIM deprovision role-guard refuses to delete or deactivate an account
whose role is not `user` (it returns `404`, not a `403` that would confirm
the account exists). This means **a user who is `admin` via group
membership cannot be SCIM-deprovisioned until the IdP first removes them
from the admin group** — which demotes them back to `user`, at which point
the next deactivate/delete call succeeds normally. The one exception: if that
user is the last protected administrator, the demotion is refused instead, the
role stays `admin` and the `404` persists until another active local administrator
account (`role` `admin`) exists AND the user's role is demoted by hand, signed in as
that other administrator (`POST /api/settings/users/{username}/role` with `{"role":"user"}`;
the Settings table has no role button (the Access → Users and roles page has one), and "If the guard refuses an action you intend"
in [`rbac.md`](rbac.md) lists the steps, including step-up and the break-glass exit), or by a later change
that names the user, for example through another group they belong to; a
re-send of the same Group change cannot do it, because the member has already
left the group (see "The fleet's last administrator is protected" and "Group role recompute:
when it is incomplete" under
[Deprovisioning and termination](#deprovisioning-and-termination)).

In practice this is not extra work: standard Okta/Entra offboarding already
removes a departing employee from all their groups (including any admin
group) as part of unassigning the app, before or as part of deactivating
the user. As long as your offboarding flow follows that normal order —
remove from groups, then deactivate/delete — deprovisioning a group-granted
admin behaves exactly like deprovisioning any other SCIM user.

### Recovery and alerting

Deploy these alert rules alongside SCIM Groups → role mapping:

- **`yuzu_scim_role_change_failures_total > 0`** — a role change was decided
  but did not complete: the guarded write failed (the role may not have
  changed), or the role did change but its durable session wipe failed.
  Investigate immediately; the account may be running with a role or a
  session that does not match its IdP group membership until fixed.
- **A spike in `rate(yuzu_scim_role_changes_total[5m])`** — a sudden burst
  of role changes is the signature of an IdP-side misconfiguration or
  accidental mass group edit (e.g. someone attached the wrong group to the
  Yuzu app, or bulk-edited the admin group's membership), not routine
  churn. Alert on a rate threshold well above your organization's normal
  onboarding/offboarding cadence.
- **`yuzu_scim_group_recompute_skipped_total{cause}` > 0**: a Group request
  did not apply (or could not determine) every member's role: `promotion`
  (skipped after a failed guarded write) or `undetermined` (a read failed).
  Find the members in the `scim.group.recompute_incomplete` audit row for the
  Group (first 20 named; the count is exact) and repair them by hand; see
  "Known limits of the Group role recompute" below and the Troubleshooting
  entry "A Group change was reported incomplete". A failed demotion is counted
  on `yuzu_scim_role_change_failures_total`, and a refused one on
  `yuzu_server_rbac_last_admin_guard_refused_total{transport="scim"}` (the
  last-Administrator refusal counter). No alert rule ships for this counter
  or for `yuzu_scim_compensation_failed_total` yet; both are tracked in
  #5673.
- **`yuzu_scim_audit_write_failures_total`** — the existing CC6.8
  evidence-integrity alert; it also covers a lost audit row for a group
  create/update/delete or role-change event (the SCIM call and the role
  change themselves still succeeded — only the evidence row is missing). It can
  also fire for a failure row written for a `503` that changed nothing (see
  "Evidence limits" under "During a database outage").

**Remediation for a misconfigured `--scim-admin-group`:** fix the flag
value and restart the server (see [Configuration](#configuration) above —
this flag is not live-reloadable). **A restart alone does not fix already
wrong roles** — it only changes which group name new recomputes will
check against; any user whose role drifted under the old value stays
drifted until a recompute actually runs for them. To force re-evaluation
of every member's role after correcting the flag, re-`PATCH` the affected
group(s) (even a no-op add/remove of an already-current member triggers
`recompute_scim_user_role` for every affected user) rather than waiting for
the IdP's next natural sync.

### Example: Okta/Entra Group push

Creating the admin group and adding a member:

```http
POST /scim/v2/Groups
Authorization: Bearer <scim-token>
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
  "displayName": "yuzu-admins",
  "members": [
    { "value": "<scim-user-id>" }
  ]
}
```

Adding a member to an existing group via `PATCH` (the form most IdP
connectors issue when a user is later assigned to the group):

```http
PATCH /scim/v2/Groups/{id}
Authorization: Bearer <scim-token>
Content-Type: application/scim+json

{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {
      "op": "add",
      "path": "members",
      "value": [{ "value": "<scim-user-id>" }]
    }
  ]
}
```

Removing a member (e.g. as part of offboarding, before deactivating the
user) uses the same `PATCH` shape with `"op": "remove"`. Set
`--scim-admin-group` to `yuzu-admins` (or whatever `displayName` you chose)
for this group's membership to grant `role=admin`.

## Deprovisioning and termination

When your IdP deactivates or removes a user's app assignment, it sends a
`PATCH` or `PUT` (setting `active: false`) or a `DELETE`. Any of the three
has the same effect:

- The Yuzu account is disabled when the call returns a success (`2xx`).
- Any session the user currently holds is revoked — they are logged out,
  not just blocked from a future login. Other server replicas see the revoke
  within about a second (up to 30 seconds during a PostgreSQL brownout).
- The action is recorded in the audit log (`scim.user.deactivated` /
  `scim.user.deleted`), giving you a timestamped record for termination
  evidence (CC6.8).
- After the deprovision has committed, the user's saved `/crypto` dashboard
  layout is erased (it is keyed by their username, and by any linked
  `oidc:`/`saml:` identity). This is best-effort and never changes the SCIM
  answer: a failure is counted and alerted (`YuzuCryptoLayoutEraseFailed`),
  and the remedy is in
  [Crypto: Deprovision erasure](crypto.md#deprovision-erasure).
- **Open event streams close on their own, within a bound.** A `GET /events`,
  `GET /api/v1/events` or `GET /sse/executions/{id}` stream that was already open is rechecked while
  it is held. When its credential has been revoked it ends with a `stream-closed` event
  (`reason=credential_revoked`). A service-scoped token's stream also closes when the
  account that created it stops being active. The bound is stated once, in "SSE stream revalidation and lifetime"
  in [`docs/executions-history-ladder.md`](../executions-history-ladder.md); no restart is needed
  unless the database was unreachable around the deprovision, when a recheck may be parked and the
  stream can stay open for about 150 seconds or longer: then restart or drain the replica that holds it.
  The MCP stream is rechecked on its own pump. A credential the deprovision does not revoke (the
  carve-outs and residuals described in this guide) keeps its stream open and able to reconnect,
  except a service-scoped token, whose stream closes once its creating account is inactive.
  To check a deprovision:
  1. Confirm the SCIM call answered `2xx`.
  2. Verify that the user's reconnect is refused (`401`). If they had one of these three streams
     open, the audit log should show an `api.v1.events.close`, `execution.live_close` or
     `events.stream.close` row naming them. That row is best-effort, so its absence is not proof
     either way. `yuzu_server_sse_stream_closes_total` and the held-open gauge carry no user
     identity.

> **API/MCP tokens ARE now revoked on deprovision — including federated
> (SSO) tokens, if the user is linked.** SCIM deprovisioning (and the
> dashboard's manual delete) revokes the user's **sessions and their API/MCP
> tokens**, both for the SCIM slug itself and for any OIDC identity linked
> to it (see [SCIM ↔ OIDC identity linkage](#scim--oidc-identity-linkage-federated-token-revocation)
> below for how the link forms and what to configure), as well as any
> **SAML** session linked to it (SAML has no separate token-mint path; any
> token minted under a SAML principal is revoked with that principal — see
> [SCIM ↔ SAML identity linkage](#scim--saml-identity-linkage-federated-session-revocation)
> below). Revocation is durable
> within roughly **60 seconds** of the deprovision reaching Yuzu — a
> concurrently in-flight request can still see a token as valid for that
> brief window (the `ApiTokenStore` in-memory validate cache), but the
> revoke itself has already committed. This closes the former gap tracked as
> [#2022](https://github.com/Tr3kkR/Yuzu/issues/2022). **Two things this does
> NOT cover:** (1) a SCIM slug that was elevated to admin *outside* SCIM —
> its linked federated identity's tokens are deliberately NOT
> auto-revoked; a human must terminate them manually (see D1 below); (2) an
> IdP whose SCIM `externalId` shares no value with any OIDC claim Yuzu
> validates — there is no join key to link on, so nothing federated can be
> revoked by SCIM for that population (see D2 below).

Deprovision is **credentials-first**: tokens and sessions are revoked for
the slug and every linked identity *before* the account is marked inactive
or deleted, and if any token revoke **or any session delete** does not durably persist,
the whole deprovision call fails with a **`500`** rather than reporting
success — this is behavior your IdP connector's retry/alerting should account
for: a `500` on a `PATCH`/`PUT` `active:false` or a `DELETE` means the
underlying store had a transient problem persisting the revoke, and the IdP
should retry the call rather than treat it as a permanent rejection. The
account stays active and the SCIM resource and identity links are untouched by
that `500`, but credentials whose revoke did persist stay revoked (a sessions-only
failure leaves the API tokens already revoked, and in a call that covers
several linked identities the other identities' sessions stay deleted), so the
retry completes the deprovision. The body names the failed step:
`failed to revoke API tokens for one or more linked identities`,
`failed to revoke sessions for one or more linked identities` or
`failed to revoke API tokens and sessions for one or more linked identities`.
The audit row (`scim.user.deactivated` / `scim.user.deleted`) is `partial`
with `api_tokens_db_error=true` and/or `sessions_db_error=true`. This does
**not** apply to `POST /Users` with `active:false` (a user staged as
deactivated): its token step still fails closed with `500`, but the account
was already created, so the IdP's retry meets `409`; reconcile with a
`GET` and a `PATCH` `active:false`. When the principal set is only the local username, its session step
is covered by the account removal that follows, and a failed delete there is
noted in the audit detail as `sessions_db_error=true session_leg_backstopped=true`
(on the `scim.user.provisioned` `success` row, or on its `failure` row
`account deactivated; durable session wipe failed`, but not on the row for a refused API-token revoke);
if the set has any additional linked `oidc:` or `saml:` principal, the session
step is gated like the other calls. While the session store is degraded a
deprovision cannot complete; there is no override. Wait for PostgreSQL to
recover (the `YuzuSessionStoreDegraded` alert needs the session-store degrade
counter to rise for a full 10 minutes, so a short outage may never fire it;
search the audit log for `partial` rows), then retry.

A second sweep runs once the account is removed and the SCIM resource is
deactivated (see "The ~60 second window"). It looks up the linked
identities again by SCIM id and sweeps the union of the set found before the
removal and the fresh set, so an identity that a first-ever SSO login linked
inside the window is swept too. If that sweep does not persist (including when
the second lookup of the linked identities fails), the call answers `500` (`account deactivated; failed to revoke <API
tokens | sessions | API tokens and sessions> minted during the deprovision`)
and the audit row is `partial` with `post_removal_sweep_not_persisted=true`. The
account is already down. Retrying converges for a `PATCH` or `PUT` `active:false`
and for a `DELETE`: each runs the sweep again and answers success only once it
persists. A `DELETE` of an active user writes the SCIM resource inactive before its
second sweep and before it removes the mapping, so after a `500` `partial`, or a
`500` `failed to remove the SCIM resource mapping` (the mapping delete failing
after the account is removed; audit detail `account_removed=true mapping_delete_failed=true`
followed by the revoke summary, including the second sweep's counters), its retry finds an
inactive resource, runs the sweep again and then removes the mapping. If the mirror write itself
fails, the `DELETE` re-reads the mapping. When the mirror reads inactive after all (the write
committed and only its acknowledgement was lost) it keeps the mapping and goes on to the second
sweep, so a `500` `partial` there converges on retry. When the mapping is gone (a duplicate `DELETE`
finished first) it goes on to the second sweep and answers `204`. Otherwise it removes the mapping
itself, but only while the resource's version is unchanged since the request read it (one statement),
runs the second sweep and answers `204` when that persists; that `204` success row carries
the detail prefix `mirror_write_failed=true mapping_removed_instead=true`, and the server logs it at
error level. A resource whose version moved (the write committed with its acknowledgement lost, then a
concurrent `PUT`/`PATCH` `active:true` landed) keeps its mapping and the call answers `409` while it
reads active. The `204` after the lost-acknowledgement path carries no marker, only a warning in the
server log. The mapping delete that ends every other `DELETE` is conditional on the mirror reading
inactive (one statement), so a concurrent `PUT`/`PATCH` `active:true` that lands after the last
check cannot remove a live mapping: the delete then matches nothing, a re-read finds the resource
active and the call answers `409` (`resource was reactivated during the delete`; audit
`scim.user.deleted` `failure`, detail `reactivated_during_delete=true` followed by the revoke
detail; no erasure runs). When that re-read itself fails the call answers `500`
`failed to remove the SCIM resource mapping` (audit `failure`, detail `mirror_reread_failed=true`
followed by the revoke detail; no erasure runs from this request, and the retry answers `404`
when the row is gone). When the re-read finds the resource present and inactive again (a
reactivation and a second deactivation interleaved around the delete), nothing was removed: the call
answers the same `500` with the detail `account_removed=true mapping_delete_raced=true` followed by the
revoke summary, the server logs a warning, no erasure runs from this request, and the retry converges
through the already-inactive branch. A lock-timeout
failure of the account removal itself (`503`, nothing committed) also converges on retry of a
`PATCH`, `PUT` or `DELETE`; a `POST /Users` with `active:false` retry answers `409`
because the account exists. Six shapes do not converge on retry. (1) A `POST /Users` with
`active:false` retry answers `409` because the user exists. A failure after the account is removed
that stops the call before the second sweep is the next four, and runs no second sweep at all:
(2) a lost commit acknowledgement of the account removal (`503`; the account state may be
indeterminate); (3) the mirror write answering `500` `failed to persist the deactivated state` on a
`PATCH`/`PUT` `active:false` or a `POST /Users` with `active:false` (the mirror still reads active
and the issuance gate reads the mirror, so no sweep can safely follow); (4) a failed durable
session wipe (`500` `failed to deactivate the underlying account`); (5) a `DELETE` of an active
user whose mirror write failed and whose mapping re-read or removal failed too (the same `500`
`failed to persist the deactivated state`). (6) A `DELETE` of an active user whose mirror write failed,
whose mapping was removed (or already gone) and whose second sweep then did not persist (`500`
`partial`, audit detail `account deactivated; post_removal_sweep_not_persisted=true;
mapping_removed=true; ...`: the sweep ran and failed). The retry status tells the two `partial`
cases apart: `404` with `mapping_removed=true`, a converging `204` without it (the mapping stayed
and the mirror reads inactive). In (6) the resource row is gone, so a `scim_resources` lookup by the
audit `target_id` returns nothing: take the username from the server error log line for the failed
sweep (it names the `scim_id` and the username key token) or from the identity provider. The retry of (2) to (6) answers `404` for the removed account (`resource not found` once
the mapping is gone) on a `PATCH`/`PUT`/`DELETE`, and `409` on a `POST /Users` with `active:false`. A process kill between the writes leaves the same states and
writes no audit row. In
any case that does not converge, an administrator deletes each leftover token by id
with `DELETE /api/v1/tokens/{token_id}` (ids are listed on the dashboard
Settings API-tokens list). That route needs an administrator or an elevated
session and is behind the MFA step-up, which does not challenge an API-token
session, so an administrator API token is the simplest way to run the remedy; a
local cookie session needs a fresh proof only if its account has an enrolled
factor, an OIDC cookie session needs the identity provider's `amr` proof, and a
SAML cookie session is refused. A step-up window of 0 or less (`--mfa-step-up-window-secs`) turns the gate off. If the `500` names sessions, end them with
`DELETE /api/v1/sessions?username=<principal>` (permission
`UserManagement:Write`, behind the same step-up; the principal may be the
local user name or an `oidc:` or `saml:` principal id). The only operator route
that revokes a human user's tokens in one step is the dashboard Settings user
delete (`DELETE /api/settings/users/{username}`), which revokes the user name
and its linked identities and then removes the account; no API route revokes
a human user's tokens without removing the account (the engine-principal delete
revokes an engine identity's credentials and ends that identity; it is not a user
route).

A retry of a `PATCH` or `PUT` `active:false`, or a `DELETE` of an
already-deactivated user, also reads the linked identities first. If that read
fails, the retry answers `500` (`failed to resolve linked identities`) with a
`failure` audit row, exactly like the first revoke: an unreadable link
population is never treated as "no links". Retry again after the store
recovers and the sweep, then the erasure, converge.

This case answers `500`, not `503` with `Retry-After` (tracked separately), so
configure the connector to retry a `500`. Some identity providers pause or
quarantine the provisioning app after repeated 5xx responses (Microsoft Entra
does); after the store recovers, confirm the provisioning job is running and
re-trigger a sync. If the post-deactivation session wipe itself fails, the
account is deactivated and a session whose local account is inactive is rejected
at validation (about one second after the deactivation commits on a healthy
generation poll, at most about 30 seconds while a replica's poll fails); the
surviving row is removed when the account is reactivated or you end it with
`DELETE /api/v1/sessions?username=<name>`. Sessions of an OIDC or SAML sign-in
are ended by the linked-identity revoke of the deprovision, not by this check,
and API tokens are unchanged.

**SCIM will not deactivate an account that is currently `role=admin`,**
whether that admin role came from a dashboard promotion or from
[Groups → role mapping](#groups--role-mapping) — that account drops out of
SCIM's reach until it is back to `role=user`, and an IdP-side deactivate/
delete call against it is refused in the meantime. This is a
**demote-before-delete ordering gate**, not a guarantee that a manual
promotion is permanently protected: SCIM simply must never be able to
deprovision a non-`user` account without an explicit, auditable demotion
happening first. For a group-granted admin, see
[Deprovisioning order matters for group-granted admins](#deprovisioning-order-matters-for-group-granted-admins)
above for the expected offboarding order; for a manually-promoted account,
see [Manual role changes to a SCIM account are not durable](#manual-role-changes-to-a-scim-account-are-not-durable)
above — a manual promotion is not otherwise durable, but demotion is still
a required, explicit step before SCIM can deprovision the account.

**The fleet's last administrator is protected: a `409`.** When RBAC enforcement
is on, a deprovision (or a `POST` with `active:false`) of the account that
holds the fleet's only `Administrator` grant is refused with **`409`** and
`scimType: "mutability"`, audited as `scim.user.last_administrator_refused` and
counted on `yuzu_server_rbac_last_admin_guard_refused_total{transport="scim"}`.
(`role=admin` accounts never get this far; they are the `404` above.) Yuzu
checks first, before revoking anything, and answers `409` with nothing changed.
If that early check passed and the guard refuses afterwards, the response says
the account's linked credentials (API tokens and sessions, including linked
OIDC/SAML identities) were **revoked before the refusal** and that the account
**remains active**, because revocation comes first (see above). Two things for
your connector: a `409` does not prove an IdP will stop retrying, so expect the
same request again on the next sync (every attempt is audited and counted and
raises a critical analytics event; the server log line is limited to one
warning per username per minute); and resolving it is an operator action, not
an IdP one: grant the `Administrator` role to another active local account first (a principal with no active `auth.users` row, or an inactive one, is not counted). Do this before the identity provider removes the member: once the refusal has fired, only direct SQL can add it for anyone but the member (see [`rbac.md`](rbac.md), "If the guard refuses an action you intend"). Until then
the person the IdP terminated is still active here: after an early refusal
their API tokens and sessions are live as well, and after a late one the
account remains active in Yuzu, so any credential the IdP still accepts for it
works; revoke them by hand if that matters. If the
guarded write times out or the store is unavailable the answer is **`503`** with
`Retry-After: 2` (header only; the body is the plain SCIM error, with no
`retry_after_ms` member) and a detail saying the account state may be
indeterminate. The linked credentials were already revoked. A retry finishes the
job only when the cause was a lock timeout and nothing committed (`PATCH`, `PUT`,
`DELETE`); it does not converge after a lost commit acknowledgement (the retry
meets the `404` role guard on the now-deactivated account), and not for a `POST`
with `active:false` (the account stays active and mapped, and the retry gets the
`userName` `409`). A `500` after a failed session wipe means the account IS
deactivated, and a retry of that request is not promised to repeat the wipe
([#5214](https://github.com/Tr3kkR/Yuzu/issues/5214)). When a Group change would demote the last active
local admin account, the Group request still succeeds, the account keeps its
role, the refusal is audited the same way and raises a critical analytics
event (the IdP removed the person from the admin group and they keep admin: an
operator has to act). The audit action `scim.user.last_administrator_refused`
and the counter are the signals that always fire; the critical analytics event
is a no-op under `--no-analytics`. A late refusal is audited with `result=partial` (the
credentials were revoked); an early refusal and a refused demotion are
`denied`.

**Group role recompute: when it is incomplete.** After a Group create, replace,
patch or delete commits, Yuzu recomputes the role of each affected member, the
members the request REMOVES first. Every **demotion** is attempted (skipping one
would leave an IdP-removed administrator holding the role). After the first
failed guarded write (a lock wait that expired, an unavailable store) the
remaining **promotions** are skipped. A member whose read failed (its SCIM
resource, provisioning source, group memberships or current role) is
**undetermined**: its role is left untouched and it is recorded. Nothing is
dropped silently:

- a refused demotion (the last-Administrator guard) writes the
  `scim.user.last_administrator_refused` row and counter and a critical analytics
  event;
- a failed demotion writes a `scim.user.role_changed` failure row (with
  `role_applied=unknown` when the write may have committed and its outcome is
  not known), increments `yuzu_scim_role_change_failures_total`, raises the
  critical analytics event `scim.user.role_demotion_incomplete` and a critical
  log line saying the IdP-removed administrator retains or may retain the role:
  verify the account's role (demote it if it is still `admin`) and revoke its
  sessions by hand. A failed promotion also counts in `failed=` (it has no
  critical event);
- when anything was refused, failed, undetermined or skipped, ONE
  `scim.group.recompute_incomplete` audit row (`result=partial`) records the
  count per class and up to 20 usernames (or `scim_id:<id>`) per class (first 20
  named; the count is exact), and
  `yuzu_scim_group_recompute_skipped_total{cause="promotion"|"undetermined"}`
  counts the skipped promotions and the undetermined members;
- the Group `created`/`updated`/`deleted` success row says `recompute=complete`
  only when every member was recomputed as intended, otherwise
  `recompute=incomplete`. The Group request keeps its status (its membership
  write committed) and the member may keep the role.

To replace the ONLY administrator through the admin group, add the new
administrator in one Group change and remove the old one in a second. A single
change that does both demotes the old administrator first (removed members are
recomputed first): the guard refuses, because the new administrator is not yet an
administrator and no other exists. The old administrator keeps the role, the new
one is promoted afterwards, the request says `recompute=incomplete`, and the old
administrator has to be demoted by hand (see the remedy below).

**When the user store cannot answer a deactivation (#4068).** A `PUT` or `PATCH` with
`active:false` for a resource whose Yuzu mirror already reads inactive does not trust the
mirror: it checks the real account first, because a failed earlier deprovision can leave the
mirror inactive while the account is still live. If the user store cannot answer that check,
Yuzu now refuses with `503` and `Retry-After: 2` (audit `scim.user.deactivated`, result
`failure`, detail `store_unavailable: verifying account state`) instead of reporting the
deprovision complete. Nothing is changed, and a retry once the store answers repairs the account.
Configure your IdP to retry `5xx` responses.

**When the user store cannot answer the provenance or role check (#6836).** Before Yuzu
deactivates, deletes, reactivates or updates a SCIM resource, it re-reads the account's
provisioning source. It also re-reads the account's role while the account is still active: before a deactivation, before a `DELETE` of an active resource, and before the `externalId` write of a `PUT` or `PATCH` whose resource is active at that point (including straight after a reactivation), and straight after a `POST` revive's reactivation. A `PUT` always reaches that write; a `PATCH` only when its body carries `externalId`.
A `DELETE` of an already-inactive mirror and a `PUT`/`PATCH` reactivation itself run the provenance check
only. If the user store cannot answer either read (a connection that cannot
be leased, or a failed query), Yuzu answers `503` with `Retry-After: 2` and the detail
"temporarily unable to verify the account's provenance|role (authorization store unavailable);
retry", instead of `404`. The audit row is the request's own action (`scim.user.deactivated`
for a `PATCH`/`PUT` with `active:false`, `scim.user.deleted` for a `DELETE`,
`scim.user.reactivated` for `active:true`, or `scim.user.updated` for the check before the
`externalId` write of a `PUT` or `PATCH`, including after an `active` change) with result `failure` and detail
`store_unavailable: provenance check` or `store_unavailable: role check`. A `POST` that
revives a removed account re-reads only the role, after the reactivation; if that read meets the
outage, Yuzu undoes the reactivation (the account stays down, the same guarded undo as a role
refusal), answers `503` with `Retry-After: 2`, and audits `scim.user.provisioned` /
`failure` with detail `store_unavailable: revive role check`. The IdP's retry of the `POST`
converges once the store answers. Because the undo needs the same store as the failed role read, during a real outage the undo is likely to fail too: the answer is then `500`, not `503`, with a `scim.user.compensation_failed` audit row, a `yuzu_scim_compensation_failed_total` increment and a critical analytics event, and the account may be left active at the role the pre-check read (or in an indeterminate state) with no SCIM mapping created. An IdP retry revives it idempotently once the store answers; an operator should check the account (see [`rbac.md`](rbac.md) and the `scim.user.compensation_failed` audit row). The `500` audit detail is `store_unavailable: revive role check; undo did not complete; see scim.user.compensation_failed`.

A `POST` whose pre-check cannot read whether an account is active (the refusal of an elevated tombstone, and the `externalId` holder check of a revive) answers `503` with `Retry-After: 2`, audits `scim.user.provisioned` / `failure` with detail `store_unavailable: account state check`, and counts `guard="role"`. Nothing is undone, swept or revoked, and no denial is written, so the retry meets the account state that could not be read. A `404` or `409` would end the IdP's retries while a credential minted in the undo window is still live.

When the undo completes (a role refusal or this role-read fault), Yuzu sweeps the credentials of the account that is down, because a session cached on another replica can mint an API token between the revoke and the undo, and a human API token authenticates without an active-account check. The `404` or `503` audit detail then carries `post_undo_tokens_revoked=<n> post_undo_sessions_revoked=<n>` when the sweep found anything. If the sweep does not persist the answer is `500` (`account is deactivated; failed to revoke ... of the account`) and the audit row is `scim.user.provisioned` `partial` with detail `account deactivated; post_undo_sweep_not_persisted=true`; the refusal itself is still audited and counted. The retry of a role refusal meets the elevated tombstone at the pre-check, which answers `404` and runs the sweep again when the account is inactive; an active elevated account is never swept, and an account state that cannot be read answers `503` with `Retry-After: 2` (audit `scim.user.provisioned` `failure`, detail `store_unavailable: account state check`) rather than a `404` the IdP would not retry.

The guard that fails makes no change. A `PUT`, or a `PATCH` that sets `externalId` together with
a change to `active`, applies the `active` change first and then re-checks provenance (and, after a reactivation, the role). If that
re-check meets the outage, the `503` is returned for a request whose activation change was
already applied. The audit shows a `success` row for the activation followed by a
`scim.user.updated` `failure`. The IdP's retry finds the account already in the requested state
and completes.

For a deactivate, delete, reactivate, update or a `POST` that revives a removed account, a store fault is not a denial.
`yuzu_scim_provenance_denied_total` does not move and the
`scim.user.deprovision_role_refused_with_link` escalation does not fire, because nothing was
refused. The `POST` create's provisioning-source read answers the `503` (counted on `guard="provenance"`); its duplicate/race reads are tracked in #6837; the tombstone-role `500` in the revive pre-check (`POST` revive and `PATCH`/`PUT` `active:true`; the grant-read fault in the same pre-check already answers `503`) and the `500` when the reactivation's own post-commit re-read fails (`failed to revive the underlying account`, no undo) are not covered by this change either (same defect class as #6837, which does not list them). Each fault instead counts on
`yuzu_scim_guard_store_unavailable_total{guard="provenance"|"role"}`, and the
`YuzuScimGuardStoreUnavailable` alert (warning) fires on any increase over an hour. This alert
is distinct from `YuzuScimProvenanceDenied`, which no longer fires for outages. A real refusal
(the account was not created by SCIM, or its role is not `user`) is unchanged: `404`
`provenance_denied`. `yuzu_auth_get_user_role_store_error_total` does not move for these
faults; it counts only the mirror-inactive (#4068) check above.

If the `503` persists, check `/readyz` and the `yuzu_pg_*` metrics, look in the server log for
the `ERROR` lines `ScimRoutes: provenance check`, `ScimRoutes: deprovision role check`, `ScimRoutes: revive role check`, `ScimRoutes: elevated-tombstone refusal` and `ScimRoutes: externalId refusal`, and
confirm in your IdP's provisioning log that it retried. Whether your IdP retries a `503`, and
how many failures it tolerates before it pauses or quarantines provisioning, is that vendor's
behaviour; the Okta, Entra and OneLogin pages cited there do not describe it (see
[What the IdP vendors document](#what-the-idp-vendors-document)). Configure your IdP to retry
`5xx` responses. The bearer-token check and the User and Group lookups answer the same retryable
`503` for a store fault (#6835); see [SCIM failure-mode matrix](#scim-failure-mode-matrix).

*What this does not cover.* These changes narrow two gaps and do not make deprovisioning
outage-proof:

- A full database outage no longer answers `401` at bearer-token validation (#6835): it is the
  same retryable `503` (see [SCIM failure-mode matrix](#scim-failure-mode-matrix)). The deprovisioning
  request is not carried out until the IdP retries after the outage.
- Unfiltered `GET /Users` and `GET /Groups` are not covered: `list()` and `count()` fail open
  (#2481), so during a store fault an unfiltered list can answer an empty `200` while a filtered
  one answers `503`. Do not treat an empty list as authoritative during an outage.
- Yuzu runs no reconciliation sweep. If your IdP stops retrying, an account that was never
  deactivated stays active until an operator acts. To find such accounts, list SCIM resources
  that read inactive and whose account is still active
  (`scim_store.scim_resources` with `active = false`, joined on `username` to `auth.users`
  with `is_active = TRUE`), then re-send `active:false` from the IdP or deactivate the user in
  Settings → Users. The `store_unavailable` audit rows are the evidence trail, with two
  counters: `yuzu_auth_get_user_role_store_error_total` for the mirror-inactive (#4068) check
  and `yuzu_scim_guard_store_unavailable_total` for the provenance and role checks (#6836) and
  the bearer and lookup checks (#6835).
  A mutating request's row is best effort: the audit row is itself written to the database that
  is down, so it can be missing for the outage window (the server log still carries an `ERROR`
  line).
- The `POST` create's provisioning-source read answers the `503` (counted on
  `guard="provenance"`); its duplicate/race reads are tracked in #6837. That includes the concurrent-create re-read (`get_by_username` after
  a failed create) and `find_by_external_id`: a fault there falls through to the later `500`,
  not a `503`. So do the post-mutation re-fetches (`500`), and so do the tombstone-role `500` in the revive pre-check (`POST` revive
  and `PATCH`/`PUT` `active:true`; the grant-read fault in the same pre-check already answers
  `503`) and the `500` when the reactivation's own post-commit re-read fails (no undo): the same
  defect class as #6837, which does not list them.
- The #5214 state (the account is already deactivated but the SCIM mirror still reads active,
  after a failed mirror write) still answers `404` plus the ADR-2001 D1 escalation on every IdP
  retry once the store is healthy; the new `503` does not change that (#5214, #5673).
- `DELETE` of a resource whose mirror is already inactive does not run the account-state check
  described under #4068 above (it does run the provenance check).

These gaps are tracked in #6837 and #6838 (list pagination in #2481).

**Known limits of the Group role recompute.** These are real gaps, tracked in
#5673. Until then they are documented rather than engineered
around:

1. Group mutations are serialized within one server process. When more than one
   server replica runs, send SCIM provisioning traffic to a single replica.
   `POST /Groups` does not take the per-process Group lock (`PUT`, `PATCH` and
   `DELETE` do).
2. There is no reconcile, and a re-send does not reach a member who has already
   left the group. A failed or refused write IS reported: the group's success
   row says `recompute=incomplete` and a `scim.group.recompute_incomplete`
   summary row names the members. But re-sending the same `PUT` or `PATCH`
   recomputes only the old and the current members of the group at that moment,
   so it re-derives skipped promotions and undetermined members still in the
   group and can never re-derive a member who has left it. A retried `DELETE`
   never reaches the recompute (the group is gone: `404`, or an idempotent
   `204`), and an IdP's next sync sends no change for a member who is already
   out. For a **refused**, **failed** or **undetermined** demotion of a member
   who has left the group, demote the member by hand with
   `POST /api/settings/users/{username}/role` with `{"role":"user"}` (the Settings table has no role button; **Access → Users and roles → Change role** does the same thing. Make the call while signed in as an administrator other than that account, because a self-target answers `403` `self_role_change_blocked`. It needs a cookie session (an account with MFA enrolled also needs a fresh step-up: a proof older than `--mfa-step-up-window-secs`, default 300 s, answers `401` with `meta.mfa_step_up_required`, and a fresh password plus TOTP login counts; an account with no MFA enrolled is not challenged under the default `--mfa-enforcement=optional`; a SAML session gets `403`) or an administrator API token (`Authorization: Bearer` or `X-Yuzu-Token`), which is never challenged for step-up; see [Changing a User's Role](server-admin.md#changing-a-users-role)). For a refused one, a second active local
   administrator account has to exist first and the call has to be made as that
   second administrator; see [`rbac.md`](rbac.md), "If the guard refuses an
   action you intend", for the steps and for the break-glass exit when no
   administrator session can pass step-up (promote and arm the break-glass
   account first, and revert it afterwards). A later
   change that names the user through another group they belong to also
   re-derives their role. A skipped **promotion** is the exception: a re-send
   of a `PUT` or `PATCH` retries it while the member is in the group, but a
   `DELETE` never can.

   *Crash breadcrumb.* Once a `PUT`, `PATCH` or `DELETE` has committed the
   membership change and either removed at least one member or renamed the
   group so that the admin-group match flips (the rename changes the role of
   every current member), the server writes ONE log line at WARN level before
   the first role change and flushes the log right after it: `SCIM: Group
   scim_id=<id> membership change committed; role recompute starting for <N>
   removed member(s): <ids>[,+M more]`. When the rename flips the match the line
   ends `; the group rename changes the admin-group match and <K> current
   member(s) will be recomputed` (and the removed-members part is absent if
   nobody was removed). WARN is written at the default log level and at
   `--log-level warn`; it is not written at `error` or `off`. It names the first
   20 removed members by SCIM ID (not by username: the line performs no store
   read, so it cannot be delayed by a degraded store; resolve an ID with
   `GET /scim/v2/Users/<id>`) and `<N>` is the exact count. It is not written by
   `POST`, or by a change that removed nobody and did not flip the match of a
   group that still has members (an add-only change writes none, and neither
   does a flipping rename of an empty group; a re-send recovers it). It is also written on
   the idempotent already-gone path of a `DELETE`, which is reachable only
   through a cross-process race. Without `--log-file` the line goes to stdout
   (with `--log-file`, to stderr and the file); journald and container logs
   capture both, and only the null-logger fallback writes to stderr directly. The flush precedes the recompute, so the line survives a `SIGKILL`
   once written to the sink in use (a file sink may still hold a copy that was
   not yet written; the copy the console stream already took is not lost), but not power
   loss or a kernel panic (there is no fsync). If writing it fails, the failure
   never blocks the recompute. Where a crash stopped the request, read the
   signature:

   | Crash point | What remains |
   |---|---|
   | Before the membership commit | Nothing changed. |
   | After the commit, before the breadcrumb line | No record of the removed members. |
   | Mid-recompute | The breadcrumb, only when members were removed or the rename flips the match (an add-only change writes none; a re-send recovers), and the per-member rows written so far; no summary row and no `recompute=` marker, and no Group success row. |
   | After the recompute, before the Group success row | The breadcrumb (when one applies), the per-member rows and any summary row; roles are as the recompute left them (read the summary row); the Group success row is missing. |

   The first two rows are indistinguishable by signature (a crash before the
   commit, and a commit whose acknowledgement was lost, both leave nothing). The
   last row's signature is also what a failed final read of the group looks like
   when it follows the recompute: a `PUT` then writes a failure row with an
   empty detail and answers `500`, and a `PATCH` writes no row.

   Per-member rows written before a crash persist. After any unclean restart,
   compare the IdP's admin-group membership with the Yuzu roles and demote the
   difference.
3. A Group request recomputes every affected member and can be slow on a large
   group or a slow store; the HTTP request and the per-process Group lock
   (taken by `PUT`, `PATCH` and `DELETE`, not by `POST`) are held meanwhile.
   There is no time bound on the loop.
4. A Group `POST` resolves its members before it creates the group row (#6835). If
   that resolution cannot be completed because the store failed, the request answers
   `503` (`Retry-After: 2`) and creates nothing, so the retry never meets a `409` against
   an empty group; the failure audit row has an empty target id. Nothing is rolled back
   (there is no rollback), so a concurrent `PUT` or `PATCH` cannot have added a member to
   a group that is then removed. A Group `POST` that fails after the group was created
   (the `500` `failed to persist group membership`, when the members cannot be persisted)
   leaves the empty group in place: it is not rolled back, and the retry meets `409` until
   the group is removed.
5. Deactivation of an account whose role is not `user` is refused with `404`
   until the role is corrected.
6. `POST /Users` re-provisioning recomputes the one user but ignores an
   incomplete result. An undetermined result on that revive path leaves only a
   log line: no audit row and no counter. The other revive paths (`PATCH` and
   `PUT` with `active:true`) do not recompute the group role at all, so an
   inactive member added to the admin group stays `user` until the next Group
   change (this predates the last-Administrator guard).
7. A `PATCH`/`PUT` deactivation, or a `POST /Users` with `active:false`, whose SCIM
   mirror write failed is not retried to convergence. (A `DELETE` of an active user
   whose mirror write fails removes the mapping itself and answers `204` when that and
   the second sweep persist; it joins this limit only when the mapping re-read or
   removal fails too.) The auth account is already deactivated, the request answers `500`, the SCIM
   resource still reads `active=true`, and the IdP's retry answers `404` (the
   role guard finds no active account), so the mirror stays stale until it is
   reconciled ([#5214](https://github.com/Tr3kkR/Yuzu/issues/5214), and the
   follow-up tracked in #5673). Every IdP retry also hits the
   role guard: it answers `404`, writes a `scim.user.provenance_denied` audit
   row and increments `yuzu_scim_provenance_denied_total`, which drives the
   shipped `YuzuScimProvenanceDenied` alert (`increase(...[1h]) > 0`, severity
   warning): it fires, and stays firing while the retries continue. There is no hand
   remedy today (no route and no SQL statement is documented for it) until #5214
   and #5673 land.

**Pilot playbook.** No alert rule ships for the SCIM Group role recompute or for the
last-Administrator refusals yet (tracked in #5673). Until it does, key your SIEM or log
pipeline on these three audit actions, each of which means an operator has to look at an
account: `scim.user.last_administrator_refused` (a person the IdP removed keeps
administrator access, or a deprovision was refused), `scim.user.compensation_failed` (a
half-finished create was not undone) and `scim.group.recompute_incomplete` (a Group
change did not reach every member as intended). They are written whether or not
`--no-analytics` is set.

See
[`rbac.md`](rbac.md#last-administrator-guard-for-account-deactivation-and-demotion).

`POST /scim/v2/Users` also refuses (`404`, nothing created or reactivated) a
`userName` that already holds an `Administrator` grant, or whose deactivated
record still has a role other than `user`: a SCIM account must never become a
counted administrator. A `PATCH`/`PUT` with `active:true` applies the same two
checks before reactivating (behavior change: such a request used to reactivate
the account). Every such `404` increments `yuzu_scim_provenance_denied_total`,
the compromised-IdP signal, so this benign case also fires it. An elevated
tombstone cannot be re-enabled through SCIM or the dashboard until its role is
cleared (see [`rbac.md`](rbac.md#last-administrator-guard-for-account-deactivation-and-demotion)). The `404` tells the holder of the SCIM bearer, with
no side effect, that the name holds a grant or an elevated deactivated record.
These checks read the RBAC store, so SCIM provisioning needs it even when RBAC
enforcement is off; if the grant read is unavailable the answer is `503` with
`Retry-After: 2` and nothing is created (counted on
`yuzu_scim_guard_store_unavailable_total{guard="role"}`).

If the person is later re-added in the IdP, the same SCIM resource is
reactivated (`active: true`): the account comes back, any lockout state is
cleared, but **MFA is not restored** — they will re-enroll TOTP the next
time they sign in. Before the account is active again, Yuzu revokes the API
tokens and sessions of the account and of its linked `oidc:`/`saml:`
identities (a `POST /Users` that revives a removed account covers the account's
own). If that revoke cannot complete, the account stays inactive and the request
fails: `500` when the linked identities cannot be read or the revoke does not
persist, `503` when the API token store is unavailable. Reactivation first removes any session the account still has
(also when the account is already active, for example on an IdP retry after a
failed mirror write, which signs the user out again). If that removal does not
persist, Yuzu answers `500`, the account stays inactive and the IdP must retry;
configure the connector to retry a `500`, as for a deprovision. A sign-in after
the reactivation is a new sign-in, with one residual: a login that carries no
bound MFA proof, whose first factor was verified before the deactivation, can
still complete after the reactivation, because the post-mint recheck compares
the role, credential hash and active state, and for a login whose bound
MFA proof was earned before the deactivation also the factor generation, which a
deactivation changes;
deactivation clears the TOTP secret and recovery codes, so a pending MFA
login cannot complete unless the user enrols again inside the pending window.

## SCIM failure-mode matrix

An IdP needs a SCIM server to tell three things apart: "your credential is wrong" (stop and fix
it), "that does not exist, or is a duplicate" (a definitive answer), and "I could not look right
now" (retry). Before #6835, a store fault during a PostgreSQL outage or pool saturation was
reported as one of the first two: `401` at bearer validation, or `404`, `409`, an empty list or
a skipped duplicate check on a lookup. An IdP may read a `401` as a credential failure and a
`404` as "resource gone". Yuzu now answers `503` with `Retry-After: 2` when the store behind a
check could not answer, and keeps `401`, `404` and `409` for the cases where the check ran and
said no.

**Bearer check.** A bad, malformed or missing token, an empty token, and a SCIM store that is
not configured or not open are `401` with `WWW-Authenticate: Bearer`, a `scim.auth.denied` audit
row and a `yuzu_scim_auth_failures_total` increment, as before: those are permanent, not
faults. A store *fault* while checking the token (a connection that cannot be leased in time,
or a failed query) is `503` with `Retry-After: 2` and the detail "temporarily unable to
authenticate the request (store unavailable); retry". It writes no `scim.auth.denied` row and
does not move `yuzu_scim_auth_failures_total`, because an outage is not a credential guess. It
counts `yuzu_scim_guard_store_unavailable_total{guard="bearer"}` and logs an `ERROR`
(`ScimRoutes: bearer validation - SCIM token store unavailable`).

**Resource lookups.** `GET`, `PUT`, `PATCH` and `DELETE` on `/Users/{id}` and `/Groups/{id}`
(including the second read of the current Group inside `PUT` and `PATCH`), the duplicate
`userName` check of `POST /Users`, the duplicate `displayName` check of `POST /Groups`, the
rename duplicate checks of `PUT` and `PATCH` on a Group, and the filter queries
`GET /Users?filter=userName eq "..."` and `GET /Groups?filter=displayName eq "..."` answer
`503` with `Retry-After: 2` and the detail "temporarily unable to read the SCIM store (store
unavailable); retry" when the store read fails. The request changes nothing. It counts
`yuzu_scim_guard_store_unavailable_total{guard="resource"}` and logs an `ERROR` naming the site
(for example `ScimRoutes: user lookup (get)` or `ScimRoutes: group lookup (group_patch)`). A
resource that is genuinely absent is still `404`; a genuine duplicate is still `409`.

**Which of these `503`s are audited.** A *mutating* request whose lookup fails is audited under
its own verb with result `failure` and detail `store_unavailable: lookup (<site>)`: `POST /Users`
`scim.user.provisioned` (target = the `userName`), `PUT`/`PATCH /Users/{id}`
`scim.user.updated`, `DELETE /Users/{id}` `scim.user.deleted`, `POST /Groups`
`scim.group.created` (empty target), `PUT`/`PATCH /Groups/{id}` `scim.group.updated` and
`DELETE /Groups/{id}` `scim.group.deleted`. The sites are `user lookup (create)`, `(replace)`,
`(patch)` and `(delete)`, and `group lookup (create)`, `(group_replace)`,
`(group_replace, current)`, `(rename, replace)`, `(group_patch)`, `(group_patch, current)`,
`(rename, patch)` and `(group_delete)`. For a deprovision the row is the only per-resource
evidence that the IdP's first attempt was deferred. The row is best effort: the audit store is
usually the same database that just failed, so a drained pool loses it, while a fault confined to
`scim_resources` or `scim_groups` keeps it. **No audit row** is written for `GET /Users/{id}`,
`GET /Groups/{id}`, the two list filters or the bearer-token `503`: a read has no audit verb of
its own, the bearer check has no verb or identity, and a row per polled `GET` would trip
`YuzuScimAuditWriteFailures` ("a committed mutation lost its evidence") for requests that
changed nothing. For those the trail is the `ERROR` log line and the counter. The `ERROR` line
for a lookup also carries the target id (`ScimRoutes: <site> (target '<id>') - SCIM store
unavailable...`); the bearer `ERROR` line is throttled to one per minute (the rest are
`debug`) while the counter stays exact. The provenance and role guard `503`s of #6836 are
audited as `failure` on the request's own action, as before.

*Evidence limits.* In a FULL outage no audit row can be written for the `503` at all, because
the audit store is the same database; the trail is then the `ERROR` log line plus the counter,
and a bearer-token `503` is never audited. When a mutating request's failure row cannot be
written, `yuzu_scim_audit_write_failures_total{action}` moves and `YuzuScimAuditWriteFailures`
can fire for a request that changed nothing. The verb is the request's own, chosen before the
body is read: a `PATCH` or `PUT` that would have deactivated a user is audited as
`scim.user.updated`, not `scim.user.deactivated`, when its lookup answers `503`.

The Group "membership unavailable" `503`s (a failed read of a Group's members) existed before
and now also carry `Retry-After: 2`.

| Situation | Answer | Retry-After | Audit row | Counter / alert | What the IdP should do |
|---|---|---|---|---|---|
| Missing, malformed or wrong bearer token; empty token; SCIM store not configured or not open | `401` + `WWW-Authenticate: Bearer` | none | `scim.auth.denied` (`denied`) | `yuzu_scim_auth_failures_total` | Fix the token in the connector. Retrying with the same token will not help. |
| Store fault while checking the bearer token | `503` | `2` | none | `yuzu_scim_guard_store_unavailable_total{guard="bearer"}` and `YuzuScimGuardStoreUnavailable`; `yuzu_scim_auth_failures_total` does not move | Retry. The token was not checked. |
| Store fault in the User or Group lookup, or the duplicate check, of a `POST`, `PUT`, `PATCH` or `DELETE` | `503` | `2` | `failure` on the request's own action (`scim.user.provisioned`, `scim.user.updated`, `scim.user.deleted`, `scim.group.created`, `scim.group.updated`, `scim.group.deleted`), detail `store_unavailable: lookup (<site>)`; best effort | `yuzu_scim_guard_store_unavailable_total{guard="resource"}` and `YuzuScimGuardStoreUnavailable` | Retry. Nothing was changed. |
| Store fault in `GET /Users/{id}`, `GET /Groups/{id}` or a `userName eq` / `displayName eq` filter query | `503` | `2` | none | `yuzu_scim_guard_store_unavailable_total{guard="resource"}` and `YuzuScimGuardStoreUnavailable` | Retry. Nothing was changed. |
| Store fault in the provenance or role guard of a deactivate, delete, reactivate, update or revive (#6836), in the provisioning-source read of a `POST /Users`, or in the account-state or Administrator-grant read of a `POST /Users` pre-check (elevated tombstone, `externalId` holder), or in the read of the `externalId` holder of a `POST /Users` | `503` | `2` | `failure` on the request's own action, detail `store_unavailable: provenance check`, `role check`, `revive role check`, `account state check`, `lookup (externalId check (create, revive))` or `externalId check` (an Administrator-grant read writes `administrator grant check unavailable`) | `yuzu_scim_guard_store_unavailable_total{guard="provenance"\|"role"\|"resource"}` and `YuzuScimGuardStoreUnavailable` | Retry. A `PUT` or `PATCH` may already have applied its `active` change; the retry completes. A revive whose undo also fails is `500` (`scim.user.compensation_failed`): an operator checks the account. |
| Group membership read fault | `503` ("membership unavailable") | `2` | `failure` on a Group `POST`, `PUT`, `PATCH` or `DELETE`; none on a `GET` | none | Retry. **`POST /Groups`:** the members are resolved before the group row is created, so on this `503` nothing is created, no rollback runs, and the retry creates the group normally (`201`, never a `409` against an empty group). The failure audit row `scim.group.created` has an empty target id and the detail `member resolution unavailable; no group was created`. A failure of the membership write after the group was created is a different case: the `500` `failed to persist group membership` leaves the empty group in place (limit 4 under "Known limits of the Group role recompute"). |
| API-token revoke or durable session delete did not persist during a `PATCH`/`PUT` `active:false` or a `DELETE` of an active user (#4772) | `500` (`failed to revoke <API tokens \| sessions \| API tokens and sessions> for one or more linked identities`) | none | `scim.user.deactivated` or `scim.user.deleted`, `partial`, detail `api_tokens_db_error=true` and/or `sessions_db_error=true` | `YuzuSessionStoreDegraded` (`increase(yuzu_auth_session_store_degrade_total[10m]) > 0` held for 10 minutes, any `op`; it can miss a short outage) | Retry; the account stays active and the SCIM resource and links are untouched, but credentials that did revoke stay revoked. Configure the connector to retry a `500`. |
| The second sweep, run once the account is removed and the SCIM resource is deactivated, did not persist (`PATCH`/`PUT` `active:false`, `DELETE`, or `POST /Users` with `active:false`) | `500` (`account deactivated; failed to revoke <API tokens \| sessions \| API tokens and sessions> minted during the deprovision`) | none | `scim.user.deactivated`, `scim.user.deleted` or `scim.user.provisioned`, `partial`, detail `account deactivated; post_removal_sweep_not_persisted=true; ...` (a sweep that did persist adds ` post_removal_tokens_revoked=N post_removal_sessions_revoked=M` to the success row) | as above | The account is already deactivated. Retry a `PATCH`/`PUT` `active:false`, or a `DELETE` of an already-deactivated user: it runs the sweep again and answers success once it persists. A `DELETE` of an ACTIVE user converges the same way: it writes the SCIM resource inactive before its second sweep and before it removes the mapping, so its retry finds an inactive resource, runs the sweep again and then removes the mapping. A failed mapping delete after the account is removed answers `500` `failed to remove the SCIM resource mapping` (the next row) and converges on retry too. A failure after the account is removed that stops the call before the second sweep runs no second sweep at all: a lost commit acknowledgement of the removal (`503`), the mirror write answering `500` `failed to persist the deactivated state` on a `PATCH`/`PUT` or a `POST /Users` with `active:false`, a failed durable session wipe, or a `DELETE` of an active user whose mapping re-read or removal failed too (a `DELETE` whose mirror write failed but whose mapping removal succeeded runs the sweep, and if that does not persist the row carries `mapping_removed=true` and its retry answers `404` `resource not found`; when the mirror write committed and only its acknowledgement was lost, the mapping stays and the retry converges); the retry answers `404` for the removed account on a `PATCH`/`PUT`/`DELETE` and `409` on a `POST /Users` with `active:false`; an administrator deletes each leftover token by id (`DELETE /api/v1/tokens/{token_id}`; ids are on the dashboard Settings API-tokens list). If the `500` names sessions, end them with `DELETE /api/v1/sessions?username=<principal>` (`UserManagement:Write`, behind the MFA step-up; an `oidc:` or `saml:` principal id is accepted). A retry whose own read of the linked identities fails answers `500` `failed to resolve linked identities` (audit `failure`, detail `identity_link_resolution_failed`); retrying again after the read recovers converges the sweep and then the erasure. A `POST /Users` retry answers `409`: delete each leftover token by id (see "The ~60 second window"). Configure the connector to retry a `500`. |
| `DELETE` of an active user whose conditional SCIM mapping delete failed after the Yuzu account was removed | `500` (`failed to remove the SCIM resource mapping`) | none | `scim.user.deleted`, `failure`, detail `account_removed=true mapping_delete_failed=true` followed by the revoke summary, including the second sweep's counters | none | The account is already removed, its credentials revoked, the second sweep ran and the SCIM resource reads inactive. Retry: it finds the inactive resource, runs the sweep again and removes the mapping. An unreadable mirror at the re-read after the delete matched no row answers the same `500` with the detail `mirror_reread_failed=true` followed by the revoke summary; no erasure runs from this request (the row was removed by a concurrent `DELETE`, which runs its own, or revived), and a retry answers `404` when the row is gone. A delete that matched no row while the re-read finds the resource present and inactive again (a reactivation and a second deactivation interleaved) did not fail: it answers the same `500` with the detail `account_removed=true mapping_delete_raced=true` followed by the revoke summary, nothing was removed, no erasure runs from this request, and the retry converges. |
| `DELETE` of an active user whose mirror write (`set_active(false)`) failed after the Yuzu account was removed | `204` when the mapping removal and the second sweep persist; otherwise `500` (`failed to persist the deactivated state`, audit `scim.user.deleted` `failure`, detail `auth account deactivated but scim_resource mirror write failed; ` then the first revoke's detail, when the mapping re-read or removal failed too; or the sweep's `500` `partial` with `mapping_removed=true`) | none | `scim.user.deleted` `success` on the `204`, with the detail prefix `mirror_write_failed=true mapping_removed_instead=true` when this request removed the mapping; otherwise as stated | none | The mapping is removed by the `DELETE` itself (an orphaned link also refuses the issuance gate; logged at error level) and the second sweep runs. When the re-read finds the mirror inactive (a lost acknowledgement) the mapping is kept. The owner flag and the erasure hook run on every arm. A `500` after the account is removed and the mapping removed does not converge: the retry answers `404`. A mapping already gone because a duplicate `DELETE` finished first is a `204`. The `204` after a lost acknowledgement carries no marker, only a warning in the server log. |
| `DELETE` of a user that a concurrent `PUT`/`PATCH` `active:true` revived before the conditional mapping delete matched a row (or, after a failed mirror write, moved the resource's version) | `409` (`resource was reactivated during the delete`) | none | `scim.user.deleted`, `failure`, detail `reactivated_during_delete=true` followed by the revoke detail | none | The mapping and the revived user stay; no erasure runs. Retry the `DELETE` if the user should still be removed. |
| Same, on `POST /Users` with `active:false` (#4772) | `500` for a token step that did not persist, with audit `scim.user.provisioned` `partial`; when the principal set is only the local username, a session delete that did not persist is not a failure unless the account removal's own session wipe also fails (the backstop marker `session_leg_backstopped=true` is noted with `sessions_db_error=true`) (`500`, audit `failure`, `account deactivated; durable session wipe failed`) | none | as stated | as above | The account already exists and is mapped, so a retry meets `409`. Reconcile: `GET` the user, then `PATCH` `active:false`. |
| The durable session wipe that runs before a reactivation did not persist (`PATCH`/`PUT` `active:true`, or a `POST` that revives a removed account) | `500` (`failed to reactivate the underlying account`; on a `POST` revive, `failed to revive the underlying account`) | none | `scim.user.reactivated` `failure` (`scim.user.provisioned` `failure` for the `POST` revive), detail only what the revoke removed (`credentials_revoked=true api_tokens_revoked=<n> ...`) | none; `yuzu_auth_session_store_degrade_total{op}` moves when the cause is a store outage, and `YuzuSessionStoreDegraded` can fire. Reached only when the revoke in the row below succeeded and the store failed afterwards | Retry. The account is still inactive and the SCIM mirror is unchanged. Configure the connector to retry a `500`. |
| The credential revoke that runs before a reactivation could not complete (`PATCH`/`PUT` `active:true`, or a `POST` that revives a removed account); the account stays inactive | `500` (`failed to resolve linked identities`, or `failed to revoke <API tokens \| sessions \| API tokens and sessions> before reactivation`); `503` (`credential store unavailable`) when the API token store is unavailable | none | `scim.user.reactivated` (`scim.user.provisioned` for the `POST` revive) `failure`, detail `identity_link_resolution_failed`, `api_token_store_unavailable`, or the revoke summary | none for the token leg; a failed session leg moves `yuzu_auth_session_store_degrade_total{op}` (`YuzuSessionStoreDegraded`) | Retry. |
| Resource does not exist | `404` | none | none | none | Treat as gone. |
| Provenance or role refusal (account not created by SCIM, or role other than `user`) | `404` | none | `scim.user.provenance_denied` (`denied`) | `yuzu_scim_provenance_denied_total` | Stop. This is a refusal, not a fault. |
| Duplicate `userName` or `displayName` | `409` (`scim_type=uniqueness`) | none | `denied` on the create or update action | none | Update the existing resource instead. On `POST /Groups` the members are resolved before the duplicate check, so while the store is faulting a duplicate whose members cannot be resolved answers `503` rather than `409`; the retry then meets the `409`. |
| A `POST /Users` that revives a removed account loses a race: the `externalId` is held by another resource, or a concurrent request mapped the `userName` | `409` (`scim_type=uniqueness`) | none | `scim.user.provisioned` `denied`, detail `externalId already mapped to scim_id=<id>` or `userName already exists (concurrent revive/create)`; a holder found after the reactivation adds the revoke summary, and so does the deactivation of an active unmapped account | none (an undo that cannot complete also writes `scim.user.compensation_failed`, reason `revive_external_id_collision_undo`, or `revive_precheck_unmapped_active` at the pre-check) | `externalId`: the reactivation is undone and the account stays inactive; the retry meets the same `409` until the holder's mapping is deleted. A retry that finds the account active with no mapping (an undo that could not complete, or a mapping write that failed for a revive) revokes its API tokens and sessions and deactivates it before answering the `409`; the detail then carries `; unmapped active account deactivated`, and that text is the only record of the deactivation. If the revoke or the undo cannot complete, the answer is `500` and the account stays up for the next retry (`scim.user.compensation_failed` carries reason `revive_precheck_unmapped_active` when the undo is refused). After the account is down (deactivated by the undo, or found already inactive) a second revoke runs for credentials that a session on another replica minted since the first one, and for any a tombstone still holds; when it revokes anything the detail carries `post_undo_tokens_revoked=<n> post_undo_sessions_revoked=<n>`. The same second revoke follows the undo of a revive at the role re-check and the undo after an `externalId` holder appeared concurrently. If that second revoke cannot complete the answer is `500`, the account is already down, the audit row is `scim.user.provisioned` `partial` with detail `account deactivated; post_undo_sweep_not_persisted=true; ...`, and the retry runs the second revoke again. If the account state cannot be read, nothing is undone and the answer is `503` with `Retry-After: 2`; the retry deactivates it. An account an operator reactivated by hand, with a SCIM tombstone and no mapping, is deactivated the same way. `userName`: the reactivation is not undone and the account belongs to the other request; `GET` the user, then `PATCH` it. |
| The credential sweep after the undo of a `POST /Users` revive (role refusal, role-read fault, `externalId` holder found afterwards), or on an inactive elevated or unmapped account at the pre-check, did not persist | `500` (`account is deactivated; failed to revoke <API tokens \| sessions \| API tokens and sessions> of the account`, or `failed to resolve the linked identities of` / `failed to reach the credential store for`) | none | `scim.user.provisioned` `partial`, detail `account deactivated; post_undo_sweep_not_persisted=true; ...`; a role refusal and the pre-check refusal of an elevated tombstone also write `scim.user.provenance_denied` | `yuzu_scim_provenance_denied_total` moves for those two refusals | The account is down. Retry: the sweep runs again. A failed sweep has no counter or alert of its own, only the server `ERROR` log (`the post-undo credential sweep did not persist`) and the `partial` row, so watch for that row. An administrator can find the user's tokens on the dashboard Settings API-tokens list, delete a leftover one by id (`DELETE /api/v1/tokens/{token_id}`) and end sessions with `DELETE /api/v1/sessions?username=<principal>`. |
| The mapping write of a `POST /Users` revive failed for another reason | `500` (`failed to create the SCIM resource mapping`) | none | `scim.user.provisioned` `failure`, detail `revived account left active; mapping not confirmed absent`, followed by the revoke summary | none | The account is active and may have no mapping: check it. A retry adopts it when no mapping exists; when one exists the retry meets `409` `userName already exists`, so `GET` the user, then `PATCH` it. |
| Unfiltered `GET /Users` and `GET /Groups` (`list()` / `count()` fail open, #2481). Not covered. | `200`: a store fault can read as an empty or short list, while a filtered list answers `503` | none | none | none | Do not treat an empty list as authoritative during an outage. |
| `POST /Users` create reads other than the duplicate check, including the concurrent-create re-read (`get_by_username` after a failed create) and `find_by_external_id`. Not covered (#6837). | Whatever the unconverted path answered before: a fault there falls through to the later `500` | none | none (500) | none | A `5xx` is not promised to converge; retry once the store answers. |
| Tombstone-role `500` in the revive pre-check; the `500` when a reactivation's own post-commit re-read fails. Not covered. | `500` | none | the site's own row, unchanged by this change | none | A `5xx` is not promised to converge. An operator checks the account. |
| Post-mutation re-fetches that already answer `500`. Not covered. | `500` | none | none (500) | none | As above. |
| Account already deactivated but the SCIM mirror still reads active (#5214), after a `PATCH`/`PUT` or a `POST /Users` with `active:false` whose mirror write failed. Not covered. | `404`, plus the ADR-2001 D1 escalation, on every retry | none | `scim.user.provenance_denied` and the escalation | `yuzu_scim_provenance_denied_total` | Operator action; see "What this does not cover" above. |

Also not covered: Yuzu runs no reconciliation sweep (#6838).

`POST /Users` requests for one `userName` are handled one at a time, on one server process and
across every replica that shares the database, so two concurrent creates or revives of the same
user cannot interleave their checks, undo and mapping write. A process serialises on a lock in
memory; across replicas the turn is a PostgreSQL session advisory lock held on one pooled
connection from the first check until the handler returns. At most `(pool size - 1) / 2` such
connections are pinned at once on a replica (7 of the default 16), which leaves the rest of the
pool for the handlers' own queries and for everything else the server does; a request that waits
for a turn slot leases no connection, and a poll holds its slot while it waits for a connection
(at most 1.5 seconds on a busy pool) and for one try-lock statement. A pool of 2 or fewer connections cannot spare one, and there only the
in-memory lock serialises. A lock lost with its connection (a database
failover) ends the exclusion for the request in flight: the unique constraint on the mapping and
the guarded undo then decide, and a create that loses the race can leave the winner's account
mapped but inactive until a `PATCH` or `PUT` sets `active:true`.
A request that cannot take its turn within 5 seconds (one deadline covers the in-memory lock and
the database turn), because an earlier create for that `userName` is still running on any
replica, or one for another `userName` shares its in-memory lock, or every turn slot on this
replica is in use, answers `503` with `Retry-After: 2` and changes nothing; the IdP retries. The
wait, the poll interval and the slot cap are fixed values, not settings. A bulk onboarding that
sends more than the slot cap of creates for different users at once may see some `503` answers
(a request is refused only after it has waited 5 seconds for a slot) and retries them. The audit row is `scim.user.provisioned`, `failure`, detail
`create serialisation timeout; nothing changed`. If the SCIM store does not answer when the turn
is taken, the answer is the same `503` and the detail is
`create serialisation unavailable; nothing changed`.

### During a database outage

**What the IdP sees.** `503` with `Retry-After: 2` on the SCIM checks this change converts:
the token check, the User and Group lookups, the duplicate checks and the `eq` filters (the reads
listed under "Not covered" in the matrix still answer as before: the unfiltered lists `200`, the
`POST /Users` create reads `500`). Nothing
is refused and nothing is changed by the failed read, so there is nothing to re-provision. `429`
was considered as the status for this condition and rejected: `503` is the correct "the server
cannot serve this right now" status, while `429` means the client is sending too fast.

**What to check.**

1. `/readyz` on the server: it answers `503` with `pg_reachable` in `failed_stores` when Postgres is unreachable. A total outage may stop
   the `/metrics` scrape too (a scrape resolves its token against Postgres), so
   `YuzuScimGuardStoreUnavailable` and the Postgres alerts may be silent until recovery. The
   honest backstops are `/readyz` and the shipped `YuzuServerMetricsScrapeDown` alert (`up == 0` on a job named `yuzu-server`).
   **Pool saturation with Postgres still reachable keeps `/readyz` green:** its `pg_reachable` and
   `pg_pool` rows go red on a connect failure, not on a saturated pool. For saturation read
   `yuzu_pg_pool_in_use` against the pool size, `yuzu_pg_acquire_wait_seconds`, and the guard counter
   below.
2. `yuzu_scim_guard_store_unavailable_total` by `guard` (`bearer`, `resource`, `provenance`,
   `role`) on a scrape that works, to see which check is failing.
3. The server `ERROR` log: `ScimRoutes: bearer validation - SCIM token store unavailable`
   (throttled to one line per minute; the counter stays exact), `ScimRoutes: user lookup (...)`
   and `ScimRoutes: group lookup (...)` (each names the target id), and the provenance and
   role lines listed above.
4. Audit rows with `result=failure` and a detail beginning `store_unavailable:`. In a full
   outage there are none (the audit store is the same database); see
   [audit-log.md](audit-log.md) for the evidence limits.

**What to do.** Restore PostgreSQL. The IdPs retry on their own schedule (configure each
connector to retry `5xx`), and for the `503` cases the retries complete the work: nothing needs re-provisioning. Two
exceptions: a `PUT` or `PATCH` whose `active` change had already committed before a later read
faulted converges on the retry (the account state is already changed), and a Group create that
failed AFTER the group row was created (the `500` `failed to persist group membership`) leaves
an empty group that needs removing.
Afterwards, look in the IdP's provisioning log for resources whose retries were exhausted and
re-send them; Yuzu runs no reconciliation sweep (#6838).

**Caveats.** An unfiltered `GET /Users` or `GET /Groups` still fails open: during a fault it
can answer an empty or partial list with `200` (tracked as #2481), so do not treat an empty
list as authoritative during an outage. A `POST /Groups` whose member resolution met the fault
creates nothing and answers `503` (see the matrix row above); only the `500` `failed to persist
group membership` leaves an empty group, which must be removed.

### What the IdP vendors document

How a given IdP reacts to a `503` is a separate question from what Yuzu sends. This subsection
records only what the vendors' own documentation states, checked on 2026-11-03. **None of the
pages cited below describes the vendor's behaviour when a SCIM server answers `503`**; the
research did not exhaust each vendor's support knowledge base, and a connector-specific article
could say more. Yuzu's guidance (configure the
connector to retry `5xx`, and to honour `Retry-After` where it can) is Yuzu's recommendation. It
is not a claim about how any vendor behaves.

**Okta.** "Understanding SCIM" (<https://developer.okta.com/docs/concepts/scim/>, section
"Handle SCIM server rate limiting (HTTP 429)", no last-updated date shown) documents HTTP `429`
only: "When a SCIM server returns an HTTP 429 status code, Okta immediately pauses the
provisioning task." The retry process "continues for a maximum of 10 attempts", "For each
subsequent retry attempt, Okta doubles the previous wait time." and "If the 10th attempt also
fails due to rate limiting, the task fails permanently and requires manual intervention." On
`Retry-After`: "Okta's rate-limit handling only supports integer values (seconds) in the
Retry-After header. Non-integer or null values aren't processed, causing the retry logic to use
the default wait time." The default is stated as "Okta defaults to a five-minute wait". The page
applies this to `429` responses only, and says nothing about `Retry-After` on a `503`. Handling
of `401`, `404` and `503` (or any `5xx`) is not documented. The only credential wording found is
on "Troubleshoot provisioning"
(<https://help.okta.com/en-us/content/topics/provisioning/lcm/troubleshooting.htm>): "The
credentials used to connect to the API were invalid; please check your configuration." That
page does not name HTTP `401` or say whether Okta retries or pauses.

**Microsoft Entra ID.** "Quarantine status in Microsoft Entra Application Provisioning"
(<https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-quarantine-status>)
lists causes of quarantine. The only HTTP status it names is `404`: "**SCIM Compliance issue:** An HTTP/404 Not Found
response was returned rather than the expected HTTP/200 OK response." It also lists "**Invalid
credentials:** When attempting to authorize, access to the target application, we received a
response from the target application that indicates the credentials provided are invalid." It
also says "A job can go into quarantine regardless of failure counts for issues such as admin
credentials or SCIM compliance." and "If most, or all, of the calls made against the target
system consistently fail then the provisioning job is marked as in quarantine." Generic retry
behaviour for a failed operation is stated on "Understand how Application Provisioning in Microsoft Entra ID"
(<https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works>):
"The errors are continually retried, gradually scaling back the frequency of retries." The
6 hour, 12 hour and 24 hour cadence is on the quarantine page and describes the retry of
escrowed failures, not a per-request cadence: the first retry is after 6 hours, the second 12
hours and the third 24 hours after the first failure, then every 24 hours. That page also says
"If the provisioning job stays in quarantine for more than four weeks, the provisioning job is
disabled (stops running)." and adds "The logic documented here may be different for certain
connectors". Neither page names HTTP `401`, `429` or `503`, and neither documents `Retry-After`
on outbound SCIM calls.

**OneLogin.** "Introduction to User Provisioning"
(<https://onelogin.service-now.com/kb_view_customer.do?sysparm_article=KB0010298>, modified
02/03/2026) describes a `Failed` status with a reason such as "Invalid authentication", "which
often indicates that OneLogin's connection to the app's provisioning API needs to be refreshed
or re-authenticated". "Step 4. Test Your SCIM"
(<https://developers.onelogin.com/docs/scim/test-your-scim/>) says to "select failed to view a
reason for the failure and to RETRY the provisioning task", which describes a manual retry by an
administrator. In the OneLogin developer pages read, `404` is mentioned only for the initial connection
check and for a deleted user, and behaviour on a `404` during provisioning is not documented
there. In the pages read, OneLogin documents no handling of `401`, `429`, `503` or
`Retry-After`, and no automatic retry or backoff.

**What to do.** Treat the vendor's behaviour on a `503` from Yuzu as unknown until you have
tested it. Before relying on a connector, simulate an outage against a non-production Yuzu server
and a non-production IdP tenant (for example by stopping or blocking PostgreSQL there) and watch
the connector's provisioning log: does it retry, how long does it wait, and does it pause or
quarantine the job? Resume or re-sync after the test. The vendor pages may have changed since
2026-11-03; the vendors' current documentation takes precedence over this summary.

## SCIM ↔ OIDC identity linkage (federated token revocation)

If your users sign in via SSO (OIDC — Okta, Entra, etc.) rather than a
Yuzu-local password, their API/MCP tokens are minted under a **separate**
`oidc:<issuer>#<subject>` identity, not their SCIM slug. Without a link
between the two, SCIM deprovisioning the slug would leave those federated
tokens untouched. Yuzu forms this link automatically at login and revokes
across it on deprovision — this section covers the one flag you may need
to set, plus the two detection signals that tell you if it isn't working
for a given IdP.

### Choosing the link claim for your IdP

| Flag | Env var | Description |
|---|---|---|
| `--oidc-scim-link-claim` | `YUZU_OIDC_SCIM_LINK_CLAIM` | Which validated OIDC ID-token claim is compared against a SCIM resource's `externalId` to form the link. Default `sub`. Only `sub` and `oid` are accepted — boot fails closed on any other value. |

**Set this per IdP, not by guessing:**

| Your IdP | What SCIM's `externalId` actually is | Set `--oidc-scim-link-claim` to |
|---|---|---|
| Okta | The user's OIDC `sub` | `sub` — the default; no change needed |
| Microsoft Entra ID | The Azure AD object id, which shows up in the ID token as the `oid` claim (Entra's `sub` is a *different*, app-specific value) | `oid` |

If you are not sure which your IdP uses, check the D2 signal
(`yuzu_scim_deprovision_unlinked_total`, below) after a real federated user
has both logged in once and later been deprovisioned — a non-zero bump
means the claim you configured did not match, and it's worth trying the
other allowed value.

**Some IdPs cannot be linked at all, by design, no matter what you set
here.** If your IdP's SCIM `externalId` is neither the OIDC `sub` nor the
`oid` claim — no shared, IdP-asserted value exists between the SCIM push and
the OIDC login — there is no join key available and federated tokens for
that population cannot be revoked by SCIM. This is a design limitation
(only IdP-asserted, stable claims are trusted for a security-relevant join;
mutable fields like email are never used), not a bug to work around. Treat
manual token revocation as a required, explicit offboarding step for that
IdP until it exposes a shared claim.

### Availability: a ScimStore/Postgres outage denies ALL OIDC logins

Deny-at-login (the check that refuses re-login for an already-deprovisioned
identity) is fail-**closed**: if `ScimStore` cannot answer — a Postgres
outage or degradation — the check treats that the same as "deprovisioned"
and denies the login. This is the correct tradeoff (a login Yuzu cannot
verify as safe is treated as unsafe), but it is a new availability coupling
worth knowing about before you flip `--scim-enable` on: **once SCIM linkage
is enabled, a `ScimStore`/Postgres degradation denies every OIDC login
fleet-wide** — not just deprovisioned users, but anyone signing in via SSO,
including a user who was never SCIM-linked at all. **Password login is not
affected** — this coupling is OIDC-only.

`yuzu_auth_oidc_deprovisioned_denied_total` is the **sum** of two sub-counters
(#3069): `yuzu_auth_oidc_deprovisioned_denied_genuine_total` (a real
deprovisioned identity was refused re-login — the CC6.8-alertable signal) and
`yuzu_auth_oidc_deprovisioned_denied_store_unavailable_total` (a fail-closed
deny while `ScimStore`/Postgres could not answer the check — an *availability*
event, not a termination). **Alert on the `_genuine_total` sub-counter, not the
total** — the shipped sample rule `YuzuAuthOidcDeprovisionedDeniedGenuine`
(`docs/prometheus/yuzu-alerts.yml`) does exactly this, so a Postgres outage can
never trip it. The SAML side has the identical split
(`yuzu_auth_saml_deprovisioned_denied_{genuine,store_unavailable}_total`). If
you are only watching the total, still correlate a spike with Postgres health —
`yuzu_pg_acquire_wait_seconds` / `yuzu_pg_acquire_timeout_total` — before
assuming a wave of terminated users is trying to log back in.

### The ~60 second window

A deprovision revokes tokens and sessions at the store level, but an
already-validated API/MCP token can keep passing validation for **up to ~60
seconds** afterward due to an in-memory cache — a concurrently in-flight
request may briefly still see the old "valid" answer. Cookie sessions are
durable rows with a short per-replica cache: other replicas see the revoke
within about a second (up to 30 seconds during a PostgreSQL brownout), and
only once the durable delete has persisted. If it does not persist, the
deprovision call fails with `500` (see "Deprovisioning and termination").
The
honest guarantee is "revoked within about a minute of the deprovision
reaching Yuzu," not instantaneous — plan any time-sensitive incident
response (e.g. a hostile termination) with that window in mind, and
consider pairing it with a device-level action (Guardian/EDR) for anything
requiring sub-minute containment.

**Issuing a new token inside the window is refused.** `POST /api/v1/tokens`,
the dashboard create form, MCP `create_api_token` and the rotate routes and
tools re-check the issuing token under the principal's lock, so a token revoked
by a deprovision on one replica cannot mint or rotate a successor from another
replica's cache. While SCIM is enabled, an `oidc:` or `saml:` account whose
linked SCIM resource is deactivated, or whose link points at a resource that no
longer exists, cannot issue a token either (`403 token issuance refused`). A
deactivated resource admits issuance again as soon as SCIM reactivates it; an
orphaned link (the resource was deleted) stays refused until the identity logs
in again and the login re-links it to a live resource. Before it re-links, that
login revokes the identity's API tokens and ends its sessions (audit
`auth.sso.relink_revoke`); if the revoke fails, the sign-in is refused, the link
is not moved and the next sign-in tries again (`auth.oidc_login_failed` or
`auth.saml_login_failed`, `reason=relink_revoke_failed`). The same refusal with no `auth.sso.relink_revoke` row means no revoke ran, because the link became orphaned after the revoke decision; the next sign-in revokes first. The revoke also runs
again at each later sign-in for as long as the write of the link itself keeps
failing. When SCIM is disabled the check admits.

**A single-sign-on identity with no SCIM record counts as active for a service-scoped token.** The same check decides whether the account that created a service-scoped API token is still active (the token is bounded by that account: see [Service-Scoped Tokens](authentication.md#service-scoped-tokens)). A linked SCIM record that is deactivated or deleted refuses the token. An `oidc:` or `saml:` identity the server holds no SCIM record for (never linked, or SCIM not enabled, where every such identity qualifies whatever records remain) passes that check; an `oidc:` or `saml:` identity is then also refused when its account row (written at sign-in) is deactivated or removed. A SAML identity with no account row is refused until it signs in. An `oidc:` or `saml:` identity the account store cannot hold (a SAML NameID with a space, `=`, `;`, a backslash, a quote or a backtick, or an id over 255 bytes) gets no row and stays decided by its SCIM record alone. Removing that person at the identity provider therefore does not by itself stop their service-scoped tokens: revoke them, or deactivate or delete the linked SCIM record (an administrator can list every owner's tokens under **Tokens and principals**, `/access/tokens`, and revoke with `DELETE /api/v1/tokens/{token_id}`).

**What a browser session can still do.** A cookie, OIDC or SAML session is not
rechecked under the lock. A session that another replica has just ended can
still mint a token for about 1 second, and up to about 30 seconds while that
replica's session-generation poll is failing. A deprovision therefore revokes
the principal's tokens a second time, once the Yuzu account is removed and the
SCIM resource is deactivated, over the linked identities found again
at that point (an identity linked by a first-ever SSO login inside the window
included), so a
token minted by a still-cached session between the first revoke and the end of
that cache is revoked too. The residual that remains is a mint that lands after
that second revoke, inside the same cache bound, and a `PATCH`/`PUT` or `POST`
deprovision whose SCIM mirror write failed runs no second revoke (a `DELETE` removes the
mapping itself and sweeps). A second revoke that does
not persist answers `500` with audit `partial`; retry a `PATCH`/`PUT`
`active:false`, or a `DELETE`, and it runs the
sweep again. A `POST /Users` with
`active:false` retry answers `409`: delete the principal's remaining tokens by
id. If a deprovision completed with another error, delete the
principal's remaining tokens by id once the window has passed (an administrator
or elevated session can revoke any token with `DELETE /api/v1/tokens/{token_id}`,
which is behind the MFA step-up, but an administrator API token is not
challenged: a local cookie session needs a fresh proof only if its account has
an enrolled factor, an OIDC cookie session needs the identity provider's `amr`
proof, and a SAML cookie session is refused). A single-token revoke takes no principal lock and covers one
token only, so it does not stop a stolen bearer from minting children; delete
each of the principal's tokens by id. The only operator route that revokes a
human user's tokens in one step is the dashboard Settings user delete, which
also removes the account; a deprovision does the same internally.

### D1 — a deprovision refused because the account was elevated outside SCIM

`deprovision_role_ok` (see [Deprovisioning order matters for group-granted
admins](#deprovisioning-order-matters-for-group-granted-admins) above)
already refuses to deprovision an account that isn't `role=user` — this is
deliberate, so a compromised or misbehaving IdP can't unilaterally tear down
an admin. When that refusal happens for a slug that also has an active
linked federated identity, Yuzu does **not** silently leave the situation
alone: it always writes an audit row (`scim.user
.deprovision_role_refused_with_link`, `result=failure`) and always bumps
`yuzu_scim_deprovision_role_refused_with_active_link_total`. **Alert on the
metric or the audit action — that is the reliable, always-on signal.** (If
you also have analytics event collection enabled — the default, unless you
pass `--no-analytics` — the same event additionally lands there at critical
severity; that is a bonus channel for a deployment that already consumes
analytics events, not the primary detection mechanism, and it is not
present if analytics collection is disabled.)

**What to do:** the underlying account was terminated by the IdP but is
still elevated in Yuzu (either promoted by an admin, or via Groups → role
mapping), so SCIM refuses to touch it and its linked federated identity's
tokens are still live. Terminate that identity's tokens manually — from the
dashboard (Settings → API Tokens) or the REST API — and either demote the
account (letting the next IdP sync deprovision it normally) or otherwise
close it out by hand.

### D2 — a federated user logged in but their tokens weren't revoked

`yuzu_scim_deprovision_unlinked_total` fires when a deprovision finds
evidence that the user actually authenticated via OIDC, but no link had
formed to catch their tokens in the revoke. Every OIDC login records
**both** the `sub` and `oid` claim values it observed (not only the one
`--oidc-scim-link-claim` is currently configured to use), so this detector
also catches the specific, common misconfiguration where the *wrong* claim
is set — e.g. an Entra deployment left on the default `sub`, whose
`externalId` actually matches the login's `oid` value: the login observation
for `oid` still matches the slug's `externalId` at deprovision time even
though the link itself never formed on the `sub`-configured comparison.
**This is the tripwire for "my CC6.8 coverage for federated users is a
false green."** A non-zero rate means:

- Re-check `--oidc-scim-link-claim` against the [worked examples
  table](#choosing-the-link-claim-for-your-idp) above — the most common
  cause is Entra deployments left on the default `sub` instead of `oid`.
- If the claim is already correct for your IdP, your IdP's `externalId`
  simply doesn't correspond to either claim Yuzu records (`sub` or `oid`) —
  SCIM cannot revoke this population's federated tokens, treat manual
  revocation as a required offboarding step.

**What this does not do:** D2 is a detection signal, not a guarantee — it
only fires once a federated user has both logged in **and** later been
deprovisioned. A federated population that never triggers a deprovision
call in the window you're checking produces no signal either way; treat a
zero rate as "nothing detected yet," not as proof every federated user is
correctly linked.

## SCIM ↔ SAML identity linkage (federated session revocation)

If your users sign in via SAML SSO rather than a Yuzu-local password or
OIDC, a successful login can also form a durable link between their SAML
identity and their SCIM slug (ADR-2001 PR4a) — the SAML analogue of the
[SCIM ↔ OIDC identity linkage](#scim--oidc-identity-linkage-federated-token-revocation)
above. When the link exists, deprovisioning the SCIM slug revokes the
linked SAML session too, not just the slug's own credentials.

**What this does.** A SAML session's authorization principal is the stable
`saml:<entity_id>#<NameID>` string (`saml_principal_id`), not the raw
NameID — see [REST API Reference](rest-api.md) `DELETE /api/v1/sessions`.
At login, if the assertion's NameID resolves to exactly one active SCIM
resource by `externalId`, Yuzu upserts a `saml_identity_links` row for
`(entity_id, NameID)` → that resource. On a subsequent SCIM deprovision of
that resource, Yuzu looks up every linked SAML identity and revokes its
session, in addition to the slug's own.

**The NameID-Format contract.** Unlike OIDC (whose `sub`/`oid` claim is
always a stable, IdP-assigned value), a SAML NameID's stability depends on
its `Format`. Yuzu only forms a link when the asserted NameID's `Format` is
one of:

- `urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`
- `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`

and its value equals the SCIM resource's `externalId`. A missing, empty, or
any other `Format` — including the SAML 2.0 `transient` format — is treated
conservatively as **not linkable**; no link forms and no error is raised
(the login still succeeds). That login is still recorded as a durable
observation for [D2](#d2--a-saml-user-logged-in-but-their-access-wasnt-revoked-on-deprovision)
below — including an empty/absent Format, which is observed as-is, not
dropped — the observation just never promotes into a link.

> **Warning — many IdPs default to `transient` NameID.** If your IdP issues
> a `transient` NameID (a common out-of-the-box default for a SAML 2.0
> application), **no link will ever form for that population, silently.**
> Deprovisioning those users' SCIM slugs will revoke the slug's own
> credentials but will **not** reach their SAML sessions — they can
> continue using an already-established SAML session until it naturally
> expires. Configure your IdP to assert a stable NameID Format
> (`persistent` or the SAML 1.1 `emailAddress` format) whose value equals
> the SCIM `externalId` you push for the same user, and verify the link is
> forming (watch `yuzu_scim_saml_link_write_failures_total`, below, and
> confirm no unexpected `0`-link population) before relying on this for
> offboarding evidence. If you can't fix the IdP's NameID Format
> immediately, `yuzu_scim_deprovision_saml_unlinked_total` (see
> [D2](#d2--a-saml-user-logged-in-but-their-access-wasnt-revoked-on-deprovision)
> below) is the deprovision-time backstop for exactly this
> unlinkable-NameID population — a bump there confirms an affected user
> was deprovisioned while still holding a live, unrevoked SAML session,
> even though no link ever formed to catch it directly.

**What deprovision-revoke actually does.** The linked-SAML-identity revoke
invalidates the user's active SAML session cookie(s), forcing
re-authentication. SAML has no separate token-mint path — any token minted
under a SAML principal is revoked with that principal on deprovision the
same way an OIDC-linked token is, so in practice a SAML deprovision's
observable effect is the session teardown described above.

**Metrics and audit verbs — SAML link health.** One existing write-failure
counter, plus four new #3072 counters and two new audit verbs (see
[D2](#d2--a-saml-user-logged-in-but-their-access-wasnt-revoked-on-deprovision)
below for how the latter six fit together):

- `yuzu_scim_saml_link_write_failures_total` (counter, no labels) — bumps
  when a SAML login's identity-link write **or** its D2 login-observation
  write fails (a ScimStore outage during the login window). A failed write
  does not fail the login; both writes are fail-OPEN by design. A sustained
  non-zero rate means SAML identities are silently not linking, **and**
  D2's own detection is blind for those logins, during that window;
  correlate with ScimStore/Postgres health.
- `yuzu_scim_saml_link_unmatched_total`, `yuzu_scim_saml_link_ambiguous_total`,
  `yuzu_scim_saml_link_lookup_failures_total` — login-time D2 signals,
  backed by the `auth.saml.link_unmatched` / `auth.saml.link_lookup_failed`
  audit verbs.
- `yuzu_scim_deprovision_saml_unlinked_total` — the deprovision-time D2
  tripwire.

See [Metrics reference](metrics.md) for the full metric rows and [REST API
Reference](rest-api.md) for the audit-action table.

### Deny-at-login: a deprovisioned SAML identity cannot re-authenticate

In addition to revoking an already-live session on deprovision (above),
Yuzu also refuses a **new** SAML login for an identity whose linked SCIM
resource is already deprovisioned — the SAML analogue of [Availability: a
ScimStore/Postgres outage denies ALL OIDC
logins](#availability-a-scimstorepostgres-outage-denies-all-oidc-logins)'s
OIDC deny-at-login backstop above (ADR-2001 §4/PR3), shipped for SAML as
PR4b (#3066). Concretely: once a SCIM deprovision has landed for a linked
identity, that person presenting a still-valid, signed assertion from the
IdP is redirected to `/login?error=saml` instead of getting a fresh session
— the same generic error every other SAML login failure shows, so there is
no way for the browser to distinguish "you were deprovisioned" from any
other SAML failure.

This closes a gap that existed before PR4b shipped: a deprovisioned SAML
user could previously still obtain a brand-new session immediately after
their old one was revoked (correctly torn down again on the *next*
deprovision pass, but live in the meantime). **A re-login against an
already-completed deprovision is now refused,
unconditionally, no exceptions** — the same guarantee OIDC's PR3 gives you,
stated with the same honesty: a login racing an *in-flight* deprovision (the
deprovision and the login landing in the same narrow window) is narrowed by
a post-mint re-check that self-heals the overwhelming majority of timings,
but is not eliminated by construction — see [Availability: a
ScimStore/Postgres outage denies ALL OIDC logins](#availability-a-scimstorepostgres-outage-denies-all-oidc-logins)
above for the precise shape of that residual (same shape here, minus the
~60s API-token cache bound — SAML mints no tokens, so a session that does
slip through the in-flight race is bounded only by its own TTL, not ~60s).

**Availability coupling — same posture as OIDC, gated on `--scim-enable`.**
Deny-at-login for SAML fails **closed**: if `ScimStore` cannot answer, the
check treats that the same as "deprovisioned" and denies the SAML login too
— once `--scim-enable` is set, a `ScimStore`/Postgres outage now denies both
OIDC **and** SAML logins fleet-wide, not only OIDC's. With `--scim-enable`
off, the SAML ACS handler's SCIM store reference is null and this check is
inert — SAML login availability is unaffected, exactly as if the check were
absent.

**Audit and metric.** Every denial writes `auth.saml.deprovisioned_denied`
(`result=failure`) and increments `yuzu_auth_saml_deprovisioned_denied_total`
— see [REST API Reference](rest-api.md) and [Metrics
reference](metrics.md) for the full rows. As with the OIDC counter, a
sustained non-zero rate with no matching recent SCIM deprovision more likely
indicates a `ScimStore`/Postgres availability problem than a wave of
terminated users trying to log back in — correlate with Postgres health
before assuming every increment is a legitimate deny.

### D2 — a SAML user logged in but their access wasn't revoked on deprovision

Unlike OIDC's [D2](#d2--a-federated-user-logged-in-but-their-tokens-werent-revoked)
above — one detector, because OIDC has several candidate claims to
re-check after the fact — SAML's D2 (#3072) is a **pair** of complementary
signals, because SAML has only one candidate join key (the NameID). Every
SAML login is recorded as a durable observation, including one whose
NameID `Format` isn't linkable (see the NameID-Format contract above) —
this is what makes both signals below possible.

**Login-time signals (fire immediately; only `link_lookup_failed` refuses the sign-in).** For a
**stable**-Format NameID, the login-time link attempt already runs the
active-`externalId` lookup, so a failure to link is caught right away:

- `auth.saml.link_unmatched` (audit, `result=failure`) fires when the
  lookup found **no** active `externalId` match
  (`reason=no_active_external_id_match`) or **more than one**
  (`reason=ambiguous_active_external_id_match`) — check the audit
  `detail`'s `reason=` to tell them apart. Counted separately:
  `yuzu_scim_saml_link_unmatched_total` (no match) and
  `yuzu_scim_saml_link_ambiguous_total` (ambiguous — usually duplicate or
  stale `externalId` data in SCIM, a more actionable misconfiguration than
  ordinary IdP/SCIM drift).
- `auth.saml.link_lookup_failed` (audit, `result=failure`,
  `reason=scim_store_unavailable`) fires when a read that decides the link
  couldn't be answered (a `ScimStore`/Postgres blip) — distinct from the
  above so a store outage is never misread as "this identity has no matching
  SCIM user." Counted by `yuzu_scim_saml_link_lookup_failures_total`. The
  sign-in is refused (`auth.saml_login_failed`,
  `reason=identity_link_read_failed`) and the user retries; OIDC refuses the
  same way (`auth.oidc_login_failed`).

**Deprovision-time tripwire.** `yuzu_scim_deprovision_saml_unlinked_total`
fires when a deprovisioned resource has **zero** linked SAML identities but
a recorded login observation shows a NameID matching its `externalId` —
this is the detector that catches an **unstable**-Format NameID (one that
never reached the login-time lookup above, because the Format gate skipped
it) whose *value* nonetheless matches. **This is the tripwire for "my
CC6.8 coverage for SAML users is a false green."**

**Diagnosing "why didn't deprovisioning this user revoke their SAML
access":**

1. Check `yuzu_scim_deprovision_saml_unlinked_total` for a bump at
   deprovision time — it means the user's SAML NameID *value* matched
   their `externalId`, but their IdP's NameID `Format` was never stable
   enough to link (see the warning box above; the most common cause is a
   `transient` default).
2. If that counter is flat, check the three login-time counters for the
   affected window: `yuzu_scim_saml_link_unmatched_total` /
   `_ambiguous_total` mean a stable-Format login *did* attempt to link and
   failed (a stale/duplicate `externalId`, or the IdP's NameID value
   genuinely doesn't match what SCIM pushed); `yuzu_scim_saml_link_lookup_failures_total`
   means the check itself couldn't run that time — correlate with
   Postgres health rather than treating it as a linkage misconfiguration.
3. If none of the four counters moved for the user in question, their
   SAML login was never observed in the relevant window at all — either
   they didn't sign in via SAML in that window, or the observation write
   itself silently failed (see `yuzu_scim_saml_link_write_failures_total`
   above).

**What this does not do.** As with OIDC's D2, both signals are conditioned
on a login-then-deprovision pair actually occurring in the window you're
checking — a flat set of counters means "nothing detected yet," not
"every SAML user is provably linked." Neither signal attributes a
**stable**-Format NameID that never matches any `externalId`, if that fact
is only discovered at deprovision time — that specific case is caught by
the login-time signals above instead (they fire the moment the mismatch
is observable); true deprovision-time attribution of it is deferred to
[#3098](https://github.com/Tr3kkR/Yuzu/issues/3098).

**Rotating your IdP's entity ID strands existing links.** `saml_identity_links`
rows are keyed on `(entity_id, NameID)`. If you rotate
`--saml-idp-entity-id` (e.g. migrating to a new IdP tenant), every
previously-formed link is keyed on the *old* entity_id and will not match
new logins until each affected user signs in again (re-forming the link
under the new entity_id). A deprovision that runs after the rotation but
before a given user's first post-rotation login will not find — and
therefore cannot revoke — that user's pre-rotation-keyed session. This is
an operational caveat of the rotation, not a code defect; plan an
entity_id rotation with a brief window where you also expect to
re-validate SAML session coverage for affected users.

## SCIM links and the four-eyes person

A SCIM link also decides who counts as the same human in a four-eyes approval. An OIDC or SAML identity that is linked to a SCIM user has the person `scim:<scim id>` (the SCIM resource id), so two identities linked to one SCIM user are one human for approvals, and an administrator can set a local account to that same person (see [Who counts as the same person](instructions.md#who-counts-as-the-same-person) and the Person column in [RBAC](rbac.md#account-to-person-mapping-four-eyes)). An account with no person is compared by its account name.

- **Both sources count.** A person set by hand on an identity and the person its SCIM link gives are both used in the comparison, so a link that forms later does not split the identity from the account it was set to match. The mapping list marks such an identity `shadowed` when the two differ.
- **A change at the identity provider changes the person.** When a linked identity is linked again to another SCIM user (a later sign-in that matches a different SCIM user rewrites the link row's SCIM id), the identity's person changes with it. The product never deletes a link row (a deprovision leaves it, see below), so a `delete` row in the history records a change made directly in the database (a `TRUNCATE` of a link table is refused). Every such change is written by a database trigger into the table `account_person_store.link_change_history` (the server has no update or delete path on it; a database role with write privilege can still change it) (`principal`, `op`, `old_scim_id`, `new_scim_id`, `version`, `changed_at`); that table, not an `account_person.*` audit row, is the record of the change. See [Reconstructing who counted as the same person](audit-log.md#reconstructing-who-counted-as-the-same-person-four-eyes) for the query.
- **A residual that stays open.** A local account set by hand to `scim:X` and an SSO identity that is never set by hand read as two people after the identity provider moves that identity to another SCIM user Y. The move is in `link_change_history`. Setting both accounts by hand to one person closes it. A hand-set person belongs to one principal name: an identity the provider signs in under a new name must be mapped again unless its SCIM link gives it that same id, so the identity's `scim:<scim id>` is a good shared id.
- **Deprovisioning does not remove the person.** A SCIM resource delete or an inactive user does not delete or change the link row, so the identity keeps its `scim:<id>` person; the link is not a sign that the person is still active.
- **The triggers live on the SCIM link tables.** The account-to-person store's migration attaches two triggers each to `scim_store.identity_links` and `scim_store.saml_identity_links`; the SCIM store's own code and migrations are unchanged. A later change to the SCIM store that drops or recreates either link table removes those triggers, and the server then refuses to start until they are restored (see the [server administration guide](server-admin.md#account-to-person-store-link-triggers)). An operator who restores or migrates the SCIM store must restore the account-to-person store with it.

## Reprovisioning a returning employee

If someone leaves and is later re-hired, and your IdP re-issues a `POST`
for the same `userName` rather than reactivating the existing SCIM resource
(some IdP connectors do this after a long enough gap), Yuzu handles it
correctly: `POST` against a `userName` that matches an existing,
**already-deactivated** SCIM-provisioned account revives that account
rather than failing. You do not need to manually clean up or re-create
anything — a `409` conflict is only returned when the `userName` collides
with a **currently-active** account.

## Troubleshooting

- **IdP reports "connection test failed."** Confirm `--scim-enable` is set,
  the server is reachable over HTTPS at the configured base URL, and the
  bearer token in the IdP matches `YUZU_SCIM_TOKEN`/`--scim-token` exactly
  (whitespace/newline differences are a common copy-paste mistake).
- **Every request returns 401.** The bearer token is checked on every
  `/scim/v2/*` call including the discovery endpoints — there's no
  unauthenticated preview. Re-verify the token value configured in the IdP.
  A `401` always means the token was checked and rejected (or missing), or that SCIM is not configured / its store is not open (a boot or config state, not an outage); it is never an outage.
- **Every request returns 503 with `Retry-After: 2`.** Yuzu could not read the SCIM store, so it
  could not check the token or look up the resource (#6835). Nothing was refused and nothing was
  changed. Check `/readyz`, the `yuzu_pg_*` metrics and the server `ERROR` lines starting
  `ScimRoutes: bearer validation` or `ScimRoutes: user lookup` / `group lookup`; the IdP should
  retry. A `GET`, a list filter and the token check write no audit row; a mutating request's
  row (`failure`, detail `store_unavailable: lookup (...)`) is best effort, and in a full
  outage none can be written. See the
  [failure-mode matrix](#scim-failure-mode-matrix).
- **Provisioning fails with a 400 about `userName`.** Your IdP is almost
  certainly sending an email address as `userName` — Yuzu usernames must be
  a slug (letters, numbers, `.`, `_`, `-` only, no `@`). Remap `userName` to
  a non-email attribute in the IdP's attribute-mapping screen (see
  [Configuring your IdP's SCIM connector](#configuring-your-idps-scim-connector)
  above) and re-run the sync.
- **A user I expected to be deactivated is still active.** Two possible
  causes: (1) the account was never SCIM-provisioned (check
  `provisioning_source` via an admin) — a locally-created account is not
  reachable by SCIM deactivation by design, disable it from the dashboard
  instead; or (2) the account is `role=admin` — either promoted by a
  dashboard admin, or granted admin via [Groups → role mapping](#groups--role-mapping)
  through the configured `--scim-admin-group` — SCIM deliberately refuses to
  touch an account whose role is not `user` (see above). Remove the user
  from the admin group first (which demotes them back to `user`; if they
  are the last protected administrator the demotion is refused and the
  role stays `admin` until another active local administrator account exists AND their role is
  demoted by hand or by a later change that names them), or
  disable the account from the dashboard instead.
- **Deleting/deactivating a group-granted admin via SCIM returns 404.** This
  is expected, not a bug — see
  [Deprovisioning order matters for group-granted admins](#deprovisioning-order-matters-for-group-granted-admins).
  Remove the user from the admin group first; the deactivate/delete call
  then succeeds on the next sync. If that user is the last protected
  administrator the demotion is refused, the role stays `admin` and the
  `404` persists until another active local administrator account exists AND the user's role is
  demoted (by hand, or by a later change that names them; see "The fleet's last
  administrator is protected" and "Group role recompute: when it is
  incomplete" under
  [Deprovisioning and termination](#deprovisioning-and-termination)).
- **A Group change was reported incomplete.** The Group request itself
  succeeded (its membership write committed), but the group's
  `scim.group.created`/`updated`/`deleted` audit row says `recompute=incomplete`
  and a `scim.group.recompute_incomplete` row names the affected members per
  class (first 20 named; the count is exact). A Group change cannot be repaired
  by re-sending it for a member who has LEFT the group: the re-send never names
  that member, so it answers a clean `recompute=complete` while the member still
  holds the role. One remedy per class:
  - **Failed** (`failed=`; a demotion or a promotion): the member's role may not
    be what the groups confer. Check it in Settings > User Management; if it
    should be `user`, demote it with `POST /api/settings/users/{username}/role` with `{"role":"user"}` (the Settings table has no role button; **Access → Users and roles → Change role** does the same thing. Make the call while signed in as an administrator other than that account, because a self-target answers `403` `self_role_change_blocked`. It needs a cookie session (an account with MFA enrolled also needs a fresh step-up: a proof older than `--mfa-step-up-window-secs`, default 300 s, answers `401` with `meta.mfa_step_up_required`, and a fresh password plus TOTP login counts; an account with no MFA enrolled is not challenged under the default `--mfa-enforcement=optional`; a SAML session gets `403`) or an administrator API token (`Authorization: Bearer` or `X-Yuzu-Token`), which is never challenged for step-up; see [Changing a User's Role](server-admin.md#changing-a-users-role)) and
    revoke its sessions (Settings > User Management > Revoke sessions, or
    `DELETE /api/v1/sessions?username=<name>`, which also needs a fresh MFA step-up
    for a cookie session and, under RBAC enforcement, `UserManagement:Write`
    through an Administrator grant), then look at the store (pool
    waits, a stuck lock holder). If the role is already `user` (the role change
    applied and only the session wipe failed), the role call answers "Role
    unchanged" and does nothing else, so revoke the sessions separately.
  - **Refused demotion** (`refused=`): the last-Administrator guard kept the
    role because no other administrator exists. A second ACTIVE LOCAL account
    whose `role` is `admin` has to exist first: a grant alone, or an SSO-only
    administrator, does not unlock the demotion. Create one (Settings > User
    Management > Add User, which ignores `role`, then `POST
    /api/settings/users/{username}/role` with `{"role":"admin"}`), then demote
    the named member, signed in as the NEW administrator and not as the member,
    with `POST /api/settings/users/{username}/role` with `{"role":"user"}` (the Settings table has no role button; **Access → Users and roles → Change role** does the same thing. Make the call while signed in as an administrator other than that account, because a self-target answers `403` `self_role_change_blocked`. It needs a cookie session (an account with MFA enrolled also needs a fresh step-up: a proof older than `--mfa-step-up-window-secs`, default 300 s, answers `401` with `meta.mfa_step_up_required`, and a fresh password plus TOTP login counts; an account with no MFA enrolled is not challenged under the default `--mfa-enforcement=optional`; a SAML session gets `403`) or an administrator API token (`Authorization: Bearer` or `X-Yuzu-Token`), which is never challenged for step-up; see [Changing a User's Role](server-admin.md#changing-a-users-role)). Add User has no step-up but the role call can ask for one: if no
    administrator session can pass it, use the break-glass account. See
    [`rbac.md`](rbac.md), "If the guard refuses an action you intend", for that
    exit, and demote or remove the temporary local administrator afterwards from a
    permanent administrator account once one exists (it cannot demote or delete
    itself: `403`, audited as `self_role_change_blocked` for a demotion and
    `self_delete_blocked` for a delete). A later
    change that names the user through another group also re-derives the role.
  - **Undetermined** (`undetermined=`): a read failed, so the role was left
    untouched and it is not known whether an administrator was kept. Check each
    named member's role by hand. A re-send of the Group change works only for a
    member who is still in the group; otherwise demote it with
    `POST /api/settings/users/{username}/role` with `{"role":"user"}` (see above).
  - **Skipped promotion** (`skipped_promotions=`): the promotion was not
    attempted after an earlier write failed. Re-send a `PUT` or `PATCH`; it is
    retried while the member is still in the group. A `DELETE` can never be
    re-sent, so promote by hand if it is needed.
  - **The server stopped mid-request**: see the crash signature table in
    "Known limits of the Group role recompute", item 2. Search the log for
    `membership change committed; role recompute starting` (written at WARN, so
    present at the default level and at `--log-level warn`; also written when a
    group rename flips the admin-group match), and check the roles of the SCIM IDs
    it lists.
- **The server refuses to start after upgrading, on a fresh SCIM
  migration.** As of this release, `scim_resources.external_id` is unique
  (excluding empty values) — a pre-existing duplicate `external_id` (e.g.
  from a stale, uncleaned-up resource) fails the migration and the server
  will not boot. This applies regardless of whether `--scim-enable` is set
  on this boot. See "A duplicate SCIM `externalId` now refuses to boot" in
  [`docs/user-manual/server-admin.md`](server-admin.md#upgrade-notes) for
  the detection query and remediation steps.

## See also

- `docs/auth-architecture.md` "SCIM v2 provisioning" — full technical
  reference (endpoint list, provenance-guard design, storage decision, audit
  actions).
- [REST API Reference](rest-api.md#scim-v2-provisioning) — endpoint-by-endpoint
  wire reference.
- [Authentication](authentication.md) — OIDC/SAML SSO setup (SCIM
  provisions the account; SSO is how the account signs in).
- `docs/security-reviews/scim-groups-role-2026-07-13.md` — security review
  for Groups → role mapping (threat model, provenance-guard extension,
  deprovision-ordering decision).
- `docs/adr/2001-scim-oidc-identity-linkage.md` — the ADR behind
  [SCIM ↔ OIDC identity linkage](#scim--oidc-identity-linkage-federated-token-revocation)
  and [SCIM ↔ SAML identity linkage](#scim--saml-identity-linkage-federated-session-revocation)
  above (design rationale, the D1/D2 forks, the OIDC deny-at-login backstop
  shipped as PR3, and the SAML deny-at-login backstop shipped as PR4b).
