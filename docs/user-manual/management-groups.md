# Management Groups

Management groups organize devices into a hierarchy for scoped access control and targeted operations. They support both static membership (manually assigned) and dynamic membership (a group that stores a scope expression; Yuzu fills only some dynamic groups from it, see the concepts table below).

## Concepts

| Concept | Description |
|---|---|
| **Management group** | A named container for devices, with optional parent/child relationships. |
| **Root group** | The built-in "All Devices" group (ID `000000000000`) is auto-created on server startup. It cannot be deleted or re-parented. Every newly enrolled agent is automatically added to this group. |
| **Static membership** | Agents are explicitly added to or removed from the group by an operator. |
| **Dynamic membership** | A scope expression (e.g., `ostype == "Windows" AND tag:department == "Finance"`) is stored with the group. Yuzu does not compute members from it for any group created through the API, so add them with `POST /api/v1/management-groups/{id}/members`; only the root group is filled automatically, at enrollment. |
| **Hierarchy** | Groups form a tree. A group's own chain, from its top-level group down to it, is at most 5 groups long (the top-level group and 4 levels below it). Role assignments on a parent group cascade to all children. |
| **Service groups** | A `service` tag write no longer creates a management group. A group named `Service: {name}` on a stack built earlier is an ordinary group; see "Service Groups (leftover)" below. |
| **Visibility filtering** | Non-admin users only see agents that belong to management groups where they hold a role assignment. Global administrators see all agents regardless of group membership. |

## Root Group

The root "All Devices" group is special:

- **Auto-created on startup** -- if the group does not exist when the server starts, it is created automatically with ID `000000000000`, membership type `dynamic`, and scope expression `*`.
- **Auto-enrollment** -- when a new agent completes registration (whether via manual approval, enrollment token, or platform trust), it is automatically added to the root group.
- **Cannot be deleted** -- `DELETE /api/v1/management-groups/000000000000` returns `403 Forbidden`.
- **Cannot be re-parented** -- `PUT /api/v1/management-groups/000000000000` with a `parent_id` returns `400 Bad Request`.
- **Can be renamed** -- you may update the root group's name or description via the PUT endpoint.

## Hierarchy Example

```
All Devices (root, auto-created)
  |-- London Office
  |     |-- London Desktops
  |     |-- London Servers
  |-- New York Office
  |     |-- New York Desktops
  |-- SAP
  |-- Exchange
```

A role assignment on "London Office" applies to both "London Desktops" and "London Servers". This avoids duplicating role assignments at every level.

## Visibility Filtering

When RBAC is enabled, what a user sees in an agent list depends on the permission the list route requires:

- **Global administrators** (users with the `Infrastructure:Read` permission) see all agents.
- **Non-admin users** are narrowed to the groups they hold a group-scoped role on only by a list route that makes a per-group permission check, such as `/api/v1/devices`.
- That narrowing applies only if the group-scoped role itself carries `Infrastructure:Read`. A user whose only grant is a group-scoped `Operator` role is refused (`403`, `Infrastructure:Read`) and is not shown the group's agents.
- A leftover row of a built-in role other than `Operator` or `Viewer` shows its holder no agents: no route can create one, and the server grants nothing through one written to the database (see "Leftover rows of other built-in roles" below).
- `/api/agents` and the dashboard device list require the global `Infrastructure:Read` permission, so they do not narrow by group-scoped role: a caller without that permission is refused (`403`).
- The tag reads that answer for the whole fleet (`POST /api/v1/tags/query`, `GET /api/v1/tag-compliance` and the MCP tool `search_agents_by_tag`) admit a caller whose `Tag:Read` is held through a group and list only the agents inside that group's subtree. The single-agent tag reads (`GET /api/v1/tags`, `get_tags`) and the **Compliance by tag** dashboard panel still need a global `Tag:Read`.

> **When RBAC is disabled (the default posture):** management-group role
> assignments are **not** consulted. Every authenticated user sees the full
> enrolled agent set, matching the legacy-admin "full access" behaviour. The
> dashboard agent list, the `/api/agents` endpoint, and the Echo fleet scan all
> draw from this path. If you later **enable** RBAC, visibility immediately
> becomes role-scoped — ensure users have appropriate management-group role
> assignments *before* enabling RBAC in production (see "Enabling RBAC" in
> [`rbac.md`](rbac.md)), or operators without a role assignment and without
> the global `Infrastructure:Read` permission will see no agents.

## REST API

All endpoints require authentication (session cookie or API token). Management group operations require appropriate RBAC permissions on the `ManagementGroup` securable type.

### List All Groups

```bash
curl -s -b cookies.txt http://localhost:8080/api/v1/management-groups
```

If the store cannot be read the call answers `503` with `retry_after_ms`, never `200` with an empty list; the MCP tool `list_management_groups` answers a retryable `-32603` the same way.

All list endpoints return a paginated envelope:

```json
{
  "data": [
    {
      "id": "mg_all_devices",
      "name": "All Devices",
      "description": "Root group containing all enrolled agents",
      "parent_id": "",
      "membership_type": "dynamic",
      "scope_expression": "*",
      "created_by": "system",
      "created_at": 1742360400,
      "updated_at": 1742360400
    },
    {
      "id": "mg_london",
      "name": "London Office",
      "description": "Agents in the London office",
      "parent_id": "mg_all_devices",
      "membership_type": "static",
      "scope_expression": "",
      "created_by": "admin",
      "created_at": 1742360400,
      "updated_at": 1742360400
    }
  ],
  "pagination": { "total": 2, "start": 0, "page_size": 50 },
  "meta": { "api_version": "v1" }
}
```

### Create a Group

Creating a group is audit-first: an `attempted` audit row is stored before the group is created. If it cannot be stored the call answers `503` with `Sec-Audit-Failed: true` and creates nothing. A fault of the group store also answers `503` (with a fixed message), including a failed read of the parent group, while an empty name, a name already in use, an unknown parent or a hierarchy that is too deep answers `400`. A name over 256 bytes or holding a control character (a tab or newline, for example) answers `400` too, as does a parent id over 256 bytes or holding one (`parent group not found`); nothing is written for those. A `membership_type` other than `static` or `dynamic` (the empty string is refused on REST and MCP too; an omitted one still means `static`), a `description` over 1024 bytes and a `scope_expression` over 4096 bytes answer `400` as well, and so does a body that is not an object or that carries a `name`, `description`, `parent_id`, `membership_type` or `scope_expression` that is not a JSON string (`null` included). The Settings form shows the refusal text for the name, the parent and the membership type inline (HTTP 200, no toast) rather than answering `400`. The Settings form and the MCP tool `create_management_group` follow the same order, for both static and dynamic groups. A supervised MCP call that is refused because the audit row cannot be stored has already used its one-time approval, so retry it with a new approval. Group creation (REST, MCP and the Settings form), member add (REST and MCP) and member remove (REST only: there is no MCP remove tool, and the Settings page has no member routes) are audit-first and refused when the audit row cannot be stored: REST and Settings answer `503`, MCP a retryable internal error. Assigning and removing a group role (REST, and MCP for assigning) are audit-first too, on the same terms. Group delete (REST and the Settings page) is audit-first too, on the same terms. Group update (REST `PUT /api/v1/management-groups/{id}` and the MCP tool `update_management_group`) is audit-first too, on the same terms (see [Update a Group](#update-a-group)); the MCP tool `update_management_group` follows the same order and the same rows. The rows and their details are listed in [Audit Log](audit-log.md).

#### Static Membership

```bash
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/management-groups \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "London Servers",
    "description": "Production servers in the London data center",
    "parent_id": "mg_london",
    "membership_type": "static"
  }'
```

The `created_by` field is set automatically from the authenticated session.

Returns `201 Created`:

```json
{
  "data": { "id": "a1b2c3d4e5f6" },
  "meta": { "api_version": "v1" }
}
```

#### Dynamic Membership

```bash
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/management-groups \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "All Windows Endpoints",
    "description": "Windows endpoints (members added by hand)",
    "parent_id": "mg_all_devices",
    "membership_type": "dynamic",
    "scope_expression": "ostype == \"Windows\""
  }'
```

The `scope_expression` is stored with the group and written back by reads. Yuzu does **not** evaluate it to fill a group created this way: the new group has no members until you add them with `POST /api/v1/management-groups/{id}/members`. The expression is written in scope engine syntax, shown here for reference. Examples of that syntax:

| Expression | Matches |
|---|---|
| `ostype == "Windows"` | All Windows agents |
| `ostype == "Linux" AND tag:environment == "production"` | Linux agents tagged as production |
| `tag:department == "Finance" OR tag:department == "Legal"` | Agents in Finance or Legal |
| `NOT EXISTS tag:decommissioned` | Agents without a decommissioned tag |

### Get Group Details

Returns the group metadata plus its current member list.

```bash
curl -s -b cookies.txt \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6
```

```json
{
  "data": {
    "id": "a1b2c3d4e5f6",
    "name": "London Servers",
    "description": "Production servers in the London data center",
    "parent_id": "mg_london",
    "membership_type": "static",
    "scope_expression": "",
    "created_by": "admin",
    "created_at": 1742360400,
    "updated_at": 1742360400,
    "members": [
      {
        "agent_id": "agent_lon_srv_01",
        "source": "static",
        "added_at": 1742360700
      },
      {
        "agent_id": "agent_lon_srv_02",
        "source": "static",
        "added_at": 1742360700
      }
    ]
  },
  "meta": { "api_version": "v1" }
}
```

Note: The `members` array contains `agent_id`, `source` (either `"static"` or `"dynamic"`), and `added_at` (Unix epoch seconds). It does not include hostname or OS -- use the agent details endpoint for that information.

### Update a Group

Use `PUT` to rename a group, change its description, re-parent it, or switch between static and dynamic membership. Only the fields you include in the request body are changed; omitted fields keep their current values.

#### Rename a Group

```bash
curl -s -b cookies.txt -X PUT \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6 \
  -H "Content-Type: application/json" \
  -d '{
    "name": "London Production Servers",
    "description": "Renamed from London Servers"
  }'
```

#### Re-parent a Group

Move a group under a different parent:

```bash
curl -s -b cookies.txt -X PUT \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6 \
  -H "Content-Type: application/json" \
  -d '{
    "parent_id": "mg_new_york"
  }'
```

**Cycle detection:** If the new parent is a descendant of the group being updated, the server returns `400 Bad Request` with `"re-parenting would create a cycle"`. The check and the update run in one transaction that locks the group and the new parent's ancestors, so of two concurrent re-parents that would form a cycle together (A under B and B under A) one commits and the other is refused with the same `400`. A re-parent briefly locks the new parent's ancestor chain and the group it moves (`FOR NO KEY UPDATE`): concurrent re-parents and deletes of those groups wait for it, bounded by the pool's lock timeout (10 s by default, after which the waiter gets a `503`), while agent registration, member adds and role grants on those groups are not blocked, unless the same update also renames the moved group (the name is a unique key, so that update takes a stronger lock on the moved group's own row and an add, a grant or a child create on that one group waits until the re-parent commits, bounded by the same lock timeout; the new parent and its ancestors are unaffected). Unlike a delete, an update whose commit the database does not acknowledge is not settled by asking the database how the transaction ended: the call answers the same `503` as a failed update (and the audit trail records a `store_error` failure), although the update may have been applied, so `GET` the group before retrying. For example, you cannot move "London Office" under "London Desktops" because "London Desktops" is already a child of "London Office".

**Root group restriction:** The root "All Devices" group cannot be re-parented. Attempting to set `parent_id` on the root group returns `400 Bad Request`.

**Depth limit:** A group's own chain, from its top-level group down to it, is at most 5 groups long (a top-level group and 4 levels below it). Creating a group under a parent that already sits 4 levels below its top-level group, and re-parenting a group so that it would, are refused with `400 maximum hierarchy depth (5) exceeded`. Re-parenting checks the moved group's own depth, not the height of its subtree, so moving a group that has descendants can leave a chain longer than 5. Before #8952, create admitted a sixth group in the chain; trees built that way are left as they are.

#### Convert to Dynamic Membership

```bash
curl -s -b cookies.txt -X PUT \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6 \
  -H "Content-Type: application/json" \
  -d '{
    "membership_type": "dynamic",
    "scope_expression": "ostype == \"Linux\" AND tag:environment == \"production\""
  }'
```

Returns `200 OK`:

```json
{
  "data": { "updated": true },
  "meta": { "api_version": "v1" }
}
```

Switching to `dynamic` stores the expression but does not compute members. The existing members stay as they are and nothing adds or removes members from the expression afterwards.

#### The update is audit-first (REST and MCP)

A re-parent changes the reach that every role granted on an ancestor group extends to, so `PUT /api/v1/management-groups/{id}` stores an `attempted` `management_group.update` audit row before it changes anything. If the row cannot be stored the call answers `503` with `Sec-Audit-Failed: true` and the group, including its name and parent, is unchanged; retry once the audit log is available. The permission and the session are checked again after the `attempted` row. A refusal that needs no write to decide answers first and writes no row: no `ManagementGroup:Write` permission (`403`), a group id over 256 bytes or an unknown group (`404`), a group that cannot be read (`503`), a malformed body or a field that is not a string (`400`), a body that names none of `name`, `description`, `parent_id`, `membership_type` and `scope_expression` or that carries any other field than the read-only `id`, `created_by`, `created_at`, `updated_at` and `members` (`400`; those five are accepted and ignored, and so is a body `id` that differs from the URL: the group is the one in the URL), a `membership_type` other than `static` or `dynamic`, a `description` over 1024 bytes or a `scope_expression` over 4096 bytes (`400`), a new name over 256 bytes or holding a control character (`400`), a parent id over 256 bytes or that names no group (`400`), a parent that cannot be read (`503`), re-parenting the root group, a cycle or a hierarchy that is too deep (`400`). After the `attempted` row, a name another group holds answers `400` with a `failure` row (`name_conflict`), a store fault answers `503` with a fixed message and a `failure` row (`store_error`), and a group deleted in the meantime answers `404` with a `failure` row (`group_not_found`). A lost `success` row keeps the update and marks the response `Sec-Audit-Failed: true`. Every row has the group id as its `target_id`. The `attempted` row carries the group name the update leaves as its `detail`. The `success` row, and the failure rows written after the store was called, carry the fields that changed, old to new (`parent_id`, `membership_type`, `scope_expression`; a description records only `description=changed`), then the name, for example `parent_id=<old>-><new> name=<name>`: each value is cut at 96 bytes and a space, `=`, `,` or control character in it is shown as `_` (see [Audit Log](audit-log.md)). The MCP tool `update_management_group` writes the same rows in the same order, and a refused `attempted` row is a retryable internal error. Its checks before the `attempted` row are its own and weaker than REST's: it reads the group fail-soft, so a group that cannot be read is refused as `group not found` (before any row), and a parent that does not exist is not refused until the store does it after the `attempted` row, as a `validation_refused` failure row.

#### A parallel edit is refused

The update reads the group, merges the change and writes it back, and the write lands only while the stored group still equals what the call read (name, description, parent, membership type and scope expression). If another update got there first, nothing is written and the call answers `409` (REST) or invalid params (MCP) with `group changed since it was read; read it again and retry`, and a `management_group.update` `failure` row with the detail token `conflict` is written. Read the group again and repeat the change. There is no client-supplied precondition (`If-Match`).

### Delete a Group

```bash
curl -s -b cookies.txt -X DELETE \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6
```

Returns `200 OK`:

```json
{
  "data": { "deleted": true },
  "meta": { "api_version": "v1" }
}
```

The delete is audit-first: if the `attempted` audit row cannot be stored the call answers `503` with `Sec-Audit-Failed: true` and deletes nothing. The Settings page delete follows the same order and writes the same rows. See "Service Groups (leftover)" below for what the delete takes with it.

#### Collection settings the delete removes

A group's [collection settings](daily-sync.md#collection-settings) and their change history (which record the user names of the writers) live in a separate schema with no foreign key to the group, so the group delete itself does not remove them. After the delete has been confirmed and its audit rows are written, the server runs one more pass that removes the settings and history of every group the database no longer lists: the deleted group, every group below it, and any leftovers of earlier deletes. A pass removes at most 200 groups, lowest id first; if more remain, later passes remove them (the next group delete, or a restart once a non-root group exists), so deleting a very large subtree can leave some documents until then.

A pass also refuses to remove anything when the missing groups (a missing group is one that holds settings but is absent from the groups table) are more than 50 AND more than half of the missing groups plus the live groups whose settings are at least a day old. With the shipped numbers that is: more than 50 missing, and more missing groups than live groups holding settings written at least a day ago. This is the same would-wipe rule as at start-up, decided in the same statement and on the same database snapshot as the removal, over the settings table only, and judged on the database clock. A live group counts toward that comparison only once its settings were last written a day ago or more, so groups created or written in the last day (for example a tree re-created after a loss) do not raise the bar, and a live group with no settings row never counts. The age is the database clock's: a database clock stepped forward ages rows early. A deployment whose live settings were all written within the last day, and which has more than 50 missing groups, therefore declines until they age, and a day later it removes the set only if the aged live groups then equal or outnumber the missing groups (60 missing groups against 100 live groups written yesterday are removed a day later; 60 missing against 40 live groups are declined for as long as that holds). A refused pass counts `result="would_wipe"` on `trigger="group_delete"` and logs a WARN that names the first 50 missing group ids, and nothing is removed. A delete that empties the tree down to the root is judged by this rule alone (the root-only guard admits it), so it declines with more than 50 missing groups and more missing groups than live groups holding settings at least a day old.

A refusal lasts as long as the rule holds, and the rule can stop holding with no operator step. That is what a very large legitimate delete looks like when few other groups hold settings: its documents are retained for as long as the rule holds, and no bulk pass removes them while it does (the start-up pass applies the same rule, and no setting overrides it). Every later group delete is declined as well, so each later delete's own settings and history, which carry the writers' user names, join the retained set. Once the rule stops holding (the missing groups are reduced to the threshold one group at a time, see "When the collection settings cleanup fails", or the live groups whose settings are at least a day old come to equal or outnumber the missing groups, which the passage of time alone can bring about, for example a day after a lost tree is re-created by hand with settings) the next start-up or group-delete pass removes the whole set, 200 groups per pass, with no operator step, and it cannot be undone except from a backup. Any successful settings write, even one that saves the same content, stamps its group as freshly written for a day, so a job that writes every group's settings daily keeps the aged count low: that keeps a refusal in place or brings one on, and deletes nothing. A settings row another transaction holds at that moment is skipped and kept with its history. The pass is best effort: it never changes the answer or the audit rows of the delete, and a failure is logged and counted in `yuzu_server_collection_settings_orphan_sweep_total` with `result="failed"`. The removal cannot be undone except from a backup, and it writes no audit row: it is counted and logged (the server log names the removed group ids, the first 50). The `software_estate.collection_settings.update` audit rows keep every earlier write's before and after text and the group id for the audit retention window (365 days by default), and the `management_group.delete` rows keep the delete's attempted and outcome rows. A settings write that races a delete is cleaned up right after the write.

A delete whose commit was not acknowledged, and a retried delete that finds the group already gone (`404`), run no general pass but do remove that one group's settings and history if the group is absent, so a lost reply does not leave them behind; this single-group cleanup has no would-wipe check, because it names one group. A restart also runs the pass and reaps what a crash left once a non-root group exists and the would-wipe rule does not decline it: when the root group is the only group left, the start-up pass declines (`result="guard_declined"`) and the leftovers stay until a later start-up or group-delete pass runs with a non-root group present and the rule allows it. (A group delete that empties the tree to the root is the exception on the request path: it is judged by the would-wipe rule alone.)

**Backup and restore.** Because the removal is irreversible except from a backup, dump and restore the WHOLE database (both schemas in one `pg_dump`) with the server stopped. Restoring only the groups schema from an older backup, or losing part of the groups table while the root group survives, makes the next restart or group delete remove the settings and history of every group the table no longer lists, unless the would-wipe guard declines: up to 200 groups per pass and up to 2000 per start. Every cleanup pass (each start-up pass and the pass after a group delete) declines when the missing groups are more than 50 and more than the live groups whose settings are a day old or more (`result="would_wipe"`, with a WARN in the log; at start-up the missing groups are counted over settings or history). What remains is a threshold, not a bound: a loss of up to 50 missing groups, or of as many as the number of live groups holding settings at least a day old when that is more, is removed in full (200 groups per pass), and live groups whose settings reach a day of age (the passage of time alone is enough) can raise the threshold later. The single-group cleanup after a settings write and after a retried delete has no such check, but it names one group.

#### When the collection settings cleanup fails

Two alerts point here: `YuzuCollectionSettingsBootSweepFailed` (the cleanup pass at server start ended `failed` or `would_wipe`) and `YuzuCollectionSettingsSweepFailing` (three or more passes of one request-path trigger failed in a day on one server: `failed` for `group_delete`, `put_recheck` or `delete_retry`, and also `would_wipe` for `group_delete`; the first and second in a day are a log line only).

1. Before you restart the server or delete any group, list the groups with `GET /api/v1/management-groups` and confirm none is missing. A restart or a group delete removes the collection settings and history of every group the database does not list, unless the would-wipe guard declines: up to 200 groups per pass and up to 2000 per start, and the removal cannot be undone except from a backup.
2. Read the log line `CollectionSettingsOrphanOwner: <trigger> pass failed: reason=<...> sqlstate=<...>`. SQLSTATE `55P03` or `57014` means a lock was held or a statement ran too long (contention). `reason=no_connection` means no database connection was free: check the Postgres pool first.
3. A failed pass loses nothing: the settings and history of deleted groups stay until a later pass succeeds. If the groups are intact and Postgres is healthy, restart the server. `YuzuCollectionSettingsBootSweepFailed` reads the start-up counter and keeps firing until the next restart whose start-up pass succeeds; waiting for the next group delete does not clear it (that delete runs a request-path pass, which has its own counter). At start-up a deployment whose only group is the root never raises `would_wipe`: its start-up pass is the normal `guard_declined`, however many leftovers it holds, and the decision is made once, on the same database snapshot as the count, so a group created at that moment cannot turn the pass into a reap. (A group delete that empties the tree to the root is a different case: the request-path pass has no such start-up guard and is judged by the would-wipe rule alone, see step 5.) The start-up log line `pass declined by the guard` and the `boot sweep finished` line carry `(orphans <n>, live groups with settings at least 1 day old <m>)`; when the root is the only group but more than 50 groups still hold settings or history, the line is a WARN (`the groups table has only the root group (or no root row) but <n> groups' collection settings or history exist`), which is the sign of a groups table that was lost or restored. No alert or metric label marks it: read the log, and follow step 4 if the groups should exist.
4. `would_wipe` at start-up means a pass at start refused to remove anything because more than 50 groups, and more than half of the missing groups plus the live groups holding settings a day old or more, are missing from the groups table (it is only decided when the root group and at least one other group exist). The WARN `boot pass DECLINED (would wipe): orphans <n>, live groups with settings at least 1 day old <m>` lists the first 50 missing group ids and says this pass reaped nothing (an earlier pass of the same start-up may have removed a batch). Verify the groups. If they were lost, restore the whole database (both schemas) from one dump, with the server stopped; never restore the groups schema alone. Do not delete groups or restart repeatedly until the groups are verified: a restart declines again for the same reason while the rule holds, and a group delete is judged by the same rule on its own snapshot (see step 5). **A decline is not permanent, and nothing announces its end.** It holds while the missing groups are more than 50 and outnumber the aged live groups (the live groups whose settings are at least a day old), and while it holds every later group delete is declined too (its own settings and history join the missing set). It ends in three ways: a restore of the whole database from one dump; the single-group cleanup, below, bringing the missing groups to 50 or fewer or to no more than the aged live groups; or the aged live groups growing to equal or outnumber the missing groups. The third needs no step by anyone: live settings written recently age into the count as time passes, for example a day after you re-create a lost tree by hand with settings. The next start-up or group-delete pass then removes the whole set, irreversibly and with no operator step. Do not park an incident on the strength of a decline: restore, or clean up per id, first. A job that writes every group's settings daily keeps the aged count low (a successful settings write stamps its group as fresh for a day) and so keeps a decline in place or brings one on; that deletes nothing. The single-group cleanup: `DELETE /api/v1/management-groups/{id}` for a missing group's id (it needs `ManagementGroup:Delete`) answers `404` and removes that group's settings and history. It cannot be undone except from a backup, it runs no would-wipe check, and it writes no audit row (the server log records it: `delete_retry pass reaped groups=1 ... group_ids=[<id>]`), so use it only for groups you meant to delete, never to clear a decline after a loss (restore instead), and never for an id that `GET /api/v1/management-groups` lists, because that call deletes a live group. Do it once per id; each removal reduces the missing set by one, and the set is released to the bulk passes only when it falls to 50 or fewer, or to no more than the number of aged live groups. The `404` does not log the remaining ids; a fresh list of the first 50 remaining ids (lowest first) is logged by the decline of the next group delete that succeeds, and by a restart's start-up pass. The decline WARN lists only the first 50 ids; the full set is the `target_id` of the `software_estate.collection_settings.update` rows in the audit trail: `GET /api/v1/audit?action=software_estate.collection_settings.update` (it needs `AuditLog:Read`; the audit retention window is 365 days by default). A page holds at most 1000 rows (`limit`), so page with `offset` (0 to 10000) and the `since` and `until` bounds (epoch seconds) when more are needed; each write attempt adds a `requested` row and an outcome row, so a group appears more than once. Subtract the ids that `GET /api/v1/management-groups` lists. What is left is a superset of the missing set: it includes groups reaped earlier and groups whose write was refused, and a `DELETE` for such an id answers `404` and changes nothing. A group whose settings were never written through that route, or whose rows aged out of the audit window, will not appear there. `YuzuCollectionSettingsBootSweepFailed` clears only when the missing groups fall to 50 or fewer (or to the number of aged live groups or fewer) AND a restart's start-up pass then succeeds. Deleting groups does not bring that about: a group delete is declined by the same rule, and its own settings join the missing set. Creating groups with settings, or re-creating a lost tree by hand, to raise the count helps only once those settings are a day old, and it would then let the next pass remove the whole set irreversibly: decide on a restore first, and do not do it to clear an alert. While a set is being held, every later group delete is declined whatever its size, and its rows join the set; batching the deletes in groups of 50 or fewer does not avoid that (before a set exists, a planned large delete of 50 or fewer missing groups at a time stays at or under the floor and is not declined). No setting forces the pass: ask support, or accept the alert. The alert sums `failed` and `would_wipe` for the start-up pass, so a silenced `would_wipe` also hides a later start-up `failed`: read the start-up log lines, not only the alert.
5. `would_wipe` on `trigger="group_delete"` (the alert `YuzuCollectionSettingsSweepFailing`, three or more in a day on one server; the first and second are a log line only) means a pass after a group delete refused to remove anything for the same reason as step 4. The log line `group_delete pass DECLINED (would wipe): orphans <n>, live groups with settings at least 1 day old <m>` gives the two counts, names the first 50 missing group ids, and says nothing was deleted. Verify the groups with `GET /api/v1/management-groups`. If the groups table was lost or restored from an older backup, restore the whole database from one dump with the server stopped, and do not delete groups until that is verified. If a very large subtree was deleted on purpose, its settings and history are retained for as long as the rule holds, every later group delete is declined as well (its own settings and history, which carry writer user names, stay too), the start-up pass applies the same rule, and no setting forces a removal. The only per-group exit is the single-group cleanup of step 4 (a `DELETE` of one missing group's id that answers `404`, once per id; the ids come from the log line and, beyond the first 50, from the audit trail as described there). Once the missing groups are 50 or fewer, or no more than the aged live groups, the next start-up or group-delete pass removes the rest in bulk. A delete that empties the tree down to the root is judged by the rule alone (with more than 50 missing groups and more missing groups than live groups holding settings at least a day old it is declined). A decline writes no row and changes no reply: the group delete itself succeeded. `YuzuCollectionSettingsSweepFailing` counts declines over the last day, so it resolves itself a day after the last decline although the set may still be retained and every later group delete still declines: the log lines are the record, not the alert state. The alert covers a PARTIAL loss with the root group surviving; a groups table with no root row at all is `result="guard_declined"` (a WARN in the log on the request path, no alert), and at start-up a table with only the root group left is a log line too (step 3).
6. If the start-up pass fails with `57014` on every restart, the groups table is very large (the history scan reads the group ids of the whole history table on every start and has a 5 s limit, which it reached at roughly 100,000 groups when this was estimated; the statement now reads the settings and history group ids once for both the verdict and the candidate list, and the figure was measured before the would-wipe verdict was in the statement and has not been re-measured). Escalate.

The start-up pass runs before the server opens its listener and logs `boot sweep starting` and `boot sweep finished`. It took about a second in the one measurement made, before the would-wipe verdict was in the statement (not re-measured). Each pass waits at most 1 s for a lock and 5 s for its statement (plus the wait for a database connection), and a start with a backlog runs up to 10 passes, so allow a longer pause on such a start. Two replicas starting at the same time are safe (a row the other replica holds is skipped), but the second can log a failed start-up pass (`55P03` on a group that has history rows only) and raise `YuzuCollectionSettingsBootSweepFailed` when nothing is wrong; nothing is lost, and the next start or group delete finishes the work.

#### Role grants the delete removes

The delete removes every role grant held on the group and on each group below it. The server locks the group and the groups below it, reads those grants and deletes in one transaction. The lock is repeated until two passes lock the same groups (at most four passes; if the set has not settled the delete is refused): a group that committed under the group while an earlier pass waited is found by the next pass and locked, and once the set has settled a grant added to a locked group, or a group created or moved under one, waits for the delete, so it is listed if it committed first and is refused (its group is gone) if it did not. The delete and a re-parent lock rows in the same order (ids ascending within a pass), so they cannot wait on each other in a cycle on a first pass; when a later pass is needed (a group was created or moved under the subtree at that moment) the new rows are locked after the ones already held and a deadlock between the two is possible, in which case the database aborts one side and the call answers the fixed `503` (nothing deleted or moved). The locks are held until the transaction ends, so a delete behind a slow transaction on the same groups waits for it, up to the pool's lock timeout (10 s by default). If the read, or the delete, fails, the transaction rolls back: nothing is deleted, the call answers `503` and the `attempted` row is followed by a `failure` row (`store_error`). Before any retry, `GET` the group and its roles: a `503` normally means nothing was deleted, but when the database does not acknowledge the commit the server asks it how the transaction ended (`pg_xact_status`): `aborted` is `store_error` (nothing was deleted by this request); `committed` with the group read back as gone is recorded as a delete; any other answer (the status is unavailable or not yet known, or `committed` with the group still there or unreadable) is `outcome_unknown` and the group may have been, or may yet be, deleted. A commit still in progress can land later, so a `GET` that shows the group present proves nothing for a while: re-check after a short wait. A transaction id reused after a failover that lost WAL could answer `committed` for a different transaction; only the group-present check guards that, and it is not closed. A lookup that cannot be made or fails (no connection, a refused call) is tried once more; an answer that returns a status, including NULL, is not retried. Every delete whose commit was not acknowledged is counted by how it was settled in `yuzu_server_mgmt_group_delete_unconfirmed_total{outcome="committed|rolled_back|unknown"}`; a rising `unknown` means an operator should check the group (there is no shipped alert for it). After the delete and its own `success` row, it writes one `management_group.role_cascade_removed` audit row per grant, with `target_id` the group the grant was held on and `detail` `<principal_id>:<role_name>; cascade_of=<deleted group id>` (a space, `=`, `,` or control character in a principal or role is shown as `_`; the principal type is not recorded). That verb is never used for a deliberate unassign, so the trail cannot confuse the two. These rows are the list of who lost access; the `attempted` row carries only the member and descendant counts, and the `success` row adds `roles_removed=<n>`, the number of grants removed, so a shortfall of rows is visible. At most 500 grant rows are written; if there are more, one further row with `detail` `roles_truncated=<n>; cascade_of=<deleted group id>` says how many were not. A row that cannot be stored keeps the delete and marks the response `Sec-Audit-Failed: true`, and the rows after it are not written; the grants left without a row are written to the server log at error level (the group id, the rows written, the total, and at most 20 of the grants as `group:principal:role`). Per-grant rows exist only for a delete that was confirmed; a `503` writes none. If the group turns out to be gone after an `outcome_unknown`, who lost access is only in the server log, in the error line `management_group.role_cascade_removed: group <id> ... outcome is not confirmed`, which names at most 20 grants as `group:principal:role`.

The root "All Devices" group (ID `000000000000`) cannot be deleted. Attempting to do so returns `403 Forbidden`:

```json
{
  "error": "cannot delete root group",
  "meta": { "api_version": "v1" }
}
```

**Warning:** Deleting a group cascade-deletes all child groups, their membership records, and their role assignments (enforced by foreign key constraints), and the server then removes their collection settings and settings history (at most 200 groups per pass; a later group delete or a restart removes any remainder, unless the pass declines a very large set as a would-wipe, in which case the set is retained and later deletes are declined too; see "Collection settings the delete removes" above). Member agents themselves are not deleted -- only their group associations are removed. Reassign child groups to a new parent before deleting if you want to preserve them.

### Add a Member

```bash
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6/members \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "agent_lon_srv_03"
  }'
```

Returns `201 Created`:

```json
{
  "data": { "added": true },
  "meta": { "api_version": "v1" }
}
```

An agent id with no enrolment record is still added, so you can place a device in a group before it first appears. Whether the id has an enrolment record (pending, approved or denied) is recorded on the success audit row (`agent_known=<1|0|unreadable>` as the last token of its `detail`; filter on `result=success` before parsing it, see [Audit Log](audit-log.md)), not returned in the response. Matching is exact, letter case included, so an id in the wrong case is still added and reads `agent_known=0`. The flag is a point-in-time lookup and is not evidence that the device is enrolled; `0` is also the normal value when you stage a membership ahead of the device, so it does not by itself protect a group's scope. An `agent_id` over 256 bytes answers `400` and writes nothing.

Adding and removing a member, and assigning and removing a role, are audit-first like creating a group: an `attempted` audit row is stored before the change, and if it cannot be stored the call answers `503` with `Sec-Audit-Failed: true` and changes nothing. Deleting a group is audit-first too (see [Delete a Group](#delete-a-group)). Updating a group is audit-first too (REST and MCP); see [Update a Group](#update-a-group).

This endpoint is intended for static membership groups. For a dynamic group the server computes members only for the root group (filled at enrollment); for any dynamic group created through the API, members are not computed from the scope expression.

### Remove a Member

```bash
curl -s -b cookies.txt -X DELETE \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/a1b2c3d4e5f6/members/agent_lon_srv_03
```

Returns `200 OK`:

```json
{
  "data": { "removed": true },
  "meta": { "api_version": "v1" }
}
```

Only removes static membership records. A dynamic entry, such as the member snapshot of a leftover `Service: {name}` group an older build created, is not removed by this endpoint. The root group's enrollment rows are static, so this endpoint removes one (the agent rejoins the root group at its next registration). `removed` is `false`, with a `200`, when nothing matched: an absent member, an absent group or a dynamic entry.

The removal runs as one short transaction that gives up on a row lock held by another transaction after 2 s, and on any one statement after 3 s, instead of waiting out the database pool's 10 s and 30 s defaults. A call that does not complete answers `503`. Usually the member is still there; but when the database did not acknowledge the COMMIT the removal may have landed. The call is idempotent, so repeat it: a repeat after a removal that had landed finds no row and answers `removed` `false`, and a decommission repeated after one that had landed records no groups in its evidence (`management_group_memberships.groups=0:`), although the device did leave its groups. The same bounds apply to the membership removal of a device decommission. Each such failure is counted on `yuzu_server_mgmt_group_member_write_fault_total{method,reason}` (see [Metrics](metrics.md)), by reason: a lock timeout, a deadlock, a cancelled statement, no connection, a COMMIT the database did not acknowledge (the removal may have landed; the call is idempotent), or another fault. The idle-in-transaction cut usually counts as one of those other faults (one the client first meets at its COMMIT reads as an unacknowledged COMMIT instead): the removal transaction is also bounded at 15 s without a statement (a lower non-zero database setting is kept), so a vanished client cannot hold the group locks and block a group delete indefinitely; the server disconnects it. The decommission removal first locks the group rows the device belongs to, in id order, and only then deletes the device's membership rows in those groups. That narrows the lock cycles that involve a membership row but does not remove them: the locks are ordered only within one statement, so a group delete running at the same moment can still deadlock with it, in which case the database aborts one of the two (once its `deadlock_timeout` elapses before the 2 s lock timeout; with a longer `deadlock_timeout` both can instead answer a lock timeout) and an aborted call answers a retryable fault.

### Decommissioning a Device

`DELETE /api/v1/sle/agents/{agent_id}` (see [REST API](rest-api.md#software-licensing-sle)) removes the device from every management group it belongs to when the removal starts, in one short transaction: static and dynamic memberships and the root group alike. The transaction first locks those group rows (ascending by id, so a group delete cannot reach them meanwhile), then removes the device's membership rows in exactly those groups; a membership added to a group the device was not in at that point is not removed by this call. The response's `stores` map reports this as `management_group_memberships`. Only the membership rows are removed. The groups, their role assignments and the device's tags are not touched, and neither is its enrolment, so the same agent id is accepted again on its next registration (under the default `--agent-reregistration-proof=audit`; under `enforce` an agent without its current certificate needs a fresh single-use token, and decommission does not revoke that certificate) and is added back to the root group only, on a best-effort basis; the other groups it was in are not restored. Stop the agent first. The removal is a point in time: an operator adding the id to a group can put it back in a group after the DELETE returned. A device that is decommissioned but still connected belongs to no group until it registers again, and an agent that registers while the DELETE runs can lose its All Devices re-add to that DELETE. Until it is added back to its groups, group-targeted compliance policies, group-scoped Guardian and dispatch reach, group-scoped visibility of its quarantine record and group-scoped collection settings no longer cover it (a running agent is pushed the All Devices settings document if one is stored, otherwise the built-in default, once its cached membership expires, about ten minutes), and it drops out of the matching compliance counts. With RBAC enforcement off, the callers that read the legacy group visibility directly (destructive-class targeted dispatch on the generic routes, the dashboard execute console, instruction execute, and Echo scan) answer "no visible target" for it; the main device lists are not affected. To bring the device back sooner, add its id to the All Devices group with `POST /api/v1/management-groups/000000000000/members` (body `{"agent_id": ...}`; needs the global `ManagementGroup:Write`). The All Devices rejoin at registration is best effort: Register does not fail if it cannot be written. The groups the device left are recorded, best effort, in the `sle.agent.decommission` outcome audit row as `management_group_memberships.groups=<n>:<ids>` (if that row cannot be stored the response carries `Sec-Audit-Failed` and the list is lost; the server log also notes them; the ids are collected inside the removal transaction; if building the evidence text fails after the commit, which takes an out-of-memory condition, the row reads `<n>:unrecorded`, or has no `groups=` token at all, and then neither the row nor the log has the ids); read them from that audit row if you need to restore the device to the same groups; they cannot be read back from the device afterwards.

## Role Delegation

Management groups serve as the scoping boundary for RBAC. You can assign roles to principals within the context of a specific group, so the permissions only apply to devices in that group (and its children).

### List Role Assignments for a Group

```bash
curl -s -b cookies.txt \
  http://localhost:8080/api/v1/management-groups/mg_london/roles
```

```json
{
  "data": [
    {
      "group_id": "mg_london",
      "principal_type": "user",
      "principal_id": "jane.doe",
      "role_name": "Operator"
    },
    {
      "group_id": "mg_london",
      "principal_type": "group",
      "principal_id": "london-desktop-team",
      "role_name": "Viewer"
    }
  ],
  "meta": { "api_version": "v1" }
}
```

Listing needs global `ManagementGroup:Read` and `UserManagement:Read`: the list shows who holds which role, and a role held on the group does not admit the caller. It lists every stored row, a leftover row of another built-in role included.

### Add a Role Assignment

Only `Operator` and `Viewer` roles can be delegated via this endpoint. Assigning other roles (e.g., `ITServiceOwner`) returns `403 Forbidden`. A `principal_id` over 1024 bytes returns `400` (the access review attests a group role by that id and cannot attest a longer one). A group that does not exist returns `404`. Assigning is audit-first: an `attempted` audit row is stored before the role is assigned, and if it cannot be stored the call answers `503` with `Sec-Audit-Failed: true` and assigns nothing (the MCP tool answers a retryable internal error). The caller must hold global `ManagementGroup:Write`; a role held on the target group does not admit the caller. A service-scoped API token is refused outright; the same applies to removing role assignments, and to listing them, which needs global `ManagementGroup:Read` and `UserManagement:Read`.

```bash
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/mg_london/roles \
  -H "Content-Type: application/json" \
  -d '{
    "principal_type": "user",
    "principal_id": "jane.doe",
    "role_name": "Operator"
  }'
```

Returns `201 Created`:

```json
{
  "data": { "assigned": true },
  "meta": { "api_version": "v1" }
}
```

Jane now has Operator permissions for all devices in "London Office" and its child groups ("London Desktops", "London Servers").

### Remove a Role Assignment

```bash
curl -s -b cookies.txt -X DELETE \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/mg_london/roles \
  -H "Content-Type: application/json" \
  -d '{
    "principal_type": "user",
    "principal_id": "jane.doe",
    "role_name": "Operator"
  }'
```

Returns `200 OK`:

```json
{
  "data": { "unassigned": true, "removed": true },
  "meta": { "api_version": "v1" }
}
```

`removed` is `false` when no such assignment existed (the call is idempotent and still answers `200`, also for a group that does not exist, so a row that names a deleted group stays removable). Removing is audit-first: an `attempted` audit row is stored before the removal, and if it cannot be stored the call answers `503` with `Sec-Audit-Failed: true` and removes nothing.

The caller must hold global `ManagementGroup:Write`; a role held on the target group does not admit the caller (`403`). It removes a row of any role name, a leftover row of another built-in role included (see "Leftover rows of other built-in roles" below). No MCP tool removes a group role assignment (`unassign_rbac_role` removes fleet-wide grants only).

### Leftover rows of other built-in roles

No route and no MCP tool can create a group-scoped assignment of a built-in role other than `Operator` or `Viewer`: the role routes accept only those two, and the store refuses `Administrator`, `PlatformEngineer`, `ApiTokenManager`, `ITServiceOwner`, `Reviewer` and `ForensicsAnalyst` at group scope. A row of one of these roles written straight to the database grants nothing, but a deny on its role still applies (no route writes a deny on a built-in role, so such a deny exists only after a direct database write). The row gives its holder no scoped permission, no device visibility, no dispatch reach, no admission to a list read, no right to administer group roles and no right to mint a service-scoped token. That holds for a row held by a user and for a row held through an RBAC group. The match is on the role name, exact byte for byte; a custom role with any other name works on a group as its permissions say. Fleet-wide assignments of these roles are not affected, and `ITServiceOwner` is still the seeded role that bounds what a service-scoped token can reach (that ceiling is described in [RBAC](rbac.md)).

The row is still stored and still shown. `GET /api/v1/management-groups/{id}/roles` and the MCP tool `list_management_group_roles` list it, the access review export lists it (read it as a leftover to remove, not as a live grant), and deleting its group records it among the grants the delete removes. A holder of global `ManagementGroup:Write` removes it with `DELETE /api/v1/management-groups/{id}/roles` (body: `principal_type`, `principal_id`, `role_name`); deleting the group removes it too. Removing it also lifts any deny that its role carried on that group. With RBAC enforcement off the row now makes no difference: the legacy role decides who can list, assign and remove group roles, and device visibility is the full enrolled fleet. For how to find and remove such a row, see the entry in [Upgrading](upgrading.md).

### Group role assignments in the access review

A role assigned on a management group is listed by the periodic access review (SOC 2 CC6.2), alongside the fleet-wide role grants. The access-review export (`GET /api/v1/access-reviews/export`, MCP `export_access_review`), a campaign opened with `POST /api/v1/access-reviews`, the Access page's **Current grants** table and the Settings grants table all read the fleet-wide and the group role grants together. A principal whose only grant is a role on a management group appears.

- **One row per principal per scope.** A principal that holds a role fleet-wide and a role on a group has two rows. Each row has `scope` (`fleet` or `management_group`), `scope_group_id` and `scope_group_name`, and its own `roles` and `effective_permission_count`: the count is the distinct allow permissions of that row's roles (on a group row, not those of a built-in role other than `Operator` or `Viewer`).
- **Descendants.** The permissions of a group row apply to that group's devices and to the devices of its descendant groups, and only while RBAC enforcement is on: with it off, device visibility falls back to every enrolled agent and group roles do not narrow it. One exception: a row of a built-in role other than `Operator` or `Viewer` grants no permission on any device (see "Leftover rows of other built-in roles" above). The export still lists such a row, but does not count that role's permissions in `effective_permission_count`; read it as a leftover to remove. The export is assignment evidence at the moment it is pulled, not a historical record of which devices a grant reached: it does not freeze the group hierarchy or the membership.
- **A group that holds a role is one row.** If an IdP group or an RBAC group holds a role (on a management group or fleet-wide), the export lists that group as one row. Its members are not listed, so a person's access through such a group is not on that person's own row.
- **A group id is not an incarnation.** A management group's id can be reused after the group is deleted and created again. A campaign freezes each group grant with the id and the group's name at the time it opened, and nothing reads the live group afterwards; identify a frozen group grant by its id, its frozen name and the campaign's open time. A row whose group name is blank, or whose group row cannot be found (the database ties a group role row to its group, so that case means the tie was bypassed), is shown as "Group: name unavailable (<id>)". For a blank name, look the id up with `GET /api/v1/management-groups/{id}`; for a missing group row the id is the only identifier, and that lookup returns `404`. Deleting a group deletes its role rows, so a deleted group's grants stop being listed. A group's name is operator-chosen text, so a group named like that rendering reads the same; the id is in the cell's tooltip and in the CSV.
- **The root group reaches every device.** The root "All Devices" group (id `000000000000`) holds every enrolled device, and a group role applies to a group's descendants, so a role on the root group reaches every device even though its `scope` is `management_group`, not `fleet`.
- **Who holds role X.** Filter the export by `roles`, and keep the `management_group` rows as well as the `fleet` rows. A group that holds the role is one row, without its members.
- **The review revokes nothing.** A flag records evidence only, at either scope. Remove a group role with `DELETE /api/v1/management-groups/{id}/roles` (see above): only a holder of global `ManagementGroup:Write` can. The seeded `Reviewer` role does not hold it.
- **Fleet-wide listings stay fleet-wide.** `GET /api/v1/rbac/roles/assignments` and MCP `list_rbac_role_assignments` list fleet-wide grants only; use the access-review export for the complete population.

See [REST API](rest-api.md) "Access Reviews" for the fields and the CSV columns.

## Service Groups (leftover)

Setting a `service` tag on an agent (for example through the asset tagging API) does not create a management group, and no server code derives group membership from the `service` tag. Create the groups you need with `POST /api/v1/management-groups` and add agents with `POST /api/v1/management-groups/{id}/members`.

A dev or UAT stack you built earlier may carry groups named `Service: {value}` that an older build created. This describes what such a stack may contain; it is not an upgrade procedure (a supported deployment starts from a fresh database, see [Upgrading](upgrading.md)). The project owner's position is that no real install relies on such groups; that has not been verified. Such a group is an ordinary group now, and these points follow:

- **Tag changes do not update it.** A tag write neither adds nor removes a member, and no server code refreshes a dynamic group's members. The dynamic entries a leftover group holds are therefore at most the snapshot an older build last wrote, and they can only shrink: decommissioning a device removes its membership rows from every group, whatever their source. An operator can still add static members to it, as to any group.
- **A grant on it keeps its reach.** A role assignment on the group keeps reaching the members the group has, a stale snapshot included, until the grant is removed or an operator deletes the group. A group role also applies to the devices of the groups below it (see "Descendants" above), so a grant on a leftover group reaches their members too. A leftover row of a built-in role other than `Operator` or `Viewer` is the exception: it grants nothing (see "Leftover rows of other built-in roles" above).
- **Review those grants.** Group role assignments are in the access review export (see "Group role assignments in the access review" above). Check the grants on groups named `Service: *` in the next periodic access review campaign. That check is by group name, read by a person: it is not automatic detection of stale membership, and it does not find a leftover group that has since been renamed.
- **Remove a grant without deleting the group.** `DELETE /api/v1/management-groups/{id}/roles` (see above) unassigns one role from one principal on that group. It is a deliberate `management_group.unassign_role` action, audited as such, and it ends that grant's reach while the group and its members stay.
- **Delete it by hand, and read what the delete takes with it first.** The delete cascades to child groups, their memberships and their role assignments, and the server then removes their collection settings and history (see "Delete a Group" above; the removal cannot be undone except from a backup). `GET /api/v1/management-groups/{id}` and `GET /api/v1/management-groups/{id}/roles` first, to record what the group held.
- **Deleting it does not revoke a service-scoped token already minted.** The token's service is decided by the live `service` tag of each device, but the delete removes the group's role assignments, so a token whose creating account held a permission only through this group is refused (`403`, `minter_grant_missing`) and reaches fewer devices.
- **The delete is audited first.** `DELETE /api/v1/management-groups/{id}` stores an `attempted` `management_group.delete` row before it deletes anything, and if that row cannot be stored it answers `503` with `Sec-Audit-Failed: true` and deletes nothing, so retry once the audit log is available. The row names the group and records `members=<n> descendants=<n> name=<group name>`: the direct members of that group (not those of the groups below it) and the groups below it, each as read just before the delete. A count that could not be read is `unreadable`. The counts say how much the cascade removes, not which members or which groups below it. The role grants it removes (those held on the group and on every group below it) are not counted in that key: they are recorded one row each (see "Role grants the delete removes" under "Delete a Group" above). On a `503` after the `attempted` row, `GET` the group and its roles before any delete or retry: the failure row is `store_error` when the database says the delete aborted, and `outcome_unknown` when the commit was not acknowledged and the transaction status does not settle it (unavailable, not yet known, or `committed` with the group still there or unreadable) (the group may have been, or may yet be, deleted; re-check after a short wait, and see "Role grants the delete removes" for where the grants are then recorded). The Settings page group delete writes the same rows, in the same order and with the same refusal.

Remove such a group by hand:

```bash
curl -s -b cookies.txt -X DELETE http://localhost:8080/api/v1/management-groups/$GROUP_ID \
  -H "Origin: http://localhost:8080"
```

The call requires `ManagementGroup:Delete`, answers `403` for the root group and `404` for an unknown id, and answers `401` when the session ends after the audit row was stored (nothing is deleted). It answers `503` when its audit row cannot be stored (nothing is deleted) or the group store cannot be read or written; after a `503`, check `error.reason` in the response body (`outcome_unknown` means the outcome was not confirmed) or, with audit read access, read the failure row before acting. A `store_error` row means the database reported that this request's transaction did not commit; an `outcome_unknown` row means the commit was not acknowledged and nothing settles whether it landed, so `GET` the group and its roles first, after a short wait, before any retry. A `404` on a later call means the group is gone, which for an `outcome_unknown` row may be this request's doing. The Settings page answers the same statuses and never shows the store's own message; the refusals it decides itself (the root group, an unknown group, a store fault, an unstorable audit row, a session or permission revoked after the audit row was stored) carry a fixed-text toast, while a missing session or a missing permission at the first check answers its bare `401` or `403` with no toast.

## Practical Example: Regional Delegation

Set up a structure where each regional team manages their own devices:

```bash
# 1. Create regional groups (created_by is set from the authenticated session)
curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/management-groups \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"name": "EMEA", "description": "Europe, Middle East, Africa", "membership_type": "static"}'

curl -s -b cookies.txt -X POST http://localhost:8080/api/v1/management-groups \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"name": "APAC", "description": "Asia-Pacific", "membership_type": "static"}'

# 2. Add agents to EMEA (use the id returned by the create call)
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/<emea_group_id>/members \
  -H "Content-Type: application/json" \
  -d '{"agent_id": "agent_london_01"}'

# 3. Delegate Operator to the EMEA team lead
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/<emea_group_id>/roles \
  -H "Content-Type: application/json" \
  -d '{"principal_type": "user", "principal_id": "emea.lead", "role_name": "Operator"}'

# 4. Delegate Viewer to the EMEA helpdesk group
curl -s -b cookies.txt -X POST \
  -H "Origin: http://localhost:8080" \
  http://localhost:8080/api/v1/management-groups/<emea_group_id>/roles \
  -H "Content-Type: application/json" \
  -d '{"principal_type": "group", "principal_id": "emea-helpdesk", "role_name": "Viewer"}'
```

Now `emea.lead` can manage all devices in EMEA, and members of the `emea-helpdesk` group can view those devices -- but neither has access to APAC devices.

## Dashboard Management

The **Groups and enrolment** page (`/groups`, Estate) shows the management groups read-only: the tree with each group's type and member count, the selected group's details (parent, description, who created it and when, and the stored rule of a rule-based group, that is, one of type `dynamic`), and its member list. A group's members are shown only within the viewer's scope, and the panel says so without stating how many were left out. A panel that cannot be read says so with a Retry button rather than showing an empty tree or "0 members". Membership of a rule-based group is not kept up to date from its rule, so such a group may show no members; the Dynamic membership row under Concepts describes how each kind is filled.

Groups are created and deleted through the **Settings** page in the HTMX dashboard. The Settings page displays all groups in a tree view with indentation reflecting the hierarchy. The root "All Devices" group is always displayed first.

From the Settings page, administrators can:

- **Create groups** -- specify name, description, parent, and membership type. If the audit row for the create cannot be stored the form shows an error toast and creates nothing.
- **View member counts** -- each group row shows the number of member agents. If the group list or the member counts cannot be read (a degraded store), the section says "Management groups could not be read just now" instead of showing zero groups or zero members; reload to try again.
- **Delete groups** -- a delete button appears on every group except the root group. The delete is audit-first like the REST route: if the audit row cannot be stored the page shows an error toast and deletes nothing, and a session that ends or a permission revoked after the audit row was stored shows a fixed-text toast and deletes nothing. A store fault shows a fixed-text toast and the store's own message is never shown; it is recorded as a `store_error` row, which does not prove that nothing was deleted.

Group updates (rename, re-parent, membership type changes) are performed via the REST API `PUT` endpoint.

## Prometheus Metrics

Two gauges are exposed on the `/metrics` endpoint, refreshed on every scrape:

| Metric | Type | Description |
|---|---|---|
| `yuzu_server_management_groups_total` | gauge | Total number of management groups |
| `yuzu_server_group_members_total` | gauge | Total membership records across all groups |

## API Endpoint Summary

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/management-groups` | List all management groups |
| `POST` | `/api/v1/management-groups` | Create a management group |
| `GET` | `/api/v1/management-groups/{id}` | Get group details and members |
| `PUT` | `/api/v1/management-groups/{id}` | Update a group (rename, re-parent, change membership type) |
| `DELETE` | `/api/v1/management-groups/{id}` | Delete a management group (root group returns 403) |
| `POST` | `/api/v1/management-groups/{id}/members` | Add an agent to a static group |
| `DELETE` | `/api/v1/management-groups/{id}/members/{agent_id}` | Remove an agent from a group |
| `GET` | `/api/v1/management-groups/{id}/roles` | List role assignments for a group |
| `POST` | `/api/v1/management-groups/{id}/roles` | Add a role assignment to a group |
| `DELETE` | `/api/v1/management-groups/{id}/roles` | Remove a role assignment from a group (global `ManagementGroup:Write`; a row of any role name) |

## Constraints

| Constraint | Value |
|---|---|
| Root group ID | `000000000000` -- auto-created on startup, cannot be deleted or re-parented |
| Maximum hierarchy depth | A group's own chain is at most 5 groups (a top-level group and 4 levels below it), for create and for re-parenting; re-parenting does not check the moved group's subtree |
| Cycle detection | Re-parenting a group under one of its own descendants is rejected |
| Membership types | `static`, `dynamic`. A write that carries any other value, the empty string included, is refused with `400` on REST and `-32602` on MCP and in the Settings form; a group already holding another value is read as static and stays editable by a request that omits the field, or, on REST only, sends the stored value back unchanged (an MCP group update is refused by the tool's input schema before the handler runs; the Settings form has no group update) |
| Delegatable roles | Only `Operator` and `Viewer` can be delegated via the roles API |
| Cascade delete | Deleting a group cascade-deletes all children, memberships, and role assignments, and writes one `management_group.role_cascade_removed` audit row per role assignment. The server then also removes the collection settings and history of the deleted groups (at most 200 groups per pass, the remainder by later passes; a pass declines, removing nothing, when the missing groups are more than 50 and outnumber the live groups whose settings are a day old, and a declined set is retained and later deletes are declined too; irreversible except from a backup; no audit row) |
| Dynamic scope syntax | Same as the scope engine (see `docs/yaml-dsl-spec.md` section on scope expressions) |
| Visibility filtering | Non-admin users see only agents in groups where they hold a role assignment |
| Text bounds | A group name, a parent id, a group id and an agent id are each at most 256 bytes; a description is at most 1024 bytes and a scope expression at most 4096 bytes (REST and MCP check both on a present field only, so a stored longer value stays editable by a request that omits it). A group name and a parent id must not contain control characters or invalid UTF-8. A field that is present but not a JSON string is `400` (REST) or invalid params (MCP). A value that breaks a bound is refused with `400` (`404` for a group id over 256 bytes in a member or role path) before any audit row is written; the Settings form shows the refusal text inline instead of answering `400`. An agent id with a control byte or invalid UTF-8 is also `400`, but writes a `denied` audit row (`detail=invalid_agent_id`) |

## Planned Features

| Feature | Phase | Status |
|---|---|---|
| Policy assignment to management groups | 5 | Stub |
| Dynamic membership auto-refresh on schedule | 3 | Stub |
