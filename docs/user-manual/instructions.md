# Instruction Engine

The instruction engine is the core of Yuzu's content plane. Every ad-hoc query, scheduled task, policy check, and remediation action flows through the same pipeline: a YAML-defined **InstructionDefinition** is dispatched to agents via the existing gRPC wire protocol, tracked by the **ExecutionTracker**, stored by the **ResponseStore**, and audited by the **AuditStore**.

This guide covers everything an operator needs to author, manage, execute, schedule, and govern instructions.

---

## Table of Contents

1. [Core Concepts](#1-core-concepts)
2. [YAML Authoring](#2-yaml-authoring)
3. [InstructionDefinition Reference](#3-instructiondefinition-reference)
4. [InstructionSets](#4-instructionsets)
5. [Parameter Type System](#5-parameter-type-system)
6. [Result Schema and Aggregation](#6-result-schema-and-aggregation)
7. [Approval Workflows](#7-approval-workflows)
8. [Concurrency Model](#8-concurrency-model)
9. [Scheduling](#9-scheduling)
10. [Execution Lifecycle](#10-execution-lifecycle)
11. [Error Codes](#11-error-codes)
12. [REST API Reference](#12-rest-api-reference)
13. [Dashboard UI](#13-dashboard-ui)
14. [Planned Features](#14-planned-features)

---

## 1. Core Concepts

### Content Hierarchy

```
ProductPack          (distribution boundary — Phase 7)
 └── InstructionSet  (permission boundary)
      └── InstructionDefinition  (the atomic unit)
           ├── Parameter Schema   (typed inputs)
           ├── Result Schema      (typed outputs)
           └── Execution Spec     (plugin + action + concurrency)
```

A definition can exist standalone (without a set or pack). Sets group definitions and enforce shared permissions. Packs bundle everything for signed distribution.

### Design Principles

- **Substrate, not scripts.** Definitions target stable plugin primitives. OS-specific syscalls stay inside the plugin layer. Content authors never write shell commands.
- **Everything is an InstructionDefinition.** Ad-hoc commands, scheduled tasks, policy checks, and remediation actions all use the same definition-to-execution-to-response pipeline.
- **Typed end-to-end.** Parameter schemas validate input before dispatch on `POST /api/instructions/{id}/execute` (no other dispatch surface validates yet). Result schemas type output for downstream consumption (ClickHouse, Splunk, CSV export).
- **Governed execution.** Every state-changing action can require approval. Every execution is audited. Every response is persisted.

### Two Definition Types

| Type | Purpose | Default Approval | Dashboard Treatment |
|---|---|---|---|
| `question` | Read-only query (inventory, status checks) | `auto` | No confirmation prompt |
| `action` | State-changing operation (restart, install, delete) | `role-gated` | Confirmation required |

---

## 2. YAML Authoring

All instruction content is authored as YAML documents with `apiVersion: yuzu.io/v1alpha1`. The server stores the verbatim YAML as the source of truth (`yaml_source` column) alongside denormalized columns for efficient queries.

### Minimal Definition

```yaml
apiVersion: yuzu.io/v1alpha1
kind: InstructionDefinition
metadata:
  id: crossplatform.process.list
  displayName: List Running Processes
  version: 1.0.0
spec:
  type: question
  platforms: [windows, linux, darwin]
  execution:
    plugin: processes
    action: list
```

### Saving YAML via API

Cookie-session writes to the instruction routes must carry an Origin (or Referer) naming the server; token-authenticated requests do not.

```bash
# Save a definition from a YAML file (form-encoded; the yaml_source field
# carries the document verbatim)
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions/yaml \
  --data-urlencode "yaml_source@definitions/process-list.yaml"

# Validate YAML without saving
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions/validate-yaml \
  --data-urlencode "yaml_source@definitions/process-list.yaml"
```

**Versioned and MCP twins (#2146 batch C).** The same operations are available as JSON REST v1 routes and MCP tools: `POST /api/v1/instructions/yaml` (MCP `save_definition_yaml`; body `{"yaml_source": ..., "id"?: ..., "updated_at"?: ...}`, create or update) and `POST /api/v1/instructions/validate-yaml` (MCP `validate_definition_yaml`; answers `{"valid": ..., "errors": [...]}` as JSON instead of an HTML fragment). Fields-based authoring is `POST /api/v1/instructions`, `PUT` and `DELETE /api/v1/instructions/{id}` (MCP `create_definition`, `update_definition`, `delete_definition`), and `POST /api/v1/instructions/import` / `import_definition` imports an exported document. Instruction sets: `GET` and `POST /api/v1/instruction-sets`, `DELETE /api/v1/instruction-sets/{id}` (MCP `list_instruction_sets`, `create_instruction_set`, `delete_instruction_set`). See the REST API reference section "Instruction Authoring and Instruction Sets" and the MCP tool table for the exact fields.

Things that differ from the legacy routes:

- **Audit-first.** The twin write routes and tools write an `attempted` audit row before they change anything, and refuse (503 with `Sec-Audit-Failed: true`, or an MCP error) without changing anything when that row cannot be stored.
- **Approval at the supervised MCP tier.** `InstructionDefinition:Write` now requires an approval ticket at that tier, because an unticketed update could set `approval_mode` to `auto` or repoint `plugin` and `action`, after which an existing schedule or an operator-tier run needs no human. A supervised-tier MCP token therefore gets `403` on the legacy `POST /api/instructions`, `PUT /api/instructions/{id}`, `POST /api/instructions/import` and `POST /api/instructions/yaml` routes and on the response-template write routes, as well as on the twins. Instruction-set writes are not gated.
- **Default `approval_mode`.** A create without `approval_mode` stores `auto`, which means later runs by schedules or by an operator-tier caller need no human approval. Set `role-gated` or `always` when a person must approve each run.
- **Bounds.** The field twins (`POST /api/v1/instructions`, `PUT /api/v1/instructions/{id}` and the MCP tools) require `plugin` and `action` to be at most 128 characters of `A-Za-z0-9._-`, `gather_ttl_seconds` to be 1 to 86400 and `response_ttl_days` to be 1 to 3650, and refuse an unknown key. A `plugin` that is present must be non-empty (`{"plugin":""}` is a `400`, so an update cannot blank the column; the legacy `PUT /api/instructions/{id}` refuses it the same way when the stored plugin is set); an empty `action` is still storable. The YAML twins (`validate-yaml`, `yaml`, and the MCP `validate_definition_yaml` / `save_definition_yaml`) apply the same `name` (1 to 128) and `version` (at most 64) bounds to the parsed YAML, and a `description` of at most 16384 bytes (not the 512 of the JSON field twins: the bundled content carries descriptions past 512 bytes), in the one error list validate and save share, and refuse a YAML source with a NUL byte or over 1 MiB without parsing it. The `id` of a YAML save is at most 128 bytes. The operator import (the twins and the legacy `POST /api/instructions/import`, not the boot seed) bounds `name`, `version`, `instruction_set_id` and `description` (16384 bytes), applies the `plugin` / `action` character and length check (a signed document's `yaml_source` values included) and lowercases `action`. A new definition's `id` may not be `.` or `..` (any create path, including the import, the YAML save and the dashboard create; a stored row with such an id is unchanged). A NUL byte in `type`, `parameter_schema`, `result_schema`, `concurrency_mode`, `visualization_spec` or `response_templates_spec` is refused `400` naming the field on every create, import and update path (an import document's `\u0000` escape included), where it would otherwise be a store fault. The dashboard create and the dashboard `validate-yaml` apply the `plugin` / `action` rule, and the dashboard update applies it to a `plugin` or `action` the request changes (a stored odd value stays editable through other fields); the dashboard routes do not apply the other bounds, and the dashboard YAML save applies none of these; the NUL refusal is in the store and applies to them too.
- **Optimistic concurrency.** `PUT /api/v1/instructions/{id}` and `DELETE /api/v1/instructions/{id}?expected_updated_at=<n>` take an optional `expected_updated_at` (MCP: `update_definition` and `delete_definition`); when the stored definition no longer carries that `updated_at` the call is refused 409 and the row is unchanged. `updated_at` is a monotonic version token that moves on every write of the row (it is no longer exactly the epoch second of the write, so do not show it as a time of day). At the supervised MCP tier the MCP `update_definition`, `delete_definition` and an id-bearing `save_definition_yaml` require it, because the approver approves one version of the definition; a token that is already stale, missing or out of range is refused before an approval ticket is minted.
- **Import size and trust.** The REST v1 import route and the MCP tool admit 4 MiB where the legacy import route admits 16 MiB. An import may carry a signature, which is checked against the `publicKey` in the same request (there is no trust anchor), so it proves the document was not altered, not who authored it (a holder of `InstructionDefinition:Write` can sign with a key of their own; unsigned create and YAML save are separate paths, and `POST /api/product-packs` is the only other signature-gated route). An export carries no `signature` or `publicKey`, so a signed document is produced outside the product.
- **Legacy update audit.** The success row of the legacy `PUT /api/instructions/{id}` and of the dashboard YAML save (`POST /api/instructions/yaml`, update branch) records a change of `plugin`, `action`, `approval_mode`, `concurrency_mode` or `enabled` as `old -> new` (the YAML save cannot change `enabled`). `concurrency_mode` is recorded because it is bound into what a run executes. `name`, `version`, `type` and `description` are recorded only when the change also clears the stored YAML (see "A field edit clears a stored YAML" below), so `type` is recorded only in that case. The success row of the legacy `DELETE /api/instructions/{id}` carries the deleted definition's `name`, `plugin`, `action`, `approval_mode`, `concurrency_mode` and `enabled`.
- **Import creator.** The v1 and MCP import twins record the authenticated principal as `created_by` and ignore the document's `created_by` (the signature covers `yaml_source` only, so the field is unsigned). The legacy import route does the same: the document's `created_by` is ignored there too, and a caller with no resolvable session is stored with an empty creator.
- **Deleting a referenced definition (v1 `DELETE` and MCP `delete_definition`).** A definition that a schedule, a live workflow step or a policy fragment (check, fix or post-check) names is refused `409` with the referrers listed, instead of leaving them silently inert (a schedule would skip as `definition_unknown`, a policy check would stop maturing verdicts). Remove each referrer or point it at another definition, then delete. A failed or unconfigured reference check is `503` and deletes nothing. The legacy `DELETE /api/instructions/{id}` runs the same check, and so does a product-pack uninstall for every definition the pack carries (`DELETE /api/product-packs/{id}` is refused `409` before any item is deleted; the pack's own workflows are not counted, nor are its own policy fragments unless a policy still uses one, because that fragment survives the uninstall and stays live; the `409` then names the policy, and the way forward is to delete that policy and retry; a store error part-way through the uninstall is a `503` that leaves the earlier deletes done and the pack listed, and retrying the same `DELETE` finishes it). The Instructions page's Delete button shows a refusal as an error toast. A product pack that merely contains the definition is advisory: the delete's success audit row ends with `packs=<id>,...` and the delete goes ahead. The check is advisory, not transactional: a schedule created between the check and the delete is not seen.
- **A field edit clears a stored YAML.** `PUT /api/v1/instructions/{id}` and MCP `update_definition` clear the stored `yaml_source` when they change `name`, `description`, `version`, `type`, `plugin`, `action` or `approval_mode` on a definition that has one (the legacy `PUT /api/instructions/{id}` does the same), so a later YAML round trip cannot silently revert the edit; the audit detail ends with `yaml_source cleared yaml_source_bytes=<n> yaml_source_sha256=<hex>` (`yaml_source_sha256` is left out if the digest cannot be computed), the size and SHA-256 of the cleared text, so it can be matched to a backup or an export. When a clear happens, the detail also says which of `name`, `version` and `type` changed (`old -> new`) and that the `description` did (`description: changed <old> -> <new> bytes`, sizes only), just before that suffix. A change to `enabled` alone does not clear it, because a YAML save never writes `enabled`. To keep a YAML as the source of truth, edit it and save it with `POST /api/v1/instructions/yaml` instead.

### Dashboard YAML Editor

The Instruction Management page provides two authoring modes:

- **Form mode** -- fill in fields through structured inputs with dropdowns and validation.
- **Code mode** -- a CodeMirror editor with YAML syntax highlighting, live validation, and auto-complete for known plugin/action pairs.

Both modes are served as HTMX fragments.

**Saving keeps what the YAML does not carry.** The editor's Save writes only the
fields the YAML expresses (name, plugin, action, description, and the optional
`type`, `version`, `concurrency` and `approval`). Everything else stored on the
definition -- its instruction set, enabled flag, TTLs, result schema,
visualization, response templates, platforms, minimum agent version, required
plugins and readable payload -- is kept. When the YAML omits `type`, `version`,
`concurrency` or `approval`, the stored value is kept as well; a value that
differs from the stored one is an intentional edit and is written, and a change
of `approval` is recorded in the audit detail as `approval_mode: <old> -> <new>`.

**Library list.** The Definitions tab lists up to 100 definitions by default.
`GET /fragments/instructions` takes `name`, `plugin`, `type` and `limit` (maximum
500); a cut list says "Showing the first N. Narrow the filter." The "Needs
approval" column and the instruction sets panel appear for callers who hold
`InstructionDefinition:Read` and `InstructionSet:Read` respectively.

**Page controls follow permissions.** New, Edit, Import, Delete and the set
controls appear for callers who hold `InstructionDefinition:Write`,
`InstructionDefinition:Delete`, `InstructionSet:Write` and `InstructionSet:Delete`
respectively, not for a role. Each capability is probed once per page render, and
a denied probe is audited as a denial, so loading the page as a caller who lacks
a capability writes one denial row for it.

**Sets.** The sets panel lists each set with the number of definitions in it.
New set asks for a name and description. Delete set states that its definitions
stay and become unassigned. Each library row has a set select that assigns the
definition to a set or clears it.

**Response templates.** Templates on a library row opens a panel directly under the
library filters, scrolled into view, with that definition's templates: the built-in
default (never editable) first, then the authored ones. Close empties the panel.
New, Edit and Delete open dialogs that call
`/api/v1/definitions/{id}/response-templates`. Filters are written one per line as
`column | op | value`.

**Import and export.** Import definition takes the JSON document that Export
produces (Ed25519-signed or not); unsigned documents can be refused by policy and
a duplicate id is refused. When the audit record could not be written the page
says so. Export saves the definition as `<id>.json`.

**Dispatch.** Selecting a definition on the Executions tab reads its parameters
from `GET /api/v1/instructions/{id}`; `grant_secret` and `grant_id` are write-only
password inputs. The Target select offers a scope expression with Validate
(syntax only) and Preview (needs `Infrastructure:Read`). Dispatch always
confirms, naming the instruction, `plugin:action`, type and target; a definition
whose approval mode is not `auto` says it will be submitted for approval and not
run, and an expression that was not previewed needs `DISPATCH` typed to send.

---

## 3. InstructionDefinition Reference

### Full Example

```yaml
apiVersion: yuzu.io/v1alpha1
kind: InstructionDefinition
metadata:
  id: crossplatform.service.inspect
  displayName: Inspect Service Status
  version: 1.2.0
  description: >-
    Returns the current state, startup type, and PID of a named service
    across Windows (SCM), Linux (systemd), and macOS (launchd).
  tags:
    - services
    - operations
spec:
  type: question
  platforms:
    - windows
    - linux
    - darwin

  execution:
    plugin: services
    action: inspect
    concurrency: per-device
    stagger:
      maxDelaySeconds: 0
      fixedDelaySeconds: 0
    minSuccessPercent: 100

  parameters:
    type: object
    required:
      - serviceName
    properties:
      serviceName:
        type: string
        displayName: Service Name
        description: The name of the service to inspect.
        validation:
          maxLength: 256
      verbose:
        type: boolean
        default: false

  result:
    columns:
      - name: serviceName
        type: string
      - name: state
        type: string
      - name: startupType
        type: string
      - name: pid
        type: int32
    aggregation:
      groupBy: [state]
      operations: [count]

  readablePayload: "Inspect service '${serviceName}'"

  gather:
    ttlSeconds: 300

  response:
    retentionDays: 90

  approval:
    mode: auto

  permissions:
    executeRoles:
      - endpoint-operator
      - endpoint-admin
    authorRoles:
      - content-author

  compatibility:
    minAgentVersion: 0.9.0
    requiredPlugins:
      - services

  legacy_shim:
    enabled: true
```

### Metadata Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | Yes | Globally unique ID. Convention: `<scope>.<domain>.<action>` (e.g. `crossplatform.service.inspect`). |
| `displayName` | string | Yes | Human-readable name shown in the dashboard. |
| `version` | string | Yes | Semantic version (e.g. `1.2.0`). Used for compatibility checks. |
| `description` | string | No | Detailed description of what this definition does. |
| `tags` | list | No | Freeform tags for categorization and search. |

### Spec Fields

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `type` | string | Yes | -- | `question` (read-only) or `action` (may modify state). |
| `platforms` | list | Yes | -- | Target platforms: `windows`, `linux`, `darwin`. |
| `execution` | object | Yes | -- | Plugin, action, concurrency, stagger. See [Section 8](#8-concurrency-model). |
| `parameters` | object | No | `{}` | Input parameter schema. See [Section 5](#5-parameter-type-system). |
| `result` | object | No | `{}` | Output column schema. See [Section 6](#6-result-schema-and-aggregation). |
| `readablePayload` | string | No | `""` | Template for audit display. Supports `${paramName}` interpolation. |
| `gather` | object | No | -- | `ttlSeconds`: response window (default 300). A silent device is marked `timed_out` after max(`ttlSeconds`, 660) seconds without a signal. See [Execution lifecycle](#10-execution-lifecycle). |
| `response` | object | No | -- | `retentionDays`: how long to keep response data (default 90). |
| `approval` | object | No | -- | `mode`: `auto`, `role-gated`, or `always`. See [Section 7](#7-approval-workflows). |
| `permissions` | object | No | -- | `executeRoles` and `authorRoles` arrays. |
| `compatibility` | object | No | -- | `minAgentVersion` and `requiredPlugins`. |
| `legacy_shim` | object | No | -- | `enabled: true` for auto-generated definitions from plugin descriptors. |

### Execution Spec

| Field | Type | Default | Description |
|---|---|---|---|
| `plugin` | string | -- | Plugin identifier (must match a registered plugin's `name`). |
| `action` | string | -- | Action name (must exist in the plugin's `actions[]` array). Case-insensitive; normalized to lowercase at creation time and at dispatch. |
| `concurrency` | string | `per-device` | One of: `per-device`, `per-definition`, `per-set`, `global:<N>`, `unlimited`. Only `per-device` is enforced — see [Section 8](#8-concurrency-model). |
| `stagger.maxDelaySeconds` | int | `0` | Max random delay per agent before execution. `0` = no stagger. |
| `stagger.fixedDelaySeconds` | int | `0` | Fixed delay per agent before execution, added before the random stagger. `0` = no fixed delay. Total wait = `fixedDelaySeconds` + random(`0`, `maxDelaySeconds`). |
| `minSuccessPercent` | int | `100` | Minimum success percentage. `0` = best-effort. Not applied to run status: `succeeded` requires every intended device. |

### Compatibility

| Field | Description |
|---|---|
| `minAgentVersion` | Declared and exported; not compared at dispatch today, so an older agent is NOT skipped and error `4003` is not raised. |
| `requiredPlugins` | Agents missing any listed plugin are skipped (error `4001`). |

---

## 4. InstructionSets

An InstructionSet groups definitions under a shared permission boundary. Sets control who can execute, author, and approve definitions within them.

### Full Example

```yaml
apiVersion: yuzu.io/v1alpha1
kind: InstructionSet
metadata:
  id: core.crossplatform.services
  displayName: Cross-Platform Service Management
  version: 1.0.0
  description: Inspect, start, stop, and restart services across all platforms.
  platforms:
    - windows
    - linux
    - darwin
  permissions:
    executeRoles:
      - endpoint-operator
      - endpoint-admin
    authorRoles:
      - content-author
      - endpoint-admin
    approveRoles:
      - endpoint-admin
  contents:
    instructionDefinitions:
      - crossplatform.service.inspect
      - crossplatform.service.start
      - crossplatform.service.stop
      - crossplatform.service.restart
    policyFragments: []
    workflowTemplates: []
  defaults:
    approvalMode: role-gated
    responseRetentionDays: 30
    targetEstimationRequiredAbove: 500
  publishing:
    signed: true
    visibility: org
```

### Set-Level Permissions

| Role Type | Purpose |
|---|---|
| `executeRoles` | Roles permitted to run definitions in this set. |
| `authorRoles` | Roles permitted to create or modify definitions in this set. |
| `approveRoles` | Roles permitted to approve executions in this set. |

### Set Defaults

| Field | Default | Description |
|---|---|---|
| `approvalMode` | `auto` | Default approval mode for definitions that do not specify their own. |
| `responseRetentionDays` | `90` | Default retention period for response data. |
| `targetEstimationRequiredAbove` | -- | When estimated target count exceeds this, the UI requires confirmation. |

### Managing Sets via API

```bash
# Create an instruction set
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instruction-sets \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Core Service Operations",
    "description": "Service inspect, start, stop, restart"
  }'

# Delete a set (the definitions in it are kept; their instruction_set_id is cleared)
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X DELETE http://localhost:8080/api/instruction-sets/abc123
```

---

## 5. Parameter Type System

Parameters use a JSON Schema subset. The root object describes the input shape; each property declares a typed parameter with optional validation.

### Supported Types

| Type | Description | Wire Format | Example |
|---|---|---|---|
| `string` | UTF-8 text | String | `"Spooler"` |
| `boolean` | Boolean flag | `true` / `false` | `true` |
| `int32` | 32-bit signed integer | Numeric string | `"42"` |
| `int64` | 64-bit signed integer | Numeric string | `"9223372036854775807"` |
| `datetime` | ISO 8601 timestamp | String | `"2026-03-17T18:20:00Z"` |
| `guid` | UUID / GUID | String | `"550e8400-e29b-41d4-a716-446655440000"` |

Parameters are transmitted as `map<string, string>` in the `CommandRequest` protobuf message. `POST /api/instructions/{id}/execute` validates the request's `params` against the declared types and constraints before dispatch (see [Parameter validation](#parameter-validation)); no other dispatch surface does yet.

### Validation Constraints

| Constraint | Applicable Types | Description |
|---|---|---|
| `maxLength` | `string` | Maximum length in bytes (UTF-8). |
| `minLength` | `string` | Minimum length in bytes (UTF-8). |
| `pattern` | `string` | Regex the value must match. |
| `enum` | `string` | List of allowed values. |
| `minimum` | `int32`, `int64` | Minimum value (inclusive). |
| `maximum` | `int32`, `int64` | Maximum value (inclusive). |

### YAML Example

```yaml
parameters:
  type: object
  required:
    - serviceName
    - action
  properties:
    serviceName:
      type: string
      displayName: Service Name
      description: The system service name (not display name).
      validation:
        maxLength: 256
        pattern: "^[a-zA-Z0-9_.-]+$"
    action:
      type: string
      displayName: Action
      description: What to do with the service.
      validation:
        enum: [start, stop, restart]
    timeout:
      type: int32
      default: 30
      description: Seconds to wait for the operation.
      validation:
        minimum: 5
        maximum: 300
    verbose:
      type: boolean
      default: false
```

### Parameter validation

`POST /api/instructions/{id}/execute` validates the request's `params` against the definition's stored
`parameter_schema` before the approval gate, strictly (details and error bodies: [REST API](rest-api.md)).
A refused call creates no approval ticket, execution row or dispatch. Enforced as declared:

- a name the schema does not declare is refused (path `/*`); a required name without a `default` must
  be sent; a `default` satisfies `required` but is **not** injected, so the plugin still receives only
  what you sent;
- `type`, `enum` (case-sensitive), `pattern` (anchor it: it is a search, not a full match), `minimum`/`maximum`
  (`int32` also gets the 32-bit range) and `minLength`/`maxLength`;
- an integer is a JSON integer or a string of digits with an optional leading `-` (`"+5"`, `" 5"`,
  `"5.0"` and JSON `5.0` are refused); a boolean is `true`/`false` or the strings `"true"`/`"false"`;
- `null` is never read as an omission: a parameter refuses it (omit the key instead);
- a string containing a NUL character is refused.

A definition that stores no schema (empty, whitespace or `{}`, which is what the YAML editor stores for a
definition created there) is not validated. The YAML editor, `PUT /api/instructions/{id}` and
response-template changes **keep** the stored schema: editing `spec.parameters` in the YAML editor does not
change what execute enforces.

Limits on a stored schema (a schema over a limit is refused when it is written, and a stored one that is
over a limit makes execute answer `500`):

| Limit | Value |
|---|---|
| schema text | 262144 bytes |
| properties per schema | 128 |
| members per `enum` | 256 |
| `pattern` length | 1024 bytes |
| compiled pattern size | 32768 RE2 instructions each, 65536 per schema, and RE2's 512 KiB memory budget per pattern |
| integer `minimum`/`maximum` | magnitude below 2^53 |
| string matched against a `pattern` | 64 KiB |
| matching work per request (or per schema, for `default`s) | (bytes + 1) x pattern size, plus one unit per `enum` member compared, up to 16777216 |

`enabled: false` hides a definition from the discovery catalog and stops its schedules (the schedule
poller records `definition_disabled`), but it does **not** stop `POST /api/instructions/{id}/execute`:
that route does not read `enabled`, and neither do its v1 and MCP twins.

### Replacing a stored parameter schema

No route replaces a stored schema in place: `PUT /api/instructions/{id}`, the YAML editor and
response-template changes keep it, and `POST /api/instructions/import` answers `409` for an id that
already exists. To replace one (a wrong or legacy schema, a `500` from execute, or a corrected bundled
definition on an existing install), export the definition, delete it and import it again with a
corrected `parameter_schema`:

1. `GET /api/instructions/{id}/export` (`InstructionDefinition:Read`) and keep the document. It carries
   the fields import reads, including `yaml_source`, `instruction_set_id` and
   `response_templates_spec`, which the delete removes (the delete and re-import also reset `created_at`,
   which import never reads). It carries **no** `signature` or `publicKey`.
2. Edit its `parameter_schema` (a string holding the schema JSON). Unless the server runs with
   `--allow-unsigned-definitions`, the edited document must also be signed before import, or the import
   answers `400` as unsigned: add a hex `signature` and `publicKey` (an Ed25519 signature over the exact
   bytes of `yaml_source`, 128 and 64 hex characters). The signature covers `yaml_source` only, so `plugin`, `action`, `type`, `approval_mode` and `concurrency_mode` are read from it and must agree with the envelope. A definition whose `yaml_source` is empty cannot be
   signed (import answers an error about a signature without `yaml_source`), so only the unsigned flag
   works for it.
3. Rehearse the import, because step 5 cannot be rehearsed (an existing id answers `409`) and a refused
   import leaves the definition deleted: `POST /api/instructions/import` the corrected, signed document
   once with a different `id` (import reads `id` from the document and accepts any id that is free), confirm
   it is accepted, then `DELETE` that temporary id. The signature covers only the `yaml_source` bytes, so it
   stays valid. The temporary definition is live until it is deleted.
4. `DELETE /api/instructions/{id}` (`InstructionDefinition:Delete`, audit action `instruction.delete`).
5. `POST /api/instructions/import` with the edited document (`InstructionDefinition:Write`, audit action
   `instruction.import`). The schema is checked as it is written, so a bad one is refused with a `400`.

The signature covers only the `yaml_source` bytes (not the schema, plugin, action, `approval_mode` or
`created_by`), and the verifier takes `publicKey` from the request, so it is an integrity check and not
publisher authentication. See [REST API](rest-api.md).

- A bundled definition is tombstoned by the delete, so the bundled reseed does not bring the old one back.
  Any public import skips the tombstone, whether signed or unsigned under `--allow-unsigned-definitions`
  (both run as a non-seed insert), so the replacement lands and later boots leave it alone. The tombstone is
  permanent: a replaced bundled definition never receives later bundled corrections from the reseed.
- The delete removes only the definition row (this step uses the legacy `DELETE /api/instructions/{id}`; both it and `DELETE /api/v1/instructions/{id}` refuse a definition that a schedule, live workflow or policy fragment names with a `409`, so this replacement needs those unlinked first and re-created after step 5). A schedule that references the id (only possible when it was created after the delete's check) has its occurrences skipped
  and audited as `definition_unknown` until the id exists again. A policy does not name the instruction; its
  fragment does (`check_instruction`, `fix_instruction` and `post_check_instruction`, which falls back to
  `check_instruction`). Check, fix and verify dispatches that name a missing id log `unknown check/fix instruction`
  and send nothing, a remediation then reports `fix dispatch failed (unknown instruction or no agents)`, `POST /api/workflows/{id}/execute` for
  a workflow with a step that names it answers `400` (`references unknown instruction`), and a pending
  approval keeps its `definition_id` (no foreign key was found). The delete itself now refuses while a schedule, a live workflow or a policy fragment names the id
  (see the `409` above), so unlink those first; pending approvals for the id are not checked, so look at them before
  deleting. Other references were not checked.
- Between steps 4 and 5 the definition does not exist, and a refused import leaves it deleted. Have the corrected (and, unless the unsigned flag is set, signed) document ready and rehearsed before step 4, and do both in one maintenance window.

---

## 6. Result Schema and Aggregation

Result schemas declare typed columns for structured output. These types enable downstream consumption by ClickHouse, Splunk, CSV export, and the dashboard aggregation engine.

### Result Column Types

| Type | Description | Example Value |
|---|---|---|
| `bool` | Boolean | `true`, `false` |
| `int32` | 32-bit signed integer | `4592` |
| `int64` | 64-bit signed integer | `1710700800000` |
| `string` | UTF-8 text | `"running"` |
| `datetime` | ISO 8601 timestamp | `"2026-03-17T18:20:00Z"` |
| `guid` | UUID / GUID | `"550e8400-e29b-41d4-..."` |
| `clob` | Character large object | Multi-line log output, stack traces |

The `clob` type indicates a potentially large text field. The server may apply configurable truncation to limit storage.

### Server-Side Aggregation

The ResponseStore supports aggregation across agent responses using GROUP BY and aggregate functions.

```yaml
result:
  columns:
    - name: serviceName
      type: string
    - name: state
      type: string
    - name: pid
      type: int32
  aggregation:
    groupBy: [state]
    operations: [count, min, max, sum, avg]
```

| Operation | Description |
|---|---|
| `count` | Number of rows per group. |
| `sum` | Sum of numeric column values. |
| `avg` | Average of numeric column values. |
| `min` | Minimum value per group. |
| `max` | Maximum value per group. |

---

## 7. Approval Workflows

Yuzu supports three approval modes that control whether an execution requires human sign-off before dispatch.

### Approval Modes

| Mode | Behavior |
|---|---|
| `auto` | No approval required. Execution dispatches immediately. |
| `role-gated` | Non-admin users must submit for approval. Admins and users with `approveRoles` can execute directly. |
| `always` | Every execution requires explicit approval, regardless of the user's role. |

### Rules

- **Submitter cannot approve.** The account that submits an execution request cannot be the one to approve it. A different account with the appropriate role must review it (the check compares people where an account is mapped to a person and account names where it is not; see [Who counts as the same person](#who-counts-as-the-same-person)).
- **Comments are supported.** Both approve and reject actions accept an optional comment for the audit trail.
- **Pending count.** The API provides a pending approval count for dashboard badges and automation polling.
- **A policy does not run an instruction whose approval mode is not `auto`.** Policy evaluation has no approval step, so a policy check, fix or post-fix check that names such an instruction is refused and its devices show `blocked` with reason `approval_required`; creating a fragment or a policy, or enabling a policy, with such an instruction answers `400`. See [Action approval and the `blocked` status](policy-engine.md#action-approval-and-the-blocked-status).

### YAML Configuration

```yaml
spec:
  approval:
    mode: role-gated    # auto | role-gated | always
```

### Executor-Side Behavior

When a user (or MCP tool) executes an instruction that requires approval:

1. **HTTP 202 response.** The server returns `{"status": "pending_approval", "approval_id": "...", "definition_id": "..."}` instead of dispatching immediately. Nothing runs yet: the request waits as a pending approval ticket. Approving a ticket created this way records the decision but does not yet dispatch the instruction, because an instruction-origin ticket has no redemption path (tracked in #6064; see [Upgrading](upgrading.md)). This is true on every surface, MCP included: a `pending_approval` answer from `execute_instruction_definition` carries the same kind of instruction-origin ticket, and no surface can redeem it, so re-calling the tool with that `approval_id` does not run the instruction. Only an MCP tier ticket is redeemable: when the supervised tier itself holds a call for approval (an `execute_instruction` or similar call answered with `approval_required` (-32006)), the client re-calls the same tool with that `approval_id` once a person has approved it, and that call runs. A definition whose `approval_mode` is not `auto` therefore cannot be run through the execute routes or tools until #6064 lands (this limit predates the v1 and MCP twins).
2. **Dashboard toast notification.** A toast appears in the web dashboard confirming the request was submitted for approval. The toast includes the approval ID for reference.
3. **Approvals tab or page.** The pending request is visible in the **Approvals** tab of the dashboard and on the Approvals page (`/approvals`). The executor can check its status there at any time. Once an approver approves or rejects the request, the status updates in the tab (a rejected request is never run; an approved instruction-origin ticket is recorded but not dispatched, as in step 1). On the Approvals page, **Approve** and **Reject** open a dialog with an optional reviewer comment (capped at 4000 bytes); the sidebar pending-approvals badge refreshes after each decision.

The submitting account cannot approve its own request. A different account with the appropriate role must review it (the check compares people where an account is mapped to a person and account names where it is not; see [Who counts as the same person](#who-counts-as-the-same-person)).

### Who can approve

Approving or rejecting a request is an act of human review, so the server asks for more than the
`Approval:Approve` permission. The same rules apply to the dashboard Approvals page, which posts to
the same route, and to `POST /api/approvals/{id}/approve` and `POST /api/approvals/{id}/reject`:

- **An interactive browser session.** The reviewer must be signed in through the sign-in page with a
  local account or OIDC single sign-on, and the request must carry that session cookie. An API token or an MCP
  token is refused with `403` and an A4 error envelope, however much it is permitted to do
  elsewhere.
- **An enrolled MFA factor and a fresh proof (#6079).** Approve and reject are covered by the central
  step-up check that token creation and role changes use, but that check passes an account that
  has no factor to ask for, and a disabled window switches it off. The server therefore also requires the reviewer's own session to show a
  second-factor proof made within the approver window (the window is `--mfa-step-up-window-secs`
  when that is between 1 and 300, and 300 when it is `0`, negative or above 300, so 300 seconds is a
  ceiling and a lower setting shortens it; it does not depend on `--mfa-enforcement`; the age is measured on the
  database clock against the proof stored with your session, so a paused virtual machine or a resumed host cannot
  extend it). What counts depends on how you signed in:
  - **Local account.** The account must have an enrolled TOTP factor, or the decision is refused with
    `403` and `approver_assurance_required:mfa_not_enrolled`. If the proof is older than the window the
    request returns `401` with `meta.mfa_step_up_required: true`; the dashboard prompts for the code
    inline, and a script posts the code to `/login/mfa/stepup` and retries (see
    [Step-up on high-risk surfaces](authentication.md#step-up-on-high-risk-surfaces-pr-2)). A proof
    must belong to the factor enrolled now: if MFA was disabled and enrolled again, the request returns the same `401` and you enter a fresh code. If the account itself has been deleted or deactivated while you were signed in,
    the decision is refused: with step-up on (the default) the central check answers first with `401`
    `MFA step-up required`, and `403` `approver_assurance_required:account_unavailable` appears only with
    `--mfa-step-up-window-secs=0` (or when the account is removed in the middle of the request). Either way, sign in again or contact an administrator.
  - **OIDC single sign-on.** There is no local factor to check. The sign-in must have carried an MFA
    method claim (`amr`) from your identity provider, on an ID token issued within the approver window
    (at most 300 seconds, and shorter if `--mfa-step-up-window-secs` is set between `1` and `299`). "Fresh" here means the
    provider issued an ID token with an MFA `amr` within the window; the MFA itself may predate the token,
    because the provider can reuse its own session. You are **not** asked for a
    second factor again when you approve; real re-authentication at approval time is a planned
    follow-up. A sign-in with no MFA `amr` (or an ID token with no usable `iat`) is refused with `403` and
    `approver_assurance_required:mfa_proof_missing`; sign in again through your identity provider with
    MFA, or ask an administrator to have the provider require MFA for approvers and report it in `amr`. If the identity provider re-authenticates you silently without asserting an MFA `amr`, the retry returns `403` `mfa_proof_missing` again; complete provider-side MFA (for example by signing out of the provider first) and then retry. Real re-authentication at approval time is a planned follow-up. With step-up on and `--mfa-enforcement`
    protecting your role (`required`, or `admin-only` for an administrator), a sign-in with no MFA `amr` is
    answered first by the central step-up check with a `401` that sends you back to your identity provider, so a
    provider that never asserts an MFA `amr` loops instead of showing `mfa_proof_missing`. If the replica that took your
    sign-in ran ahead of the database clock, so that your stored proof is dated after the database clock, you are refused
    with `503` (`the approver's identity-provider MFA proof is dated after the database clock`, no retry hint) and signing
    in again does not help: an administrator must correct clock synchronisation between the Yuzu server hosts and the
    database host (the dashboard shows you the message and the remediation together; see [OIDC approvers refused with a clock-skew 503](../ops-runbooks/auth-db-recovery.md#oidc-approvers-refused-with-a-clock-skew-503)).
    An older proof is a
    `401` whose `challenge_url` is `/auth/oidc/start`; the Approvals dialog follows that challenge by
    sending the browser through your identity provider, which abandons the decision you were
    making, so reopen the request and decide it again after you return.
  - **SAML.** Refused with `403` (#4935). With step-up on (the default) the central check's generic `403`
    "MFA step-up is not available for SAML sessions in this release" answers first; the typed
    `approver_assurance_required:saml_mfa_unsupported` appears only with `--mfa-step-up-window-secs=0`.

  On a default install (RBAC enforcement off, `--mfa-enforcement=optional`) the only approvers are
  administrators, and an administrator who has not enrolled a factor in Settings is refused
  `mfa_not_enrolled`, so enrol each administrator before the first approval is needed.

  A non-admin approver cannot enrol itself in the default modes. Local enrolment happens at sign-in only
  for accounts that `--mfa-enforcement` protects (`optional` protects nobody; `admin-only` protects
  administrators), and the enrolment routes in Settings are administrator-only. A non-admin who holds
  `Approval:Approve` (the seeded `Operator` role does) is therefore, with RBAC enforcement on, refused
  `mfa_not_enrolled` until an administrator enrols them (by a temporary enrolment sign-in window, or by promoting the account to
  administrator just long enough to enrol and then demoting it); see "Enrolling a non-admin approver" in the
  [recovery runbook](../ops-runbooks/auth-db-recovery.md#enrolling-a-non-admin-approver), which also
  lists each path's consequences. Make sure at least one enrolled, authorised approver exists
  who is not the submitter of each request, or nothing can be decided. Break-glass accounts are enrolled
  by validation and get no exemption. With RBAC enforcement off (the shipped default) the legacy gate requires
  the `admin` role for approving, so a non-admin is refused `403` "admin role required" before the MFA check and
  enrolling them achieves nothing until RBAC enforcement is turned on. Self-service enrolment for non-admins is
  a planned follow-up.
- **A human principal.** An engine principal is never admitted.
- **Not the submitter.** The reviewer cannot be the same human as the person who submitted the request
  (HTTP 400, audited as denied). Where an account is mapped to a person, people are compared; where it is
  not, account names are compared. A human with accounts that are not all mapped to one person still counts
  as several reviewers, so map every account of one human (see [Who counts as the same
  person](#who-counts-as-the-same-person)). Each identity still needs its own enrolled MFA factor and fresh proof.
- **Not a SAML session.** MFA step-up is not available for SAML sessions (#4935), so a user who
  signed in through SAML is refused with `403` whatever `--mfa-step-up-window-secs` is set to (with step-up on, the central check's generic `403` answers first; with it off, the approver rule's `saml_mfa_unsupported`; before
  #6079, setting it to `0` admitted a SAML approver; it no longer does). Approvers who use SAML cannot
  approve until they sign in with a local account or OIDC.
  **A deployment where every approver signs in through SAML has no working approver path** until
  they are given an OIDC provider or a local account. Under `--auth-mode=sso-only` the only local
  sign-in left is the break-glass account, which is not a substitute. This is a known limitation,
  tracked in #6098 (the SAML step-up decision is #4935).
- **`--mfa-step-up-window-secs=0` no longer lowers approval assurance.** The setting turns the step-up
  gate off for the other step-up endpoints, but approve and reject keep their enrolled-factor and
  300-second proof requirement. A decision made before this control existed gains no retroactive assurance;
  see [Upgrading](upgrading.md).

**MCP clients cannot approve.** MCP callers authenticate with a bearer token and the MCP transport runs no MFA step-up, so the MCP tools
`approve_request` and `reject_request` always return a typed refusal, whatever credential the caller used
(a browser cookie session is refused at `/mcp/v1/` before any tool runs, because it carries no MCP tier). This is an exception
recorded in ADR-1005's exception ledger (entry 2026-10-18): human review is a human-session act. The tools stay registered, and listing
pending approvals through MCP (`list_pending_approvals`, `get_pending_approval_count`) is
unchanged. A supervised-tier agentic worker still gets its ticket from the first call and still
recalls the tool with the `approval_id`; a person approves the ticket in the dashboard or over REST
with a signed-in session.

**Failure behaviour.**

- If the server cannot resolve the caller's session while recording the decision, the request fails
  closed with `503` and the request stays pending. It is no longer recorded with the reviewer
  `unknown`.
- The approval attempt is written to the audit log before the decision is applied. If that audit row
  cannot be written, the request returns `503` and nothing changes (#5823).
- An approved request that has not been used within 7 days of its review is refused when it is
  consumed, even if no new request has been submitted since to sweep expired tickets. The check
  uses database time. The submitter must request approval again. The status shown in the Approvals
  tab and page, and returned by the list routes, is only rewritten to `expired` by the next approval
  submission, so an aged approved request keeps showing `approved` until then although it can no
  longer be used (tracked in #6098).

**If the dialog says you do not have permission.** For an approver refusal (`approver_assurance_required:<reason>`, whether a class or an MFA refusal) the Approvals dialog shows the refusal's own remediation text, which names the next step. For any other `403` it shows the generic "You do not have permission" text, and the response's own message names the cause. The causes, in the order the server checks them: the request carried no same-site
`Origin` or `Referer` (for example a reverse proxy rewrites `Host` and the public address is not
listed in `--csrf-trusted-origin`; the server-wide same-site check answers this first, before any
step-up); you signed in through SAML while step-up is on (the central step-up check, before the
route handler); then, in the handler, you lack `Approval:Approve`; your account has no
enrolled MFA factor; your account has been deleted or deactivated; your single sign-on login carried no MFA claim; or you signed in through SAML with step-up switched off (`--mfa-step-up-window-secs=0`), which the approver rule still refuses. The Approve and Reject buttons are a
render hint only: an unenrolled or SAML session is shown them and the route still refuses it. The Approvals tab on Instructions has no dialog: on a `403` it shows the same remediation text in a toast for an approver refusal and the server's message for any other `403`, "Your session expired; sign in again." on a plain `401`, and the same code prompt
as the Approvals page on a step-up `401`, then repeats the decision once after a correct code.

### Who counts as the same person

Four-eyes asks whether the reviewer is the same human as the submitter (and, where a request lists
excluded reviewers, as any of them). Yuzu answers it from a mapping of accounts to people, so that one
human with two accounts is not counted as two reviewers. The same question is asked when an approved
request is redeemed through MCP or a file search job, when a schedule fires an approved ticket, and by the Approvals page when
it decides which buttons to show. A schedule ticket that fails it is retired without firing, and the occurrence asks for a
fresh approval instead (see [An ambiguous account link](server-admin.md#an-ambiguous-account-link)).

- **A mapped account is compared by person, an unmapped account by account name.** Two accounts are the
  same human when any person id of one equals any person id of the other. An account with no person is the
  same human only as an account with exactly the same name. A human who holds one mapped and one unmapped
  account, or two unmapped accounts, therefore still counts as two reviewers until every account of that
  human is mapped to one person.
- **Person ids are compared byte for byte.** `Alice` and `alice` are two different persons, and nothing in
  the answer of a set warns about it. Choose one spelling.
- **Where a person comes from.** An OIDC or SAML identity that is linked to a SCIM user has the person
  `scim:<scim id>`. An administrator can also set a person by hand for a local account or an OIDC or SAML
  identity: the Person column of the Users and roles page, `PUT /api/v1/account-persons` or the MCP tool
  `set_account_person` (see [RBAC](rbac.md#account-to-person-mapping-four-eyes) and the
  [REST API reference](rest-api.md#account-to-person-mapping-four-eyes)). Setting a local account to the
  person `scim:<id>` of a linked SSO identity makes the two one human until the identity provider moves that
  identity to another SCIM user; setting the same person by hand on both accounts (the identity's `scim:<id>`
  serves) survives that move. A hand-set person belongs to one account name, so an identity the provider
  signs in under a new name (a new OIDC subject or issuer, or a new SAML NameID or entity ID) must be mapped again unless its SCIM link
  gives it that same id.
- **Every person id counts.** An account with a SCIM link and a hand-set person has both ids in the
  comparison, so a link added later does not split the account from the one it was set to match. The list
  read (`GET /api/v1/account-persons`) gives `shadowed: true` when a hand-set person exists beside a live
  link and the two differ: the link person is the one shown, and both count.
- **One administrator can remap.** An administrator can set or clear the person of any account, their own
  accounts included, and over REST and the dashboard no second person approves that change (an owner ruling on the four-eyes person mapping; the MCP tools `set_account_person` and `clear_account_person` are approval-gated at the supervised tier). Authority changes stay visible instead: every set and clear is an audit row
  (`account_person.set`, `account_person.cleared`) written in the same transaction as the change, and every
  change a SCIM link makes to an identity's person is a row in the table
  `account_person_store.link_change_history`, which a database trigger writes, as did the migration once for the links that already existed (the server has no update or
  delete path on it, but a database role with write privilege can still change it). Reviewing those rows is the detective control today (owner: the deployment's security administrator; cadence: each access review period; a documented default, not enforced by the product); an alert on
  them is planned (step P10 of the four-eyes work, no date). The query that reconstructs who counted as the
  same person on a date is in the [audit log guide](audit-log.md#reconstructing-who-counted-as-the-same-person-four-eyes).
- **A residual that stays open.** A local account set by hand to `scim:X` and an SSO identity that is never set
  by hand read as two people after the identity provider moves that identity to another SCIM user Y (the
  identity's link person becomes `scim:Y`, which no longer equals `scim:X`). The move is recorded in
  `link_change_history`, and it is closed only by setting both accounts by hand to one person (for those two
  account names; see above for a name change).
- **A mapping change during a decision is not seen by it.** Each decision (approve, reject, an MCP or file
  search redemption, the cover of a later slice of an approved read, the queueing of a schedule's run)
  first reads the mapping and then writes or answers in a separate step. A mapping change that commits between the
  read and that write is not seen by that decision, so a ticket can be approved or spent on a check that
  was already out of date. Holding the mapping to the
  decision (mapping version pins that refuse the ticket when the mapping changed) is planned (step P5 of
  the four-eyes work, no date).

**When the mapping cannot be decided.** The mapping is read at the moment of the decision.

| The mapping | Approve | Reject |
|---|---|---|
| Could not be read (a database fault) | `503`, retryable (`retry_after_ms` `5000`); the ticket is unchanged and still pending. An MCP redemption of an approved ticket answers a retryable store error and the ticket is not consumed. | `503`, retryable, when the submitter's mapping could not be read. An unreadable excluded reviewer does not stop a reject. |
| Can never be decided: two SCIM link rows spell one principal name with different users (`ambiguous_link`), a name that splits at more than 32 `#` characters (`too_many_splits`), or a name over 2048 bytes or holding a NUL byte (`name_invalid`) | `409`, not retryable (`retry_after_ms` null); the ticket is unchanged and still pending. An MCP redemption is refused `-32003` with no retry hint (audit reason `mapping_undecidable`) and the approved ticket is not consumed (an approved ticket cannot be rejected). A file search job's redemption, over REST or `create_file_search_job`, answers its uniform `approval_refused` instead. When only the reviewer's own account cannot be decided, the `409` says so: another reviewer whose account resolves may approve, and rejecting is also possible (if the request is not otherwise approvable, for example an excluded reviewer's mapping cannot be read or the frozen request cannot be verified, the `409` offers rejecting only); an MCP redemption of a ticket approved by such an account says to request a new approval from another reviewer. When the submitter or an excluded reviewer cannot be decided, reject the request (for the `409`). An `ambiguous_link` has no supported repair in this release ([An ambiguous account link](server-admin.md#an-ambiguous-account-link)); `too_many_splits` and `name_invalid` come from the account name itself, which no link change alters, and a request from a principal whose own account name cannot be resolved can never be approved. | Proceeds. The audit row records `person_mapping_undecidable=<cause>` when the submitter or an excluded reviewer comparison was the undecidable one, with the same cause an approve by that reviewer would report. |

An agentic worker should stop on the `409`, not retry it: only rejecting
the request, or (when only the reviewer is undecidable and the `409` says another reviewer may approve) another reviewer's approval resolves it. The Approvals page shows no button when the submitter's mapping could not be read, and
hides Approve while keeping Reject (with a hint saying why) when only Approve is held by the mapping: an excluded
reviewer's mapping that could not be read, or a mapping that can never be decided.

### Approval API

Approve and reject need a signed-in session cookie (see [Who can approve](#who-can-approve)); a bearer
token is refused. The examples assume a session that has completed MFA step-up. A cookie-session `POST` must carry an `Origin` (or `Referer`) naming the server, as a browser sends; a request with neither, or naming another site, is refused with `403` (`--csrf-trusted-origin` entries are accepted). The error table is in the [REST API reference](rest-api.md).

```bash
# Check pending approval count
curl -s -b cookies.txt \
  http://localhost:8080/api/approvals/pending/count

# Approve an execution request
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/approvals/REQ-001/approve \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"comment": "Reviewed — safe to proceed."}'

# Reject an execution request
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/approvals/REQ-001/reject \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"comment": "Not approved for production during change freeze."}'
```

---

## 8. Concurrency Model

**Corrected 2026-08-31 (ADR-1007) — only `per-device` is actually enforced.** See
`docs/yaml-dsl-spec.md` §12 for the full corrected model (mode-by-mode status, why enforcement is
server-side rather than agent-side, the `plugin: server`-class catalog-definition caveat, what
remains unenforced and why) and `docs/Instruction-Engine.md` §10 for the implementation summary.
This section previously described a fully-implemented 5-mode system, including a wait queue; none
of that was ever built except the one mode below.

### Modes

| Mode | Enforcement | Scope | Status |
|---|---|---|---|
| `per-device` | Server-side | One execution of this definition per device at a time | **Enforced** (default; 191 real shipped definitions use it). |
| `per-definition` | None | — | **Not enforced** — used only on catalog-only definitions with no live dispatch path. Do not rely on this for dangerous global operations (schema migration, bulk delete) — nothing prevents concurrent execution. |
| `per-set` | None | — | **Not enforced, unspecified** — no grouping key defined anywhere. Zero real usage. |
| `global:<N>` | None | — | **Not enforced** — not used in any shipped definition. |
| `unlimited` | None | No limits | No enforcement needed. |

### How Enforcement Works

**`per-device` (the only enforced mode):** enforced server-side. At dispatch, the server holds a
claim on `(definition_id, agent_id)` in a dedicated Postgres table
(`execution_tracker.concurrency_claims`, race-free via a partial unique index), excludes any agent
already holding an open claim for this definition, and releases the claim when that agent reaches
a terminal status. There is no wait queue — an excluded agent is simply not dispatched to on this
attempt; retry once the in-flight execution completes. Error code `3003` is registered for this
condition but not yet surfaced through the dispatch response. Not covered by this gate: raw MCP/REST
dispatch (no `definition_id` in scope) and the fleet-broadcast arm of dispatch.

**One release exception worth knowing:** cancelling an execution does **not** release its claim
(there is no way to tell the agent to stop, so a cancelled-but-still-running execution's claim
behaves like a normal in-flight one until a terminal response or the reconciler's TTL bound releases
it — worst case, one hour). A `per-device` definition dispatched via a **workflow step** (as opposed
to a direct execute call or a schedule) releases and renews the same way as any other dispatch path
— it just won't show progress in the executions drawer, since workflow-step dispatch doesn't yet
correlate a real execution id there.

**All other modes** are accepted and stored but have no enforcement effect — they behave exactly
like `unlimited` in practice.

### YAML Syntax

```yaml
spec:
  execution:
    concurrency: per-device          # default — the only mode actually enforced
    # concurrency: unlimited         # no limits (also the practical effect of any unsupported value)
```

### Stagger

For large-fleet dispatch, stagger introduces a per-agent delay before execution to avoid thundering herd problems. Each agent calculates: **total wait = `fixedDelaySeconds` + random(`0`, `maxDelaySeconds`)**.

```yaml
spec:
  execution:
    stagger:
      maxDelaySeconds: 60       # each agent delays 0-60s randomly
      fixedDelaySeconds: 5      # plus a fixed 5s base delay
```

If the command has an expiration (`expires_at`) and the total delay causes it to expire, the agent sends a `REJECTED` response and skips execution.

The REST API also supports stagger/delay via the `stagger` and `delay` integer fields on `POST /api/command`:

```bash
curl -X POST http://server:8080/api/command \
  -H "Content-Type: application/json" \
  -d '{"plugin":"hardware","action":"cpu-info","stagger":30,"delay":5}'
```

---

## 9. Scheduling

The ScheduleEngine supports recurring instruction executions with four frequency types. The scope expression is evaluated at dispatch time, so newly enrolled devices are automatically included.

### Frequency Types

| Type | Fields Used | Description |
|---|---|---|
| `daily` | `time_of_day` | Runs once per day at the specified time. |
| `weekly` | `time_of_day`, `day_of_week` | Runs once per week. `day_of_week`: 0=Sunday through 6=Saturday. |
| `monthly` | `time_of_day`, `day_of_month` | Runs once per month. `day_of_month`: 1-28 (no 29/30/31 to avoid month-length issues). |
| `interval` | `interval_minutes` | Runs every N minutes. Minimum: 1 minute; maximum: 35791394. |

### Execution semantics

A server-side poller checks for due schedules every 30 seconds, so a fire can
land up to ~30 seconds after its due time — but firing is now two stages, not
one. At fire time the poller creates a tracked execution (attributed to the
schedule's creator, appearing immediately in the Executions history; the creator is re-authorized at every fire, and with RBAC off a creator who is no longer an administrator can no longer fire a mutating action, while Read-class actions still fire; the hold rule is in [server-admin.md](server-admin.md)) and
commits a durable occurrence to the command outbox, emitting an
`instruction.schedule_fired` audit event with result `queued`. A leader-gated
delivery loop then drains the outbox and performs the actual dispatch, within
~5 seconds of enqueue — so up to ~35 seconds total from due time to dispatch.
Delivery emits its own `command.outbox_delivered` audit event recording the
real send outcome: `success` (dispatched, with the agents-reached count),
`failure` (no agents currently in scope — recorded and skipped, not retried;
a malformed occurrence; or a redelivery-limit dead-letter, below), or `denied`
(authority was revoked between enqueue and delivery). The execution row's targeted-agent count fills in at
delivery, once the real outcome is known. A systemic delivery-gate failure
(for example, containment status unreadable) is treated as transient: the
same occurrence is retried with back-off rather than failed outright.

A retry re-sends the occurrence's original command ID, so that an agent which
already ran it can recognise and absorb the repeat. An agent only remembers the
most recent 20,000 completed commands, so the server bounds how long an
occurrence may keep being retried. It records the server's dispatch counts just
before the first delivery attempt and, once they have advanced by 10,000 (half
the agent's memory) before a retry, it stops: the occurrence is marked failed
with the note `redelivery_horizon_exceeded`, a `failure`
`command.outbox_delivered` audit event is written, and it is never sent again.
The note is `redelivery_sequence_regressed` instead if the shared dispatch count
went backwards, which means a database restore or a failover that lost recent
writes.

A first delivery attempt that reached no agent at all (the delivery gate was
unreadable) does not start that count: it is recorded again at the next
attempt. If the dispatch counts cannot be read, or recording them does not
commit, the occurrence is held (neither sent nor failed) and tried again on the
next cycle; an unreadable count holds every pending occurrence for that cycle.
The `yuzu_server_command_outbox_deliver_degrade_total` and
`yuzu_server_command_outbox_deliver_hold_cause_total{cause}` counters rise while
that lasts. The `YuzuOutboxHeld` alert fires after a hold of several minutes,
and `YuzuOutboxStampFailing` if recording the counts keeps failing for roughly 35 to 45 minutes or more.
An occurrence that was already being retried keeps counting dispatches during a
hold, so it can be dead-lettered once the counts are readable again.

**After a dead-letter (the run was marked failed and will not be retried).** The failed occurrence may have executed once, or may
never have been sent at all (for example while a delivery gate stayed unreadable
on some agents). To find it, use the `query_audit_log` tool (or the dashboard's
audit page) with action `command.outbox_delivered`, and look for rows whose
result is `failure` and whose detail contains `redelivery_horizon_exceeded` or
`redelivery_sequence_regressed`. The detail starts with the scheduled run's
source, occurrence, plugin and action, so search within it rather than for a
prefix. Every successful scheduled run writes a row for the same action, so on a
busy server a failure can be several pages back: give `query_audit_log` a `since`
and `until` and page with `offset`. The row names the command ID as its target and
carries the execution ID and the first eight characters of any approval ID. Open
that execution in the Executions history, check which agents responded, then run
the instruction again by hand if it did not complete. If the occurrence needed an approval, that ticket is spent (a failed
occurrence keeps its ticket consumed), so request a new one (see
[Who can approve](#who-can-approve)). The next scheduled occurrence is
unaffected and fires normally. The occurrence's execution row is not cancelled by
this step. If no agent has answered by the next stuck-execution sweep, which runs
roughly every 15 minutes and looks at executions that are over 30 minutes old,
the sweep may cancel it, including an execution whose agents were reached but
have not responded yet; until then it can look in-flight.

The count is an estimate, not a clock, and it can err in both directions.

*It can end a run early (the safe direction).* It is fleet-wide, so any
operator's or any push's dispatches advance it: a Guardian, asset-tag or sync
push counts once for every target, and one push to 10,000 devices ends every
occurrence that is waiting to be retried at that moment. Guardian control messages
count although they take no place in the agent's memory. A long gateway-directory
outage in which many occurrences are being retried also ages them, because each
retry counts as a dispatch. After a change of leadership on the server, the new
leader also charges every unrecorded dispatch it has made since it started,
however old, so a server that once failed to record 10,000 dispatches ends every
waiting occurrence at each later leadership change until it is restarted.

*It can fail to end a run in time (the unsafe direction).* Dispatches whose
record failed to write are counted only by the server process that made them. A
different server replica, or an earlier run of the same server that has since
restarted or been taken over by another replica, takes that count with it: after a
restart the server cannot tell how many such dispatches passed, so the limit can
trip late. Four other cases also let it trip late: a command dispatched before the
first attempt but delivered to the agent after it is not counted; a database
restore that leaves the dispatch count still above a waiting occurrence's recorded
value reads as small progress; a server replica working from an out-of-date view
can still send an occurrence that another replica has just marked failed; and the
dispatch count cannot see an agent whose own memory was lost. Agents running
without a working command-dedup store are not protected at all: they re-run every
redelivery. None of this is closed by this change; the sound close, in which the
agent refuses an ID older than its own memory, is a protocol change and is not part
of it.

It is not a time limit, so an occurrence stuck on a quiet fleet is not ended by
it. The dispatch-count part of the retry limit is delivered under #3678; a
time-based cap and a retry-count cap remain open under #4167.

Approval-gated runs (the schedule's `requires_approval` flag, or a definition
whose `approvalMode` is not `auto` — there is no operator session on the
scheduled path, so `role-gated` also requires a ticket) submit one approval
request per occurrence and hold at the due time. Approving the ticket fires
the run within one poller cycle; rejecting it skips that occurrence, and the
next occurrence submits a fresh request. While four-eyes is enforcing, a schedule whose action
changes a device does not fire at all, approved or not: see [Automations that stop while four-eyes
is enforcing](four-eyes.md#automations-that-stop-while-four-eyes-is-enforcing). Creating or
enabling such a schedule is still accepted while four-eyes is enforcing, and it then misses every
due time.
Approvals follow the standard four-eyes rule, so the schedule's creator cannot approve their own scheduled
runs (the check compares people where the creator's account is mapped to a person and account names where it is not;
see [Who counts as the same person](#who-counts-as-the-same-person)). Poller health is observable via the `yuzu_schedule_fires_total`,
`yuzu_schedule_fire_failures_total`, `yuzu_schedule_approvals_submitted_total`
and `yuzu_schedule_tick_errors_total` counters.

### Schedule Properties

| Field | Type | Description |
|---|---|---|
| `name` | string | Human-readable schedule name. |
| `definition_id` | string | The instruction definition to execute. |
| `frequency_type` | string | `daily`, `weekly`, `monthly`, or `interval`. |
| `interval_minutes` | int | Minutes between executions (for `interval` type), 1-35791394. |
| `time_of_day` | string | HH:MM format (for `daily`, `weekly`, `monthly`). |
| `day_of_week` | int | 0-6 (for `weekly`). |
| `day_of_month` | int | 1-28 (for `monthly`). |
| `scope_expression` | string | Scope DSL expression evaluated at dispatch time. |
| `requires_approval` | bool | If `true`, each scheduled run goes through the approval workflow. |
| `enabled` | bool | Toggle the schedule on or off without deleting it. |

### Schedule API

```bash
# Create a schedule — daily service check at 06:00
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/schedules \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Daily Service Health Check",
    "definition_id": "crossplatform.service.inspect",
    "frequency_type": "daily",
    "time_of_day": "06:00",
    "scope_expression": "ostype == \"windows\" AND tag:environment == \"Production\"",
    "requires_approval": false,
    "enabled": true
  }'

# Create a schedule — every 30 minutes
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/schedules \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Process inventory sweep",
    "definition_id": "crossplatform.process.list",
    "frequency_type": "interval",
    "interval_minutes": 30,
    "scope_expression": "ostype IN [\"windows\", \"linux\"]",
    "enabled": true
  }'

# Enable or disable a schedule
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/schedules/SCHED-001/enable \
  -H "Content-Type: application/json" \
  -d '{"enabled": false}'

# Delete a schedule
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X DELETE http://localhost:8080/api/schedules/SCHED-001
```

### Execution Tracking for Schedules

Each scheduled dispatch creates a normal `Execution` record. The schedule tracks:
- `next_execution_at` -- when the next run is due.
- `last_executed_at` -- when the last run fired.
- `execution_count` -- total number of completed runs.

---

## 10. Execution Lifecycle

### States

An execution record has one of these statuses:

```
running → succeeded
        → completed
        → cancelled
pending   (a rerun record: nothing is sent)
```

| Status | Meaning |
|---|---|
| `running` | At least one contacted device is still awaited, or the run is not yet finished. |
| `succeeded` | Every intended device answered successfully. |
| `completed` | Finished, but not recorded as fully successful: a device failed, timed out, could not be delivered to, has an unknown outcome or was never reached, or the run's device list was partial or not saved. |
| `cancelled` | Marked cancelled. |

On the Executions page a `completed` run shows "N failed" or "Not fully successful" and is never shown as successful; the status filter for it is "Completed, not fully successful".

**Coverage.** `GET /api/v1/executions/{id}` and the MCP tool `get_execution_status` carry a `coverage` object counting the intended devices and what happened to them. It gives counts only. The `?include=agents` expansion and `get_execution_status` list the devices the server gave up on as `timed_out` or `unknown`; `GET /api/v1/executions/{id}/targets` (MCP `get_execution_targets`) lists the targets, devices never reached included; the list can be partial (`targets_incomplete`). See [the REST reference](rest-api.md#get-apiv1executionsidincludeagents).

**Response deadline.** A contacted device that sends nothing is marked `timed_out` after the response window: the definition's `gather.ttlSeconds` (300 when none applies; software sync 300 plus `delay_max_s`), never less than 660 seconds without a signal. `timed_out` means the server recorded no result. A longer window does not help a gateway-routed command, which the gateway forward ends at 300 seconds; a command still running then reads `unknown`. An agent does not re-send the result of a command that finishes while it is disconnected.

### Per-Agent Tracking

Each agent targeted by an execution has its own status record:

| Field | Description |
|---|---|
| `agent_id` | The targeted agent. |
| `status` | `pending`, `dispatched`, `running`, `success`, `failure`, `timeout`, `rejected`. |
| `dispatched_at` | When the command was sent to the agent. |
| `first_response_at` | When the agent first responded (streaming). |
| `completed_at` | When the agent finished. |
| `exit_code` | Plugin exit code. |
| `error_detail` | Error message if the agent reported failure. |

### Aggregate Counters

The execution record maintains real-time counters:

| Counter | Description |
|---|---|
| `agents_targeted` | Devices the send accepted. Devices never reached are counted in `coverage`, not here. |
| `agents_responded` | Devices with a final reported result, including a server- or gateway-made delivery failure; excludes devices the deadline sweep marked `timed_out` or `unknown`. |
| `agents_success` | Agents that completed successfully. |
| `agents_failure` | Devices with failure, timeout, rejection, `not_delivered`, `timed_out` or `unknown`. |
| `progress_pct` | `(agents_success + agents_failure) / agents_targeted * 100`. |

### Rerun

Rerun creates a new execution linked to the original via `rerun_of`. Two modes:

```bash
# Rerun all agents
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/executions/EXEC-001/rerun \
  -H "Content-Type: application/json" \
  -d '{"scope": "all"}'

# Rerun record for the devices that did not succeed
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/executions/EXEC-001/rerun \
  -H "Content-Type: application/json" \
  -d '{"scope": "failed_only"}'
```

The `scope` field sizes the new record. With `"scope": "failed_only"` it counts, for an original with a saved device list, the listed devices without a successful result (failed, rejected, timed out, not delivered or unknown; devices never reached are not counted), and otherwise the devices that reported failure, timeout or rejection plus any the server gave up on. Any other value (or omitting the field) takes the original's targeted count.

**What a rerun does.** It creates a new `pending` execution record linked to the original; it does not send anything to any device. The REST v1 route `POST /api/v1/executions/{id}/rerun` and the MCP tool `record_execution_rerun` do the same, take a boolean `failed_only` instead of the `scope` string, and answer `dispatched_to_devices: false`. Likewise `POST /api/v1/executions/{id}/cancel` and `cancel_execution` only mark the execution cancelled; they do not stop a command a device already received. See `docs/user-manual/rest-api.md`.

### Cancel

Cancellation records the requesting user for audit:

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/executions/EXEC-001/cancel
```

### Parent/Child Executions

Executions can form hierarchies using the `parent_id` field. This supports:
- **Follow-up instructions** -- a remediation execution that references the original diagnostic.
- **Multi-step workflows** -- a chain of executions where each step references the previous.

---

## 11. Error Codes

Errors are categorized into four domains with non-overlapping numeric ranges.

### 1xxx -- Plugin Errors

| Code | Name | Description | Retryable |
|---|---|---|---|
| 1001 | `PLUGIN_ACTION_NOT_FOUND` | Plugin does not support the requested action | No |
| 1002 | `PLUGIN_PARAM_INVALID` | Parameter validation failed | No |
| 1003 | `PLUGIN_PERMISSION_DENIED` | OS-level permission denied (e.g. non-admin) | No |
| 1004 | `PLUGIN_RESOURCE_MISSING` | Target resource does not exist | No |
| 1005 | `PLUGIN_OPERATION_FAILED` | Action executed but failed | Transient |
| 1006 | `PLUGIN_CRASH` | Plugin segfaulted or threw unhandled exception | No |
| 1007 | `PLUGIN_TIMEOUT` | Plugin did not complete within gather TTL | Once |

### 2xxx -- Transport Errors

| Code | Name | Description | Retryable |
|---|---|---|---|
| 2001 | `TRANSPORT_DISCONNECTED` | Agent lost connection during execution | Always |
| 2002 | `TRANSPORT_STREAM_ERROR` | gRPC stream broken mid-response | Always |
| 2003 | `TRANSPORT_RESPONSE_TOO_LARGE` | Response exceeds max message size | No |

### 3xxx -- Orchestration Errors

| Code | Name | Description | Retryable |
|---|---|---|---|
| 3001 | `DefinitionNotFound` | The referenced InstructionDefinition does not exist | No |
| 3002 | `ApprovalRequired` | Execution blocked pending approval | Awaits human |
| 3003 | `ConcurrencyBlocked` | Registered for `per-device` claim exclusion; not yet surfaced through the dispatch response (ADR-1007) | After slot frees |
| 3004 | `ScopeEmpty` | The resolved target scope matched no agents | No |
| 3005 | `ScheduleExpired` | The schedule's execution window has passed | No |

Names above are the taxonomy's actual registered names (`server/core/src/error_codes.cpp`) — this
row set was corrected from a stale naming scheme this table had carried (`ORCH_*` prefixes that
never matched the code). Like 3003, none of 3001/3002/3004/3005 currently has a production call
site that emits it (`error_codes.cpp`'s registration is not the same as being wired to a real
error path yet) — the retry-semantics column above states the DESIGNED behavior per the taxonomy
entry, not an observed one.

### 4xxx -- Agent Errors

| Code | Name | Description | Retryable |
|---|---|---|---|
| 4001 | `AGENT_PLUGIN_NOT_LOADED` | Required plugin not available on agent | No |
| 4002 | `AGENT_SHUTTING_DOWN` | Agent is in shutdown sequence | On reconnect |
| 4003 | `AGENT_VERSION_INCOMPATIBLE` | Agent version below `minAgentVersion` | No |

### Retry Semantics

| Category | Default Retry | Max Attempts | Backoff |
|---|---|---|---|
| Transport (2xxx) | Always | 3 | Exponential (1s, 2s, 4s) |
| Transient plugin (1005, 1007) | If `retryable: true` | 2 | Linear (5s) |
| Deterministic plugin (1001-1004, 1006) | Never | 0 | -- |
| Agent (4001-4003) | Never (except 4002) | 1 | -- |
| Orchestration (3001-3005) | Per-code as noted | -- | -- |

---

## 12. REST API Reference

All API endpoints require session-cookie authentication. Obtain a session by posting to `/login` first.

There are two API surface areas with different response envelopes:

**`/api/*` endpoints** (instruction engine, registered in `instruction_routes.cpp`/`execution_routes.cpp` and `server.cpp`) use domain-keyed responses:

```json
{
  "definitions": [ ... ],
  "count": 42
}
```

The key name varies by resource type (`"definitions"`, `"executions"`, `"schedules"`, `"approvals"`, `"sets"`, `"agents"`, `"children"`). Error responses use `{"error": "message"}`.

**`/api/v1/*` endpoints** (versioned REST API, registered in `rest_api_v1.cpp`) use a standard envelope with metadata:

```json
{
  "data": { ... },
  "meta": { "api_version": "v1" }
}
```

List endpoints on `/api/v1/*` include pagination:

```json
{
  "data": [ ... ],
  "pagination": { "total": 42, "start": 0, "page_size": 50 },
  "meta": { "api_version": "v1" }
}
```

Error responses on `/api/v1/*`:

```json
{
  "error": "descriptive message",
  "code": 1002,
  "meta": { "api_version": "v1" }
}
```

### Definitions

#### List definitions

```
GET /api/instructions
```

Query parameters: `name`, `plugin`, `type`, `set_id`, `enabled_only`, `limit`.

```bash
# List all definitions
curl -s -b cookies.txt http://localhost:8080/api/instructions

# Filter by plugin
curl -s -b cookies.txt "http://localhost:8080/api/instructions?plugin=services"

# Filter by type
curl -s -b cookies.txt "http://localhost:8080/api/instructions?type=question"
```

#### Get a single definition

```
GET /api/instructions/{id}
```

```bash
curl -s -b cookies.txt \
  http://localhost:8080/api/instructions/crossplatform.service.inspect
```

#### Create a definition (JSON)

```
POST /api/instructions
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions \
  -H "Content-Type: application/json" \
  -d '{
    "id": "crossplatform.service.inspect",
    "name": "Inspect Service Status",
    "version": "1.2.0",
    "type": "question",
    "plugin": "services",
    "action": "inspect",
    "description": "Returns current state of a named service.",
    "platforms": "windows,linux,darwin",
    "approval_mode": "auto",
    "concurrency_mode": "per-device",
    "parameter_schema": "{\"type\":\"object\",\"required\":[\"serviceName\"],\"properties\":{\"serviceName\":{\"type\":\"string\"}}}",
    "result_schema": "[{\"name\":\"state\",\"type\":\"string\"},{\"name\":\"pid\",\"type\":\"int32\"}]"
  }'
```

#### Update a definition

```
PUT /api/instructions/{id}
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X PUT http://localhost:8080/api/instructions/crossplatform.service.inspect \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Inspect Service Status",
    "version": "1.3.0",
    "description": "Updated description with new fields."
  }'
```

#### Delete a definition

```
DELETE /api/instructions/{id}
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X DELETE http://localhost:8080/api/instructions/crossplatform.service.inspect
```

#### Save from YAML

```
POST /api/instructions/yaml
```

Accepts `Content-Type: application/x-yaml`. Parses the YAML, extracts metadata and spec fields, and creates or updates the definition. The verbatim YAML is stored as `yaml_source`.

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions/yaml \
  -H "Content-Type: application/x-yaml" \
  --data-binary @my-definition.yaml
```

#### Validate YAML (dry run)

```
POST /api/instructions/validate-yaml
```

Returns validation errors without saving.

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions/validate-yaml \
  -H "Content-Type: application/x-yaml" \
  --data-binary @my-definition.yaml
```

#### Import from JSON

```
POST /api/instructions/import
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions/import \
  -H "Content-Type: application/json" \
  -d @exported-definition.json
```

#### Export to JSON

```
GET /api/instructions/{id}/export
```

```bash
curl -s -b cookies.txt \
  http://localhost:8080/api/instructions/crossplatform.service.inspect/export \
  -o exported-definition.json
```

#### Execute an instruction definition

```
POST /api/instructions/{id}/execute
```

Dispatches the instruction definition to agents. Requires `Execution:Execute` permission.

**Request body:**

```json
{
  "agent_ids": ["agent-uuid-1"],
  "params": {"path": "C:\\Windows\\System32\\notepad.exe"}
}
```

- `agent_ids` — optional array of specific agent IDs to target.
- `scope` — optional scope expression (e.g., `group:servers`, `os:windows AND tag:prod`), or `__all__` for every enrolled agent. **Omit both `scope` and `agent_ids`** to broadcast. A *supplied* empty string, a non-string `scope`, an empty `agent_ids`, a non-array `agent_ids`, or a non-string entry is refused with `400` rather than widened to the whole fleet (#2500) — a target the caller named that resolves to nothing is an error, not a request for everything.
- `params` — key-value parameters to pass to the plugin action. Keys should match the definition's `parameter_schema`.
  This route checks them against it (see [Parameter validation](#parameter-validation)).

**Response (200):**

```json
{
  "command_id": "filesystem-a1b2c3",
  "execution_id": "exec-d4e5f6",
  "agents_reached": 3,
  "definition_id": "crossplatform.files.exists"
}
```

- `command_id` — legacy correlation token; retained on the response body for future use. To poll individual agent results, call `query_responses` with the `execution_id` (exact — just this dispatch) or `instruction_id` (all responses to that definition); `command_id` itself is not a `query_responses` filter.
- `execution_id` — per-run identifier required by `GET /api/v1/events` (live JSON SSE stream) and `GET /api/v1/executions/{id}` (final state lookup). Agentic workers should subscribe to the events stream with `?execution_id=<execution_id>` immediately after dispatch to watch progress in real time. Empty string if the server was started without an `ExecutionTracker` (test harnesses and stripped-down deployments only — production always has one).
- `agents_reached` — number of agents the command was actually sent to (may be smaller than the targeted set if some are offline).
- `definition_id` — echoes the path parameter.

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instructions/crossplatform.files.exists/execute \
  -H "Content-Type: application/json" \
  -d '{"params":{"path":"C:\\Windows"}}'
```

> **Approval gate:** The response varies based on the definition's `approval_mode`. Definitions with `approval_mode: auto` return HTTP 200 with an immediate execution result. Definitions with `approval_mode: role-gated` or `always` return HTTP 202 with a `pending_approval` status and an `approval_id` when the caller requires approval. See [Section 7](#7-approval-workflows) for details.

**Versioned and MCP twins (#2146).** `POST /api/v1/instructions/{id}/execute` and the MCP tool `execute_instruction_definition` run the same pipeline with the same `agent_ids` / `scope` / `params` and the same `approval_mode` rules, with these differences from the route above: the v1 response is wrapped as `{"data": {...}, "meta": {"api_version": "v1"}}` and every error carries an A4 envelope with a machine-readable `reason`; a call is audited `requested` BEFORE it dispatches and refused with `503` if that row cannot be stored (the legacy route audits after the send); the `202` body adds `approval_mode`; zero agents reached is an error with a `reason` (`400` for `invalid_scope`, `503` otherwise) rather than the legacy untyped `503`; the check order puts the dispatch authorization (`403`/`400` with a `reason`) and the destructive-targeting rules (`400` `destructive_untargeted` / `forensic_untargeted`, `404` `destructive_no_visible_target`) before the definition's approval, so a call that is refused for those reasons never queues an approval. A definition id holding a control character (a byte below `0x20` or equal to `0x7F`, NUL included) or not valid UTF-8 (reachable on REST, where the HTTP layer percent-decodes the path to raw bytes) is refused before the definition is looked up (`400` / `-32602`, `reason` `invalid_definition_id`, a `denied` audit row, nothing queued or dispatched); the legacy route does not apply that check. A dispatch that throws part-way answers `500` / `-32603` `dispatch_exception` with no retry hint, and names the execution row it left running as the typed field `error.execution_id` (`error.data.execution_id` on MCP) plus, when known, the lower-bound count of agents already sent the command as `error.agents_sent` (`error.data.agents_sent`; a gateway-routed agent counts once its command is queued for forwarding, which can still fail): check that execution's results or close it with `cancel_execution` before running the definition again. Like the legacy route, neither twin reads the definition's `enabled` flag. The MCP twin does not stream progress, and a definition whose `approval_mode` is not `auto` answers `pending_approval` for an operator-tier or a supervised-tier token alike: a tier's auto-approval or consumed ticket never stands in for the definition's own approval, and a supervised token's ticket never lifts the admin-or-approval requirement of the definition's `plugin.action` either: a non-administrator is refused with `approval_required` (permanent, no ticket minted). See the [REST API reference](rest-api.md) and the [MCP guide](mcp.md).

#### List definitions (v1 endpoint)

```
GET /api/v1/definitions
```

The versioned v1 endpoint. Returns all definitions with the `{"data": [...], "pagination": {...}, "meta": {...}}` envelope. Note: this endpoint does not currently accept query parameters for filtering -- it returns all definitions. Use `/api/instructions` with query parameters (`name`, `plugin`, `type`, `set_id`, `enabled_only`, `limit`) if filtering is needed.

```bash
curl -s -b cookies.txt http://localhost:8080/api/v1/definitions
```

### Instruction Sets

#### List instruction sets

```
GET /api/instruction-sets
```

```bash
curl -s -b cookies.txt http://localhost:8080/api/instruction-sets
```

#### Create a set

```
POST /api/instruction-sets
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/instruction-sets \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Service Operations",
    "description": "All service management definitions"
  }'
```

#### Delete a set

```
DELETE /api/instruction-sets/{id}
```

Definitions in the set are not deleted: their `instruction_set_id` is cleared.

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X DELETE http://localhost:8080/api/instruction-sets/SET-001
```

### Schedules

#### List schedules

```
GET /api/schedules
```

Query parameters: `definition_id`, `enabled_only`.

```bash
# List all schedules
curl -s -b cookies.txt http://localhost:8080/api/schedules

# List only enabled schedules
curl -s -b cookies.txt "http://localhost:8080/api/schedules?enabled_only=true"
```

The dashboard's Schedules tab (see [Dashboard UI](#13-dashboard-ui) below) is backed by the
versioned `GET /api/v1/schedules` twin, not the legacy endpoint above. If the schedule store is
temporarily unreachable, the tab shows "Schedule list temporarily unavailable — retry shortly"
instead of an empty list. Schedule reads (dashboard, REST v1, and MCP `list_schedules` alike) are
capped at 100 rows; if a fleet has more schedules than that, the tab shows a partial-list notice
above the table, and `GET /api/v1/schedules`'s JSON response carries `result_truncated_by_cap: true`
(see [REST API](rest-api.md#get-apiv1schedules)) — the two are the same underlying signal.

#### Create a schedule

```
POST /api/schedules
```

See [Section 9](#9-scheduling) for the full field reference and examples.

#### Delete a schedule

```
DELETE /api/schedules/{id}
```

```bash
curl -s -b cookies.txt -X DELETE http://localhost:8080/api/schedules/SCHED-001 -H "Origin: http://localhost:8080"
```

#### Enable/disable a schedule

```
POST /api/schedules/{id}/enable
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/schedules/SCHED-001/enable \
  -H "Content-Type: application/json" \
  -d '{"enabled": true}'
```

### Approvals

#### List approvals

```
GET /api/approvals
```

Query parameters: `status`, `submitted_by`.

```bash
# List all approvals
curl -s -b cookies.txt http://localhost:8080/api/approvals

# List pending approvals
curl -s -b cookies.txt "http://localhost:8080/api/approvals?status=pending"
```

#### Pending approval count

```
GET /api/approvals/pending/count
```

```bash
curl -s -b cookies.txt http://localhost:8080/api/approvals/pending/count
```

#### Approve

```
POST /api/approvals/{id}/approve
```

Approve and reject need a signed-in session cookie, an enrolled MFA factor with a fresh proof (#6079) and a
same-site `Origin`/`Referer`; an API or MCP token is refused
with `403`. See
[Who can approve](#who-can-approve) and the error table in the [REST API reference](rest-api.md).

The reviewer must be a different human from the submitter (accounts mapped to one person count as one human, and unmapped accounts are compared by name; see [Who counts as the same person](#who-counts-as-the-same-person)): self-approval
with the same account, or with another account of the same person, is rejected with HTTP 400 (`"reviewer cannot be the same as the submitter"`),
and the denied attempt is recorded in the audit log. A person mapping that cannot be read answers `503` (retryable) and one that can never be decided answers `409` (not retryable; reject the request, or, when only the reviewer's own account is undecidable, have another reviewer approve it); both leave the request pending. The `comment` is capped at
4,000 bytes (HTTP 400 beyond that).

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/approvals/REQ-001/approve \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"comment": "Approved."}'
```

#### Reject

```
POST /api/approvals/{id}/reject
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/approvals/REQ-001/reject \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"comment": "Denied — change freeze in effect."}'
```

### Executions

All routes below are management-group confined (#3789) — see `rest-api.md`'s "Executions" section
for the per-route permission and confinement/404 behavior.

#### List executions

```
GET /api/executions
```

Query parameters: `definition_id`, `status`, `limit`.

```bash
# List all executions
curl -s -b cookies.txt http://localhost:8080/api/executions

# Filter by definition
curl -s -b cookies.txt "http://localhost:8080/api/executions?definition_id=crossplatform.service.inspect"

# Filter by status
curl -s -b cookies.txt "http://localhost:8080/api/executions?status=completed"
```

#### Get a single execution

```
GET /api/executions/{id}
```

```bash
curl -s -b cookies.txt http://localhost:8080/api/executions/EXEC-001
```

#### Get execution summary

```
GET /api/executions/{id}/summary
```

Returns aggregate counters including `progress_pct`.

```bash
curl -s -b cookies.txt http://localhost:8080/api/executions/EXEC-001/summary
```

#### Get per-agent statuses

```
GET /api/executions/{id}/agents
```

```bash
curl -s -b cookies.txt http://localhost:8080/api/executions/EXEC-001/agents
```

#### Get child executions

```
GET /api/executions/{id}/children
```

```bash
curl -s -b cookies.txt http://localhost:8080/api/executions/EXEC-001/children
```

#### Rerun

```
POST /api/executions/{id}/rerun
```

```bash
# Rerun record for the devices that did not succeed
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/executions/EXEC-001/rerun \
  -H "Content-Type: application/json" \
  -d '{"scope": "failed_only"}'
```

#### Cancel

```
POST /api/executions/{id}/cancel
```

```bash
curl -s -b cookies.txt \
  -H "Origin: http://localhost:8080" \
  -X POST http://localhost:8080/api/executions/EXEC-001/cancel
```

Cancelling an execution that already finished (`succeeded`, `completed` or `cancelled`) answers `409` and changes nothing; the Executions page offers Cancel only for executions that are still running. Per-device results and the live view are on the page's detail pane.

---

## 13. Dashboard UI

The Instruction Management page is accessible from the main dashboard. It uses HTMX to load content fragments without full page reloads.

### Tabs

| Tab | Description |
|---|---|
| **Definitions** | Browse, search, create, edit, and delete instruction definitions. Supports both form mode and CodeMirror YAML editor. |
| **Executions** | Execute instructions and view results. The top section provides an execution form: select a definition from the dropdown (grouped by plugin), fill in parameters (auto-populated from the definition's schema), choose a scope (all agents, a group, or an individual agent), and click Execute. Below the form, the execution history table shows each run with a 4-segment status sparkbar (succeeded / failed / running / pending — length encodes count, hue encodes status), the resolved definition name, the wall-clock dispatch time in the operator's local timezone (`HH:MM:SS.mmm <TZ>`, e.g. `12:22:33.251 BST`; full ISO-8601 UTC on hover), and — on failed rows — an 80-character preview of the most recent agent error. The "Fan-out" cell shows succeeded / failed / targeted counts that update in real time as agents respond. Click any row to expand an inline drawer that **live-updates via SSE as responses arrive** — no page reload required. The drawer shows a KPI strip (Total / Succeeded / Failed / p50 / p95 duration), a small-multiples agent grid colored by status (decile-bucketed when the execution targets more than 1024 agents), a per-agent table sorted failed-first with inline duration bars, and a responses table with a **Time** column showing the server-side response arrival time at millisecond precision (same wall-clock format as above). A device the server gave up on (`timed_out` or `unknown`) is counted and listed as failed, with no exit code or duration, and its duration is left out of the p50 and p95 figures (the `kpi` object that REST `?include=agents` and the MCP `get_execution_status` return keeps the stored duration of one that answered late); if those outcomes cannot be read, the drawer says its figures may be incomplete. The drawer re-reads the run when it finishes and when connecting or reconnecting to its live stream is refused; if a stream that had opened is refused, it retries with a backoff of 1 to 60 seconds, and after 30 tries with no successful open it gives up and shows "Live updates unavailable.". The drawer is keyboard-reachable via Tab and Enter/Space. The Executions page (`/executions`) takes `?definition_id=<id>` and `?status=<s>` to pre-filter the list and `?id=<execution>` to open one. The drawer's responses table, its live updates and the page detail omit the rows of Forensics-tier plugins (`app_usage`, `browser_inventory`, `certificates`, `execution_artifacts`, `interaction`, `privacy_permissions`, `process_introspect`, `remote_access_audit`) for a caller without `Forensics:Read`, with no marker, and the failure preview of such a command is a short machine token; see "Forensics-tier rows" in `rest-api.md`. |
| **Schedules** | Create, enable/disable, and delete recurring schedules. Shows next and last execution times. |
| **Approvals** | Review pending approval requests. Approve or reject with comments. The sidebar's Approvals entry shows the pending count. Rows for requests you did not submit are reduced unless you hold `Approval:Approve` (see the next paragraph, and "Who reads approval requests in full" in the RBAC guide for which roles do). A submitting account cannot review its own request, nor can another account of the same person (people are compared where accounts are mapped, account names where they are not; see [Who counts as the same person](#who-counts-as-the-same-person)). When the person mapping holds back only Approve, the row shows a hint and keeps Reject; when the submitter's mapping cannot be read, it shows neither button. A pending row you submitted shows a "You submitted this" hint saying another reviewer must approve, instead of buttons, and any backend denial (self-review, already-reviewed) surfaces as an error toast. |

**Executions and Approvals pages.** `/executions` and `/approvals` are read-only pages in the sidebar under Instructions: Executions lists the dispatch history with the same status counters as the tab, and Approvals lists the approval queue, pending first. Both honour your access scope and show a note, not an empty list, when a store cannot be read. Executing stays on the Instructions tab. On `/approvals`, pending rows carry Approve and Reject buttons (dialog with an optional comment). The page shows a request's scope in full up to 17,408 bytes (a bound request is at most 16 KiB, so it is always shown whole), to a reader who can approve and to the submitter. A reader who cannot approve sees a reduced row for other people's requests: the scope cell reads `(redacted - confined view)`; the reviewer comment, the frozen request and the excluded reviewers are not shown; a bound request still shows its digest and target count; and there are no Approve or Reject buttons. You always see your own requests in full. If the reviewer-permission check cannot be completed, the page shows a note instead of rows. To read other people's requests in full, hold `Approval:Approve` (the seeded `Operator` and `Administrator` roles do); from an agent, use a supervised-tier MCP token owned by such a user, because a readonly or operator-tier token is reduced even when its owner can approve. The scope of an `import_definition` or `save_definition_yaml` ticket opens with the tool and the definition's `approval_mode`, `plugin`, `action`, `definition_id` and `name` (or `parse_error: true` when the document could not be read), and ends with the byte length and SHA-256 of the document, so the digest identifies the exact bytes. The short scope cell shows only the START of that subject (the dispatch-relevant fields come first); open the request for the whole subject. An import always shows the `approval_mode` it will store: the document's, else for a signed document the one in its `yaml_source`, else `auto` (a signed document's `yaml_source` is read for `plugin`, `action` and `approval_mode` only; the id and name come from the document, and an omitted id is generated by the server at import); a YAML save shows the YAML's `approval_mode` when it states one, otherwise `auto` for a create (which stores `auto`) and none for an update (which keeps the stored value). A larger scope, which only an unbound request from a tool with no bound of its own can have, is shown clipped: the row is tagged "Scope clipped", the detail panel states the true size, Approve is withheld and Reject stays. As an approver or the submitter, read the full scope with `GET /api/v1/approvals`, then approve with `POST /api/approvals/{id}/approve` from a signed-in session (an API token or an MCP client cannot approve). The older Approvals tab does the same. On `/executions`, selecting a row shows per-device results; a running execution updates live over SSE (a chip shows the stream state); and **Cancel execution** (dialog, shown when you may cancel and the execution is not finished) marks the record cancelled; it sends nothing to devices. Fleet-wide figures (today, all time, device success rate, average duration) appear for unconfined operators only and are hidden when the store cannot be read. The device success rate is successes divided by contacted devices over finished runs; devices that were never reached are not in it.

**Workflows page.** `/workflows` is a page in the sidebar under Instructions (its workflow actions are described below): the workflow definitions (name, description, step count; selecting one lists its steps with each step's failure policy) and the recurring schedules. Schedules run a single instruction on the cadence the scheduler really applies (once, every N minutes, daily, weekly or monthly; time of day, weekday and day of month are stored but not used) and are not linked to workflows. A schedule you did not create shows only whether it targets all devices or a subset.

The definitions table also shows each workflow's Last run and Result (the newest run you may see: "Not run" when there is none, "None visible" when runs exist only on devices outside your scope, "Unknown" when the list of newest runs was cut off before it reached that workflow). Selecting a workflow loads its latest run in the **Latest run** panel (status, start, duration, device count and one row per step) and the **Recent runs** disclosure lists its ten newest runs; selecting one loads it. A step shown as *Dispatched* means the command was sent: it says nothing about the result on a device, and for a caller confined to a device scope it reads *Dispatched (run-wide)* because the send covered the run's whole target list. A skipped step says why only for the three reasons the engine writes (condition not met, previous step failed, workflow aborted); a failed step shows its error text when the engine stored one, otherwise "No detail.". A run is visible to you only if at least one of its target devices is in your scope; a run you may not see and a run that does not exist look the same.

**Workflow actions.** **New workflow** (shown when you hold `Workflow:Write`) opens a dialog for the workflow's YAML; the server's message is shown if the YAML is refused, and nothing runs until you run it. Each row's **Run now** (needs `Workflow:Execute`) opens a device checklist built from the connected devices you may see (filter box, the first 200 matches shown, at most 500 selected); without permission to list devices it falls back to a box of device ids, one per line. Each step is sent to every selected device in order; a step whose instruction needs approval is refused, and device results are not collected on this page. The server runs the whole workflow before it answers, so the page waits 8 seconds, then says the run may keep running on the server, disables that workflow's Run now and checks its newest run every 5 seconds for up to 10 minutes. Check Recent runs before running it again. The server stops a run 60 seconds after the call, and the page's own wait ends at 8 seconds with only the timeout message, so read the run in Recent runs to see how it ended. An account may have 2 runs in progress at once, and the server as a whole has a limit shared with its other open streams; a refused click shows the server's message; an HTTP 429 adds "Try again in N seconds", and a 503 (the server is shutting down or a store is unavailable) shows the server's own advice, or "Try again shortly.", with no retry time. A run the page stopped waiting for still holds one of your two slots until it ends, which can take up to a minute, so another click can be refused for that long. **Delete** in the Steps panel (needs `Workflow:Delete`) retires the workflow after a confirmation; run history is kept and there is no undelete in the console. A control you may not use is shown disabled with the permission it needs. Instruction names appear on step rows only if you also hold `InstructionDefinition:Read`; otherwise the step's label or instruction id is shown. **Schedule actions.** Each schedule row has **Enable**/**Disable** and **Delete**, enabled only on schedules you created (a schedule with no recorded creator is nobody's, so both stay disabled). **Enable** needs `Schedule:Write` and `Execution:Execute` and asks for confirmation because the schedule then runs without anyone present; **Disable** needs `Schedule:Write` and is one click; **Delete** needs `Schedule:Delete` and confirms first. After a change the list is re-read and the stored state shown. **New schedule** (needs `Schedule:Write` and `Execution:Execute`; the instruction list needs `InstructionDefinition:Read`) takes a name, an enabled instruction, a cadence (once runs at the next scheduler tick, about now; the scheduler ignores time of day), targets, whether each run needs approval and parameters as JSON. Leaving targets empty needs an explicit acknowledgement that it reaches every device. A final summary shows the instruction's approval mode before the schedule is created enabled; a run can still be refused when it fires. Not verified by running a workflow against a live fleet: how the page behaves when the server stops a run at the 60 second bound after the page has stopped waiting.

Who sees what: Administrator, Operator, PlatformEngineer, Viewer and ITServiceOwner hold `Workflow:Read` and see all definitions; runs follow the fleet-read scope of the account. A caller scoped only to management groups is refused the definitions and schedules panels (the existing global-grant rule) but sees runs that include a device in scope. ITServiceOwner can create, enable and delete its own schedules elsewhere but has no Run, New workflow or Delete workflow control, and a service-scoped token is refused the schedules panel outright.

Operational notes: listing definitions reads each workflow's steps with one query per row (up to 101 per page load, newest first), so the page asks for 101 and never renders the YAML. Opening the page or refreshing a denied panel writes a denial audit row for each refused panel, so a denied panel is not polled; reading a run's detail writes `workflow_execution.detail.fetch`. Not verified by running it: that a run keeps going on the server when the browser disconnects, and the content of the `perm_fn` denial audit rows for the refused panels.

### YAML Editor

The definition editor supports two modes:

- **Form mode**: Structured inputs with dropdowns for type, platform, concurrency mode, and approval mode. Validation feedback inline.
- **Code mode**: Full CodeMirror editor with YAML syntax highlighting. Paste or write YAML directly. A "Validate" button checks syntax without saving.

Both modes save through the same `/api/instructions/yaml` endpoint.

### Inline Parameters (CLI-style)

The dashboard instruction bar supports CLI-style inline parameters using `key=value` syntax:

```
filesystem exists path=C:\Windows\System32\notepad.exe
registry get_value hive=HKLM key=SOFTWARE\Microsoft\Windows value=ProductName
```

**Syntax rules:**
- Tokens containing `=` are parsed as `key=value` parameters
- Tokens without `=` form the command text (plugin + action)
- Quoted values are supported: `key="value with spaces"`
- Keys are lowercased; values preserve original case
- Parameters are passed to the plugin as a `map<string, string>`

This differs from YAML-parameterised instructions where parameters are defined in the `parameter_schema` of an `InstructionDefinition`. Inline parameters are ad-hoc and bypass schema validation — they are sent directly to the plugin action. YAML-defined parameters provide type constraints, descriptions, default values, and validation.

### Response Visualization (chart deck)

When the dispatched (plugin, action) reverse-resolves to an enabled `InstructionDefinition` that declares `spec.visualization` or `spec.visualizations`, a chart deck auto-renders above the results table — no operator action required. The dashboard:

1. Resolves `(plugin, action)` to the first enabled definition with a configured visualization. The reverse-lookup is gated on `InstructionDefinition:Read` in addition to `Execution:Execute`; an operator without `InstructionDefinition:Read` sees the dispatch succeed but no chart appears.
2. Emits an OOB `<div id="chart-deck-host">` with a 2-second deferred load trigger so responses have time to arrive.
3. Fetches `/fragments/results?...&definition_id=<id>` which returns one chart-card placeholder per configured chart in a `<div class="yuzu-chart-deck">` container.
4. The Yuzu chart adapter (`/static/yuzu-charts.js`) — built on Apache ECharts 5 (`/static/echarts.min.js`) and themed from Yuzu design tokens — populates each placeholder from `GET /api/v1/executions/{id}/visualization?definition_id=<id>&index=<N>`.

**Limitations operators should expect:**

- **First-match arbitrariness.** When multiple enabled definitions share `(plugin, action)` and more than one declares a visualization, the alphabetically-first definition wins. Authors should ensure at most one chart-bearing definition per `(plugin, action)` — or dispatch via the Instructions tab (which carries `definition_id` explicitly).
- **F5 mid-dispatch.** Reloading the dashboard within the 2-second window cancels the deferred chart load. Re-dispatch to recover.
- **Row cap.** Each chart's underlying response read is capped at 10 000 rows. The read is also capped at 50 MiB of row payload. `rows_capped: true` means the 10 000-row cap cut the read; when either the row cap or the 50 MiB cap cut it, the payload also carries `result_truncated_by_cap: true` and `truncation_cause` (`row_cap` or `byte_cap`). The dashboard renders the chart from the truncated set and shows a "Partial result" notice in the chart's card above the chart, naming which cap cut it. The chart is fetched independently of the results table, so the notice appears on every page that shows the chart deck, including the filtered results view.
- **No definition? No chart.** Free-form `(plugin, action)` dispatches that don't correspond to any enabled definition with `spec.visualization` produce only the standard tabular results — the dashboard does not render an empty chart card.
- **Dashboard YAML editor strips `spec.visualization`.** The dashboard's CodeMirror editor (`POST /api/instructions/yaml`) saves the YAML source verbatim into `yaml_source` but its schema-aware field extractor (`instruction_yaml`, which indexes the id/name/plugin/action/type/description/concurrency/approval columns from both the canonical nested and flat schemas) does not extract `spec.visualization` into the indexed `visualization_spec` column. Result: editing a chart-bearing definition in the dashboard editor and saving silently disables its chart until the definition is re-imported via `POST /api/v1/definitions/import` (JSON envelope, full visualization extraction) or via a server restart that triggers the bundled-content auto-import. Author chart-bearing definitions through `POST /api/v1/definitions/import` rather than the editor save. Tracked as a known gap pending yaml-cpp Windows MSVC resolution (#625).

See `docs/yaml-dsl-spec.md` § `spec.visualization` for the chart configuration schema and `docs/user-manual/rest-api.md` § Execution Visualization for the underlying REST API.

**Worked examples (default-shipped).** Six chart-bearing definitions ship in the in-tree content library as the default demo set:

| Definition | Chart |
|---|---|
| `security.vuln_scan.summary` | pie — vulnerabilities by severity |
| `security.antivirus.defender_status` | pie — Defender real-time protection (the `av_status` row); pie — status reads, failed ones included (the status row) |
| `security.encryption.state` | pie — encryption volumes (BitLocker / LUKS / FileVault) |
| `security.firewall.state` | column (multi-series) — firewall state per profile |
| `security.certificates.discover` | pie — certificates by issuer (top-N + Other) |
| `device.os_info.os_name` | pie — OS distribution across the fleet |

They are bundled as `InstructionSet demo.visualization.fleet-posture` (`content/definitions/visualization_demo_set.yaml`) and as `ProductPack pack.demo.visualization` (`content/packs/visualization-demo-pack.yaml`) and are **auto-imported on server startup** — no manual import step is required on a fresh install. The 217 InstructionDefinitions and 10 InstructionSets under `content/` are converted to JSON envelopes at build time by `server/core/scripts/embed_content.py` (PyYAML), embedded in the server binary as `kBundledDefinitions` / `kBundledSets`, and upserted on every startup via `import_definition_json` / `create_set`. Conflicts on already-existing IDs are silently skipped — operator-customised definitions are never overwritten by the auto-import. Each successful or errored import emits an `audit_events.action="content.bundled_import"` row with `principal=system` for SOC 2 traceability.

On upgrade from a release prior to the build-time content embed, definitions an operator previously DELETED will reappear after restart. To permanently suppress a shipped definition, set `enabled: false` via the dashboard or `PATCH /api/v1/definitions/{id}` rather than deleting the row.

To force-install on an existing deployment via the operator UI (e.g. for a custom InstructionSet not in the in-tree library), still use the dashboard YAML import view or:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
     --data-binary @content/packs/visualization-demo-pack.yaml \
     https://yuzu.example/api/v1/product-packs
```

Then dispatch any of the six from the dashboard "Send" panel — the chart deck auto-renders above the results table.

### Response Templates (saved views)

The results filter bar offers one control per column in the plugin's built-in column set. For a definition that declares a row discriminator it offers the definition's declared columns instead: each filter is matched exactly on each stored row, a column the response index does not hold is a text box, and **Create Group** is not offered while any column filter is applied to such a definition. If the definition cannot be read, the results and the filter bar say they are unavailable.

A response template is a named bundle of *column subset + sort order + filter presets* attached to an `InstructionDefinition`. When the operator opens the execution results view for a definition, the filter bar's **View** dropdown lists every available template; selecting one re-renders the table with the chosen columns visible, the chosen sort applied, and any equals-op filters auto-populated.

**Synthesised default.** Every definition has at least one template — the engine synthesises a `__default__` view from `spec.result.columns` (or, when omitted, from the plugin's hard-coded column schema) so the dropdown is never empty. The synthesised default lists all columns, applies no sort, and applies no filters — i.e. it matches the legacy "show everything" behaviour.

**Authoring.** Operators can author additional templates either by including a `spec.responseTemplates` array in the YAML definition (see `docs/yaml-dsl-spec.md` § `spec.responseTemplates`) or via the REST CRUD surface:

| Verb | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/definitions/{id}/response-templates` | List, with the synthesised default auto-prepended when no operator default is set |
| `GET` | `/api/v1/definitions/{id}/response-templates/{tid}` | Fetch one |
| `POST` | `/api/v1/definitions/{id}/response-templates` | Create (auto-assigns id when absent) |
| `PUT` | `/api/v1/definitions/{id}/response-templates/{tid}` | Replace in place |
| `DELETE` | `/api/v1/definitions/{id}/response-templates/{tid}` | Remove. Rejects `__default__` |

Reads are gated on `InstructionDefinition:Read`, mutations on `InstructionDefinition:Write`.

**Limitations operators should expect:**

- **Equals-op only in dashboard auto-apply.** The dashboard's filter map is exact-match; `contains`/`starts_with`/`ends_with` filters in a template are stored and returned by REST but the dashboard only auto-applies the `equals` clauses. Operators can still use the column-by-column filter controls to narrow the view further once the template is loaded.
- **The View's equals filters are defaults, not locks.** Tick **View without saved filters** (shown next to the View dropdown when a template carries an `equals` filter) to show the results without them. While the box is ticked, the table and its sort, page and Search requests skip the View's filters; untick it to bring them back. It never drops a filter you set yourself, and a new command starts with it unticked.
- **Detail drawer ignores the column subset.** The expandable per-row detail drawer always shows every parsed field — hiding values there would defeat its "expand for full record" purpose.
- **Dashboard YAML editor strips `spec.responseTemplates`.** Same caveat as `spec.visualization`. Author through `POST /api/v1/definitions/import` (JSON envelope) or the REST template endpoints.

---

## 14. Planned Features

The following instruction engine capabilities are on the roadmap but not yet implemented.

### Workflow Primitives (Phase 7.14)

Conditional logic, iteration, and retry within instruction execution:

- `if` / `else` -- branch execution based on result data from a previous step.
- `foreach` -- iterate over a list of values (e.g. services, files) and execute a definition for each.
- `retry` -- automatically retry a failed step with configurable backoff.

These will be expressed as additional YAML DSL constructs within an InstructionDefinition's `spec.workflow` block.

### Product Packs (Phase 7.9)

Signed distribution bundles containing instruction sets, definitions, policy fragments, and documentation. Product packs already carry Ed25519 signatures: a pack's signature is verified at install against the key inside the pack, a pack that fails verification is rejected, and an unsigned pack is refused unless the server runs with `--allow-unsigned-packs`. A trust chain anchored to an organization root key, and staged review before activation, are still planned.
