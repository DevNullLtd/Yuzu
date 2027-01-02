# Yuzu Scope-Walking — Composable Scope from Previous Query Results

**Status:** Design (Phase 1 of Echo dashboard rollout — see `docs/roadmap.md` and `docs/echo-dashboard.md`)
**Audience:** Architects, scope-engine maintainers, DSL implementers, dashboard UI engineers
**Owners:** `architect` agent (cross-cutting), `dsl-engineer` agent (DSL surface), `consistency-auditor` (audit trail)

---

## 1. Why scope walking exists

The IT estate is a **finite-state automaton with a mutating state-table size and mutating per-row state**: machines join and leave, software is installed / patched / removed, users authenticate, files appear and disappear, network posture shifts. An operator's working memory is a few items wide; they cannot hold "the 2,800 Windows boxes that are running Chrome, were last patched before 2026-04-01, have a specific DLL on disk, and currently have an outbound connection to a known-bad ASN" in their head.

The only realistic interaction model for a fleet of 10⁴–10⁶ endpoints is **iterative narrowing** — every query produces a *device set* that becomes the input scope for the next query or action. This document defines that primitive, called a **result set**, and how it propagates through:

- Server-side storage and TTL
- The Scope Engine (`server/core/src/scope_engine.{hpp,cpp}`)
- The REST API (`/api/v1/result-sets/...`)
- The YAML DSL (`scope:` block in `InstructionDefinition`, `InstructionSet`, `Policy`)
- The dashboard UI (sidebar of "your active result sets," chip selector, breadcrumb chain)
- The audit log (every narrowing step is one audit row, so a forensic reconstruction shows the operator's reasoning chain end to end)

The reference user journey is the **Chrome IR walkthrough** in §10.

## 2. Vocabulary

| Term | Meaning |
|---|---|
| **Result set** | A named, TTL-bounded set of device IDs produced by a query, action result, or operator-curated list. The unit of composable scope. Stable identity (`rs_<ulid>`); optional human-readable name. |
| **Source query** | The query (REST request, dashboard form submission, or YAML `InstructionDefinition` invocation) that produced a result set. Persisted verbatim alongside the set so the result is reproducible. |
| **Lineage** | The chain of `(parent_result_set, narrowing_query)` edges leading to a result set. Always rooted at a "ground" set (`__all__`, `group:<name>`, or an inventory query). |
| **Live re-eval** | Re-running a result set's source query against the current estate state. Always produces a *new* result set with a new ID; the original is kept for forensic record. |
| **Pinned result set** | An operator-flagged set whose TTL extends until explicit deletion. Used during incident response so the chain is not garbage-collected mid-incident. |
| **Materialised result set** | A result set whose member device IDs are persisted at evaluation time (vs. evaluated lazily from the source query). The default — see §5 for why. |
| **Scope kind** | The grammar atom in the Scope Engine that selects a device set. Existing kinds: `__all__`, `group:<name>`, attribute selector. New kind: `from_result_set:<id>`. |

## 3. Data model

### 3.1 Server schema (`result_set_store.cpp`, PostgreSQL schema `result_set_store`)

**2026-07-25 update (ADR-0036):** this store originally shipped as SQLite
(`result_sets.db`, as the SQL below still illustrates) and has since migrated
to PostgreSQL — schema `result_set_store`, tables `result_sets` +
`result_set_members`, unchanged in shape (`INTEGER`→`BIGINT`, the `pinned`
0/1 flag→`BOOLEAN`; see ADR-0036 for the exact type mapping). The legacy
SQLite file is retained read-only for one release as a rollback breadcrumb
(ADR-0009) and backfilled into Postgres on first boot. The SQL below is
retained as the original design illustration; treat ADR-0036 as authoritative
for the live schema.

Synchronous creation and asynchronous materialisation deduplicate device IDs and
insert up to 1,000 members per PostgreSQL statement. The header and all member
batches share one transaction. A failed insert rolls back the entire write.
For a pending set, only the transaction that changes its status to materialised
can publish members and counts. A failed fill leaves the pending set available
for retry.

```sql
CREATE TABLE result_sets (
  id              TEXT PRIMARY KEY,        -- "rs_<ulid>", monotonic, lexically sortable
  name            TEXT,                    -- nullable; owner-scoped alias, may repeat
  owner_principal TEXT NOT NULL,           -- session principal; result sets are per-operator
  created_at      INTEGER NOT NULL,        -- epoch seconds
  ttl_at          INTEGER NOT NULL,        -- epoch seconds; row is GC'd when CURRENT_TIMESTAMP > ttl_at AND pinned=0
  pinned          INTEGER NOT NULL DEFAULT 0,
  parent_id       TEXT REFERENCES result_sets(id) ON DELETE SET NULL,  -- lineage edge (nullable for ground sets)
  source_kind     TEXT NOT NULL,           -- 'inventory_query' | 'echo_query' | 'instruction_result' | 'manual_curate'
  source_payload  TEXT NOT NULL,           -- JSON; see §3.2
  device_count    INTEGER NOT NULL,
  CHECK (length(id) >= 5 AND substr(id,1,3) = 'rs_'),
  CHECK (ttl_at >= created_at)
);

CREATE TABLE result_set_members (
  result_set_id TEXT NOT NULL REFERENCES result_sets(id) ON DELETE CASCADE,
  device_id     TEXT NOT NULL,
  PRIMARY KEY (result_set_id, device_id)
);

CREATE INDEX idx_result_sets_owner_ttl ON result_sets(owner_principal, ttl_at);
CREATE INDEX idx_result_sets_parent    ON result_sets(parent_id);
CREATE INDEX idx_result_set_members_dev ON result_set_members(device_id);
```

The schema deliberately mirrors `audit_store` retention discipline: lineage edges and source payloads are immutable once written; `ttl_at` extension is the only post-write mutation. This makes the table a forensic record of the operator's reasoning chain — a `SELECT` walking `parent_id` reconstructs every narrowing step end to end, even after the underlying device state has moved on. Three documented exceptions to "immutable": ADR-0036 (`docs/adr/0036-result-set-store-postgres-migration.md`) lets `mark_failed` merge a failure reason into `source_payload` on a permanent-failure transition; the json-dump-depth-guard fix additionally lets that same `mark_failed` call DISCARD (not merge into) a `source_payload` that nests past `kMcpMaxJsonDepth`, replacing it with a small fixed placeholder so the row can still transition to `failed` without ever re-dumping the poisoned original; and #4493's `heal_poisoned_payload` is a THIRD, status-agnostic exception for a `materialized` or `failed` row `mark_failed`'s `status = 'pending'` gate cannot reach - it discards a poisoned payload the same way, but never transitions `status` (a materialized row's members stay real and scope-walkable regardless of its provenance blob), and is invoked from REST `/re-eval` and MCP `reevaluate_result_set` on read, not from a write path. This is a narrow, closed set - a future consumer of `source_payload` that parses it without its own depth check is NOT protected by any of the three and can still reopen the #2437 SIGSEGV class.

An owner may reuse a name. Alias lookup selects the owner's most recent matching
`created_at`. If several sets share that second, there is no tie-breaker.
Use the canonical ID to select a particular set.

### 3.2 `source_payload` JSON shapes

All shapes carry enough information to **re-evaluate the query against the current estate** (live re-eval) without operator re-input. Examples:

```json
// source_kind = "inventory_query"
{
  "query": "os.platform == \"windows\" AND apps.contains(\"Google Chrome\")",
  "evaluated_at": 1735689600
}

// source_kind = "echo_query"
{
  "sql": "SELECT DISTINCT name FROM $Process_Hourly WHERE name = 'chrome.exe'",
  "scope_input_id": "rs_01HXYZ...",
  "evaluated_at": 1735689600,
  "result_columns_used": ["__device_id"]
}

// source_kind = "instruction_result"
{
  "instruction_id": "windows.file.hash_check",
  "params": {"path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"},
  "scope_input_id": "rs_01HXYZ...",
  "matcher": {"column": "sha256", "op": "in", "value_set_ref": "ioc.chrome.compromised_2026q2"},
  "evaluated_at": 1735689600
}

// source_kind = "manual_curate"
{ "note": "Friday tabletop — Chrome IR drill", "manual_inclusions": ["device-...", "..."] }
```

**Column matchers on any instruction with a result schema.** A kind-less `{"column":C,"op":O,...}` matcher resolves `C` from an Echo `__schema__` line, from JSON array-of-objects output, or — for every other plugin's plain pipe rows — from the instruction definition's declared `result_schema`. At admission the server stores two **server-authored** keys in the stored matcher when `C` is a declared column: `"declared_columns": [<field names in output order>]` (the same source the dashboard names its columns from) and `"plugin": "<name>"`. Evaluation splits each output line exactly as the dashboard does (`split_fields`, `\|` escapes honoured) and skips the header row and any line whose width differs from `declared_columns` (`status|not_found`, `not_available|<reason>`, a longer trailer row, malformed rows). A definition may instead declare a row discriminator (`discriminator: true` on its first column, as `crossplatform.files.find_by_hash` does): the server then also stores `"row_discriminator": true`, and evaluation splits each line on every unescaped pipe so a key-value plugin's wider declaration (`row_kind, path, size`) binds positionally, keeping the same strict width rule. Under that key a typed status row (`status|<action>|<level>|<reasons>`, level `supported`, `constrained` or `unsupported`) answers the discriminator column only. Without the key a key-value plugin's rows stay key plus remainder and never match a wider declaration, so a stored definition without the key matches no device rather than binding the wrong cells. A definition whose result schema sets `partialWhenConstrained: true` (`crossplatform.files.search_dir` 1.0.0, `crossplatform.process.list`, `crossplatform.process.query`, `crossplatform.process.detail`, `device.wifi.list_networks`, `device.wifi.connected` and `device.windows_updates.installed`; `find_by_hash` does not) also stores `"partial_when_constrained": true`: a device whose answer the plugin reported as `CONSTRAINED` (it examined only part of what it was asked to), `UNAVAILABLE` or `PERMISSION_DENIED` and whose rows satisfy no matcher is then counted in `agents_failed`, so the set reads `partial`, instead of being left out as a clean non-member. Who is a member does not change: a constrained answer with a matching row is a member and is not counted. The rule reads the status number stored with each response row, so a row from an agent that reports no typed status, and a matcher bound from a definition without the key, are judged on their columns alone. A caller supplying any of these server-authored keys is refused (400 / `-32602`); a stored row with a wrong-typed key matches no device. A caller matcher over 65,536 bytes (64 KiB) of compact JSON is refused the same way, before anything is dispatched (`matcher exceeds 65536 bytes as compact JSON`): the whole object counts. The limit bounds the cost of evaluating a large matcher. A `column` over 128 bytes, an `op` over 32 or a `value` over 512 is refused as well, on both routes (`a matcher field exceeds its bound (column<=128, op<=32, value<=512 bytes)`): these bound the size of a matcher field a caller supplies. They apply to the matcher's own three keys whatever its `kind`; a `value_set` entry has no bound of its own and counts only toward the 65,536 bytes. Re-eval reuses the stored matcher, so it behaves identically. A column the definition does not declare stores no extra keys. Echo responses independently count a constrained non-match in `agents_failed`.

`evaluated_at` is informational; it does **not** make the membership list stale by itself — re-eval is operator-driven. See §5 for staleness semantics.

### 3.3 TTLs and GC

| Lifecycle stage | TTL behaviour |
|---|---|
| Default creation | `ttl_at = now + 3600` (1 hour) — enough for an active operator session, short enough that abandoned sets do not accumulate |
| Pin | `pinned = 1`, `ttl_at = INT64_MAX`. Audit row written. Pin is reversible — unpinning sets `ttl_at = now + 3600` |
| Use as input scope | Touching a set as the scope of a new query or action extends `ttl_at` to `max(ttl_at, now + 3600)` so an operator working a chain does not lose the head of the chain mid-investigation |
| Pin storm guard | Per-operator cap of 50 pinned result sets; further pins return `409 PIN_LIMIT`. Operator must unpin or delete before pinning more |
| GC | Background sweep every 5 minutes deletes rows where `ttl_at < now AND pinned = 0`. Cascades via `ON DELETE CASCADE` to `result_set_members`. When the sweep deletes sets, the server logs the count and increments `yuzu_result_set_gc_total` by that count. Post-ADR-0036: one replica sweeps per pass (Postgres advisory lock); a retention-clock anomaly (unusable prior reading, big step, would-wipe) declines the pass once per distinct anomaly fact-set (routed-concern "Clock-guarded retention"); every accepted pass is capped (5,000 deletes) |

Hard maximum cap: **10,000 result sets per operator** (enforced at create time, returns `429 RESULT_SET_QUOTA`). Prevents a runaway script from filling the table.

## 4. Scope Engine extensions

### 4.1 New scope kind: `from_result_set:<id>`

Today's scope expressions are device-attribute predicates evaluated per device by `scope_engine::evaluate(expr, resolver)`. The `__all__` and `group:<name>` selectors short-circuit the per-device walk by returning a precomputed device set.

Add a third short-circuit kind:

```
scope_expr := 'from_result_set:' result_set_id_or_name
            | existing_grammar
```

`from_result_set:rs_01HXYZ...` resolves to the device-ID set materialised in `result_set_members` at evaluation time. `from_result_set:windows-chrome-suspects` resolves the human alias against `(owner_principal, name)` first.

Authorisation: the resolving session must be the owner of the result set **or** hold `Infrastructure:Read` on a target whose role grants `result_set:share` (Phase 2 — initial release is owner-only). Cross-operator sharing without a permission row would defeat the per-operator audit trail.

### 4.2 Composition with attribute predicates

Result-set scope **composes with** attribute predicates via `AND`/`OR`/`NOT`:

```
from_result_set:rs_01HXYZ... AND os.platform == "windows" AND tags CONTAINS "production"
```

Implementation: the scope engine evaluates `from_result_set:` first (set lookup) and then evaluates the remaining predicate against each member device's current attributes. This means **the result set defines the candidate set; the attribute predicate is a real-time refinement against current state** — a critical property for the Chrome IR walkthrough where the original "Windows + Chrome installed" set may have shifted membership by the time the operator pivots to a hash check.

### 4.3 Stale-membership policy

A device that was a member of a result set at creation time but is no longer connected (offline, decommissioned, removed from the management group) is **silently dropped** from the resolved set with a warning surfaced to the dashboard:

```
rs_01HXYZ resolved to 2,798 devices (3 dropped: 2 offline > 24h, 1 decommissioned)
```

`from_result_set:` never errors on stale members — operators iterating an IR chain need progress, not a stop. The audit row records the dropped IDs and reasons so the chain remains forensically complete.

A result set can be used as scope only when it is ready: a `pending` or `failed` set aborts the evaluation (`result_set_unusable`). An incomplete set (`agents_failed` or `agents_unanswered` above zero) can only under-match, so a positive `from_result_set:<id>` reference still resolves, but a reference where a missing member would match (under `NOT`, `LEN` or `STARTSWITH`) aborts with `result_set_unusable`. A pending set may still fill, so that abort is transient (`retry_after_ms` 5000); a failed set, or an incomplete set under `NOT`, `LEN` or `STARTSWITH`, will not change by retrying, so that abort is permanent (`retry_after_ms` null): re-run the producer that created the set. A set that is partial because an inventory query left a device out over the per-device limit is partial again on a re-run until that device is within the limit. A set made from an inventory query is also partial when a `version_gte` or `version_lte` condition could not compare a device's version and no condition matched it, because that device was not judged a non-match; it stays partial on a re-run until the device reports a comparable version, so the operator's remedy is a positive match on the other cohort, an `any` combine with a condition that matches the suffix forms, or a plain dotted version at the source. The preview response (`POST /api/v1/scope/preview`, MCP `preview_scope_targets`) and the server log name the set and the cause (`pending`, `failed` or `incomplete`); the set passed the caller's owner check first. A producer refuses a Forensics-tier plugin as its source (`RESULT_SET_SOURCE_NOT_SUPPORTED`, before any dispatch), because that plugin's stored responses are withheld from result-set membership and a set built from it would read as complete and empty. A set can seed a child (`parent_id`, or `from_result_set:<parent>` on a producer) only when it is `materialized`: a `pending` or `failed` parent is refused with `RESULT_SET_NOT_READY` (REST `409`, MCP `-32602`) before any of its members are read; the message says to wait for a pending parent and to re-create a failed one. A child inherits its parent's incompleteness: every producer whose members come from the parent's (the inventory producers and the asynchronous producers) copies the parent's `agents_failed` and `agents_unanswered` onto the child when the child is created, and an asynchronous producer's fill then adds its own counts to them. A materialized parent's counters never change, so the snapshot is exact, and deleting the parent afterwards changes nothing on the child. A child is therefore never more complete than the parent it was narrowed from, so an incomplete parent cannot yield a complete child. Because the counters are inherited and summed, along a lineage they total the chain rather than count one execution's agents: only `partial` (either counter above zero) is a reliable signal, not the exact values. Direct creation (`POST /api/v1/result-sets`, MCP `create_result_set`) does not inherit: its members are the caller's explicit `device_ids`, not a narrowing of the parent's members, so `parent_id` there is lineage only. Lineage itself carries no flag; the counters on each set are the record.

### 4.4 Carriage returns in matcher cells (three splitters, one deliberate difference)

Three different functions split a plugin's newline-joined output into lines, and they treat a carriage return (CR) differently on purpose:

| Splitter | CR handling | Used for |
|---|---|---|
| `split_output_lines` (`result_parsing.hpp`) | deletes **every** CR | row text on the SSE stream, dashboard fragments, facets |
| `live::split_lines` (`live_model.hpp`) | drops only a **trailing** CR | the device-page live snapshots |
| `rs_matcher` (`result_set_matcher.cpp`) | keeps **every** CR | the membership matcher |

The matcher keeps CR because its cell text decides which devices are MEMBERS of a result set (`eq`, `in`, `contains` compare the cell text). Making it delete CR like `split_output_lines` would change which devices match: for an answer whose last cell is CRLF-terminated, `eq` against the value without the CR would start matching devices it does not match today. The owner decision is to leave the matcher unchanged. A matcher author whose plugin emits CRLF should match with `contains`, or the plugin should stop emitting CR. The three behaviours are pinned by tests in `tests/unit/server/test_result_set_matcher.cpp`.

## 5. Materialisation vs. lazy evaluation

The default is **materialisation at create time** — the device IDs are written to `result_set_members` and never re-derived from the source query. An operator can run a live re-eval, which creates a new sibling set and leaves the original unchanged (only `echo_query` and `instruction_result` sets can be re-run). Trade-offs:

| Approach | Pros | Cons | Decision |
|---|---|---|---|
| **Materialise** | Stable, reproducible, audit-friendly, fast resolve | Membership goes stale as estate mutates | Default — operators *want* a stable target during IR |
| **Lazy** | Always fresh | Re-evaluates a possibly-expensive query on every action; results shift mid-chain | Not implemented. No route takes a `live` parameter; the only refresh is `POST /api/v1/result-sets/{id}/re-eval` |

The dashboard surfaces the materialisation timestamp on the result-set detail, so the operator knows what they are aiming at. Live re-eval is a one-click **Re-evaluate** button, shown only for the source kinds that can be re-run, that produces a *new* result set ID; the original stays put.

## 6. REST API

Base path: `/api/v1/result-sets`. All routes require an authenticated session and the principal-owner check (§4.1).

| Method | Path | Body | Returns | Notes |
|---|---|---|---|---|
| `POST` | `/api/v1/result-sets` | `{name?, source_kind, source_payload, device_ids[], parent_id?}` | `201` and the full set record | Direct create — operator passes pre-computed members; an optional `parent_id` parents the new set onto an owned set. Used by dashboard for "I have a CSV" import. |
| `POST` | `/api/v1/result-sets/from-inventory-query` | `{name?, combine?, conditions[], parent_id?}` | `201` and the full set record | Server runs the inventory query inside `parent_id`'s scope (or `__all__`) and persists the result. Reads the Postgres-backed generic `InventoryStore` (ADR-0037); returns **503** on a store degrade rather than persisting a result set built from a silent-empty read. |
| `POST` | `/api/v1/result-sets/from-echo-query` | `{name?, sql, parent_id?}` | `202` and the full set record (`status` shows progress) | Dispatches the SQL to Echo agents in `parent_id`'s scope; the device-ID set is the union of agents that returned ≥1 row (default) or all agents that responded (`include_empty=true`). |
| `POST` | `/api/v1/result-sets/from-instruction-result` | `{name?, instruction_id, params, matcher, parent_id?}` | `202` and the full set record (`status` shows progress) | Runs the instruction in `parent_id`'s scope; the device set is filtered by `matcher`. Mirrors the Chrome hash-check step. |
| `GET` | `/api/v1/result-sets` | — | `{result_sets: [...], next_cursor}` | Pagination by `?cursor=`. Default sort: `created_at DESC`. |
| `GET` | `/api/v1/result-sets/{id}` | — | `{id, name, owner_principal, created_at, ttl_at, last_used_at, pinned, parent_id, source_kind, status, source_execution_id, device_count, agents_failed, agents_unanswered, partial}` | |
| `GET` | `/api/v1/result-sets/{id}/members` | — | `{device_ids: [...], next_cursor}` | Pagination by `?cursor=`. |
| `GET` | `/api/v1/result-sets/{id}/lineage` | — | `{chain: [{id, name, source_kind, device_count}, ...]}` | Walks `parent_id` to root. The dashboard breadcrumb does **not** call this REST route — it is rendered server-side via `/fragments/result-sets/*`, which calls the plain `lineage()` store wrapper directly, with no HTTP hop through the REST API. |
| `POST` | `/api/v1/result-sets/{id}/pin` | — | the full set record | |
| `POST` | `/api/v1/result-sets/{id}/unpin` | — | the full set record | |
| `POST` | `/api/v1/result-sets/{id}/re-eval` | — | `202` and the full set record of the new set | Re-runs `source_payload` and creates a new set with `parent_id = original.parent_id` (sibling, not child). Only `echo_query` and `instruction_result` sets can be re-run; any other source kind is refused with `400`. A set whose stored SQL reads a raw Echo capture table (`$<Source>_Live` or `<source>_live`) is refused with `400 RESULT_SET_REEVAL_STALE_SOURCE` and nothing is dispatched; `from-echo-query` and `from-instruction-result` (an `echo.sql` definition whose `params.sql`, else its default, reads one) refuse such a query at create with the same code. |
| `DELETE` | `/api/v1/result-sets/{id}` | — | `{deleted: true}` | Pinned sets must be unpinned first. |

**Shipped behaviour (the table above is brought in line with it).** Every route answers inside the usual `{data, meta}` envelope. Create answers `201` with the full set record (`id`, `name`, `owner_principal`, `created_at`, `ttl_at`, `last_used_at`, `pinned`, `parent_id`, `source_kind`, `status`, `source_execution_id`, `device_count`, `agents_failed`, `agents_unanswered`, `partial`); the two producers that dispatch to agents and `re-eval` answer `202` with that record while the set fills. `GET /api/v1/result-sets/{id}` does not return `source_payload`. `agents_failed` counts the agents whose dispatch failed or was only partly completed (a non-success status, output starting `error|`, a success answer whose `__schema__` header lacks the column matcher's column, or an answer the plugin reported as `CONSTRAINED`, `UNAVAILABLE` or `PERMISSION_DENIED` when the definition sets `partialWhenConstrained`, or a constrained Echo response) and never produced a matching row; `agents_unanswered` counts the targeted agents that never answered before the fill, or whose answer was not fully stored (1 can mean not known complete), and, for a set made from an inventory query, the devices left out of that read for the per-device limit (whether or not they would have matched; with a parent, only those that are its members, or all of them when more than 100 were left out); `partial` is `true` when either counter is above zero. An agent that never answered is neither a member nor an `agents_failed` agent, so a set filled at the five-minute timeout reflects the rows stored by then. The fill pages through every stored row of the execution (500 per read) up to 100,000 rows and marks the set `failed` past that bound instead of filling it as partial. Both are `0` / `false` for a set created from explicit device ids; a set created from a parent's members carries the parent's counters from creation (`rest-api.md`, Result sets). `DELETE` answers `200` with `{"deleted": true}`; an unknown id is `404` and a pinned set `409`. Lineage nodes carry `id`, `name`, `source_kind` and `device_count` but no `narrowing`. `re-eval` writes the audit verb `result_set.create`; the `result_set.live_reeval` verb in the audit table below is not written by any handler.

**`parent_id` is a targeting argument, and omitted is not the same as empty (#2500).** Omit
`parent_id` to run against `__all__` deliberately. A **supplied** `parent_id` that is an empty
string, a non-string value, or an explicit `null` returns `400 RESULT_SET_BAD_PARENT` rather
than silently dropping the narrowing and running unscoped — a caller who believed it was
narrowing to one result set must not search or dispatch across the whole fleet instead.

**The three async producers are confined per device (#1788).** `from-echo-query`,
`from-instruction-result` and `{id}/re-eval` DISPATCH to agents, so they are operator dispatch
surfaces rather than reads. They admit on a global `Execution:Execute` grant and then reach the
fleet by scope or `__all__` broadcast — so the caller's derived visible set, intersected at the
shared `dispatch_confined_arms` seam, is their only per-device authorization. A service-scoped
token reaches only its own service's agents; targets outside the caller's reach are dropped from
the send set. A caller whose visible set admits none of the resolved targets receives the same
`503 RESULT_SET_NO_AGENTS` as one whose scope genuinely matched nobody — deliberately
indistinguishable, since a distinct status would disclose devices the caller may not see. If the
server's visibility derivation is left unwired, these routes fail closed with an audited
`500 RESULT_SET_GATE_UNCONFIGURED` rather than dispatching. See `docs/authz-model.md`.
Explicit `null` is rejected rather than read as "absent", because a client that serialises an
unset field as `null` and one whose parent lookup returned nothing are indistinguishable at that
point, and only one of them wants everything. Refusals are counted as
`yuzu_server_dispatch_target_rejected_total{route="result_set_parent"}` and audited as
`result_set.create|denied`.

On an approval-gated MCP call, a `parent_id` of the wrong type or over 64 bytes fails the input
schema first: it is audited `mcp.<tool>|denied` and counted as `yuzu_mcp_tool_args_invalid_total`,
with no `result_set.create` row.

**The generic `POST /api/v1/result-sets` route and MCP `create_result_set` apply the same
malformed/empty-`parent_id` refusal (#4307) but are NOT dispatch surfaces** — unlike the three
async producers above, they never call `command_dispatch_fn`, so their `RESULT_SET_BAD_PARENT`
refusals are audited as `result_set.create|denied` but deliberately do **not** increment
`yuzu_server_dispatch_target_rejected_total`; that metric family is reserved for the
dispatch-targeting routes. Do not mistake the absent counter on these two call sites for a
regression of the alerting coverage the metric otherwise provides.

**`parent_id` is additionally length-capped at 64 bytes (#4734, `kResultSetParentIdMaxLen`)**
on all five create surfaces (the generic route, all three async producers, and
`from-inventory-query`) before the value can reach the persisted `scope_input_id` lineage
marker. Because `parent_id` also accepts a per-operator alias (a result-set `name`, valid up to
256 bytes) on the three async producers, a real alias longer than 64 bytes that previously
resolved successfully is now refused before resolution is attempted — reference the set by its
canonical `rs_...` id instead. A length-cap refusal is audited
(`result_set.create|denied`, `reason=parent_id_too_long`) but never counted on
`yuzu_server_dispatch_target_rejected_total`, on any of the five surfaces — see section 9's
audit-detail catalog. See the `vNEXT` breaking-change note in
`docs/user-manual/server-admin.md` for the full operator-facing account.

**`{id}/re-eval` is refused, never broadcast, when the original's recorded parent no longer
exists (#4306).** `re-eval` synthesises the sibling's dispatch scope from the LIVE, nullable
`parent_id` FK column on the original — `parent_id TEXT REFERENCES result_sets(id) ON DELETE SET
NULL`. If the original's parent set is later deleted, `parent_id` is nulled and an absent
`parent_id` reaching the shared dispatch synthesis reads as "omitted → broadcast to `__all__`",
the same rule the `#2500` guard above applies to a caller-supplied empty string. Left unhandled,
"re-ask the same narrow question" would silently become "ask the whole visible fleet" — the same
target-erasure shape as `#2500`. Both REST and MCP check the original's *persisted*
`source_payload` for a non-empty `scope_input_id` (the RAW caller-supplied `parent_id` at
creation time, independent of the live FK) before falling through to broadcast: if the live
parent is gone AND `scope_input_id` shows the original was narrowed at creation, the call is
refused with `400 RESULT_SET_BAD_REQUEST` (REST) / `kInvalidParams` (MCP) rather than either
re-resolving `scope_input_id` or broadcasting. Re-resolution is deliberately not attempted —
`scope_input_id` may be an alias rather than a canonical `rs_` id, and `resolve_alias`'s
`ORDER BY created_at DESC LIMIT 1` means the alias may since have been re-bound to a different,
newer set; resolving it at re-eval time would retarget the dispatch to whatever the alias means
*today*, not what it meant when the original was created. `scope_input_id` is recorded whenever
`parent_id` was supplied at creation, on all four creation paths -- the dedicated
`from-echo-query`/`from-instruction-result`/`from-inventory-query` producers (which always build a
well-formed JSON object payload themselves) and the generic `POST /api/v1/result-sets` / MCP
`create_result_set` create routes (#4306 follow-up), all mirroring the identical
`payload["scope_input_id"] = ...` persistence -- **except** that the two generic routes only merge
the marker when the caller's `source_payload` was itself supplied as a JSON object; a non-object
`source_payload` (a string/array/number) skips the merge. This is safe today: the same
`is_object()` predicate independently gates the `sql`/`instruction_id`-presence check at re-eval
time on the identical stored value, so a non-object payload is refused ("no re-runnable source")
before ever reaching dispatch, regardless of whether `scope_input_id` was recorded. This is a
coincidence rather than a documented joint invariant (a regression test locks it down --
`tests/unit/server/test_rest_result_sets_async.cpp`/`test_mcp_server.cpp`, `#4306` governance
follow-up), so a future change to either check in isolation should re-verify the other. A genuinely
parentless original -- no `parent_id` was ever supplied at creation, by *any* creation path -- still
broadcasts on re-eval, unchanged, existing behaviour for a deliberately fleet-wide original. The
refusal happens before `run_async`/`rs_run_async` — no execution row is created, nothing is
dispatched, nothing needs cancelling — and is audited as `result_set.create|denied` with
`reason=parent_gone`. It is **not** counted on `yuzu_server_dispatch_target_rejected_total`
(that family's `reason` label set is closed and boot-pre-seeded from `dispatch_target_shape.hpp`;
widening it is a separate, reviewed decision).

Errors use the `error_codes` taxonomy (`docs/data-architecture.md`): `RESULT_SET_NOT_FOUND`, `RESULT_SET_NOT_OWNER`, `RESULT_SET_QUOTA`, `PIN_LIMIT`, `RESULT_SET_EXPIRED`, and (ADR-0036, 2026-07-25) `RESULT_SET_STORE_UNAVAILABLE` (**503**) — returned when the store itself (not the requested row) could not answer, e.g. a Postgres error mid-read on `get`/`resolve_alias`. This list is illustrative, not exhaustive: #4306 widened the same 503 to also cover a degraded `members`/`list_by_owner`/`lineage` page read and the async producers' pre-dispatch per-owner quota check (a post-dispatch store fault after that quota check maps to `500 RESULT_SET_STORE_FAULT_AFTER_DISPATCH` instead, not a 503) — the exhaustive per-route list lives in `docs/user-manual/rest-api.md`. This is deliberately **type-distinguishable from 404**: a `RESULT_SET_NOT_FOUND`/404 tells the caller "there is definitely no such row, or it is not yours" (safe to treat as a clean not-found for retry/UI purposes), while a 503 tells the caller "we could not determine the answer at all" — collapsing the two would let a transient database blip on an authorization-relevant read (ownership check, alias resolution, `from_result_set:` membership) masquerade as a confident "not found," which for a `NOT`-combined scope expression is a fail-open (see `docs/postgres-store-playbook.md` "Authoritative reads must be type-distinguishable").

### Row quantifiers on asynchronous producers

The Echo and instruction-result REST producers and their MCP tools accept an explicit
`matcher`. On Echo it takes precedence over `include_empty`. Omitting it preserves the
producer's default. A matcher can test successive rows with `kind` set to `any`, `none`,
`all` or `count_where`. For example:

```json
{"kind":"none","where":{"and":[{"column":"name","op":"eq","value":"alpha"},{"not":{"column":"state","op":"eq","value":"inactive"}}]}}
```

A leaf supports `eq`, `contains`, `exists` and `in` (use `value_set` for the latter).
An `and` or `or` array contains one or more predicates. `not` takes one predicate.
Expressions are limited to 64 predicates and 16 levels, and the existing 65,536-byte matcher limit and field
bounds apply. `count_where` takes an additional comparison `op` (`eq`, `lt`, `le`,
`gt`, `ge`) and a nonnegative integer `n`.

Missing or null fields produce `missing_value`. Unusable values produce `malformed_value`.
For a declared row discriminator, only the first column of a typed status row is evidence.
Other columns remain unknown even under `not`.
The Echo producer accepts its legacy `echo_rows_ge` matcher with a threshold of one. Use `count_where` for a counted row predicate. Frames are grouped by device in store insertion order across pages. A response above 2 MiB or marked as truncated by the server is undecidable. An evaluator reads at most 10,000 rows per answer. Echo SQL declares OK/FULL after reaching the end of the query, including at exactly 10,000 rows. If the query observes another row, the plugin reports CONSTRAINED/PARTIAL. The materializer requests at most eight stored frames per query and assembles one bounded device answer alongside that page. An empty Echo cell can represent SQL NULL and is missing for quantified row tests. More rows than read give an open upper
bound (`row_bound`). A legacy instruction result, including JSON, does not attest completeness. It can prove a witnessed match, but cannot prove absence or a count above one after possible retries. The Echo SQL producer requires its terminal row count and an explicit OK status on the stored frames to establish coverage. Older agents that leave the status undeclared also leave the upper bound
open. A true disjunct or a false conjunct can decide a row that also has unknown fields.
The maintenance loop allows one fill pass in flight per replica. Its retention and deadline sweeps continue while the fill reads response pages. A quantified fill retries an unavailable page in place, up to three attempts. If all three fail, the result set fails and its partial membership is discarded. The worker checks for shutdown between page reads and is joined before the stores close.
A count compares the range from known matches to known matches plus unknown rows; an open
upper end represents additional possible matches. Only a comparison true for the entire
range selects the device. `none` and `all` over an empty complete row set are true. Unknown
folds to false only after evaluation of the whole matcher. An absent device can therefore have either a false or an unknown result.

## 7. YAML DSL surface

The DSL must make scope-walking *obvious*, not a footnote. Every place that takes a `scope:` block today gains a new mutually-exclusive form:

```yaml
spec:
  scope:
    # by ID:
    fromResultSet: "rs_01HXYZ..."
    # OR by per-operator alias:
    fromResultSet: "windows-chrome-suspects"
```

(A comment on the same line as a value is read as part of the value and fails the scope-ident charset — see `docs/yaml-dsl-spec.md` §9.3 rule 6.)

Coupled with the existing `selector:` form for refinement:

```yaml
spec:
  scope:
    fromResultSet: "windows-chrome-suspects"
    selector:                # refinement — composed with AND
      tags:
        - production
```

Validation rules (enforced at YAML load by `definition_store_*`):

1. `scope` must contain exactly one of: `selector`, `fromResultSet`, `fromResultSet + selector` (combination). `fromResultSet + assignment.managementGroups` is **not** allowed — a result set already has a fixed device set, so layering management-group filtering on top is redundant and confusing; reject with a parse-time error pointing at the YAML line.
2. When `fromResultSet` is present, `assignment.mode` must be `static`. The whole point of a result set is a fixed target — `dynamic` re-evaluation against management groups would defeat it.
3. Result-set references are resolved at instruction *invocation* time, not YAML load time, so an `InstructionDefinition` carrying `fromResultSet:` is valid YAML even if the referenced set has expired by the time it is invoked. Invocation-time resolution failure surfaces as `INSTRUCTION_SCOPE_RESOLUTION_FAILED` with the result-set ID and reason in the audit row.

The DSL spec (`docs/yaml-dsl-spec.md` §9.3) carries the normative subsection covering these rules, with the Chrome IR walkthrough as the anchoring example.

**Status (PR-E).** Shipped: the `selector:` / `fromResultSet:` mapping parses and lowers (`scope_yaml.{hpp,cpp}` — `selector.platform` → `ostype`, `selector.tags` → `EXISTS tag:`); rules 1–2 are enforced at create on both the policy and instruction paths; rule 3 is enforced at dispatch — a referenced set that is absent/expired/unowned writes the `instruction.scope_resolution_failed` forensic row per failing ref AND aborts the dispatch (`scope_evaluation_aborted`, reason `owner_check_failed`; governance M1 2026-07-29 — the prior audit-then-dispatch-anyway behaviour let `NOT from_result_set:<absent-or-unowned-id>` invert a no-match atom into a fleet-wide dispatch; **#4981 PR-1 closed a residual TOCTOU window in this same rule** — the pre-dispatch gate's own check and `AgentRegistry::evaluate_scope`'s later membership read could observe two DIFFERENT database states if a `delete_set`/`gc_sweep` landed in between, and `member_set_owned` is now a single snapshot-consistent statement so the later read can no longer silently see "owned, zero members" for a set that was actually deleted; see ADR-0036's 2026-09-26 Update). `from_result_set:` aliases are resolved at the dispatch layer (`resolve_scope_aliases`) against the operator's owned sets, including the `/api/scope/estimate` preview and — since `#4981` — `POST /api/v1/scope/preview`/MCP `preview_scope_targets` (#2146 Batch B2) too: that preview surface now runs the SAME `resolve_scope_targets` ladder (alias resolution, owner-check gate, parse, registry evaluation) a real dispatch uses, so `from_result_set:`/`props.*` atoms resolve — and the owner-check gate applies — identically to a real dispatch (closing the `#4307`-tracked gap, where the pre-#4981 resolver only knew `os`/`arch`/`hostname`/`agent_version`/`tag:*` and silently previewed those atoms as unmatched, which a `NOT` combinator inverted into a fleet-wide match). `/api/scope/estimate` still differs in ONE respect: its own owner-check failure degrades to "zero members" rather than aborting the whole evaluation (`#5003`, a separate, still-open gap `#4981` does not touch). A behaviour fix rode along: a `scope.selector:` mapping previously read as an empty scalar and stored no scope — it now lowers. **Deferred:** policy `fromResultSet:` — a result set's TTL clashes with continuous policy evaluation, so `create_policy` rejects it pending a `Policy.owner_principal` field, `PolicyEvaluator` result-set wiring, and a pinned-set requirement (PR-E2); and a definition-embedded scope that auto-applies at dispatch (the operator supplies the dispatch scope for now).

## 8. Dashboard surface

Three dashboard concerns:

### 8.1 Sidebar: active result sets

Persistent left-rail panel showing the current operator's result sets, ranked by `last_used_at` then `created_at DESC`:

```
[★] windows-chrome-suspects     2,798 devices  17m  pinned
[ ] all-windows-fleet           4,011 devices   2h
[ ] echo-chrome-procs           (echo query)     8m
```

Each chip has:
- Click → switch the active scope chip in any Echo / inventory / instruction frame
- Right-click → pin, unpin, re-eval, view lineage, delete, rename, copy ID

### 8.2 Chain breadcrumb

Above every query frame, a horizontal breadcrumb of the active result set's lineage:

```
__all__ ─→ all-windows-fleet ─→ windows-chrome ─→ windows-chrome-suspects
                                                              ▲
                                              (active scope — refines next query)
```

Clicking a breadcrumb segment switches the active scope to that ancestor. The breadcrumb is the operator's reasoning chain made visible — the canonical UI mirror of `parent_id` walks in `result_set_lineage`.

### 8.3 Frame integration

Every query frame (Echo SQL, Inventory, Instruction-launch) gains the same "scope chip" header:

```
Scope: [windows-chrome-suspects ▼]   2,798 devices   pinned   17m old   [Re-eval]
```

The chip dropdown lists the operator's active result sets plus the standard scopes (`__all__`, `group:<name>`). Selecting a chip rebinds the frame to the chosen scope. Submitting the frame creates a *new* result set whose `parent_id` is the chip's set.

## 9. Audit and observability

Operator audit events follow `docs/observability-conventions.md`. The expiry sweep
logs and counts deletions without emitting an aggregate audit event.

| Action | Result | Notes |
|---|---|---|
| `result_set.create` | `success` / `failure` / `denied` | Includes source_kind (plus `execution_id` and the dispatched-agent count on the async producers); parent_id and device_count are not yet recorded (#4088). `denied` when a supplied `parent_id` names no parent set (#2500), with `detail=reason=parent_id_type\|parent_id_empty`, or when it exceeds 64 bytes (#4734), with `detail=reason=parent_id_too_long[ source_kind=<src_kind>]` -- audited on all five create surfaces but, unlike the shape-check refusal just named, never counted on `yuzu_server_dispatch_target_rejected_total`; also `denied` on `{id}/re-eval` when the original's live parent is gone but its persisted `scope_input_id` shows it was narrowed at creation (#4306), with `detail=reason=parent_gone source_kind=<orig source_kind> scope_input_id=<stale value>`, target_id=`<original id>` (`scope_input_id` added in the #4306 governance follow-up, run through `audit_token()`/`log_token` neutralisation like every other caller-influenced audit-detail token in this file, so the erased target is still forensically identifiable after the originating row TTL-expires when it is a canonical `rs_` id; when it is an ALIAS rather than a canonical id, the recorded string is only the caller's typed reference at creation time -- `resolve_alias`'s newest-wins lookup means the same alias may since be re-bound to a different set, so it must never be re-resolved later to mean "the erased target," only read as "what the caller typed"). `failure` on the inventory-query producer (#4496, extended by the #4496 follow-up) with `detail=reason=store_degraded\|ordering_unavailable\|query_truncated\|poison_excluded\|parse_error_excluded source_kind=inventory_query`. Ordering refusals append `cause=<cause>`. Truncation appends `cap=row_cap` or `cap=byte_cap`. |
| `result_set.live_reeval` | `success` / `failure` | Design only: no shipped handler writes this verb (`re-eval` writes `result_set.create`). Would include original_id, new_id, device_count_delta |
| `result_set.heal` | `success` / `failure` | #4493: written by REST `/re-eval` and MCP `reevaluate_result_set` when the stored `source_payload` is found nested past `kMcpMaxJsonDepth`. `success` = `heal_poisoned_payload` discarded the poisoned payload; `failure` = the caller's own depth check found poison but `heal_poisoned_payload`'s return was `false` - a genuine write failure (row unchanged, still poisoned), a benign race where a concurrent caller already healed the row first (row unchanged, already healthy), or the row was deleted between heal's own SELECT and UPDATE (#4540: a concurrent `delete_set` or the TTL GC sweep, neither holding a shared lock) and no longer exists at all - the three are not currently distinguished (#4524). Not written on a row already healthy at the caller's own check (heal is a no-op there, nothing to audit). |
| `result_set.pin` / `result_set.unpin` | `success` | |
| `result_set.delete` | `success` | Pinned sets require explicit unpin first; `delete` of an unpinned set is single-action |
| `instruction.scope_resolution_failed` | `failure` | When invocation-time resolve fails (set absent, expired, or not owned). `detail` = `INSTRUCTION_SCOPE_RESOLUTION_FAILED command=<command_id> ref=<result-set id-or-alias> reason=...`; `target_id` = the ref. The `command_id` is the per-dispatch correlation id (joins to the execution/response records). Also increments `yuzu_scope_resolution_failed_total`. |

Prometheus metrics:

| Metric | Type | Labels |
|---|---|---|
| `yuzu_result_sets_total` | counter | `source_kind`, `result` |
| `yuzu_result_sets_alive` | gauge | `pinned` |
| `yuzu_result_set_resolve_seconds` | histogram | `cardinality_bucket` (1, 10, 100, 1k, 10k, 100k+) |
| `yuzu_result_set_gc_total` | counter | |
| `yuzu_server_result_set_ordering_refused_total` | counter | none |
| `yuzu_result_set_quota_rejected` | counter | |

Enforcement of the per-operator 10,000 cap and the per-operator pin cap fires `result_set_quota_rejected` so SREs can see runaway scripts before they wedge the table.

`yuzu_result_sets_total{result="count_unreadable"}` counts a pending set the fill pass filled as incomplete because the tracker's dropped-answer count stayed unreadable for three pending timeouts (15 minutes) after the set was created. It is counted once, when that fill succeeds, beside `materialized`; a fill that fails counts only `materialize_failed`. Until then the pass retries the set on each tick, logging at most one warning per set every 30 seconds (the log can be throttled away; the counter is the record).

## 10. Reference walkthrough — Chrome IR

Operator detects a CVE in a specific Chrome version that drops a known-bad DLL on disk. The IOCs are:
- Chrome version `<= 124.0.6367.118`
- Hash of `chrome.exe` matches one of three known-bad SHA256s
- File `C:\Windows\System32\<vendor>.dll` exists and matches one of two known-bad SHA256s

Operator works the chain top-down:

```
Step 1.  Inventory query: os.platform == "windows"
         POST /api/v1/result-sets/from-inventory-query
         → rs_01: "all-windows" (4,011 devices)

Step 2.  Inventory narrowing scoped to rs_01:
         apps.any(name == "Google Chrome" AND version <= "124.0.6367.118")
         POST /api/v1/result-sets/from-inventory-query  (parent_id=rs_01)
         → rs_02: "windows-chrome-vulnerable" (412 devices)

Step 3.  Instruction (echo.process_tree -> file.hash_check) scoped to rs_02:
         hash of "C:\Program Files\Google\Chrome\Application\chrome.exe" IN [bad_hashes]
         POST /api/v1/result-sets/from-instruction-result  (parent_id=rs_02, matcher in [...])
         → rs_03: "windows-chrome-bad-hash" (37 devices)

Step 4.  Instruction (file.exists) scoped to rs_03:
         "C:\Windows\System32\<vendor>.dll" exists AND hash IN [bad_dll_hashes]
         → rs_04: "windows-chrome-compromised" (29 devices)
         Operator pins rs_04. ttl_at = INT64_MAX.

Step 5.  Action: firewall.block_all_except scoped to rs_04
         { allow: ["yuzu-agent:50051"] }
         (audit row: every rs_04 device blocked)

Step 6.  Action: process.kill scoped to rs_04, name="chrome.exe"
Step 7.  Action: software.uninstall scoped to rs_04, package="Google Chrome"
Step 8.  Action: software.install scoped to rs_04, package="Google Chrome", version="125.0.x.x", source=trusted_repo
Step 9.  Action: file.replace scoped to rs_04, path="...<vendor>.dll", source=trusted_blob_ref
Step 10. Action: firewall.unblock_all scoped to rs_04
Step 11. Watch: heightened Echo retention + IOC subscription scoped to rs_04 for 30 days
         (creates a TriggerTemplate-bound policy: rs_04 keeps its pin until the watch ends)
```

Design intent, not yet implemented: every step's audit row should carry the parent and resulting result-set ids so a forensic timeline can reconstruct the full reasoning chain — *exactly the limited-context-window problem this primitive exists to solve*. Today a `result_set.create` row records the new set's id (`target_id`) and its `source_kind` (plus `execution_id` and the dispatched-agent count on the async producers), but not its `parent_id` or device count (#4088), and action-dispatch rows (steps 5–10) carry no result-set id. The walkable lineage is held in the result-set store's `parent_id` column, which is nulled when an ancestor set is deleted or garbage-collected, so pin every set in a chain you need to reconstruct later.

This walkthrough is the reference scenario for end-to-end correctness. `tests/unit/server/test_chrome_ir_chain.cpp` covers a three-set narrowing chain modelled on steps 1–4 (the Echo-query and instruction-result producers), in-process through the real `/api/v1/result-sets` REST surface via `TestRouteSink`. It asserts that `GET /{id}/lineage` walks the chain to its root, that each narrowing step writes one `result_set.create` audit row (plus the pin and unpin rows), that a pinned set is not removed by `gc_sweep()` and cannot be deleted until unpinned (409), and that the chain tears down cleanly. It does not cover steps 5–11 (no scoped actions, no watch). The ground set uses the direct-create endpoint in place of the inventory-query producer, command dispatch is faked, and async sets are materialised directly rather than by live agents — see the test's own header. Its GC check runs on unexpired sets; the store-level `[result_set][gc]` tests in `tests/unit/server/test_result_set_store.cpp` back-date an unpinned set beside a pinned one and assert that only the unpinned set is swept.

## 11. Roll-out — what ships when

| PR | Deliverable | Doc / code touched |
|---|---|---|
| PR-A | Echo dashboard page shell + retention-paused source list (no scope-walking yet — uses existing scope) | `docs/echo-dashboard.md` PR-A scope. **Starts here** |
| PR-B | `result_set_store.cpp` + `result_sets.db` schema + REST routes (§6) + audit hooks (§9) | Server-side storage and API only |
| PR-C | Scope Engine `from_result_set:` kind (§4) + dashboard scope chip + sidebar + breadcrumb | UI integration of the primitive |
| PR-D | Echo SQL frame consumes / produces result sets via §6 routes | First end-to-end loop in the dashboard |
| PR-E | DSL `fromResultSet:` (§7) + definition/policy validation + DSL spec amendment | **Shipped** — instruction-side validation + `selector:` lowering + dispatch alias resolution + `scope_resolution_failed` audit. **Policy `fromResultSet:` deferred to PR-E2** (owner field + `PolicyEvaluator` wiring + pinned-set rule). |
| PR-F | Reference walkthrough integration test (§10) | Regression net |
| PR-G | Live re-eval, pin storm guards, GC sweep, Prometheus + audit polish | Operational hardening |
| PR-H | Process tree viewer (separate slice — see `docs/echo-dashboard.md` §6) | Builds on PR-D's frame pattern |

PR-A is in scope **for the current session** — it ships the page and the retention list against the existing scope grammar. Everything else is sequenced after.

## 12. Open questions / deferred

- **Cross-operator sharing.** Phase 1 is owner-only. SOC 2 incident response often needs handoff between IR responders; sharing semantics deserve their own design doc once the per-operator baseline ships.
- **Result-set diff over time.** "Show me how `windows-chrome-vulnerable` membership changed in the last 7 days" requires snapshotting the membership at named points; out of scope for v1 but the schema's immutable lineage edges leave room for it.
- **Federation across server instances.** A multi-region Yuzu deployment wants result sets that span sites; deferred until the multi-server data plane lands.
- **Upper bound on lineage depth.** No soft limit today; the dashboard breadcrumb truncates at depth 10 with an ellipsis. Any deeper is operator-pathological.
