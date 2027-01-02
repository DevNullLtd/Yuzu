# Executions-history ladder — invariants

Reference for the executions-history ladder PRs (PR 2 `responses.execution_id`
correlation and PR 3 SSE live updates). CLAUDE.md keeps a one-line pointer; this
document holds the hard invariants every successor PR in the ladder must check.

## PR 2 — `command_id → execution_id` mapping

`responses.execution_id` is populated at write time by resolving the
`command_id` against `ExecutionTracker`'s PG-backed `command_execution` table
(HA WS-1(1b), ADR-2002 section 5 — migrated off the former in-process
`AgentServiceImpl::cmd_execution_ids_` map, which was replica-local and could
not resolve a response landing on a different server instance than the one
that dispatched it). Since #4990 the table is the server's record of EVERY
dispatch: one row per command id, carrying the `plugin` the command was
dispatched as, the `action` it was dispatched as (#9219, migration 12) and the
`execution_id` (the empty string for an untracked dispatch). The plugin and the
action are first-writer-wins: a repeated write for the same command id never
changes either, and an empty action is stored as `''` (unknown; also what a row
written before migration 12 reads back as), which can never satisfy a binding to
a named action. `resolve_response_provenance` still decides the stored label
from the plugin alone.

The record also carries the OWNER (#9163, migration 13, `owner_key TEXT NOT NULL DEFAULT ''`): the
opaque `execution_owner_key` of the operator session that dispatched the command. For a normal
session that key is the session's username; it is empty for a service-scoped session and for an
empty username. Like the plugin and the action, the owner is first-writer-wins (it is left out of the
upsert's `DO UPDATE SET`), and an incoming empty owner never erases a stored one. One helper writes
it, `stamp_record_owner` (`execution_scope_rules.hpp`, through `record_owner_of(execution_owner_key(session))`),
and it is called from two sanctioned derivations in `server.cpp`. `ServerImpl::derive_dispatch_caller`
(a dispatch made through it, for example `/api/command`, records its operator) and
`ServerImpl::derive_live_dispatch_caller` (#9703: the caller of the DEX perf and process-perf panels and
the device live cards, which stays system-authorized exactly as the shared `command_dispatch_fn` is and
takes only the owner from the session, so the dispatch authorization identity is system while the record
names the operator; the operator-named evidence rows, `dex.device.perf.query`, `dex.device.procperf.query`
and `device.live.<kind>`, name the session account). Every other caller records `''`: the shared `command_dispatch_fn` (the policy evaluator,
preflight and REST), the scheduler and the other stored-username
callers (`caller_for_stored_username`), the outbox replay, deployments, the bundle steps, and the REST
v1 operator-session caller (`caller_from_session` in `rest_api_v1.cpp`). A record whose
owner is `''` owns nothing: `ExecutionOwnerKey::owns(const CommandRecord&)` is false for it, so it never
renders to a poll that binds an owner. `record_owner` is read at one place, the record call in
`build_classified_command`, and is never an authorization input.

Owner conflict. When the id is already recorded with a non-empty owner and the incoming owner is
non-empty and different, the upsert changes nothing (not `created_at`, not `execution_id`) and the
call returns false with `owner_conflict` set. That is not a store degrade:
`AgentServiceImpl::record_command_dispatch` does not trip the per-loop `DispatchRecordLatch`, does not
count it in `yuzu_exec_correlation_write_degrade_total`, and "check PostgreSQL health first" does not
apply to it. It still marks the NEW execution id's correlation lost and counts the unrecorded dispatch.
Its replies are NOT stored `~unverified`: the FIRST record still exists, so a reply attaches to the
first record's plugin and execution id. Only the new execution's silent targets read `unknown`
(`mark_correlation_lost`), and the unrecorded count widens the outbox redelivery horizon. The tracker
logs it at ERROR, throttled, naming the command id and never the owner. There is no new metric. The conflict is
unreachable today (ids are server-minted 128-bit random values, and the only latched fan-out, the
Guardian rule push, records an empty owner); the guard is defence in depth. The dispatch itself is not
stopped. A same-owner re-record refreshes `created_at` and `lookup_command_record` has no age
predicate, so the 24 hour reap window is the intended minimum retention of the row, not an expiry of
the ownership it names (the reap is also capped per pass, so a row can outlive 24 hours).

Which polls bind the record. The Echo tree result polls (`/result`, `/device-net`,
`/capture-sources/load`) bind plugin `echo`, the action their own card dispatched and the owner; the
Hardware Actions poll (`/fragments/hardware/ci/result`) binds the plugin its command id derives and the
owner (no fixed action: the operator chose it). Both decide through the one `decide_poll_record_bind`
(`response_provenance.hpp`). A miss, a mismatch and an owner refusal render exactly as a command with
no rows yet and are never counted; a lookup degrade is counted in
`yuzu_server_poll_record_lookup_degraded_total{surface,reason}`. The DEX perf and process-perf polls
(`/fragments/dex/device/perf`, `/fragments/dex/device/procperf`) bind plugin `echo`, action `sql` and the
owner through the same helper, closure and counter, on the surface `dex_perf`. The device live cards
(`/fragments/device/live/result`, for the primary and the second, connections, command id) bind the
kind's plugin and action and the owner through the same helper and closure, and count a degrade on the
existing `yuzu_server_live_result_record_lookup_degraded_total{reason}`, not on the poll counter. The
Hardware Actions `__sync__-` poll is a fixed system command and stays unbound. The run steps of the DEX
perf and process-perf panels and of the device live cards refuse a service-scoped session before
dispatching (it has an empty key, so it could never read the result back), with a note and one `failure`
audit row, `detail` `service_scoped_refused`.

What the binding is not. It is a display bind on those polls and cards, applied whether RBAC is on or
off (the key is the plain session username, stamped independent of RBAC; a service-scoped session has
an empty key and sees nothing). It is not an authorization control and not row confidentiality: the
same stored rows remain readable by command id through the generic response readers
(`GET /api/v1/responses/{id}[/aggregate|/export]`, the legacy `/api/responses/*` routes,
`/fragments/results` and the MCP `query_responses` tool), which are gated by `Response:Read`, agent
visibility and audit and not by the owner. A poll now depends on the record write: a command whose
record was not written, or was dispatched by an older build with an empty owner, never renders for
anyone and its card ends in the timeout note. Diagnose in this order:
`yuzu_exec_correlation_write_degrade_total`, then
`yuzu_server_poll_record_lookup_degraded_total{surface,reason}` (for the device live cards,
`yuzu_server_live_result_record_lookup_degraded_total{reason}`), then PostgreSQL pool health. On
Hardware Actions an unbound poll reaches the timeout and the existing `hardware.action.result`
`phase=4` row is written, indistinguishable from a slow action; on Echo, the DEX polls and the device
cards a refused or unbound poll writes no audit row.

`ExecutionTracker::record_command_dispatch` /
`::lookup_command_record` are the store's write/read entry points;
`AgentServiceImpl::record_command_dispatch` / `::resolve_response_provenance`
are the corresponding `AgentServiceImpl`-side wrappers, with
`resolve_response_provenance` the single chokepoint every response-receipt read
goes through (it decides the stored plugin label as well as the execution id;
see "The Forensics tier on stored-response reads" below). The record is written
by the one shared dispatch builder (`ServerImpl::build_classified_command`), after
classification and authorization and BEFORE any RPC is sent — closes the FAST-agent race
where a sub-millisecond loopback agent could reply before a post-dispatch
registration. The `CommandDispatchFn` typedef carries `execution_id` as its
sixth parameter; pass empty to opt out (out-of-band dispatch / no-tracker
callers): the dispatch is still recorded, with an empty execution id.

### Known coverage gap (every PR in this ladder must check this)

Provenance is not part of this gap: since #4990 every dispatch writes its `command_execution` row (plugin,
action and, when tracked, execution id) at the shared dispatch builder, so a response normally has a server
record to be labelled from. A failed record write, a record reaped after its 24 hour window or a degraded
read yields `~unverified` instead (below). What follows concerns only the EXECUTION ID the record carries.

Only `/api/instructions/:id/execute` (`workflow_routes.cpp`) creates an
execution row AND threads `execution_id` into `cmd_dispatch`. The following
dispatch surfaces produce `execution_id=''` responses, falling back to the
legacy timestamp-window join in the executions detail drawer:

- Workflow-step dispatch (`/api/workflows/:id/execute` step `cmd_dispatch`
  callback at `workflow_routes.cpp` line ~925)
- Schedule / approval-triggered dispatch
- Rerun (`/api/executions/:id/rerun` via `create_rerun` — does not currently
  dispatch a command, so the gap is structural, not a wiring bug)

(MCP `execute_instruction` was on this list; it is a tracked-execution
producer since #1088 — see `docs/user-manual/mcp.md`.) Closing each remaining
gap is the scope of PR 2.x follow-ups. **When adding any new
dispatch path that creates an execution row, it MUST thread `execution_id`
into `cmd_dispatch`** — failure produces silent empty-string tagging with
no error or warning.

### Multi-agent fan-out invariant

A single `command_id` is dispatched to N agents; each agent sends its own
response with the same `command_id`. Terminal-status branches in
`agent_service_impl.cpp` do NOT delete the `command_execution` row — deleting
on the first agent's terminal would leave agents 2..N stamping empty
`execution_id` and labelling their responses `~unverified`. The row ages out via
`ExecutionTracker::reap_command_execution_mappings` instead (HA WS-1(1b)) — a
clock-guarded retention sweep on a ~60m cadence
(`yuzu_exec_correlation_reap_total` / `_reap_clock_anomaly_total` /
`_store_degrade_total`), not an unbounded in-process leak. The window is 24 hours from the
row's last write (a re-driven command refreshes its record) and a pass deletes at most 50,000 rows:
the cap was re-decided for the one-row-per-dispatch inflow (reasoning in
`docs/clock-guarded-retention.md`). The pass deletes through a `ctid` match plus a repeated
`created_at < cutoff` test, so a record refreshed between the selection and the delete is kept; it
costs about 34 ms at 1M rows and 35 ms at 10M (the earlier `IN (SELECT command_id ...)` form was
180 ms and 1.74 s), and a pass that deletes exactly the cap is visible as
`yuzu_exec_correlation_reap_total` moving by 50,000. That covers a sustained inflow of about 14
dispatch records a second, or two fleet-wide per-agent events a day at 500,000 agents; a sustained
excess grows the table and raises `YuzuExecCorrelationReapSaturated` after a day at the cap. No
per-principal or per-address limit on dispatch inflow exists yet; a separate follow-up tracks it.

A held command (a delay or stagger) cannot outlive that window. `delay` and `stagger` are each a JSON
integer from 0 to 300 on `POST /api/command` (anything else is an A4 `400`), the agent clamps each to 300
again, and the total wait is capped at 600 seconds (`agents/core/src/agent.cpp`). Only that route can express
them: the MCP tools carry neither, and the server's own dispatchers pass 0. The longest hold, 600 seconds, is
far inside the 24 hour window (`kCmdExecutionReapWindowSecs`), so no extra bound on the record is needed for
it. A response that arrives more than 24 hours after its record was written (a single execution that
outlives the window) is stored `~unverified`.

The dispatch-time write (`record_command_dispatch`) is a single attempt with no retry, on the
synchronous pre-RPC dispatch path, and it never refuses or delays the dispatch beyond its own
bound. The bound is two-part: the pool lease is acquired within `kWriteTimeout` (2 seconds), and the
statement then runs under the pool's server-side `lock_timeout` (10 seconds) and `statement_timeout`
(30 seconds), so the worst case on the dispatching thread is about 2 seconds plus 10 seconds on a lock wait
(measured at 10.04 seconds against a held table lock), or about 2 seconds plus 30 seconds for a
statement that wedges for another reason.
A failed write has its own counter, `yuzu_exec_correlation_write_degrade_total`, distinct from the
reap counters above, and the alert `YuzuDispatchRecordWriteFailing` fires on a sustained rate. A write
skipped by a tripped per-loop latch (next paragraph) counts there too, so one real write attempt in an
outage push yields one degrade per target.
A refusal because the id is already recorded for a different operator is not counted there (see the owner
conflict paragraph above).

The dispatch-time write also advances `execution_tracker.dispatch_seq` (#3678), the sequence the WS-3
command outbox measures its redelivery horizon on (`common/include/yuzu/command_replay_horizon.hpp`).
A dispatch whose record is NOT written (a failed write, a latch skip, an owner-conflict refusal) is still sent and still takes an
agent dedup-ring slot, so `AgentServiceImpl::record_command_dispatch` counts it into the process-local
`ExecutionTracker::note_unrecorded_dispatch`. `current_dispatch_position()` returns that count beside the
shared value, never summed into it (they are on different scales). Only the process that fails to write
counts it, and an earlier process lifetime takes its count with it: a write outage on a replica other than the
one running the outbox, or before this process started, is not seen there (`docs/command-dedup.md` has the full set), so while `YuzuDispatchRecordWriteFailing` fires on any replica
the horizon protection should be read as weakened, not as in force.

A loop that writes one record per target is bounded differently, so that an outage costs the loop one
short wait instead of one per target. `DispatchRecordLatch` (`dispatch_record_policy.hpp`) is declared
per loop: its writes use a 250 ms lease budget (`kFanOutRecordLeaseTimeout`), and after the first
failed or timed-out write in that loop the remaining targets are still dispatched but skip the
write. Each skipped write is counted in the degrade counter and its responses are labelled
`~unverified` (fail closed); the loop writes one summary log line. The latch is local to its loop, never
reused for a second one. Today the only such loop is the operator Guardian rule push. Every other caller
keeps the 2 second budget and is never skipped: single operator dispatches (REST `/api/command`, MCP,
dashboard, workflow, scheduler) and the background callers (policy evaluator, preflight, quarantine
reconciler, `dispatch_confined` background callers). The server-side statement bounds above (10 s lock, 30 s
statement) are paid once per latched loop, and once per call everywhere else. The heartbeat reconcile
push also mints one id per agent, but it is one write per call rather than a loop, so it is not given the
short budget; the pool already clamps an acquire on a saturated pool to 500 ms.

Regression pin: `tests/unit/server/test_agent_service_impl.cpp` (9 cases /
47 assertions) drives `process_gateway_response` end-to-end into a real
`ResponseStore` and pins the no-erase rule (HF-1 fan-out across 4 agents
with mixed terminal statuses), the RUNNING/terminal stamping branches,
and the `__timing__|...` sentinel early-return for frames without attempt metadata. Numbered plugin output carrying this literal text follows normal storage. That intercept runs before the Forensics tier and the
provenance label, so it relays only a 1 to 12 digit millisecond count to the shared stat bar
(`is_timing_millis`); any other text after the sentinel is swallowed, neither published nor stored. The
`test_workflow_routes.cpp:814` sibling case covers the response-store
level only.

### Server restart / cross-replica behaviour

The mapping is PG-backed (HA WS-1(1b)), so it survives a server restart and
resolves identically regardless of which server replica's `AgentServiceImpl`
receives the response — the property the migration off the in-process map
exists to deliver (WS-9 scenario: `test_execution_tracker.cpp`'s
"a command_execution mapping written on one instance resolves on a SEPARATE
instance"). A mapping still does not survive its own retention window (see
the fan-out section above) or a degraded/unreachable Postgres — either
produces a response tagged `execution_id=''` that uses the legacy
timestamp-window fallback in the drawer, the same degrade path an unmapped
out-of-band dispatch already takes, and a response labelled `~unverified`
(it is withheld from callers without `Forensics:Read`; see the Forensics
section below).

### Non-tracked correlation-id prefixes (`polchk-`, `bundle-`, `preflight-`, `deployment-`, `fsjob-`)

`notify_exec_tracker` skips five server-minted correlation-id prefixes that ride
the `execution_id` column on `responses` (so their rows are retrievable via
`ResponseStore::query_by_execution`) but are **NOT operator executions** —
creating a tracker row for them would publish a phantom `agent-transition` SSE
event and leave an orphan `agent_exec_status` row that the executions drawer /
`/api/v1/events` would surface:

- **`polchk-`** — minted by `PolicyEvaluator`; compliance-check responses only.
- **`bundle-`** — minted by `BundleOrchestrator` (ADR-0011); the N ordinary
  command responses of one live-query bundle. A bundle is N commands to ONE
  agent, so the agent-counted tracker would mark it complete after the first
  step — collate (`received`/`succeeded` vs `expected`) is the bundle's sole
  completion authority, deliberately outside this ladder.
- **`preflight-`** — minted by `PreflightRoutes` / `PreflightRunner` as
  `preflight-<run_id>-<check_key>`; the `/auto` pre-flight checks. A run
  re-dispatches each check under the same per-check id so `query_by_execution`
  unions the re-dispatches per agent. There is no `ExecutionTracker` row —
  `PreflightRunStore` is the run's completion authority, deliberately outside
  this ladder.
- **`deployment-`** — minted by the deployment engine as
  `deployment-<deployment_id>-stage` / `-exec`; the `/auto` DEPLOY stage's
  content_dist stage + execute_staged commands. The engine reads each phase's
  responses back via `query_by_execution` to advance the per-device state machine;
  `DeploymentRunStore` is the run's completion authority. (Unlike the read-only
  `preflight-` checks, the execute phase MUTATES — but that safety lives in the
  store's claim-before-dispatch CAS, not here; this ladder only keeps the phantom
  tracker rows out.)
- **`fsjob-`** — minted by `FileSearchJobRunner` as `fsjob-<job_id>-<agent_id>-<slice>`; the
  one-device slices of a fleet file search job. The runner reads each slice's rows back via
  `query_by_execution`; there is no `ExecutionTracker` row, and `FileSearchJobStore` is the job's
  completion authority, deliberately outside this ladder.

**`gwg-` is reserved and is not on that list.** It is the command-id prefix of the two fixed
commands the Erlang gateway sends its own agents (`__guard__` `hold` and `replay`), minted only by
`yuzu_gw_guardian_signal:new_id/0`. It is gateway-minted, never server-minted: the gateway's session
looks its own pending commands up first, and a reply that matches none and carries the prefix is
read by the gateway as the answer to a signal and never reaches the server. So no server code sees
a gateway-minted id and none may mint one. A server-side prefix must not start with `gwg-`: a server
command id that did would still complete (the pending lookup comes first), but the prefix is reserved.

All ids are **server-minted, never caller-supplied** into `notify_exec_tracker`,
and their namespaces are disjoint from real tracker ids (32-hex, no prefix), so a
caller cannot collide a real execution into the skip. **Any new correlation-id
prefix that stamps `responses` for internal retrieval but is not an operator
execution must be added here and guard `notify_exec_tracker` the same way.**

### Terminal-frame finalize invariant (UAT 2026-05-06)

A `CommandResponse` with `status` ∈ {`SUCCESS`,`FAILURE`,`TIMEOUT`,`REJECTED`}
and **empty output** does NOT create a new `responses` row. Both
`Subscribe()` and `process_gateway_response()` call
`ResponseStore::finalize_terminal_status`, scoped to instruction, device, execution and command attempt. A legacy terminal updates only legacy RUNNING rows. A numbered terminal records its expected frame count and SDK completeness on the same attempt’s rows. Conflicting terminal replays cannot establish Full. A legacy terminal frame with output still inserts (rare; the data is the result). A terminal frame whose
finalize updates zero rows (no preceding RUNNING under that
execution_id — typically a re-mapped command_id retry) falls through to
insert.

Why: pre-fix, every command produced **two** rows per agent — a RUNNING
row carrying the streamed output, plus an empty terminal sentinel. The
dashboard rendered both, sorted newest-first, and operators read the
non-zero `status` enum value (1=SUCCESS, 2=FAILURE, …) on the empty row
as a failure exit code that "happened before" the data row. Now there
is exactly one logical response row per (instruction, agent, execution),
carrying the data and the terminal status.

Regression pins: `test_agent_service_impl.cpp` "terminal SUCCESS folds
into existing RUNNING rows" and "terminal frame WITH output still
inserts" cover the two branches; the re-mapping case is pinned by
"re-mapping a command_id updates the stamp" (terminal under the new
exec_id falls through to insert because no RUNNING row exists there).

### Audit rows before the execution advances (`registry.write`)

At each of the four sites that store an output frame (the Subscribe RUNNING and
terminal arms, and the gateway-ingest RUNNING and terminal arms),
`audit_registry_frame` runs immediately before `notify_exec_tracker`: the
`registry.write` rows a frame owes (`plugin_result_audit.hpp`) are written before
the tracker advances and before `agent-transition` is published on the
`ExecutionEventBus`. The `responses` row and the SSE output rows are stored and
published before the hook, so what is guaranteed is the execution's status, not
the visibility of the output. The write is synchronous (one commit per row): a
failing audit write never stops an execution (the failure is reported, then the
tracker advances), but the frame waits for it, for the rows' commit latency and,
when the store fails, the audit store's write timeout. A new site that stores an
output-carrying frame needs the same hook in the same place.

Regression pins: `test_plugin_result_audit.cpp` ("the row is written before the
execution advances ...") pins the gateway RUNNING site at runtime;
`tests/test_audit_action_stamp_wiring_lexical.py` pins all four sites' order and
their count, and that each hook's plugin argument is the one the server recorded
at dispatch (`prov.plugin`, or the alias declared from it), never one parsed from
the agent-echoed command id (the Subscribe arms and the gateway terminal arm have
no runtime ordering harness).

### Partial-index planner contract

`idx_resp_execution_ts ON responses(execution_id, timestamp) WHERE
execution_id != ''` requires the WHERE clause to syntactically subsume the
partial-index predicate. Every query against this index must include
`AND execution_id != ''` redundantly, or SQLite falls back to a full table
scan. See `query_by_execution`'s SQL in `response_store.cpp` for the
canonical form.

**Management-group scope is now applied BEFORE the LIMIT, in the SQL (#1634,
ADR-0017 INV-3).** The MCP `query_responses` collect path — and the legacy REST
`/api/responses/{id}/export` and catch-all list — resolve the caller's visible-agent
set (`ResponseStore::distinct_agent_ids`/`distinct_agent_ids_by_execution`) and push
it into `ResponseStore::query`/`query_by_execution` as SQL `agent_id = ANY(...)`
**before** `ORDER BY ... LIMIT`, via a new optional scope parameter (mirroring
`aggregate()`'s existing `AggregateScope`). This closes a real defect the first
#1634 migration pass shipped: filtering *after* `LIMIT` meant an execution that
fans out wider than the row cap and spans both in- and out-of-scope agents could
have the cap consumed entirely by out-of-scope rows, handing a confined caller a
short or empty page despite visible rows existing further back — found by an
adversarial review (Kimi + Codex) citing this exact INV-3 text. `result_truncated_by_cap:true`
now signals that the CALLER'S OWN scoped query hit the cap, not a raw-then-filtered
cap hit that could fire entirely inside another operator's rows. The gate itself
(`require_fleet_read`/`fleet_read_fn_`) replaced the old flat `Response:Read` check
these readers sat behind, so a management-group-confined operator is admitted and
narrowed rather than 403'd outright. **NOT true of every reader (correction, PR review
2026-09-01):** the executions-drawer detail fragment (`workflow_routes.cpp`, `limit=500`)
and the dashboard's `/fragments/results` (`dashboard_routes.cpp`, `limit=10000`) both
predate #1634 and still call `query_by_execution`/`query` with no scope argument,
post-fetch-filtering the raw (capped) result instead — the same INV-3 shape this
paragraph describes as closed elsewhere. Isolation still holds (under-display only,
never over-disclosure: a confined caller can see fewer in-scope rows than exist past
the cap, never an out-of-scope row), so this is not a security regression, but it is
not migrated onto the SQL-pushdown pattern above. Not the same surfaces as #3789/#3526;
tracked separately as #3805.

### The Forensics tier on stored-response reads (#4990)

Rows written by Forensics-tier plugins are served only to a caller holding `Forensics:Read`. The
seam is the `ResponseStore` read API: every public read takes a `const ResponseTierFilter&` as a
required parameter with no default (`response_tier_filter.hpp`), and the filter is pushed into the
SQL beside the agent scope, before `ORDER BY`/`LIMIT`/`GROUP BY`, so the cap flags, counts, facet
options and aggregates are computed over the rows the caller may read. A filtered row is simply
absent: there is no marker or field, so an empty result no longer implies that no data exists. The
one error is an unresolved decision: when the caller's authority cannot be determined (the global `Forensics:Read` check
is unavailable; this covers sessions, API tokens, MCP tokens and engine principals (for an engine principal, once its cached RBAC view is older than 5 seconds; the condition is in `docs/authz-model.md`), while a service-scoped token is
default-denied; `yuzu_server_rbac_read_degrade_total` and the `YuzuRbacReadDegraded` alert
correlate, see `docs/authz-model.md`, which also says what happens when the surface's earlier admission gate fails
first) the REST routes
answer a retryable `503` (`retry_after_ms`), MCP a retryable `kInternalError`, and an HTML surface a
notice, and
`yuzu_server_forensics_tier_withheld_total{reason}` counts it (see `docs/observability-conventions.md`).
The plugin set comes from the capability catalogue
(`forensics_plugin_set.hpp`: every plugin with a row on the `Forensics` securable, plus every plugin whose row carries the
stored-row flag, today `interaction` and `certificates`), never a hand-kept list, and boot refuses an empty set; it also carries the
`~unverified` provenance sentinel (below). Only a global `Forensics:Read` admits a row: there is no scoped
(management-group) read tier on the stored-response reads, and a hand-authored scoped grant reads nothing from
them (the per-device application-usage read is a separate data set with its own scoped gate). Only `plugin` is
stored with a row, so the filter is per plugin; a plugin that mixed tiers would be excluded wholesale
until `action` is stored too. The exact set of read methods and the exact set of call sites that opt
out through `unrestricted_internal_consumer()` are frozen by
`tests/test_response_store_read_tripwire.py`: four sites, all reads of a command the server
dispatched itself from a fixed non-Forensics plugin (the pre-flight check collation, the quarantine
containment poll, the `echo.fleet_snapshot` topology poll and the deployment collect), none of which returns raw rows
to an operator. The server-side consumers apply the tier
through a real filter: the policy evaluator refuses a gated Forensics check at dispatch (every action of six of these
plugins has an execute gate, and so do `certificates.scan`, `walk` and `delete` and `imprint.configure` and `find`; the policy shows `blocked`) and reads the stored answer of an ungated one (the `certificates` actions `discover`, `protocols` and `login_keychain`, `imprint.status` and `interaction.survey_result`) through `ResponseTierFilter::policy_verdict_read`, which admits the Forensics plugins to the evaluator for the check phase only, because it reduces each row to a verdict and stores the fixed token `{"reason":"restricted_answer"}` in `policy_status.check_result`; that factory has one production call site, frozen by `tests/test_response_store_read_tripwire.py` (CHECK 2c), and the read of a fix's own answer excludes the tier; the post-fix check is read as a check. The result-set materializer excludes the tier outright (and the result-set producers refuse
such a command as a source), and bundle collation applies the caller's own decision
(approval to dispatch a step does not imply reading its output; a step the caller may not read stays
`pending` with an empty output; a collation that serves a Forensics-tier step's output writes the
`response.forensics.read` row with `surface=bundle`, REST fail-closed and MCP `audit_persisted:false`).
The file search job tick reads each `files.search` slice's rows as a fixed-plugin poll and copies the match rows to
`file_search_job_store.job_match`. Its one reader is `FileSearchJobRunner::results`, served by
`GET /api/v1/file-search/jobs/{id}/results` and the MCP tool `get_file_search_job_results`, which ask for
`Response:Read`, read the rows of the devices that grant covers and write one `file_search_job.results` row.
`tests/test_forensics_tier_wiring_lexical.py` pins that `server.cpp`
wires the plugin set and the resolver into each of these.

**Provenance: the plugin label is server-authored.** The plugin of a stored response decides its tier and the
treatment of every derived sink, so it comes from the SERVER's dispatch record, never from the command id an agent
echoes. `response_provenance.hpp` holds the one pure decision (`resolve_response_provenance`), called once per response
frame on each ingest path (direct Subscribe and gateway proxy) through `AgentServiceImpl::resolve_response_provenance`;
the result (plugin, execution id, outcome) is handed to every consumer of the frame (the stored row, the live output,
the failure text, analytics, the tracker, the audit hook), and the id's text is never parsed
(`tests/test_forensics_tier_wiring_lexical.py` pins the single call per path and the absence of a second lookup or of
the retired record API). A record with a plugin is `verified`; no record, a record without a plugin, or a degraded read
that failed twice (one retry) yields the label `~unverified`, a character no plugin name contains, which
`derive_forensics_plugin_set` adds to the Forensics set once at boot, so unresolved provenance is Forensics-tier in every
SQL filter and every sink with no per-consumer code. `yuzu_server_response_provenance_total{outcome}` counts
`verified`, `unrecorded` and `lookup_degraded` (alert `YuzuResponseProvenanceLookupDegraded` covers the last; `unrecorded`
has no alert by design because it is non-zero on a healthy fleet). What it does NOT prove: the record shows the server issued that command
id for that plugin, not who sent the frame. An endpoint that was legitimately sent a command (or was inside a broadcast
of it) can replay that id on a frame of its own and so label that frame with the command's plugin; the content of a
frame is not validated; a single execution that outlives the 24 hour record window is stored `~unverified`; a failed
record write, or one skipped by a tripped per-loop latch (`yuzu_exec_correlation_write_degrade_total`, alert
`YuzuDispatchRecordWriteFailing`), hides that dispatch's
responses from readers that exclude the Forensics set (the Hardware Actions-lens poll never finds them); an unrecorded `registry` command id mints no
`registry.write` audit row (those are minted only for a response labelled `registry`); and the live output for an
`~unverified` frame publishes nothing.

**Deployment boundary.** This tier is specified for a deployment created under the hard-cutover contract in
`docs/user-manual/upgrading.md`: a fresh database, no data imported from earlier builds, every server writer and serving
replica on this build, earlier binaries excluded. That contract binds every build before the first production release.
From that release onward, its 2026-12-05 amendment lets a deployment that began on a production release move to a
later release, or back, only as the later release's upgrade notes state. Server replicas of two releases may share one
database, at the same time or after a return, only where both apply the same Forensics plugin set. Notes for a
release that changes the set or the failure-text reduction must state how failure text an earlier release reduced at
ingest is treated. The executable does not enforce it. Data written by builds before the first
production release is outside the supported population; this document makes no claim about it, except that notification history is served as stored (no
read-time scrub, no retention bound), so a carried-forward database would expose earlier failure text through the notification
list to a holder of `Infrastructure:Read`, and nothing in the executable detects one. Within the contract, failure text is reduced at
ingest before it reaches the execution record, the notification, the analytics event and the webhook and offload payload,
and a Forensics policy check never stores check output. The reduction applied when the execution record is read is
defense in depth: it covers a row only while the execution's dispatch record (24 hours) is still held
(`ExecutionTracker::get_execution()` applies the same reduction as its siblings), and a failed record lookup reduces the
text rather than showing it, with one warning per 60 seconds.

**Not covered by this tier.** Policy evaluation refuses a Forensics-tier check at dispatch (see the policy dispatch
entry in `docs/user-manual/upgrading.md`). A user holding only `ForensicsAnalyst` cannot dispatch: the `Execution:Execute` gate of
`POST /api/command` refuses, and on the MCP `execute_instruction` tool at the supervised tier the
approval step runs before the tool's own permission check (an ordering that already applied to any
caller lacking that permission).

**The executions drawer.** `GET /fragments/executions/{id}/detail` (both render branches: the
drawer and `?view=page`) gates on `Execution:Read`, a lower tier than the `Response:Read` the stored
output needs. Its responses section therefore asks the quiet `Response:Read` probe first: without
it the section is a notice naming the permission, with no rows, no count and no response-store read;
with it the Forensics filter applies. The `Execution:Read` gate scope keeps driving the
confined-projection redaction and the row scope filter, so the effective row scope is the meet of
the two, and this change only narrows: confined-execution admission still grants visibility only and
never bypasses redaction. The execution event bus, the event outbox and the status routes carry
status, exit code and a failure text (`error_detail`). For a command of a Forensics-tier plugin that
text is reduced, when it is stored and again when the tracker reads it, to a bounded machine token
(`^[a-z0-9_]{1,32}(:[a-z0-9_.-]{1,48}){1,3}$`, at most 96 bytes) or to the fixed `forensics_error`
(`forensics_error_detail.hpp`); status and exit code are unchanged, and other plugins' text is not
touched when it is stored or published, except that a NUL byte in it is replaced by U+FFFD (a text column cannot hold one) before it reaches any of the sinks above. The response store replaces a NUL in the stored response row at its own bind. (The transition event of a mixed execution is built from the persisted text and can carry the reduced form). The tracker's reads decide per execution, not per command: in an
execution that ran at least one Forensics-tier command, every agent's failure text is reduced on read,
including the text of an ordinary plugin's command in the same execution (an over-reduction that
exposes nothing). The same pure function (`AgentServiceImpl::failure_text_for_sinks`), evaluated once per frame on each ingest path
(Subscribe and gateway) for these sinks and once more by `notify_exec_tracker` for the tracker status text, yields what the failure notification (listed at
`Infrastructure:Read`), the analytics event `error_message` and the webhook and offload `error`
payload carry; the stored response row keeps the plugin's own message and is read through the tier. The transition event
the tracker publishes is built from the error text persisted on the row, which can be older than the write (a terminal row
is sticky), so that text is reduced again for a Forensics execution before it reaches the outbox or the bus
(`ExecutionTracker`'s agent-status upsert in `execution_tracker.cpp`); within the same 24 hour correlation limit a late
`running` frame therefore cannot republish a raw value. The lookup that decides whether the execution is a
Forensics one runs on the write path only when the persisted text differs from the incoming text and is not already a
bounded token, and it runs under a SAVEPOINT: if the lookup fails, the text is reduced to the fixed value
`forensics_error`, and the status write, the outbox row and the bus event still commit (a failed lookup statement never costs the
agent's status; a lost connection is not a failed statement and follows the write path's generic single retry). The write path trusts that the incoming text was already reduced at ingest
(`notify_exec_tracker` calls `AgentServiceImpl::failure_text_for_sinks`; `tests/test_forensics_tier_wiring_lexical.py`
pins that call), which is why an ordinary frame, whose persisted text equals the incoming text, costs no lookup. An unwired tracker (a test harness only; production
boot refuses an unwired plugin set) publishes the text as stored. The durable event outbox (24 hours; other replicas re-publish its rows onto their own stream) is
not reduced on read: it carries the text as persisted, which is the reduced form. The live `output` event stream publishes nothing for a
Forensics-tier frame: no row and no notice, because a notice would itself be an event every subscriber of the
shared stream could see. It likewise publishes nothing when the plugin set is unwired or the frame carries no
output. The timing and command-status events carry no plugin output and are plugin-agnostic, so they still go out,
and a dashboard dispatch still resets the Console to "Waiting for results..."; the Console's results table therefore stays
on that placeholder for such an action. Read the rows through the execution results (Executions page), which apply
the tier.

**Audit.** A read that serves at least one Forensics-tier row writes one `response.forensics.read`
row (`forensics_rows=<n> plugins=<names> surface=<s>`), on the row-returning surfaces only; see
`docs/user-manual/audit-log.md`. The drawer's row, and the row written by the Hardware Actions-lens result poll, are
set-and-proceed (`Sec-Audit-Failed` on a failed persist).

**#3789 (closed):** the legacy pre-v1 `/api/executions*` route family (`execution_routes.cpp` as
of #2542 PR-7, extracted from `server.cpp` onto the `HttpRouteSink` seam) — the one
execution-reading surface with NO confinement of any kind, not even a post-fetch filter — is now
on `require_fleet_read`, and its LIST route uses the SQL-pushdown pattern this paragraph describes
(a correlated `EXISTS` over `agent_exec_status`, since `executions` carries no per-row `agent_id`
column). Full design: `docs/auth-architecture.md`'s "Fourth migration (#3789)" /
`docs/adr/0017-management-group-confinement-list-reads.md`'s "Executions (legacy pre-v1 routes)"
bullet.

**#3526 / #4753 (executions LIST fragment, `summarize_working_set` `kind=execution`):** the
dashboard executions LIST fragment (`GET /fragments/executions`) also pushes the caller's scope
into SQL before its `LIMIT`, through `query_executions_checked`. `get_agent_statuses_checked` and
`get_agent_statuses_for_executions_checked` take an optional `visible_agents` (`agent_id =
ANY($n::text[])`): engaged-empty is deny-all, `nullopt` is unfiltered. It bounds the READ only, so
a confined caller does not pull every agent row of a fleet-wide execution; `execution_visible` and
`confined_projection` still do the redaction, and the served result is identical because both
ignore out-of-scope rows. **Never use a filtered read where the complete cohort is needed**
(`admit_confined_mutation` must see every agent row to decide a mutation). Service-scoped sessions
get no owner disjunct on any execution surface (#5557), because a service-scoped token's session
username is its minter: every visibility and mutation-admission decision takes its ownership key from
`execution_owner_key(session)` (`execution_scope_rules.hpp`), which is empty for such a session, so it
sees an execution only once an agent in its service scope has a status row for it (a row is written
when an agent's response arrives; the cohort rule above is unchanged). The per-target list (`GET /api/v1/executions/{id}/targets` and MCP `get_execution_targets`) also admits it on a target row of an in-scope agent and serves only the rows of in-scope agents. Real dispatch attribution and
audit identity still use the session's own username. A service scope with no tagged agent is an
engaged-empty scope and sees nothing. Full account: `docs/auth-architecture.md`'s "Sixth migration".

**#3526 (per-agent execution-statistics rollup):** REST `GET /api/v1/execution-statistics/agents` and
MCP `get_execution_statistics_by_agent` gate on `fleet_read_fn` and pass the visible set as
`ExecutionStatsQuery::visible_agents`, which `ExecutionTracker::try_get_agent_statistics` applies as
`a.agent_id = ANY(...)` before the GROUP BY and the LIMIT. Present-empty is deny-all and `nullopt` is
unfiltered, as above; a present-empty set is answered with an empty page without taking a pool lease
or running a query, but only after the tracker-open check, so a tracker that is not open is still a
degraded read. The rollup is a bounded read (a row limit, at most 1000), not a complete-cohort
proof, so **never feed it to `admit_confined_mutation`**. A degraded read (store not open, pool
timeout, failed statement) is `nullopt` from the `try_get_*` form, which logs a warning naming the
reader and the cause, and a `503` on REST or a retryable error on MCP, never an empty page. Full
account: `docs/auth-architecture.md`'s "Execution-statistics per-agent rollup (#3526)".

## PR 3 — SSE live updates

`ExecutionEventBus` (`server/core/src/execution_event_bus.{hpp,cpp}`) is the
per-execution SSE bus that backs `GET /sse/executions/{id}`. Owned by
`ServerImpl`, declared BEFORE `execution_tracker_` in the member list so the
bus outlives the tracker (the tracker borrows the bus pointer via
`set_event_bus`). On the explicit shutdown path the order is also tracker
first, then bus.

### Publisher invariant

Four `ExecutionTracker` mutators publish onto the bus when set:

- `update_agent_status` → `agent-transition` (one event per agent state
  change; payload is the `AgentExecStatus` JSON).
- `refresh_counts` → `execution-progress` (counts snapshot) AND, when the
  recompute crosses the all-agents-responded threshold, a terminal
  `execution-completed` (status=succeeded|completed). The progress event
  precedes the terminal event so an SSE client receives counts then status.
- `mark_cancelled` → terminal `execution-completed` (status=cancelled).
- `reap_stuck_running_executions` (#4982 Part B, the clock-guarded background
  sweep) → terminal `execution-completed` (status=cancelled), same shape as
  `mark_cancelled`'s row above — it reproduces `mark_cancelled`'s state/event
  coupling INLINE, inside its own advisory-lock-held transaction, rather than
  calling `mark_cancelled` itself (never a new taxonomy, satisfying this
  file's "one bus, one taxonomy" rule). The append sits inside the SAME
  transaction as the cancelling `UPDATE`, so the clause-3 "outbox appends are
  atomic inside the paired state-write txn" invariant below holds by the same
  mechanism `mark_cancelled` already uses.

### Bounded ring buffer

Per execution: `kBufferCap=1000` events FIFO, ~30 s window in practice.
Replay walks events with `id > Last-Event-ID` on reconnect. Channels marked
terminal are GC'd by `gc_terminal_channels` once
`kRetentionAfterTerminalSec=60` elapses AND no live subscribers remain. GC
runs opportunistically from `publish` so no separate timer thread is
required.

### GC lock-ordering invariant (#1198)

`channels_` holds the only `shared_ptr` to each idle channel, and each
`Channel` carries its own `std::mutex`. **A `Channel` must never be
destroyed — via `erase` or any other `channels_` mutation — while any lock
on that channel's mutex is alive.** The required pattern, used by
`gc_terminal_channels`:

1. Pin the victim with a local `shared_ptr` copy *before* locking its mutex.
2. Erase the map entry — the local copy keeps the `Channel` alive.
3. Park the copy in a container declared *outside* the lock scopes (the
   `dead` vector), so `~Channel` runs only after the per-channel guard and
   the `map_mu_` write lock are both released.

Violating this is UB on every toolchain and a hard server-wide abort on
MSVC ("unlock of unowned mutex"). The Linux sanitizers cannot see a
regression here (the bad unlock executes inside uninstrumented libpthread,
and libstdc++/libc++ `~mutex` is trivial, so TSan gets no destroy hook) —
the MSVC test legs are the enforcement point, via the `set_clock_fn`
regression test in `test_execution_event_bus.cpp` (`[gc]` tag). Any
successor PR that restructures `gc_terminal_channels` or adds a new path
that erases from `channels_` while holding a channel mutex must preserve
this ordering. Lock hierarchy is `map_mu_` → `ch->mu`, never reversed.

### Locks across blocking work

A listener runs on the publisher's thread, under the channel mutex (and, on the
legacy `EventBus`, under its one bus-wide mutex). It must not block: the stream
listeners append to their connection's queue under that connection's mutex and
notify. Three rules keep publishers independent of how fast a client reads:

1. **A content provider never writes with the connection mutex held.** It moves the
   queue out with `detail::take_queued_events` (`event_bus.hpp`), which releases the
   mutex, and writes the batch afterwards. This holds for the shared
   `sse_content_provider` and for the inline providers in `workflow_routes.cpp` and
   the `/api/v1/events` handler in `rest_api_v1.cpp`.
2. **Every per-connection queue is bounded.** Listeners use
   `detail::enqueue_bounded` (500 events and 8 MiB, drop-oldest, counted in `dropped_total`;
   an event larger than the byte budget is dropped on its own), so a client that reads
   slowly costs bounded memory instead of a held publisher. The MCP stream's sink queue uses
   `enqueue_capped` with a count alone; its replay ring has its own byte cap. Every
   provider takes the count with its batch and writes an `events-dropped` frame ahead of
   the events that follow the gap (`detail::format_dropped_marker`, with the `execution_id`
   on `/api/v1/events` and `/sse/executions/{id}` and without it on the legacy `/events`).
3. **The sweep never waits on a channel.** `gc_terminal_channels` claims the sweep
   with a compare-and-swap on `last_gc_at_ms_` before it starts, and takes each
   channel mutex with `try_lock`, skipping a busy channel (in use, so not a victim).
   `subscribers_total` reads the channels with the map lock released.

The cross-replica poll (`ExecutionTracker::poll_event_outbox_once`) copies its rows out
and returns its database connection before it publishes.

A stalled stream holds at most the bounded queue plus the batch its provider has taken
(about twice the byte budget), plus the transient copies made while an event is formatted,
and the number of streams is bounded by `StreamBudget`. The legacy `output` event is
counted as published, with its text HTML-escaped, so a long line of escaped characters can
exceed the budget by itself and is dropped whole.

`GET /sse/executions/{id}` replays the run's buffered events (up to the ring's 1000) into
the same bounded queue when a client attaches, so a client attaching to a run with more
than 500 buffered events sees the oldest of them reported as dropped. The drawer re-reads
the run's state on every transition, so it loses nothing it relies on.

`tests/unit/server/test_sse_blocked_writer.cpp` pins these with a blocked writer and a
blocked listener.

### Terminal-visit primitive (#2409)

`ExecutionEventBus::unsubscribe_and_visit_terminal(execution_id, sub_id, f)`
runs a caller-supplied claim callback `f` under a **single hold of one
channel's mutex**, then erases the listener **iff `f` claimed**. It is the
MCP progress bridge's fix for a race where the sweep could unsubscribe a
parked streamed record and then synthesize a spurious `-32014`
terminal-unavailable frame over an execution that had actually completed —
because a terminal published into the unsubscribe→re-check window was never
latched. Three invariants a successor PR must not break:

- **The verdict keys on `Channel::first_terminal_id`, not an event-type
  scan.** `refresh_counts` publishes a terminal-flagged `execution-progress`
  *before* `execution-completed` (two publishes, `ch->mu` released between),
  so the *first* terminal-flagged event is a progress event; a scan for
  `event_type == "execution-completed"` misclassifies. A marker that has
  aged out of the ring is `kTerminalKnownLost` → the caller's safe
  success-shaped fallback ("fetch by execution_id"); it deliberately does
  **not** recover a later buffered `execution-completed`, which could be a
  spurious `mark_cancelled` terminal (#2409 UP-1).

- **The claimed teardown owns THREE resources.** A claimed record must
  settle its `records_` entry, its streamed admission charge, **and** its
  bus subscription. Erasing the map entry while the subscription survives
  strands the listener permanently: the listener holds a `shared_ptr` to
  the record, so the erase frees nothing, `shutdown()` can no longer reach
  it, and channel GC never reaps the channel because it requires
  `listeners.empty()`. `torn_down` (set once, never cleared) excludes the
  record from every *ordinary* sweep claim - but an incomplete teardown
  IS retried, from a later sweep tick, up to `Config::teardown_retry_max`
  times via the record's own `teardown_retry_claimable` flag (#2513);
  `shutdown()` remains the reclaimer of last resort, for a record whose
  retry budget is exhausted or that shutdown races before a retry pass
  gets to it. A step that cannot complete must leave the record reachable
  by a later retry (or, failing that, `shutdown()`) and say so, rather
  than erase around a live listener (#2487).
- **`f` runs under `ch->mu` and must never call back into the bus** (a bus
  call taking `map_mu_` would invert the `map_mu_` → `ch->mu` order above)
  and must be erase-only-on-claim: every *defer* keeps the listener, so a
  deferred terminal channel is never listener-less and never GC-eligible
  out from under the record. The full contract lives on the method in
  `execution_event_bus.hpp`.

### Client-side bootstrap is data-attribute-driven

The list-row markup carries `data-execution-id` and
`data-execution-status`; the drawer's KPI strip carries
`id="exec-kpi-{id}"`; per-agent table rows carry
`id="per-agent-row-{exec_id}-{agent_id}"`; per-agent status badges carry
`.per-agent-status` and `.per-agent-exit-code` classes. **Every PR that
touches drawer markup MUST keep these stamps stable** — they are the
client SSE listener's binding contract. Renaming any of them is a silent
regression: the listener falls back to no-op and the drawer freezes
mid-execution with no error.

The Executions page (`/executions`, `yuzu-operate.js`) is a second client of the same
stamps. `GET /fragments/executions/{id}/detail?view=page` returns `<div data-slot="selected">`
followed by `<div data-slot="devices">` (the Device results panel, rendered by
`render_exec_devices`), keeps every stamp above, and caps the per-device table at 500 rows
and the collapsed responses list at 50; the drawer's default view is unchanged and uncapped.

### Audit policy

`execution.live_subscribe` audits every successful subscribe, with no per-session-per-execution
dedup (tracked as #700), so an SSE auto-reconnect writes another row; a not-found subscribe is
audited as `denied`.
The forensic-grade audit on read remains on
`/fragments/executions/{id}/detail`'s `execution.detail.view`.

### Hard predecessor for PR 3

PR 2.5 (#670) replaced the 16-arg `WorkflowRoutes::register_routes` with a
`WorkflowRoutes::Deps` struct. **Do not regress that signature** — adding
new dependencies to the workflow routes goes through the struct, not new
positional arguments.

### Second consumer (sprint W5.1, 2026-05-18)

`GET /api/v1/events?execution_id=<id>` is the agentic-first sibling of
`GET /sse/executions/{id}` — both subscribe to the same per-execution
channel from the same `ExecutionEventBus`. The dashboard route emits raw
`ev.data` (the browser already knows the channel from the URL path); the
agentic route wraps every event in
`{execution_id, event_id, timestamp_ms, type, payload}` so a worker
subscribed to one channel can still discriminate events without out-of-
band context.

**Three consumers, one bus, one set of publisher invariants** - the
publisher list above (`update_agent_status` / `refresh_counts` /
`mark_cancelled` / `reap_stuck_running_executions` → `agent-transition` /
`execution-progress` / `execution-completed`) is the single taxonomy every
consumer reads. The three live consumers are (1) the dashboard SSE route
(`execution.live_subscribe`), (2) the agentic route
(`api.v1.events.subscribe`, `GET /api/v1/events`), and (3) the **MCP
progress bridge** (track 2f, `McpStreamBridge`), a *consumer-side
projection only*: it maps the same bus events onto an MCP session as
`notifications/progress` + a final JSON-RPC response, adds **no bus event
type** and renames no step, and it applies the same confined projection as
the other two (see "Bridge as a projected consumer (#7817)" below). Which
wire carries those frames is a per-request
client choice and changes nothing here — the session's `GET` stream (PR 3a)
or the `tools/call` POST response held open as SSE (PR 3b) — because both
read the same subscription off the same bus. The bridge subscribes via
`ExecutionEventBus::subscribe_and_replay` (atomic install-then-replay,
closing the `replay_since`+`subscribe` race the two older siblings still
carry - tracked for migration in #2410). A new event type must be added
on the bus side first; every consumer picks it up transparently. **Do not
add a consumer-specific event type** - that would split the taxonomy and
break the A3 invariant that a single deterministic step name appears on
every channel.

The agentic route's audit verb is `api.v1.events.subscribe` (separate
from `execution.live_subscribe` so SIEM filters can distinguish browser
vs agentic consumers). Same no-dedup deferral applies (#700 Deferred-5).
The A3 envelope shape and the A4 error envelope live in
`server/core/src/rest_a4_envelope.hpp` as testable contracts — future
discovery / MCP surfaces consuming the same bus reuse the helpers there
rather than re-implementing the envelope.

**Hardening invariants (sprint W5.1 R1):** the agentic handler exposes
ring-buffer loss and per-connection backpressure to the client rather
than letting them go silent.

- **Replay-gap signal.** If the request carries a valid cursor above 0 (a malformed
  `Last-Event-ID` makes it live-only) and the bus's ring buffer, which is not empty, has
  already evicted events NEWER than that cursor (its oldest buffered id is above
  `since_id + 1`), the handler emits a synthetic
  `replay-gap` envelope as the first frame
  (`{execution_id, type:"replay-gap", missing_from, missing_to}`) so the
  worker knows state may be inconsistent rather than silently observing
  an `event_id` jump. Counted in
  `yuzu_server_sse_api_replay_gap_total`. The dashboard sibling does
  NOT emit this — adding it there is a follow-up.
- **Per-connection queue cap.** `SseSinkState::queue` is bounded at
  `kPerConnectionQueueCapDefault=500` events and `kPerConnectionQueueBytesDefault`
  (8 MiB) (event_bus.hpp) with drop-oldest semantics. Drops accumulate in `SseSinkState::dropped_total` and the
  content provider emits one `events-dropped` envelope per batch on the
  next wake, then resets the counter. The dashboard sibling (`/sse/executions/{id}`)
  and the legacy `/events` stream enforce the same bounds and write the same frame
  (the legacy one without the `execution_id` field). All three count the discarded
  frames on `yuzu_server_sse_stream_frames_dropped_total{surface}` (#7815);
  `/api/v1/events` also keeps its older
  `yuzu_server_sse_api_queue_overflow_total{route="events"}`.
- **Restart loss.** The bus is in-process and in-memory. On server
  restart the buffer is empty; clients that reconnect with
  `Last-Event-ID` after a restart will not receive events that occurred
  before the restart regardless of the `since` value. Agentic workers
  should fall back to `GET /api/v1/executions/<id>` for terminal state
  recovery. This is the same characteristic the dashboard drawer
  already lives with; it is documented here for agentic-client authors
  who write reconnect logic against the executions ladder rather than
  the dashboard's bootstrap path.
- **Cross-replica live delivery (HA WS-2a-2).** Each server replica runs
  a ~2s poll (`ExecutionTracker::poll_event_outbox_once`) that drains the
  durable `event_outbox` for events which originated on OTHER replicas
  and re-publishes them onto the local in-memory bus, so a subscriber
  sees live progress driven from any replica. The poll cursors on a
  Postgres commit-settle horizon (`w_xid < pg_snapshot_xmin(...)`) — its
  live forward delivery is at-least-once, skips no settled row except as
  listed below, and skips this replica's own already-published rows. Its horizon is initialized at
  ExecutionTracker CONSTRUCTION (before SSE admission), so events that
  commit during the boot→first-poll window are delivered, not ceded. A
  long-running transaction anywhere on the substrate pins the horizon and
  DELAYS cross-replica delivery until it commits (a delay past the 24 h
  outbox retention loses the reaped rows).
  On a single replica the only rows written by another process are an earlier
  server process's. One more exception: if the boot cursor read failed, the
  first pass only sets the cursor, and rows that settled before it are skipped.
- **Own events after a failed COMMIT report (#3844).** A COMMIT can land while
  the writer is told it failed (a lost acknowledgement), and skip-own would
  then hide the rows for good. Every appending transaction runs through
  `with_outbox_txn`, which remembers the transaction id in that case. Once the
  id has settled the poll publishes, from the rows stored under it:
  - the **`execution-completed`** row, with every run count removed from it. A
    finished run's status does not change, but a device answer after the finish
    can move the counts, and a count sent late could arrive after a newer one.
    The terminal-flagged `execution-progress` row of the same commit carries the
    counts, so it is not sent. A subscriber reads the run for them; the MCP
    stream bridge's final result on this path has no `agents_success` or
    `agents_failure`.
  - a device's OWN final **`agent-transition`**, only while `agent_exec_status`
    still stores that status, exit code, completion time, plugin result status
    and error text (or the reduced form of the stored text), and the run is
    unfinished. A delivery failure the server or gateway made up is never sent
    late, because the device's answer may replace it; a device's own final
    result is never replaced. After a finish it is not sent: a non-terminal
    publish would recreate a collected bus channel that nothing collects. A
    subscriber learns of the finish from the finish event and should read the
    run, as the dashboard's Instructions drawer does 500 ms after
    `execution-completed`, or when connecting or reconnecting to its stream is refused.
  Nothing else is re-sent (progress and `running` updates): this publish is
  late and a subscriber applies what arrives last. The device result is checked
  just before the publish, so the run can finish in between and the result then
  arrives after the completion. Each poll pass runs this late send FIRST (not on the
  pass that only sets the cursor), on a pool connection of its own: it reads everything on
  that connection, releases it, and only then publishes; the pass takes its own connection
  for the window read afterwards. If the late send cannot get a connection or its read fails, it publishes
  nothing and the ids stay remembered for the next pass; it does not hold back the window
  read, which is still delivered, and the pass then returns the failure (counted in
  `yuzu_exec_outbox_store_degrade_total`). The memory is per process and bounded (1024 ids, oldest forgotten
  with an error log), so a restart forgets it, and rows past the 24 h retention
  are forgotten without a message.
- **Failover and restore (#3844).** If the database's xmin is below the cursor (a
  lossy promotion or a restore), the cursor moves down to it
  (`yuzu_exec_outbox_poll_horizon_rewind_total`) and the poll does not go back
  for earlier rows: delivering rows a second time would put older state after
  newer. **This guarantee holds only while every replica uses the same database
  server; failover to a standby is not covered yet**
  ([#9106](https://github.com/DevNullLtd/Yuzu/issues/9106)). After a restore into
  a new database server, a logical copy of the rows, or polls moving between two
  histories, rows at or above the cursor can still be delivered, again or late.
  Not delivered: other server processes' rows below the moved cursor, rows under
  reused transaction ids that lie below a cursor xmin has already passed by the
  next pass (the §3 residuals of ADR-2002), and rows the failover itself
  destroyed (their paired state writes are destroyed with them). Recovering the
  first two is left to the durable replay, which is not built. Stop every server
  before any restore.
- **The live bus `id` is the per-channel counter, not the durable id
  (HA WS-2a-2 Option A).** The durable global `event_outbox.event_id`
  (a fleet-wide Postgres IDENTITY) is kept in the outbox — it drives the
  poll's settle-horizon cursor and the later durable failover replay — but
  it is deliberately NOT used as the live SSE `id`. Assigning it at INSERT
  and publishing post-commit would let two concurrent same-execution
  transitions invert id-vs-publish order and strand a committed event from
  a cursor-based (`ev.id > since_id`) subscriber on a SINGLE replica. So
  the bus id stays the per-channel counter assigned in publish order under
  the channel mutex (buffer order == id order, reconnect-safe), and the
  cross-replica poll re-publishes foreign events through the same path
  (they too get a monotonic local counter id).
- **Reconnect across replicas is NOT yet loss-free (WS-2a-2 slice
  boundary).** Single-replica reconnect is safe (ring order == id order).
  But a subscriber that fails over to a DIFFERENT replica holds a
  `Last-Event-ID` that is that replica's LOCAL counter — meaningless on
  the new one. Loss-free cross-replica reconnect needs the durable outbox
  replay, served by `execution_id ORDER BY event_id`, with the durable
  `event_id` becoming the cross-replica cursor. That is the WS-2a-2 follow-up slice
  and a precondition for enabling a second replica (ADR-2002 "no committed
  event lost across failover"). A bare `event_id` resume is not enough for it
  (see the ID-ordering contract below). Until it ships, cross-replica failover
  reconnect is not covered.

### SSE stream revalidation and lifetime (#7815, #3788)

**This section is the one place the bound is stated.** Every other document cites it and does not
restate the numbers.

It covers the three held-open execution streams: `GET /api/v1/events`, the dashboard's
`GET /sse/executions/{id}` and the legacy `GET /events`. The MCP streams revalidate on their own pump
(see `docs/mcp-server.md`) and are not changed by it.

**The rule.** A stream lives only while a fresh request carrying the same credential would be admitted
as the same principal with the same fleet-read scope. Any difference closes it. The check is the
existing `require_fleet_read` gate run unchanged, so a future change to what that gate admits changes
what keeps a stream open; nothing here copies its logic. The owning account of a human API token is
not checked, because a fresh request with that token is not checked against it either. The exception
is a service-scoped token: the gate requires its creating account to be active.

**One credential per attach.** A request can carry a session cookie and an API token at once, and the
server takes the first that still works. A stream uses one of them: the session its fleet-read gate
admitted serves ownership, the stream lease, the route's own audit rows and the recheck. Every other
lookup on the attach path, the legacy route's second gate included, must answer with the same
credential (user, credential kind, token, MCP tier, service scope and principal kind), or the attach is
refused (`401` or `503`) before the lease and the bus subscription. This is the attach's case of the
rule every request follows, "One credential per request" in `docs/auth-architecture.md`. A recheck answered by another credential,
the same user's included, closes the stream as `credential_revoked`. If a session cookie on the request
could not be read, such an answer is unknown instead: it confirms nothing and the stream rides the
outage grace. A gate's own refusal row names the
request's first actor.

**One exception to "any difference closes it".** With RBAC enforcement off, a replica whose cached view
of that setting is older than its 5 s refresh bound has the gate skip its legacy-open arm, so a caller
with no grant would read as refused or narrowed although nothing changed. A recheck therefore samples
the view before and after the gate. If either sample is stale, a `Forbidden` is treated as unreadable, a
narrowed admit equal to the attach-time scope confirms the stream, and a narrowed admit that differs is
not acted on and rides the outage grace below. The stream keeps its attach-time scope and never widens.
An unfiltered admit is taken as it is, and an invariant violation still closes at once. The cost: neither
a real `Forbidden` nor a real change of scope given in that state is acted on until the view recovers or
the grace runs out, about 40 s from the last good RBAC refresh.

**Known limit.** A view that goes stale and recovers again inside one gate call is not seen.

**Fixed constants, no server flag.**

| Constant | Value | Meaning |
|---|---|---|
| Recheck tick | 10 s, plus a per-tick jitter of up to 2 s | How long after one recheck returns the next one is due. The first check is jittered too. |
| Outage grace | 30 s, plus a per-stream jitter of up to 5 s | How long a stream survives when a recheck cannot be completed (the auth, RBAC, management-group or tag store cannot answer), measured from the last authoritative confirmation, which is dated no later than when that recheck was asked. |
| Maximum lifetime | 30 min, less a per-stream jitter of up to 3 min | Every stream ends between 27 and 30 minutes of age, whether or not anything changed. |

**What closes a stream, and the reason it reports.** The reason is a closed set and is the same on the
wire, in the audit row and on the counter. The event name of the final frame follows from the reason
(see the close protocol below).

| Reason | Cause |
|---|---|
| `credential_revoked` | The token is revoked, expired or rebound; the cookie session is signed out, wiped, past its absolute expiry or past its idle window; the account was deactivated or deleted; an engine principal was disabled or deleted. A service-scoped token whose creating account is deactivated or deleted through SCIM or the dashboard has its tokens revoked, so it closes here; if the account is inactive while the token is still live it closes as `authority_changed`. |
| `authority_changed` | The gate's answer or its scope differs from the one the stream attached with: a service-scoped token's creating account inactive while the token is still live (`cause=forbidden`), a grant removed, a group membership change, an agent retagged out of a service scope, JIT elevation lapsed or revoked, RBAC enforcement switched in a way that changes the gate's answer (a caller whose answer stays the same stays connected), or the scope **grew**. Growth closes too, so the reconnect replays under the new scope rather than a stream mixing two. The scope of a confined caller is a set of agent ids, so ordinary fleet activity that changes it (enrolment, removal, retag, a dynamic group refresh) closes the stream the same way. An invariant violation, or a gate answer the watch cannot interpret, also closes as `authority_changed` (`cause=invariant`). |
| `auth_unavailable` | A recheck could not be completed for longer than the outage grace: a store could not answer, or the stale RBAC view above. A failed re-read of an idle-looking cookie session counts here, not as a revocation. During the grace the stream keeps its attach-time scope and never widens. Nothing was found wrong with the caller, so the final frame is `stream-renew`. |
| `lifetime_expired` | The stream reached the maximum lifetime. Nothing about the caller changed, so the final frame is `stream-renew`. |

A definitive refusal closes on that tick, except a `Forbidden` read while the RBAC view is stale (the
exception above). An invariant violation or an unknown verdict from the gate
closes at once. `GET /events` stays open only if the credential is valid, the session is not
service-scoped and the gate admits with no scope for both `Response:Read` and `Execution:Read`.
Multi-factor proof age is not an input to `require_fleet_read`, so a stream does not close when a
proof ages out.

**The bound, per credential type.** A close happens within the recheck tick, plus the provider's
wake (at most 3 s), plus the staleness of the credential read itself. A recheck that falls due while a
batch is being written stops the writing after the current frame, and the rest goes out on a later pass
if the stream continues; a single write blocked on a stalled reader can still delay the check.

| Credential | Staleness of the read | Typical total |
|---|---|---|
| API token or engine token | none: one authoritative read, which sees a revoke committed on any replica | about 10 to 15 s |
| Cookie session | the durable session generation is polled at most once per second; a session served from the cache more than 5 s after the last successful poll is not counted as confirmed | about 10 to 15 s; while the poll fails, the outage bound below |
| A change to a grant, group or tag | the RBAC and management-group stores' own generation refresh, on top of the tick | about 10 to 15 s plus that refresh |

A stream lives on the replica that accepted it and rechecks against the shared store, so a change
committed on another replica is seen by the same bound. The bound is for a reachable store; an
unreadable one is covered by the outage grace above, then the close. That includes a cookie session
whose store read fails: the stream recheck counts it as unreadable, not as revoked. The MCP stream pump
and the workflow step boundary share the credential walk and still treat it as revoked. A cookie
session this server was told to end, or has read as ended, gets no grace and closes at the next
recheck (see "Open streams" in `docs/auth-architecture.md`).

**The bound when a store cannot answer.** The grace deadline is judged on every pass of the stream, not
only on a recheck, so the close (`auth_unavailable`) lands about 30 to 35 s after the last authoritative
confirmation. Two things move that figure:

- A cookie session, elevated or not, answered from the session cache after more than 5 s without a
  successful generation poll is not a confirmation. A definitive refusal or a changed scope still
  closes the stream at once; otherwise it rides the grace, measured from that last poll, so the cached
  session does not add to the bound. This costs no database read and does not change ordinary
  requests, which the cache may still serve for up to 30 s, or the MCP and workflow rechecks.
- The grace runs from the last confirmation, dated from when that recheck was asked (not when it
  returned), and not from the first failed read. If a pass or a recheck was
  itself held up for longer than the grace, the first unreadable answer closes the stream at once, with
  no further grace.

**Limit: a database that stops answering without closing the connection.** The recheck runs on the
stream's own worker, so nothing judges the grace while it is parked. A query already sent to a frozen
database has no client-side deadline that this feature controls, so the recheck, and with it the stream,
can stay open and silent well past the grace. A live run against a paused Postgres saw streams do so for
about 150 seconds and then resume. No metric or alert reports a parked recheck (queue drops during one
are counted only when the stream's next pass runs). A server shutdown does not interrupt a parked recheck or a parked
close-row write either: if one outlasts the 15 s listener bound, the process force-exits and skips the
rest of its teardown. A recheck that asks two permissions (the legacy `/events`) does not start the
second one once the server is stopping; it reads as Degraded. A definitive answer already read, such as a
revoked credential, a refusal or a changed scope, can still close the stream with its frame and audit
row.

A recheck of a cookie session does **not** slide its idle window: the session read used for rechecks
adjudicates expiry exactly as a request does and skips only the activity update. Opening or
reconnecting an event stream does not slide it either, and nor does a request the page makes by itself
(see `server/core/src/request_activity.hpp`). With `--session-inactivity-secs` set, an unattended page
idles out and its stream closes as `credential_revoked`.

**Why a lifetime at all.** The server does not end these streams when the execution completes: the
provider returns only when the subscription is closed, the server is shutting down or a write fails.
A client that stays connected after `execution-completed` would otherwise hold an HTTP worker and a
stream lease indefinitely. The cap bounds that. Ending a stream shortly after `execution-completed`
is not part of this change.

**The close protocol.** On a close decision the provider writes one final frame, ends the body and lets
the existing releaser return the lease and the bus subscription. What happens to the frames it still
held depends on the reason:

- `credential_revoked`, `authority_changed` and `auth_unavailable`: none of them is written, including a
  pending `replay-gap` or `events-dropped` marker.
- `lifetime_expired`: nothing was found wrong with the caller, so on all three routes the pending frames
  are written before `stream-renew`, for as long as no recheck or grace deadline falls due. On
  `GET /api/v1/events` and `/sse/executions/{id}` a remainder cut off that way is dropped with no marker;
  it is still in the ring, so a reconnect replays it unless the execution has finished, when the
  reconnect gets `410`. On the legacy `/events` the remainder is counted in a last `events-dropped` frame
  whose `reason` is `stream renewed before these events were written`.

On the two execution routes an unwritten frame stays in that replica's ring (about 1000 events), so an
authorised reconnect to the same replica can replay it; event ids are per replica. The legacy `/events`
bus has no ring and sends no `id:` lines: an unwritten frame is gone, anything published between a close
and the reconnect is not delivered, and nothing marks that gap. Command results remain readable through
the response routes.

- The final frame is `event: stream-closed` for `credential_revoked` and `authority_changed`, and
  `event: stream-renew` for `auth_unavailable` and `lifetime_expired`, with **no `id:` line** either way,
  so the client's `Last-Event-ID` does not advance, and an SSE `retry:` line. `close_event_name`
  (`stream_authority_api.cpp`) is the one place that picks the name. The frame is built by the route,
  never published on the bus and never passed through `classify_execution_event_for_scope`. Its data is
  `{"type":"<the event name>","reason":"<closed set>","retry_after_ms":<n>,"correlation_id":"<id>"}`,
  plus `execution_id` on `GET /api/v1/events`. `retry_after_ms` is jittered per stream (default range
  1000 to 5000 ms) and is the delay the server wants before a reconnect. The two event names are the same
  on all three surfaces, so there is still one taxonomy. `stream-closed` says access was found to be gone
  or different, so a client that stops on it (the htmx client of the legacy stream stops on the event
  named by `sse-close` and nothing else) is stopped only then. Neither an unconfirmed authority nor the
  lifetime cap says that.
- The body ends with a clean chunked terminator and the response carries `Connection: close`, so the
  socket closes at once and a client can tell a deliberate close from a network drop. Measured on
  cpp-httplib 0.59.0: without `Connection: close` the terminator is sent but the socket stays in
  keep-alive, which holds a worker that no lease counts; returning without the terminator is a truncated
  body.
- Reconnect: `EventSource` reconnects by itself after the `retry:` delay the frame carries, 1 to 5 s (the
  EventSource specification's reconnection time; the earlier measurement of about 3 s was made with a
  spec implementation before the frame carried a `retry:` line, and this timing was not measured in a
  browser), and sends `Last-Event-ID` where the route numbers its events. The reconnect is a fresh
  request through the full attach path: `401` after a revoke, `403` or `404` after an authority loss,
  `410` if the execution is terminal, otherwise a replay from the in-memory ring projected under the
  **new** scope (`GET /api/v1/events` adds `replay-gap` if the ring has moved on). The durable
  `event_outbox` is not read by these handlers.
- What a refused reconnect means depends on the frame before it. After `stream-closed`, a `401`, `403`,
  `404` or `410` means stop. After `stream-renew`, a refusal, `401` and `403` included, is retryable with
  backoff, because a store outage refuses a valid credential too; `404` or `410` means the execution is
  not visible or has finished.
- **The dashboard's own clients.** The executions drawer and the Executions page (`yuzu-operate.js`) act
  on the `reason` of a `stream-closed` frame. For `credential_revoked`, and for a reason they cannot
  read, they stop and re-read the run once. For `authority_changed` they read the run detail and reattach
  if it is still admitted and unfinished: the first time after about 1 s, doubling up to 5 minutes while
  streams keep being closed within a minute of opening. If a reconnect is refused and the stream had been
  open, they retry from 1 s doubling to 60 s. Each wait is shortened by up to a quarter. On either path a
  finished run, a `403` or a `404` stops them; a sign-in redirect, a `401`, a server error or no answer
  retries. After 30 tries with no successful open a watch ends, and the Executions page
  and the drawer show "Live updates unavailable.". A session that has really expired looks the same as an
  outage, so the Executions page shows "Reconnecting" until then. Each read that reaches the server writes
  an `execution.detail.view` row; it counts as session activity only when operator input caused it. A stream that never opened is not retried.
- The legacy `/events` markup carries `sse-close="stream-closed"` (the dashboard console, the groups page
  and the Settings pending-agents section), so it stops on that frame, whatever its reason, and otherwise
  reconnects, with the htmx extension's own backoff if refused. When it stops on that frame the shell's
  activity script also asks `/api/me`, marked automatic so it does not slide the window: a `401` sends
  the page to sign-in, any other answer leaves it where it is, and the stream stays stopped (the
  console, below, is the exception). On the dashboard console's element
  `sse-connect` must stay the last attribute: its 10 s heartbeat watchdog removes and re-adds it, and any
  other order makes htmx open a second stream. The console is also the exception to stopping: the
  watchdog re-attaches, and the refused connection carries no frame to stop on. A live browser run saw it
  keep retrying, refused with `403` and backing off to about once a minute, after a grant was removed
  while the session stayed valid (each refused attach writes a denial row); after a session revoke the
  page left for the sign-in page.
- **Dropped frames on those pages.** On `events-dropped` the dashboard console shows "Live updates were
  missed" and re-reads the agent list about a second later. It re-reads the current results page once
  output has been quiet for 2 s, or after 15 s if output never pauses and then again when it does; that
  forced read may duplicate or miss rows. Rows are re-read only while the tab's own Send is within the
  last 5 minutes, and not after Clear. Command status and timing are not re-read, so the notice stays
  until the next Send or Clear. The groups page and the Settings section re-read the pending-agent queue.
- The client behaviour above was checked with node tests and, against a stub server, in headless Chrome
  (per the commits that made it), not against a real server.

**Evidence.** Only a server-initiated close for `credential_revoked`, `authority_changed` or
`auth_unavailable` writes an audit row (the last one too, although its frame is `stream-renew`), one verb
per surface (`api.v1.events.close`, `execution.live_close`, `events.stream.close`), under the principal,
role and class the stream attached with, because the credential may no longer resolve. The row's `result`
is `success`; `target_type` is `Execution` and `target_id` the raw execution id on the two execution
routes, and both are empty on the legacy `/events` (it is fleet-wide); `detail` is
`reason=<reason> cause=<cause> cid=<correlation id> role_as_of=attach`, where `cause` is one of
`credential_revoked`, `scope_shrunk`, `scope_grew`, `forbidden`, `degraded_grace_expired`, `invariant`.
`lifetime_expired` and a client disconnect are counted and not audited, to keep the volume down;
`execution.live_subscribe` and `api.v1.events.subscribe` already write a row per reconnect (#9086, #700); the
legacy `/events` writes no subscribe row.
The gate's own audit rows are suppressed during a recheck, so a degraded store does not write one row per
stream per tick. The close row stands in for them only when it is written (next paragraph).

**The close row is best-effort.** It is attempted once, with no retry queue, and it goes to the same
PostgreSQL the auth stores use, so an `auth_unavailable` close caused by a database outage will usually
lose it. A failed write does not hold the stream open. What remains then is the server log (the
`sse stream closed by the server` line with surface, reason, cause and correlation id; a
`close audit row not saved` warning; and, when the audit store refused the write,
`audit_log_for_principal: AuditStore::log failed` with the action, principal and target id),
`yuzu_server_sse_stream_close_audit_failed_total{surface}`, and
`yuzu_server_audit_emit_failed_total`, which the shipped `YuzuAuditPersistFailures` alert watches.

The counter is `yuzu_server_sse_stream_closes_total{surface,reason}`: `surface` is `api_events`,
`dashboard_exec` or `legacy_events`, and `reason` is the four wire reasons plus `client_disconnect`, which
exists on the counter only (never on the wire, never audited). It counts each close the server decides,
before the frame is written, and each client departure that a failed write notices; a departure that is
not noticed, and a stream ended by server shutdown, are not counted. Only `reason="auth_unavailable"` has an alert, `YuzuSseStreamAuthUnavailable` (any increase within 10 minutes, held for 5); the other reasons have none. The
design of the row suppression and of the session injection behind it is recorded in
`docs/security-reviews/sse-stream-revalidation-injection-2026-12.md`.

**Standing invariants.**

- Every delivered frame still passes `classify_execution_event_for_scope` in the route block; the
  listener's scope is captured by value and never mutated. A change of scope closes the stream, it does
  not swap the scope.
- The recheck runs on the stream's own worker with no sink mutex held, after the queue has been
  swapped out; nothing in it may throw out of the provider (an exception is an indeterminate answer).
  Publishers on the same execution are not blocked while a recheck is parked.
- A stream leases from the one `StreamBudget`; no parallel counter. No new thread is created.
- An unwired recheck seam answers `503` at attach on all three routes, never a stream with no recheck.
- A new execution stream surface uses the same watch and the same close frame, and needs its own
  tripwire like any new bus consumer.

## Catastrophic invariants (routed-concern detail)

These are the clauses `.claude/routed-concerns.md` routes here (#1634, PR #3793 review).

**(a) Admission grants VISIBILITY, never a redaction bypass.** Dispatcher/owner admission on a
management-group-confined execution read grants visibility only — it never bypasses the confined-
projection redaction (`scope_expression`, `parameter_values`, counts) applied to every OTHER confined
caller. A new admission path — dispatcher ownership, a future service-token carve-out — that skips
this redaction reopens the exact class of leak found in PR #3793's review, where the dashboard
`/fragments/executions/{id}/detail` sidebar rendered `scope_expression`/`parameter_values`
unconditionally with no `gate.scope` check at all.

**(b) Every bus consumer sanitizes.** Every `ExecutionEventBus` consumer reachable by a confinable
principal — REST `/api/v1/events`, the dashboard `/sse/executions/{id}`, and any future consumer —
MUST route every event through `execution_event_scope.hpp`'s
`classify_execution_event_for_scope` / `sanitize_execution_event_for_scope`. A consumer that reads
the bus directly without this call leaks agent-transition and progress events to an out-of-scope
subscriber. The MCP stream bridge (`McpStreamBridge`) is the third consumer and follows the same rule
(see "Bridge as a projected consumer (#7817)" below).

The REST and dashboard call sites are pinned by source-tripwire tests
(`tests/unit/server/test_response_execution_scope_authz.cpp`) that fail if either call is deleted; the
bridge is pinned by `tests/test_execution_owner_key_tripwire.py` CHECK 9 (the
classifier call and its `kDrop` return inside the listener, both sanitize
sites, the normalised scope store in `reserve()`, the handler's derivation
arms, and the frozen set of files that hold the bridge).
**A NEW bus consumer needs its own tripwire** — never an assumption that the existing ones cover it.

**Limit (b): withheld-event counts are inferable.** Bus ids are per-execution counters (one per event, for all agents) sent raw, so a confined subscriber can infer how many events were withheld from gaps in the ids, the sanitized terminal frame's id and the replay-gap `missing_to`; no content or attribution leaks. A dense per-connection id would break `Last-Event-ID` resume; an opaque resumable cursor is tracked as #7816.

**Bridge as a projected consumer (#7817).** `McpStreamBridge` relays `execution-progress` counts and the terminal event to the session that armed it, and it applies the same projection as the REST and dashboard consumers: its listener calls `classify_execution_event_for_scope` against the DISPATCHING session's fleet-read scope. `execute_instruction` derives that scope from the `Execution:Read` gate (`fleet_read_fn_`, the gate `get_execution_status` uses), hands it to `McpStreamBridge::reserve`, and the record keeps whether it was confined, immutable, like the listener it feeds. One bus and one taxonomy: no bridge-specific event type or format was added. The cases:

- **Unrestricted** (the gate admits with no scope): nothing changes. The frames are byte-identical to what the bridge emitted before the rule; a unit test pins the exact strings.
- **Confined** (an engaged scope): `execution-progress` is dropped before it is latched, so the session receives no progress notification; the terminal is latched as `sanitize_execution_event_for_scope(ev)`, so the final result carries the real `status` (a cancelled or failed execution is not reported as a success) and neither `agents_success` nor `agents_failure`. An absent count is omitted, never shown as 0. The pressure visitor's buffered terminal (a terminal-flagged `execution-progress`, which carries the counts) is sanitized the same way; one with no string `status` latches `unknown`, the default an unrestricted record's final gets.
- **Unresolved** (the gate refuses, is unwired or throws): the handler passes `deny_all()`, which is confined, never `nullopt`. An unwired gate or a throw also writes a server error log line; no metric counts it. The record keeps only engaged-or-not (`deny_all()` or `nullopt`), never the caller's agent ids.
- **A terminal payload with no string `status` is not a real case, and the two paths differ on it.** The pressure visitor's buffered terminal latches `status:"unknown"` (the default an unrestricted record's final gets), while the listener path, like REST and SSE, uses the shared sanitizer's fixed `completed`. Neither is reachable in practice because every terminal publisher stamps `status`: `refresh_counts` on both its terminal-flagged `execution-progress` and its `execution-completed` (`execution_tracker.cpp` lines 1651 and 1656), `mark_cancelled` (line 1769, `cancelled`) and the stuck-execution reaper (line 3390, `cancelled`).
- `agent-transition` is not latched or emitted by the bridge in either mode (the listener returns before it), so the classifier's per-agent verdict has nothing to decide there.

This closes the case a principal holding global `Execution:Execute` but only scoped `Execution:Read` exposed: its own fleet-wide dispatch used to report fleet-wide counts on the bridge that the REST events route withheld. A service-scoped session is unchanged: `Execution:Execute` is not on the empty `kServiceScopeGlobalSafe` table, so it never reaches `execute_instruction`. `agents_reached` in the dispatcher's own plain tool result is unchanged: it is the caller's own dispatch response, not a bus event.

## Per-target coverage and the response deadline (#2673)

`execution_target` (schema `execution_tracker`, migration v11) holds one row per **intended** agent of a run: what dispatch did with it (`disposition`: `contacted`, `offline`, `not_sent`, `quarantined`, `plugin_absent`, `os_kill_switched`, `concurrency_skipped`, `withheld`) and how it ended (`outcome`: empty, `success`, `failure`, `timeout`, `rejected`, the made-up gateway outcomes `not_delivered` and `undetermined`, or the sweep's own `timed_out` and `unknown`; coverage reports `undetermined` and `unknown` together as `unknown`). `contacted` means the send accepted the frame; for a gateway-routed agent that is a queue, not a delivery. Duplicate ids are sent once and recorded once. Rows are never pruned.

**Who records.** `wire_and_dispatch_confined` (every dispatch through `ServerImpl::dispatch_confined`) and `push_sync_now_confined`, for dispatches that carry an execution id. Software sync also records the selected devices it did not ask: no session here as `offline`, too old as `withheld`; devices skipped as already fresh are not recorded. A correlation id with no `executions` row records nothing. `/api/command` and the legacy forwarder create no execution row and record nothing. A failed record write never fails the dispatch (`yuzu_exec_tracker_bookkeeping_failed_total{op="record_targets"}`).

**Rules, each load-bearing.** The product rules here (what counts as intended, `succeeded` meaning every intended device, the `expected` safety flag, the separate `not_delivered`/`unknown` results) were decided on 2026-11-27.

1. **Safety flags on the run.** `targets_state` is `''` (the run does not track targets), `expected` (a dispatch is meant to record them and none has yet) or `recorded` (a list was saved, even a partial one). `attempt_open` is true from just before a send (`mark_targets_expected`, **before anything is sent**) until that send's list is saved, or until the send returns normally having sent nothing and named nobody (`close_empty_attempt`; never after a throw, and only by the send whose own `mark_targets_expected` succeeded; a list saved by an unannounced send is marked incomplete). The announcement succeeds only if it changed a run that is still `running`, so a re-drive against a cancelled or finished run is unannounced, and for a run that tracks targets that attempt also sets `targets_incomplete` before anything is sent (a send that stops before saving its list is then still covered). `targets_incomplete` is **sticky**: a saved list was partial (`complete=false`, a device list narrowed by an unreadable presence directory, judged from the same read that listed the devices), or a later send started while an earlier one was still unsaved. A run can finish `succeeded` only if it is untracked, or recorded with neither flag. Creators of tracked runs set `expected` at creation.
2. **The first final result stands.** A terminal `agent_exec_status` row is not replaced by a later frame, and a target row changes only while its `outcome` is empty. The one exception is a failure the server or gateway made up (recognised on the gateway ingest path only, `gateway_delivery_failure.hpp`, stored in `agent_exec_status.server_outcome`): `not_delivered` when the command certainly never reached the device (gateway `not_connected`; `gateway_forward_spawn_failed`, `gateway_unauthenticated`, `gateway_unknown_cluster`, `gateway_unreachable`, `gateway_forward_shutdown`, `gateway_forward_cancelled`, `gateway_forward_expired`, `gateway_command_too_large`), `undetermined` when it may have (gateway `agent_disconnected`, `duplicate_command_id`; `gateway_agent_mismatch`, `gateway_forward_failed`, `gateway_unavailable`, `gateway_no_response`). Both give way to the device's own later final; a sweep `timed_out` or `unknown` does not (the answer counts as `late`). A different later device final is counted (`yuzu_exec_tracker_conflicting_final_total`). `agents_responded` on the run row includes both made-up outcomes and neither sweep outcome.
3. **A run counted from targets** (`targets_state = 'recorded'`, `deadline_at > 0` and at least `agents_targeted` targets `contacted`) finishes when `agents_targeted > 0` and no `contacted` target is open. It is `succeeded` only if no outcome is other than `success`, no intended agent was left uncontacted and neither flag is set; otherwise `completed`. Its aggregate counts come from `execution_target`, so an agent outside the intended set cannot move them, and `agents_failure` includes `not_delivered`, `undetermined`, `timed_out` and `unknown`.
4. **Lock, then count.** After settling stored replies, the recount locks the `executions` row (`SELECT ... FOR NO KEY UPDATE`, its own statement) and only then counts. Recounts of one run are therefore serialised, one at a time, each count reads everything committed before the lock was granted, and a record cannot commit between the target-based and the count-rule statements. Counting before the lock lets a stale count overwrite a newer one or decide the terminal state. **The per-reply recount is coalesced** (`recount_after_reply`): on one replica one recount per run is in flight; a reply that arrives meanwhile leaves its agent id and returns, and the runner counts again until nothing is left. After four further batches the runner is relieved by the next reply to arrive, which takes the pending agents with it (`recount_coalescer.hpp`), so no agent stream is held by another agent's traffic for more than five recounts. Every reply is still followed by a recount that started after its status committed, but its counts may not be visible yet when `update_agent_status` returns, and a burst publishes fewer progress events than replies.
5. **The count rule** applies to every other run: agent status rows, except that a target the sweep gave up on (`timed_out`, `unknown`) counts once, as not successful, whatever arrived later. It finishes when successes plus failures reach `agents_targeted`, and only an untracked run can finish `succeeded` by it. **Coverage reads `recorded`** only when rule 3's condition holds and neither `attempt_open` nor `targets_incomplete` is set; otherwise `unrecorded` with null counts, even if the run is counted from saved targets. A failed-only rerun counts the non-success targets of any saved list, and otherwise the unsuccessful agent rows including the sweep's outcomes.
6. **`record_dispatch_targets` never writes `agents_targeted`**, which remains the "dispatch is final" signal. A later call may raise a target to `contacted`, never lower it. The one other writer is the sweep's repair of a run whose count was never written (below). The first record of a **running** run zeroes counts taken from agent rows; a finished run's counts are left alone by the record itself.
7. **A reply can beat the target record.** `record_dispatch_targets` runs a settle pass (the public `refresh_counts`) **after its own commit**, settling open targets from `agent_exec_status` in a second transaction; the per-reply recount settles only the replying agent, and the sweep and the public `refresh_counts` check the whole run. Keep both halves: with the post-commit pass, a status committed before it is settled there and a later one is settled by its own recount; moving that pass inside the recording transaction opens a gap, and widening the per-reply pass to the whole run makes every reply cost time proportional to the open targets.
8. **Lock order is targets, then the `executions` row** (record, recount, sweep).

**The deadline sweep** (`sweep_response_deadlines`, about every 30 s) runs a short planning transaction (advisory lock, clock guard, candidate list), then **one transaction per run**, so a reply never waits on another run's rows and one failing run does not roll back the others. A pass handles up to 100 runs (plus the number remembered as failing), stops starting new ones after 10 s or on shutdown. Runs whose transaction failed on an earlier pass go last, least recently attempted first, until one succeeds (in memory, per process). Each run transaction takes the same advisory lock, settles stored replies first, then marks a contacted target `timed_out` (or `unknown`) once the run's deadline has passed **and** the target has been silent for the response window, recounts, and finishes the run if the rules allow. The window is the definition's `gather_ttl_seconds` (default 300; software sync adds `delay_max_s`), never below 660 s because agents send a `running` keepalive every 300 s. It does not extend a gateway forward, which ends at the gateway's time limit (300 s, or 60 s for a protective command) and records a still-running command as `undetermined` (`gateway_no_response`).

- **`unknown`** applies when the run's command correlation record could not be written (`correlation_lost`), the run was dispatched more than 24 h ago (the records are reaped), or a final status write failed on the sweeping replica (an in-memory note for at most 10,000 agents, kept until a recount on that replica finishes the run and lost on restart).
- **Repair and overdue finish.** A recorded run with `agents_targeted = 0`, no send outstanding, contacted targets and none open takes the count from its targets. A running run past its deadline with no contacted target open, still unfinished by the ordinary rules, is force-finished `completed` (`overdue_clause`): one window past the deadline if no send is outstanding and its saved list has a contacted target; otherwise only 24 h after dispatch and only if it reached somebody (`agents_targeted > 0` or an agent status row). A run that reached nobody is left to the stuck-execution reaper.
- A run with a pending outbox row is skipped. The sweep writes no `agent_exec_status` row and releases no concurrency claim. A late answer is stored on the agent row and counted as `late`; the run's result does not change.
- **A re-drive whose list was not saved.** The outbox delivery loop stores `targets_incomplete` (`mark_targets_incomplete`) before it marks such an occurrence sent; while that write fails the occurrence stays `pending`. It covers an attempt that could neither announce itself nor save its list, provided that write succeeds on the same attempt. **Known limit:** the failure is not remembered across re-drives. If the announcement, the list save and this write all fail on one attempt (or the process stops after a failed announcement, before the attempt's outcome is handled) and a later attempt saves cleanly, the run can read `succeeded` without devices that only the failed attempt reached (#8918).
- Each changed run gets one `execution.deadline_sweep` audit row after the pass returns. The rows are queued in memory (`sweep_audit_queue.hpp`): a failed write stops that check's writing and the rows are retried on later checks; after a failed write every waiting row is logged once; past 1,000 the oldest are dropped, counted and logged; rows still queued at shutdown are logged; a crash loses the queued rows. The sweep logs each run it changes as soon as the change commits (`execution_id`, counts, finish), so a lost audit row normally still has that line; a crash between the commit and the log write loses both. If only the commit acknowledgement is lost, neither is written for that change: the log has the `sweep not confirmed` warning naming the execution (#3844).

Clock guard, outage hold and caps: [clock-guarded-retention.md](clock-guarded-retention.md).

**Confined callers** receive coverage counted over their visible agents only, with `population` and `deadline_at` null; event payloads carry no coverage data. `overlay_server_outcomes` adds the sweep's `timed_out` and `unknown` targets to the confined counts of the REST list, detail and summary routes (legacy and v1), the dashboard, and MCP `list_executions`, `get_execution_status` and `summarize_working_set`. The v1 detail read and `get_execution_status` then take a recorded run's confined counts from coverage, with `agents_responded` including both made-up gateway outcomes. The `include=agents` rows and KPI (REST v1 and MCP, confined or not) apply the same overlay, so a given-up target is listed as `timed_out` or `unknown`; never-reached targets are not listed. The Instructions drawer applies it to its summary strip, device grid and table, confined or not: such a target counts as failed and shows no exit code or duration. If that read fails the drawer serves the stored rows under a notice that the figures may be incomplete. Its re-reads are issued from the run's row, so htmx runs them after the row's first load.

**The per-target list read** (`GET /api/v1/executions/{id}/targets` and MCP `get_execution_targets`, both over `ExecutionTracker::get_targets_checked`) is the one read that lists targets the dispatch never reached. It reads `execution_target` directly (keyset on `agent_id`, the primary key, no new index), so `offline`, `not_sent`, `withheld` and `quarantined` devices appear with no `agent_exec_status` row behind them. A device held back by containment is listed as `quarantined`, or `withheld` when the gate names no cause, never missing. The reader's scope argument is required and has no default: a confined caller's visible agent set is pushed into the SQL before `LIMIT` (an engaged but empty set matches nothing). Admission is `execution_targets_visible` in `execution_scope_rules.hpp`: the ordinary execution visibility rule, or an engaged scope that can see at least one target row of the run, so a confined caller is admitted to a run whose only visible device was never reached. A service-scoped session is never admitted by ownership (it takes `execution_owner_key`). The page carries the run's `targets_state` and `targets_incomplete` (read from the `executions` row in the same transaction); `population` is null for a confined caller. `population` is `connected_only` for a scope or broadcast dispatch, which lists only devices connected when it was resolved, so a device that was not connected is not in the list: compare with the device list, or dispatch by ids or group when absent devices must be seen. A failed read is counted under `method="get_targets"` on the read-degrade counter and answered `503` (a retryable error on MCP).

## HA WS-2a — durable event outbox (ADR-2002 §5)

The "Restart loss" characteristic above is what WS-2a closes. `ExecutionTracker`
gains a durable, append-only `event_outbox` table (migration v4) that shadows
every event `ExecutionEventBus` fans out in-memory. The bus stays the *local*
fan-out; the outbox is the durable, cross-replica feed. **2a-1 lands the outbox
and its atomic write only** (the in-memory bus still serves live SSE). The
consumer is the 2a-2 cursor poll described above ("Cross-replica live
delivery"); a LISTEN/NOTIFY hint is not built.

- **Atomic-write invariant (§5 invariant 1).** Each event is appended
  (`append_event_outbox`, `execution_tracker.cpp`) on the **caller's live
  transaction connection**, inside the same transaction (`with_outbox_txn`) as
  the state mutation that produced it — the `agent_exec_status` upsert
  (`upsert_agent_status_once`), the aggregate recompute / terminal transition
  (`refresh_counts_once`, and the #2673 deadline sweep), the cancel
  (`mark_cancelled`), and (#4982 Part B)
  the stuck-execution reap sweep's own atomic cancel UPDATE
  (`reap_stuck_running_executions`), which appends inline inside the SAME
  advisory-lock-held transaction rather than calling `mark_cancelled`. A
  failed append returns false, which rolls the whole transaction back, so the
  store can never hold state without its event or an event without its
  state. The append takes
  no lease of its own (nesting a pool acquire inside an open `with_txn` would
  deadlock). It is decoupled from `event_bus_`: the durable append happens
  regardless of whether a local SSE bus is attached; only the post-commit
  in-memory fan-out is bus-gated.
- **Durable monotonic ids.** `event_id` is a global `BIGINT` IDENTITY,
  replacing the per-process ring-buffer counter. `created_at` is authored from
  Postgres `now()` in-SQL so the retention cutoff and the row share one DB clock
  domain.
- **ID-ORDERING CONTRACT for future consumers.** An IDENTITY id is assigned at
  INSERT but the row is visible only at COMMIT, so a transaction holding a lower
  id can commit *after* one holding a higher id, and rolled-back appends/state
  writes leave permanent id gaps. A cross-execution forward poll (2a-2) **MUST
  NOT** use a bare `event_id > cursor ORDER BY event_id`, or it silently skips a
  slower-committing lower id forever. **A trailing `created_at` time-lookback is
  NOT a sufficient fix** and must not be specified as one: `created_at` is
  authored from `now()`, which in Postgres is TRANSACTION-START time, so it does
  not linearize COMMIT order — a late-starting transaction can commit a higher id
  before an early-starting transaction commits a lower one, and no finite time
  window closes that straddle. The two sound approaches (algorithm left to the
  2a-2 design) are: **(a)** an id-gap-pending advance — never step past a missing
  id until it is proven committed OR proven rolled back (aborted-txn gaps are
  permanent); or **(b)** a txid/snapshot-horizon cursor — poll only rows whose
  inserting xid is below the database's all-committed xmin horizon
  (`pg_snapshot_xmin(pg_current_snapshot())`). A per-execution resume
  (`execution_id = $1 AND event_id > $since`) is **not** safe on its own either:
  concurrent transitions on one execution commit out of id order, and a client
  can reconnect after a failover while a lower id is still in flight. The
  authoritative statement of this contract lives at `append_event_outbox`.
- **No FK, deliberately.** `event_outbox` carries no foreign key to
  `executions(id)` and no UNIQUE/CHECK beyond the PK — `execution_id`
  legitimately holds non-`executions` ids (`polchk-`/`preflight-`/…), and a
  constraint would turn a benign append into an unrecoverable, differential
  failure of the paired state write.
- **Retention.** `reap_event_outbox` is a clock-guarded sweep (24h window,
  `reap_meta` key `event_outbox_reap_anchor`) mirroring
  `reap_command_execution_mappings`: advisory-lock single-writer, one in-SQL DB
  `now()` read, sanitised persisted anchor, forward/backward-anomaly decline,
  unconditional cap, and the same would-wipe + fact-set-dedup carve-outs.
  Missing anchor **PROCEEDs** (an outbox row is a regenerable live-update frame,
  not compliance evidence; the reap never touches authoritative state). Metrics:
  `yuzu_exec_outbox_reap_total`, `yuzu_exec_outbox_reap_clock_anomaly_total`,
  `yuzu_exec_outbox_store_degrade_total`.

## Response frames the response store did not keep

The tracker counts an agent as responded when its terminal `agent_exec_status` row is written, and
the response rows are separate writes that can fail. `ResponseStore::store` therefore returns a
`StoreOutcome`: a frame is lost when the write failed, or when the per-pair cap refused a
non-terminal frame (a capped terminal frame stays durable, since the cap admits one only while no
terminal row exists). The ingest sites in `agent_service_impl.cpp` (Subscribe and the gateway path,
for streaming and terminal frames alike) pass that loss, or a failed finalize of a terminal answer,
to `notify_exec_tracker`, which sets `AgentExecStatus::response_dropped` in the SAME upsert as the
status (migration v10). The flag is sticky: the stored value is the OR of every write for the
agent, so a later write, terminal or not, never clears it (a stored later frame cannot restore a
lost earlier one). It is not part of any event payload, so the outbox contract is unchanged.
`ExecutionTracker::count_response_dropped` returns the count (`nullopt` when it cannot be read), and
the result-set fill asks for it only once the execution is terminal or the set has timed out, adds
it to the unanswered agents, and retries on the next tick when the count is unreadable (after
three pending timeouts it fills the set with one unanswered agent instead, so it reads incomplete
rather than staying pending). A set whose
member answer was lost is therefore recorded as incomplete. A new response-ingest site must pass the
same fact.

A non-terminal frame whose provenance lookup failed (`ProvenanceOutcome::kLookupDegraded`) is
stored under the unverified label, which the fill never reads, and reaches no tracker row (it
carries no execution id). Each ingest path records such a frame per (command id, agent id) in an
in-memory registry (`unverified_frame_registry.hpp`); a frame with no dispatch record at all is not
recorded, because it can never reach a tracker row. The same pair's terminal frame checks the
record without erasing it and reports `response_dropped`; the record is erased only after the
tracker row has been written with that flag, so a terminal frame whose own lookup or tracker write
fails leaves the record for a replayed terminal frame. A lost answer whose tracker row could not be
written (`update_agent_status` returned false) is recorded in the same registry, so a later terminal
or replayed frame of the pair still reports it. The registry keys on the exact agent id and a
salted digest of the command id, so one agent's frames never read or erase another agent's record.
It is bounded (about 4 MiB worst case, an estimate) and fails closed: 64 entries per agent, 4,096
in all, one hour per entry. Markers, remembered commands and the latch are set again on each
eviction they stand for, so each lasts for an hour after the last eviction (or after the over-long
agent id, for the latch). An agent past its own 64 is marked (at most 1,024 markers), and every
answer of that agent then reports
`response_dropped`: a flooding agent affects only its own answers. An entry evicted by the 4,096
cap has its command id remembered (at most 1,024 commands), and every agent of that command then
reports `response_dropped`. When the marker set or the command set is full, the oldest member is
dropped and a latch is set that makes every terminal answer report `response_dropped`; an agent id
longer than 256 bytes is never stored and sets the latch too (Register and ProxyRegister refuse
such an id; the ingest paths check no length themselves). Only the latch and a remembered command
reach other agents.
Over-reporting a set as partial is the safe direction. Evictions, and an over-long agent id, count
as `yuzu_server_response_ingest_dropped_total{reason="unverified_registry_overflow"}`. Evidence for
a failed provenance lookup is `yuzu_server_response_provenance_total{outcome="lookup_degraded"}`;
for an answer the store did not keep (for example `per_agent_cap`, `malformed_identity_field`, a
failed terminal finalize) whose tracker write failed (closed, or failed twice) it is
`yuzu_server_response_ingest_dropped_total` by reason and, for a write that failed twice only, the
"upsert failed twice" log line (a closed tracker, or a response store that is not open, logs nothing
and leaves only the `store_not_open` count); a
failed terminal finalize is counted in no `ingest_dropped` reason, and its evidence is the
`finalize_terminal_status` log line. Check PostgreSQL health and
`yuzu_exec_correlation_read_degrade_total{reason}` first. Residual: the
record is held in the server process, so a restart, or a terminal frame served by a different
replica than the non-terminal one, loses it and the set can read as complete without that frame's output.
